# PROBLEMS-11: Full Codebase Reliability, Security, Concurrency & Crash Audit

Whole-project static and operational audit of `InfinityOfficialNetwork.Utilities.DnsServer` covering startup CLI parsing, listener lifecycle, background hosted services, DNSSEC cryptographic validation, pooled TCP transport, upstream health tracking, and priority scrape/persistence coordination.

---

### P11-01: Unhandled Startup Exceptions in `Program.TryParseFlexibleTimeout` and Log Provider Initialization
- **Location:** `Program.cs` (`Main` line `118`; `TryParseFlexibleTimeout` lines `528–566`)
- **Root Cause:**
  1. `TryParseFlexibleTimeout` forwarded any parsed `double` directly to `TimeSpan.FromMilliseconds`, `TimeSpan.FromSeconds`, `TimeSpan.FromMinutes`, or `TimeSpan.FromHours` without checking `double.IsFinite` or range limits (`TimeSpan.MaxValue`). Inputs such as `--timeout=1e20s` or `--timeout=NaNm` threw unhandled `OverflowException` or `ArgumentException` before entering `Main`'s exception handler.
  2. `new DnsServerLoggerProvider(runtimeControl, configLogChannelCapacity)` executed outside `Main`'s error-handling block, causing an unhandled exception if `--log-file` pointed to an invalid, unwritable, or read-only path.
- **Solution:** Enforce finiteness and safe magnitude bounds inside `TryParseFlexibleTimeout` prior to constructing `TimeSpan`, and wrap `DnsServerLoggerProvider` creation with structured error reporting returning exit code `1`.

### P11-02: IPv4-Mapped IPv6 `BindHost` Mismatch, Accept-Loop Tight Fault Spin & Semaphore Disposal Races
- **Location:** `Hosting/DnsServerHost.cs` (constructor lines `86–96`; `RunUdpAcceptLoopAsync` lines `350–360`; `RunTcpAcceptLoopAsync` lines `447–457`; `finally` blocks at lines `545`, `766`, `863`)
- **Root Cause:**
  1. `DnsServerOptionsValidator` normalized IPv4-mapped IPv6 addresses (`::ffff:127.0.0.1`) via `MapToIPv4()` so validation permitted them when `EnableIPv6 == false`, whereas `DnsServerHost` bound `parsedIp` without calling `MapToIPv4()`, opening an IPv6 socket despite IPv6 being disabled.
  2. Persistent OS socket errors in `RunUdpAcceptLoopAsync` or `RunTcpAcceptLoopAsync` (such as `EMFILE` or `ENOBUFS`) looped immediately with zero backoff, risking a 100% CPU busy-spin.
  3. When `StopAsync` hit its 5-second drain timeout and `DisposeAsync` disposed `_clientConcurrencyLimit` / `_tcpConnectionLimit`, orphaned in-flight handlers threw `ObjectDisposedException` when invoking `.Release()` in `finally`.
- **Solution:** Map `parsedIp.IsIPv4MappedToIPv6` to IPv4 in `DnsServerHost`, add a cancellation-aware 50ms yield on accept-loop `SocketException`/`Exception` paths, and guard semaphore releases in handler `finally` blocks against `ObjectDisposedException`.

### P11-03: Tight CPU Spin and Log Flood on Exceptions in `DnsServerTelemetryService`
- **Location:** `Hosting/DnsServerTelemetryService.cs` (`ExecuteAsync`, lines `101–190`)
- **Root Cause:** `lastTelemetryTicks` and `lastUpstreamStatsTicks` are only updated inside the tick logic. If any exception occurs before those timestamps advance, `waitMs` remains `0` and the `catch (Exception ex)` block contains no backoff delay, causing `ExecuteAsync` to spin at 100% CPU while flooding error logs.
- **Solution:** Add a cancellation-aware 1-second backoff delay inside the `catch (Exception ex)` block in `DnsServerTelemetryService.ExecuteAsync`.

### P11-04: Missing `Z != 0` Projective Identity Guard in `Ed25519Verifier`
- **Location:** `Dnssec/Ed25519Verifier.cs` (`Verify`, line `93`)
- **Root Cause:** Identity verification checked `eightDiff.X.IsZero && Mod(eightDiff.Y - eightDiff.Z).IsZero` without confirming `!eightDiff.Z.IsZero`, leaving the degenerate projective tuple `(0, 0, 0, 0)` unrejected if encountered.
- **Solution:** Require `!eightDiff.Z.IsZero` alongside `X == 0` and `Y == Z (mod p)`.

### P11-05: Intra-Zone Non-Cut `ZoneTrustEntry` Apex Mismatch and Cross-Class `RRSIG` Matching in `DnssecValidator`
- **Location:** `Dnssec/DnssecValidator.cs` (`ValidateMessageAsync` line `235`; `VerifyWildcardNonExistenceProofAsync` lines `414`, `428`, `483`; `ValidateNegativeProofWithZoneTrust` lines `681`, `708`, `732`; `VerifyRrSetWithSigsAsync` line `799`; `EstablishChainTrustForZoneCutAsync` line `906`; `ComputeAndCacheRootTrustAsync` line `966`; `ComputeAndCacheChildStepAsync` lines `1159`, `1201`; `TryVerifyIntraZoneAliasOnDsResponse` lines `1350`, `1372`)
- **Root Cause:**
  1. `ComputeAndCacheChildStepAsync` caches non-cut intra-zone nodes (`www.example.com`) in `_zoneTrustCache` with `ZoneName = parentTrust.ZoneName` (`"example.com"`), `Status = Secure`, and `Dnskeys = parentTrust.Dnskeys`. Neither `EstablishChainTrustForZoneCutAsync`, `VerifyRrSetWithSigsAsync`, nor `VerifyWildcardNonExistenceProofAsync` verified `string.Equals(signerTrust.ZoneName, signerZone, StringComparison.Ordinal)`, allowing an `RRSIG` with a non-apex `Signer` to resolve to parent zone keys instead of being rejected as a non-zone-cut signer.
  2. Candidate `RRSIG` filters matched by owner name and `TypeCovered` while omitting `r.RawClass == ...`, allowing mismatched-class `RRSIG` records in crafted packets to be evaluated against `IN` (`1`) RRSets.
- **Solution:** Enforce exact `ZoneName == signerZone` checks across `EstablishChainTrustForZoneCutAsync`, `VerifyRrSetWithSigsAsync`, and `VerifyWildcardNonExistenceProofAsync`, and enforce matching `RawClass` on every RRSet/`RRSIG` filter.

### P11-06: Shutdown Cancellation Ignored During Permit Wait in `DnsTcpConnectionPool`
- **Location:** `Transport/DnsTcpConnectionPool.cs` (`SendViaWorkerWithRetryAsync`, lines `154–227`)
- **Root Cause:** `LiveClient` parallel TCP fallback callers pass `CancellationToken.None` so a short UDP timeout does not cancel TCP warmup. Because `SendViaWorkerWithRetryAsync` did not link `_poolCts.Token` into its attempt loop or `AcquireUpstreamRequestPermitAsync`, requests waiting on RPM/concurrency permits ignored pool disposal during shutdown.
- **Solution:** Safely construct a linked `CancellationTokenSource` combining `_poolCts.Token` and caller `cancellationToken` inside `SendViaWorkerWithRetryAsync` (returning `TcpWorkerExchangeStatus.PoolDisposed` cleanly if already disposed), and pass the linked token to `AcquireUpstreamRequestPermitAsync` and work-item cancellation registration.

### P11-07: Unbounded `_endpoints` Growth and Adaptive Throttle Clamp Divergence in `UpstreamServerHealthManager`
- **Location:** `Resolution/UpstreamServerHealthManager.cs` (`GetOrCreateEntry`, lines `472`, `526–527`, `558`, `891–934`) & `Resolution/DnsRecursiveResolver.cs` (`ScrubTransientState`, lines `125–142`)
- **Root Cause:**
  1. In `RecursiveFromRoots` mode over long uptimes, `_endpoints` tracks every authoritative nameserver IP ever contacted without periodic eviction or cap enforcement, causing unbounded memory growth.
  2. `RecordEndpointSuccess`, `RecordEndpointFailure`, and `RecordTcpTransportFault` clamped `AdaptiveThrottleDecayFactor` to `0.1..0.99` and `AdaptiveThrottleRecoveryStep` to `0.01..0.5`, diverging from `DnsServerOptionsValidator`'s validated bounds (`0.2..0.95` and `0.005..0.5`).
- **Solution:** Track `LastActivityTicks` on `EndpointHealthEntry`, add `ScrubStaleEntries(staleCutoffMs, maxEntries)` invoked from `DnsRecursiveResolver.ScrubTransientState()` to safely evict quiescent/unbanned entries and enforce bounded capacity, and align all adaptive throttle clamps with `DnsServerOptionsValidator`.

### P11-08: Client-Preempted Background Scrapes Dropped and Startup Persistence Version Race
- **Location:** `Resolution/IDnsRecursiveResolver.cs`, `Resolution/DnsRecursiveResolver.cs` (`ScrapeDomainAllTypesAsync`, lines `603–1010`), `Hosting/DnsCacheScrubberService.cs` (`ScrapeSingleDomainAsync` line `429`, `LoadAndScrapePriorityDomainsOnStartupAsync` lines `800–841`)
- **Root Cause:**
  1. When `ScrapeDomainAllTypesAsync` yielded to an active client query (`IsClientQueryingDomain`) before completing any RR type, it returned `DnsScrapeOutcome.Skipped`. `DnsCacheScrubberService` only tail-requeued `Skipped` when `IsClientTrafficRecentlyActive()` remained true afterward, causing preempted domains to be permanently dropped if `ClientTrafficQuietWindow == 0` or if the live query finished before `ScrapeSingleDomainAsync` checked `outcome`.
  2. `LoadAndScrapePriorityDomainsOnStartupAsync` captured `_cache.PriorityDomainsVersion` only *after* iterating `PRIORITY_DOMAINS.txt`; concurrent live client priority promotions mid-load could advance `PriorityDomainsVersion` before `Interlocked.CompareExchange`, causing `PersistPriorityDomainsToDisk` to skip persisting those newly promoted domains.
- **Solution:** Add `DnsScrapeOutcome.PreemptedByClient = 4`, track client preemption deterministically throughout `ScrapeDomainAllTypesAsync`, and unconditionally tail-requeue `PreemptedByClient` in `DnsCacheScrubberService`. Capture `versionBeforeLoad` before reading the priority domains file and initialize `_lastPersistedPriorityVersion` only when `PriorityDomainsVersion == versionBeforeLoad + loadedCount`.
