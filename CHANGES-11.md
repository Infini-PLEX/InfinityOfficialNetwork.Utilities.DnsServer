# CHANGES-11: Codebase Reliability, DNSSEC Security, Shutdown & Long-Uptime Fixes

All eight issues identified in `PROBLEMS-11.md` (`P11-01` through `P11-08`) have been implemented while preserving all existing user settings in `appsettings.json`, NativeAOT compatibility, and zero-warning XML documentation.

---

## 1. Startup & Hosted Service Resilience (`P11-01`, `P11-02`, `P11-03`)
- **Bounded Timeout Parsing & Log Provider Guard (`Program.cs`)**:
  - Updated `TryParseFlexibleTimeout` with finite and range validation before invoking `TimeSpan` factory methods so out-of-range or `NaN`/`Infinity` `--timeout` arguments return clean validation errors instead of throwing `OverflowException` or `ArgumentException`.
  - Wrapped `new DnsServerLoggerProvider(...)` in clean I/O/path exception handling returning exit code `1` with an explicit diagnostic message on standard error.
- **IPv4-Mapped IPv6 Normalization, Accept-Loop Backoff & Shutdown Semaphore Safety (`Hosting/DnsServerHost.cs`)**:
  - Normalized `IPAddress.IsIPv4MappedToIPv6` via `MapToIPv4()` in `DnsServerHost` constructor to match `DnsServerOptionsValidator`.
  - Added cancellation-aware 50ms yield delays on `SocketException` and unexpected exception catch blocks inside `RunUdpAcceptLoopAsync` and `RunTcpAcceptLoopAsync` to eliminate 100% CPU busy-spins under persistent OS socket faults.
  - Guarded `_clientConcurrencyLimit.Release()` and `_tcpConnectionLimit.Release()` in handler `finally` blocks against `ObjectDisposedException` when long-running handlers finish after shutdown drain timeout disposal.
- **Telemetry Error Backoff (`Hosting/DnsServerTelemetryService.cs`)**:
  - Added a cancellation-safe 1-second delay (`UpstreamServerHealthManager.TryDelayAsync`) inside the `catch (Exception ex)` handler in `ExecuteAsync` so repeated tick errors cannot spin at 100% CPU.

## 2. DNSSEC Validation & Cryptographic Hardening (`P11-04`, `P11-05`)
- **Extended Coordinate Identity Check (`Dnssec/Ed25519Verifier.cs`)**:
  - Added explicit `!eightDiff.Z.IsZero` verification alongside `X == 0` and `Y == Z (mod p)` in `Ed25519Verifier.Verify`.
- **Signer Apex Enforcement & Cross-Class `RRSIG` Filtering (`Dnssec/DnssecValidator.cs`)**:
  - Enforced `string.Equals(signerTrust.ZoneName, signerZone, StringComparison.Ordinal)` in `EstablishChainTrustForZoneCutAsync`, `VerifyRrSetWithSigsAsync`, and `VerifyWildcardNonExistenceProofAsync` so cached intra-zone non-cut entries never satisfy zone-cut `RRSIG.Signer` checks.
  - Added matching `r.RawClass` filters across positive answer, wildcard proof, negative SOA/NSEC/NSEC3 proof, root/child `DNSKEY`/`DS`, and intra-zone `CNAME`/`DNAME` `RRSIG` lookups.

## 3. Transport Shutdown & Endpoint Health Bounding (`P11-06`, `P11-07`)
- **Pool Shutdown Propagation on Permit Waits (`Transport/DnsTcpConnectionPool.cs`)**:
  - Linked `_poolCts.Token` safely with caller `cancellationToken` inside `SendViaWorkerWithRetryAsync`, propagating pool disposal cancellation cleanly into `AcquireUpstreamRequestPermitAsync` and worker registration even when callers pass `CancellationToken.None`.
- **Bounded Endpoint Health State & Validator Clamp Alignment (`Resolution/UpstreamServerHealthManager.cs`, `Resolution/DnsRecursiveResolver.cs`)**:
  - Added `LastActivityTicks` tracking and `ScrubStaleEntries(...)` to `UpstreamServerHealthManager`, invoked from `DnsRecursiveResolver.ScrubTransientState()`, pruning quiescent inactive endpoints and capping retained endpoint entries to prevent unbounded memory growth over long uptimes in `RecursiveFromRoots` mode.
  - Aligned `AdaptiveThrottleDecayFactor` (`0.2..0.95`) and `AdaptiveThrottleRecoveryStep` (`0.005..0.5`) clamps with `DnsServerOptionsValidator`.

## 4. Preempted Scrape Requeueing & Startup Persistence Synchronization (`P11-08`)
- **Explicit Client Preemption Outcome (`Resolution/IDnsRecursiveResolver.cs`, `Resolution/DnsRecursiveResolver.cs`, `Hosting/DnsCacheScrubberService.cs`)**:
  - Added `DnsScrapeOutcome.PreemptedByClient = 4`, tracked client preemption consistently across primary, NSEC probe, and parallel Phase-2 worker steps in `ScrapeDomainAllTypesAsync`, and unconditionally tail-requeued `PreemptedByClient` items in `DnsCacheScrubberService.ScrapeSingleDomainAsync`.
- **Startup Persistence Version Race Fix (`Hosting/DnsCacheScrubberService.cs`)**:
  - Captured `versionBeforeLoad = _cache.PriorityDomainsVersion` prior to reading `PriorityDomainsFilePath` and committed `_lastPersistedPriorityVersion` only when `_cache.PriorityDomainsVersion == versionBeforeLoad + loadedCount`, preserving disk persistence for any domains concurrently promoted by live client traffic during startup file loading.
