# Change Plan & Implementation Log — Turn 3 (`CHANGES-3.md`)

**Status:** Complete & Verified — All Workstreams Implemented, Audited, Built Cleanly (`net10.0` Debug & Release, 0 Errors), and Documented.

This document details every architectural, protocol, caching, DNSSEC, logging, and post-audit fix applied during Turn 3 across `InfinityOfficialNetwork.Utilities.DnsServer`, along with rationales and affected systems.

---

## 1. Workstream A: Cache-Managed Background Non-Recursive Domain Scraping

### Goal
Remove synchronous upstream namespace harvesting from initial client queries so the first request resolves only its requested `(QName, QType, QClass)` with minimal latency, while offloading comprehensive single-domain record scraping to `DnsCacheScrubberService` managed through `IDnsRecordCache`.

### Exact Planned Changes
1. **`Caching/DomainScrapeTarget.cs` (new small model record)**
   - Immutable record `(string Domain, ushort QClass, bool DnssecOk)` representing a queued domain scrape job managed by the cache.
2. **`Caching/IDnsRecordCache.cs` & `Caching/DnsRecordCache.cs`**
   - Add cache-managed background scrape queue backed by a bounded `Channel<DomainScrapeTarget>` (`Capacity = 4096`, `DropWrite` or guarded dedup) and `_recentOrActiveScrapes` (`ConcurrentDictionary<string, long>`) cooldown tracking so burst queries to the same domain enqueue only once until records expire/cooldown elapses.
   - Add methods:
     - `bool EnqueueDomainScrape(string domainName, ushort qclass, bool dnssecOk)`
     - `bool TryDequeueDomainScrape(out DomainScrapeTarget? target)`
     - `ValueTask<bool> WaitForScrapeWorkAsync(TimeSpan maxWait, CancellationToken cancellationToken)` (wakes scrubber promptly when a domain is queued, or returns on timeout to run periodic expiry/priority/stats ticks).
3. **`Configuration/DnsServerOptions.cs`, `Configuration/DnsServerOptionsValidator.cs`, & `appsettings.json`**
   - Expand `NamespaceHarvestTypes` default list to cover all standard queryable non-meta DNS RR types supported in `DnsTypes`:
     `["A", "AAAA", "NS", "SOA", "MX", "TXT", "CNAME", "PTR", "SRV", "CAA", "HTTPS", "SVCB", "NAPTR", "TLSA", "SSHFP", "URI", "LOC", "HINFO", "RP", "AFSDB", "KX", "RT", "DNAME", "SPF", "DS", "DNSKEY", "CDS", "CDNSKEY", "SMIMEA", "OPENPGPKEY", "CERT", "NSEC3PARAM", "CSYNC", "ZONEMD"]`
     (explicitly excluding wire/meta/zone-transfer/proof-only pseudo-types `0`, `OPT=41`, `RRSIG=46`, `NSEC=47`, `NSEC3=50`, `TKEY=249`, `TSIG=250`, `IXFR=251`, `AXFR=252`, `MAILB=253`, `MAILA=254`, `ANY=255`).
   - Update `NamespaceHarvestTimeout` default to `00:00:08` (8s background per-domain scrape budget) while maintaining positive validation.
4. **`Resolution/IDnsRecursiveResolver.cs` & `Resolution/DnsRecursiveResolver.cs`**
   - Remove synchronous `MaximizeNamespaceCacheAndResponseAsync` and `HarvestDiscoveredSubdomainAddressesAsync` (eliminating blocking multi-query harvests on first query AND eliminating subdomain recursion).
   - Keep `EnrichMessageWithNamespaceRecords` strictly read-only against already-cached entries when `MaximizeNamespaceResponses` is `true` and response `EffectiveResponseCode == 0` and `DnssecStatus != Bogus`.
   - In `ResolveAsync`, when `_options.MaximizeNamespaceResponses && message.EffectiveResponseCode == 0 && message.DnssecStatus != DnssecStatus.Bogus && spec.QType != 255 && normalized != "."` (and not special-use local domain), call `_cache.EnqueueDomainScrape(normalized, spec.QClass, effectiveDnssecOk)`.
   - Add `Task ScrapeDomainAllTypesAsync(string domainName, ushort qclass, bool dnssecOk, CancellationToken cancellationToken)` on `IDnsRecursiveResolver` / `DnsRecursiveResolver`:
     - Scrapes every configured non-meta RR type for **only that exact `domainName`** (no recursion to subdomains, no chained CNAME/NS/MX target scrapes) using `ExecuteModeLookupAsync(..., nsDepth: 0, ...)` under bounded concurrency (max 4 concurrent queries per domain) and per-domain timeout (`NamespaceHarvestTimeout`), storing all returned records (positive or negative NODATA/NXDOMAIN) with clamped upstream TTLs and full DNSSEC validation.
     - Short-circuits remaining types cleanly if an upstream query confirms domain-wide `NXDOMAIN` (RFC 2308) to avoid unnecessary root/TLD TCP queries.
     - Executes under `ScopeType=Internal`, `InternalScope=DnsCacheScrubber.DomainScrape` and never increments client lifetime `RecordDomainRequest` tickers.
5. **`Hosting/DnsCacheScrubberService.cs`**
   - Upgrade loop so it wakes immediately when `_cache.WaitForScrapeWorkAsync(...)` signals queued domain scrapes OR at `CacheScrubberIntervalSeconds` cadence.
   - Maintain a bounded worker semaphore (`MaxConcurrentDomainScrapes = 4`) and track active background scrape tasks cleanly using `ExecutionContext.SuppressFlow()` so every domain scrape runs asynchronously in its own `Internal` scope without blocking expired sweeps, priority pre-expiry refreshes, or 1-minute `Cache Stats` logs, and drains cleanly on shutdown.

---

## 2. Workstream B: Cache Capacity Bound (Default 20,000, Min 5,000) & Batch-1,000 LRU Eviction

### Goal
Enforce strict bounded cache size (`MaxRecordCacheEntries`, default `20,000`, minimum `5,000`) and evict entries **used furthest back in time** in atomic **batches of 1,000** whenever capacity overflows.

### Exact Planned Changes
1. **`Configuration/DnsServerOptionsValidator.cs`**
   - Change minimum validation for `MaxRecordCacheEntries` from `< 100` to `< 5000` (`"MaxRecordCacheEntries must be >= 5000."`).
2. **`Caching/DnsRecordCache.cs`**
   - Convert `CachedRecordEntry` and `CachedDelegationEntry` from immutable positional records to thread-safe sealed classes with an atomic `long _lastAccessedTicks` field updated via `Volatile.Write` / `Volatile.Read` (`Touch(long now)` helper) on initialization and every live read hit (`TryGetEntry`, `GetNamespaceRecords`, `TryGetDelegation`).
   - Add `private const int EvictionBatchSize = 1000;` and `private int _recordEvictionInProgress;`.
   - Enforce `MaxRecordCacheEntries` across combined `_records.Count + _nxDomains.Count`:
     - On `StorePositive` and `StoreNegative`, when `_records.Count + _nxDomains.Count >= _options.MaxRecordCacheEntries`:
       1. First atomically sweep genuinely expired entries (`now >= ExpiresAtTicks`).
       2. If combined entries remain `>= _options.MaxRecordCacheEntries`, select up to `1000` entries (or full batch of `1000` ordered by smallest `LastAccessedTicks` using an O(N log B) `PriorityQueue` max-heap over `(IsNxDomain, Key, Value)` snapshots) and remove them atomically via `ConcurrentDictionary.TryRemove(KeyValuePair<...>)`.
       3. Guard the overflow pass with `Interlocked.CompareExchange` so concurrent threads never duplicate batch sweeps simultaneously.
   - Apply the same `LastAccessedTicks`-ordered batch eviction (`Math.Min(1000, ...)` / `1000` batch cap) to `_delegations` when `_delegations.Count >= _options.MaxDelegationCacheEntries`.

---

## 3. Workstream C: DNSSEC Deep Audit & Fixes

### Problems Identified & Planned Fixes
1. **Self-Deadlock on `DS` Denial in `DnssecValidator.ComputeAndCacheChildStepAsync` (`Dnssec/DnssecValidator.cs`)**
   - *Cause*: When `dsRecords.Count == 0`, calling `ValidateNegativeResponseAsync(childName, 43, ...)` fell back to `candidateZone = qname` (`childName`) if `dsMsg.Authorities` lacked an `SOA` (e.g., parent referral-shaped DS response), re-entering `EstablishChainTrustForNameAsync(childName)` and deadlocking on its own `_inFlightZoneChecks[childName]` `Lazy<Task>`.
   - *Fix*: Add `ValidateNegativeProofWithZoneTrust(childName, qtype, isNxDomain, authorities, parentTrust, nowUnix, out isOptOutInsecure)` that uses the already-validated `parentTrust` directly (verifying any matching `SOA` RRSIG against `parentTrust.Dnskeys`, plus NSEC/NSEC3 RRSIGs and proofs under `parentTrust`), completely eliminating re-entry.
2. **Intra-Zone `CNAME`/`DNAME` Breaking `DS` Validation in Signed Zones (`Dnssec/DnssecValidator.cs`)**
   - *Cause*: Querying `DS` (43) on a domain inside a signed zone that owns a `CNAME` returns either `Answers=[CNAME, RRSIG(CNAME)]` or `NODATA` whose `NSEC`/`NSEC3` TypeBitMaps contain `CNAME` (5). Both `ComputeAndCacheChildStepAsync` and `VerifyNsecDenialProof` / `TryVerifyNsec3DenialProof` previously treated this as `Bogus`.
   - *Fix*:
     - In `ComputeAndCacheChildStepAsync`, detect in-zone `CNAME` (5) or covering `DNAME` (39) in `dsMsg.Answers` (without `DS`), verify its `RRSIG` under `parentTrust`, and continue with `parentTrust`.
     - In `VerifyNsecDenialProof` and `TryVerifyNsec3DenialProof`, when `qtype == 43` (`DS`), allow `TypeBitmapContains(5)` (`CNAME`) as valid `NODATA` provided `!TypeBitmapContains(43)` (`DS`) and `!TypeBitmapContains(2)` (`NS`), since a CNAME owner inside a signed parent zone cannot hold a `DS`.
3. **Lame Response Rejection on `DS` Parent Referrals (`Resolution/DnsRecursiveResolver.cs`)**
   - *Cause*: In `QueryZoneCandidatesAsync`, when a parent server answers `DS` (`QType=43`) with `AA=0`, empty `Answers`, and `Authorities` containing child `NS` / `NSEC` / `NSEC3` (no `SOA`), `TryExtractReferral` rightly refuses to follow `NS == currentQName`, causing `QueryZoneCandidatesAsync` to throw `"Lame response"`.
   - *Fix*: Allow `wireSpec.QType == 43` when `qr.Message.Authorities` carries `NSEC` (`47`), `NSEC3` (`50`), `DS` (`43`), or `NS` (`2`) for `currentQName`.
4. **Wildcard Non-Existence Proof Validation (`Dnssec/DnssecValidator.cs`)**
   - *Cause*: `ValidateMessageAsync` inspected `matchingSigs[0].Header18[3]` (`Labels`) only to emit a debug log without checking whether `matchingSigs` actually used the verified signature OR verifying the RFC 4035 §5.3.4 / RFC 5155 §8.8 `NSEC`/`NSEC3` wildcard non-existence proof in `message.Authorities`.
   - *Fix*: Have `VerifyRrSetWithSigsAsync` return the exact winning `(SignerZone, RrsigRecordData)`, and whenever `sigData.Labels < ownerWireLabels.Length` (excluding direct literal `*.` queries where `labels[0] == "*"` and `sigLabels == labels.Length - 1`), verify signed `NSEC`/`NSEC3` proofs in `message.Authorities` proving exact `owner` (or next-closer below closest encloser) does not exist.
5. **Key Flags, NSEC3 Owner Domain & Parent Referral Hardening, and Non-Cut Zone Caching (`Dnssec/DnssecCryptoVerifier.cs`, `Dnssec/DnssecValidator.cs`)**
   - Enforce Zone Key bit (`0x0100`) and non-Revoked bit (`0x0080 == 0`) inside `VerifyDsMatchesDnskey` as well as `VerifyRrsigSignature`.
   - Enforce NSEC3 owner suffix validation (`DnsNameUtil.GetParentDomain(ownerNorm) == zoneApex`) and exact-match parent-delegation rejection (`NS && !SOA` for `qtype != 43`) in `TryVerifyNsec3DenialProof`.
   - Cache validated intra-zone non-cut `Secure` nodes in `_zoneTrustCache` inheriting `parentTrust.ZoneName` and `parentTrust.Dnskeys` (clamped by parent expiry / negative TTL) so repeated queries to sibling records or subdomains skip redundant upstream `DS` lookups.

---

## 4. Workstream D: Upstream Error Log Level Calibration

### Goal
Ensure expected upstream DNS errors (such as `NXDOMAIN`, `NODATA`, upstream error RCODE responses `FORMERR`/`SERVFAIL`/`NOTIMP`/`REFUSED`, or fallback-recoverable transient upstream socket failures) log at `LogLevel.Information` (or `Debug` for noisy retries) instead of `LogLevel.Error` / `LogLevel.Warning`, reserving `Error`/`Critical` strictly for genuine internal failures, fatal host startup/socket errors, malformed local protocol violations, or client-facing `SERVFAIL` aborts.

### Affected Locations
- `Resolution/DnsRecursiveResolver.cs`:
  - `QueryOneEndpointAsync` response rejection (`Nameserver ... response rejected`): downgrade from `Warning` to `Information` when upstream returned a DNS RCODE or standard DNS rejection (or `Debug` when non-fatal candidate retry proceeds).
  - `ExecutePredefinedUpstreamLookupAsync` / `ExecuteIterativeLookupAsync` upstream failure logs: log expected upstream DNS errors at `Information` (keeping terminal failure throwing clean so `DnsServerHost` handles final client `SERVFAIL` attribution).
  - `MarkEndpointUnreachable`: avoid dumping noisy multi-line stack traces at `Warning` for expected external `SocketException` (`NetworkUnreachable`/`ConnectionReset`) or `TimeoutException` — log cleanly at `Information` with endpoint, timeout/backoff duration, error type, and concise reason (full exception remains inspectable at `Debug`).
- `Transport/TcpServerWorker.cs`:
  - External peer reset / unreachable IPv6 connect errors logged at `Information` cleanly without multi-line warning spam when fallback endpoints exist; preserve `Error` only for unexpected internal bugs/oversize outgoing frames (`> 65535`).
- `Hosting/DnsServerHost.cs`:
  - Client protocol queries returning `NXDOMAIN`, `REFUSED`, `NOTIMP`, `BADVERS`, `FORMERR` remain `Information` (downgrading `LogWarning` on unsupported QTYPE/QCLASS/Opcode/EDNS checks to `Information` where appropriate).

---

## 5. Workstream E: Source-Generated `[LoggerMessage]` Delegate Refactor & Documentation Sync

### Goal
Refactor every logging call across the codebase to use compile-time C# source-generated `[LoggerMessage]` partial methods, tested incrementally before full rollout.

### Rollout Plan
1. **Test Batch Verification**:
   - Convert `Hosting/DnsServerTelemetryService.cs`, `Hosting/DnsCacheScrubberService.cs`, and `Transport/DnsTcpConnectionPool.cs` to `partial` classes with `[LoggerMessage]` partial methods using `_logger` fields.
   - Run `/root/.dotnet/dotnet build` (both `Debug` and `Release`) to confirm zero `SYSLIB*` / `CA*` / `CS8795` source-generator errors under `.NET 10.0.404` and `<AnalysisLevel>latest-all</AnalysisLevel>`.
2. **Full Codebase Conversion**:
   - Instance classes (`partial class` with `_logger` field): `DnsServerHost`, `DnsRecordCache`, `DnssecValidator`, `DnsRecursiveResolver`, `TcpServerWorker`.
   - Static classes (`static partial class` passing `ILogger logger`): `Program`, `DnsWireProtocol` (guarding optional `logger is not null` cleanly before calling static `[LoggerMessage]` delegates, and placing `#if DEBUG` around both call sites and `#if DEBUG`-only `[LoggerMessage]` trace methods).
   - Remove format specifiers inside `[LoggerMessage]` templates (pre-format hex `0xXXXX` via helper or round millisecond values to `long`).
3. **Post-Implementation Audit & Documentation**:
   - Full build verification (`Debug` & `Release`).
   - Deep bug/concurrency scan documented in `PROBLEMS-3.md` and fixed cleanly.
   - Finalize `CHANGES-3.md`, `LOGGING.md`, and `DOCS.md`, plus final sanity check (confirm zero `ref` parameters in `async` methods, zero unrequested web/test artifacts, clean final build).

---

## 6. Post-Audit Bug Fixes Applied in Step 8 (`P3-01` through `P3-05`)

1. **`P3-01` — Removed Dead Legacy Harvest Code (`Resolution/DnsRecursiveResolver.cs`)**:
   - *Change*: Deleted unreachable Turn 2 methods `MaximizeNamespaceCacheAndResponseAsync` and `HarvestDiscoveredSubdomainAddressesAsync` along with `ResolutionMetrics.HarvestNetworkQueries` and `FlushHarvestQueries()`, removing the final two raw `_logger.LogDebug(...)` calls in the repository.
   - *Rationale & Affected Systems*: Eliminates dead subdomain crawling logic and ensures 100% `[LoggerMessage]` source-generated logging compliance (`DnsRecursiveResolver`, logging subsystem).
2. **`P3-02` — Scrape Queue Cooldown Rollback, `QClass=255` Normalization, Prewarm Optimization & Interface Doc Sync (`Caching/DnsRecordCache.cs`, `Caching/IDnsRecordCache.cs`, `Resolution/DnsRecursiveResolver.cs`)**:
   - *Change*: Added atomic `(Key, Value)` compare-and-remove rollback on `_scrapeCooldowns` when `_scrapeQueue.Writer.TryWrite` drops on full capacity; normalized `spec.QClass == 255` (`ANY`) to `1` (`IN`) before `EnqueueDomainScrape`; changed `ScrapeDomainAllTypesAsync` to `allowPrewarm: false`; updated `IDnsRecordCache.GetNamespaceRecords` XML comment to reflect exact-domain non-recursive behavior.
   - *Rationale & Affected Systems*: Prevents false 60-second scrape suppression under queue saturation, prevents `ANY`-class cache pollution, and removes redundant ancestor prewarming overhead (`DnsRecordCache`, `DnsRecursiveResolver`).
3. **`P3-03` — Authoritative Partition Consistency & Overflow-Safe LRU Comparer (`Caching/DnsRecordCache.cs`)**:
   - *Change*: Added contradictory partition cleanup so authoritative positive writes (`CredibilityRank.Authoritative`) evict stale `_nxDomains` entries for `(norm, qclass, dnssecOk)` and domain-wide `NXDOMAIN` writes evict stale `_records` entries sharing `(norm, qclass, dnssecOk)`. Replaced negated `-lastUsed` heap keys with a shared `DescendingLongComparer`.
   - *Rationale & Affected Systems*: Prevents split-brain `TryGetEntry` vs. `GetNamespaceRecords` answers across upstream zone transitions and removes signed integer negation edge cases (`DnsRecordCache`).
4. **`P3-04` — RFC 5155 & RFC 4035 DNSSEC Hardening (`Dnssec/DnssecValidator.cs`)**:
   - *Change*: Removed erroneous `if (optOutFlag) return true;` shortcut on `NXDOMAIN` in `TryVerifyNsec3DenialProof` (RFC 5155 §7.2.2 requires wildcard coverage regardless of Opt-Out); returned `DnssecStatus.Insecure` in `VerifyWildcardNonExistenceProofAsync` when the covering `nextCloser` NSEC3 carries Opt-Out (`0x01`) per RFC 5155 §7.2.6; added RFC 4035 §5.4 / RFC 4592 wildcard `NODATA` verification to `VerifyNsecDenialProof`; added `parentZoneApex` parent-domain verification to NSEC3 checks inside `IsUnsignedDelegationProof`.
   - *Rationale & Affected Systems*: Closes a wildcard-stripping forgery vector in Opt-Out zones while eliminating false `Bogus` failures on NSEC wildcard NODATA answers (`DnssecValidator`, `DnsRecursiveResolver`, `DnsRecordCache`).
5. **`P3-05` — Complete `[LoggerMessage]` XML Documentation (`Dnssec/DnssecValidator.cs`, `Resolution/DnsRecursiveResolver.cs`, `Program.cs`)**:
   - *Change*: Added XML `<summary>` documentation to every private `[LoggerMessage]` partial/static partial method in `DnssecValidator`, `DnsRecursiveResolver`, and `Program`.
   - *Rationale & Affected Systems*: Achieves 100% XML documentation compliance across all `public`, `internal`, and `private` members.

### Build Verification
- Verified cleanly under `.NET 10.0.404` (`net10.0`):
  - `/root/.dotnet/dotnet build -c Debug --no-restore` -> `0 Error(s)`
  - `/root/.dotnet/dotnet build -c Release --no-restore` -> `0 Error(s)`
