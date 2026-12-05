# Implementation Changes Specification — Turn 9 (`CHANGES-9.md`)

This document specifies all configuration additions, cache durability fixes, priority domain startup bypass/preemption mechanisms, minimum 5-minute TTL enforcement, and verification steps implemented during Turn 9 across `InfinityOfficialNetwork.Utilities.DnsServer` (.NET 10).

---

## Summary of Workstreams

| Workstream | Target Components | Description | Status |
|---|---|---|---|
| **WS-1** | `Configuration/DnsCacheOptions.cs`, `Configuration/DnsServerOptionsValidator.cs`, `appsettings.json`, `Program.cs` | Added `MinRecordTtlSeconds` (`300`s) configuration option, validation (`<= 30d`), startup log output, and inclusive priority threshold contract documentation. | Completed & Verified |
| **WS-2** | `Resolution/UpstreamServerHealthManager.cs`, `Resolution/UpstreamTransportExecutor.cs` | Added active-client query demand tracking (`EnterClientActivityScope`, `HasActiveClientTraffic`, `IsClientQueryingDomain`), isolated scrape failures from client backoff/RTT penalties, and wired cancellation propagation for scrape TCP fallbacks. | Completed & Verified |
| **WS-3** | `Resolution/DnsRecursiveResolver.cs`, `Hosting/DnsCacheScrubberService.cs` | Isolated `_unreachableZoneCache` strictly to scrapes, implemented immediate client bypass & scrape preemption/yielding, sequential core-type warm-up in `ScrapeDomainAllTypesAsync`, `2`-worker cap, chasing `RefreshCachedRecordAsync`, scrubber phase reordering (`Refresh` before `Scrub`), and post-resolution fresh TTL clamping. | Completed & Verified |
| **WS-4** | `Caching/DnsRecordCache.cs`, `Caching/IDnsRecordCache.cs`, `Dnssec/DnssecValidator.cs` | Fixed `>= PriorityDomainRequestThreshold` promotion, durable priority observed-query tracking across scrapes/harvests/NODATA/promotions, pre-expiry retry cooldowns, live-CNAME coverage checks, priority-preserving LRU batch eviction, and 300s TTL floor enforcement across record/negative/delegation/DNSSEC trust stores. | Completed & Verified |
| **WS-5** | `DOCS.md`, `PROBLEMS-9.md`, `CHANGES-9.md`, Documentation XML | Synchronized documentation and verified `--no-incremental` Debug and Release builds (`0` warnings, `0` errors) and refreshed XML docs in `./public/assets/aistudio/`. | Completed & Verified |

---

## Detailed Workstream Specifications

### WS-1: Configuration & Minimum TTL Options
- `Configuration/DnsCacheOptions.cs`:
  - Added `public uint MinRecordTtlSeconds { get; set; } = 300;` with XML documentation describing safe ceiling interaction (`min(MinRecordTtlSeconds, MaxTtlCeiling)`).
  - Updated `PriorityDomainRequestThreshold` summary to clarify inclusive `>= threshold` promotion (`0` or `1` promotes on the first request).
- `Configuration/DnsServerOptionsValidator.cs`:
  - Added bounds validation requiring `cache.MinRecordTtlSeconds <= 2_592_000` (30 days).
- `appsettings.json` & `Program.cs`:
  - Added `"MinRecordTtlSeconds": 300` under `DnsServer:Cache` and included `MinTtl={MinTtl}s` in `Log_ServerStarting`.

### WS-2: Client Traffic Prioritization & Scrape Health Isolation
- `Resolution/UpstreamServerHealthManager.cs`:
  - Added `EnterClientActivityScope(string normalizedDomain)` returning a lightweight `IDisposable` (`ClientActivityScope`), alongside `HasActiveClientTraffic` and `IsClientQueryingDomain(string normalizedDomain)`.
  - Updated `RecordEndpointFailure(IPEndPoint endPoint, string reason, bool isScrapeRequest = false)` so scrape failures increment failure stats without triggering client exponential backoff (`BackoffUntilTicks`) or penalizing `EwmaRttMs`.
- `Resolution/UpstreamTransportExecutor.cs`:
  - Propagated `isScrapeRequest` into `RecordEndpointFailure(...)`.
  - Passed `isScrapeRequest ? cancellationToken : CancellationToken.None` into parallel TCP fallback calls inside `QuerySingleEndpointTransportAsync` so aborted/timed-out scrapes do not leave queued items in `TcpServerWorker`.

### WS-3: Resolver Scrape Bypass/Preemption, Chasing Refreshes & Scrubber Ordering
- `Resolution/DnsRecursiveResolver.cs`:
  - Wrapped `ResolveAsync` in `_healthManager.EnterClientActivityScope(normalized)` so live client queries register immediately, never touch the scrape queue/RPM gate, and cause background scrapes to yield/bypass.
  - Restricted `_unreachableZoneCache` checks and writes strictly to `isScrapeRequest == true && !cancellationToken.IsCancellationRequested`.
  - Refactored `ScrapeDomainAllTypesAsync`: yields on active client traffic, aborts cleanly as `Skipped` if a client queries the exact target domain mid-scrape, sequentially resolves primary RR types (`A`, `AAAA` if enabled, `NS`) to warm zone delegations and DNSSEC trust chains before running Phase 1 `NSEC` and Phase 2 queries (`workerCount <= 2`), exempts Phase 1 `NSEC` rejection from consecutive failure counts, resets `consecutiveUpstreamFailures` on success, and increases Phase 2 consecutive-failure abort threshold to `4`.
  - Updated `RefreshCachedRecordAsync` to honor `dnssecOk & _options.Dnssec.Enabled`, perform an uncached step-0 `ExecuteModeLookupAsync(..., harvestSupplementary: true)`, and chase returned `CNAME`/`DNAME` targets via `ResolveWithChasingAsync` without incrementing request tickers.
  - Applied `ApplyMinimumRecordTtl(...)` on freshly queried `ResolveAsync` responses (`NetworkQueries > 0`, non-`Bogus`, `RCODE` `0` or `3`) skipping special-use domains.
- `Hosting/DnsCacheScrubberService.cs`:
  - Injected `UpstreamServerHealthManager`; set `MaxConcurrentDomainScrapes = 2`, `MaxConcurrentPriorityRefreshes = 8`, and `50ms` inter-domain scrape pacing.
  - Paused `ConsumeScrapeChannelAsync` briefly when live client traffic is active (`HasActiveClientTraffic`), and re-queued client-preempted scrapes at the tail without advancing `_consecutiveScrapeFailures`.
  - Reordered `ExecuteAsync` scrub ticks so `RefreshExpiringPriorityDomainsAsync` executes *before* `_cache.ScrubExpiredEntries()`.

### WS-4: Cache Promotion, Indefinite Priority Refresh & 300s TTL Floor
- `Caching/DnsRecordCache.cs` & `Caching/IDnsRecordCache.cs`:
  - Enforced `MinRecordTtlSeconds` safely via `floor = Math.Min(_options.Cache.MinRecordTtlSeconds, maxCeiling)` inside `StorePositive`, `StoreNegative`, and `StoreDelegation`.
  - Fixed `RecordDomainRequest` promotion check to `newCount >= Math.Max(1, _options.Cache.PriorityDomainRequestThreshold)`.
  - Added durable priority observed-query registration (`RegisterObservedQueryForDomain` with priority cap `64`, excluding `RRSIG=46`, `OPT=41`, `ANY=255`) invoked across `StorePositive` (Authoritative), `StoreNegative` (`NoData`), `TryGetEntry` (on priority read-expiry), and cache promotion seeding (`SeedObservedQueriesFromCache`).
  - Updated `GetPriorityRefreshTargets` to include `Positive` + `NoData` authoritative entries matching current DNSSEC/IPv6 flags, skip targets already covered by a fresh live `CNAME` entry, and clamp failed pre-expiry retry cooldowns (`Math.Clamp(remainingMs / 3, 2_000L, 15_000L)`).
  - Updated `EvictRecordOverflowBatch` Pass 2 to evict non-priority entries first before touching priority-domain records.
- `Dnssec/DnssecValidator.cs`:
  - Updated `ClampTrustTtlSeconds` to apply `_options.Cache.MinRecordTtlSeconds` (`300u` default) capped by `maxSeconds`.

### WS-5: Documentation & Dual Build Verification
- Synchronized `DOCS.md`, `PROBLEMS-9.md`, and `CHANGES-9.md`.
- Executed clean `--no-incremental` Debug and Release builds (`0` warnings, `0` errors) and verified updated XML docs in `./public/assets/aistudio/InfinityOfficialNetwork.Utilities.DnsServer.xml`.
