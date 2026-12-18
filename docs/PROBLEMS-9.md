# Problems & Root-Cause Analysis Report — Turn 9 (`PROBLEMS-9.md`)

This document details the root causes of (1) startup query timeouts / `SERVFAIL` responses when `PRIORITY_DOMAINS.txt` is large, (2) long-run priority cache record decay despite stable cached domain counts (including `PriorityDomainRequestThreshold = 1` behavior), and (3) enforcing a global minimum 5-minute (`300`s) record TTL across `InfinityOfficialNetwork.Utilities.DnsServer` (.NET 10).

---

## Summary Index

| ID | Category | Severity | Component | Final Status |
|---|---|---|---|---|
| **P9-01** | Scrape Cancellation & Burst Faults Poisoning Shared `_unreachableZoneCache` (30s Client `SERVFAIL`) | Critical | `Resolution/DnsRecursiveResolver.cs` | Resolved & Verified |
| **P9-02** | Scrape RCODE Rejections & Burst Timeouts Penalizing Client Health Backoff / RTT / TCP Queues | Critical | `Resolution/UpstreamServerHealthManager.cs`, `Resolution/UpstreamTransportExecutor.cs` | Resolved & Verified |
| **P9-03** | Cold-Cache Scrape Fan-out, Early-Abort Bug & Lack of Live Client Bypass / Preemption | Critical | `Hosting/DnsCacheScrubberService.cs`, `Resolution/DnsRecursiveResolver.cs`, `Resolution/UpstreamServerHealthManager.cs` | Resolved & Verified |
| **P9-04** | `PriorityDomainRequestThreshold` Off-by-One (`>` vs `>=`) Blocking 1-Query Priority Promotion | High | `Caching/DnsRecordCache.cs`, `Caching/IDnsRecordCache.cs`, `Configuration/DnsCacheOptions.cs` | Resolved & Verified |
| **P9-05** | Priority Domain Record Decay From Non-Durable Observed Tracking, Scrubber Order, Pre-Expiry Cooldown & LRU Eviction | Critical | `Caching/DnsRecordCache.cs`, `Hosting/DnsCacheScrubberService.cs` | Resolved & Verified |
| **P9-06** | Single-Step Non-Chasing Priority Refresh & Live CNAME Coverage Blind Spot | High | `Caching/DnsRecordCache.cs`, `Resolution/DnsRecursiveResolver.cs` | Resolved & Verified |
| **P9-07** | Missing Global 5-Minute (`300`s) Minimum Record TTL Enforcement | Medium | `Configuration/DnsCacheOptions.cs`, `Configuration/DnsServerOptionsValidator.cs`, `Caching/DnsRecordCache.cs`, `Dnssec/DnssecValidator.cs`, `Resolution/DnsRecursiveResolver.cs`, `appsettings.json`, `Program.cs` | Resolved & Verified |

---

## Detailed Defect Analysis & Root Causes

### P9-01: Scrape Failures & Timeouts Poisoning `_unreachableZoneCache` for Live Client Queries
- **Location**: `Resolution/DnsRecursiveResolver.cs` (`ExecuteIterativeLookupAsync`).
- **Root Cause**:
  1. When `PRIORITY_DOMAINS.txt` contains many domains at startup, `LoadAndScrapePriorityDomainsOnStartup()` enqueues all of them immediately. `ConsumeScrapeChannelAsync` dispatched 4 domains × 4 RR workers = 16 parallel lookups against cold delegation caches, all constrained by `ScrapeTimeout` (`8s`) and per-upstream `WaitForScrapePermitAsync` (`120 RPM`).
  2. When a scrape timed out or encountered packet/rate-limit cancellation mid-flight, `ExecuteIterativeLookupAsync` wrote `_unreachableZoneCache[zoneCut] = now + 30_000L` without checking `!cancellationToken.IsCancellationRequested` or isolating scrapes from live client traffic.
  3. Live client queries reading the shared `_unreachableZoneCache` hit poisoned parent zones (such as `.com` or `.net`) and immediately failed with `SERVFAIL` for 30+ seconds until background retries cleared the zone cut ~1–2 minutes after startup.
- **Solution**:
  Isolate `_unreachableZoneCache` reads and writes strictly to `isScrapeRequest == true`, never record entries into `_unreachableZoneCache` when `cancellationToken.IsCancellationRequested`, and still allow successful client lookups to clear stale unreachable entries.

---

### P9-02: Background Scrape Rejections & Timeouts Degrading Client Upstream Health & TCP Queues
- **Location**: `Resolution/UpstreamServerHealthManager.cs`, `Resolution/UpstreamTransportExecutor.cs`.
- **Root Cause**:
  1. `UpstreamTransportExecutor.QueryOneEndpointAsync` unconditionally called `_healthManager.RecordEndpointFailure(ep, reason)` for background scrape queries (`isScrapeRequest == true`). Non-standard or unsupported RR-type rejections (`NSEC`, `ZONEMD`, `HINFO`, `RP` returning `NOTIMP`/`REFUSED`) and `ScrapeTimeout` bursts triggered 15s–10m exponential client backoff (`BackoffUntilTicks`) and `EwmaRttMs` penalties, degrading live client server selection and triggering unnecessary glueless NS loops.
  2. When UDP fallback elapsed on a scrape request, `QuerySingleEndpointTransportAsync` launched pooled TCP using `CancellationToken.None`, leaving timed-out or preempted scrape requests queued in `TcpServerWorker` ahead of real client lookups.
- **Solution**:
  - Updated `RecordEndpointFailure(IPEndPoint, string, bool isScrapeRequest = false)` so scrape faults update cumulative telemetry (`Stats.IncrementFailure()`) without inflicting client exponential backoff (`BackoffUntilTicks`), `ConsecutiveFailures` streaks, or `EwmaRttMs` penalties.
  - Propagated `cancellationToken` (instead of `CancellationToken.None`) onto parallel TCP opens when `isScrapeRequest == true`.

---

### P9-03: Startup Scrape Saturation, Early-Abort Loop & Missing Client Bypass / Preemption
- **Location**: `Hosting/DnsCacheScrubberService.cs`, `Resolution/DnsRecursiveResolver.cs`, `Resolution/UpstreamServerHealthManager.cs`.
- **Root Cause**:
  1. Client `ResolveAsync` did not signal active client query demand to the scrape channel worker (`DnsCacheScrubberService`) or `ScrapeDomainAllTypesAsync`. When a client queried a priority domain prior to its scrape completion, startup scrapes competed for sockets, upstream RPM headroom, and CPU against the live client query.
  2. `ScrapeDomainAllTypesAsync` probed `NSEC` (`47`) first on a cold delegation cache and then fanned out 4 workers across 34 types before delegations and DNSSEC keys were warmed; two `NSEC`/obscure RR failures triggered the `fails >= 2 && succeededTypes == 0` early-abort before `A`/`NS` ever resolved, causing repeated scrape failure/requeue storms.
- **Solution**:
  - Added atomic active-client demand tracking in `UpstreamServerHealthManager` (`EnterClientActivityScope(normalizedDomain)`, `HasActiveClientTraffic`, `IsClientQueryingDomain(normalizedDomain)`).
  - Wrapped `ResolveAsync` in `EnterClientActivityScope(normalized)` so live queries execute immediately without ever waiting on scrape channels or RPM limits.
  - Reduced `MaxConcurrentDomainScrapes` to `2` (50ms pacing), yielded `ConsumeScrapeChannelAsync` cleanly while active client traffic runs, and updated `ScrapeDomainAllTypesAsync` to step aside (`Skipped`) + soft-requeue without failure penalties when a client queries the exact same domain.
  - Restructured `ScrapeDomainAllTypesAsync` to resolve core types (`A`, `AAAA` if IPv6, `NS`) sequentially first to warm delegation/DNSSEC caches, avoid counting `NSEC`/obscure rejections as fatal server failures, and bound Phase 2 concurrency to `2` workers.

---

### P9-04: `PriorityDomainRequestThreshold` Off-by-One (`>` vs `>=`)
- **Location**: `Caching/DnsRecordCache.cs`, `Caching/IDnsRecordCache.cs`, `Configuration/DnsCacheOptions.cs`.
- **Root Cause**:
  `RecordDomainRequest` evaluated `newCount > _options.Cache.PriorityDomainRequestThreshold`. Setting `PriorityDomainRequestThreshold = 1` required 2 requests (`2 > 1`) before promotion occurred, leaving single-queried domains out of `_priorityDomains` while parent `_delegations` kept `ActiveCachedDomains` flat for up to 24 hours as leaf `RecordEntries` expired.
- **Solution**:
  Changed promotion comparison to `newCount >= Math.Max(1, _options.Cache.PriorityDomainRequestThreshold)` so `1` (or `0`) promotes on the first request and `N` promotes on the `N`-th request. Updated interfaces and documentation accordingly.

---

### P9-05: Priority Cache Record Decay on Long Uptime Runs
- **Location**: `Caching/DnsRecordCache.cs`, `Hosting/DnsCacheScrubberService.cs`.
- **Root Cause**:
  1. `DnsCacheScrubberService.ExecuteAsync` called `_cache.ScrubExpiredEntries()` *before* `RefreshExpiringPriorityDomainsAsync()`, deleting expired priority entries before refresh targets were collected.
  2. `_domainObservedQueries` was only populated inside `RecordDomainRequest` (capped at `24` types < `34` `ScrapeTypes`), never by background scrapes, harvested records, negative `NODATA` stores, or cache promotion seeding. Once scraped or `NODATA` entries expired and were swept, `GetPriorityRefreshTargets()` forgot they existed, causing steady decay of `RecordEntries` while `ActiveCachedDomains` stayed anchored by delegations and `A` records.
  3. `GetPriorityRefreshTargets()` enforced `Math.Max(baseCooldownMs, 15_000L)` even when `remainingMs > 0` was under 15s, preventing a failed refresh from retrying before TTL expiration.
  4. `EvictRecordOverflowBatch` Pass 2 evicted priority-domain entries alongside transient one-off entries during cache pressure.
- **Solution**:
  - Recorded every authoritative positive and `NODATA` store belonging to a promoted priority domain (and seeded `_domainObservedQueries` from live `_records` on promotion, raising the priority per-domain cap to `64` and excluding meta `RRSIG=46` / disabled IPv6 `AAAA=28`).
  - Reordered `DnsCacheScrubberService.ExecuteAsync` to run `RefreshExpiringPriorityDomainsAsync()` *before* `ScrubExpiredEntries()`, raised `MaxConcurrentPriorityRefreshes` to `8`, preserved expired authoritative priority query signatures on read eviction, clamped pre-expiry retry cooldowns to `Math.Clamp(remainingMs / 3, 2_000L, 15_000L)`, and prioritized non-priority entries in `EvictRecordOverflowBatch` Pass 2.

---

### P9-06: Non-Chasing Priority Refreshes & Live CNAME Coverage Churn
- **Location**: `Caching/DnsRecordCache.cs`, `Resolution/DnsRecursiveResolver.cs`.
- **Root Cause**:
  1. When a domain resolved via a `CNAME` (`www.example.com` -> `cdn.example.net`), `QType=5` was cached rather than `QType=1`. `GetPriorityRefreshTargets()` treated the client-observed `(domain, QType=1)` tuple as persistently missing and polled every 15s.
  2. `RefreshCachedRecordAsync` hardcoded `dnssecOk` without respecting its argument and invoked single-step `ExecuteModeLookupAsync(..., harvestSupplementary: false)`, omitting `CNAME`/`DNAME` chasing and supplementary target caching.
- **Solution**:
  - Updated `GetPriorityRefreshTargets()` to skip `AdditionalGlue` / mismatched `DO` partitions and check whether a non-CNAME missing record is already covered by a fresh live `CNAME` entry.
  - Updated `RefreshCachedRecordAsync` to honor `dnssecOk & _options.Dnssec.Enabled`, force a fresh upstream step-0 lookup (`harvestSupplementary: true`), and chase returned `CNAME`/`DNAME` targets via `ResolveWithChasingAsync` without incrementing request tickers.

---

### P9-07: Enforce Minimum 5-Minute (`300`s) Record TTL Across All Cache Tiers
- **Location**: `Configuration/DnsCacheOptions.cs`, `Configuration/DnsServerOptionsValidator.cs`, `Caching/DnsRecordCache.cs`, `Dnssec/DnssecValidator.cs`, `Resolution/DnsRecursiveResolver.cs`, `appsettings.json`, `Program.cs`.
- **Root Cause**:
  Short upstream TTLs (`0s..60s`) expired rapidly between scrubber ticks and caused excessive upstream churn rather than honoring a configurable minimum 5-minute TTL floor.
- **Solution**:
  Added `DnsCacheOptions.MinRecordTtlSeconds` (default `300`, validated `<= 2_592_000`), configured `"MinRecordTtlSeconds": 300` in `appsettings.json`, enforced safe `Math.Min(MinRecordTtlSeconds, maxCeiling)` clamping in `StorePositive`, `StoreNegative`, `StoreDelegation`, `DnssecValidator.ClampTrustTtlSeconds`, and freshly resolved non-OPT answers/authorities/additionals returned by `DnsRecursiveResolver.ResolveAsync`.
