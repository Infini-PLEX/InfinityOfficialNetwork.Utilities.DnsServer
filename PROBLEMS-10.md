# PROBLEMS-10: Scalability, Pacing, Request-Level Throttling, Startup Priority & Configuration Audit

Full architecture and code audit targeting **thousands of priority domains**, **even 60-second background pacing**, **strict per-request upstream throttling**, **immediate live-client priority at startup and runtime**, and **full configuration extraction**.

---

## 1. Scalability Bottlenecks for Thousands of Priority Domains

### P10-01: Catastrophic $O(P \times R)$ Scan in `DnsRecordCache.GetPriorityRefreshTargets()`
- **Location:** `Caching/DnsRecordCache.cs` (`GetPriorityRefreshTargets`, lines 880–907)
- **Root Cause:** For *every* priority domain `p` in `_priorityDomains.Keys`, the method iterates the *entire* `_records` dictionary (`foreach (var kvp in _records)`).
- **Impact:** With $P = 5,000$ priority domains and $R = 200,000\text{–}2,000,000$ cached records, each scrubber tick performs $10^9$ to $10^{10}$ dictionary iterations on the scrubber thread—burning 100% CPU for minutes, stalling periodic refreshes, and starving cache stats/cleanup.
- **Solution:** Maintain a secondary domain-indexed lookup table (`_domainCacheIndex`: normalized `QName` → `ConcurrentDictionary<CacheKey, byte>`) updated atomically on inserts, overwrites, read expirations, NXDOMAIN purges, overflow evictions, and scrubber sweeps so per-domain key lookup is $O(K_d)$ ($K_d \le 64$) instead of $O(|\text{\_records}|)$.

### P10-02: $O(R)$ Full-Dictionary Scans on Hot Client Paths & Promotions
- **Location:** `Caching/DnsRecordCache.cs`:
  - `GetNamespaceRecords()` (lines 723–760) scans all of `_records` on **every single client response** when `MaximizeNamespaceResponses == true`.
  - `SeedObservedQueriesFromCache()` (lines 1101–1112) scans all of `_records` for every promoted priority domain (including all $P$ entries on startup from `PRIORITY_DOMAINS.txt`).
  - `StoreNegative()` (`isNxDomain == true`, lines 461–470) scans all of `_records` to purge superseded positive records for one `QName`.
- **Impact:** At 2M cache entries or 5,000+ startup priority domains, startup seeding alone executes $P \times R$ full scans while every client query pays $O(R)$ latency!
- **Solution:** Replace all three scans with $O(K_d)$ lookups through `_domainCacheIndex`.

### P10-03: Bounded `ScrapeQueueCapacity = 4096` Drops Priority Domains at Startup
- **Location:** `Caching/DnsRecordCache.cs` (lines 41, 59–65, 684–693)
- **Root Cause:** `_scrapeQueue` uses `BoundedChannelOptions(4096)` with `FullMode = BoundedChannelFullMode.DropWrite`.
- **Impact:** When `PRIORITY_DOMAINS.txt` contains 5,000–50,000 domains, every domain past #4,096 is silently dropped at startup (`Log_ScrapeQueueFullDropped`). Later tail-requeues on transient failures also drop whenever the backlog exceeds 4,096.
- **Solution:** Support configurable `Cache:ScrapeQueueCapacity` (default `250000`, `0` = unbounded) and ensure startup + recovery enqueueing never drops priority domains under configured scale.

### P10-04: Synchronous `File.ReadAllLines` & Startup Promotion Loop + Massive Burst Allocation in `RefreshExpiringPriorityDomainsAsync`
- **Location:** `Hosting/DnsCacheScrubberService.cs` (`LoadAndScrapePriorityDomainsOnStartup`, `RefreshExpiringPriorityDomainsAsync`)
- **Impact:**
  1. `LoadAndScrapePriorityDomainsOnStartup()` blocks `ExecuteAsync` synchronously before the scrub loop starts.
  2. When thousands of priority targets approach expiry in a scrubber cycle, `RefreshExpiringPriorityDomainsAsync()` spawns a `List<Task>(targets.Count)` of all `N` tasks upfront (e.g., 20,000 `Task.Run` closures waiting on an 8-slot `SemaphoreSlim`) creating massive GC pressure and long `await Task.WhenAll` pauses where later scrub/deferral phases wait until all 20,000 refreshes complete.

### P10-05: Repeated $O(\text{targets})$ Sorting/Allocation Overhead in Telemetry & Cache Trackers
- **Location:** `Caching/DnsRecordCache.cs` (`ScrubExpiredEntries` lines 809–856, `PruneNonPriorityDomainTrackers`), `Hosting/DnsCacheScrubberService.cs` (`PersistPriorityDomainsToDisk`).
- **Impact:** Periodic full dictionary allocations (e.g., `File.WriteAllLines` sorting $P$ domains every 60s when nothing changed, scanning unbounded non-priority `_domainObservedQueries` unless above threshold).
- **Solution:** Track dirty flag / version counter on `_priorityDomains` so `PersistPriorityDomainsToDisk()` only rewrites disk when the priority set actually changed (or at configured interval), and optimize scrub/prune paths using configured batch parameters.

---

## 2. Bursty Scraping & Priority Refresh Scheduling

### P10-06: Domain Scrapes Drain at Full Speed Until Hitting Per-Minute Cap at `t=0`, Then Stall for 58+ Seconds
- **Location:** `Hosting/DnsCacheScrubberService.cs` (`ConsumeScrapeChannelAsync`, line 295) & `Resolution/UpstreamServerHealthManager.cs` (`WaitForScrapePermitAsync`, lines 553–590)
- **Root Cause:** `ConsumeScrapeChannelAsync` only sleeps 50ms between domains (`~20 domains/s`), and `WaitForScrapePermitAsync` uses a pure sliding-window counter (`Queue<long>`) with **no token pacing**—allowing all `MaxScrapeRequestsPerUpstreamPerMinute` (e.g., 240) packets to fire inside the first 1–2 seconds of the minute, hitting the ceiling, then sleeping up to 60 seconds, creating violent traffic spikes and upstream rate-limit bans.
- **Solution:**
  1. Pace scrape dispatches evenly across the 60-second minute (`Cache:MaxScrapeDomainsPerMinute` / calculated smooth dispatch interval with jitter) so large priority domain backlogs trickle smoothly across all 60 seconds instead of bursting at `t=0`.
  2. Replace burst-window RPM checks with a smooth **token-bucket / minimum-interval pacer + sliding cap** per upstream endpoint spread evenly across 60 seconds.

### P10-07: Priority Refreshes Fire Simultaneously at Scrub Tick Boundaries Instead of Spreading Across the Minute
- **Location:** `Hosting/DnsCacheScrubberService.cs` (`RefreshExpiringPriorityDomainsAsync`, lines 477–503) & `Caching/DnsRecordCache.cs` (`GetPriorityRefreshTargets`)
- **Root Cause:** All due records found at a scrub tick execute immediately at `MaxConcurrentPriorityRefreshes = 8` back-to-back without per-minute spreading, plus startup pre-warmed records all share nearly identical TTL expiry timestamps (~300s / ~1h later), causing synchronized **thundering-herd refresh storms** on every TTL boundary.
- **Solution:**
  1. Order priority refresh targets by urgency (`RemainingMs` ascending — expired and closest-to-expiry first) and bound per-cycle / per-minute dispatch via configurable refresh budget (`Cache:MaxPriorityRefreshesPerMinute`, `Cache:MaxPriorityRefreshTargetsPerCycle`) spaced evenly across the 60-second minute!
  2. Apply optional small negative-only jitter (or early-refresh spread within the safe remaining TTL window before expiration, e.g., `Cache:RefreshJitterMaxPercent` / early stagger) so domains promoted/scraped together at startup naturally de-synchronize over time without ever letting TTLs expire!

---

## 3. Request-Level Upstream Throttle Policy & Rate-Limit Accuracy Gaps

### P10-08: Rate Limiting Is Applied Once Per Candidate Attempt Instead of Per Individual Network Request
- **Location:** `Resolution/UpstreamTransportExecutor.cs` (`QueryOneEndpointAsync`, lines 311–318, and `QuerySingleEndpointTransportAsync` / `QueryEndpointUdpAsync` / `DnsTcpConnectionPool.QueryEndPointAsync`)
- **Root Cause:**
  1. `_healthManager.WaitForScrapePermitAsync` is invoked only **once** at the top of `QueryOneEndpointAsync`.
  2. Inside `QuerySingleEndpointTransportAsync`, that single call can fire:
     - UDP EDNS0 packet (#1)
     - UDP plain fallback packet (#2)
     - TCP parallel fallback EDNS0 packet (#3)
     - TCP plain fallback packet (#4)
     - TCP broken-socket reconnect retry (#5)
     That is up to **5 upstream network requests** consuming only **1 permit**!
  3. Worse: Background **priority refreshes** (`isScrapeRequest: false`), **glueless NS resolutions** during scrapes (`ResolveZoneEndPointsAsync` passes `isScrapeRequest` default!), and **DNSSEC chain fetches** (`FetchDnssecChainRecordAsync` sets `isScrapeRequest: false`) **completely bypass** all per-upstream RPM limits!
  4. Multiple multi-hop referrals during one domain lookup send requests to root/TLD/auth servers without request-level accounting or unified server protection.
- **Solution:**
  - Move upstream throttle enforcement down to the **exact wire-dispatch boundary** (`TryAcquireUpstreamRequestSlotAsync` / `ExecuteUdpWireRequest` + pooled TCP dispatch hook in `UpstreamTransportExecutor` & `DnsTcpConnectionPool`), gated via `UpstreamRequestPriority` (`LiveClient` vs `BackgroundRefresh` vs `BackgroundScrape`).
  - **Every single outgoing network packet/exchange** (UDP attempt, UDP EDNS fallback, TCP attempt, TCP EDNS fallback, TCP reconnect retry) consumes an explicit per-request permit against that upstream server's policy!

### P10-09: No Per-Upstream Request-Level Throttle Policy, In-Flight Concurrency Cap, or Adaptive Health Throttling
- **Location:** `Resolution/UpstreamServerHealthManager.cs`
- **Root Cause:** Aside from the scrape-only sliding window, there is no unified per-upstream-server request throttle protecting an upstream IP from excessive concurrent in-flight requests (`MaxConcurrentRequestsPerUpstream`) or sustained burst QPS, nor dynamic throttling when an upstream begins emitting `SERVFAIL`, `REFUSED`, timeouts, elevated RTT, or TCP resets.
- **Solution:** Implement a multi-tier **Per-Upstream Request Throttle & Adaptive Policy** (`Upstream:Throttle` config section) in `UpstreamServerHealthManager`:
  - **Per-server token bucket + sliding 60s window** for background traffic (`MaxBackgroundRequestsPerUpstreamPerMinute`, unified across scrapes + refreshes + DNSSEC/NS sub-queries triggered by background work, spread smoothly across 60s) PLUS **explicit per-request scrape limit** (`Cache:MaxScrapeRequestsPerUpstreamPerMinute` enforced smoothly *per wire request*).
  - **Optional global per-upstream ceiling & in-flight concurrency gate** (`MaxRequestsPerUpstreamPerMinute`, `MaxConcurrentRequestsPerUpstream`) with **live-priority reservation**: live client queries use dedicated fast-lane concurrency/permits (`LiveClientReservedConcurrency` / bypass background pacing) so background requests NEVER delay or consume live client capacity!
  - **Adaptive Dynamic Throttle Factor**: When an upstream fails (`SERVFAIL`, `REFUSED`, timeout, drop, or RTT above threshold), automatically tighten its effective background request rate/spacing multiplier (`0.25x..1.0x`) and gradually recover (`+0.1x` per healthy streak) on successes—proactively backing off overloaded nameservers before they drop or blacklist the server IP.

### P10-10: Glueless NS Resolution Drops Background Context Flag
- **Location:** `Resolution/DnsRecursiveResolver.cs` (`ResolveZoneEndPointsAsync`, lines 2800–2953; callers at 2061, 2096)
- **Root Cause:** `ResolveZoneEndPointsAsync` and its recursive `ResolveWithChasingAsync` call do not propagate whether the lookup originated from a background scrape/refresh (`RequestPriority`), causing sub-queries for glueless NS hostnames triggered by background scrapes/refreshes to masquerade as foreground traffic (missing scrape throttles and poisoning live client server backoffs!).
- **Solution:** Propagate explicit `UpstreamRequestPriority` (via `AsyncLocal` execution context or explicit parameter through `DnsRecursiveResolver` → `UpstreamTransportExecutor` → `DnsTcpConnectionPool`) so *every* sub-request triggered by a scrape/refresh (CNAME chase, glueless NS resolution, DNSSEC DS/DNSKEY chain fetch, EDNS fallback, TCP reconnect) inherits `BackgroundScrape` / `BackgroundRefresh` priority accurately at the request level!

---

## 4. Startup Stalls & Live Client Priority Gaps

### P10-11: Live Client Queries Contend With Thousands of Startup Background Scrapes & Refreshes
- **Location:** `Hosting/DnsCacheScrubberService.cs`, `Resolution/DnsRecursiveResolver.cs`, `Resolution/UpstreamServerHealthManager.cs`
- **Root Cause:**
  1. `LoadAndScrapePriorityDomainsOnStartup` immediately dumps thousands of domains into `_scrapeQueue` at `t=0`, and `ConsumeScrapeChannelAsync` immediately begins firing requests before any startup quiet delay.
  2. `ConsumeScrapeChannelAsync` only checks `HasActiveClientTraffic` (exact instant overlap) with a capped `3s` wait (`yieldStep < 30`), then proceeds to launch scrapes even while client traffic is still arriving between packets!
  3. Priority refreshes (`RefreshExpiringPriorityDomainsAsync`) do **not** yield or pause when live client queries arrive, competing on both thread-pool workers, DNSSEC locks, and upstream sockets!
  4. Startup client queries arriving while root/TLD/NS caches are cold compete with background scrapes consuming shared `TcpServerWorker` channels and UDP sockets.
- **Solution:**
  1. Track both `_activeClientQueries` count AND monotonic `_lastClientActivityTicks` (`Upstream:Throttle:ClientTrafficQuietWindow` / `Cache:StartupScrapeInitialDelay`).
  2. Add `Cache:StartupScrapeInitialDelay` (default e.g. `2s`) and live-client quiet-window pausing for **both** background domain scrapes AND background priority refreshes so client queries at startup or any moment get 100% uncontended CPU/network resources and return immediately!
  3. Cancel/yield in-flight background scrape wait loops immediately when `_healthManager.HasActiveClientTraffic || _healthManager.IsClientTrafficRecentlyActive()` triggers.
  4. Give `LiveClient` requests strict preemption / head-of-line priority in `TcpServerWorker` (`Upstream:Throttle:PrioritizeLiveRequestsInTcpPool`) or priority queue ordering inside `TcpServerWorker` so even if a pooled TCP connection has queued background requests, live client queries jump directly to the front!

### P10-12: Startup Domain Ordering & Missing Prioritization in Priority Scrape Queue
- **Location:** `Hosting/DnsCacheScrubberService.cs` (`LoadAndScrapePriorityDomainsOnStartup`)
- **Root Cause:** Loading thousands of domains synchronously in alphabetical order blocks `DnsCacheScrubberService.ExecuteAsync` startup until file parsing and seeding finish, and enqueues strictly synchronously on the startup path.
- **Solution:** Perform async line-by-line buffered startup loading (`StreamReader.ReadLineAsync` with periodic yields) in the background after startup settle, skipping any domains whose records were already requested/cached by live clients.

---

## 5. Configurable Constants Hardcoded as `const` / Literals

### P10-13: Hardcoded Operational Tuning Constants Across Multiple Subsystems
The following non-RFC/non-wire/non-OS-ABI constants were hardcoded across the codebase and must be extracted cleanly into `Dns*Options` + `DnsServerOptionsValidator` + `appsettings.json` (preserving all existing user settings intact):

| Subsystem | Current Constant / Literal | Location | Target Config Path |
|---|---|---|---|
| Cache | `ScrapeQueueCapacity = 4096` | `Caching/DnsRecordCache.cs:41` | `DnsServer:Cache:ScrapeQueueCapacity` |
| Cache | `MaxObservedQueryTypesPerDomain = 24` | `Caching/DnsRecordCache.cs:37` | `DnsServer:Cache:MaxObservedQueryTypesPerDomain` |
| Cache | `MaxObservedQueryTypesForPriorityDomain = 64` | `Caching/DnsRecordCache.cs:38` | `DnsServer:Cache:MaxObservedQueryTypesForPriorityDomain` |
| Cache | `LruEvictionBatchSize = 1000` | `Caching/DnsRecordCache.cs:39` | `DnsServer:Cache:LruEvictionBatchSize` |
| Cache | `DomainTrackerPruneBatchSize = 2000` | `Caching/DnsRecordCache.cs:40` | `DnsServer:Cache:DomainTrackerPruneBatchSize` |
| Cache | `ScrapeDedupWindowMs = 60_000L` | `Caching/DnsRecordCache.cs:42` | `DnsServer:Cache:ScrapeDedupWindow` |
| Cache | `ObservedQueryStaleMs = 1_800_000L` | `Caching/DnsRecordCache.cs:43` | `DnsServer:Cache:ObservedQueryStaleDuration` |
| Cache | Hardcoded `50_000` min tracked domains | `Caching/DnsRecordCache.cs:71` | `DnsServer:Cache:MinTrackedDomainsCapacity` |
| Cache | Hardcoded `1000` observed prune threshold | `Caching/DnsRecordCache.cs:828` | `DnsServer:Cache:ObservedQueryPruneThreshold` |
| Cache | Hardcoded `300_000` refresh history retention | `Caching/DnsRecordCache.cs:811` | `DnsServer:Cache:PriorityRefreshHistoryRetention` |
| Cache | Hardcoded `10_000` missing refresh cooldown | `Caching/DnsRecordCache.cs:994` | `DnsServer:Cache:PriorityRefreshMissingCooldown` |
| Cache / Scrubber | `MaxConcurrentPriorityRefreshes = 8` | `Hosting/DnsCacheScrubberService.cs:42` | `DnsServer:Cache:MaxConcurrentPriorityRefreshes` |
| Cache / Scrubber | `MaxConcurrentDomainScrapes = 2` | `Hosting/DnsCacheScrubberService.cs:43` | `DnsServer:Cache:MaxConcurrentDomainScrapes` |
| Cache / Scrubber | `PriorityDomainsPersistIntervalMs = 60_000L` | `Hosting/DnsCacheScrubberService.cs:44` | `DnsServer:Cache:PriorityDomainsPersistInterval` |
| Cache / Scrubber | `PriorityDomainsFileName = "PRIORITY_DOMAINS.txt"` | `Hosting/DnsCacheScrubberService.cs:45` | `DnsServer:Cache:PriorityDomainsFilePath` |
| Resolution | `MaxCnameDepth = 16` | `Resolution/DnsRecursiveResolver.cs:44` | `DnsServer:Resolution:MaxCnameDepth` |
| Resolution | `MaxDelegationHops = 24` | `Resolution/DnsRecursiveResolver.cs:45` | `DnsServer:Resolution:MaxDelegationHops` |
| Resolution | `MaxNsResolutionDepth = 6` | `Resolution/DnsRecursiveResolver.cs:46` | `DnsServer:Resolution:MaxNsResolutionDepth` |
| Resolution | Hardcoded `30_000L` / `10_000` unreachable zone TTL/cap | `Resolution/DnsRecursiveResolver.cs:2134–2141` | `DnsServer:Resolution:UnreachableZoneCacheTtl`, `MaxUnreachableZoneCacheEntries` |
| Resolution | Hardcoded `workerCount = 2`, consecutive failure limits | `Resolution/DnsRecursiveResolver.cs:756,889,951` | `DnsServer:Cache:MaxScrapeTypeWorkersPerDomain`, `MaxPrimaryScrapeTypeFailures`, `MaxSecondaryScrapeTypeFailures` |
| DNSSEC | `MaxNsec3Iterations = 150` | `Dnssec/DnssecValidator.cs:33` | `DnsServer:Dnssec:MaxNsec3Iterations` |
| DNSSEC | `MaxZoneTrustCacheEntries = 20_000` | `Dnssec/DnssecValidator.cs:34` | `DnsServer:Dnssec:MaxZoneTrustCacheEntries` |
| DNSSEC | Hardcoded `TimeSpan.FromSeconds(15)` chain fetch timeout | `Dnssec/DnssecValidator.cs:952,1132` | `DnsServer:Dnssec:ChainFetchTimeout` |
| Upstream / KeepAlive | `DsoUnsupportedCacheTtlMs = 30 * 60_000L` | `Transport/DnsTcpConnectionPool.cs:34` | `DnsServer:Upstream:KeepAlive:DsoUnsupportedCacheTtl` |
| Logging / Telemetry | `TopUpstreamServersLimit = 50` | `Hosting/DnsServerTelemetryService.cs:32` | `DnsServer:Logging:TopUpstreamServersLimit` |
| Logging | `ChannelCapacity = 10_000` | `Logging/DnsServerLoggerProvider.cs:39` | `DnsServer:Logging:LogChannelCapacity` |

*(True protocol/OS/format constants—`MaxRRsPerMessage = 2048` packet DoS bound, `Base32HexAlphabet`, `sioUdpConnReset`, Windows console handle IDs, ANSI escape strings, `BuildModeName`, `.in-addr.arpa`/`.ip6.arpa`, and numeric overflow sentinels—remain `const` where semantically invariant; note `Protocol:MaxRRsPerMessage` can stay a protocol invariant or also be noted clearly.)*

---

## 6. Post-Implementation Self-Review Findings (Updated After Review Pass)

1. **`R10-01` (`Hosting/DnsCacheScrubberService.cs`): Domain Normalization API & Startup Persistence Version Race**
   - **Finding:** `LoadAndScrapePriorityDomainsOnStartupAsync` called nonexistent `DnsNameUtil.NormalizeDomain` (instead of `DnsNameUtil.NormalizeFqdn`) and updated `_lastPersistedPriorityVersion` across threads without atomic synchronization against the periodic persist loop.
   - **Fix:** Switched to `DnsNameUtil.NormalizeFqdn(trimmed)` and replaced bare reads/writes on `_lastPersistedPriorityVersion` with `Interlocked.CompareExchange`, `Volatile.Read`, and `Volatile.Write`.
2. **`R10-02` (`Caching/DnsRecordCache.cs`): NXDOMAIN Priority Cohort Refresh Jitter Missing**
   - **Finding:** `GetPriorityRefreshTargets` applied `PriorityRefreshJitterMaxPercent` to cached positive/NODATA and CNAME entries, but omitted the jitter arguments on the NXDOMAIN check (`ComputePriorityRefreshRemainingThresholdMs`), leaving large negative priority cohorts synchronized.
   - **Fix:** Passed `jitterMaxPercent`, `cacheKey`, and `nxEntry.ExpiresAtTicks` into `ComputePriorityRefreshRemainingThresholdMs` for NXDOMAIN targets.
3. **`R10-03` (`Transport/TcpServerWorker.cs`): Completed Wakeup Task Redundant Poll**
   - **Finding:** When a new item woke `_wakeupChannel` during an active keep-alive probe and was drained in the batch loop, the already-completed `pendingReadTask` remained non-null into the next wait block, causing one unnecessary wakeup loop spin.
   - **Fix:** Harvested and cleared any `pendingReadTask is { IsCompleted: true }` cleanly prior to acquiring `_lifecycleLock`.
4. **`R10-04` (`const` & Priority Propagation Verification Across Solution)**
   - **Verification:** Ran `grep -rnE '\bconst\b'` across all `.cs` files confirming all operational/tuning constants were promoted to validated `Dns*Options` (leaving only RFC wire/protocol/numeric/OS-ABI/ANSI invariants). Verified `UpstreamRequestContext.BeginScope` propagation across `ResolveAsync`, `RefreshCachedRecordAsync`, `ScrapeDomainAllTypesAsync`, `SingleFlightKey`, `FetchDnssecChainRecordAsync`, and `ResolveZoneEndPointsAsync`, plus RAII permit cleanup on all UDP/TCP exit paths.

