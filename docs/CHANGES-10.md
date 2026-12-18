# CHANGES-10: High-Scale Priority Domain Optimization, 60-Second Pacing, Request-Level Throttling & Live Query Preemption

All root causes identified in `PROBLEMS-10.md` (`P10-01` through `P10-13` and review items `R10-01` through `R10-04`) have been resolved without disturbing any pre-existing user values in `appsettings.json`.

---

## 1. $O(1)$ Per-Domain Cache Indexing & Thousands-Scale Optimizations (`P10-01`..`P10-05`, `P10-12`, `R10-02`)
- **Added Per-Domain Secondary Key Index (`Caching/DnsRecordCache.cs`)**:
  - Replaced full `_records` dictionary scans in `GetPriorityRefreshTargets()`, `GetNamespaceRecords()`, `StoreNegative()` (NXDOMAIN positive purge), and `SeedObservedQueriesFromCache()` with thread-safe `O(K_d)` lookups via `_domainCacheIndex` (`DomainKeyBucket` synchronized with `SetRecord`, `TryRemoveRecord`, and `SnapshotKeysForDomain`), eliminating catastrophic $O(P \times R)$ scrubber CPU stalls and hot-path $O(R)$ latency.
- **High-Capacity Configurable Scrape Channel (`Caching/DnsRecordCache.cs`)**:
  - Replaced hardcoded `4096` scrape queue capacity with `Cache.ScrapeQueueCapacity` (default `250000`, `0` = unbounded) so thousands of priority domains never drop at startup or during transient failure requeues.
- **Urgency Ordering & Target Bounding (`Caching/DnsRecordCache.cs`)**:
  - Updated `GetPriorityRefreshTargets()` to sort cached expiring/expired targets by earliest `RemainingMs` first ahead of missing/backfill entries and bound per-cycle selections via `Cache.MaxPriorityRefreshTargetsPerCycle` (default `300`, `0` = unlimited) so live priority TTLs never lapse behind massive backfills.
- **Non-Blocking Async Startup Loader & Dirty-Checked Persistence (`Hosting/DnsCacheScrubberService.cs`, `Caching/IDnsRecordCache.cs`)**:
  - Moved `LoadAndScrapePriorityDomainsOnStartupAsync()` into an asynchronous background task (`StreamReader.ReadLineAsync` with periodic `await Task.Yield()` every 512 lines/enqueues), unblocking `ExecuteAsync` and incoming queries immediately at `t=0`.
  - Added `IDnsRecordCache.PriorityDomainsVersion` and thread-safe dirty-checking (`Interlocked`/`Volatile`) in `PersistPriorityDomainsToDisk()` so `PRIORITY_DOMAINS.txt` is only serialized and atomically rewritten when promotions change.
  - Replaced upfront `targets.Count` `Task` allocation in `RefreshExpiringPriorityDomainsAsync()` with a fixed-size worker pool (`Cache.MaxConcurrentPriorityRefreshes`).

## 2. Smooth 60-Second Spreading Across All Scraping & Refresh Requests (`P10-06`, `P10-07`, `R10-02`)
- **Priority Domain Scraping (`Hosting/DnsCacheScrubberService.cs`)**:
  - Enforced `Cache.MaxScrapeDomainsPerMinute` (default `120`) evenly across the 60-second minute (`60000ms / RPM`) without burst catch-up after idle pauses.
- **Proactive Priority Pre-Expiry Refreshes (`Hosting/DnsCacheScrubberService.cs` & `Caching/DnsRecordCache.cs`)**:
  - Decoupled `RunPriorityRefreshLoopAsync()` onto its own independent `PeriodicTimer` task separate from fast scrubbing/persistence and cache stats emission.
  - Spaced priority refresh dispatches evenly across the full minute via `Cache.MaxPriorityRefreshesPerMinute` (default `360`) guarded by a lightweight sequential pacing gate so workers overlap concurrency cleanly without dumping at tick boundaries.
  - Added deterministic early-only jitter (`Cache.PriorityRefreshJitterMaxPercent`, default `10%`) to `ComputePriorityRefreshRemainingThresholdMs()` across positive, CNAME, and NXDOMAIN priority targets, smoothly de-synchronizing large startup TTL cohorts without ever allowing records to expire past TTL.

## 3. Request-Level Upstream Throttle Policy & Context Propagation (`P10-08`..`P10-10`, `R10-04`)
- **Explicit Priority Context Tiering (`Models/UpstreamRequestPriority.cs`)**:
  - Introduced `UpstreamRequestPriority` (`LiveClient = 0`, `BackgroundRefresh = 1`, `BackgroundScrape = 2`) backed by `AsyncLocal` `UpstreamRequestContext.BeginScope(...)` pushed at `ResolveAsync`, `RefreshCachedRecordAsync`, `ScrapeDomainAllTypesAsync`, and preserved across `SingleFlightKey`, DNSSEC chain fetches (`FetchDnssecChainRecordAsync`), CNAME/DNAME chases, and glueless NS resolution (`ResolveZoneEndPointsAsync`).
- **True Wire-Request Level Accounting (`Resolution/UpstreamServerHealthManager.cs`, `Resolution/UpstreamTransportExecutor.cs`, `Transport/DnsTcpConnectionPool.cs`, `Transport/IDnsTcpConnectionPool.cs`)**:
  - Moved throttle acquisition down to the **wire send boundary**: `UpstreamTransportExecutor.QueryEndpointUdpAsync` acquires a fresh `UpstreamRequestPermit` before every UDP packet transmission (including EDNS fallback), and `DnsTcpConnectionPool.SendViaWorkerWithRetryAsync` acquires a fresh `UpstreamRequestPermit` before every TCP attempt (initial, EDNS fallback, or reconnect retry).
  - Updated exchange deadline initialization (`deadlineTicks` / `exchangeDeadlineTicks`) to start *after* permit acquisition so rate-limit pacing waits never prematurely expire network timeouts.
  - Added multi-tier `DnsUpstreamThrottleOptions` enforcement per upstream endpoint:
    - `MaxRequestsPerUpstreamPerMinute` (optional global ceiling, `0` disabled)
    - `MaxBackgroundRequestsPerUpstreamPerMinute` (unified across scrapes + refreshes + background sub-queries, `360` default)
    - `Cache.MaxScrapeRequestsPerUpstreamPerMinute` (`240` default, per outgoing scrape wire request)
    - `SpreadBackgroundRequestsOverMinute` (smooth leaky-bucket per-endpoint spacing)
    - `MaxConcurrentRequestsPerUpstream` (`16` default) with `LiveClientReservedConcurrency` (`4` default) strictly reserving live client capacity
    - Adaptive dynamic background rate attenuation (`AdaptiveThrottleEnabled`, `AdaptiveThrottleMinMultiplier`, `AdaptiveThrottleDecayFactor`, `AdaptiveThrottleRecoveryStep`, `AdaptiveHighLatencyThresholdMs`) decaying smoothly on failures/high RTT and recovering on healthy low-latency responses.
  - Isolated both `BackgroundRefresh` and `BackgroundScrape` failures from poisoning live-client exponential health backoff and EWMA RTT scores.

## 4. Startup Uncontended Live Priority & TCP Pool Preemption (`P10-11`, `R10-03`)
- **Startup & Quiet-Window Yielding (`Resolution/UpstreamServerHealthManager.cs`, `Hosting/DnsCacheScrubberService.cs`, `Resolution/DnsRecursiveResolver.cs`)**:
  - Added monotonic `_lastClientActivityTicks` + `IsClientTrafficRecentlyActive()` governed by `Upstream.Throttle.ClientTrafficQuietWindow` (`500ms` default) and `Cache.StartupScrapeInitialDelay` (`2s` default).
  - Delayed background scrape startup by `StartupScrapeInitialDelay`, yielded scrape/refresh dispatchers and inner scrape probes whenever live client queries are active or within quiet windows, and bounded background permit quiet-window yielding (`BackgroundRefresh`: `100–500ms`, `BackgroundScrape`: `500–2000ms`) so sustained traffic neither stalls live queries nor starves expiring TTLs.
  - Passed caller `cancellationToken` (rather than `CancellationToken.None`) to parallel TCP fallback for background priority tiers while retaining background warm-up for live client queries.
- **Live-Priority TCP Queue Preemption (`Transport/TcpServerWorker.cs`, `Transport/TcpQueryWorkItem.cs`)**:
  - Replaced the single FIFO `Channel<TcpQueryWorkItem>` in `TcpServerWorker` with priority-preempting `_liveQueue` and `_bgQueue` driven by a bounded-1 `_wakeupChannel` under `_lifecycleLock` (enabled via `Upstream.Throttle.PrioritizeLiveRequestsInTcpPool`), ensuring live client TCP requests jump ahead of any queued background scrapes/refreshes.

## 5. Configurable Extraction of Hardcoded `const` & Tuning Literals (`P10-13`, `R10-04`)
Moved all operational tuning constants and literals into strongly typed validated options (`Configuration/DnsCacheOptions.cs`, `Configuration/DnsUpstreamOptions.cs`, `Configuration/DnsResolutionOptions.cs`, `Configuration/DnssecOptions.cs`, `Configuration/DnsLoggingOptions.cs`, `Configuration/DnsServerOptionsValidator.cs`) and appended their defaults cleanly to `appsettings.json` without modifying any pre-existing user values:
- **`DnsServer:Resolution`**: `MaxCnameDepth`, `MaxDelegationHops`, `MaxNsResolutionDepth`, `UnreachableZoneCacheTtl`, `MaxUnreachableZoneCacheEntries`.
- **`DnsServer:Upstream:Throttle`**: all 12 request-level throttling, spreading, adaptive decay/recovery, concurrency reservation, quiet-window, and TCP preemption settings.
- **`DnsServer:Upstream:KeepAlive`**: `DsoUnsupportedCacheTtl`.
- **`DnsServer:Dnssec`**: `MaxNsec3Iterations`, `MaxZoneTrustCacheEntries`, `ChainFetchTimeout`.
- **`DnsServer:Cache`**: `ScrapeQueueCapacity`, `StartupScrapeInitialDelay`, `MaxScrapeDomainsPerMinute`, `MaxConcurrentDomainScrapes`, `MaxScrapeTypeWorkersPerDomain`, `MaxPrimaryScrapeTypeFailures`, `MaxSecondaryScrapeTypeFailures`, `ScrapeDedupWindow`, `MaxConcurrentPriorityRefreshes`, `MaxPriorityRefreshesPerMinute`, `MaxPriorityRefreshTargetsPerCycle`, `PriorityRefreshJitterMaxPercent`, `PriorityRefreshMissingCooldown`, `PriorityRefreshHistoryRetention`, `PriorityDomainsPersistInterval`, `PriorityDomainsFilePath`, `MaxObservedQueryTypesPerDomain`, `MaxObservedQueryTypesForPriorityDomain`, `LruEvictionBatchSize`, `DomainTrackerPruneBatchSize`, `MinTrackedDomainsCapacity`, `ObservedQueryPruneThreshold`, `ObservedQueryStaleDuration`.
- **`DnsServer:Logging`**: `TopUpstreamServersLimit`, `LogChannelCapacity` (wired through `Logging/DnsServerLoggerProvider.cs` and `Program.cs`).
