# CHANGES-12: Traffic Anomaly Modeling, Strict UDP-First Transport, Sequential Background Resolution & Priority Cache Refresh Fixes

All seven root-cause issues identified in `PROBLEMS-12.md` (`P12-01` through `P12-07`) have been resolved while preserving all user settings in `appsettings.json`, NativeAOT compatibility, and zero-warning XML documentation.

---

## 1. Sequential Single-Server Policy for Background Queries & Unreachable-Zone Coverage (`P12-01`, `P12-02`)
- **Sequential Upstream Execution (`Resolution/UpstreamTransportExecutor.cs`)**:
  - Split upstream round dispatch between `ExecuteSingleRaceRoundAsync` (parallel racing reserved strictly for `UpstreamRequestPriority.LiveClient` uncached queries) and `ExecuteSequentialRoundAsync` (strictly one server at a time for `BackgroundRefresh` and `BackgroundScrape` queries, stopping immediately on the first valid response and capping retry rounds at `Math.Min(maxRetries, 1)`).
  - Short-circuited retry rounds when all candidates explicitly return `REFUSED` or `NOTIMP` (`AllExplicitTerminalRefusal`) and EDNS rejection is not involved.
- **Background Unreachable-Zone Cache & Live Delegation Recovery (`Resolution/DnsRecursiveResolver.cs`, `Caching/IDnsRecordCache.cs`, `Caching/DnsRecordCache.cs`)**:
  - Extended `_unreachableZoneCache` checks and recording across all background priorities (`BackgroundRefresh` and `BackgroundScrape`), preventing periodic cache refreshes from repeatedly hammering dead zones.
  - Added `RemoveDelegation(string zoneCut)` on `IDnsRecordCache`/`DnsRecordCache` so failed `LiveClient` iterative lookups that started from a stale cached delegation evict that delegation and retry once cleanly from `RootHints.GetRootServers`.

## 2. Lightweight Statistical Traffic & Anomaly Modeling (`P12-03`)
- **EWMA Anomaly Protection (`Configuration/DnsTrafficProtectionOptions.cs`, `Configuration/DnsServerOptions.cs`, `Configuration/DnsServerOptionsValidator.cs`, `Resolution/DnsTrafficAnomalyModeler.cs`)**:
  - Added `DnsTrafficProtectionOptions` (`DnsServer:TrafficProtection`) and `DnsTrafficAnomalyModeler` tracking decayed O(1) EWMA rates per client IP (`MalformedEwma`, `QueryEwma`, `ErrorEwma`), per parent zone (64-entry FNV-1a distinct-subdomain churn ring + `FailureOrNxEwma` for water-torture detection), and per failing domain (`ConsecutiveFailures` with exponential cooldown backoff).
  - Silently drops muted client malformed-packet floods inside `DnsServerHost`, returns fast dampened error responses (`REFUSED`/`SERVFAIL`) for abusive bursts and cooled-down failing domains while retaining ~5% recovery sampling, suppresses priority-list promotion on anomaly-flagged zones (`AllowNoPriorityPromotion`), categorizes `DnsTrafficAnomalyModeler` as query-related under `Logging/DnsServerLoggerProvider.cs`, and scrubs idle state cleanly inside `DnsRecursiveResolver.ScrubTransientState()`.

## 3. Remove TCP Dummy Queries, Enforce Strict UDP-First & `inFlight > 1` Keep-Alive (`P12-04`, `P12-05`)
- **Eliminated Dummy Keep-Alive Queries (`Configuration/DnsUpstreamOptions.cs`, `Configuration/DnsServerOptionsValidator.cs`, `Resolution/UpstreamServerHealthManager.cs`, `Transport/TcpServerWorker.cs`, `Program.cs`)**:
  - Removed all `EnableDummyQuery`, `DummyQueryInterval`, `DummyQueryName`, and `DummyQueryType` options, validation checks, health timings (`GetAdaptiveTcpTimings` now returns `(IdleTimeoutMs, KeepAliveIntervalMs)`), worker timers, logs, and startup banner fields.
- **Strict UDP-First Transport (`Resolution/UpstreamTransportExecutor.cs`, `Program.cs`)**:
  - Removed speculative parallel `UdpFallbackDelay` background TCP opens so UDP-enabled queries remain strictly UDP-only unless `TC=1` truncation occurs, UDP fails when TCP fallback is permitted, or an explicit live-client retry escalates to TCP (`UpstreamTransport: Strict-UDP-First+TCP-On-Demand`).
- **Keep-Alive Gated on `inFlight > 1` & Clean Peer Close Handling (`Transport/TcpQueryWorkItem.cs`, `Transport/TcpServerWorker.cs`, `Transport/DnsTcpConnectionPool.cs`)**:
  - Added `CountActiveRealInFlight()` and restricted both RFC 8490 DSO KeepAlive probing and extended idle retention strictly to connections with `CountActiveRealInFlight() > 1`, letting idle or single-query sockets honor remote timeouts and close cleanly.
  - Fixed the inverted `!_inFlight.Values.Any(...)` fault check in `ReadResponseFramesLoopAsync` and tagged graceful peer EOF / idle resets with `TcpWorkerExchangeResult.IsCleanPeerClose = true` so remote peer closes never record upstream failures or `RecordTcpTransportFault`.

## 4. Minimize Exceptions & Diversify Live Uncached Retries (`P12-06`)
- **Exception-Free Timeouts & Cancellation (`Hosting/DnsServerHost.cs`, `Hosting/DnsServerTelemetryService.cs`, `Resolution/UpstreamTransportExecutor.cs`)**:
  - Replaced all `.WaitAsync(...)` drain/shutdown timeouts in `DnsServerHost` with non-throwing `Task.WhenAny` + `UpstreamServerHealthManager.TryDelayAsync`, removed `throw new OperationCanceledException` in `DnsServerTelemetryService`, and eliminated `AwaitTaskWithCancellationAsync` exception paths in `UpstreamTransportExecutor`.
- **Live Uncached Retry Diversity (`Resolution/UpstreamTransportExecutor.cs`, `Resolution/DnsRecursiveResolver.cs`)**:
  - Rotates candidate starting offsets per retry round, switches to plain DNS (`useEdns = false`) after EDNS-related rejections (`FORMERR`/`NOTIMP`/`BADVERS`), escalates to direct pooled TCP on retry rounds after repeated live UDP timeouts/failures (when TCP is available), and retries from root hints on broken cached delegations.

## 5. Eliminate Priority Cache Refresh Starvation & Entry Drain (`P12-07`)
- **Round-Robin Cursor, Exponential Miss Backoff & Core-Type Filtering (`Caching/IDnsRecordCache.cs`, `Caching/DnsRecordCache.cs`, `Hosting/DnsCacheScrubberService.cs`, `Resolution/IDnsRecursiveResolver.cs`, `Resolution/DnsRecursiveResolver.cs`)**:
  - Excluded non-core `BackgroundScrape` NODATA responses (`IsCorePriorityObservedType`) from inflating `_domainObservedQueries` while preserving positive records and core RR types (`A`, `AAAA`, `CNAME`, `NS`, `MX`, `TXT`, `SOA`, `PTR`, `SRV`, `SVCB`, `HTTPS`) and keeping `MinRecordTtlSeconds` (`300`s) intact.
  - Added a persistent round-robin `_priorityRefreshCursor` in `GetPriorityRefreshTargets()` scanning all expiring cached records first and slicing missing targets across the full sorted priority list without alphabetical starvation past index `300`.
  - Updated `RefreshCachedRecordAsync` to return `Task<bool>` and `MarkPriorityRefreshAttempt(..., bool succeeded)` to apply exponential `ConsecutiveMisses` backoff on persistent failures, paired with 250ms catch-up cycle pacing in `DnsCacheScrubberService.RunPriorityRefreshLoopAsync` when hitting `MaxPriorityRefreshTargetsPerCycle`.
