# Turn 12 Root-Cause Problem Analysis (`PROBLEMS-12`)

## Runtime Telemetry Evidence

From the multi-day runtime log screenshot:
- **Cache Stats**: `CachedDomains=12685..12698`, `CacheEntries=36522..36572 (Records=31123..31162, NxDomains=150..171, Delegations=5249..5262)`, `PriorityDomains=15708..15710`, `TrackedDomainRequests=92580..92622`.
  - Despite `PriorityDomainThreshold = 1` and `MinRecordTtlSeconds = 300`, entries climb to ~100k during startup scraping and then steadily drain down to ~36.5k.
- **Upstream Stats (`4060 servers`)**:
  - `49.45.43.43:53=1682/221703 (0.8%) [fail=220021]`
  - `49.45.43.42:53=1175/210362 (0.6%) [fail=209187]`
  - `205.251.193.165:53=2817/148505 (1.9%) [fail=145688]`
  - `205.251.198.171:53=2243/148008 (1.5%) [fail=145765]`
  - `198.51.45.8:53=1447/147128 (1.0%) [fail=145681]`
  - `198.51.44.8:53=1348/146999 (0.9%) [fail=145651]`
  - `198.51.44.72:53=1119/146783 (0.8%) [fail=145664]`
  - `205.251.197.3:53=188/145839 (0.1%) [fail=145651]`
  - `205.251.194.8:53=155/145820 (0.1%) [fail=145665]`

---

## Identified Problems

### `P12-01` — Unbounded Multi-Server Fan-Out Across `MaxRetries + 1` Rounds for Non-Live Queries
- **Files**: `Resolution/UpstreamTransportExecutor.cs` (`ExecuteRaceWithRetriesAsync`, `ExecuteSingleRaceRoundAsync`)
- **Cause**:
  1. Every query—including `BackgroundRefresh` and `BackgroundScrape`—called `ExecuteRaceWithRetriesAsync`, which looped `attempt = 0..MaxRetries` (11 total rounds with `MaxRetries = 10`).
  2. Each round called `ExecuteSingleRaceRoundAsync`, launching concurrent requests to **every** candidate nameserver simultaneously.
  3. On an 8-NS zone with an unreachable delegation or terminal `REFUSED`/`NOTIMP`/`SERVFAIL`, a single background refresh or priority scrape fired up to **88 upstream failures** (`8 NS × 11 rounds`), explaining why dead/unhealthy pairs (`49.45.43.42/43:53` and 8 AWS/NS1 servers) accumulated ~145k–220k failures.
- **Solution**:
  - Enforce **strict single-server sequential querying** whenever `priority != UpstreamRequestPriority.LiveClient` (query one server at a time, moving to the next server only on failure, and capping non-live retry rounds).
  - Reserve parallel multi-server racing exclusively for `LiveClient` requests.

### `P12-02` — Unreachable-Zone Cache Ignored on `BackgroundRefresh` & Terminal Responses Retried
- **Files**: `Resolution/DnsRecursiveResolver.cs` (`ResolveIterativeCoreAsync`, `QueryZoneCandidatesAsync`, `ExecuteIterativeLookupAsync`)
- **Cause**:
  1. `_unreachableZoneCache` short-circuited `BackgroundScrape` (`isScrapeRequest`) but skipped `BackgroundRefresh`, allowing periodic cache refreshes to hammer dead zones (`220k` failures).
  2. Terminal explicit responses (`REFUSED`, `NOTIMP`, `FORMERR`) from all candidates caused full retry-round repetition, and stale cached delegations were never invalidated when an entire zone's NS set became unreachable for a `LiveClient` query.
- **Solution**:
  - Apply `_unreachableZoneCache` to all background priorities (`BackgroundRefresh` and `BackgroundScrape`).
  - Short-circuit retry loops on unanimous explicit terminal rejection (`REFUSED`/`NOTIMP`), and if a `LiveClient` lookup fails after starting at a cached delegation (`zoneCut != "."`), evict the stale delegation from `IDnsRecordCache` and re-resolve once from Root Hints before failing.

### `P12-03` — Missing Lightweight Statistical Request Modeling & Anomaly/Spam Dampening
- **Files**: `Hosting/DnsServerHost.cs` (`ProcessQueryPacketAsync`), `Resolution/DnsRecursiveResolver.cs`, `Configuration/DnsTrafficProtectionOptions.cs` (new), `Resolution/DnsTrafficAnomalyModeler.cs` (new)
- **Cause**:
  1. High `TrackedDomainRequests = 92,622` and `PriorityDomains = 15,710` indicate unmitigated query variety, water-torture random-subdomain storms, malformed packet bursts, and repeat failing lookups reaching full recursive resolution and priority promotion without statistical filtering.
- **Solution**:
  - Add `DnsTrafficAnomalyModeler` using lock-free/bounded O(1) EWMA statistics (zero allocation on healthy fast-path):
    - Track per-client EWMA rate, malformed rate, and upstream/error rate.
    - Track per-parent-zone unique-subdomain EWMA and failure/NXDOMAIN ratio to detect DNS water-torture / random-subdomain floods.
    - Track per-domain consecutive failure streaks with exponential dampening cooldowns.
    - Prevent suspected anomaly/water-torture domains from promoting into `_priorityDomains` and dampen abusive floods with `REFUSED`/`SERVFAIL`/`FORMERR` without spamming logs or wasting upstream sockets.

### `P12-04` — TCP Dummy Keep-Alive Queries & Speculative Parallel TCP While UDP Enabled
- **Files**: `Configuration/DnsUpstreamOptions.cs`, `Configuration/DnsServerOptionsValidator.cs`, `Resolution/UpstreamServerHealthManager.cs`, `Resolution/UpstreamTransportExecutor.cs`, `Transport/TcpServerWorker.cs`, `Program.cs`
- **Cause**:
  1. Legacy dummy keep-alive queries (`EnableDummyQuery`, `DummyQueryInterval`, `DummyQueryName`, `DummyQueryType`) existed across options, validators, health timings, `TcpServerWorker`, and startup logging.
  2. `UpstreamTransportExecutor.QuerySingleEndpointTransportAsync` scheduled a parallel pooled TCP request after `UdpFallbackDelay` (500ms) using `CancellationToken.None` even when UDP was still in flight and could succeed before `perExchangeTimeout`.
- **Solution**:
  - Completely remove all TCP dummy keep-alive query logic, config fields, validation, and logs.
  - Enforce **strict UDP-first** when `Upstream.EnableUdp == true`: await UDP to its full `perExchangeTimeout`, and only fall back to TCP when `TC=1` truncation occurs or UDP actually fails/times out (provided TCP is not disabled/rejected for that server).

### `P12-05` — Inverted Peer-Drop Fault Accounting & Keep-Alive Running at `<= 1` In-Flight Query
- **Files**: `Transport/TcpServerWorker.cs`, `Transport/TcpQueryWorkItem.cs`, `Transport/DnsTcpConnectionPool.cs`
- **Cause**:
  1. `TcpServerWorker.cs` line 1508 had inverted logic: `!_inFlight.Values.Any(static item => !item.IsInternalProbe)`. This fired `RecordTcpTransportFault` whenever **zero** real queries were in flight (normal idle close by remote peer!), while failing to report real in-flight drops.
  2. `CleanEof` unconditionally set `peerInitiatedDrop = true`, blaming remote peers and polluting failure stats on graceful closes.
  3. Pooled TCP workers kept connections alive and sent RFC 8490 DSO keep-alive probes even when `0` or `1` non-probe queries were outstanding.
- **Solution**:
  - Track `CountActiveRealInFlight()` (excluding internal DSO probes).
  - Only send DSO keep-alive probes and keep sockets artificially open past short idle windows when `CountActiveRealInFlight() > 1`. When `<= 1` outstanding real query is active (including `0` idle), allow the remote server to close whenever it chooses and tag clean EOF / graceful closes with `IsCleanPeerClose: true` so they **never** record `RecordTcpTransportFault` or upstream failures.
  - Fix the inverted in-flight check so `RecordTcpTransportFault` fires only on abnormal drops with active real queries (`!cleanPeerClose && hasActiveRealQueries`).

### `P12-06` — Avoidable Runtime Exceptions & Non-Diverse Live Uncached Retries
- **Files**: `Hosting/DnsServerHost.cs`, `Hosting/DnsServerTelemetryService.cs`, `Resolution/UpstreamTransportExecutor.cs`, `Resolution/DnsRecursiveResolver.cs`
- **Cause**:
  1. `DnsServerHost.cs` called `.WaitAsync(TimeSpan)` in drain/shutdown paths (`TimeoutException` on normal drain waits), and `DnsServerTelemetryService.cs` threw `OperationCanceledException` after `TryDelayAsync` returned `false`.
  2. Retry rounds repeated identical EDNS0 / UDP-first / candidate ordering parameters without switching transport or disabling EDNS on `FORMERR`/`NOTIMP`/`BADVERS`.
- **Solution**:
  - Replace timeout-exception `.WaitAsync` waits and `throw new OperationCanceledException` with clean `Task.WhenAny(..., UpstreamServerHealthManager.TryDelayAsync(...))` and clean returns.
  - Give `LiveClient` uncached retry rounds true diversity: rotate starting candidate per round, force TCP on retry after repeated UDP failures/timeouts (when TCP is available), fall back to plain DNS (`useEdns = false`) on `FORMERR`/`NOTIMP`/`BADVERS`/malformed replies, and re-resolve from Root Hints on stale zone delegation failures.

### `P12-07` — Real Cache Entry Drain (~100k → ~36.5k) via Alphabetical Starvation & Exotic NODATA Saturation
- **Files**: `Caching/DnsRecordCache.cs`, `Hosting/DnsCacheScrubberService.cs`
- **Cause**:
  1. `GetStats()` accurately counts live records; the drop from ~100k to ~36.5k is real cache entry expiration.
  2. `GetPriorityRefreshTargets()` sorted missing tuples alphabetically (`string.CompareOrdinal(a.Domain, b.Domain)`) and returned at most `300` items. With `15,710` priority domains, `360` RPM refresh pacing (~50s per 300 items), and a `10s` missing cooldown, the alphabetically earliest ~300 missing tuples continuously cycled out of cooldown and monopolized the budget, starving the remaining ~15,000 domains.
  3. `StoreNegative` registered **all 34 `ScrapeTypes`** (including exotic NODATA like `SMIMEA`, `OPENPGPKEY`, `CSYNC`, `ZONEMD`, `DNAME`, `DNSKEY`, `CDS`, `CDNSKEY`, `CAA`, `SVCB`, `HTTPS`) into `_domainObservedQueries` for priority domains, inflating the refresh backlog to tens of thousands of low-value NODATA entries while expiring live positive records (`A`/`AAAA`/`CNAME`/`NS`/etc.) were scrubbed by `ScrubExpiredEntries()`.
  4. Dead/NXDOMAIN tuples retried every `10s` with no exponential backoff.
- **Solution**:
  - Do not register non-core `BackgroundScrape` NODATA responses into `_domainObservedQueries` (keep positive answers and core RR types `A`/`AAAA`/`CNAME`/`NS`/`MX`/`TXT`/`SOA`/`PTR`/`SRV`/`HTTPS`/`SVCB` refreshable).
  - Add a monotonic round-robin cursor (`_priorityRefreshCursorIndex`) over sorted priority domains in `GetPriorityRefreshTargets()` so every priority domain gets fair progression across the full list rather than starving past index 300.
  - Prioritize overdue/expiring **cached** entries strictly ahead of missing backfills, and apply exponential cooldown backoff (`ConsecutiveMissCount`) on repeated misses/failures so failing tuples do not crowd out healthy live records.
  - Keep `MinRecordTtlSeconds` (`300`s) intact across all record insertions and updates.
