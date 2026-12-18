# Logging Architecture & Scope Specification (`LOGGING.md`)

This document describes the complete structured logging system used across `InfinityOfficialNetwork.Utilities.DnsServer`. Every log statement emitted by the server carries structured formatting properties and is explicitly attributed either to the incoming **client DNS request scope** (`ScopeType=Request`) that triggered the action, or to an identified **internal operational scope** (`ScopeType=Internal`, `InternalScope=...`).

---

## 1. Provider Configuration, ANSI Colors, & Log Levels

Configured in `Program.Main` (`InfinityOfficialNetwork.Utilities.DnsServer/Program.cs`) and implemented in `InfinityOfficialNetwork.Utilities.DnsServer.Services/Logging/DnsServerLoggerProvider.cs` and `DnsLogConsoleFormatter.cs`:

- **Custom Scoped Non-Blocking Provider**: `DnsServerLoggerProvider` implements `ILoggerProvider` and `ISupportExternalScope`, decoupling packet and resolver threads from terminal/disk I/O via a bounded (`10,000` capacity, `BoundedChannelFullMode.DropWrite`) channel drained by a dedicated `DnsServerLoggerWorker` background thread with Windows QuickEdit suspension (`ENABLE_QUICK_EDIT_MODE` cleared) and resilient unified formatting/I/O exception handling.
- **ANSI Colorized Console Output**:
  - Automatically detects ANSI support on standard output and standard error streams (checking `NO_COLOR`, `CLICOLOR=0`, `TERM=dumb`, `FORCE_COLOR`, `CLICOLOR_FORCE`, and enabling `ENABLE_VIRTUAL_TERMINAL_PROCESSING` via `SetConsoleMode` on Windows).
  - Highlights log levels: `Trace` (dimmed), `Debug` (cyan), `Information` (green), `Warning` (yellow), `Error` (red), `Critical` (bold white on red badge).
  - Colorizes structured scopes: scope prefix (`dimmed`), scope property keys (`AnsiCyan`), separators (`dimmed`), and semantic values (e.g. `Request` = bold cyan, `Internal` = bold magenta).
  - Highlights DNS semantics: `NOERROR`, `SECURE`, `CACHE_HIT` (green); `NXDOMAIN`, `NODATA`, `CACHE_MISS`, `INSECURE` (yellow); `SERVFAIL`, `REFUSED`, `FORMERR`, `BOGUS` (red); RR types like `AAAA`, `CNAME`, `DNSKEY`, `RRSIG`, `HTTPS` (magenta); numbers, durations, and IPs (yellow).
  - Formats exception traces: exception header lines in red, inner stack trace frames dimmed.
- **Synchronized Plain-Text File Logging**:
  - Automatically enabled when running with `--test` or `--log-file=<path>`.
  - Concurrently writes structured, uncolored multi-line log records to disk from the background worker (defaulting in `--test` mode to `./public/assets/aistudio/test-run-<timestamp>.log`).
- **Per-Request & Query-Error Log Suppression Toggle (`Logging.EnableRequestLogging`)**:
  - Configurable via `appsettings.json` (`DnsServer:Logging:EnableRequestLogging`), environment variable (`DnsServer__Logging__EnableRequestLogging`), or CLI flags (`--request-logging` / `--no-request-logging`).
  - When set to `false`, `DnsServerLoggerProvider.WriteLog` suppresses all query-related log records (>99% log reduction during error/scrape bursts) across:
    - Any scope where innermost `ScopeType == "Request"` or `DnsRequestContextAccessor.IsCurrentScopeRequest == true`.
    - Any scope carrying query/transport attribution (`ResolutionId`, `ResolveTarget`, `ResolveType`, `ScrapeDomain`, `ScrapeQClass`, `UpstreamWorker`, `ProbeType`, `RequestId`, `QueryId`, `DnsTxId`, `QName`) or `DnsRequestContextAccessor.IsCurrentScopeQueryRelated == true`.
    - Internal query sub-scopes (`DnsCacheScrubber.DomainScrape`, `DnsCacheScrubber.PriorityRefresh`, `TcpServerWorker*`, `TcpKeepAliveProbe*`).
    - Dedicated resolution, wire, cache, and upstream transport categories (`DnsRecursiveResolver`, `UpstreamTransportExecutor`, `DnsTcpConnectionPool`, `UpstreamServerHealthManager`, `DnsSpecialUseHandler`, `DnssecValidator`, `DnsWireProtocol`, `DnsRecordCache`).
    - Per-packet/per-client accept-loop drops, connection limit rejections, and `ReceiveFromAsync`/`AcceptTcpClientAsync` `SocketException`s in `DnsServerHost`.
  - Pure operational lifecycle logs—startup/shutdown banners, UDP/TCP listener bind confirmations, `PRIORITY_DOMAINS.txt` file load/save summaries, unexpected accept-loop crashes, and periodic 1-minute `Cache Stats` and `Upstream Stats` summaries—remain preserved unconditionally.
- **Minimum Level Filtering**:
  - **`DEBUG` builds (`#if DEBUG`)**: Minimum level defaults to `LogLevel.Debug`; passing `-v`/`--verbose` (or `Logging.Verbose = true`) lowers the threshold to `LogLevel.Trace`.
  - **`RELEASE` builds (`#else`)**: Minimum level defaults to `LogLevel.Information`; passing `-v` or `--verbose` on the CLI lowers the threshold to `LogLevel.Debug`.
  - **Framework Noise Suppression**: `"Microsoft"` and `"System"` logger categories are filtered to `LogLevel.Warning`.
- **Zero-Allocation Source-Generated Logging (`[LoggerMessage]`)**:
  - All active logging classes declare `partial` types using compile-time `[LoggerMessage]` delegates, eliminating runtime format parsing and object-array allocations when a level is disabled.

---

## 2. Log Scope Model (`DnsLogScope` & `DnsRequestContextAccessor`)

### 2.1 `DnsLogScope` (`Logging/DnsLogScope.cs`)
- Implements `IReadOnlyList<KeyValuePair<string, object?>>` for zero-reflection structured property enumeration.
- Pre-formats all non-null properties at construction time as deterministic `"Key=Value, Key2=Value2"` strings (`ToString()`), ignoring keys with `null` values.

### 2.2 `DnsRequestContextAccessor` (`Logging/DnsRequestContextAccessor.cs`)
- Wraps an immutable `AsyncLocal<ScopeSnapshot?>` storing:
  - `Merged`: Cumulative `IReadOnlyDictionary<string, object?>` merging all ancestor scopes in the current async control flow.
  - `FormattedScope`: Pre-rendered `DnsLogScope` for the merged map.
  - `IsCurrentScopeRequest`: Cached boolean indicating whether the active execution context represents a client request (`ScopeType=Request`) or internal background work (`ScopeType=Internal`).
  - `IsCurrentScopeQueryRelated`: Cached boolean indicating whether the active async flow carries client request or background query/scrape/transport attribution (`ScopeType=Request` or any query/worker attribution keys).
- **`Push(logger, params entries)`**: Updates `CurrentScopeObject` with the merged key-value map and opens a corresponding `logger.BeginScope(deltaScope)` token. Disposing the returned `PopScope` restores both `CurrentScope.Value` and the `ILogger` scope frame idempotently.
- **`PushWithLoggerDelta(logger, loggerDeltaEntries, params extraContextEntries)`**: Prevents duplicate `Key=Value` lines in console output when an outer `ILogger` scope is already open.
- **`GetValue(key)`**: Allows components to inspect context properties cleanly.

### 2.3 Isolation Guarantees Across Async Boundaries
- `DnsServerHost.StartAsync`, `RunUdpAcceptLoopAsync`, and `RunTcpAcceptLoopAsync` wrap background task spawns inside `using (ExecutionContext.SuppressFlow())` so host startup scopes and accept-loop internal scopes **never** leak into client request handlers or long-lived worker loops.
- Decoupled workers that process work over channels (`TcpServerWorker`, `DnsTcpConnectionPool`, `DnsCacheScrubberService`) capture `DnsRequestContextAccessor.CurrentScopeObject` prior to queueing and explicitly re-attach their scopes upon consumption.

---

## 3. Client Request Scopes (`ScopeType=Request`)

Every accepted UDP packet, client TCP connection, and pipelined TCP DNS frame receives progressive request attribution:

| Stage / Component | Scope Keys Added | Notes & Data Included |
|---|---|---|
| **UDP Request** (`DnsServerHost.HandleUdpQuerySafeAsync`) | `ScopeType=Request`, `RequestId=<seq>`, `Transport=UDP`, `ClientEndPoint=<ip:port>` | Isolated execution context; tracks concurrency wait, packet receipt, and socket send errors. |
| **Client TCP Connection** (`DnsServerHost.HandleTcpClientSafeAsync`) | `ScopeType=Request`, `ConnectionId=<seq>`, `Transport=TCP`, `ClientEndPoint=<ip:port>` | Tracks connection accept, RFC 1035 idle timeout (`QueriesServed`), clean FIN, IO disconnects, and connection release. |
| **Client TCP Frame** (`DnsServerHost.HandleTcpFrameSafeAsync`) | *Logger Delta*: `RequestId=<seq>`<br>*Full Context*: adds `ScopeType`, `ConnectionId`, `Transport`, `ClientEndPoint` | Prevents duplicate connection fields in console output while preserving full context for upstream workers. |
| **Parsed Query** (`DnsServerHost.ProcessQueryPacketAsync`) | `DnsTxId=0x<XXXX>`, `Opcode=<byte>`, `QName=<name>`, `QType=<mnemonic>`, `QClass=<mnemonic>`, `RD=<bool>`, `AD=<bool>`, `CD=<bool>`, `DO=<bool>` | Emits incoming request summary, RFC gate rejections, and final wire response summary (`RCode`, `AD`, `Dnssec`, `TC`, `AN/NS/AR`, `WireBytes`, `FromCache`, `Coalesced`, `UpstreamQueries`, `FinalServer`, `ElapsedMs`). |
| **Recursive Resolution & Cache** (`DnsRecursiveResolver.ResolveAsync`, `UpstreamTransportExecutor`, `DnsRecordCache`, `DnssecValidator`) | `ResolutionId=<seq>`, `ResolutionMode=<RecursiveFromRoots\|PredefinedUpstream>`, `ResolveTarget=<qname>`, `ResolveType=<qtype>` | Covers cache hits/misses, domain request ticker increments, SingleFlight coalescing, CNAME/DNAME hops, referral follows, simultaneous multi-server races & jittered retry rounds, UDP-to-500ms-TCP fallback, adaptive endpoint backoff, DNSSEC validation diagnostics, fallback negative caching, and conditional route matching. |
| **Upstream TCP Worker Attribution** (`TcpServerWorker`, `DnsTcpConnectionPool`) | Re-attaches `item.RequestScope` | Attached around queued cancellation/expiry skips, wire frame writes (`UpstreamTxId`, `Reused`, `Length`), frame correlation on receive, non-throwing timeout/EOF retries, and timeout sweeps. |

---

## 4. Internal Operational Scopes (`ScopeType=Internal`)

All background, startup, accept-loop, telemetry, cache scrubbing, priority refresh, keep-alive, and test harness operations run under explicit `Internal` scopes:

| InternalScope Value | Component | Additional Scope Keys | Logged Actions & Telemetry Data |
|---|---|---|---|
| `"Program.Main"` | `Program` | `Service=Program` | Startup banner (`BindHost`, `UdpPort`, `TcpPort`, `ResolutionMode`, `Upstream`, `RoutingRules`, `EnableIPv6`, `UpstreamTransport` (`UDP-TCP` \| `TCP-Only`), `MaxRetries`, `Dnssec`, `MaximizeNamespace`, `PriorityThreshold`, `PriorityRefetch`, `ScrapeRpmPerUpstream`, `ScrubberInterval`, `CacheStatsInterval`, `FallbackNegTtl`, `SocketKeepAlive`, `DsoProbe`, `Verbose`, `RequestLogging`, `TestMode`, `TestTimeout`, `LogFile`, `BuildMode`), clean host exit, and startup errors. |
| `"DnsServerHost.Start"` | `DnsServerHost` | `Service=DnsServerHost`, `BindIp`, `UdpPort`, `TcpPort` | UDP/TCP socket bind steps, listener endpoints, and test timeout timer arming (`TestTimeout`). |
| `"DnsServerHost.Stop"` | `DnsServerHost` | `Service=DnsServerHost`, `Phase=Shutdown` | Active background task count, socket close steps, and listener shutdown. |
| `"RunUdpAcceptLoopAsync"` | `DnsServerHost` | `Transport=UDP` | Loop active/exit endpoints (`Debug`), unexpected loop crashes (`Error`), and `EnableRequestLogging`-gated invalid-source packet drops & `SocketException`s. |
| `"RunTcpAcceptLoopAsync"` | `DnsServerHost` | `Transport=TCP` | Loop active/exit endpoints (`Debug`), unexpected loop crashes (`Error`), and `EnableRequestLogging`-gated invalid-source rejections, connection-cap rejections, & `SocketException`s. |
| `"TestTimeout"` | `DnsServerHost` | `Timeout=<duration>` | Emitted when `--timeout` expires in test mode, triggering automatic clean host shutdown. |
| `"TestSentinel"` | `DnsServerHost` | `SentinelQuery=<0.0.0.0\|0.0.0.0.in-addr.arpa>`, `Transport=<UDP\|TCP>` | Emitted when receiving a sentinel shutdown query in test mode, initiating clean host shutdown. |
| `"DnsServerTelemetryService"` | `DnsServerTelemetryService` | `Component=DnsServerTelemetryService` | Unconditional configurable-interval single-line combined `Upstream Stats ({ServerCount} servers): {Summary}` (`Information`), plus periodic aggregate telemetry (`SocketKeepAliveWorkers`, `KeepAliveProbes` sent/ok/fail) and per-worker snapshots (`Debug`). |
| `"DnsCacheScrubberService"` | `DnsCacheScrubberService` | `Component=DnsCacheScrubberService` | Activation cadence (scrub/refetch/scrape RPM/max failures/stats/capacity), startup `PRIORITY_DOMAINS.txt` load/enqueue summaries, expired sweep counts, unconditional periodic `Cache Stats`, and disk persistence diagnostics. |
| `"DnsCacheScrubber.PriorityRefresh"` | `DnsCacheScrubberService` | `PriorityDomain=<fqdn>`, `PriorityQType=<mnemonic>` | Proactive pre-expiry refresh triggers (`75%` elapsed or `10m` lead) and outcome diagnostics (suppressed when `EnableRequestLogging=false`). |
| `"DnsCacheScrubber.DomainScrape"` | `DnsCacheScrubberService` | `ScrapeDomain=<fqdn>`, `ScrapeQClass=<mnemonic>`, `DnssecOk=<bool>` | Background zone scrape worker consumption, NSEC bitmap type enumeration, tail requeues, 10-failure deferrals, due deferral releases, and RPM-throttled per-type queries (suppressed when `EnableRequestLogging=false`). |
| `"TcpServerWorker"` | `TcpServerWorker`, `UpstreamServerHealthManager` | `UpstreamWorker=<ip:port>` | TCP connect timing, OS keep-alive tuning, idle eviction, connection resets, TCP rejection flags, temporary/permanent TCP establishment bans (`Log_TcpEstablishmentTemporarilyDisabled`, `Log_TcpEstablishmentPermanentlyDisabled`), and adaptive keep-alive shrinking/recovery (suppressed when `EnableRequestLogging=false`). |
| `"TcpServerWorker.Reader"` | `TcpServerWorker` | `UpstreamWorker=<ip:port>` | Clean peer FIN/EOF, frame parsing, and idle resets. |
| `"TcpKeepAliveProbe"` | `TcpServerWorker` | `ProbeType=<RFC8490-DSO-KeepAlive>` | RFC 8490 DSO keep-alive probe transmissions (`CountActiveRealInFlight() > 1` only), responses, and timeouts (`Log_DsoProbeTimedOut`). |

---

## 5. Event Coverage by Log Level

| Level | Purpose & Diagnostic Content |
|---|---|
| **`Critical`** | Fatal startup blockers: invalid configuration (`OptionsValidationException`), port bind permission denied, or unhandled host crash. |
| **`Error`** | Unexpected internal processing errors: unhandled frame exceptions, internal resolution crashes returning `SERVFAIL`, or root key bootstrap verification failures. |
| **`Warning`** | Anomalies and security rejections: DNSSEC `Bogus` validation failures, refused caching of `Bogus` data, concurrency saturation, SSRF rejections, out-of-bailiwick SOA rejections, and CNAME loop violations. |
| **`Information`** | Operational milestones: startup/shutdown banners, periodic `Cache Stats`, unconditional 1-minute combined `Upstream Stats` summary, Priority Domain promotions and `PRIORITY_DOMAINS.txt` startup loads, validated root DNSKEY chain confirmation, adaptive TCP keep-alive shrinks, test sentinels / timeouts, and expected external transient errors (upstream rejections, backoff marks, and resolution failures). |
| **`Debug`** | High-level diagnostic flow: cache hits/misses, 1,000-entry LRU batch evictions, priority target refreshes, background all-type domain scrapes & failure requeues/deferrals, DNSSEC verification steps, SingleFlight coalescing, multi-round retry scheduling, UDP-to-TCP 500ms fallback/late-UDP wins, conditional routing rule matches, and keep-alive probes. |
| **`Trace`** | Fine-grained protocol data: raw hexadecimal wire dumps of incoming/outgoing UDP/TCP packets and upstream frames, wire parser field breakdowns, and individual resource record parsing lines. |
