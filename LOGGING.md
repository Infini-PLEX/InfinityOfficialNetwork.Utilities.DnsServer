# Logging Architecture & Scope Specification (`LOGGING.md`)

This document describes the complete structured logging system used across `InfinityOfficialNetwork.Utilities.DnsServer`. Every log statement emitted by the server carries structured formatting properties and is explicitly attributed either to the incoming **client DNS request scope** (`ScopeType=Request`) that triggered the action, or to an identified **internal operational scope** (`ScopeType=Internal`, `InternalScope=...`).

---

## 1. Provider Configuration & Log Levels

Configured in `Program.Main` (`Program.cs`):

- **Provider**: `Microsoft.Extensions.Logging.Console` (`AddSimpleConsole`).
- **Options**:
  - `IncludeScopes = true` — Renders active `ILogger` scope chains cleanly alongside every log entry.
  - `SingleLine = false` — Preserves multi-line readability for structured scope stacks and exception details.
  - `TimestampFormat = "yyyy-MM-dd HH:mm:ss.fff "` — Millisecond-precision UTC/local timestamps.
- **Minimum Level Filtering**:
  - **`DEBUG` builds (`#if DEBUG`)**: Minimum level is `LogLevel.Trace` unconditionally (includes full raw wire hex packet dumps and trace diagnostics).
  - **`RELEASE` builds (`#else`)**: Minimum level defaults to `LogLevel.Information`; passing `-v` or `--verbose` on the CLI lowers the threshold to `LogLevel.Debug` (enabling cache diagnostics, TCP worker lifecycle/keep-alive probes, hedging transitions, referral hops, and periodic telemetry snapshots).
  - **Framework Noise Suppression**: `"Microsoft"` and `"System"` logger categories are filtered to `LogLevel.Warning`.
- **Zero-Allocation Source-Generated Logging (`[LoggerMessage]`)**: All active logging classes (`Program`, `DnsWireProtocol`, `DnsRecordCache`, `DnssecValidator`, `DnsRecursiveResolver`, `DnsTcpConnectionPool`, `TcpServerWorker`, `DnsServerHost`, `DnsServerTelemetryService`, `DnsCacheScrubberService`) declare `partial` or `static partial` types using compile-time `[LoggerMessage]` delegates, eliminating runtime format parsing, boxing, and object-array allocations when a level is disabled. High-frequency `LogLevel.Trace` hex dumps and trace delegates are additionally gated behind `#if DEBUG` and `logger.IsEnabled(LogLevel.Trace)`.

---

## 2. Log Scope Model (`DnsLogScope` & `DnsRequestContextAccessor`)

### 2.1 `DnsLogScope` (`Logging/DnsLogScope.cs`)
- Implements `IReadOnlyList<KeyValuePair<string, object?>>` for zero-reflection structured property enumeration compatible with NativeAOT and `SimpleConsole`.
- Pre-formats all non-null properties at construction time as deterministic `"Key=Value, Key2=Value2"` strings (`ToString()`), ignoring keys with `null` values.

### 2.2 `DnsRequestContextAccessor` (`Logging/DnsRequestContextAccessor.cs`)
- Wraps an immutable `AsyncLocal<ScopeSnapshot?>` storing:
  - `Merged`: Cumulative `IReadOnlyDictionary<string, object?>` merging all ancestor scopes in the current async control flow.
  - `FormattedScope`: Pre-rendered `DnsLogScope` for the merged map.
- **`Push(logger, params entries)`**: Updates `CurrentScopeObject` with the merged key-value map and opens a corresponding `logger.BeginScope(deltaScope)` token. Disposing the returned `PopScope` restores both `CurrentScope.Value` and the `ILogger` scope frame idempotently.
- **`PushWithLoggerDelta(logger, loggerDeltaEntries, params extraContextEntries)`**: Prevents duplicate `Key=Value` lines in `SimpleConsole` when an outer `ILogger` scope is already open (for instance, `HandleTcpClientSafeAsync`'s connection scope already emits `ScopeType`, `ConnectionId`, `Transport`, and `ClientEndPoint`, so nested frame handlers push only `RequestId` onto `ILogger` while still storing full cumulative metadata in `CurrentScopeObject`).
- **`GetValue(key)`**: Allows components such as `DnsRecursiveResolver` SingleFlight coalescing and RFC 9156 QNAME minimization prewarm to read `"RequestId"` cleanly.

### 2.3 Isolation Guarantees Across Async Boundaries
- `DnsServerHost.StartAsync`, `RunUdpAcceptLoopAsync`, and `RunTcpAcceptLoopAsync` wrap background task spawns inside `using (ExecutionContext.SuppressFlow())` so host startup scopes and accept-loop internal scopes **never** leak into client request handlers or long-lived worker loops.
- Decoupled workers that process work over `Channel<T>` (`TcpServerWorker`, `DnsTcpConnectionPool`) capture `DnsRequestContextAccessor.CurrentScopeObject` into `TcpQueryWorkItem.RequestScope` prior to queueing, and explicitly re-attach `using IDisposable? itemScope = _logger.BeginScope(item.RequestScope)` inside `RunWorkerAsync`, `ReadResponseFramesLoopAsync`, `SweepExpiredInFlightItems`, and `FailAllInFlight`.
- Long-lived shared work not tied cleanly to one future follower (RFC 9156 ancestor prewarm and upstream socket keep-alive probes) uses explicit `Internal` scopes annotated with `InitiatedByRequestId` or `UpstreamWorker` rather than impersonating unrelated callers.

---

## 3. Client Request Scopes (`ScopeType=Request`)

Every accepted UDP packet, client TCP connection, and pipelined TCP DNS frame receives progressive request attribution:

| Stage / Component | Scope Keys Added | Notes & Data Included |
|---|---|---|
| **UDP Request** (`DnsServerHost.HandleUdpQuerySafeAsync`) | `ScopeType=Request`, `RequestId=<seq>`, `Transport=UDP`, `ClientEndPoint=<ip:port>` | Isolated execution context; tracks concurrency wait, packet receipt, and socket send errors. |
| **Client TCP Connection** (`DnsServerHost.HandleTcpClientSafeAsync`) | `ScopeType=Request`, `ConnectionId=<seq>`, `Transport=TCP`, `ClientEndPoint=<ip:port>` | Tracks connection accept, RFC 1035 idle timeout (`QueriesServed`), clean FIN, IO disconnects, and connection release. |
| **Client TCP Frame** (`DnsServerHost.HandleTcpFrameSafeAsync` & malformed frame errors) | *Logger Delta*: `RequestId=<seq>`<br>*Full Context (`CurrentScopeObject`)*: adds `ScopeType`, `ConnectionId`, `Transport`, `ClientEndPoint` | Prevents duplicate connection fields in console output while preserving full context for upstream workers. Covers invalid frame length (`<12`), slowloris payload timeout, pipeline limit `SERVFAIL`, and frame processing. |
| **Parsed Query** (`DnsServerHost.ProcessQueryPacketAsync`) | `DnsTxId=0x<XXXX>`, `Opcode=<byte>`, `QName=<name>`, `QType=<mnemonic>`, `QClass=<mnemonic>`, `RD=<bool>`, `AD=<bool>`, `CD=<bool>`, `DO=<bool>` | Emits incoming request summary (`AD`, `CD`, `ClientUdpMax`, `EffectiveMax`), RFC gate rejections (`NOTIMP`, `BADVERS`, `FORMERR`, `REFUSED`), `RD=0` summary (`RCode`, `Dnssec`, `Answers`, `Authorities`, `Additionals`), final wire response summary (`RCode`, `AD`, `Dnssec`, `TC`, `AN/NS/AR`, `WireBytes`, `FromCache`, `Coalesced`, `UpstreamTcpQueries`, `FinalServer`, `ElapsedMs`), or resolution failure `SERVFAIL`. |
| **Recursive Resolution, Namespace Harvest & Cache** (`DnsRecursiveResolver.ResolveAsync`, `DnsRecordCache`, `DnssecValidator`) | `ResolutionId=<seq>`, `ResolutionMode=<RecursiveFromRoots\|PredefinedUpstream>`, `ResolveTarget=<qname>`, `ResolveType=<qtype>` | Covers cache hits/expiries-on-read/misses, domain request ticker increments (`Domain`, `LifetimeRequests`) and `Promoted domain ... to Priority Domain List` (`Information`), SingleFlight leader/follower coalescing (`LeaderRequestId`), CNAME/DNAME hops, referral follows, hedged upstream attempts, RTT-weighted candidate selection, endpoint backoff penalties, glueless NS lookups, DNSSEC trust/signature/NSEC/NSEC3 validation diagnostics (`Debug`/`Warning`/`Error`/`Information` on root anchor validation), `Bogus` `SERVFAIL` or `CD=1` override warnings, namespace RR harvesting batches (`Count`, `Domain`, `BudgetMs`), and budget exhaustion. |
| **SingleFlight Background Task** (`DnsRecursiveResolver.RunCoalescedLookupAndCleanupAsync`) | Inherits leader's `CurrentScopeObject` or re-attaches `leaderScope` cleanly on exception | Ensures upstream resolution, DNSSEC chain validation, namespace harvesting, cache population, and cleanup errors remain attributable to the initiating request. |
| **Upstream TCP Worker Attribution** (`TcpServerWorker`) | Re-attaches `item.RequestScope` (`_logger.BeginScope(item.RequestScope)`) | Attached around queued cancellation/expiry skips, wire frame writes (`UpstreamTxId`, `Reused`, `Length`), frame correlation on receive, timeout sweeps (`TxId`, `ConsecutiveTimeouts`), and `FailAllInFlight` aborts. |

---

## 4. Internal Operational Scopes (`ScopeType=Internal`)

All background, startup, accept-loop, socket-reader, telemetry, cache scrubbing, priority refresh, keep-alive, and teardown operations run under explicit `Internal` scopes:

| InternalScope Value | Component | Additional Scope Keys | Logged Actions & Telemetry Data |
|---|---|---|---|
| `"Program.Main"` | `Program` | `Service=Program` | Startup banner (`BindHost`, `UdpPort`, `TcpPort`, `ResolutionMode`, upstream summary, hedging config, `DnssecValidation`, `MaximizeNamespace`, `PriorityThreshold`, `ScrubberInterval`, `CacheStatsInterval`, DSO & dummy keep-alive config, policy flags, `BuildMode`), clean host exit, options validation failures, socket `AccessDenied`, and fatal host crashes. |
| `"DnsServerHost.Start"` | `DnsServerHost` | `Service=DnsServerHost`, `BindIp`, `UdpPort`, `TcpPort` | UDP/TCP socket bind steps, DualMode IPv6 enablement, Windows `SIO_UDP_CONNRESET` suppression, listener endpoints, and bind failure diagnostics. |
| `"DnsServerHost.Stop"` | `DnsServerHost` | `Service=DnsServerHost`, `Phase=Shutdown` | Active background task count, socket/listener close exceptions, accept-loop join outcomes, and 5-second handler drain completion/timeout counts. |
| `"RunUdpAcceptLoopAsync"` | `DnsServerHost` | `Transport=UDP` | Loop active/exit endpoints, dropped invalid/reserved source packets (`RequestId`, `Length`, `ClientEndPoint`), socket receive warnings, and unexpected loop errors. |
| `"RunTcpAcceptLoopAsync"` | `DnsServerHost` | `Transport=TCP` | Loop active/exit endpoints, rejected invalid/reserved source IPs (`ClientEndPoint`), `MaxConcurrentTcpConnections` rejections, socket accept warnings, and unexpected loop errors. |
| `"DnsServerTelemetryService"` | `DnsServerTelemetryService` | `Component=DnsServerTelemetryService` | Activation cadence; periodic aggregate stats (`Mode`, `ActiveUpstreamWorkers`, `CachedRecords`, `CachedNxDomains`, `CachedDelegations`, `ActiveEndpointBackoffs`) and per-worker snapshots at `Debug` (`Endpoint`, `Usable`, `ServerClose`, `IdleElapsedMs`, `IdleTimeoutMs`, `Source`, `QueriesCompleted`, `InFlight`). |
| `"DnsCacheScrubberService"` | `DnsCacheScrubberService` | `Component=DnsCacheScrubberService` | Activation cadence (`ScrubInterval`, `PriorityLeadTime`, `StatsInterval`, `MaxCacheEntries`), domain scrape worker activation, expired sweep counts (`EvictedCache`, `EvictedZoneStates`), expiring priority batch discovery (`TargetCount`), unconditional 1-minute `Information` `Cache Stats` (`CachedDomains`, `CacheEntries`, `Records`, `NxDomains`, `Delegations`, `PriorityDomains`, `TrackedDomainRequests`, `MaxCacheEntries`), debug `Priority Domain List` dump, shutdown drain/stop logs. |
| `"DnsCacheScrubber.PriorityRefresh"` | `DnsCacheScrubberService` | `PriorityDomain=<fqdn>`, `PriorityQType=<mnemonic>` (nested via `ExecutionContext.SuppressFlow()` per target) | Proactive pre-expiry refresh trigger (`RemainingMs`), resolver `RefreshCachedRecordAsync` lookup + DNSSEC validation + cache update outcome (`RCode`, `Dnssec`, `Queries`, `Server`), and non-fatal failure information/warnings. |
| `"DnsCacheScrubber.DomainScrape"` | `DnsCacheScrubberService` | `ScrapeDomain=<fqdn>`, `ScrapeClass=<mnemonic>`, `ScrapeDo=<bool>` (nested via `ExecutionContext.SuppressFlow()` per queued domain) | Background non-recursive all-RR-type scrape initiation (`Count`, `Domain`, `BudgetMs`), early stop on confirmed domain-wide `NXDOMAIN`, completion metrics (`Scraped`, `Queries`, `ElapsedMs`), and non-fatal per-type skip diagnostics (`Information`) under inner `ResolutionId` / `ResolveType=SCRAPE`. |
| `"Rfc9156AncestorPrewarm"` | `DnsRecursiveResolver` | `Operation=QNameMinimizationPrewarm`, `InitiatedByRequestId`, `TargetDomain` | Prewarm loop steps along uncached ancestors (`Ancestor`), `NXDOMAIN` early stop, authoritative zone boundary detection (`NODATA`), and non-fatal prewarm failure fallbacks. |
| `"DnsTcpConnectionPool.Dispose"` | `DnsTcpConnectionPool` | `Component=DnsTcpConnectionPool`, `Phase=Shutdown` | Shutdown count of active upstream TCP workers and task drain diagnostics. |
| `"TcpServerWorker"` | `TcpServerWorker` | `UpstreamWorker=<ip:port>` | Predecessor drain wait, TCP connect timing (`ConnectTimeout`, `LocalEndPoint`, `RemoteEndPoint`), OS keep-alive tuning failures, 2-consecutive-timeout suspect connection resets, idle eviction (`IdleMs`), and broken socket detection on keep-alive. |
| `"TcpServerWorker.Reader"` | `TcpServerWorker` | `UpstreamWorker=<ip:port>` | Clean peer FIN/EOF, invalid upstream frame lengths (`<12`), unexpected server-initiated request frames, unsolicited/late response drops (`TxId`, `Length`), idle reset/close exceptions, and in-flight reader failures (`Count`). |
| `"TcpKeepAliveProbe"` (`ProbeType=RFC8490-DSO-KeepAlive`) | `TcpServerWorker` | `ProbeType=RFC8490-DSO-KeepAlive` (nested inside `TcpServerWorker`) | DSO KeepAlive transmission (`TxId`, `EndPoint`), confirmed server inactivity/keepalive intervals (`ServerIdleMs`, `DsoIntervalMs`), and unsupported/rejected/failed DSO detection + endpoint cache marking. |
| `"TcpKeepAliveProbe"` (`ProbeType=DummyDnsQuery`) | `TcpServerWorker` | `ProbeType=DummyDnsQuery` (nested inside `TcpServerWorker`) | Dummy `RD=0` query transmission (`TxId`, `Name`, `Type`, `EDNS`, `EndPoint`), automatic EDNS0 fallback on `FORMERR`/`NOTIMP`/`BADVERS`, RFC 7828 negotiated timeout or `timeout=0` close handling, and reply/failure timing (`RCode`, `ResponseBytes`, `ServerIdleMs`, `ElapsedMs`). |

---

## 5. Sub-System Event Coverage by Log Level

| Level | Components Emitting | Purpose & Diagnostic Content |
|---|---|---|
| **`Critical`** | `Program`, `DnsServerHost` | Unrecoverable startup blockers: invalid configuration (`OptionsValidationException`), port bind permission denied, UDP/TCP listener bind failure, or unhandled host crash. |
| **`Error`** | `DnsServerHost`, `DnssecValidator`, `TcpServerWorker` | Unexpected internal processing errors or genuine protocol/system failures: unhandled UDP/TCP frame exceptions, internal DNS resolution errors returning `SERVFAIL`, IANA root DNSKEY bootstrap verification failures, and outgoing TCP frames > 65535 bytes. |
| **`Warning`** | `DnsServerHost`, `DnsRecursiveResolver`, `DnssecValidator`, `DnsRecordCache`, `DnsCacheScrubberService`, `DnsTcpConnectionPool`, `TcpServerWorker` | Genuine policy, security, capacity, or DNSSEC trust anomalies: DNSSEC `Bogus` failures (`DS`/`RRSIG`/`NSEC`/`NSEC3`/wildcard/missing signatures) and `CD=1` pass-throughs, refused caching of `Bogus` data, concurrency/pipeline saturation, SSRF private/loopback/self NS glue rejections, out-of-bailiwick SOA rejections, CNAME loop/depth violations, slowloris/shutdown drain timeouts, unexpected socket loop failures, and scrape queue full drops. |
| **`Information`** | `Program`, `DnsServerHost`, `DnsCacheScrubberService`, `DnsServerTelemetryService`, `DnsRecordCache`, `DnssecValidator`, `DnsRecursiveResolver`, `DnsTcpConnectionPool`, `TcpServerWorker` | Startup/shutdown banners, unconditional 1-minute `Cache Stats`, `Priority Domain List` promotions (`LifetimeRequests > 10`), validated IANA Root DNSKEY chain confirmation, client request/response audit lines, malformed/unsupported client probes (`FORMERR`/`NOTIMP`/`BADVERS`/`REFUSED`), RFC 6761/7686 local answers, `RD=0` responses, idle client TCP timeout closes, optional verbose telemetry snapshots, and **expected external/upstream transient errors** (upstream `TimeoutException`, `SocketException`/`ConnectionBrokenException`, unreachable nameserver backoff marks, `All predefined upstreams/zone servers failed`, DNS resolution budget timeouts, client `SERVFAIL` on external resolution/DNSSEC failures, and per-type background scrape skips). |
| **`Debug`** | All Components | `DnsRecordCache` hits/expiries-on-read/stores/credibility-skips/1,000-entry LRU batch evictions/scrape enqueue/domain-ticker increments, cache scrubber sweep counts, priority target refreshes, background all-type domain scrapes, `DnssecValidator` `DS->DNSKEY` / wildcard / unsigned delegation steps, SingleFlight leader/follower coalescing, hedging delays, CNAME/DNAME/referral transitions, RFC 9156 prewarm steps, upstream TCP connect/close/retry/DSO/RFC 7828 keepalive negotiation, 2-strike worker resets, atomic RFC 2181 §9 RRSet truncations, per-worker telemetry snapshots, and debug priority domain list. |
| **`Trace`** (`#if DEBUG` / trace-guarded) | `DnsServerHost`, `DnsWireProtocol`, `DnsRecursiveResolver`, `TcpServerWorker` | Hex wire dumps of raw incoming/outgoing UDP/TCP client packets and upstream TCP frames, wire parser summaries (`TxId`, `Opcode`, `QD/AN/NS/AR`, EDNS details), cache miss notifications, and individual RR wire parse lines. |

