# Problems & Risk Analysis Report — Turn 5 (`PROBLEMS-5.md`)

This document details all functional defects, concurrency race conditions, transport limitations, configuration gaps, IPv6 route-unreachable failures, and logging vulnerabilities identified during Turn 5 across `InfinityOfficialNetwork.Utilities.DnsServer` (.NET 10), along with their evaluated solutions and verification strategies.

---

## Summary Index

| ID | Category | Severity | Component | Final Status |
|---|---|---|---|---|
| **P5-01** | `DnsTcpConnectionPool` Race Condition on Replacement Worker Spawn Causing False `ObjectDisposedException` | Critical | `Transport/DnsTcpConnectionPool.cs`, `Transport/TcpServerWorker.cs` | Resolved & Verified |
| **P5-02** | Socket Operation Unreachable Network Errors & Lack of Server-Wide IPv6 Disable Option | High | `Resolution/RootHints.cs`, `Resolution/DnsRecursiveResolver.cs`, `Hosting/DnsServerHost.cs`, `Configuration/*` | Resolved & Verified |
| **P5-03** | Missing Upstream UDP Support with 500ms Fallback to Persistent TCP & Background Connection Retention | High | `Resolution/DnsRecursiveResolver.cs`, `Transport/DnsTcpConnectionPool.cs`, `Configuration/*` | Resolved & Verified |
| **P5-04** | Sequential / Hedged Query Latency on Multi-Server Candidate Pools | Medium | `Resolution/DnsRecursiveResolver.cs` | Resolved & Verified |
| **P5-05** | Missing Per-Upstream Endpoint Health Tickers (Success vs Problem Rates) & 1-Minute Telemetry Logging | Medium | `Resolution/DnsRecursiveResolver.cs`, `Hosting/DnsServerTelemetryService.cs` | Resolved & Verified |
| **P5-06** | Lack of Priority Domain Disk Persistence (`PRIORITY_DOMAINS.txt`) & Startup Auto-Scrape | Medium | `Caching/DnsRecordCache.cs`, `Hosting/DnsCacheScrubberService.cs` | Resolved & Verified |
| **P5-07** | Incomplete Server-Wide DNSSEC Disable Gating (`DO` Ignore, Record Stripping, `AD=0`) | Medium | `Protocol/DnsWireProtocol.cs`, `Resolution/DnsRecursiveResolver.cs`, `Configuration/*` | Resolved & Verified |
| **P5-08** | Logger Background Worker Thread Unhandled Crash Risk & Token Lifecycle | Medium | `Logging/DnsServerLoggerProvider.cs` | Resolved & Verified |
| **P5-09** | Silent Universal Catches & Incomplete Contract Invariant Documentation | Low | `Transport/TcpServerWorker.cs`, `Hosting/DnsServerHost.cs`, Codebase-wide | Resolved & Verified |
| **P5-10** | Unobserved UDP/TCP Race Task Exceptions & CTS Leak on Late-Cancellation in Dual-Transport Fallback | Medium | `Resolution/DnsRecursiveResolver.cs` | Resolved & Verified |
| **P5-11** | Unmasked Client `DO` Local Flag & Residual `CDS`/`CDNSKEY` Passing When DNSSEC Globally Disabled | Low | `Hosting/DnsServerHost.cs`, `Protocol/DnsWireProtocol.cs`, `Resolution/DnsRecursiveResolver.cs` | Resolved & Verified |
| **P5-12** | Legacy `UpstreamTcp` Naming, Obsolete Hedging Flags & Stale "TCP-Only" Contracts Across Docs/Code | Medium | `Configuration/*`, `appsettings.json`, `Program.cs`, `Transport/*`, `Resolution/*` | Resolved & Verified |
| **P5-13** | Debug-Build Logger Threshold Bug Ignoring `Verbose=false` | Low | `Program.cs` (`Main` line 119) | Resolved & Verified |
| **P5-14** | Single-Pass Upstream Failure Handling Without Exponential Backoff or Aggressive Cross-Transport Retries | High | `Resolution/DnsRecursiveResolver.cs`, `Resolution/UpstreamTransportExecutor.cs` *(new)*, `Resolution/UpstreamServerHealthManager.cs` *(new)* | Resolved & Verified |
| **P5-15** | Missing Per-Endpoint TCP Connection Rejection Throttling & Adaptive Keep-Alive Interval Backoff | High | `Resolution/UpstreamServerHealthManager.cs` *(new)*, `Transport/TcpServerWorker.cs`, `Transport/DnsTcpConnectionPool.cs` | Resolved & Verified |
| **P5-16** | `TcpServerWorker` Socketless Loop Retention on Initial `OpenSocketAsync` Failure | Medium | `Transport/TcpServerWorker.cs` (`RunWorkerAsync` line 367) | Resolved & Verified |
| **P5-17** | `ResolveZoneEndPointsAsync` Glueless NS Cache Miss When `Dnssec.Enabled` Is `true` | Medium | `Resolution/DnsRecursiveResolver.cs` (`ResolveZoneEndPointsAsync` lines 3554, 3568) | Resolved & Verified |
| **P5-18** | Monolithic 4,108-Line `DnsRecursiveResolver` Mixing Transport, Health, Special-Use & Iterative Logic | Medium | `Resolution/*` (`UpstreamServerHealthManager.cs`, `UpstreamTransportExecutor.cs`, `DnsSpecialUseHandler.cs`, `DnsRecursiveResolver.cs`) | Resolved & Verified |
| **P5-19** | Exception-Driven Control Flow Across Wire Parsing, Name Validation, TCP Framing, Pool & Resolution Loops | High | `Resolution/DnsNameUtil.cs`, `Protocol/DnsWireProtocol.cs`, `Transport/*`, `Resolution/*`, `Hosting/DnsServerHost.cs` | Resolved & Verified |
| **P5-20** | Unthrottled Priority Scrapes Missing Requeue/10-Failure 10-Minute Deferral & Incorrect 75%/10m Refetch Rule | High | `Caching/DnsRecordCache.cs`, `Hosting/DnsCacheScrubberService.cs`, `Configuration/DnsCacheOptions.cs` | Resolved & Verified |
| **P5-21** | Multi-Line Per-Server `Upstream Stats` Emissions & `ScopeType=Request` vs `Internal` Attribution Hardening | Medium | `Hosting/DnsServerTelemetryService.cs`, `Transport/TcpServerWorker.cs`, `Hosting/DnsServerHost.cs` | Resolved & Verified |

---

## Detailed Defect Analysis & Design Evaluation

### P5-01: `DnsTcpConnectionPool` Race Condition on Replacement Worker Spawn Causing False `ObjectDisposedException`
- **Location**: `Transport/DnsTcpConnectionPool.cs` (`EnqueueToActiveOrReplacementWorker`, lines 284–290); `Transport/TcpServerWorker.cs` (`EnsureStarted`, `RunWorkerAsync`, lines 360–377)
- **Root Cause**:
  - In `DnsTcpConnectionPool.EnqueueToActiveOrReplacementWorker`, when an existing worker for an endpoint is unhealthy or absent, the pool constructs `replacement = new TcpServerWorker(...)`.
  - It then calls `replacement.EnsureStarted()` *before* enqueuing the calling query's `workItem`.
  - `EnsureStarted()` immediately launches `Task.Run(RunWorkerAsync)` on the thread pool.
  - In `RunWorkerAsync`, lines 360–377 check:
    ```csharp
    if (tcpClient is null && _inFlight.IsEmpty)
    {
        lock (_lifecycleLock)
        {
            if (_channel.Reader.TryPeek(out _)) continue;
            _accepting = false;
            _channel.Writer.TryComplete();
            _registry.TryRemove(...);
        }
        Log_ExitingNoSocket(_endPoint);
        break;
    }
    ```
  - On a newly spawned worker, `tcpClient` is initially `null` and `_inFlight` is empty. If the worker loop thread executes before the calling thread reaches `replacement.TryEnqueue(workItem)`, `_channel.Reader.TryPeek(out _)` returns `false`! The worker assumes it has no work, sets `_accepting = false`, completes its channel writer, and exits.
  - The calling thread then attempts `replacement.TryEnqueue(workItem)`. Because `_accepting == false`, `TryEnqueue` returns `false`, causing line 288 to throw:
    ```csharp
    throw new ObjectDisposedException(nameof(DnsTcpConnectionPool));
    ```
  - This matches the exact exception stack trace observed in user testing:
    `System.ObjectDisposedException: Cannot access a disposed object. Object name: 'DnsTcpConnectionPool' at EnqueueToActiveOrReplacementWorker`.
- **Solution**:
  1. In `EnqueueToActiveOrReplacementWorker`, call `replacement.TryEnqueue(workItem)` *before* calling `replacement.EnsureStarted()`. This guarantees that whenever `RunWorkerAsync` starts, at least one query item is already in the channel.
  2. Inside `RunWorkerAsync`, remove the premature startup exit check. A newly started worker should wait on `_channel.Reader.WaitToReadAsync()` rather than exiting when `tcpClient is null` on iteration 0.
  3. Never throw `ObjectDisposedException(nameof(DnsTcpConnectionPool))` from `EnqueueToActiveOrReplacementWorker` unless `_disposeState != 0`. If a worker write unexpectedly fails while the pool is alive, throw `IOException` or recreate the worker cleanly.
- **Side-Effect Check**: Eliminates transient worker startup races under high concurrency or reverse PTR queries without breaking socket replacement or shutdown draining.

---

### P5-02: Socket Operation Unreachable Network Errors & Lack of Server-Wide IPv6 Disable Option
- **Location**: `Configuration/DnsServerOptions.cs`, `Resolution/RootHints.cs`, `Resolution/DnsRecursiveResolver.cs`, `Hosting/DnsServerHost.cs`
- **Root Cause**:
  - In environments without IPv6 internet routes, attempting to connect to IPv6 upstream nameservers (such as Microsoft's trafficmanager IPv6 nameservers `[2603:1061:0:700::cc]:53` or `[2620:1ec:bda:700::4]:53` or IANA IPv6 root hints) triggers `SocketException: A socket operation was attempted to an unreachable network`.
  - The server currently has no unified switch to disable IPv6 globally across listener sockets, nameserver resolution, root hints, and client response records.
- **Solution**:
  1. Add `EnableIPv6` (`bool`, default `false` or configurable) to `DnsServerOptions` and `appsettings.json`.
  2. In `RootHints.Servers`: when `EnableIPv6 == false`, filter out all IPv6 root hint addresses (`AddressFamily.InterNetworkV6`), returning strictly IPv4 root servers.
  3. In `DnsRecursiveResolver.cs`:
     - Filter candidate nameserver IPs in referral glue, glueless NS resolution, and routing rules: if `!EnableIPv6 && ip.AddressFamily == AddressFamily.InterNetworkV6`, omit the IP from candidate queries.
     - When a client queries for `AAAA` (QType = 28) and `EnableIPv6 == false`: synthesize an immediate `NOERROR` NODATA response (with Authority SOA if available) and bypass upstream recursive lookup.
     - In all client responses: strip all `AAAA` records from Answer, Authority, and Additional sections when `EnableIPv6 == false`.
     - In `DnsCacheScrubberService`: omit `AAAA` from background domain scraping when `EnableIPv6 == false`.
  4. In `DnsServerHost.cs`: do not bind IPv6 listener sockets when `EnableIPv6 == false`.
- **Side-Effect Check**: Servers running on IPv4-only networks run with zero network-unreachable errors, zero IPv6 upstream connection attempts, and return compliant empty NODATA for AAAA queries.

---

### P5-03: Missing Upstream UDP Support with 500ms Fallback to Persistent TCP & Background Connection Retention
- **Location**: `Configuration/DnsUpstreamTcpOptions.cs` / `DnsResolutionOptions.cs`, `Resolution/DnsRecursiveResolver.cs`, `Transport/DnsTcpConnectionPool.cs`
- **Root Cause**:
  - The resolver currently queries upstream servers exclusively via TCP. In many networks, UDP queries resolve in single-digit milliseconds with lower overhead.
- **Solution**:
  1. Add `EnableUpstreamUdp` (`bool`, default `true` / configurable) to `DnsResolutionOptions`.
  2. When querying an upstream endpoint:
     - If `EnableUpstreamUdp == true`:
       1. Transmit DNS query packet over UDP first.
       2. Arm a 500ms fallback timer.
       3. If UDP response arrives within 500ms:
          - If `TC == 0` (not truncated), return UDP response immediately!
          - If `TC == 1` (truncated), immediately initiate TCP query (RFC 1035 fallback).
       4. If 500ms elapses without a UDP response:
          - Launch TCP query via `_pool.QueryEndPointAsync(...)`.
          - Race the pending UDP query against the active TCP query.
          - If UDP response arrives after TCP socket connect was initiated: return UDP response immediately to the client, while letting the TCP connection establishment complete in the background so the pooled TCP worker stays connected and cached for subsequent queries!
          - If TCP response arrives first: return TCP response.
     - If `EnableUpstreamUdp == false`: execute standard TCP query via `_pool.QueryEndPointAsync`.
- **Side-Effect Check**: Provides the speed of UDP while maintaining RFC 1035 truncation safety and keeping persistent TCP connection pools warm for follow-up queries.

---

### P5-04: Sequential / Hedged Query Latency on Multi-Server Candidate Pools
- **Location**: `Resolution/DnsRecursiveResolver.cs` (`QueryCandidatesWithHedgingAsync`)
- **Root Cause**:
  - Currently, when multiple candidate nameservers exist for a delegation or root hints, the resolver queries the first server, waits 450ms, queries the second server, etc. This introduces avoidable latency when the first candidate server is slow or dead.
- **Solution**:
  - Refactor candidate querying: when multiple upstream servers are available, dispatch queries to all candidate servers **simultaneously**!
  - Monitor completions using `Task.WhenAny`. Take the **first valid response** (not timeout, not connection error, matches transaction, passes validation).
  - Cancel redundant pending query tasks once a valid response arrives (allowing underlying TCP socket connect to complete in background for pooling).
  - If a candidate server fails, keep awaiting the remaining candidate servers until a valid response is received or all fail.
- **Side-Effect Check**: Dramatically lowers resolution latency for multi-homed zones and root hints while ensuring dead or dropping nameservers do not delay response delivery.

---

### P5-05: Missing Per-Upstream Endpoint Health Tickers (Success vs Problem Rates) & 1-Minute Telemetry Logging
- **Location**: `Resolution/DnsRecursiveResolver.cs`, `Hosting/DnsServerTelemetryService.cs`
- **Root Cause**:
  - There is currently no per-server tracking of upstream operational reliability (successful queries vs timeouts, disconnects, rejections).
- **Solution**:
  1. Implement a thread-safe `UpstreamEndpointStats` container:
     - `SuccessfulRequests` (`long`)
     - `FailedRequests` (`long` — timeouts, network unreachable, broken connection, SERVFAIL/FORMERR/REFUSED)
     - `TotalRequests` (`long`)
  2. Maintain a `ConcurrentDictionary<IPEndPoint, UpstreamEndpointStats>` in the resolver.
  3. Every minute in `DnsServerTelemetryService`, iterate across all contacted upstream servers and log structured statistics:
     `Upstream {EndPoint}: {SuccessfulRequests} successful, {FailedRequests} failed ({SuccessRate:0.#}% success rate)`.
- **Side-Effect Check**: Provides clear visibility into failing or slow upstream nameservers.

---

### P5-06: Lack of Priority Domain Disk Persistence (`PRIORITY_DOMAINS.txt`) & Startup Auto-Scrape
- **Location**: `Caching/DnsRecordCache.cs`, `Hosting/DnsCacheScrubberService.cs`
- **Root Cause**:
  - Priority domains are currently retained in memory only. Server restarts clear the priority list, requiring 10+ queries before high-value domains are prioritized and refreshed again.
- **Solution**:
  1. At startup in `DnsCacheScrubberService.StartAsync`:
     - Check if `PRIORITY_DOMAINS.txt` exists in working directory (`Environment.CurrentDirectory` / `AppContext.BaseDirectory`).
     - If found, read all non-empty lines, canonicalize domain names, add to `_priorityDomains` in `DnsRecordCache`, and immediately submit each domain to the background scrape channel!
     - The scrape worker will enumerate each domain's zone records and query/cache every record type individually.
  2. Every minute in `DnsCacheScrubberService`:
     - Snapshot the priority domain list from `_cache.GetPriorityDomains()`.
     - Write out `PRIORITY_DOMAINS.txt` (one domain per line).
- **Side-Effect Check**: Preserves priority domains across server restarts and warms critical domains immediately upon startup.

---

### P5-07: Incomplete Server-Wide DNSSEC Disable Gating (`DO` Ignore, Record Stripping, `AD=0`)
- **Location**: `Protocol/DnsWireProtocol.cs`, `Resolution/DnsRecursiveResolver.cs`, `Configuration/DnssecOptions.cs`
- **Root Cause**:
  - When `Dnssec.Enabled == false`, the server must completely disable DNSSEC: ignore client `DO` bit, never request DNSSEC upstream (`dnssecOk = false`), return no DNSSEC records (`RRSIG`, `NSEC`, `NSEC3`, `DS`, `DNSKEY`), strictly set `AD = 0`, and bypass crypto validation.
- **Solution**:
  1. In `DnsRecursiveResolver.cs`: when `!options.Dnssec.Enabled`, force `effectiveDnssecOk = false` and `skipDnssecValidation = true`.
  2. In `DnsWireProtocol.BuildWireResponse`: when `!options.Dnssec.Enabled`:
     - Treat `clientDnssecOk` as `false`.
     - Set `AD = 0` unconditionally.
     - Filter out all DNSSEC record types (`RRSIG`, `NSEC`, `NSEC3`, `DS`, `DNSKEY`) from Answer, Authority, and Additional sections.
- **Side-Effect Check**: Compliant with DNSSEC-disabled operational profiles.

---

### P5-08: Logger Background Worker Thread Unhandled Crash Risk & Token Lifecycle
- **Location**: `Logging/DnsServerLoggerProvider.cs`
- **Root Cause**:
  - In user's updated `DnsServerLoggerProvider.cs`, the calls to `RenderColoredEntry` and `RenderPlainEntry` are outside the `try/catch` block inside `ProcessLogQueue`. Any unhandled string or token parsing error would crash `_workerThread`, permanently killing all console and file logging.
  - In `Dispose()`, `_cts.Cancel()` was never called, and `_cts.Dispose()` could race with the worker thread.
  - In `IsNumericOrDurationOrIp`, if an empty token is checked, `token[0]` throws `IndexOutOfRangeException`.
- **Solution**:
  1. Wrap entry rendering and console writing in a unified `try/catch` inside `ProcessLogQueue`, logging fallback errors to `Console.Error`.
  2. Add bounds checks (`if (token.IsEmpty) return false;`) to token parsers.
  3. Properly cancel and dispose `_cts` after thread joins.
- **Side-Effect Check**: Prevents logging thread crashes under extreme spam or unusual input payloads.

---

### P5-09: Silent Universal Catches & Incomplete Contract Invariant Documentation
- **Location**: `Transport/TcpServerWorker.cs`, `Hosting/DnsServerHost.cs`, and other files
- **Root Cause**:
  - A small number of `try { ... } catch { }` blocks silently swallow exceptions without logging or rethrowing.
  - Contract invariants (preconditions and postconditions) need explicit XML doc comments with `<para><b>Contract:</b> ...</para>` and `<exception>` tags.
- **Solution**:
  - Replace empty catches with specific exception types and structured debug logging.
  - Add explicit precondition argument validation (`ArgumentNullException.ThrowIfNull`, etc.) and update XML documentation across all modified components.
- **Side-Effect Check**: Enhances reliability, debuggability, and API documentation consistency.

---

### P5-10: Unobserved UDP/TCP Race Task Exceptions & CTS Leak on Late-Cancellation in Dual-Transport Fallback
- **Location**: `Resolution/DnsRecursiveResolver.cs` (`QuerySingleEndpointTransportAsync`)
- **Root Cause**:
  - Identified during the second-pass code walk-through after initial Turn 5 implementation:
    1. When `parallelWinner == udpTask` inside `Task.WhenAny(udpTask, tcpTask)`, if `udpTask` faulted (e.g., `SocketException` after the 500ms fallback threshold), control fell through to awaiting `tcpTask.WaitAsync(cancellationToken)` without calling `ObserveTaskFault(udpTask)`, leaving `udpTask.Exception` unobserved until GC finalization.
    2. When `parallelWinner == tcpTask` (with TCP failing early) and control waited on `lateUdp = await udpTask.WaitAsync(cancellationToken)`, an incoming `OperationCanceledException` from caller/budget cancellation bypassed `udpCts.Dispose()` and left the background `tcpTask` fault unobserved.
- **Solution**:
  - Call `ObserveTaskFault(udpTask)` whenever `udpTask` finishes without winning (`TC=1` or fault).
  - Explicitly catch `OperationCanceledException` around `WaitAsync(cancellationToken)` awaits in `QuerySingleEndpointTransportAsync` to cancel/observe/dispose `udpCts` cleanly and call `ObserveTaskFault(tcpTask)`.
- **Side-Effect Check**: Guarantees zero `TaskScheduler.UnobservedTaskException` events and zero `CancellationTokenSource` leaks under concurrent race cancellation or upstream failures while still preserving background pooled TCP opens when UDP wins late.

---

### P5-11: Unmasked Client `DO` Local Flag & Residual `CDS`/`CDNSKEY` Passing When DNSSEC Globally Disabled
- **Location**: `Hosting/DnsServerHost.cs` (`ProcessQueryPacketAsync`), `Protocol/DnsWireProtocol.cs` (`ShouldIncludeRecordForClient`), `Resolution/DnsRecursiveResolver.cs`
- **Root Cause**:
  - `DnsServerHost.ProcessQueryPacketAsync` read raw `request.Edns?.DnssecOk ?? false` into `clientDnssecOk` without masking with `_options.Dnssec.Enabled`.
  - Record suppression when `!_options.Dnssec.Enabled` checked `DS` (`43`), `RRSIG` (`46`), `NSEC` (`47`), `DNSKEY` (`48`), `NSEC3` (`50`), and `NSEC3PARAM` (`51`), but omitted child delegation signer automation types `CDS` (`59`) and `CDNSKEY` (`60`) listed in `ScrapeTypes`.
- **Solution**:
  - Mask `clientDnssecOk = _options.Dnssec.Enabled && (request.Edns?.DnssecOk ?? false)` directly in `DnsServerHost.ProcessQueryPacketAsync`.
  - Add types `59` (`CDS`) and `60` (`CDNSKEY`) to all `Dnssec.Enabled == false` suppression filters in `DnsWireProtocol` and `DnsRecursiveResolver`.
- **Side-Effect Check**: Guarantees uniform DNSSEC suppression and zero stray DNSSEC maintenance records when `Dnssec.Enabled` is `false`.

---

## Turn 6 Deep Audit & Architectural Defect Analysis (`P5-12` – `P5-21`)

### P5-12: Legacy `UpstreamTcp` Naming, Obsolete Hedging Flags & Stale "TCP-Only" Contracts
- **Location**: `Configuration/DnsUpstreamTcpOptions.cs`, `Configuration/DnsServerOptions.cs`, `Configuration/DnsResolutionOptions.cs`, `Configuration/DnsServerOptionsValidator.cs`, `appsettings.json`, `Program.cs`, and XML docstrings across 12 source files.
- **Root Cause**:
  - Following Turn 5's addition of upstream UDP-first + TCP fallback, configuration still names the upstream transport section `UpstreamTcp` (`DnsUpstreamTcpOptions`) and stores `EnableUpstreamUdp` inside `Resolution` alongside dead hedging settings (`EnableUpstreamHedging`, `UpstreamHedgingDelay`) removed in `WS-4`.
  - Multiple docstrings and comments across `Program.cs`, `DnsTcpConnectionPool`, `DnsRoutingMatcher`, `DnsCacheScrubberService`, `DnsServerHost`, and `DnsServerTelemetryService` still advertise obsolete "TCP-only" behavior.
- **Solution**:
  1. Reorganize `Configuration/` by replacing `DnsUpstreamTcpOptions` with `DnsUpstreamOptions` bound at `DnsServer:Upstream`, relocating `EnableUdp` and `UdpFallbackDelay` alongside retry, backoff, TCP-rejection throttling, adaptive keep-alive, and DSO/dummy probe settings.
  2. Remove dead `EnableUpstreamHedging` / `UpstreamHedgingDelay` properties from `DnsResolutionOptions`, `appsettings.json`, `DnsServerOptionsValidator`, and `Program.cs`.
  3. Update all stale comments and XML docstrings accurately across the codebase.

---

### P5-13: Debug-Build Logger Threshold Bug Ignoring `Verbose=false`
- **Location**: `Program.cs` (`Main`, line 119).
- **Root Cause**:
  - Inside `#if DEBUG`, `builder.Logging.SetMinimumLevel(effectiveVerbose ? LogLevel.Trace : LogLevel.Trace);` evaluates to `LogLevel.Trace` on both branches of the ternary expression, completely ignoring `Logging.Verbose = false` in Debug builds.
- **Solution**:
  - Change the non-verbose DEBUG branch to `LogLevel.Debug` (`effectiveVerbose ? LogLevel.Trace : LogLevel.Debug`) while leaving RELEASE at `effectiveVerbose ? LogLevel.Debug : LogLevel.Information`.

---

### P5-14: Single-Pass Upstream Failure Handling Without Exponential Backoff or Aggressive Retries
- **Location**: `Resolution/DnsRecursiveResolver.cs` (`QueryCandidatesSimultaneouslyAsync`, `MarkEndpointUnreachable`).
- **Root Cause**:
  - Currently, if upstream servers fail (via `SERVFAIL`, `FORMERR`, `NOTIMP`, `REFUSED`, timeout, EOF/reset, `TC=1` loop, or socket errors), only a single race round runs across candidates before failing immediately.
  - Endpoint backoff applies a flat `45s` cooldown regardless of repeated failures instead of progressive exponential backoff.
- **Solution**:
  - Implement a dedicated `UpstreamTransportExecutor` + `UpstreamServerHealthManager` with configurable `MaxRetries` (default `3`, i.e., up to 4 full candidate passes within budget), jittered exponential backoff across retries and endpoint health (`BaseBackoffDuration * 2^(failures-1)` capped at `MaxBackoffDuration`), UDP-first transport preference with `UdpFallbackDelay` (500ms) parallel TCP fallback, and clear separation of retryable upstream error codes/drops so single upstream glitches never abort fulfillment prematurely.

---

### P5-15: Missing Per-Endpoint TCP Rejection Throttling & Adaptive Keep-Alive Interval Backoff
- **Location**: `Resolution/UpstreamServerHealthManager.cs` *(new)*, `Transport/TcpServerWorker.cs`, `Transport/DnsTcpConnectionPool.cs`.
- **Root Cause**:
  - Upstream nameservers that actively reject TCP connections (`SocketError.ConnectionRefused`, `NetworkUnreachable`, `HostUnreachable`) receive repeated connection attempts on every query rather than being flagged to avoid redundant TCP opens while preferring UDP and healthy peers.
  - Endpoints that repeatedly close idle TCP connections early or drop/time out TCP queries retain a static `IdleTimeout` (`120s`) and `KeepAliveInterval` (`25s`), triggering avoidable reconnect churn and broken-socket retries.
- **Solution**:
  - Track `ConsecutiveTcpRejections` per endpoint in `UpstreamServerHealthManager`: once reaching `TcpRejectionThreshold`, mark the endpoint as TCP-rejected for `TcpRejectionCooldown` and skip proactive/background TCP fallback opens (unless no non-rejected fallback exists on final retry), relying on UDP and healthy peers.
  - Track premature EOF socket lifetimes and consecutive TCP timeouts per endpoint to compute adaptive per-endpoint `AdaptiveIdleTimeout` and `AdaptiveKeepAliveInterval` (shrunk by `AdaptiveKeepAliveShrinkFactor` bounded by configurable floors, gradually recovering on sustained reuses).

---

### P5-16: `TcpServerWorker` Socketless Loop Retention on Initial `OpenSocketAsync` Failure
- **Location**: `Transport/TcpServerWorker.cs` (`RunWorkerAsync`, lines 284–383).
- **Root Cause**:
  - Line 367 checks `if (tcpClient is null && _inFlight.IsEmpty && connectionUsedYet)`. If the initial `OpenSocketAsync` throws (before `connectionUsedYet` ever becomes `true`), the worker remains alive spinning/sleeping for up to `IdleTimeout` with `tcpClient == null` even though no work is queued or in-flight.
- **Solution**:
  - Track `attemptedConnect = true` whenever socket open is attempted and allow clean worker exit whenever `tcpClient is null && _inFlight.IsEmpty && (connectionUsedYet || attemptedConnect)` after peeking `_channel.Reader` under `_lifecycleLock`.

---

### P5-17: `ResolveZoneEndPointsAsync` Glueless NS Cache Miss When `Dnssec.Enabled` Is `true`
- **Location**: `Resolution/DnsRecursiveResolver.cs` (`ResolveZoneEndPointsAsync`, lines 3554 and 3568).
- **Root Cause**:
  - When `Dnssec.Enabled == true`, positive `A`/`AAAA` lookups store cache entries partitioned under `dnssecOk: true` (`effectiveDnssecOk`). `ResolveZoneEndPointsAsync` checks only `dnssecOk: false`, missing cached NS address records and forcing redundant recursive glueless NS resolution loops.
- **Solution**:
  - Check `_cache.TryGetEntry(ns.HostName, 1/28, 1, dnssecOk: _options.Dnssec.Enabled, ...)` first with fallback to `dnssecOk: false`.

---

### P5-18: Monolithic 4,108-Line `DnsRecursiveResolver` Mixing Distinct Responsibilities
- **Location**: `Resolution/DnsRecursiveResolver.cs`.
- **Root Cause**:
  - A single 4,108-line file combines transport racing, UDP/TCP fallback, endpoint health state, RFC 6761/7686 special-use synthesis, cache enrichment/harvesting, and routed/predefined/iterative state machines.
- **Solution**:
  - Decompose cleanly into `Resolution/UpstreamServerHealthManager.cs`, `Resolution/UpstreamTransportExecutor.cs`, `Resolution/DnsSpecialUseHandler.cs`, and a streamlined `Resolution/DnsRecursiveResolver.cs` focused purely on query/cache/DNSSEC orchestration and chasing.

---

### P5-19: Exception-Driven Control Flow Across Wire Parsing, Name Validation, TCP Framing & Resolution Paths
- **Location**: `Resolution/DnsNameUtil.cs`, `Protocol/DnsWireProtocol.cs`, `Transport/TcpStreamFraming.cs`, `Transport/TcpServerWorker.cs`, `Transport/DnsTcpConnectionPool.cs`, `Resolution/DnsRecursiveResolver.cs`, `Hosting/DnsServerHost.cs`.
- **Root Cause**:
  - Expected data errors and network conditions currently allocate and throw exceptions purely for flow control: `ParseWireLabels` `try/catch` inside `NormalizeFqdn`/`DnsServerOptionsValidator`/`DnsCacheScrubberService`, `InvalidDataException` on malformed client/upstream packets, `ConnectionBrokenException` / `TimeoutException` inside `TcpServerWorker` -> `DnsTcpConnectionPool` -> `UpstreamTransportExecutor`, and `InvalidDataException` on alias loops or hop caps.
- **Solution**:
  - Introduce non-throwing `TryParseWireLabels`, `TrySubstituteDname`, `WireParseResult<T>` (`TryParseIncomingQuery`, `TryParseDnsResponse`, `TryEncodeDomainName`), explicit `TcpFrameReadStatus`, `TcpExchangeOutcome`, `UpstreamExchangeResult`, and `ResolveStepOutcome` structures so exceptions remain strictly reserved for OS socket boundaries and unrecoverable faults.

---

### P5-20: Unthrottled Priority Scrapes Missing Failure Requeue/10x-10m Deferral & Incorrect 75%/10m Refetch Rule
- **Location**: `Configuration/DnsCacheOptions.cs`, `Caching/DnsRecordCache.cs` (`GetPriorityRefreshTargets`, `EnqueueDomainScrape`), `Hosting/DnsCacheScrubberService.cs`.
- **Root Cause**:
  - Background scraping currently has no per-upstream requests-per-minute cap, silently swallows/drops domains whose scrapes fail upstream without requeueing to the end of the queue, and lacks the 10-consecutive-failure 10-minute deferral rule.
  - `GetPriorityRefreshTargets` uses a static `PriorityRefreshLeadTimeSeconds` (60s) window instead of refreshing at **75% of TTL elapsed OR 10 minutes prior to expiry** (whichever occurs first; strictly **75% elapsed** when total TTL < 10 minutes).
- **Solution**:
  - Add `MaxScrapeRequestsPerUpstreamPerMinute`, `MaxConsecutiveScrapeFailures` (`10`), `ScrapeFailureDeferralDuration` (`10m`), `PriorityRefetchTtlPercentElapsed` (`75`), and `PriorityRefetchMaxLeadTimeSeconds` (`600`) to `DnsCacheOptions`.
  - Gate scrape upstream queries via per-endpoint RPM permits in `UpstreamServerHealthManager` (never throttling live client queries).
  - Return structured scrape outcomes from `ScrapeDomainAllTypesAsync` so `DnsCacheScrubberService` resets streak on success/NXDOMAIN, force-requeues failed scrapes at the end of `_scrapeQueue` if `< 10` consecutive failures, and schedules `+10m` deferred re-enqueue on `10` consecutive failures.
  - Update `GetPriorityRefreshTargets` to apply `EffectiveTtlMs < maxLeadMs ? quarterRemainingMs : Math.Max(maxLeadMs, quarterRemainingMs)`.

---

### P5-21: Multi-Line `Upstream Stats` Telemetry & Request-Scope Attribution Audit
- **Location**: `Hosting/DnsServerTelemetryService.cs`, `Transport/TcpServerWorker.cs`, `Hosting/DnsServerHost.cs`.
- **Root Cause**:
  - `DnsServerTelemetryService` loops over `endpointStats` and emits one `LogLevel.Information` line per upstream server every minute rather than a single combined summary log.
  - Replacing pooled worker exception propagation with structured `TcpExchangeOutcome` / `UpstreamExchangeResult` must guarantee every client-triggered failure/timeout/retry retains `ScopeType=Request` (`EnableRequestLogging`-gated) while background probes/scrapes/refreshes retain `ScopeType=Internal`.
- **Solution**:
  - Emit **one single aggregate** `Upstream Stats` log message every 60 seconds summarizing all upstream endpoints (`Server=... Success=... Failed=... Total=... Rate=...%`).
  - Explicitly verify and preserve `DnsRequestContextAccessor` / `DnsLogScope` propagation across non-throwing worker/pool/executor boundaries.
