# Problems & Risk Analysis Report (`PROBLEMS-1.md`)

This document reports all logic bugs, concurrency races, RFC standards non-compliance issues, NativeAOT/SDK configuration defects, keep-alive gaps, and logging deficiencies identified during a full audit of the original single-file `Program.cs`, `appsettings.json`, and `InfinityOfficialNetwork.Utilities.DnsServer.csproj`. Each entry includes the root cause, proposed solution(s), and a verification assessment checking whether the fix works as expected or could introduce side effects.

---

## Summary Index

| ID | Category | Severity | Component |
|---|---|---|---|
| P-01 | Project / NativeAOT / Packaging | High | `.csproj` |
| P-02 | Configuration Precedence & CLI Parsing | Medium | `Program.cs`, `DnsServerOptionsValidator` |
| P-03 | Missing Dummy Query Keep-Alive & DSO Retry Loop | High | `TcpServerWorker`, `DnsTcpConnectionPool`, `DnsServerOptions` |
| P-04 | Negotiated Server Idle Timeout vs. Local Eviction & Keep-Alive Cadence | High | `TcpServerWorker`, `DnsTcpConnectionPool` |
| P-05 | Broken Connection Timeout Reset (`_consecutiveTimeouts` Dead Code) | High | `DnsTcpConnectionPool`, `TcpServerWorker` |
| P-06 | Retry Timeout Budget Reset & Dropped Channel Item Timeout | Medium | `DnsTcpConnectionPool`, `TcpServerWorker` |
| P-07 | TCP Client Shutdown `SemaphoreSlim` / `NetworkStream` Disposal Race | High | `DnsServerHost` |
| P-08 | Upstream Hedging CTS Disposal Race, Cancelled `onSent`, & `isLast` Tracking | High | `DnsRecursiveResolver` |
| P-09 | RFC 4035 `DS` Resolution, Hop-0 `NXDOMAIN`+`CNAME`, & Bailiwick Filtering | High | `DnsRecursiveResolver` |
| P-10 | Escaped Name Canonicalization & Space Trimming | Medium | `DnsNameUtil`, `DnsWireProtocol` |
| P-11 | Partial RRSet Emission on UDP Truncation (RFC 2181 §9) | Medium | `DnsWireProtocol` |
| P-12 | Logging Scope Gaps, Duplicate Scope Keys, & Release Cache Visibility | Medium | `DnsServerHost`, `DnsRecordCache`, `TcpServerWorker`, `Program` |

---

## Detailed Findings

### P-01: `.csproj` Version Mismatch, NativeAOT Configuration Binding Failure, and Missing `appsettings.json` Output Copy
- **Location**: `InfinityOfficialNetwork.Utilities.DnsServer.csproj`
- **Problem**:
  1. `<TargetFramework>net10.0</TargetFramework>` is paired with `<PackageReference Include="Microsoft.Extensions.Hosting" Version="11.0.0" />`, which targets .NET 11 instead of .NET 10.
  2. `<PublishAot>True</PublishAot>` and `<PublishTrimmed>True</PublishTrimmed>` are enabled, but `<EnableConfigurationBindingGenerator>true</EnableConfigurationBindingGenerator>` is missing. Calling `.BindConfiguration("DnsServer")` without the source generator relies on runtime reflection (`ConfigurationBinder`), emitting `IL2026`/`IL3050` warnings and failing under NativeAOT/trimming.
  3. Because the SDK is `Microsoft.NET.Sdk` (not `Microsoft.NET.Sdk.Web`), `appsettings.json` is not copied to `AppContext.BaseDirectory` by default. `Program.Main` checks `Path.Combine(AppContext.BaseDirectory, "appsettings.json")`, which will be absent from build/publish outputs unless explicitly copied.
- **Possible Solutions**:
  - *Option A (Recommended)*: Set `Microsoft.Extensions.Hosting` to `10.0.0`, enable `<EnableConfigurationBindingGenerator>true</EnableConfigurationBindingGenerator>`, and add `<None Update="appsettings.json"><CopyToOutputDirectory>PreserveNewest</CopyToOutputDirectory></None>`.
  - *Option B*: Disable `PublishAot`/`PublishTrimmed`. (Rejected: defeats the project's AOT target.)
- **Side-Effect & Compatibility Check**:
  - `DnsServerOptions` uses simple primitives, `TimeSpan`, `DnsResolutionMode`, and `List<string>`, all of which are natively supported by the .NET 10 Configuration Binding Source Generator without reflection. No side effects.

---

### P-02: Inverted Configuration Precedence, Unsafe CLI Flag Parsing, and IPv4-Mapped Loopback Check
- **Location**: `Program.Main`, `DnsServerOptionsValidator`
- **Problem**:
  1. `Host.CreateApplicationBuilder(hostArgs)` loads `appsettings.json`, environment variables, and command-line args in standard precedence order. Calling `builder.Configuration.AddJsonFile(baseSettingsPath, ...)` *afterward* appends `appsettings.json` to the end of `Configuration.Sources`, causing `appsettings.json` to override environment variables and CLI arguments.
  2. `FilterHostArgs` unconditionally increments `i++` after `--host`, `--udp-port`, etc., even if no value follows or the next token is another flag (e.g., `--host --verbose` consumes `--verbose` as the host value). Invalid `--udp-port`/`--tcp-port`/`--mode` values are silently ignored instead of reporting an error.
  3. `DnsServerOptionsValidator` checks `IPAddress.IsLoopback(ep.Address)` without mapping IPv4-mapped IPv6 (`::ffff:127.0.0.1`), where `IPAddress.IsLoopback` returns `false`, and `TryParseUpstreamIpEndPoint` silently rewrites an explicit `:0` port (`"1.1.1.1:0"`) to `53`.
- **Possible Solutions**:
  - *Option A (Recommended)*: Only add `baseSettingsPath` if it differs from `ContentRootPath/appsettings.json` and insert it *before* environment/CLI sources in `builder.Configuration.Sources`. Validate CLI values strictly and normalize IPv4-mapped IPv6 addresses in `DnsServerOptionsValidator`, rejecting explicit port `0`.
  - *Option B*: Leave `AddJsonFile` at the end. (Rejected: breaks 12-factor env-var overrides.)
- **Side-Effect & Compatibility Check**:
  - Inserting `JsonConfigurationSource` at index 0 (or after existing JSON sources) preserves standard .NET Host precedence where CLI > Env Vars > `appsettings.json`. Rejecting invalid CLI flags prevents silent misconfiguration at startup.

---

### P-03: Missing Dummy Keep-Alive Query Option and Repeated DSO Probe Failures Killing Cached Sockets
- **Location**: `TcpServerWorker`, `DnsTcpConnectionPool`, `DnsServerOptions`, `appsettings.json`
- **Problem**:
  1. Upstream keep-alive relies solely on OS TCP `KeepAlive` options (which send empty TCP ACKs that do **not** reset application-layer DNS idle timers) and RFC 8490 DSO KeepAlive (`Opcode=6`).
  2. Most public resolvers (`1.1.1.1`, `8.8.8.8`), root servers, and authoritative nameservers do not support RFC 8490 DSO; many return `NOTIMP`/`FORMERR` or immediately close the TCP connection on `Opcode=6`. Once DSO fails, `dsoState` becomes `Unsupported` and no application-layer keep-alive is ever sent again on that socket.
  3. Worse, `dsoState` is local to each `TcpServerWorker` instance. When a server closes the socket on a DSO probe, the worker exits, the next query creates a new worker with `dsoState = Untested`, and 25 seconds later it sends DSO again and kills the new connection.
  4. There is no `appsettings.json` setting to send a standard lightweight DNS dummy query at a configurable frequency to keep cached TCP connections alive.
- **Possible Solutions**:
  - *Option A (Recommended)*:
    - Add `EnableDummyKeepAliveQuery` (bool), `DummyKeepAliveQueryInterval` (TimeSpan), `DummyKeepAliveQueryName` (string, default `"."`), and `DummyKeepAliveQueryType` (string, default `"NS"`) to `DnsServerOptions` and `appsettings.json`.
    - Cache DSO-unsupported endpoints (with TTL) in `DnsTcpConnectionPool` so subsequent workers to the same endpoint do not repeatedly kill fresh sockets with DSO probes.
    - When a connection is idle and either `EnableDsoKeepAliveProbe` is false or DSO is unsupported for that endpoint, send a standard `RD=0` DNS-over-TCP dummy query if `EnableDummyKeepAliveQuery` is enabled, awaiting the reply in `_inFlight` as an internal probe.
  - *Option B*: Send both DSO and dummy queries unconditionally. (Rejected: unnecessary traffic when DSO succeeds.)
- **Side-Effect & Compatibility Check**:
  - Sending `. IN NS` with `RD=0` is valid on root, TLD, authoritative, and recursive servers (no recursion triggered), resets the server's DNS inactivity timer, and detects half-open/dead sockets early. Updating `_lastKeepAliveTicks` on both real queries and probes prevents redundant dummy queries during active traffic.

---

### P-04: Server-Negotiated Idle Timeout Overwrites Local Eviction Timeout and Breaks Keep-Alive Timing
- **Location**: `TcpServerWorker`, `DnsTcpConnectionPool.SendViaWorkerWithRetryAsync`
- **Problem**:
  1. When an upstream server returns RFC 7828 `edns-tcp-keepalive` (e.g., `10s`) or RFC 8490 DSO `InactivityTimeout`, the worker overwrites `_idleTimeoutMs` directly.
  2. If the server advertises a timeout shorter than `UpstreamKeepAliveInterval` / `DummyKeepAliveQueryInterval` (e.g., 10s vs 25s), `TcpServerWorker` shuts down the connection at 10s instead of sending a keep-alive probe *before* 10s to keep the connection alive up to `UpstreamIdleTimeout`.
  3. Conversely, if a server advertises a very long timeout (e.g., 600s), `_idleTimeoutMs` overrides the user's configured `UpstreamIdleTimeout` (120s), holding idle sockets longer than configured.
- **Possible Solutions**:
  - *Option A (Recommended)*: Separate `_localIdleTimeoutMs` (configured `UpstreamIdleTimeout`) from `_serverIdleTimeoutMs` (negotiated RFC 7828 / RFC 8490 timeout, unless `0` which still triggers immediate graceful close). When keep-alive probing (DSO or dummy query) is active, clamp the effective keep-alive interval to `Math.Min(configuredIntervalMs, Math.Max(1000, _serverIdleTimeoutMs * 2 / 3))` so probes always fire before the upstream idle deadline, while keeping local idle eviction governed by `UpstreamIdleTimeout`. When no application-layer keep-alive is enabled, cap local eviction at `Math.Min(_localIdleTimeoutMs, _serverIdleTimeoutMs)`.
- **Side-Effect & Compatibility Check**:
  - Ensures cached connections stay alive for the full configured `UpstreamIdleTimeout` even against upstreams with short RFC 7828 timeouts (e.g. 10–15s), while still honoring `timeout=0` close signals immediately.

---

### P-05: Consecutive Timeout Socket Reset Logic Is Unreachable Dead Code
- **Location**: `DnsTcpConnectionPool.SendViaWorkerWithRetryAsync`, `TcpServerWorker.SweepExpiredInFlightItems`
- **Problem**:
  1. In `SendViaWorkerWithRetryAsync`, both caller cancellation and per-query `timeoutCts` expiration catch `OperationCanceledException` and call `workItem.MarkCancelled()`, setting `_cancelled = 1`.
  2. `TcpServerWorker.SweepExpiredInFlightItems` only increments `_consecutiveTimeouts` when `!item.IsCancelled && !item.IsInternalProbe`.
  3. Because `MarkCancelled()` already set `_cancelled = 1` when `queryTimeout` expired, `_consecutiveTimeouts` is **never** incremented on real timeouts, so blackholed/hung TCP connections are never reset after 2 consecutive timeouts.
  4. Additionally, if an item in `_channel` expires before dispatch (`Environment.TickCount64 > item.DeadlineTicks`), `RunWorkerAsync` skips it without completing `item.Completion`.
- **Possible Solutions**:
  - *Option A (Recommended)*: Split `MarkCancelled()` into `MarkCallerCancelled()` (sets `_cancelled = 1`) and `MarkTimedOut()` (records `_timedOut = 1` and fails `Completion` with `TimeoutException` without suppressing `_consecutiveTimeouts`). Update `SweepExpiredInFlightItems` to increment `_consecutiveTimeouts` whenever `item.IsTimedOut || (!item.IsCancelled && now > item.DeadlineTicks)`. Also set `TimeoutException` on expired items skipped from `_channel`.
- **Side-Effect & Compatibility Check**:
  - Caller cancellations (such as hedging runner-up cancellation) still do not falsely penalize a healthy connection, while genuine upstream query timeouts reliably trigger the 2-strike socket reset.

---

### P-06: Retry Loop Grants Full Timeout Budget After `ConnectionBrokenException`
- **Location**: `DnsTcpConnectionPool.SendViaWorkerWithRetryAsync`
- **Problem**:
  - If attempt #0 fails with `ConnectionBrokenException` after 2.0s (of a 2.5s `UpstreamQueryTimeout`), attempt #1 creates a brand-new `timeoutCts` for another full 2.5s, allowing a single exchange to consume nearly 2x `UpstreamQueryTimeout`.
- **Possible Solutions**:
  - *Option A (Recommended)*: Compute a single `exchangeDeadlineTicks` before the retry loop and bound attempt #1's `timeoutCts` to the remaining time (throwing `TimeoutException` immediately if `<= 0`).
- **Side-Effect & Compatibility Check**:
  - Keeps per-exchange timeouts strictly predictable while still allowing fast reconnect retries when a pooled socket closes at idle (`0–50ms` elapsed).

---

### P-07: `SemaphoreSlim` and `NetworkStream` Disposal Race on Client TCP Shutdown
- **Location**: `DnsServerHost.HandleTcpClientSafeAsync`, `DnsServerHost.HandleTcpFrameSafeAsync`
- **Problem**:
  1. Inside `HandleTcpClientSafeAsync`, `stream`, `writeLock`, and `perConnPipelineLimit` are declared with `using` around the read loop and `Task.WhenAll(remaining).WaitAsync(30s, serverToken)`. If `serverToken` is canceled (shutdown) or the 30s wait times out, `WaitAsync` throws and the `using` blocks immediately dispose `perConnPipelineLimit`, `writeLock`, and `stream` while `HandleTcpFrameSafeAsync` tasks are still running—causing `ObjectDisposedException` inside `finally { perConnPipelineLimit.Release(); }` and `WriteTcpFramedResponseAsync`.
  2. `inFlightClientTasks[frameTask] = 0;` is added *after* `HandleTcpFrameSafeAsync` begins executing; if `frameTask` completes synchronously, `ContinueWith(... TryRemove ...)` executes before the add, leaving the completed task in the dictionary until connection teardown.
- **Possible Solutions**:
  - *Option A (Recommended)*: Track an atomic active-handler count (`Interlocked`), close the `TcpClient`/`NetworkStream` on shutdown or read-loop exit only after all active frame handlers finish (using a connection-scoped `CancellationTokenSource` or waiting for `WhenAll` with `CancellationToken.None` after a bounded shutdown wait, and only disposing `writeLock` / `perConnPipelineLimit` when the active handler count drops to zero or safely guarding disposal). Register each task in `inFlightClientTasks` using `reqId` *before* attaching the `finally` removal inside `HandleTcpFrameSafeAsync`.
- **Side-Effect & Compatibility Check**:
  - Eliminates `ObjectDisposedException` during graceful shutdown and prevents dictionary leaks on synchronous completion.

---

### P-08: Upstream Hedging Premature `CancellationTokenSource` Disposal & Stale Candidate Checks
- **Location**: `DnsRecursiveResolver.QueryCandidatesWithHedgingAsync`, `DnsRecursiveResolver.QueryOneEndpointAsync`
- **Problem**:
  1. When `winnerTask` succeeds during hedged execution, `runnerUpCts.Cancel()` is called and `QueryCandidatesWithHedgingAsync` immediately `return`s, exiting `using var primaryCts` and `using var hedgeCts`. Because `runnerUpTask` is not awaited, `runnerUpCts` is disposed while `runnerUpTask` may still be calling `CancellationTokenSource.CreateLinkedTokenSource(cancellationToken)` in `SendViaWorkerWithRetryAsync`, throwing an `ObjectDisposedException`.
  2. If `cancellationToken` cancels `delayTask` during `Task.WhenAny(primaryTask, delayTask)`, execution falls through to launch `hedgeTask` with an already-canceled token and increments `queriesSent` (`onSent()`) before cancellation is observed.
  3. `primaryIsLast` is fixed to `false` during hedging even if `hedgeEp` fails and `primaryEp` ends up as the last candidate.
- **Possible Solutions**:
  - *Option A (Recommended)*: Check `cancellationToken.ThrowIfCancellationRequested()` immediately after `Task.WhenAny(primaryTask, delayTask)` and at the top of `QueryOneEndpointAsync` before logging/`onSent()`. Do not use `using` on `primaryCts`/`hedgeCts` if returning early; instead dispose `runnerUpCts` inside `runnerUpTask.ContinueWith(..., TaskScheduler.Default)` after `runnerUpTask` completes!
- **Side-Effect & Compatibility Check**:
  - Guarantees `runnerUpCts` outlives `runnerUpTask` without blocking the winning response path, and avoids phantom `queriesSent` counts on cancellation.

---

### P-09: RFC 4035 `DS` Resolution Bug, Hop-0 `NXDOMAIN`+`CNAME`, and Out-of-Bailiwick Answer Leakage
- **Location**: `DnsRecursiveResolver` (`FindClosestDelegation`, `ExecuteIterativeLookupAsync`, `ResolveWithChasingAsync`, `TryExtractReferral`)
- **Problem**:
  1. **RFC 4035 §3.1.4.1 (`DS` Type 43)**: `DS` records reside in the **parent** zone, not the child zone. If `example.com` is already in `_delegations`, `FindClosestDelegation("example.com")` returns `example.com`'s child servers and queries them for `example.com DS`, yielding a false `NODATA`. Furthermore, if `TryExtractReferral` sees a referral for `chosenCut == qname` while resolving `DS`, it descends into the child zone instead of keeping the query at the parent.
  2. **Hop-0 `NXDOMAIN` with `CNAME`**: In `ResolveWithChasingAsync`, when `rcode == 3` and `accumulatedCnames.Count == 0`, the method returns `msg` immediately before checking `inlineCname`. If a server returns `RCODE=3` alongside an in-bailiwick `CNAME` pointing out-of-bailiwick, chasing stops prematurely.
  3. **Out-of-Bailiwick Answer Leakage**: When `accumulatedCnames.Count == 0` and `directMatches` succeeds in iterative mode, `ResolveWithChasingAsync` returns the raw `msg`, which can still contain out-of-bailiwick records injected into `msg.Answers`.
- **Possible Solutions**:
  - *Option A (Recommended)*:
    - When `qtype == 43 (DS)` and `qname != "."`, start `FindClosestDelegation` at `DnsNameUtil.GetParentDomain(qname)` and disallow `TryExtractReferral` from descending to `chosenCut == qname` when `qtype == 43`.
    - Check `inlineCname` on `rcode == 3` regardless of `accumulatedCnames.Count`.
    - Filter `msg.Answers` to in-bailiwick records (`IsSubdomainOrEqual(r.Name, answeringCut)`) before returning direct matches when `answeringCut != "."`.
- **Side-Effect & Compatibility Check**:
  - Fixes `DS` queries for cached delegated zones while keeping normal zone delegation behavior unchanged. Predefined upstream forwarding (`answeringCut == "."`) continues to return all answers cleanly.

---

### P-10: Escaped Label Canonicalization and Space Trimming Mismatch
- **Location**: `DnsNameUtil.NormalizeFqdn`, `DnsWireProtocol.EscapeDnsLabel`
- **Problem**:
  1. `NormalizeFqdn` only calls `ToLowerInvariant()` when backslashes are present, failing to canonicalize decimal/character escapes (e.g., `\065.example.com` vs `a.example.com`).
  2. `EscapeDnsLabel` only escapes bytes `< 0x20` or `>= 0x7F`, leaving literal space `0x20` unescaped. Subsequent `.Trim()` calls in `NormalizeFqdn` and `ParseWireLabels` strip leading/trailing spaces, corrupting wire labels that contain spaces.
- **Possible Solutions**:
  - *Option A (Recommended)*: Escape `b <= 0x20` (including space as `\032`) in `EscapeDnsLabel`, and when `trimmed.IndexOf('\\') >= 0` in `NormalizeFqdn`, canonicalize via `BuildCanonicalSuffixKey(ParseWireLabels(trimmed), 0)` (with a safe fallback to `ToLowerInvariant()` for malformed inputs).
- **Side-Effect & Compatibility Check**:
  - Guarantees consistent cache keys and bailiwick comparisons for arbitrary RFC 1035 wire labels.

---

### P-11: Partial RRSet Emission on UDP Truncation (RFC 2181 §9)
- **Location**: `DnsWireProtocol.BuildWireResponse`
- **Problem**:
  - `Additionals` uses `WriterCheckpoint` rollback per RRSet, whereas `Answers` and `Authorities` write one RR at a time. If a multi-record Answer or Authority RRSet partially fits before hitting `rrBudget`, a partial RRSet is written alongside `TC=1`.
- **Possible Solutions**:
  - *Option A (Recommended)*: Group `Answers` and `Authorities` by `(NormalizeFqdn(Name), Type, RawClass)` (LINQ `GroupBy` preserves first-seen RRSet order, keeping CNAME chains intact) and commit each RRSet atomically via `WriterCheckpoint` + `RollbackTo` on overflow, setting `truncated = true`.
- **Side-Effect & Compatibility Check**:
  - Preserves CNAME chain order while ensuring no partial RRSet is ever emitted on truncated UDP responses.

---

### P-12: Logging Scope Gaps, Nested Console Duplication, and Release Cache Observability
- **Location**: `Program`, `DnsServerHost`, `DnsRecordCache`, `DnsTcpConnectionPool`, `TcpServerWorker`, `DnsRequestContextAccessor`
- **Problem**:
  1. Accept loops (`RunUdpAcceptLoopAsync`, `RunTcpAcceptLoopAsync`), `Program.Main`, `DnsTcpConnectionPool.DisposeAsync`, and `TcpServerWorker` keep-alive/background operations lack explicit internal scope identifiers (`ScopeType=Internal`, `InternalScope=...`).
  2. `HandleTcpClientSafeAsync` pushes `ConnectionId`/`Transport`/`ClientEndPoint` into `ILogger.BeginScope`, and `DnsRequestContextAccessor.Push` repeats those same three keys in `deltaScope`, cluttering `SimpleConsole` output with duplicate scope lines.
  3. `DnsRecordCache` only logs under `#if DEBUG` (`LogTrace`), leaving cache stores, credibility rejections, expiry removals, and evictions silent in Release `--verbose` (`LogDebug`).
- **Possible Solutions**:
  - *Option A (Recommended)*: Standardize `ScopeType=Internal` + `InternalScope=...` across all non-request background/lifecycle scopes, pass only the delta keys (`RequestId`) to `ILogger.BeginScope` when connection scope is already active (while keeping full merged scope in `DnsRequestContextAccessor.CurrentScopeObject`), add `LogDebug` cache/wire diagnostics, and document the complete logging contract in `LOGGING.md`.
- **Side-Effect & Compatibility Check**:
  - Every log message in the system now carries either a clear client request scope or an explicit internal scope with full structured context.
