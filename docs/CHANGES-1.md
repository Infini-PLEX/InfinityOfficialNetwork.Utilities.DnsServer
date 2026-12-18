# Change Log & Impact Analysis (`CHANGES-1.md`)

This document catalogs all architectural, functional, reliability, standards-compliance, security, and documentation changes applied to transform the single-file `Program.cs` (`CompliantTcpDnsServer`) into the modular .NET 10 `InfinityOfficialNetwork.Utilities.DnsServer` codebase.

---

## 1. Architectural Refactoring & File Modularization

### Change: Single-File Monolith Split into Nested Namespaces (1 Class/Type per File)
- **What Changed**:
  - Replaced the monolithic 6,633-line single file with 41 modular `.cs` files organized under domain-specific nested namespaces under `InfinityOfficialNetwork.Utilities.DnsServer`:
    - `InfinityOfficialNetwork.Utilities.DnsServer` (`Program.cs`)
    - `.Configuration` (`DnsResolutionMode`, `DnsServerOptions`, `DnsServerOptionsValidator`)
    - `.Logging` (`DnsLogScope`, `DnsRequestContextAccessor`)
    - `.Models` & `.Models.RData` (`DnsHeader`, `EdnsInfo`, `DnsQuestion`, `DnsQuerySpec`, `IncomingDnsQuery`, `DnsResourceRecord`, `DnsMessage`, `DnsQueryResult`, `RecursiveResolutionResult`, `WireResponsePacket`, `DnsServerKey`, `DnsRDataDetails`, and 10 sealed RDATA records in `RDataRecords.cs`)
    - `.Protocol` (`DnsTypes`, `DnsWireProtocol`)
    - `.Caching` (`CredibilityRank`, `CachedResultKind`, `CachedRecordResult`, `NsTarget`, `DnsRecordCacheStats`, `IDnsRecordCache`, `DnsRecordCache`)
    - `.Transport` (`ConnectionBrokenException`, `ConnectionSnapshot`, `TcpStreamFraming`, `TcpQueryWorkItem`, `IDnsTcpConnectionPool`, `DnsTcpConnectionPool`, `TcpServerWorker`)
    - `.Resolution` (`DnsNameUtil`, `RootHints`, `IDnsRecursiveResolver`, `DnsRecursiveResolver`)
    - `.Hosting` (`DnsServerTelemetryService`, `DnsServerHost`)
- **Justification**: Enforces single-responsibility boundaries, clear interface contracts, clean dependency flow (`Configuration`/`Logging`/`Models` → `Protocol`/`Caching`/`Transport`/`Resolution` → `Hosting` → `Program`), and maintainability.
- **Affected Systems**: Entire solution structure, DI registrations (`Program.cs`), and namespace imports.

---

## 2. Project File, NativeAOT Binding, Configuration & CLI (`P-01`, `P-02`)

### Change 2.1: `.csproj` .NET 10 Package Alignment, AOT Source Generator & Config Copy
- **What Changed** (`InfinityOfficialNetwork.Utilities.DnsServer.csproj`):
  - Corrected `Microsoft.Extensions.Hosting` package version from `11.0.0` to `10.0.0` matching `<TargetFramework>net10.0</TargetFramework>`.
  - Added `<EnableConfigurationBindingGenerator>true</EnableConfigurationBindingGenerator>` to compile `.BindConfiguration("DnsServer")` without runtime reflection under `<PublishAot>True</PublishAot>` and `<PublishTrimmed>True</PublishTrimmed>`.
  - Added `<CopyToOutputDirectory>PreserveNewest</CopyToOutputDirectory>` for `appsettings.json`.
- **Justification**: Eliminates package restore mismatches, `IL2026`/`IL3050` AOT trimming crashes at options binding, and missing configuration files in published output directories.
- **Affected Systems**: Build/publish pipeline, `HostApplicationBuilder` options binding, `appsettings.json` loading.

### Change 2.2: Fixed Configuration Source Precedence & Strict CLI Validation
- **What Changed** (`Program.cs`, `Configuration/DnsServerOptionsValidator.cs`):
  - Only adds `AppContext.BaseDirectory/appsettings.json` when it differs from `ContentRootPath/appsettings.json`, inserting it *after* JSON sources and *before* environment-variable and CLI sources in `builder.Configuration.Sources`.
  - Replaced permissive CLI parsing with `TryParseCliOverrides` and `TryMatchCliFlag`, failing immediately (exit code `1`) on missing flag arguments, flags consumed as values (`--host --verbose`), invalid UDP/TCP ports (`<1` or `>65535`), or unrecognized `--mode` enum names.
  - Updated `DnsServerOptionsValidator`: normalizes IPv4-mapped IPv6 (`::ffff:127.0.0.1`) before checking loopback self-loops (`IsLoopback`), rejects explicit port `0` (`1.1.1.1:0`), and validates dummy keep-alive QNAME/QTYPE settings.
- **Justification**: Restores standard .NET 12-factor configuration precedence (`CLI > Env Vars > appsettings.json`), eliminates silent flag misconfiguration, and closes IPv4-mapped loopback self-loop bypasses.
- **Affected Systems**: Startup bootstrapping (`Program.Main`), environment/CLI overrides, and `DnsServerOptionsValidator`.

---

## 3. Upstream TCP-Only Transport & Keep-Alive / Dummy Query Probing (`P-03`, `P-04`, `P-05`, `P-06`)

### Change 3.1: Configurable Lightweight Dummy DNS Keep-Alive Queries & DSO Unsupported Cache
- **What Changed** (`appsettings.json`, `Configuration/DnsServerOptions.cs`, `Protocol/DnsTypes.cs`, `Transport/DnsTcpConnectionPool.cs`, `Transport/TcpServerWorker.cs`):
  - Added `appsettings.json` + `DnsServerOptions` settings: `EnableDummyKeepAliveQuery` (`true`), `DummyKeepAliveQueryInterval` (`"00:00:20"`), `DummyKeepAliveQueryName` (`"."`), and `DummyKeepAliveQueryType` (`"NS"`), backed by `DnsTypes.TryParseRecordType`.
  - Added a 30-minute per-endpoint DSO-unsupported cache (`_dsoUnsupportedUntil` in `DnsTcpConnectionPool`) so upstreams rejecting/dropping RFC 8490 `Opcode=6` DSO frames are remembered across worker rebuilds instead of repeatedly killing new cached TCP connections.
  - Implemented `TcpServerWorker.SendDummyQueryKeepAliveAsync`: sends an internal `RD=0` TCP DNS query (default `. IN NS`) when DSO is disabled or unsupported, tracks the request in `_inFlight`, falls back to non-EDNS if rejected (`FORMERR`/`NOTIMP`/`BADVERS`), parses RFC 7828 keepalive responses, and treats timeouts/IO resets as broken sockets ready for recycling.
- **Justification**: OS TCP keep-alive ACKs alone do not reset application-layer DNS server idle timers, and public/root/authoritative servers commonly reject or close sockets on RFC 8490 DSO (`Opcode=6`). Dummy DNS queries reliably keep cached upstream TCP connections alive and detect half-open sockets early.
- **Affected Systems**: Configuration schema, `DnsTypes`, `DnsTcpConnectionPool`, and `TcpServerWorker`.

### Change 3.2: Separation of Server-Negotiated Idle Timeout vs. Local Eviction Retention & Keep-Alive Clamping
- **What Changed** (`Transport/TcpServerWorker.cs`):
  - Separated `_localIdleTimeoutMs` (`UpstreamIdleTimeout`) from `_serverIdleTimeoutMs` (`RFC7828-Negotiated` / `RFC8490-DSO`), keeping RFC 7828 `timeout=0` immediate close behavior intact.
  - Added `GetEffectiveIdleTimeoutMs` and `GetKeepAliveProbeModeAndInterval`: when application-layer keep-alive (DSO or dummy query) is active, the probe interval is clamped to `Math.Min(configuredIntervalMs, Math.Max(1000, _serverIdleTimeoutMs * 2 / 3))` while retaining local idle pooling up to `UpstreamIdleTimeout`.
- **Justification**: Prevents short server-advertised timeouts (e.g., 10s RFC 7828) from prematurely evicting cached sockets before keep-alive probes fire, while respecting `UpstreamIdleTimeout` when servers advertise longer windows.
- **Affected Systems**: `TcpServerWorker` keep-alive scheduling, `ConnectionSnapshot.IdleTimeout`, and `DnsTcpConnectionPool`.

### Change 3.3: Fix Consecutive-Timeout Socket Reset Dead Code & Bounded Shared Retry Budgets
- **What Changed** (`Transport/TcpQueryWorkItem.cs`, `Transport/DnsTcpConnectionPool.cs`, `Transport/TcpServerWorker.cs`):
  - Replaced single `MarkCancelled()` with distinct `MarkCallerCancelled()` and `MarkTimedOut(string message)` flags (`IsTimedOut` vs `IsCancelled`).
  - Updated `TcpServerWorker.SweepExpiredInFlightItems` to increment `_consecutiveTimeouts` on genuine non-probe expirations (`item.IsTimedOut || now > item.DeadlineTicks`), activating the 2-strike hung-connection reset.
  - Fixed expired queued `_channel` items in `RunWorkerAsync` so they complete `item.Completion` with `TimeoutException` rather than silently stalling callers.
  - Bounded `SendViaWorkerWithRetryAsync` across both attempt #0 and reconnect attempt #1 using a single `exchangeDeadlineTicks` budget. Also scoped `Span<byte>` inside `SendDsoKeepAliveProbeAsync` cleanly inside a synchronous lexical block before `await`.
- **Justification**: Eliminates unreachable dead code in stale/blackholed TCP socket recovery and prevents reconnect retries from doubling `UpstreamQueryTimeout`.
- **Affected Systems**: `TcpQueryWorkItem`, `DnsTcpConnectionPool`, and `TcpServerWorker`.

---

## 4. Host Socket Concurrency & Graceful Shutdown (`P-07`)

### Change 4.1: Atomic Reference-Counted Client TCP Connection Ownership & Clean Task Tracking
- **What Changed** (`Hosting/DnsServerHost.cs`):
  - Replaced lexical `using` blocks over `NetworkStream`, `TcpClient`, `writeLock`, and `perConnPipelineLimit` inside `HandleTcpClientSafeAsync` with atomic active-participant reference counting (`activeParticipants` + `ReleaseParticipantAndMaybeDispose()` + `allReleasedTcs`).
  - Indexed `inFlightClientTasks` by `reqId` before synchronous cleanup in `HandleTcpFrameSafeAsync.finally`, and fixed `TrackBackgroundTask` to check `if (task.IsCompleted) _activeTasks.TryRemove(task, out _);` immediately after attaching `ContinueWith`.
- **Justification**: Eliminates `ObjectDisposedException` races when `HandleTcpClientSafeAsync` hits server shutdown or wait timeouts while pipelined `HandleTcpFrameSafeAsync` tasks are still winding down, and eliminates dictionary leaks on synchronously completing tasks.
- **Affected Systems**: `DnsServerHost` TCP server lifecycle and graceful shutdown draining.

---

## 5. Recursive Resolution, Hedging Safety, Standards Compliance & Wire Serialization (`P-08`, `P-09`, `P-10`, `P-11`)

### Change 5.1: Safe Hedging CTS Lifetime & Early Cancellation Checks
- **What Changed** (`Resolution/DnsRecursiveResolver.cs`):
  - Removed premature `using var primaryCts` / `using var hedgeCts` in `QueryCandidatesWithHedgingAsync` when returning a winner early; introduced `ObserveAndDisposeCts(Task, CancellationTokenSource)` to fault-observe canceled runner-up tasks and dispose their CTS only after completion.
  - Added early `cancellationToken.ThrowIfCancellationRequested()` after `Task.WhenAny(primaryTask, delayTask)` and inside `QueryOneEndpointAsync` before incrementing `queriesSent` via `onSent()`.
  - Computed `primaryIsLast` dynamically (`candidateIndex == candidates.Count - 1 && hedgeTask is null`) so failed hedges still allow the remaining primary candidate to qualify for last-resort non-AA SOA acceptance.
- **Justification**: Eliminates `ObjectDisposedException` races on canceled hedge tasks and prevents phantom `UpstreamTcpQueries` telemetry increments on already-canceled exchanges.
- **Affected Systems**: `DnsRecursiveResolver` upstream hedging and RTT/backoff accounting.

### Change 5.2: RFC 4035 `DS` (Type 43) Parent-Zone Targeting, Hop-0 `NXDOMAIN`+`CNAME`, and Answer Bailiwick Filtering
- **What Changed** (`Resolution/DnsRecursiveResolver.cs`):
  - Updated `FindClosestDelegation(qname, qtype)` so `DS` (`43`) queries start delegation lookup at `DnsNameUtil.GetParentDomain(qname)` rather than cached child NS servers, skips root-bypassing RFC 9156 prewarm pitfalls for `DS`, and updated `TryExtractReferral` to refuse child cut descent when `chosenCut == currentQName && qtype == 43`.
  - Updated `ResolveWithChasingAsync` to inspect `inlineCname` on `RCODE=3` regardless of hop depth (`accumulatedCnames.Count == 0` included) so out-of-bailiwick CNAME targets returned alongside spurious `NXDOMAIN` are still chased.
  - Added `FilterMessageToBailiwick(msg, answeringCut)` on direct iterative matches when `answeringCut != "."` so injected out-of-bailiwick Answer RRs cannot leak into client replies or cache.
- **Justification**: Enforces RFC 4035 §3.1.4.1 (`DS` belongs strictly to parent zones) and hardens cache/response poisoning boundaries.
- **Affected Systems**: `DnsRecursiveResolver` iterative delegation walking, `DS` DNSSEC lookups, and CNAME chasing.

### Change 5.3: Escaped Name Canonicalization, Space Escaping & Atomic RFC 2181 §9 RRSet Truncation
- **What Changed** (`Resolution/DnsNameUtil.cs`, `Protocol/DnsWireProtocol.cs`):
  - Escaped ASCII space (`0x20` → `\032`, i.e., `b <= 0x20`) consistently in `DnsWireProtocol.EscapeDnsLabel` and `DnsNameUtil.BuildCanonicalSuffixKey`.
  - Updated `DnsNameUtil.NormalizeFqdn` to canonicalize escape/decimal sequences (`\065.example.com` → `a.example.com`) via `ParseWireLabels` + `BuildCanonicalSuffixKey`.
  - Updated `DnsWireProtocol.BuildWireResponse` to group `Answers` and `Authorities` atomically by `(NormalizeFqdn(Name), Type, RawClass)` RRSet with `WriterCheckpoint` rollback on budget overflow.
- **Justification**: Ensures deterministic cache keys and bailiwick comparisons for arbitrary RFC 1035 wire labels and guarantees truncated UDP packets never emit half-written Answer or Authority RRSets (RFC 2181 §9).
- **Affected Systems**: `DnsNameUtil`, `DnsWireProtocol`, `DnsRecordCache`, and `DnsServerHost` response serialization.

---

## 6. Structured Logging Scoping & Documentation Deliverables (`P-12`)

### Change 6.1: Isolated Request vs. Explicit Internal Logging Scopes & Release Cache Visibility
- **What Changed** (`Program.cs`, `Logging/DnsRequestContextAccessor.cs`, `Hosting/DnsServerHost.cs`, `Hosting/DnsServerTelemetryService.cs`, `Transport/DnsTcpConnectionPool.cs`, `Transport/TcpServerWorker.cs`, `Caching/DnsRecordCache.cs`):
  - Suppressed `ExecutionContext` flow when launching accept loops (`StartAsync`) and client UDP/TCP handlers (`RunUdpAcceptLoopAsync`, `RunTcpAcceptLoopAsync`) so `Internal` loop scopes never contaminate `Request` scopes.
  - Added explicit `("ScopeType", "Internal")` + `("InternalScope", ...)` scopes to `Program.Main`, `DnsServerHost.StartAsync`/`StopAsync`/`RunUdpAcceptLoopAsync`/`RunTcpAcceptLoopAsync`, `DnsServerTelemetryService`, `DnsTcpConnectionPool.DisposeAsync`, `TcpServerWorker`, `TcpServerWorker.Reader`, `TcpKeepAliveProbe`, and `Rfc9156AncestorPrewarm`.
  - Added `DnsRequestContextAccessor.PushWithLoggerDelta` so nested TCP frame scopes push only `RequestId` onto `ILogger` without repeating `ConnectionId`, `Transport`, or `ClientEndPoint` while preserving full cumulative metadata for downstream `TcpServerWorker` re-attachment.
  - Switched `DnsRecordCache` diagnostics from `#if DEBUG` `LogTrace` to `LogDebug` and `DnsServerTelemetryService` worker snapshots from `#if DEBUG` `LogTrace` to `LogDebug`, making cache and worker telemetry observable in Release builds via `-v`/`--verbose`.
- **Justification**: Satisfies full auditability requirements where every log action is attributed either to its spawning client request or an explicit internal scope with rich structured context.
- **Affected Systems**: All logging, telemetry, hosting, transport, caching, and resolution components.

### Change 6.2: Complete Codebase & Audit Documentation
- **Files Created**:
  - `PROBLEMS-1.md`: 12-item defect, security, standards, and keep-alive analysis report with candidate fixes and compatibility verification.
  - `LOGGING.md`: Complete structured logging specification detailing provider configuration, scope propagation mechanics, all `ScopeType=Request` and `ScopeType=Internal` scopes, and log-level event mapping.
  - `DOCS.md`: Exhaustive API and contract documentation mirroring source XML comments for every namespace, class, record, interface, enum, and method (`public`, `internal`, and `private`).
  - `CHANGES-1.md`: This change log documenting every modification, rationale, and impacted subsystem.
