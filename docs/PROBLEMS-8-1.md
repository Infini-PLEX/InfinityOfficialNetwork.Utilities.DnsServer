# Codebase Audit Report — Iteration 1 (`PROBLEMS-8-1.md`)

This report documents critical service-breaking bugs, race conditions, escaping exceptions, and lifecycle hazards identified during Iteration 1 across `Hosting/`, `Logging/`, `Transport/`, and `Program.cs`.

---

## Findings Index

| ID | Severity | Component | Summary | Status |
|---|---|---|---|---|
| **P8-1-01** | Critical | `Logging/DnsServerLoggerProvider.cs`, `Program.cs` | Uncaught `ObjectDisposedException` in `DnsServerLoggerWorker` background thread (`_cts.Dispose()` race), concurrent `_fileWriter` race, and non-atomic double `Dispose()`. | Fixed |
| **P8-1-02** | Critical | `Hosting/DnsServerHost.cs` | TCP accept loop permanent termination and `_tcpConnectionLimit`/socket leak on mid-accept client reset; `HandleTcpFrameSafeAsync` participant/permit leak risk; unguarded test-sentinel `StopApplication()`. | Fixed |
| **P8-1-03** | High | `Transport/DnsTcpConnectionPool.cs`, `Transport/TcpServerWorker.cs` | Shutdown race stranding accepted `TcpQueryWorkItem` when `_poolCts` cancels between `TryEnqueue` and `EnsureStarted`. | Fixed |
| **P8-1-04** | High | `Transport/TcpServerWorker.cs` | Broken keep-alive probes fail to report `RecordTcpTransportFault` (blocking adaptive keep-alive shrinking); queued burst items retry dead `OpenSocketAsync` sequentially. | Fixed |
| **P8-1-05** | High | `Hosting/DnsCacheScrubberService.cs`, `Hosting/DnsServerTelemetryService.cs` | Unhandled non-cancellation exceptions in `ExecuteAsync` crash the host; `DnsCacheScrubberService` shutdown deadlock risk if `ExecuteAsync` exits before `stoppingToken`. | Fixed |
| **P8-1-06** | Medium | `Program.cs` | `JsonConfigurationSource` for `AppContext.BaseDirectory/appsettings.json` omits `ResolveFileProvider()`, silently failing to resolve/reload when base directory differs from content root. | Fixed |

---

## Detailed Root Causes & Implemented Solutions

### P8-1-01: `DnsServerLoggerProvider` Worker Thread Crash & `Dispose()` Races
- **Root Cause**:
  1. `Dispose()` checked plain `_disposed` without atomic `Interlocked.Exchange`, allowing double disposal when both `using var loggerProvider` (`Program.cs`) and `host.Dispose()` ran.
  2. If `_workerThread.Join(250)` timed out while `ProcessLogQueue` was flushing slow console/file output, `Dispose()` disposed `_cts` and `_fileWriter` concurrently with the still-running worker thread, causing `reader.WaitToReadAsync(_cts.Token)` to throw an uncaught `ObjectDisposedException` off the dedicated `Thread` (crashing the process) and racing on non-thread-safe `StreamWriter`.
- **Solution**:
  - Guard `Dispose()` atomically via `Interlocked.Exchange(ref _disposeState, 1)`.
  - Never dispose `_cts` or touch `_fileWriter` from `Dispose()` if `_workerThread` is still alive; let `ProcessLogQueue` flush/dispose `_fileWriter` cleanly in its `finally` block (with an isolated best-effort fallback when joined cleanly) and catch `ObjectDisposedException` cleanly inside `ProcessLogQueue`.

### P8-1-02: `DnsServerHost` TCP Accept Loop Termination & Permit/Socket Leaks
- **Root Cause**:
  1. In `RunTcpAcceptLoopAsync`, accessing `client.Client.RemoteEndPoint` or setting `client.NoDelay = true` after `AcceptTcpClientAsync` could throw `ObjectDisposedException` or `SocketException` if a peer reset mid-handshake. `catch (ObjectDisposedException)` executed `break;`, permanently killing the TCP DNS listener for the server, and an exception at `NoDelay = true` leaked both `TcpClient` and a `_tcpConnectionLimit` permit.
  2. In `HandleTcpFrameSafeAsync`, `DnsRequestContextAccessor.PushWithLoggerDelta` executed outside `try/finally`, risking participant/semaphore leaks on unexpected errors.
  3. The `--test` sentinel shutdown `Task.Run` called `_lifetime.StopApplication()` without guarding against already-disposed lifetime state.
- **Solution**:
  - Wrapped post-accept client inspection/configuration (`RemoteEndPoint`, `NoDelay`, `HandleTcpClientSafeAsync` task launch) inside an inner guard that safely disposes `client` and releases `_tcpConnectionLimit` on per-client errors while keeping the accept loop running; restricted `catch (ObjectDisposedException)` exit strictly to `cancellationToken.IsCancellationRequested || Volatile.Read(ref _disposeState) != 0`.
  - Moved `HandleTcpFrameSafeAsync` scope push inside `try` so `finally` always releases permits and reference counts.
  - Wrapped `_lifetime.StopApplication()` in the test-sentinel task inside a safe `try/catch`.

### P8-1-03: `DnsTcpConnectionPool` vs `TcpServerWorker` Shutdown Enqueue Race
- **Root Cause**:
  In `TryEnqueueToActiveOrReplacementWorker`, `replacement.TryEnqueue(workItem)` could succeed before `DisposeAsync` canceled `_poolCts`, after which `replacement.EnsureStarted()` saw `_poolShutdownToken.IsCancellationRequested == true` and returned without starting `RunWorkerAsync` or completing queued items.
- **Solution**:
  - In `TcpServerWorker.EnsureStarted()`, when aborting startup due to shutdown/`!_accepting`, drain `_channel` and resolve every remaining `TcpQueryWorkItem` with `TcpWorkerExchangeStatus.PoolDisposed`.

### P8-1-04: `TcpServerWorker` Keep-Alive Fault Reporting & Sequential Connect Retry Amplification
- **Root Cause**:
  1. `ReadResponseFramesLoopAsync` only reported `RecordTcpTransportFault` on `peerInitiatedDrop && _inFlight.IsEmpty`, which was `false` whenever an internal DSO/dummy keep-alive probe was in flight, preventing `UpstreamServerHealthManager` from shrinking adaptive keepalive timers on mid-probe peer drops.
  2. When a burst of queued items waited on a broken endpoint and `OpenSocketAsync` failed on the first item, subsequent items in the same `TryRead` batch repeated `OpenSocketAsync` sequentially for full `ConnectTimeout` durations.
- **Solution**:
  - Report `RecordTcpTransportFault` in `ReadResponseFramesLoopAsync` whenever `peerInitiatedDrop` occurs and no client (non-probe) queries are in flight, and also record transport faults when `SendDummyQueryKeepAliveAsync` fails mid-socket.
  - Record an immediate `OpenSocketAsync` failure short-circuit flag per `TryRead` drain batch so subsequent queued items in the same burst fail fast instead of stalling behind repeated connect timeouts.

### P8-1-05: `DnsCacheScrubberService` & `DnsServerTelemetryService` Host-Crash & Shutdown Deadlock Risks
- **Root Cause**:
  1. Neither `BackgroundService.ExecuteAsync` caught unexpected non-cancellation exceptions, causing any single fault to escape and crash the entire Generic Host.
  2. `DnsCacheScrubberService.ExecuteAsync` passed `stoppingToken` to `ConsumeScrapeChannelAsync`, so if `ExecuteAsync` ever exited unexpectedly before `stoppingToken` canceled, `finally` deadlocked awaiting `scrapeConsumerTask`.
- **Solution**:
  - Linked a local `workerCts` with `stoppingToken` inside `DnsCacheScrubberService.ExecuteAsync` and canceled `workerCts` at the start of `finally` before awaiting `scrapeConsumerTask` and `activeScrapes`.
  - Added defensive non-fatal `Exception` logging catches inside the periodic loops of both `DnsCacheScrubberService` and `DnsServerTelemetryService` so transient errors are logged cleanly without killing the DNS server host.

### P8-1-06: `Program.cs` Base-Directory `appsettings.json` FileProvider Resolution
- **Root Cause**:
  Adding a `JsonConfigurationSource` directly with an absolute `baseSettingsPath` without calling `ResolveFileProvider()` leaves `FileProvider` null until defaulted to `ContentRootPath`, causing `PhysicalFileProvider` to return `NotFound` for rooted paths outside content root.
- **Solution**:
  Construct the `JsonConfigurationSource`, call `ResolveFileProvider()`, and insert it cleanly before environment/CLI configuration sources.
