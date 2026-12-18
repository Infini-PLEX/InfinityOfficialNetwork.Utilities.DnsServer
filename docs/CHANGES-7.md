# Implementation Changes Specification — Turn 7 (`CHANGES-7.md`)

This document outlines all architectural changes, refactorings, configuration additions, logging filter enhancements, and performance optimizations implemented during Turn 7 across `InfinityOfficialNetwork.Utilities.DnsServer` (.NET 10).

---

## Summary of Planned Workstreams

| Workstream | Target Components | Description | Status |
|---|---|---|---|
| **WS-1** | `Resolution/UpstreamServerHealthManager.cs`, `Configuration/DnsUpstreamOptions.cs`, `Configuration/DnsServerOptionsValidator.cs`, `appsettings.json` | Persistent TCP establishment failure tracking, `SocketAgeMs` reset guard, temporary ban cycles, and permanent TCP disabling (`TcpEstablishmentPermanentDisableCycles`). | Completed & Verified |
| **WS-2** | `Transport/DnsTcpConnectionPool.cs`, `Transport/TcpServerWorker.cs`, `Resolution/UpstreamTransportExecutor.cs` | Enforcement of TCP ban across transport/pool/worker plus non-throwing `SocketAsyncEventArgs` UDP/TCP I/O and non-throwing worker waits/probes. | Completed & Verified |
| **WS-3** | `Logging/DnsServerLoggerProvider.cs`, `Logging/DnsRequestContextAccessor.cs`, `Hosting/DnsServerHost.cs`, `Hosting/DnsCacheScrubberService.cs` | Unified query-related logging classification and suppression when `EnableRequestLogging == false` (>99% reduction), including accept-loop socket/client errors and deferred scrape releases. | Completed & Verified |
| **WS-4** | `Resolution/DnsRecursiveResolver.cs`, `Resolution/IDnsRecursiveResolver.cs`, `Dnssec/DnssecValidator.cs` | Non-throwing deadlines/SingleFlight/DNSSEC cancellation (`Indeterminate` propagation), 4-worker bounded scraping with 2-failure early-abort, unreachable-zone cache (30s TTL, root excluded), and `ScrubTransientState()`. | Completed & Verified |
| **WS-5** | `Hosting/DnsCacheScrubberService.cs`, `Hosting/DnsServerHost.cs` | Startup priority scrape pacing (`25ms`), Phase 1 `ScrubTransientState()` call, and explicit `TcpListener.Dispose()` on bind failure/shutdown. | Completed & Verified |
| **WS-6** | `DOCS.md`, `LOGGING.md`, `PROBLEMS-7.md`, `CHANGES-7.md`, Documentation XML | Comprehensive API, architecture, and configuration documentation sync, followed by `--no-incremental` Debug and Release build verification. | Completed & Verified |

---

## Detailed Workstream Specifications

### WS-1: Persistent TCP Establishment Failure Tracking & Permanent Banning
- Updated `DnsUpstreamRetryOptions` (`Configuration/DnsUpstreamOptions.cs`, validated in `Configuration/DnsServerOptionsValidator.cs`, configured in `appsettings.json`):
  - `TcpEstablishmentFailureThreshold` (default `3`, min `1`): consecutive failures to establish or sustain a TCP connection before TCP is disabled.
  - `TcpEstablishmentBanDuration` (default `2h`, min `1m`): duration of temporary TCP ban per cycle.
  - `TcpEstablishmentPermanentDisableCycles` (default `2`, min `0`): number of temporary ban cycles before permanently disabling TCP for that upstream (`0` keeps bans temporary).
- Updated `Resolution/UpstreamServerHealthManager.cs`:
  - Added `ConsecutiveTcpEstablishmentFailures`, `TcpEstablishmentBanCount`, `TcpDisabledUntilTicks`, and `IsTcpPermanentlyDisabled` on `EndpointHealthEntry`.
  - Updated `RecordTcpTransportFault` to ignore duplicate faults while already banned and increment `ConsecutiveTcpEstablishmentFailures` on connect failures (`ConnectTimedOut`, `ConnectRefused`, `ConnectFailed`) or immediate drops (`socketAgeMs < 10_000`), triggering `Log_TcpEstablishmentTemporarilyDisabled` or `Log_TcpEstablishmentPermanentlyDisabled`.
  - Updated `RecordTcpTransportConnectedOrReused(endPoint, wasReused, socketAgeMs)` so non-reused connections only reset `ConsecutiveTcpEstablishmentFailures` when sustained (`socketAgeMs >= 10_000`).
  - Added `IsTcpDisabled(IPEndPoint endPoint, long nowTicks)`.

### WS-2: Transport Ban Enforcement & Non-Throwing Socket / Wait Loops
- Updated `Resolution/UpstreamTransportExecutor.cs`:
  - Rewrote `QueryEndpointUdpAsync` using pooled/disposed `SocketAsyncEventArgs` (`ExecuteSaeaOperationAsync`) + micro-locked `SocketAbortState` to eliminate per-timeout `OperationCanceledException` / `SocketException` throws.
  - Checked `_healthManager.IsTcpDisabled(ep, now)` to skip proactive 500ms parallel TCP opens and TCP fallbacks for TCP-disabled endpoints.
- Updated `Transport/DnsTcpConnectionPool.cs`:
  - Checked `_healthManager.IsTcpDisabled(endPoint, now)` in `QueryEndPointAsync` before worker dispatch and passed `SocketAgeMs` into `RecordTcpTransportConnectedOrReused`.
- Updated `Transport/TcpServerWorker.cs`:
  - Checked `_healthManager.IsTcpDisabled(_endPoint, now)` before opening sockets in `RunWorkerAsync` (and suppressed redundant `Log_OpenSocketFailed` while disabled).
  - Replaced `TcpClient` in `OpenSocketAsync` with raw `Socket` + non-throwing `SocketAsyncEventArgs` connect (`TcpSocketOpenResult`).
  - Replaced throwing channel/delay/probe `WaitAsync` calls in `RunWorkerAsync`, `SendDsoKeepAliveProbeAsync`, and `SendDummyQueryKeepAliveAsync` with cached `pendingReadTask` + `Task.WhenAny`, `UpstreamServerHealthManager.TryDelayAsync`, and `WaitForProbeCompletionAsync` (`Log_DsoProbeTimedOut`).

### WS-3: Query-Related Logging Suppression When `EnableRequestLogging == false`
- Updated `Logging/DnsRequestContextAccessor.cs` with `IsCurrentScopeQueryRelated`.
- Updated `Logging/DnsServerLoggerProvider.cs`:
  - Classified query-related entries via `ScopeType=Request`, query attribution keys (`ResolutionId`, `ResolveTarget`, `ResolveType`, `ScrapeDomain`, `ScrapeQClass`, `UpstreamWorker`, `ProbeType`, `RequestId`, `QueryId`, `DnsTxId`, `QName`), internal query sub-scopes (`DnsCacheScrubber.DomainScrape`, `DnsCacheScrubber.PriorityRefresh`, `TcpServerWorker*`, `TcpKeepAliveProbe*`), and `IsQueryRelatedCategory` (`DnsRecursiveResolver`, `UpstreamTransportExecutor`, `DnsTcpConnectionPool`, `UpstreamServerHealthManager`, `DnsSpecialUseHandler`, `DnssecValidator`, `DnsWireProtocol`, `DnsRecordCache`).
- Updated `Hosting/DnsServerHost.cs` and `Hosting/DnsCacheScrubberService.cs`:
  - Gated accept-loop invalid-source/concurrency/socket error logs (`RunUdpAcceptLoopAsync`, `RunTcpAcceptLoopAsync`) behind `_runtimeControl.EnableRequestLogging`.
  - Wrapped `Log_DomainScrapeDeferralElapsed` in a `DnsCacheScrubber.DomainScrape` scope at `LogLevel.Debug`.

### WS-4: Non-Throwing Resolver/DNSSEC Paths, Scrape Early-Abort & Unreachable Zone Caching
- Updated `Resolution/IDnsRecursiveResolver.cs` and `Resolution/DnsRecursiveResolver.cs`:
  - Eliminated throwing deadlines/waits in `ResolveAsync` (returns `SERVFAIL` cleanly on expiration), `ResolveSingleStepCoalescedAsync` (`WaitForCancellationSignalAsync` / `ObserveTaskFault`), and `ScrapeDomainAllTypesAsync` (4 bounded workers pulling atomic indices instead of `SemaphoreSlim.WaitAsync(ct)`).
  - Early-aborted remaining RR types in `ScrapeDomainAllTypesAsync` after 2 consecutive upstream failures across both Phase 1 NSEC probes and Phase 2 per-type queries.
  - Added `_unreachableZoneCache` (30s TTL) with explicit root `"."` exclusion and exposed `ScrubTransientState()` to purge expired entries.
- Updated `Dnssec/DnssecValidator.cs`:
  - Replaced throwing root/child waits with non-throwing `AwaitZoneTrustWithCancellationAsync` and returned uncached `DnssecStatus.Indeterminate` on canceled or `SERVFAIL` chain/wildcard/negative lookups instead of falsely marking responses `Bogus`.

### WS-5: Startup Pacing, Transient Scrubbing & Listener Disposal
- Updated `Hosting/DnsCacheScrubberService.cs`: added `25ms` inter-domain pacing in `ConsumeScrapeChannelAsync` and called `_resolver.ScrubTransientState()` in Phase 1 sweeps.
- Updated `Hosting/DnsServerHost.cs`: disposed `TcpListener` explicitly in both `StartAsync` error cleanup and `StopAsync`.

### WS-6: Documentation & Dual-Build Verification
- Updated `DOCS.md`, `LOGGING.md`, `PROBLEMS-7.md`, and `CHANGES-7.md`.
- Executed clean `--no-incremental` Debug and Release builds producing 0 warnings, 0 errors, and refreshed XML documentation in `./public/assets/aistudio/InfinityOfficialNetwork.Utilities.DnsServer.xml`.
