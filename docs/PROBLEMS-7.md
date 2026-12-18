# Problems & Risk Analysis Report — Turn 7 (`PROBLEMS-7.md`)

This document details all functional defects, excessive log emission causes, exception storm root causes, TCP transport failure loops, and caching/scraping inefficiencies identified during Turn 7 across `InfinityOfficialNetwork.Utilities.DnsServer` (.NET 10), along with evaluated architectural solutions and verification strategies.

---

## Summary Index

| ID | Category | Severity | Component | Final Status |
|---|---|---|---|---|
| **P7-01** | Query-Related Error & Warning Log Leakage When `EnableRequestLogging == false` (8,000+ Lines Emitted) | Critical | `Logging/DnsServerLoggerProvider.cs`, `Logging/DnsRequestContextAccessor.cs`, `Hosting/DnsServerHost.cs`, `Hosting/DnsCacheScrubberService.cs` | Resolved & Verified |
| **P7-02** | Lack of Persistent TCP Failure Banning & Premature Failure-Streak Resets ("dont try and open it no more") | Critical | `Resolution/UpstreamServerHealthManager.cs`, `Transport/DnsTcpConnectionPool.cs`, `Transport/TcpServerWorker.cs`, `Resolution/UpstreamTransportExecutor.cs`, `Configuration/DnsUpstreamOptions.cs` | Resolved & Verified |
| **P7-03** | 50,000+ First-Chance Exception Storm Across Hot-Path Sockets, Waits, SingleFlight, DNSSEC, and Dead-Zone Scraping | Critical | `Resolution/UpstreamTransportExecutor.cs`, `Transport/TcpServerWorker.cs`, `Resolution/DnsRecursiveResolver.cs`, `Dnssec/DnssecValidator.cs` | Resolved & Verified |
| **P7-04** | Transient Authoritative Zone Failure Hammering Without Short-Term Negative Zone Caching (Including Root Exclusion & Scrubbing) | High | `Resolution/DnsRecursiveResolver.cs`, `Hosting/DnsCacheScrubberService.cs` | Resolved & Verified |
| **P7-05** | Startup Priority Domain Scrape Dispatch Flood Saturating Ephemeral Ports | Medium | `Hosting/DnsCacheScrubberService.cs`, `Resolution/DnsRecursiveResolver.cs` | Resolved & Verified |
| **P7-06** | DNSSEC Cancellation / `SERVFAIL` Misclassification as `Bogus` & Unclosed `TcpListener` on Stop/Bind Failure | High | `Dnssec/DnssecValidator.cs`, `Resolution/DnsRecursiveResolver.cs`, `Hosting/DnsServerHost.cs` | Resolved & Verified |
| **P7-07** | Outdated Logging, Configuration & Transport Contracts Across Documentation Files | Medium | `DOCS.md`, `LOGGING.md`, `PROBLEMS-7.md`, `CHANGES-7.md` | Resolved & Verified |

---

## Detailed Defect Analysis & Design Evaluation

### P7-01: Query-Related Error & Warning Log Leakage When `EnableRequestLogging == false`
- **Location**: `Logging/DnsServerLoggerProvider.cs`; `Logging/DnsRequestContextAccessor.cs`; `Hosting/DnsServerHost.cs`; `Hosting/DnsCacheScrubberService.cs`.
- **Root Cause**:
  1. `DnsServerLoggerProvider.WriteLog` previously only suppressed entries whose innermost `ScopeType == "Request"`. Background scrapes (`DnsCacheScrubber.DomainScrape`), priority refreshes (`DnsCacheScrubber.PriorityRefresh`), upstream TCP workers (`TcpServerWorker`), and keepalive probes (`TcpKeepAliveProbe`) ran under `ScopeType=Internal`, leaking 8,000+ query/retry logs per minute when `RequestLogging=false`.
  2. `DnsServerHost` accept loops (`RunUdpAcceptLoopAsync`, `RunTcpAcceptLoopAsync`) logged invalid source drops, TCP concurrency rejections, and `ReceiveFromAsync`/`AcceptTcpClientAsync` `SocketException`s under `Internal` accept-loop scopes.
  3. `DnsCacheScrubberService.ReleaseDueDeferredScrapes` emitted `Log_DomainScrapeDeferralElapsed` at `LogLevel.Information` outside a `DnsCacheScrubber.DomainScrape` scope.
- **Solution**:
  - Added `DnsRequestContextAccessor.IsCurrentScopeQueryRelated` and expanded `DnsServerLoggerProvider.WriteLog` (`IsQueryRelated` scope property detection, internal query sub-scopes, and `IsQueryRelatedCategory` covering `DnsRecursiveResolver`, `UpstreamTransportExecutor`, `DnsTcpConnectionPool`, `UpstreamServerHealthManager`, `DnsSpecialUseHandler`, `DnssecValidator`, `DnsWireProtocol`, and `DnsRecordCache`).
  - Gated accept-loop per-client/socket error logs in `DnsServerHost` behind `_runtimeControl.EnableRequestLogging` (preserving unexpected accept-loop crash logs), and wrapped `Log_DomainScrapeDeferralElapsed` in `DnsCacheScrubber.DomainScrape` at `LogLevel.Debug`.
- **Verification Plan**:
  Confirmed all query, scrape, accept-loop packet/socket, and transport diagnostics drop cleanly when `EnableRequestLogging == false`, leaving only startup/shutdown banners, listener bind confirmations, `PRIORITY_DOMAINS.txt` load/save summaries, and 1-minute `Cache Stats` / `Upstream Stats`.

---

### P7-02: Lack of Persistent TCP Failure Banning & Premature Failure-Streak Resets
- **Location**: `Resolution/UpstreamServerHealthManager.cs`; `Transport/DnsTcpConnectionPool.cs`; `Transport/TcpServerWorker.cs`; `Resolution/UpstreamTransportExecutor.cs`; `Configuration/DnsUpstreamOptions.cs`; `Configuration/DnsServerOptionsValidator.cs`.
- **Root Cause**:
  1. `UpstreamServerHealthManager` only applied transient 3-minute cooldowns on `ConnectionRefused`/`ConnectionReset`; endpoints that timed out on TCP connect (`ConnectTimedOut`) or broke immediately (`socketAgeMs < 10_000`) were retried indefinitely.
  2. `RecordTcpTransportConnectedOrReused` previously reset `ConsecutiveTcpEstablishmentFailures` on every fresh connect, so endpoints that connected and immediately reset on the first frame never reached the ban threshold.
- **Solution**:
  - Added `TcpEstablishmentFailureThreshold` (default `3`), `TcpEstablishmentBanDuration` (default `2h`), and `TcpEstablishmentPermanentDisableCycles` (default `2`; `0` disables escalation) to `DnsUpstreamRetryOptions` with full validation.
  - Updated `RecordTcpTransportConnectedOrReused(endPoint, wasReused, socketAgeMs)` so non-reused connections only clear `ConsecutiveTcpEstablishmentFailures` once `socketAgeMs >= 10_000`.
  - Escalated repeated ban cycles via `TcpEstablishmentBanCount` and `IsTcpPermanentlyDisabled` (emitting `Log_TcpEstablishmentTemporarilyDisabled` / `Log_TcpEstablishmentPermanentlyDisabled`) and skipped duplicate fault increments during active bans.
  - Enforced `IsTcpDisabled` across `UpstreamTransportExecutor` (no parallel TCP fallback), `DnsTcpConnectionPool` (instant fail without socket/worker allocation), and `TcpServerWorker` (short-circuit before `OpenSocketAsync`).

---

### P7-03: 50,000+ First-Chance Exception Storm Across Hot-Path Sockets, Waits, SingleFlight, DNSSEC, and Dead-Zone Scraping
- **Location**: `Resolution/UpstreamTransportExecutor.cs`; `Transport/TcpServerWorker.cs`; `Resolution/DnsRecursiveResolver.cs`; `Dnssec/DnssecValidator.cs`.
- **Root Cause**:
  1. `QueryEndpointUdpAsync` and `OpenSocketAsync` canceled `ConnectAsync`/`SendAsync`/`ReceiveAsync` on timeouts, throwing `OperationCanceledException` / `SocketException` per round.
  2. `TcpServerWorker.RunWorkerAsync`, keepalive probes, `DnsRecursiveResolver` SingleFlight/deadline checks, `ScrapeDomainAllTypesAsync`, and `DnssecValidator` chain waits used throwing `WaitAsync(token)` / `Task.Delay(ms, token)` / `ThrowIfCancellationRequested()`.
  3. Dead authoritative zones ran all 34 RR types × multiple retry rounds without early stopping.
- **Solution**:
  - Replaced UDP datagram I/O (`QueryEndpointUdpAsync`) and raw `Socket` TCP connect (`OpenSocketAsync`) with non-throwing `SocketAsyncEventArgs` (`ExecuteSaeaOperationAsync` + `SocketAbortState`).
  - Converted `TcpServerWorker.RunWorkerAsync` waits (`pendingReadTask` + `Task.WhenAny` + `TryDelayAsync`), keepalive probes (`WaitForProbeCompletionAsync` + `Log_DsoProbeTimedOut`), `ResolveAsync` deadlines, SingleFlight waits (`WaitForCancellationSignalAsync` + `ObserveTaskFault`), and DNSSEC trust awaits (`AwaitZoneTrustWithCancellationAsync`) to non-throwing primitives.
  - Replaced semaphore cancellation waits in `ScrapeDomainAllTypesAsync` with 4 bounded worker tasks pulling RR-type indices atomically, and early-aborted remaining RR types after 2 consecutive upstream failures across both Phase 1 NSEC probes and Phase 2 queries.

---

### P7-04: Transient Authoritative Zone Failure Hammering Without Short-Term Negative Zone Caching
- **Location**: `Resolution/DnsRecursiveResolver.cs`; `Hosting/DnsCacheScrubberService.cs`.
- **Root Cause**:
  Multiple priority domains sharing dead authoritative nameservers independently repeated full retry cycles against the same failing zone cut.
- **Solution**:
  Added `_unreachableZoneCache` (30-second TTL) in `DnsRecursiveResolver` to fast-fail repeated lookups under a recently unreachable zone cut, explicitly prevented root `"."` from ever being cached as unreachable (protecting against transient network blips), and added `IDnsRecursiveResolver.ScrubTransientState()` called by `DnsCacheScrubberService` in Phase 1 sweeps.

---

### P7-05: Startup Priority Domain Scrape Dispatch Flood Saturating Ephemeral Ports
- **Location**: `Hosting/DnsCacheScrubberService.cs`.
- **Root Cause**:
  Loading hundreds of priority domains at startup saturated local ephemeral ports with simultaneous 34-type zone scrapes.
- **Solution**:
  Enforced `MaxConcurrentDomainScrapes = 4`, added a 25ms inter-domain pacing delay in `ConsumeScrapeChannelAsync`, and applied `WaitForScrapePermitAsync` RPM rate limiting in `ScrapeDomainAllTypesAsync`.

---

### P7-06: DNSSEC Cancellation / `SERVFAIL` Misclassification as `Bogus` & Unclosed `TcpListener`
- **Location**: `Dnssec/DnssecValidator.cs`; `Resolution/DnsRecursiveResolver.cs`; `Hosting/DnsServerHost.cs`.
- **Root Cause**:
  1. Canceled or `SERVFAIL` DS/DNSKEY fetches during network saturation could propagate `Bogus` instead of `Indeterminate`.
  2. `DnsServerHost` stopped `_tcpListener` without calling `Dispose()`.
- **Solution**:
  - Propagated `DnssecStatus.Indeterminate` cleanly across cancelled/`SERVFAIL` root, child, wildcard, and negative DNSSEC validations (returning `SERVFAIL` uncached to clients on upstream timeout/cancellation).
  - Called `tcpListener.Dispose()` / `_tcpListener?.Dispose()` in `DnsServerHost.StartAsync` catch and `StopAsync`.

---

### P7-07: Documentation Sync
- **Location**: `DOCS.md`, `LOGGING.md`, `PROBLEMS-7.md`, `CHANGES-7.md`.
- **Solution**:
  Synchronized all architecture, configuration, exception-free transport, TCP banning, DNSSEC, and logging documentation files and verified clean Debug and Release builds with updated XML documentation in `./public/assets/aistudio/`.
