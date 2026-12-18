# Codebase Audit Report — Iteration 2 (`PROBLEMS-8-2.md`)

This report documents service-breaking bugs, memory/registration leaks, timer/tick overflows, race conditions, and configuration validation gaps identified during Iteration 2 across `Resolution/`, `Caching/`, `Configuration/`, `Hosting/DnsCacheScrubberService.cs`, and `Models/`.

---

## Findings Index

| ID | Severity | Component | Summary | Status |
|---|---|---|---|---|
| **P8-2-01** | High | `Resolution/UpstreamTransportExecutor.cs`, `Resolution/DnsRecursiveResolver.cs` | Unbounded `CancellationTokenRegistration` + `TaskCompletionSource` heap leak in `WaitForCancellationSignalAsync` on non-canceled completions, plus uncancelled `udpCts` on early fallback cancel and timeout cast overflow. | Fixed |
| **P8-2-02** | High | `Resolution/UpstreamServerHealthManager.cs`, `Resolution/DnsRecursiveResolver.cs`, `Hosting/DnsCacheScrubberService.cs` | `Timer` `ArgumentOutOfRangeException` crash in `TryDelayAsync` and signed 64-bit `Environment.TickCount64` wraparound silently disabling exponential backoff / TCP bans on large configured durations. | Fixed |
| **P8-2-03** | High | `Caching/DnsRecordCache.cs` | Unbounded heap growth (OOM risk) in `_domainRequestTickers` and `_domainObservedQueries` under random-subdomain floods, cross-partition store/evict timestamp race, and permanent pre-expiry priority refresh freeze after a single transient failure. | Fixed |
| **P8-2-04** | High | `Resolution/DnsRecursiveResolver.cs` | Unhandled budget-timeout / unexpected exceptions in `RunCoalescedLookupAndCleanupAsync` faulting all coalesced SingleFlight followers, non-identity-matched `_inFlightLookups` removal, uncaught refresh timeout cancellation, and uncapped `_unreachableZoneCache`. | Fixed |
| **P8-2-05** | Medium | `Configuration/DnsServerOptionsValidator.cs`, `Resolution/DnsRecursiveResolver.cs` | Self-loop checks ignore `Listener.UdpPort` (permitting UDP amplification loops), all-IPv6 `PredefinedUpstreamServers`/`Routing` pools pass validation when `EnableIPv6=false`, and missing `<= 30 days` timer/budget caps & nested null guards. | Fixed |

---

## Detailed Root Causes & Implemented Solutions

### P8-2-01: `WaitForCancellationSignalAsync` Registration Leak & UDP Cancel/Timeout Edge Cases
- **Root Cause**:
  1. Both `UpstreamTransportExecutor.WaitForCancellationSignalAsync` and `DnsRecursiveResolver.WaitForCancellationSignalAsync` attach a `CancellationTokenRegistration` onto `cancellationToken` and only dispose it in a continuation triggered when `tcs.Task` completes (i.e., if cancellation fires). Whenever the network/SingleFlight task wins (the 99.9% path), `tcs` and its continuation stay pinned on `cancellationToken` until the source CTS is canceled (never, for long-lived host/background tokens).
  2. In `UpstreamTransportExecutor.QuerySingleEndpointTransportAsync`, returning on early cancellation after `delayTask` skipped canceling `udpCts` before `ObserveAndDisposeCts`, a late `TC=1` TCP retry after early `tcpTask` failure did not re-check `IsTcpDisabled`, and `(long)perExchangeTimeout.TotalMilliseconds` could wrap for extreme durations.
- **Solution**:
  - Replaced `WaitForCancellationSignalAsync` with a deterministic `IDisposable` `CancellationSignal` helper (`using var cancelSignal = ...`) that immediately disposes `CancellationTokenRegistration` upon leaving the race block regardless of which task won.
  - Explicitly canceled `udpCts` before `ObserveAndDisposeCts` on cancellation exits, checked `!_healthManager.IsTcpDisabled(ep, Environment.TickCount64)` before retrying `TC=1` over TCP after `tcpTask` already failed, and safely clamped `perExchangeTimeout` millisecond math.

### P8-2-02: `TryDelayAsync` `Timer` Limit Crash & `long` Tick Deadline Overflow
- **Root Cause**:
  1. `UpstreamServerHealthManager.TryDelayAsync` passed `delay` verbatim to `new Timer(..., delay, Timeout.InfiniteTimeSpan)`, throwing `ArgumentOutOfRangeException` whenever `delay.TotalMilliseconds > uint.MaxValue - 1` (~49.7 days).
  2. `RecordTcpTransportFault` (`now + banMs`, `now + rejCooldownMs`), `RecordEndpointFailure` (`now + appliedBackoffMs`), `DnsRecursiveResolver.ScrapeDomainAllTypesAsync` (`timeoutMs`), and `DnsCacheScrubberService.HandleFailedDomainScrape` (`now + deferMs`) added un-clamped durations to `Environment.TickCount64`, allowing signed `long` wraparound to negative values that silently disabled backoff/ban comparisons.
- **Solution**:
  - Added `UpstreamServerHealthManager.ClampTimerMs` / chunked timer waits inside `TryDelayAsync` (`<= int.MaxValue` ms per `Timer` tick) so `new Timer` can never throw `ArgumentOutOfRangeException`.
  - Added `AddTickDurationClamped(long nowTicks, long durationMs)` saturating safely at `long.MaxValue` and applied bounded millisecond conversions across health backoffs, bans, scrape timeouts, and deferral deadlines.

### P8-2-03: `DnsRecordCache` Unbounded Domain Trackers, Store Race & Pre-Expiry Refresh Freeze
- **Root Cause**:
  1. `_domainRequestTickers` and `_domainObservedQueries` (which allocates a per-domain `ConcurrentDictionary`) grew without limit on every distinct QNAME queried (such as random-subdomain floods) and were never trimmed during `ScrubExpiredEntries()`.
  2. `StoreNegative(isNxDomain: true)` cleared `_records` and `StorePositive` cleared `_nxDomains` without checking creation timestamps, risking deletion of a concurrently stored newer entry.
  3. `GetPriorityRefreshTargets` exited unconditionally via `if (hist.RefreshedForExpiresAtTicks == existing.ExpiresAtTicks && remainingMs > 0) continue;`, permanently halting all pre-expiry retries for up to 10 minutes after any single transient refresh failure.
- **Solution**:
  - Enforced a bounded ceiling (`MaxTrackedDomains = Math.Max(50_000, MaxRecordCacheEntries * 4)`) with overflow pruning in `RecordDomainRequest` plus stale non-priority tracker/observed-query pruning in `ScrubExpiredEntries()` while strictly preserving all `_priorityDomains`.
  - Added `CreatedAtTicks` to `CachedRecordEntry` so cross-partition NXDOMAIN/positive cleanup only removes entries created at or before `now` (`CreatedAtTicks <= now`).
  - Replaced the permanent `remainingMs > 0` skip with bounded generation cooldown throttling (`ComputeCooldownMs`) so failed pre-expiry priority refreshes recover before TTL expiry without spinning.

### P8-2-04: `DnsRecursiveResolver` SingleFlight Fault Containment, Identity Cleanup & Zone Map Bound
- **Root Cause**:
  1. `RunCoalescedLookupAndCleanupAsync` unconditionally called `_inFlightLookups.TryRemove(sfKey, out _)` instead of identity-matched removal and did not handle `OperationCanceledException` (from `sharedBudgetCts`) or unexpected exceptions cleanly, allowing faults to propagate to all waiting followers or leak unobserved if followers exited early.
  2. `RefreshCachedRecordAsync` lacked a cancellation guard on `budgetCts` timeout, and `_unreachableZoneCache` had no capacity cap.
- **Solution**:
  - Updated `SingleFlightEntry` and `RunCoalescedLookupAndCleanupAsync` to perform `TryRemove(new KeyValuePair<SingleFlightKey, SingleFlightEntry>(sfKey, entry))` and catch `OperationCanceledException` / unexpected exceptions, returning structured `SERVFAIL` `SingleFlightResult` instances cleanly.
  - Added cancellation handling in `RefreshCachedRecordAsync` and bounded `_unreachableZoneCache` insertions with an expired-first prune pass.

### P8-2-05: Self-Loop `UdpPort` Enforcement, IPv4-Only Upstream Pool Checks & `TimeSpan` Upper Caps
- **Root Cause**:
  1. `DnsServerOptionsValidator` and `DnsRecursiveResolver` checked `ep.Port == Listener.TcpPort` but ignored `Listener.UdpPort`, permitting configurations that forward UDP DNS queries directly back into the server's own UDP listener socket.
  2. When `EnableIPv6` is `false`, `PredefinedUpstreamServers` and `Routing.Rules[i].Nameservers` containing only IPv6 addresses passed startup validation only to yield empty runtime endpoint lists.
  3. Timeout `TimeSpan` and interval settings lacked upper bounds (`<= 30 days`) and null sub-section guards before property access.
- **Solution**:
  - Rejected self-loop endpoints matching either `Listener.UdpPort` or `Listener.TcpPort` in both `DnsServerOptionsValidator` and `DnsRecursiveResolver`.
  - Required at least one IPv4 endpoint when `!EnableIPv6` on `PredefinedUpstreamServers` and `Routing.Rules[i].Nameservers`, added null sub-option guards, and validated `<= 30 days` (`<= 2_592_000` s) caps on all timer/budget/interval configuration properties.
