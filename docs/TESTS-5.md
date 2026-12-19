# Test Run 5 Report (`TESTS-5.md`)

**Date:** 2026-12-18  
**Configuration:** Debug (`net10.0`, MSTest + Cobertura coverage)  
**Build Status:** 0 errors, 0 warnings across all 4 projects (`Protocol`, `Services`, Host, `Tests`)  
**Result:** **125 passed, 0 failed, 0 skipped (125 total)** — Duration: `9.217s`  
**Coverage Artifacts:**  
- Intermediate Run 5 (initial / compile fixes): `InfinityOfficialNetwork.Utilities.DnsServer.Tests/bin/Debug/net10.0/TestResults/run5-coverage.cobertura.xml` (`121 passed / 4 failed`)  
- Final Run 5: `InfinityOfficialNetwork.Utilities.DnsServer.Tests/bin/Debug/net10.0/TestResults/run5-final-coverage.cobertura.xml` (`125 passed / 0 failed`)

---

## 1. New Tests Added Since Run 4 (+9 tests: 116 → 125)

1. **`Unit/ProtocolRDataAndDnssecChainDeepTests.cs` (+3 tests)**:
   - Exercises all strict/malformed incoming query paths (`DnsWireProtocol`: QR=1 query rejection, QDCOUNT>1 rejection, trace hex formatting, truncated/corrupt compression pointers, out-of-bounds QNAMEs), OPT pseudo-record encoding/decoding, `BuildWireResponse` Authority and Additional section truncation boundaries (`MaxUdpResponseSize`), and all corrupt RDATA edge decoders in `DnsWireProtocol.RData.cs` (`MX`, `CNAME`, `DNAME`, `NS`, `PTR`, `SOA`, `SRV`, `NAPTR`, `CAA`, `SVCB`/`HTTPS`, `RRSIG`, `DNSKEY`, `DS`, `NSEC`, `NSEC3`, `OPT`).
   - Exercises `DnssecValidator.Chain.cs` and `DnssecValidator.Negative.cs` single-flight concurrent follower cancellation (`Canceled` -> `Indeterminate`), corrupt DS/DNSKEY signature `Bogus` transitions, missing child `DNSKEY`, DS/DNSKEY mismatch, wrap-around `NSEC` denial proofs (`m.net.` -> `net.` paired with wildcard coverage), and excessive `NSEC3` iteration count (`> MaxNsec3Iterations`) rejection.
2. **`Integration/TcpPoolWorkerAndHostDeepTests.cs` (+3 tests)**:
   - Exercises `DnsTcpConnectionPool` and `TcpServerWorker` reconnect on premature clean EOF, automatic EDNS `BADVERS` (RCODE 16) downgrade retry, RFC 7828 TCP keepalive EDNS timeout negotiation (`50 cs` and `0 cs` close), connect fault classification (`ConnectTimedOut`, `ConnectRefused`, `Canceled`), malformed TCP response frame `ProtocolError` handling, and true RFC 8490 DSO KeepAlive (`Opcode=6`) probing under >1 concurrently active in-flight queries via multiplexed in-memory TCP server framing.
   - Exercises `UpstreamTransportExecutor` live EDNS `FORMERR` fallback without EDNS, UDP socket error + mismatched TxId retry escalation to TCP, background statistical rate degradation causing `RankCandidates` sequential endpoint reordering without polluting live-client backoff, and early abort when all endpoints return terminal `REFUSED`.
   - Exercises `DnsServerHost` global client concurrency slot saturation (`MaxConcurrentClientHandlers=1` -> `SERVFAIL`), TCP connection cap (`MaxConcurrentTcpConnections=1`), TCP per-connection pipeline saturation (`MaxInFlightQueriesPerTcpConnection=1`), idle client TCP teardown, and `DnsServerLoggerProvider` bounded channel overflow + formatted file exception logging.
3. **`Integration/CacheScrubberAndResolverEdgesDeepTests.cs` (+3 tests)**:
   - Exercises `DnsRecordCache.Maintenance.cs` record cache overflow LRU eviction across expired, live non-priority, and strictly priority fallback tiers (`CollectOldestCandidates(includePriority: true)`), delegation cache overflow eviction (`MaxDelegationEntries`), and non-priority tracked-domain capacity pruning (`> 1000` domains).
   - Exercises `DnsCacheScrubberService.Workers.cs` scrape preemption (`PreemptedByClient`), failure deferral after consecutive failures (`FailureDeferralDuration`), IO/Timeout/unexpected exception isolation across both refresh and scrape loops, priority refresh pacing, and the independent 1-second stats reporting loop.
   - Exercises `DnsRecursiveResolver` unusable routed nameserver filtering (`0.0.0.0`, multicast `224.0.0.1`, disabled IPv6 `[::1]`, self-bind `BindHost:UdpPort` -> `0` network queries), background unreachable-zone negative caching + immediate short-circuit, and live stale cached delegation retry falling back to Root Hints with full root-signed DNSSEC unsigned-delegation proof.

---

## 2. Failures Diagnosed & Fixed During Run 5 (`121/125` → `122/125` → `124/125` → `125/125`)

1. **`FakeNetworkTransportFactory` Multiplexed TCP Framing (Blocking Bug Discovered in Test Mock)**:
   - **Symptom:** The new DSO probe test (`TcpPool_And_Worker_Reconnect...`) timed out waiting for `Opcode=6` probes while `q1` and `q2` waited on `releaseQueriesTcs`. Noticeably, the earlier Run 3 DSO test had also masked this because its mock unblocked after 2s and asserted `dsoSeen >= 1 || Sent >= 0`.
   - **Cause:** `RunFakeTcpServerAsync` awaited `TcpHandler(...)` inline on its single frame-reader loop, preventing frame #2 (`q2`) and frame #3 (`DSO KeepAlive`) from being read while frame #1 (`q1`) awaited completion.
   - **Fix:** Added opt-in `MultiplexTcpFrames` support to `FakeNetworkTransportFactory` with a `SemaphoreSlim` write lock so pipelined queries and `Opcode=6` DSO probes execute concurrently and respond independently over the duplex stream.
2. **`FakeDnssecZone.BuildSoaRecord(".")` Root Apex Bug**:
   - **Symptom:** Constructing a root SOA record via `FakeDnssecZone.BuildSoaRecord(".")` produced `"ns1.."` (empty label) and threw inside `EncodeName`.
   - **Fix:** Handled apex `"."` in `FakeDnssecZone.BuildSoaRecord` (`suffix = zone == "." ? "" : ...`), generating valid `"ns1."` / `"hostmaster."` names.
3. **DNSSEC Wrap-Around `NSEC` & Root Unsigned-Delegation `NSEC` Mock Proofs**:
   - Added `net. -> b.net.` NSEC alongside `m.net. -> net.` in `ProtocolRDataAndDnssecChainDeepTests` so RFC 4035 §5.4 NXDOMAIN proves both `z.net.` (via wrap-around) and `*.net.` (via closest-encloser wildcard range) are absent.
   - Updated the root-signed unsigned-delegation NSEC for `"example."` in `CacheScrubberAndResolverEdgesDeepTests` so the wire `Authority` owner matches the signed NSEC record (`"example."` with bitmap `[2]`) and proves `DS example` NODATA cleanly.
4. **Statistical Rate Reordering & Routed Unusable Endpoint Alignment**:
   - Enabled `StatisticalRateModelingEnabled = true` in `UpstreamExecutor_RetryRotation_EdnsFallback_UdpErrors_And_SequentialReorder` so 12 background failures on a fresh endpoint `ep3` meaningfully reduce its predicted success probability below healthy `ep4` during sequential ranking (isolated from prior step timeouts on `ep1`/`ep2`).
   - Updated `RoutedBadEndpoints` rule to reference `${opts.Listener.BindHost}:{opts.Listener.UdpPort}` and lowered `MinAdaptiveProbeInterval` to `200ms` for fast deterministic 1s DSO probe firing.

---

## 3. Coverage Progression

| Scope | Run 3 | Run 4 | Run 5 | Run 5 vs Run 4 |
| --- | ---: | ---: | ---: | ---: |
| **Solution Lines (incl. `.g.cs`)** | 63.33% | 67.74% | **72.38%** (`14,381 / 19,870`) | **+4.64 pp** |
| **Solution Branches (incl. `.g.cs`)** | 61.79% | 67.40% | **70.45%** (`6,445 / 9,148`) | **+3.05 pp** |
| **Non-generated Lines (excl. `*.g.cs`)** | 74.06% | 79.13% | **81.71%** (`12,665 / 15,500`) | **+2.58 pp** |
| `InfinityOfficialNetwork.Utilities.DnsServer` | 61.10% | 61.10% | **61.10%** (`234 / 383`, 100% testable) | +0.00 pp |
| `InfinityOfficialNetwork.Utilities.DnsServer.Protocol` | 77.89% | 82.98% | **87.65%** (`3,357 / 3,830`) | **+4.67 pp** |
| `InfinityOfficialNetwork.Utilities.DnsServer.Services` | 73.20% | 78.43% | **80.39%** (`9,074 / 11,287`) | **+1.96 pp** |

> Excluding unrunnable OS-socket/host entry files (`Program.cs` [149 lines] and `SocketNetworkTransportFactory.cs` [311 lines]), non-generated testable line coverage reached **`12,661 / 15,040` = 84.18%** (+2.65 pp over Run 4's `81.53%`), with testable branch coverage at **`6,203 / 8,096` = 76.62%**.

### Notable Individual File Jumps vs Run 4
- `DnsWireProtocol.cs`: `79.5%` → **`94.7%`** (+15.2 pp)
- `DnsRecordCache.Maintenance.cs`: `69.8%` → **`84.0%`** (+14.2 pp)
- `TcpServerWorker.KeepAlive.cs`: `58.2%` → **`73.0%`** (+14.8 pp)
- `DnsServerHost.Tcp.cs`: `58.4%` → **`68.8%`** (+10.4 pp)
- `DnsWireProtocol.RData.cs`: `83.0%` → **`92.5%`** (+9.5 pp)
- `DnssecValidator.Chain.cs`: `68.5%` → **`76.3%`** (+7.8 pp)
- `DnsWireProtocol.Parsing.cs`: `81.1%` → **`87.5%`** (+6.4 pp)

### Remaining Uncovered Targets (Run 6 Focus)
1. `DnsRecursiveResolver.Iterative.cs` — 206 uncov (`78.9%`)
2. `DnsRecursiveResolver.Chasing.cs` — 189 uncov (`72.9%`)
3. `DnssecValidator.Chain.cs` — 122 uncov (`76.3%`)
4. `TcpServerWorker.Connection.cs` — 121 uncov (`60.5%`) & `TcpServerWorker.cs` — 120 uncov (`75.6%`)
5. `DnsServerLoggerProvider.cs` — 114 uncov (`68.2%`)
6. `DnsServerHost.Tcp.cs` — 102 uncov (`68.8%`) & `DnsServerHost.Udp.cs` — 46 uncov (`64.9%`)
