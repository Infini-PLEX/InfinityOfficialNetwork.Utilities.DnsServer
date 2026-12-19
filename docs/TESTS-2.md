# Test Run 2 Report (`TESTS-2.md`)

**Date:** 2026-12-18  
**Configuration:** Debug (`net10.0`, MSTest + Cobertura coverage)  
**Build Status:** 0 errors, 0 warnings across all 4 projects (`Protocol`, `Services`, Host, `Tests`)  
**Result:** **89 passed, 0 failed, 0 skipped (89 total)** — Duration: `3.323s`  
**Coverage Artifact:** `InfinityOfficialNetwork.Utilities.DnsServer.Tests/bin/Debug/net10.0/TestResults/run2-coverage.cobertura.xml`

---

## 1. Fixes Applied Since Run 1

### Real Production Bug Fix
1. **`DnsRecordCache.cs` (`BoundedChannelFullMode.DropWrite` → `BoundedChannelFullMode.Wait`)**
   - With `DropWrite`, `Channel<DomainScrapeTarget>.Writer.TryWrite` silently dropped overflowing scrape requests **while returning `true`**, making the atomic cooldown rollback at `DnsRecordCache.Priority.cs:145` unreachable and falsely placing dropped domains onto the full deduplication cooldown window.
   - Changing `FullMode` to `Wait` causes `TryWrite` (the only writer call site) to return `false` immediately without blocking when the channel is full, properly rolling back the cooldown timestamp and logging the drop.

### Test Suite Fixes
- **`DnssecComprehensiveTests.cs`**: Corrected RFC 8032 §7.1 TEST 2 signature vector (verified in Python against seed `4ccd089b...`), supplied raw wire RDATA for the `NSEC` canonicalization check, added a signed intermediate `test` zone (`.` → `test` → `example.test`), aligned `DecodeTypeBitmap` assertions with its contract (returns all decoded bits verbatim), and used an RRSIG-only response for the `QType == 46` `Indeterminate` branch.
- **`ProtocolComprehensiveTests.cs`**: Aligned `FormatRCode(23)` (`"RCODE(23)"`), unseen `UpstreamEndpointStats.SuccessRate` (`100.0`), and percentage scale (`50.0`).
- **`ConfigurationCliAndDiComprehensiveTests.cs`**: Made DI graph test `async Task` with `await using ServiceProvider` (since `DnsTcpConnectionPool` implements `IAsyncDisposable`) and registered a stub `IHostApplicationLifetime`.
- **`DnsRecursiveResolverComprehensiveTests.cs`**: Set `DnsResolutionMode.PredefinedUpstream` and asserted `SERVFAIL` (2) when all forwarders return `REFUSED` (5).
- **`DnsTcpConnectionPoolAndKeepAliveTests.cs`**: Directed `EnqueueInboundBytes` and `FaultInbound` onto the client reader stream (`c2`/`c3`/`c4`) instead of the peer stream (fixing a hang during Test Run 2 attempt 2 caught via `--hangdump`).

---

## 2. Coverage Progression

| Scope | Baseline | Run 1 | Run 2 | Run 2 vs Baseline |
| --- | ---: | ---: | ---: | ---: |
| **Solution Lines (incl. `.g.cs`)** | 34.37% (`6,827 / 19,861`) | 57.53% (`11,428 / 19,865`) | **60.96%** (`12,110 / 19,865`) | **+26.59 pp** |
| **Solution Branches (incl. `.g.cs`)** | 28.85% (`2,637 / 9,140`) | 54.75% (`5,006 / 9,144`) | **59.08%** (`5,402 / 9,144`) | **+30.23 pp** |
| **Non-generated Lines (excl. `*.g.cs`)** | 41.10% (`6,396 / 15,563`) | 67.01% (`10,431 / 15,567`) | **71.16%** (`11,078 / 15,567`) | **+30.06 pp** |
| `InfinityOfficialNetwork.Utilities.DnsServer` | 49.87% | 61.10% | **61.10%** (`234 / 383`) | +11.23 pp |
| `InfinityOfficialNetwork.Utilities.DnsServer.Protocol` | 25.44% | 57.81% | **70.90%** (`2,729 / 3,849`) | +45.46 pp |
| `InfinityOfficialNetwork.Utilities.DnsServer.Services` | 46.11% | 70.33% | **71.59%** (`8,115 / 11,335`) | +25.48 pp |

> Excluding unrunnable OS-socket/host entry files (`Program.cs`, 149 lines, and `SocketNetworkTransportFactory.cs`, 315 lines), non-generated testable line coverage is **`11,074 / 15,103` = 73.32%**.

### Top Remaining Uncovered Testable Files (Run 2)
1. `DnsRecursiveResolver.Iterative.cs` — 381 uncov (`61.2%`, 601/982)
2. `DnsRecursiveResolver.Chasing.cs` — 342 uncov (`51.4%`, 362/704)
3. `DnsRecursiveResolver.Scraping.cs` — 194 uncov (`57.1%`, 258/452)
4. `DnssecValidator.Negative.cs` — 194 uncov (`48.5%`, 183/377)
5. `DnssecValidator.Chain.cs` — 180 uncov (`65.6%`, 344/524)
6. `DnsRecursiveResolver.cs` — 175 uncov (`59.5%`, 257/432)
7. `DnsWireProtocol.RData.cs` — 162 uncov (`65.1%`, 302/464)
8. `TcpServerWorker.cs` / `.Connection.cs` / `.KeepAlive.cs` — 376 uncov combined
9. `DnsServerHost.Tcp.cs` / `.Udp.cs` / `.QueryPipeline.cs` / `.cs` — 332 uncov combined
10. `DnsRecordCache.Maintenance.cs` — 146 uncov (`56.3%`, 188/334)
11. `DnsWireProtocol.Parsing.cs` — 144 uncov (`60.0%`, 216/360)
12. `DnssecValidator.cs` — 142 uncov (`53.0%`, 160/302)
13. `DnsCacheScrubberService.Workers.cs` — 136 uncov (`70.0%`, 318/454)

---

## 3. Next Actions for Run 3
Add focused edge-case tests targeting the uncovered branches inside the 13 files above (`DnssecValidator*`, `DnsWireProtocol*`, `DnsRecursiveResolver*`, `DnsRecordCache.Maintenance.cs`, `TcpServerWorker*`, `DnsServerHost*`, and `DnsCacheScrubberService.Workers.cs`), re-run coverage, fix any bugs exposed, and document Run 3 in `docs/TESTS-3.md`.
