# Test Run 3 Report (`TESTS-3.md`)

**Date:** 2026-12-18  
**Configuration:** Debug (`net10.0`, MSTest + Cobertura coverage)  
**Build Status:** 0 errors, 0 warnings across all 4 projects (`Protocol`, `Services`, Host, `Tests`)  
**Result:** **103 passed, 0 failed, 0 skipped (103 total)** — Duration: `3.472s`  
**Coverage Artifact:** `InfinityOfficialNetwork.Utilities.DnsServer.Tests/bin/Debug/net10.0/TestResults/run3-coverage.cobertura.xml`

---

## 1. New Tests & Fixes Since Run 2

### Critical Production Security Bug Fixed
1. **`Ed25519Verifier.cs` (Small-Order Torsion Point Forgery Vulnerability)**
   - **Discovery:** Calling `DnssecCryptoVerifier.VerifyRrsigSignature` with an all-zero 32-byte Ed25519 public key (`0x00..00`) and all-zero 64-byte signature returned **`true`** for arbitrary messages.
   - **Root Cause:** On Curve25519 Edwards form, compressed encoding `0x00..00` decompresses to the order-4 torsion point `(sqrt(-1), 0)`. When `S = 0` and both `A` and `R` lie in the small-order torsion subgroup (`8 * A == O` and `8 * R == O`), the cofactor-cleared check `[8]([S]B - R - [k]A) == O` reduces to `O == O` regardless of message digest `k`.
   - **Fix:** Added `IsIdentityPoint` and `IsSmallOrder` checks rejecting all small-order cofactor torsion points on both `pointA` (public key) and `pointR` (`R` component of signature) during decompression in `Ed25519Verifier.Verify`. All RFC 8032 vectors continue to pass while torsion keys/nonces are strictly rejected.

### New Edge-Case Test Suites Added (+14 tests: 89 → 103)
- **`Unit/ProtocolFuzzAndEdgeCaseTests.cs`**: Fuzzes corrupt/truncated RDATA across all explicitly decoded RR types (`A`, `AAAA`, `NS`, `CNAME`, `PTR`, `DNAME`, `MINFO`, `RP`, `MX`, `SOA`, `SRV`, `NAPTR`, `TXT`, `DS`, `DNSKEY`, `RRSIG`, `NSEC`, `NSEC3`, `SVCB`, `HTTPS`, `CAA`), validates RFC 3597 opaque fallback for unimplemented types (`HINFO`, `LOC`, `CERT`, `SSHFP`, `NSEC3PARAM`, `TLSA`, `CSYNC`, `ZONEMD`, `URI`), exercises non-IN class opacity, misplaced `OPT` rejection, extended RCODE + EDNS options (keepalive, cookie, ECS, unknown TLV), `TryBuildUdpDnsQuery`/`TryBuildTcpDnsQuery` error cases, round-trip wire serialization via `BuildWireResponse`, `DnsNameUtil` IDN/escaping/DNAME substitution bounds, NSEC3 Opt-Out (`flags=1`), wildcard missing proof (`Bogus`), future inception (`Bogus`), and DS `SERVFAIL` (`Indeterminate`).
- **`Unit/CacheMaintenanceEdgeCaseTests.cs`**: Verifies `ScrubExpiredEntries` across expired positive records, NXDOMAIN entries, delegation cuts, priority refresh cooldown history, scrape dedup cooldowns, and stale observed-query maps; exercises overflow LRU eviction phases for records and delegations; validates priority refresh cursor wrapping and exponential failure backoff.
- **`Integration/ResolverTransportAndHostEdgeCasesTests.cs`**: Tests `PredefinedUpstream` empty forwarder `SERVFAIL`, `RA=0` fallback, stale cached delegation eviction + `MaxDelegationHops` cutoff, `MaxCnameDepth` capping, cached `DNAME` substitution, secondary-failure scrape short-circuit & pre-canceled scrape return (`DnsScrapeOutcome.Skipped`), `DnsServerHost` UDP truncation (`TC=1`) with `DO=1`/`CD=1`, and uncompressed TCP multi-query pipelining + clean zero-length EOF handling.

---

## 2. Coverage Progression

| Scope | Baseline | Run 1 | Run 2 | Run 3 | Run 3 vs Run 2 |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Solution Lines (incl. `.g.cs`)** | 34.37% | 57.53% | 60.96% | **63.33%** (`12,583 / 19,870`) | **+2.37 pp** |
| **Solution Branches (incl. `.g.cs`)** | 28.85% | 54.75% | 59.08% | **61.79%** (`5,653 / 9,148`) | **+2.71 pp** |
| **Non-generated Lines (excl. `*.g.cs`)** | 41.10% | 67.01% | 71.16% | **74.06%** (`11,479 / 15,500`) | **+2.90 pp** |
| `InfinityOfficialNetwork.Utilities.DnsServer` | 49.87% | 61.10% | 61.10% | **61.10%** (`234 / 383`) | +0.00 pp |
| `InfinityOfficialNetwork.Utilities.DnsServer.Protocol` | 25.44% | 57.81% | 70.90% | **77.89%** (`2,983 / 3,830`) | **+6.99 pp** |
| `InfinityOfficialNetwork.Utilities.DnsServer.Services` | 46.11% | 70.33% | 71.59% | **73.20%** (`8,262 / 11,287`) | **+1.61 pp** |

> Excluding unrunnable OS-socket/host entry files (`Program.cs`, 149 lines, and `SocketNetworkTransportFactory.cs`, 311 lines), non-generated testable line coverage is **`11,475 / 15,040` = 76.30%** (up from **73.32%** in Run 2).

### Top Remaining Uncovered Testable Files (Run 3)
1. `DnsRecursiveResolver.Chasing.cs` — 336 uncov (`51.9%`, 362/698)
2. `DnsRecursiveResolver.Iterative.cs` — 311 uncov (`68.2%`, 667/978)
3. `DnsRecursiveResolver.Scraping.cs` — 179 uncov (`60.4%`, 273/452)
4. `DnssecValidator.Chain.cs` — 175 uncov (`66.0%`, 340/515)
5. `DnsRecursiveResolver.cs` — 160 uncov (`63.0%`, 272/432)
6. `TcpServerWorker.cs` — 149 uncov (`69.7%`, 342/491)
7. `DnsServerHost.Tcp.cs` — 147 uncov (`55.0%`, 180/327)
8. `TcpServerWorker.Connection.cs` — 147 uncov (`52.0%`, 159/306)
9. `DnssecValidator.cs` — 136 uncov (`54.4%`, 162/298)
10. `DnsCacheScrubberService.Workers.cs` — 133 uncov (`70.6%`, 320/453)
11. `DnssecValidator.Negative.cs` — 125 uncov (`65.9%`, 242/367)
12. `DnsTcpConnectionPool.cs` — 118 uncov (`69.3%`, 266/384)
13. `DnsServerLoggerProvider.cs` — 117 uncov (`67.4%`, 242/359)
14. `DnsRecordCache.Maintenance.cs` — 100 uncov (`69.9%`, 232/332)
15. `DnsWireProtocol.Parsing.cs` — 99 uncov (`72.5%`, 261/360)

---

## 3. Next Actions for Run 4
Inspect exact uncovered line ranges across the top uncovered files (`DnsRecursiveResolver.*`, `DnssecValidator.*`, `TcpServerWorker.*`, `DnsTcpConnectionPool.cs`, `DnsServerHost.*`, `DnsServerLoggerProvider.cs`, `DnsWireProtocol.*`, `UpstreamTransportExecutor.*`, `DnsCacheScrubberService.*`) and write focused unit/integration tests covering every remaining testable branch to drive testable coverage toward 90%+.
