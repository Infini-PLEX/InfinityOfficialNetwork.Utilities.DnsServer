# Test Run 4 Report (`TESTS-4.md`)

**Date:** 2026-12-18  
**Configuration:** Debug (`net10.0`, MSTest + Cobertura coverage)  
**Build Status:** 0 errors, 0 warnings across all 4 projects (`Protocol`, `Services`, Host, `Tests`)  
**Result:** **116 passed, 0 failed, 0 skipped (116 total)** — Duration: `8.343s`  
**Coverage Artifacts:**  
- Initial Run 4: `InfinityOfficialNetwork.Utilities.DnsServer.Tests/bin/Debug/net10.0/TestResults/run4-coverage.cobertura.xml` (`106 passed / 10 failed`)  
- Final Run 4: `InfinityOfficialNetwork.Utilities.DnsServer.Tests/bin/Debug/net10.0/TestResults/run4-final-coverage.cobertura.xml` (`116 passed / 0 failed`)

---

## 1. New Tests Added Since Run 3 (+13 tests: 103 → 116)

1. **`Unit/ProtocolAndDnssecDeepCoverageTests.cs`**:
   - Exercises OPT pseudo-record EDNS TLV edge cases (`strictClientChecks: true` vs lenient upstream parsing), extended RCODE formatting, `BuildWireResponse` TCP keepalive and IPv6 suppression/filtering, `DnsNameUtil` escaping/overlong labels/DNAME `>255` wire synthesis, `DnssecCanonicalizer` RDATA canonicalization (`SOA`, `SRV`, `NAPTR`, `RRSIG`, `MX`, `MINFO`), multi-window TypeBitmap encoding/decoding, corrupt bitmaps, `Base32Hex` padding/validation, RSA DNSSEC algorithms (`5`, `7`, `8`, `10` including 3-octet exponent length and DS digest types `1`, `2`, `4`), wildcard NSEC and NSEC3 Opt-Out (`flags=1`) proofs, inline CNAME+NXDOMAIN proofs, ENT NSEC NODATA proofs, parent NS referral NODATA rejection (`Bogus`), NSEC3 wildcard NODATA, unsupported DS algorithm downgrade (`Insecure`), `MaxZoneTrustCacheEntries` capacity eviction, and root trust bootstrap failures.
2. **`Integration/ResolverDeepCoverageTests.cs`**:
   - Exercises `DnsRecursiveResolver` inline terminal NXDOMAIN, out-of-bailiwick CNAME chasing after empty-SOA NXDOMAIN, inline CNAME loop detection, DNAME `>255` wire synthesis `SERVFAIL`, iterative bailiwick answer & authority SOA stripping, `MaximizeNamespaceResponses` cache enrichment with IPv6 filtering across `RD=0` and `RD=1`, `CD=0` vs `CD=1` `Bogus` handling, client burst EWMA `DampenReject`, `DnsRoutingMatcher` zone & IPv4/IPv6 CIDR matching, single-flight coalescing + independent follower cancellation, glueless NS resolution (`forceResolveUncached`), DS parent-cut authority extraction, NSEC bitmap RR type discovery during scraping, Phase 0/Phase 2 NXDOMAIN short-circuiting, client preemption during scrapes, and background `RefreshCachedRecordAsync` CNAME chasing & timeout paths.
3. **`Integration/TransportHostScrubberAndLoggerDeepCoverageTests.cs`**:
   - Exercises `DnsServerHost` UDP/TCP listener endpoint gates (`port 0`, `0.0.0.0`, multicast), malformed packet flood muting (`MaxMalformedPacketsPerClientWindow`), `Opcode`, empty `QDCOUNT`, `QTYPE=OPT`, `QTYPE=AXFR`, `QCLASS=CHAOS`, `EDNS BADVERS`, TCP short-frame close, RFC 7828 TCP keepalive EDNS option rejection, `--test` sentinel (`0.0.0.0`) graceful shutdown trigger, `DnsCacheScrubberService` startup cache persistence (`CacheFilePath`) & shutdown save, `DnsLogConsoleFormatter` compact/single-line formatting, and file logger size/age rotation.

---

## 2. Failures Diagnosed & Fixed During Run 4

### Real Production Bug Fixed
1. **`DnsRecursiveResolver.Chasing.cs` (Out-of-Bailiwick CNAME After Empty-SOA NXDOMAIN Poisoning)**
   - **Symptom:** Resolving `oob-nx.zone1.example` returned `NXDOMAIN` (`RCODE=3`) instead of chasing the inline `CNAME` to `final.zone2.example` and returning `NOERROR` (`RCODE=0`).
   - **Root Cause:** In `CacheResolvedResponse`, when `acceptedResponse.HeaderResponseCode == 3` contained inline CNAME/DNAME answers (`acceptedResponse.Answers.Count > 0`) without an authoritative SOA in `Authorities`, `CacheValidNegativeSoa(terminalTarget, ..., allowFallbackWithoutSoa: true)` cached a synthetic fallback NXDOMAIN entry for `terminalTarget` (`final.zone2.example`). Hop 1 of the recursive chase immediately hit that poisoned fallback NXDOMAIN entry.
   - **Fix:** Changed `allowFallbackWithoutSoa` to `false` on the inline `Answers.Count > 0` branch so `terminalTarget` is negative-cached only when a valid in-bailiwick SOA in `Authorities` proves it. Verified `oob-nx.zone1.example` now resolves `final.zone2.example` cleanly to `NOERROR`.

### Initial Test Harness & Mock Adjustments (`106/116` → `110/116` → `116/116`)
- **`DnsNameUtil.NormalizeFqdn` dotless contract:** Removed trailing dots from mock handler string checks (`ExtractQName` / `NormalizeFqdn` returns dotless FQDNs except `"."`).
- **`FakeDnsPacketBuilder.WithHeader` default `isResponse`:** Set `isResponse: false` when constructing UDP/TCP client test queries.
- **`DnsCacheScrubberService` persistence minimum clamp:** Adjusted startup persistence interval wait to account for the `5,000 ms` floor (`Math.Max(5_000L, ...)`).
- **DNAME overflow wire math (`>255` octets):** Increased synthesized owner label sizes so `ProtocolAndDnssecDeepCoverageTests` (`60 + 205 = 266 > 255`) and `ResolverDeepCoverageTests` (`toolong.` + 249-byte target = `257 > 255`) genuinely exceed 255 octets.
- **Traffic protection EWMA window:** Configured `EwmaWindowSeconds = 1.0` in `ResolverDeepCoverageTests` so client QPS burst (`ClientBurstQpsThreshold = 5.0`) triggers `DampenReject` within 60 queries.
- **DNSSEC-enabled scraping & CNAME refresh:** Supplied signed `FakeDnssecZone` trust chains (`.` -> `example.` -> `scrape-nsec.example.`) for DNSSEC-enabled scraping tests and separated unsigned `alias-refresh.example` into its own `Dnssec.Enabled = false` resolver environment.
- **Malformed packet flood isolation:** Sent UDP protocol-gate queries (`Opcode`, `Empty QD`, `OPT`, `AXFR`, `CHAOS`, `BADVERS`) from `192.0.2.6` so the intentional 3rd malformed frame from `192.0.2.5` exercises silent flood muting cleanly.

---

## 3. Coverage Progression

| Scope | Run 2 | Run 3 | Run 4 | Run 4 vs Run 3 |
| --- | ---: | ---: | ---: | ---: |
| **Solution Lines (incl. `.g.cs`)** | 60.96% | 63.33% | **67.74%** (`13,459 / 19,870`) | **+4.41 pp** |
| **Solution Branches (incl. `.g.cs`)** | 59.08% | 61.79% | **67.40%** (`6,166 / 9,148`) | **+5.61 pp** |
| **Non-generated Lines (excl. `*.g.cs`)** | 71.16% | 74.06% | **79.13%** (`12,322 / 15,572`) | **+5.07 pp** |
| `InfinityOfficialNetwork.Utilities.DnsServer` | 61.10% | 61.10% | **61.10%** (`234 / 383`) | +0.00 pp |
| `InfinityOfficialNetwork.Utilities.DnsServer.Protocol` | 70.90% | 77.89% | **82.98%** (`3,198 / 3,854`) | **+5.09 pp** |
| `InfinityOfficialNetwork.Utilities.DnsServer.Services` | 71.59% | 73.20% | **78.43%** (`8,890 / 11,335`) | **+5.23 pp** |

> Excluding unrunnable OS-socket/host entry files (`Program.cs`, 149 lines, and `SocketNetworkTransportFactory.cs`, 311 lines), non-generated testable line coverage reached **`12,318 / 15,108` = 81.53%** (up from **76.30%** in Run 3; `+843` newly covered testable lines).

### Top Remaining Uncovered Testable Files (Run 4 Targets for Run 5)
1. `DnsRecursiveResolver.Iterative.cs` — 238 uncov (`75.8%`, 744/982)
2. `DnsRecursiveResolver.Chasing.cs` — 191 uncov (`72.9%`, 513/704)
3. `DnssecValidator.Chain.cs` — 165 uncov (`68.5%`, 359/524)
4. `DnsServerHost.Tcp.cs` — 136 uncov (`58.4%`, 191/327)
5. `TcpServerWorker.Connection.cs` — 129 uncov (`57.8%`, 177/306)
6. `TcpServerWorker.cs` — 115 uncov (`76.6%`, 377/492)
7. `DnsServerLoggerProvider.cs` — 114 uncov (`68.3%`, 245/359)
8. `DnsCacheScrubberService.Workers.cs` — 106 uncov (`76.7%`, 348/454)
9. `DnsRecordCache.Maintenance.cs` — 101 uncov (`69.8%`, 233/334)
10. `DnsRecursiveResolver.Scraping.cs` — 95 uncov (`79.0%`, 357/452)
11. `DnsWireProtocol.cs` — 92 uncov (`79.5%`, 357/449)
12. `DnsTcpConnectionPool.cs` — 88 uncov (`77.2%`, 298/386)
13. `DnssecValidator.Negative.cs` — 86 uncov (`77.2%`, 291/377)
14. `DnsWireProtocol.RData.cs` — 79 uncov (`83.0%`, 385/464)
15. `TcpServerWorker.KeepAlive.cs` — 79 uncov (`58.2%`, 110/189)
16. `UpstreamTransportExecutor.cs` — 78 uncov (`79.9%`, 310/388)
17. `DnsRecursiveResolver.cs` — 72 uncov (`83.3%`, 360/432)
18. `UpstreamTransportExecutor.Transport.cs` — 72 uncov (`73.3%`, 198/270)
19. `DnsWireProtocol.Parsing.cs` — 68 uncov (`81.1%`, 292/360)
20. `DnssecValidator.cs` — 61 uncov (`79.8%`, 241/302)
