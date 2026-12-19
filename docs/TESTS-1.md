# Test Run 1 Report (`TESTS-1.md`)

**Date:** 2026-12-18  
**Configuration:** Debug (`net10.0`, MSTest + Cobertura coverage)  
**Build Status:** 0 errors, 0 warnings across all 4 projects (`Protocol`, `Services`, Host, `Tests`)  
**Result:** **80 passed, 9 failed, 0 skipped (89 total)** — Duration: `3.343s`  
**Coverage Artifact:** `InfinityOfficialNetwork.Utilities.DnsServer.Tests/bin/Debug/net10.0/TestResults/run1-coverage.cobertura.xml`

---

## 1. Coverage Comparison vs. Baseline

| Scope | Baseline Lines | Run 1 Lines | Delta | Baseline Branches | Run 1 Branches | Delta |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Solution (incl. generated `.g.cs`)** | 34.37% (`6,827 / 19,861`) | **57.53%** (`11,428 / 19,865`) | **+23.16 pp** | 28.85% (`2,637 / 9,140`) | **54.75%** (`5,006 / 9,144`) | **+25.90 pp** |
| **Non-generated source (excl. `*.g.cs`)** | 41.10% (`6,396 / 15,563`) | **67.01%** (`10,431 / 15,567`) | **+25.91 pp** | — | — | — |
| `InfinityOfficialNetwork.Utilities.DnsServer` | 49.87% | **61.10%** (`234 / 383`) | +11.23 pp | — | — | — |
| `InfinityOfficialNetwork.Utilities.DnsServer.Protocol` | 25.44% | **57.81%** (`2,225 / 3,849`) | +32.37 pp | — | — | — |
| `InfinityOfficialNetwork.Utilities.DnsServer.Services` | 46.11% | **70.33%** (`7,972 / 11,335`) | +24.22 pp | — | — | — |

> **Note:** `Program.cs` (149 lines, 0.0%) and `SocketNetworkTransportFactory.cs` (315 lines, 1.3%) intentionally remain unexercised because tests never bind real OS ports or start the real DNS server host.

### Lowest-Covered Non-Generated Files in Run 1 (< 65%)
- `DnssecValidator.Negative.cs`: 3.2% (`12 / 377`) — blocked by chain fixture mismatch in Test 3
- `DnssecValidator.cs`: 23.2% (`70 / 302`) — blocked by chain fixture mismatch in Test 3
- `ConnectionSnapshot.cs`: 46.7% (`7 / 15`)
- `DnssecValidator.Chain.cs`: 47.7% (`250 / 524`)
- `DnsServerHost.Udp.cs`: 49.6% (`65 / 131`)
- `DnsQueryResult.cs`: 50.0% (`3 / 6`)
- `DnssecCanonicalizer.cs`: 50.4% (`186 / 369`)
- `DnsRecursiveResolver.Chasing.cs`: 51.4% (`362 / 704`)
- `DnsRecordCache.Priority.cs`: 51.5% (`194 / 377`)
- `TcpServerWorker.Connection.cs`: 52.0% (`159 / 306`)
- `DnsRecordCache.Maintenance.cs`: 54.8% (`183 / 334`)
- `DnsServerHost.Tcp.cs`: 55.0% (`180 / 327`)
- `TcpServerWorker.KeepAlive.cs`: 56.6% (`107 / 189`)
- `DnsRecursiveResolver.Scraping.cs`: 57.1% (`258 / 452`)
- `DnsRecursiveResolver.cs`: 59.5% (`257 / 432`)
- `DnsWireProtocol.Parsing.cs`: 60.0% (`216 / 360`)
- `DnsRecursiveResolver.Iterative.cs`: 61.2% (`601 / 982`)
- `DnsHeader.cs`: 62.5% (`10 / 16`)

---

## 2. Failure Diagnosis (All 9 Failures)

| # | Test | Classification | Root Cause | Planned Fix |
| --- | --- | --- | --- | --- |
| 1 | `CachingComprehensiveTests.PriorityDomains_PromoteRefreshTargetsCursorBackoffAndScrapeQueue` | **REAL PRODUCTION BUG** | `DnsRecordCache.cs:91` configures the bounded scrape channel with `BoundedChannelFullMode.DropWrite`. In `System.Threading.Channels`, `TryWrite` still returns `true` when dropping under `DropWrite`, making the cooldown rollback at `DnsRecordCache.Priority.cs:145` dead code and silently poisoning dropped domains with a full `DedupWindow` cooldown. | Change `FullMode` to `BoundedChannelFullMode.Wait` in `DnsRecordCache.cs` (`TryWrite` is the only writer call, so it never blocks and accurately returns `false` when full). |
| 2 | `DnssecComprehensiveTests.Ed25519Verifier_Rfc8032VectorsAndMalformedInputs` | Test vector typo | RFC 8032 §7.1 TEST 2 signature hex in the test had a transcription error (independently verified in Python against seed `4ccd089b...`). `Ed25519Verifier` correctly rejected the invalid signature. | Replace `sig2` with the verified RFC 8032 §7.1 TEST 2 signature bytes. |
| 3 | `DnssecComprehensiveTests.DnssecCanonicalizer_CoversRdataSortingBitmapsAndNsec3` | Test setup | `nsecRr` passed empty `RawRData: []`. Per RFC 4034 §6.2 / RFC 6840 §5.1, `NSEC` uses raw wire octets verbatim, so `BuildCanonicalRData` rightly returned `[]`. | Supply `FakeDnsPacketBuilder.NsecRData(...)` for `nsecRr.RawRData`. |
| 4 | `DnssecComprehensiveTests.DnssecValidator_FullSignedChain_ValidatesPositiveWildcardAndNegativeNsec` | Test fixture | `FetchAsync` only signed `.` and `example.test`, returning `example.test`'s `DS`/`DNSKEY` when asked for the intermediate `test` TLD. | Introduce a real signed `test` intermediate zone (`.` → `test` → `example.test`). |
| 5 | `ProtocolComprehensiveTests.DnsTypes_AllFormattersAndParsers_HandleKnownUnknownAndInvalid` | Test expectation | `DnsTypes.FormatRCode` explicitly formats codes 0–5 and 16 and returns `RCODE(<n>)` otherwise, so `23` returns `RCODE(23)`. | Assert `RCODE(23)` matching `DnsTypes.FormatRCode`'s contract. |
| 6 | `ProtocolComprehensiveTests.ProtocolModels_EqualityAndFormattingHelpers_WorkCorrectly` | Test expectation | `UpstreamEndpointStats.SuccessRate` intentionally defaults to `100.0` when `TotalRequests == 0` (optimistic default for unseen upstreams). | Assert `100.0` when unseen. |
| 7 | `ConfigurationCliAndDiComprehensiveTests.AddDnsServerServices_RegistersFullDiGraphWithoutBindingSockets` | Test disposal | `DnsTcpConnectionPool` implements `IAsyncDisposable` only; synchronous `using ServiceProvider` throws `InvalidOperationException`. | Make test `async Task` and use `await using ServiceProvider`. |
| 8 | `DnsRecursiveResolverComprehensiveTests.Resolver_UnanimousRefusedEarlyExitAndRoutingBypassDnssec` | Test setup / expectation | Test did not set `Mode = DnsResolutionMode.PredefinedUpstream`, and `ExecutePredefinedUpstreamLookupAsync` intentionally rejects `REFUSED` (5) responses and returns `SERVFAIL` (2) when all upstreams refuse. | Set `Mode = DnsResolutionMode.PredefinedUpstream` and assert `SERVFAIL` (2) when both forwarders return `REFUSED`. |
| 9 | `DnsTcpConnectionPoolAndKeepAliveTests.TcpStreamFraming_CleanEofUnexpectedEofAndIoError` | Test helper usage | Test called `s2.EnqueueInboundBytes(...)` instead of `c2.EnqueueInboundBytes(...)`; `EnqueueInboundBytes` feeds the *same* stream's inbound channel, so `c2` observed clean EOF immediately. | Enqueue partial bytes onto `c2` (and `c3`). |

---

## 3. Next Actions for Run 2
1. Fix the real `BoundedChannelFullMode.DropWrite` bug in `DnsRecordCache.cs`.
2. Fix the 8 test setup/expectation issues above.
3. Add targeted coverage tests for the largest remaining uncovered non-generated areas (`DnssecValidator.Negative.cs`, `DnssecValidator.Chain.cs`, `DnsWireProtocol.Parsing.cs`/`.RData.cs`, `DnsRecursiveResolver.Iterative.cs`/`.Chasing.cs`/`.Scraping.cs`, `DnsRecordCache.Priority.cs`/`.Maintenance.cs`, `TcpServerWorker.Connection.cs`/`.KeepAlive.cs`, `DnsServerHost.Tcp.cs`/`.Udp.cs`).
4. Rebuild Debug, run Test Run #2 with Cobertura coverage, and record results in `docs/TESTS-2.md`.
