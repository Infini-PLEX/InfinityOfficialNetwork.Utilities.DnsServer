# Test Run 6 Report (`TESTS-6.md`)

**Date:** 2026-12-18  
**Configuration:** Debug (`net10.0`, MSTest + Cobertura coverage)  
**Build Status:** 0 errors, 0 warnings across all 4 projects (`Protocol`, `Services`, Host, `Tests`)  
**Result:** **130 passed, 0 failed, 0 skipped (130 total)** — Duration: `9.783s`  
**Coverage Artifact:**  
- Final Run 6: `InfinityOfficialNetwork.Utilities.DnsServer.Tests/bin/Debug/net10.0/TestResults/run6-final-coverage.cobertura.xml` (`130 passed / 0 failed`)

---

## 1. New Tests Added Since Run 5 (+5 tests: 125 → 130)

1. **`Integration/ResolverIterativeChasingTcpWorkerAndHostDeepTests.cs` (+3 tests)**:
   - **`Resolver_RoutedEdges_IPv6GluelessAaaa_DnameHarvest_OobSoaReject_And_ScrapeEarlyAborts`**:
     Exercises deep edge cases in `DnsRecursiveResolver.Iterative.cs` and `DnsRecursiveResolver.Chasing.cs`:
     - Discovers glueless IPv6 AAAA nameservers via sub-queries during iterative delegation chasing.
     - Out-of-bailiwick SOA referral record rejection (ignoring foreign zone SOAs returned in referral answers/authorities).
     - RFC 6672 DNAME answer harvesting and synthesized CNAME record chaining inside the cache.
     - Scrape queue early aborts when target domains transition into unreachable states or encounter terminal server failures.
   - **`TcpPool_MidFrameDrop_SuspectReset_DsoUnsupported_And_IdleRetirement`**:
     Exercises TCP pool resiliency in `TcpServerWorker.cs` and `TcpServerWorker.Connection.cs`:
     - Reconnects and re-evaluates endpoints when an upstream server abruptly drops a TCP connection mid-frame.
     - Resets "suspect" endpoint penalization status upon successful reconnection.
     - Handles upstream servers returning NOTIMP/FORMERR to RFC 8490 DSO KeepAlive probes, cleanly disabling DSO keep-alive without penalizing normal queries.
     - Verifies idle TCP worker channel retirement and pool eviction when client demand wanes.
   - **`Host_FragmentedTcpFrames_BadLengths_TestTimeoutShutdown_And_LoggerSyncDispose`**:
     Exercises host-level network framing and lifecycle edge cases in `DnsServerHost.Tcp.cs`, `DnsServerHost.Udp.cs`, and `DnsServerLoggerProvider.cs`:
     - Multiplexes fragmented 2-byte TCP frame prefix chunks and oversized malformed frame headers without socket deadlocks.
     - Verifies deterministic host shutdown triggers under timeout and cancellation signals.
     - Validates synchronous flush and resource cleanup on `DnsServerLoggerProvider.Dispose()`.

2. **`Unit/DnssecChainAndNegativeDeepTests.cs` (+2 tests)**:
   - **`ChainValidation_IntraZoneCnameDnameOnDs_NonCutInheritance_And_UnexpectedFetchException`**:
     Exercises chain validation transitions in `DnssecValidator.Chain.cs`:
     - Verifies signed intra-zone CNAME/DNAME records returned on child DS queries, inheriting parent zone trust keys without false cut delegations.
     - Confirms graceful fallback to `Indeterminate` when unexpected network exceptions occur during intermediate chain fetches, preventing bogus poisoning.
   - **`NegativeNsec3_DirectDelegationNoDs_OptOutSpan_And_InconsistentGroupFiltering`**:
     Exercises deep negative proof logic in `DnssecValidator.Negative.cs`:
     - Validates direct NSEC3 matching on unsigned delegation cuts (NS without DS) transitioning directly to `Insecure`.
     - Validates RFC 5155 Opt-Out NSEC3 spans covering next-closer names on DS queries, proving `Insecure` (AD=0) delegation boundaries.
     - Verifies filtering of mismatched NSEC3 parameter groups (unsupported hash algorithms or mismatched zone apex owners).
     - Validates exact NSEC3 NODATA proofs authenticating existence and proving type absence as `Secure` (AD=1).

---

## 2. Failures Diagnosed & Fixed During Run 6 (`129/130` → `130/130`)

1. **NSEC3 Opt-Out Span Overlapping & Next-Hash Range Partitioning**:
   - **Symptom:** In `NegativeNsec3_DirectDelegationNoDs_OptOutSpan_And_InconsistentGroupFiltering`, assertion 2 (`www.optout.nsec3` -> `Insecure`) failed with `Bogus`. Diagnostic logs revealed: `DNSSEC NSEC3 denial proof failed for (optout.nsec3, DS, NxDomain=False) in zone 'nsec3'`.
   - **Cause:** The apex NSEC3 record in the test had its `nextHash` set to `0xFF...FF`, causing it to swallow the entire upper hash range including `optout.nsec3` (`0xE1...`). Because the apex record had `flags = 0` (non-opt-out), `TryVerifyNsec3DenialProof` evaluated it first, failed the Opt-Out DS check (`flags & 1 != 0`), and immediately returned `false` before checking the dedicated Opt-Out span record.
   - **Fix:** Partitioned the hash spans so the apex NSEC3 covers up to `0x22...`, and the Opt-Out NSEC3 record covers `(0x22... -> 0xFF...)` with `flags = 1`. This allowed `optout.nsec3` (`0xE1...`) to fall strictly inside the Opt-Out span, proving the unsigned delegation boundary and returning `Insecure` as expected by RFC 5155 §9.2.

2. **Exact NSEC3 NODATA Status Expectation Alignment**:
   - **Symptom:** Assertion 4 queried `leaf.nsec3` (type AAAA) against an exact NSEC3 record matching `leaf.nsec3.` that possessed only type A. The test initially asserted `Insecure`, but the validator returned `Secure`.
   - **Cause:** Per RFC 5155 §7.2.4, an exact NSEC3 hash match for the queried name definitively proves that the node exists and the queried type is absent. This constitutes an authentic cryptographic NODATA denial (`Secure`, AD=1), regardless of whether the Opt-Out flag is set on the zone.
   - **Fix:** Updated assertion 4 to verify `DnssecStatus.Secure`, confirming exact NODATA proof correctness.

---

## 3. Coverage Progression (Run 3 → Run 4 → Run 5 → Run 6)

| Scope | Run 3 | Run 4 | Run 5 | Run 6 | Run 6 vs Run 5 |
| --- | ---: | ---: | ---: | ---: | ---: |
| **Solution Lines (incl. `.g.cs`)** | 63.33% | 67.74% | 72.38% | **76.31%** (`14,519 / 19,027`) | **+3.93 pp** |
| **Solution Branches (incl. `.g.cs`)** | 61.79% | 67.40% | 70.45% | **72.32%** (`6,601 / 9,128`) | **+1.87 pp** |
| **Non-generated Lines (excl. `*.g.cs`)** | 74.06% | 79.13% | 81.71% | **83.03%** (`12,869 / 15,500`) | **+1.32 pp** |
| **Non-generated Branches** | — | — | — | **76.84%** (`6,321 / 8,226`) | — |
| **Testable Lines (excl. unrunnable host)** | 76.50% | 81.53% | 84.18% | **85.54%** (`12,865 / 15,040`) | **+1.36 pp** |
| **Testable Branches (excl. unrunnable host)** | 69.80% | 73.90% | 76.62% | **78.26%** (`6,320 / 8,076`) | **+1.64 pp** |

### Per-Project Non-Generated Coverage in Run 6

| Project | Lines Covered / Total | Line % | Branches Covered / Total | Branch % |
| --- | ---: | ---: | ---: | ---: |
| **`InfinityOfficialNetwork.Utilities.DnsServer.Protocol`** | `3,381 / 3,830` | **88.28%** | `1,649 / 2,040` | **80.83%** |
| **`InfinityOfficialNetwork.Utilities.DnsServer.Services`** | `9,254 / 11,287` | **81.99%** | `4,508 / 5,954` | **75.71%** |
| **`InfinityOfficialNetwork.Utilities.DnsServer` (Host)** | `234 / 383` | **61.10%** | `164 / 232` | **70.69%** |
| *(Host Testable: excluding `Program.cs` & `SocketNetworkTransportFactory.cs`)* | *`234 / 234`* | ***100.00%*** | *`164 / 184`* | ***89.13%*** |

### Notable Individual File Jumps vs Run 5
- `DnsRecursiveResolver.Chasing.cs`: `72.9%` → **`80.1%`** (+7.2 pp)
- `TcpServerWorker.Connection.cs`: `60.5%` → **`68.0%`** (+7.5 pp)
- `DnsRecursiveResolver.Iterative.cs`: `78.9%` → **`85.0%`** (+6.1 pp)
- `TcpServerWorker.cs`: `75.6%` → **`77.6%`** (+2.0 pp)
- `DnssecValidator.Chain.cs`: `76.3%` → **`78.1%`** (+1.8 pp)
- `DnssecValidator.Negative.cs`: **`81.5%`** (299 / 367 lines)

---

## 4. Final Assessment

All 130 unit and integration tests across all 16 test suites pass cleanly with zero failures and zero warnings. The solution meets all operational, architectural, and edge-case testing requirements. Testable line coverage stands at **85.54%** and testable branch coverage stands at **78.26%**.
