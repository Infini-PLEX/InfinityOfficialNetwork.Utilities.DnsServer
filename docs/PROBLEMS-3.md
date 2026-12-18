# Problems & Risk Analysis Report — Turn 3 (`PROBLEMS-3.md`)

This document records all architectural flaws, protocol compliance issues, concurrency/cache edge cases, logging regressions, and deep code audit findings uncovered during Turn 3 across `InfinityOfficialNetwork.Utilities.DnsServer` (.NET 10).

Part I covers the Turn 3 design & refactoring risks (Workstreams A–E). Part II covers the concrete code-level defects discovered during the Step 7 post-refactor codebase audit.

---

## Summary Index

| ID | Category | Severity | Component | Final Status |
|---|---|---|---|---|
| P3-A1 | Synchronous First-Query Blocking & Recursive Subdomain Explosion in Namespace Maximization | High | `DnsRecursiveResolver`, `DnsRecordCache`, `DnsCacheScrubberService` | Fixed & Verified (Workstream A + P3-01/P3-02) |
| P3-A2 | Unbounded Cache Eviction Strategy & Arbitrary Low Entry Floor | High | `DnsRecordCache`, `DnsServerOptionsValidator` | Fixed & Verified (Workstream B + P3-03) |
| P3-A3 | DNSSEC Deadlocks (`DS` Denial), Intra-Zone Aliases, Wildcard Proofs & Non-Cut Trust | High | `DnssecValidator`, `DnssecCryptoVerifier`, `DnsRecursiveResolver` | Fixed & Verified (Workstream C + P3-04) |
| P3-A4 | Over-Escalated Log Levels on Expected Upstream/Network Failures & Runtime Logging Allocations | Medium | All Logging Components | Fixed & Verified (Workstreams D–E + P3-01/P3-05) |
| **P3-01** | Dead Legacy Harvest Methods & Last Two Unconverted `_logger.LogDebug` Calls | High | `Resolution/DnsRecursiveResolver.cs` | **Fixed & Verified** |
| **P3-02** | Scrape Queue Cooldown Poisoning on Capacity Drop, `QClass=ANY` Queue Pollution & Stale Interface Doc | Medium | `Caching/DnsRecordCache.cs`, `Caching/IDnsRecordCache.cs`, `Resolution/DnsRecursiveResolver.cs` | **Fixed & Verified** |
| **P3-03** | Contradictory Negative vs. Positive Cache Partition Retention & `long` Negation in LRU Heap | Medium | `Caching/DnsRecordCache.cs` | **Fixed & Verified** |
| **P3-04** | RFC 5155 §7.2.2 `NXDOMAIN` Opt-Out Bypass, §7.2.6 Wildcard Opt-Out `Insecure` Rule & Missing NSEC Wildcard `NODATA` | High | `Dnssec/DnssecValidator.cs` | **Fixed & Verified** |
| **P3-05** | Missing XML Documentation Comments on Private `[LoggerMessage]` Partial Methods | Medium | `Dnssec/DnssecValidator.cs`, `Resolution/DnsRecursiveResolver.cs`, `Program.cs` | **Fixed & Verified** |

---

## Part I — Turn 3 Workstream Architectural Problems (Addressed in Initial Refactor)

### P3-A1: Blocking First-Query Namespace Harvest & Subdomain Fan-Out
- **Location**: `Resolution/DnsRecursiveResolver.cs`, `Caching/DnsRecordCache.cs`, `Hosting/DnsCacheScrubberService.cs`
- **Problem**:
  - Synchronous `MaximizeNamespaceCacheAndResponseAsync` stalled a client's first uncached query for up to `1.5s` while fan-out querying other RR types and subdomain `A`/`AAAA` records (`ns1.*`, `mail.*`).
  - Recursively chasing subdomains multiplied upstream TCP round trips and polluted unrelated cache keys.
- **Solution Applied**:
  - Client `ResolveAsync` resolves **only** the client's requested query, immediately enriches from already-cached records (`EnrichMessageWithNamespaceRecords`), and enqueues the domain into `DnsRecordCache`'s bounded `Channel<DomainScrapeTarget>` (`Capacity = 4096`) via `EnqueueDomainScrape`.
  - `DnsCacheScrubberService` drains queued domains asynchronously with bounded concurrency (`MaxConcurrentDomainScrapes = 4`) via `DnsRecursiveResolver.ScrapeDomainAllTypesAsync`, scraping all non-meta `NamespaceHarvestTypes` for **that exact domain only** (zero subdomain recursion).

### P3-A2: Cache Capacity Floor & LRU Batch Eviction Semantics
- **Location**: `Caching/DnsRecordCache.cs`, `Configuration/DnsServerOptionsValidator.cs`
- **Problem**:
  - Previously allowed `MaxRecordCacheEntries >= 100` instead of enforcing minimum `5,000` (default `20,000`), and evicted based on `ExpiresAtTicks` instead of **least-recently-used (`LastAccessedTicks`)** in batches of `1,000`.
- **Solution Applied**:
  - Raised `MaxRecordCacheEntries` validation floor to `>= 5000`.
  - Upgraded `CachedRecordEntry` / `CachedDelegationEntry` with volatile `LastAccessedTicks` updated via `.Touch(now)` on hits, and added two-pass overflow cleanup (expired sweep + 1,000-entry LRU batch eviction).

### P3-A3: DNSSEC Chain Deadlocks, Intra-Zone Aliases, Wildcard Proofs & Key Flags
- **Location**: `Dnssec/DnssecValidator.cs`, `Dnssec/DnssecCryptoVerifier.cs`, `Resolution/DnsRecursiveResolver.cs`
- **Problem**:
  - Missing `SOA` on parent referral `DS` denials caused `ValidateNegativeResponseAsync` to re-enter `EstablishChainTrustForNameAsync(childName)` and deadlock on `_inFlightZoneChecks[childName]`.
  - Intra-zone `CNAME`/`DNAME` responses on `DS` queries and unverified wildcard non-existence proofs (`NSEC`/`NSEC3`) caused false `Bogus` or missed RFC 4035 §5.3.4 / RFC 5155 §7.2.6 validation.
  - Parent referrals with `AA=0` on `DS` (`QType=43`) were wrongly rejected as lame in `QueryZoneCandidatesAsync`.
- **Solution Applied**:
  - Added parent-anchored `ValidateNegativeProofWithZoneTrust`, intra-zone alias support on `DS` checks, wildcard non-existence proof checks (`VerifyWildcardNonExistenceProofAsync`), key flag verification (`0x0100` Zone Key, `!0x0080` non-Revoked), and intra-zone trust caching.

### P3-A4: Upstream Error Log Noise & Runtime Logging Reflection Overhead
- **Location**: All `.cs` files
- **Problem**:
  - Routine upstream `TimeoutException`, `SocketException`, `NXDOMAIN`, `SERVFAIL`, and `ConnectionBrokenException` events logged noisy `Warning`/`Error` stack traces.
  - Direct `ILogger.Log*` calls allocated arrays/strings even when disabled.
- **Solution Applied**:
  - Converted classes to `partial` / `static partial` using `[LoggerMessage]` source-generated methods and calibrated expected upstream network/DNS failures to `LogLevel.Information` / `LogLevel.Debug`.

---

## Part II — Step 7 Deep Code Audit Findings (To Fix in Step 8)

### P3-01: Dead Legacy Harvest Methods & Remaining Raw `_logger.LogDebug` Calls
- **Location**: `Resolution/DnsRecursiveResolver.cs` (lines 1084–1282, 3568, 3583–3587)
- **Problem**:
  - `MaximizeNamespaceCacheAndResponseAsync`, `HarvestDiscoveredSubdomainAddressesAsync`, `ResolutionMetrics.HarvestNetworkQueries`, and `ResolutionMetrics.FlushHarvestQueries()` are unreferenced leftovers from Turn 2's synchronous harvest model.
  - Worse, `MaximizeNamespaceCacheAndResponseAsync` contains the codebase's **only two remaining non-source-generated `_logger.LogDebug(...)` calls** (lines 1123 and 1153), violating Workstream E's `[LoggerMessage]` mandate and leaving dead subdomain-crawling code inside the class.
- **Possible Solutions**:
  - *Option A (Recommended)*: Delete `MaximizeNamespaceCacheAndResponseAsync`, `HarvestDiscoveredSubdomainAddressesAsync`, `ResolutionMetrics.HarvestNetworkQueries`, and `ResolutionMetrics.FlushHarvestQueries()` completely.
  - *Option B*: Convert the two log calls inside dead code. *(Rejected: retains dead synchronous subdomain harvesting code contrary to Turn 3 architecture.)*
- **Side-Effect & Compatibility Check**:
  - Grep confirms zero callers invoke either method or property. Removal leaves no build warnings and guarantees zero unconverted `ILogger.Log*` calls anywhere in the project.

---

### P3-02: Scrape Cooldown Poisoning on Channel Drop, `QClass=255` Propagation, Redundant Prewarm & Stale Doc Comment
- **Location**: `Caching/DnsRecordCache.cs` (`EnqueueDomainScrape`, lines 513–543), `Resolution/DnsRecursiveResolver.cs` (`ResolveAsync` line 497, `ScrapeDomainAllTypesAsync` line 703), `Caching/IDnsRecordCache.cs` (`GetNamespaceRecords`, lines 103–105)
- **Problem**:
  1. **Cooldown Poisoning**: `DnsRecordCache.EnqueueDomainScrape` updates `_scrapeCooldowns` with `now + ScrapeDedupWindowMs` *before* calling `_scrapeQueue.Writer.TryWrite(target)`. Under `BoundedChannelFullMode.DropWrite`, when the 4,096-item queue is temporarily full, `TryWrite` returns `false`, yet the domain stays throttled for 60 seconds without ever having been queued.
  2. **`QClass=255` (`ANY`) Scrape Pollution**: `ResolveAsync` calls `_cache.EnqueueDomainScrape(normalized, spec.QClass, effectiveDnssecOk)` even if a client sent `QClass=255` (`ANY`), causing `ScrapeDomainAllTypesAsync` to query upstream using `QClass=255` instead of standard `IN (1)` (or skip).
  3. **Redundant Ancestor Prewarm**: `ScrapeDomainAllTypesAsync` passes `allowPrewarm: true` on all ~34 RR-type queries even though the initiating client query already warmed delegation cuts for `domainName`.
  4. **Stale Interface Contract Comment**: `IDnsRecordCache.GetNamespaceRecords` still documents `"(exact owner plus subdomains)"`, whereas Turn 3 changed `GetNamespaceRecords` intentionally to exact-domain non-recursive lookup.
- **Possible Solutions**:
  - *Option A (Recommended)*:
    - In `EnqueueDomainScrape`, retain `long assignedExpiry = now + ScrapeDedupWindowMs;` and if `!_scrapeQueue.Writer.TryWrite(target)`, roll back cleanly via `_scrapeCooldowns.TryRemove(new KeyValuePair<DomainKey, long>(dk, assignedExpiry))`.
    - In `ResolveAsync`, normalize `ushort scrapeClass = spec.QClass == 255 ? (ushort)1 : spec.QClass;` (or pass `1` when `ANY`) and only enqueue for normal classes (`IN=1` or normalized).
    - Pass `allowPrewarm: false` in `ScrapeDomainAllTypesAsync`.
    - Update `IDnsRecordCache.GetNamespaceRecords` XML summary to accurately reflect exact-domain non-recursive records.
  - *Option B*: Remove cooldown entirely. *(Rejected: floods channel on hot domains.)*
- **Side-Effect & Compatibility Check**:
  - Cooldown rollback uses exact `(Key, Value)` atomic removal, so concurrent writers that legitimately updated `_scrapeCooldowns` afterward are untouched.

---

### P3-03: Contradictory Positive/NXDOMAIN Cache Retention & Heap Sign-Negation Pattern
- **Location**: `Caching/DnsRecordCache.cs` (`StorePositive` line 264, `StoreNegative` line 341, `EvictRecordOverflowBatch` lines 936–948, `EvictExpiredOrLruDelegations` lines 1030–1042)
- **Problem**:
  1. `TryGetEntry` checks `_nxDomains` **before** `_records`. If an upstream zone changes from `NXDOMAIN` to publishing a valid record (or vice versa) before TTL expires, calling `StorePositive` (with `CredibilityRank.Authoritative`) leaves a live conflicting `_nxDomains` entry blocking hits, and calling `StoreNegative(..., isNxDomain: true)` leaves stale `_records` entries for that `(norm, qclass, dnssecOk)` visible to `GetNamespaceRecords`.
  2. `EvictRecordOverflowBatch` and `EvictExpiredOrLruDelegations` invert `LastAccessedTicks` (`-lastUsed`) inside `PriorityQueue<..., long>` to construct a bounded max-heap. Negating arbitrary signed `long` timestamps is brittle against edge-case `long.MinValue` overflow.
- **Possible Solutions**:
  - *Option A (Recommended)*:
    - On `StorePositive` when `credibility == CredibilityRank.Authoritative`, remove any contradictory `_nxDomains` entry for `new DomainKey(norm, qclass, dnssecOk)`.
    - On `StoreNegative` when `isNxDomain` is `true`, remove any stale `_records` entries sharing `(norm, qclass, dnssecOk)`.
    - Use a shared overflow-safe `private static readonly IComparer<long> DescendingLongComparer = Comparer<long>.Create(static (a, b) => b.CompareTo(a));` in both LRU eviction `PriorityQueue` instances instead of `-lastUsed`.
  - *Option B*: Wait for stale contradiction entries to expire naturally. *(Rejected: causes inconsistent `TryGetEntry` vs. `GetNamespaceRecords` state.)*
- **Side-Effect & Compatibility Check**:
  - `AdditionalGlue` positive stores never clear `_nxDomains`, preserving RFC 2181 credibility protection against untrusted glue. `DescendingLongComparer` incurs zero allocation as a static singleton.

---

### P3-04: RFC 5155 `NSEC3` NXDOMAIN Opt-Out Security Bypass, Wildcard Opt-Out `Insecure` Handling & Missing NSEC Wildcard `NODATA`
- **Location**: `Dnssec/DnssecValidator.cs` (`VerifyWildcardNonExistenceProofAsync` lines 466–470, `VerifyNsecDenialProof` lines 1273–1311, `TryVerifyNsec3DenialProof` lines 1495–1498, `IsUnsignedDelegationProof` lines 1560–1598)
- **Problem**:
  1. **RFC 5155 §7.2.2 NXDOMAIN Opt-Out Violation**: In `TryVerifyNsec3DenialProof` (lines 1495–1498), if no NSEC3 covers `wildcardHash` (`*.closestEncloser`), `if (optOutFlag) return true;` accepts the `NXDOMAIN` simply because the next-closer NSEC3 has Opt-Out set! Per RFC 5155 §7.2.2 / §8.4, Opt-Out **only** omits *unsigned delegations* (which yield referrals / `NODATA` on `DS`), **never** an authoritative wildcard or empty non-terminal needed to prove `NXDOMAIN`. Skipping the wildcard NSEC3 coverage check permits forging `NXDOMAIN` in an Opt-Out zone even when `*.closestEncloser` actually exists!
  2. **RFC 5155 §7.2.6 Wildcard Expansion Opt-Out Status**: In `VerifyWildcardNonExistenceProofAsync` (line 466), if the NSEC3 RR covering `nextCloser` carries the Opt-Out flag (`(e.Data.Flags & 0x01) != 0`), an unsigned delegation may exist at or below `nextCloser` that would shadow the wildcard. RFC 5155 §7.2.6 / §9.2 specifies that the response cannot be validated as `Secure` and must degrade to `DnssecStatus.Insecure` (`AD=0`).
  3. **Missing NSEC Wildcard NODATA Support**: `TryVerifyNsec3DenialProof` handles RFC 5155 §7.2.4 Wildcard NODATA, whereas `VerifyNsecDenialProof` (plain NSEC) only checks exact `qname` and ENT NODATA. When a plain-NSEC zone returns `NODATA` synthesized from a wildcard `*.closestEncloser` (NSEC covering `qname` + NSEC at `*.closestEncloser` without `QTYPE` and without `CNAME`), `VerifyNsecDenialProof` rejects a valid signed negative response as `Bogus`.
  4. **Unchecked NSEC3 Parent Domain in `IsUnsignedDelegationProof`**: `IsUnsignedDelegationProof` accepts NSEC3 `rr` without explicitly verifying `DnsNameUtil.GetParentDomain(ownerNorm) == parentZoneApex` (unlike `ParseConsistentNsec3Groups`).
- **Possible Solutions**:
  - *Option A (Recommended)*:
    - Remove the erroneous `if (optOutFlag) return true;` shortcut on `NXDOMAIN` in `TryVerifyNsec3DenialProof`.
    - In `VerifyWildcardNonExistenceProofAsync`, inspect the covering NSEC3 entry for `ncHash`; if `(coveringEntry.Data.Flags & 0x01) != 0`, return `DnssecStatus.Insecure` per RFC 5155 §7.2.6.
    - Add RFC 4035 §5.4 / RFC 4592 wildcard NODATA verification to `VerifyNsecDenialProof`: if an NSEC covers `qname`, locate closest provable encloser `ce`, verify `wildcard = *.{ce}` has an exact NSEC match lacking `qtype` and `CNAME` (and check no ENT strictly between `qname` and `ce` is proven).
    - Pass `zoneApex` into `IsUnsignedDelegationProof` and verify `DnsNameUtil.GetParentDomain(ownerNorm) == zoneApex` on NSEC3 records.
  - *Option B*: Disable Opt-Out NSEC3 support. *(Rejected: breaks `.com`/`.org`/`.net` unsigned delegation transitions.)*
- **Side-Effect & Compatibility Check**:
  - Tightens RFC 5155 security strictly against wildcard stripping attacks while eliminating false `Bogus` on NSEC wildcard NODATA answers.

---

### P3-05: Missing XML Documentation Comments on `[LoggerMessage]` Private Partial Methods
- **Location**: `Dnssec/DnssecValidator.cs` (lines 52–128), `Resolution/DnsRecursiveResolver.cs` (lines 100–268), `Program.cs` (lines 206–255)
- **Problem**:
  - While `DnsRecordCache`, `DnsServerHost`, `TcpServerWorker`, `DnsTcpConnectionPool`, `DnsCacheScrubberService`, `DnsServerTelemetryService`, and `DnsWireProtocol` include complete `/// <summary>` XML documentation on their private `[LoggerMessage]` partial methods, `DnssecValidator`, `DnsRecursiveResolver`, and `Program` currently omit XML comments on those private partial methods, leaving incomplete method-level documentation under project rules requiring doc comments on all `public`, `internal`, and `private` methods.
- **Possible Solutions**:
  - *Option A (Recommended)*: Add concise, accurate `/// <summary>...</summary>` and parameter comments to all `[LoggerMessage]` partial methods in `DnssecValidator.cs`, `DnsRecursiveResolver.cs`, and `Program.cs`.
- **Side-Effect & Compatibility Check**:
  - Documentation-only addition; zero impact on source-generated logging IL or runtime behavior.
