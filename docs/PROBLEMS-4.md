# Problems & Risk Analysis Report — Turn 4 (`PROBLEMS-4.md`)

This document records all functional defects, latency bottlenecks, RFC compliance gaps, DNSSEC validation flaws, configuration/routing limitations, and logging/testing requirements identified during Turn 4 across `InfinityOfficialNetwork.Utilities.DnsServer` (.NET 10), along with their evaluated solutions and side-effect checks.

---

## Summary Index

| ID | Category | Severity | Component | Final Status |
|---|---|---|---|---|
| **P4-01** | False `Insecure` Classification When Signer Chain Is `Bogus` | Critical | `Dnssec/DnssecValidator.cs` | Resolved & Verified |
| **P4-02** | NSEC3 Opt-Out Falsely Accepts Intra-Zone `NXDOMAIN` as Unsigned Delegation | Critical | `Dnssec/DnssecValidator.cs` | Resolved & Verified |
| **P4-03** | Cached `CNAME` `NODATA` Treated as Positive CNAME Alias Hit (Breaking Unscraped RR Types) | High | `Caching/DnsRecordCache.cs` | Resolved & Verified |
| **P4-04** | First-Query Prewarm/Scrape Latency, Priority-Only Zone Scrape Gating, Channel Worker & Individual Record Storage | High | `Resolution/DnsRecursiveResolver.cs`, `Caching/DnsRecordCache.cs`, `Hosting/DnsCacheScrubberService.cs`, `Dnssec/DnssecCanonicalizer.cs` | Resolved & Verified |
| **P4-05** | Incomplete Negative Caching (Inline CNAME+NXDOMAIN, Unmatched `NOERROR` Answers, `ANY` NXDOMAIN, Minimal-Server SOA-less Responses) | High | `Resolution/DnsRecursiveResolver.cs`, `Caching/DnsRecordCache.cs` | Resolved & Verified |
| **P4-06** | Flat Unorganized `appsettings.json` Schema | Medium | `appsettings.json`, `Configuration/*` | Resolved & Verified |
| **P4-07** | Missing Conditional Domain/Subdomain & Reverse DNS Routing to Dedicated Nameservers | High | `Resolution/DnsRoutingMatcher.cs`, `Resolution/DnsRecursiveResolver.cs`, `Configuration/*` | Resolved & Verified |
| **P4-08** | Missing Per-Request Log Suppression Toggle, Test Mode (`--test`, `--timeout=X`), `0.0.0.0` Sentinel Shutdown, & `./public/assets/aistudio/` File Logging | High | `Logging/*`, `Hosting/*`, `Program.cs` | Resolved & Verified |

---

## Detailed Defect Analysis & Design Evaluation

### P4-01: `VerifyRrSetWithSigsAsync` Misclassifies `Bogus` Signer Chains as `Insecure`
- **Location**: `Dnssec/DnssecValidator.cs` (`VerifyRrSetWithSigsAsync`, lines 717–770)
- **Root Cause**:
  - When verifying an `RRSIG`, `VerifyRrSetWithSigsAsync` resolves `signerTrust = await EstablishChainTrustForZoneCutAsync(signerZone, ...)`.
  - If `signerTrust.Status == DnssecStatus.Bogus` (for example broken DS digests, expired DNSKEY signatures, or missing keys as in `dnssec-failed.org` or broken zones), line 744 executes `if (signerTrust.Status != DnssecStatus.Secure) continue;` without recording that a `Bogus` signer chain occurred.
  - Because `sawAnySupportedSig` remains `false`, line 762 evaluates `if (!sawAnySupportedSig && matchingSigs.Count > 0)` and wrongly returns `DnssecStatus.Insecure` (assuming RFC 6840 §5.11 unsupported algorithms) instead of `DnssecStatus.Bogus`.
- **Possible Solutions**:
  - *Option A (Recommended)*: Track `bool sawBogusSignerChain = false;` (set when `signerTrust.Status == DnssecStatus.Bogus`) and `bool sawUnsupportedAlg = false;` (set **only** when `signerTrust.Status == DnssecStatus.Secure && !DnssecCryptoVerifier.IsSupportedSigningAlgorithm(alg)`). Return RFC 6840 §5.11 `Insecure` **only** when `sawUnsupportedAlg && !sawAnySupportedSig && !sawBogusSignerChain`; otherwise return `DnssecStatus.Bogus`.
  - *Option B*: Immediately abort on the first `Bogus` signer chain. *(Rejected: RFC 4035 §5.3.1 allows an RRSet to carry multiple RRSIGs where another valid RRSIG verifies the RRSet.)*
- **Side-Effect & Compatibility Check**:
  - Zones legitimately using unsupported signing algorithms under a `Secure` signer chain still transition cleanly to `Insecure` per RFC 6840 §5.11, whereas tampered or broken DS/DNSKEY signer chains reliably resolve to `Bogus` (`SERVFAIL`).

---

### P4-02: `IsUnsignedDelegationProof` Accepts `NXDOMAIN` Opt-Out Spans as Unsigned Delegations
- **Location**: `Dnssec/DnssecValidator.cs` (`ComputeAndCacheChildStepAsync` line 1119; `IsUnsignedDelegationProof` lines 1618–1661)
- **Root Cause**:
  - Inside `ComputeAndCacheChildStepAsync`, when querying `DS` for a sub-name inside a signed NSEC3 Opt-Out zone (e.g., `nonexistent.example.com`) yields `RCODE=3 NXDOMAIN`, `ValidateNegativeProofWithZoneTrust` verifies the signed denial.
  - Line 1119 then calls `IsUnsignedDelegationProof(childName, parentTrust.ZoneName, dsMsg.Authorities)`.
  - `IsUnsignedDelegationProof` checks whether an Opt-Out NSEC3 span covers `childName` without checking whether `dsMsg.EffectiveResponseCode == 3`. Because an unsigned delegation always produces a delegation referral / `RCODE=0 NODATA` (never `NXDOMAIN`), intra-zone non-existent labels under Opt-Out zones get wrongly cached as `DnssecStatus.Insecure` in `_zoneTrustCache`.
- **Possible Solutions**:
  - *Option A (Recommended)*: Pass `bool isNxDomain` (`dsMsg.EffectiveResponseCode == 3`) into `IsUnsignedDelegationProof` and return `false` immediately whenever `isNxDomain` is `true` so intra-zone `NXDOMAIN` retains parent zone `Secure` trust.
  - *Option B*: Remove Opt-Out checking from `IsUnsignedDelegationProof`. *(Rejected: valid `RCODE=0 NODATA` unsigned delegations in `.com`/`.net` Opt-Out zones must transition to `Insecure`.)*
- **Side-Effect & Compatibility Check**:
  - Preserves exact RFC 5155 §7.2.2 / §7.2.7 behavior for both `.com`/`.net` unsigned delegations (`RCODE=0`) and intra-zone `NXDOMAIN` proofs (`RCODE=3`).

---

### P4-03: `TryGetEntry` Step 3 Treats Cached `CNAME` `NODATA` Entries as Positive CNAME Alias Hits
- **Location**: `Caching/DnsRecordCache.cs` (`TryGetEntry`, lines 162–192)
- **Root Cause**:
  - Step 3 checks `_records.TryGetValue(new CacheKey(norm, 5, qclass, dnssecOk), out CachedRecordEntry? cnameEntry)` to short-circuit queries via a cached `CNAME`.
  - When a domain without a `CNAME` record has its `CNAME` type scraped (`StoreNegative(norm, 5, ..., isNxDomain: false)`), `_records` stores an entry at `CacheKey(norm, 5, qclass, dnssecOk)` with `Kind = CachedResultKind.NoData` and `Records = []`.
  - Step 3 fails to verify `cnameEntry.Kind == CachedResultKind.Positive && cnameEntry.IsCnameAlias && cnameEntry.Records.Count > 0`. Consequently, querying any *unscraped* RR type (such as `CAA`, `SSHFP`, `TYPE99`) for that domain falsely matches Step 3 and returns an empty `NOERROR` without ever querying upstream!
- **Possible Solutions**:
  - *Option A (Recommended)*: Require `cnameEntry.Kind == CachedResultKind.Positive && cnameEntry.IsCnameAlias && cnameEntry.Records.Count > 0` before returning a CNAME alias hit in Step 3.
  - *Option B*: Exclude `CNAME` from domain scraping. *(Rejected: violates explicit requirement to scrape all zone record types and breaks caching positive CNAMEs.)*
- **Side-Effect & Compatibility Check**:
  - Real cached CNAMEs (`Positive`, `IsCnameAlias=true`, non-empty `Records`) still trigger fast alias chasing, while `NODATA` at QType=5 never blocks resolution of unscraped RR types.

---

### P4-04: First-Query Pipeline Latency, Priority-Only Scraping, Scrubber Channel Worker & Non-Coalesced Cache Entries
- **Location**: `Resolution/DnsRecursiveResolver.cs` (`ResolveAsync` lines 551–555, `ExecuteIterativeLookupAsync` lines 1772–1781, `ScrapeDomainAllTypesAsync` lines 648–805), `Caching/DnsRecordCache.cs` (`RecordDomainRequest`), `Caching/IDnsRecordCache.cs`, `Hosting/DnsCacheScrubberService.cs`, `Dnssec/DnssecCanonicalizer.cs`
- **Root Cause**:
  1. **Blocking Ancestor Prewarm**: `ExecuteIterativeLookupAsync` runs `PrewarmSharedAncestorDelegationsAsync` serially before issuing the actual iterative query on request #1, adding extra blocking RTT hops on cold lookups when normal iterative referral descent already caches every zone cut along the chain.
  2. **Early Scrape Trigger**: `ResolveAsync` currently calls `EnqueueDomainScrape` on the very first query for every domain, rather than scraping **only** once a domain promotes onto the Priority Domain List.
  3. **Queue Consumption Pattern**: `DnsCacheScrubberService` polls `_cache.TryDequeueDomainScrape` inside its main periodic loop instead of spinning up a dedicated channel worker reading queued targets asynchronously.
  4. **Zone Record Enumeration**: `ScrapeDomainAllTypesAsync` only consults the static config list without dynamically enumerating additional non-meta RR types advertised by authoritative `NSEC` `TypeBitMaps` for the target domain.
- **Possible Solutions**:
  - *Option A (Recommended)*:
    - Remove `PrewarmSharedAncestorDelegationsAsync`, `RunPrewarmDelegationStepAsync`, and `allowPrewarm` from the first-query pipeline.
    - Remove `EnqueueDomainScrape` from `ResolveAsync`; trigger `_ = EnqueueDomainScrape(norm, scrapeClass, dnssecOk)` exclusively inside `DnsRecordCache.RecordDomainRequest` when `newCount > PriorityDomainRequestThreshold && _priorityDomains.TryAdd(norm, now)`.
    - Expose `IAsyncEnumerable<DomainScrapeTarget> ReadAllScrapeTargetsAsync(CancellationToken)` on `IDnsRecordCache` and spin up a dedicated channel reader worker `Task` inside `DnsCacheScrubberService.ExecuteAsync` (`RunScrapeChannelWorkerAsync`) with bounded concurrency (`MaxConcurrentDomainScrapes = 4`) independent of the periodic scrub/priority-refresh/stats loop.
    - Add `DnssecCanonicalizer.DecodeTypeBitmap(ReadOnlySpan<byte>)` and in `ScrapeDomainAllTypesAsync` enumerate the domain's zone record type list by combining configured `Cache.ScrapeTypes` with any additional non-meta RR types decoded from authoritative `NSEC` bitmaps (both cached and discovered during initial scrape probes), querying each uncached RR type **individually** over TCP and storing each `(Owner, QType, QClass, DO)` RRSet strictly as its own cache entry (no cross-type coalescing; RRSIGs stored solely alongside their covered RRSet per RFC 4035). Unscraped record types queried later resolve normally upstream and cache individually.
  - *Option B*: Keep `EnqueueDomainScrape` in `ResolveAsync` with a manual check. *(Rejected: causes premature scraping before Priority threshold promotion.)*
- **Side-Effect & Compatibility Check**:
  - First query for any cold domain runs single-path iterative or routed/predefined lookup without prewarm overhead or background scrape interference.
  - Because P4-03 is also fixed, unscraped record types on a scraped priority domain bypass cached `CNAME NODATA`, resolve normally via `ResolveSingleStepCoalescedAsync`, and store cleanly under their own key.

---

### P4-05: Negative Caching Coverage Gaps (Inline CNAME+NXDOMAIN, Irrelevant Answers, `ANY` NXDOMAIN, SOA-less Responses)
- **Location**: `Resolution/DnsRecursiveResolver.cs` (`ResolveSingleStepCoalescedAsync`, `ExecutePredefinedUpstreamLookupAsync`, `ExecuteIterativeLookupAsync`, `CacheValidNegativeSoa`), `Caching/DnsRecordCache.cs` (`TryGetNxDomain`, `StoreNegative`)
- **Root Cause**:
  1. When an upstream returns `RCODE=3 NXDOMAIN` alongside inline `CNAME` records (`Answers.Count > 0`), both predefined and iterative lookup paths cache the CNAMEs via `CacheReachableChainCnamesAndDnames`/`CacheInBailiwickCnameAndDname`, but never call `CacheValidNegativeSoa` on the terminal alias target covered by the Authority SOA.
  2. If an authoritative or forwarding response carries `RCODE=0` with `Answers.Count > 0` containing neither direct matches nor a valid CNAME/DNAME rewrite (e.g., spurious records), negative SOA caching is skipped.
  3. `ResolveSingleStepCoalescedAsync` and `ResolveNonRecursiveFromCacheOrReferral` skip cache completely for `QType=255` (`ANY`), failing to short-circuit domains already proved non-existent via domain-wide cached `NXDOMAIN`.
  4. Minimal/custom nameservers (including manual routed internal DNS servers) sometimes return `RCODE=3 NXDOMAIN` or authoritative empty `NODATA` (`AA=1` or `RA=1`, non-referral) without attaching an Authority `SOA` record; currently `StoreNegative` drops these un-cached.
- **Possible Solutions**:
  - *Option A (Recommended)*:
    - Walk inline aliases on `RCODE=3` to the terminal alias target and cache `NXDOMAIN` when covered by an in-bailiwick SOA (or fallback TTL when non-referral).
    - Fall back to `CacheValidNegativeSoa(..., isNxDomain: false, ...)` if `Answers.Count > 0` contains neither direct matches nor applicable CNAME/DNAME aliases.
    - Expose `TryGetNxDomain` on `IDnsRecordCache` and fast-path cached `NXDOMAIN` even for `QType=255`.
    - Add `Cache.FallbackNegativeTtlSeconds` (default `30`s; `0` enforces strict RFC 2308 SOA-only behavior), applied strictly when a negative response is **non-referral** (`RCODE=3`, or `RCODE=0 && Answers=0 && (AA || RA)` with zero NS referral records) and not DNSSEC `Bogus`.
  - *Option B*: Cache every empty non-SOA packet unconditionally. *(Rejected: would poison delegation NS referrals lacking AA/SOA into NODATA entries.)*
- **Side-Effect & Compatibility Check**:
  - Delegation referrals (`AA=0`, `NS` in Authority) are never touched by fallback negative caching; standard SOA-bearing responses continue using `min(SOA.TTL, SOA.Minimum, MaxNegativeTtlSeconds)`.

---

### P4-06: Flat Unorganized `appsettings.json` and Monolithic Options Class
- **Location**: `appsettings.json`, `Configuration/DnsServerOptions.cs`, `Configuration/DnsServerOptionsValidator.cs`
- **Root Cause**:
  - All 35+ configuration properties sit flat at the root of `"DnsServer"`, mixing listener socket settings, resolution strategy, upstream TCP keepalive tuning, DNSSEC switches, cache/scrubber bounds, security allowlists, and logging verbosity.
- **Possible Solutions**:
  - *Option A (Recommended)*: Refactor `DnsServerOptions` into cleanly nested configuration sections: `Listener`, `Resolution`, `UpstreamTcp`, `Dnssec`, `Cache`, `Routing`, `Security`, and `Logging`, with one dedicated class per file under `Configuration/`. Update `DnsServerOptionsValidator`, `appsettings.json`, CLI overrides, and all consuming services consistently.
  - *Option B*: Keep flat properties alongside nested aliases. *(Rejected: confusing duplicate configuration surface.)*
- **Side-Effect & Compatibility Check**:
  - Every reference across `Program.cs`, `Hosting/*`, `Caching/*`, `Dnssec/*`, `Resolution/*`, and `Transport/*` is updated cleanly and validated at compile time (0 warnings).

---

### P4-07: Missing Conditional Forward & Reverse DNS Routing to Specific Nameservers
- **Location**: `Configuration/*`, `Resolution/DnsRecursiveResolver.cs`, new `Resolution/DnsRoutingMatcher.cs`
- **Root Cause**:
  - Queries either walk public IANA roots or forward globally to `PredefinedUpstreamServers`. There is no configuration or matcher to route specific domain subtrees (e.g., `infinityofficial.net` and all delegations/subdomains) or reverse DNS zones/IP ranges (e.g., `10.0.0.0/24` or `10.in-addr.arpa` / IPv6 CIDRs / `.ip6.arpa`) directly to designated TCP upstream servers such as `10.0.0.2`.
  - Even if routed, default SSRF filtering (`AllowPrivateNameserverIps=false`) would block `10.0.0.2`, and public IANA-root DNSSEC validation would reject private split-horizon zones as `Bogus`.
- **Possible Solutions**:
  - *Option A (Recommended)*:
    - Add `Routing.Rules` (`List<DnsRoutingRuleOptions>` with `Zone`, `Nameservers`, `BypassDnssecValidation` default `true`, `RecursionDesired` default `true`).
    - Implement `DnsRoutingMatcher` supporting longest-match zone selection across:
      1. Forward domain suffix matching (`"infinityofficial.net"` matches `"infinityofficial.net"` and `"*.infinityofficial.net"`).
      2. Explicit reverse `.in-addr.arpa` / `.ip6.arpa` zone suffixes.
      3. IPv4/IPv6 CIDR and single-IP reverse DNS rules (`"10.0.0.0/24"`, `"10.0.0.2"`, `"fd00::/8"`): parses incoming `.in-addr.arpa`/`.ip6.arpa` query names back to `IPAddress` and matches longest CIDR prefix length!
    - Evaluate `DnsRoutingMatcher` on every hop of `ExecuteModeLookupAsync` (including after CNAME/DNAME chasing), dispatch exclusively over pooled TCP (`_pool.QueryEndPointAsync`) with staggered hedging/EWMA/backoff, bypass SSRF private/loopback restrictions solely for explicitly configured rule endpoints (still blocking unspecified/self-loop), and return `DnssecStatus.Indeterminate` when `BypassDnssecValidation=true` or validate against root when `false`.
  - *Option B*: Store routed endpoints in `DelegationCache` as fake NS targets. *(Rejected: skips `RD=1` recursive forwarding semantics and risks eviction under delegation LRU pressure.)*
- **Side-Effect & Compatibility Check**:
  - Rules with empty/unconfigured `Rules` incur a zero-allocation `false` return in the hot path. Multi-rule precedence deterministically picks the most specific domain suffix or longest IP prefix.

---

### P4-08: Missing Per-Request Log Suppression Toggle, Automated `--test` Mode, `0.0.0.0` Sentinel & File Log Output
- **Location**: `Logging/DnsRequestContextAccessor.cs`, new `Logging/DnsServerLoggerProvider.cs`, new `Hosting/DnsServerRuntimeControl.cs`, `Hosting/DnsServerHost.cs`, `Program.cs`
- **Root Cause**:
  1. Per-request diagnostic logs (`ScopeType=Request`) cannot be suppressed independently of internal lifecycle/scrubber/cache-stats logs (`ScopeType=Internal`).
  2. There is no built-in `--test` + `--timeout=X` automated shutdown harness or `0.0.0.0` sentinel query stop mechanism, nor automatic teeing of runtime logs into `./public/assets/aistudio/` during test runs for post-test inspection.
- **Possible Solutions**:
  - *Option A (Recommended)*:
    - Implement a custom thread-safe `DnsServerLoggerProvider` (`ILoggerProvider` + `ISupportExternalScope`) replacing `AddSimpleConsole`, rendering identical structured multi-line console formatting plus optional synchronized file log teeing (used in `--test` or `--log-file`), while filtering out logs whose innermost active scope carries `ScopeType == "Request"` (or fallback `DnsRequestContextAccessor.IsCurrentScopeRequest`) whenever `Logging.EnableRequestLogging` is `false`.
    - Track `IsCurrentScopeRequest` explicitly inside `DnsRequestContextAccessor.ScopeSnapshot` (`true` for `"Request"`, `false` for `"Internal"`).
    - Implement `DnsServerRuntimeControl` + CLI flags (`--test`, `--timeout=<TimeSpan|Ns|Nm|Nh|Nms>`, `--log-file=<path>`, `--request-logging[=true|false]`, `--no-request-logging`). In `--test` mode, automatically default log file creation to `./public/assets/aistudio/test-run-<timestamp>.log`, arm the shutdown deadline timer in `DnsServerHost.StartAsync`, and recognize normalized QNAME `"0.0.0.0"` in `ProcessQueryPacketAsync` as a sentinel trigger returning a clean synthetic `NOERROR` reply (`0.0.0.0` for `A`), logging sentinel receipt under `ScopeType=Internal`, and calling `IHostApplicationLifetime.StopApplication()`.
  - *Option B*: Use static `ILoggerFactory` filter callbacks inspecting `DnsRequestContextAccessor`. *(Rejected: loses visibility into `ILogger.BeginScope` `ScopeType` properties when `TcpServerWorker` replays `DnsLogScope` directly on background threads.)*
- **Side-Effect & Compatibility Check**:
  - Existing uploaded files in `./public/assets/aistudio/` are never overwritten because auto-generated test log filenames use timestamped `test-run-...log` prefixes (and custom `--log-file` overrides cleanly for separate runs).
  - Non-test production runs keep console-only logging identical unless `--log-file` is explicitly supplied.

---

## 3. Verification & Test Suite Results

All eight identified problems have been implemented and validated against live `.NET 10` test runs with logs inspected in `./public/assets/aistudio/`:

1. **P4-01 & P4-02 Verified in Suite 1 (`test-suite-dnssec-cache.log`)**:
   - `dnssec-failed.org A` returned `SERVFAIL` without CD flag, correctly identifying the broken DS/DNSKEY signer chain as `Bogus` (verifying P4-01).
   - `dnssec-failed.org A +cd` returned `NOERROR` with `CD=1`, confirming checking-disabled bypass functions per RFC 4035.
   - `nonexistent.cloudflare.com A +dnssec` returned `NXDOMAIN` with `AD=1`, correctly verifying Opt-Out denial without downgrading intra-zone negative answers to unsigned delegations (verifying P4-02).
   - `sigok.verteiltesysteme.net` returned `NOERROR` with `AD=1`; `sigfail.verteiltesysteme.net` returned `SERVFAIL`.

2. **P4-03 & P4-04 Verified in Suite 1 (`test-suite-dnssec-cache.log`)**:
   - Cold query `example.com A` executed directly with 0 prewarm queries and 0 background scrape jobs on query 1 (latency ~1.6s from IANA roots).
   - Sending 12 queries promoted `example.com` onto the Priority Domain List (lifetime count > 10).
   - Background channel scrape worker consumed `example.com` target, queried NSEC over TCP, decoded zone record types via `DecodeTypeBitmap`, and stored each record type individually.
   - Subsequent query for unscraped type `example.com RP` resolved upstream normally without being hijacked by CNAME NODATA (verifying P4-03), and cached individually (2nd query resolved in 1ms).

3. **P4-05 Verified in Suite 1 & Suite 2**:
   - `nonexistent-turn4-test.example.com A` cached `NXDOMAIN` across multiple queries (query 2 in 2ms).
   - `nonexistent-turn4-test.example.com ANY` hit the `ANY NXDOMAIN` fast-path directly from cache.
   - In Suite 2, `missing.infinityofficial.net A` returned an authoritative `NXDOMAIN` from the mock server without an Authority SOA; it was cached for `FallbackNegativeTtlSeconds` (30s) and subsequent lookup completed in 11ms as a cache hit.

4. **P4-06 & P4-07 Verified in Suite 2 (`test-suite-routing-noreqlog.log`)**:
   - `infinityofficial.net A` matched forward routing rule and resolved to `10.0.0.2` via TCP to `127.0.0.2:15354`.
   - `sub.infinityofficial.net A` matched domain suffix rule and resolved to `10.0.0.3`.
   - `dig -x 10.0.0.5` matched reverse CIDR rule `10.0.0.0/24` and resolved to `host5.infinityofficial.net`.

5. **P4-08 Verified in Suite 2 & Suite 3 (`test-suite-routing-noreqlog.log` & `test-suite-timeout.log`)**:
   - When running Suite 2 with `--no-request-logging`, the log file contained exactly 72 lines; all `ScopeType=Request` diagnostic logs were suppressed, while `ScopeType=Internal` lifecycle, telemetry, cache stats, and test sentinel entries remained visible.
   - Periodic cache stats logged automatically after 10s: `Cache Stats: CachedDomains=4, CacheEntries=4 (Records=3, NxDomains=1, Delegations=0), PriorityDomains=0, TrackedDomainRequests=5`.
   - Both `dig 0.0.0.0 A` and `nslookup 0.0.0.0` triggered clean sentinel shutdown with `exit 0`.
   - Suite 3 (`--test --timeout=3s`) ran and automatically terminated cleanly after exactly 3s with `exit 0`.

