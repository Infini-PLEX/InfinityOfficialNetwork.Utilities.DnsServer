# Problems & Risk Analysis Report — Turn 2 (`PROBLEMS-2.md`)

This document identifies logic bugs, concurrency races, RFC standards non-compliance issues, cryptographic constraints, and architectural edge cases uncovered while designing and auditing:
1. Full DNSSEC validation (`DS` / `DNSKEY` / `RRSIG` / `NSEC` / `NSEC3`, `AD`/`CD` bit signaling) using .NET 10 built-in cryptography.
2. Query namespace maximization ("return all records in the queried domain's namespace and stuff those into the cache").
3. Lifetime domain-level request tracking (`> 10` requests → Priority Domain List).
4. Thread-safe background cache scrubbing, pre-expiry priority refresh (`TTL <= 60s`), post-expiry/pre-scrub race handling, and 1-minute cache statistics logging.

Each entry presents the problem, candidate solutions, and a side-effect / compatibility verification check.

---

## Summary Index

| ID | Category | Severity | Component |
|---|---|---|---|
| P2-01 | Cache Concurrency Race (TOCTOU Eviction) & Expired Stats Pollution | High | `DnsRecordCache`, `IDnsRecordCache` |
| P2-02 | Priority Threshold Off-by-One, Scrubber Refresh Spin Loop & Internal Ticker Inflation | High | `DnsRecordCache`, `DnsCacheScrubberService`, `DnsRecursiveResolver` |
| P2-03 | Missing `DS`/`DNSKEY`/`NSEC3` RDATA Models & Canonical DNSSEC Wire Encoding | High | `RDataRecords`, `DnsWireProtocol`, `DnssecCanonicalizer` |
| P2-04 | .NET 10 `System.Security.Cryptography` Algorithm Coverage & Ed25519 (Alg 15) Gap | High | `DnssecCryptoVerifier`, `Ed25519Verifier` |
| P2-05 | DNSSEC `AD`/`CD`/`DO` Semantics, Authenticated Denial (`NSEC`/`NSEC3`), & Recursion Loops | High | `DnssecValidator`, `DnsRecursiveResolver`, `DnsWireProtocol`, `DnsRecordCache` |
| P2-06 | Namespace Maximization Bailiwick Safety, RFC 8482 `ANY` Pitfalls, & Wire Section Semantics | High | `DnsRecursiveResolver`, `DnsRecordCache`, `DnsWireProtocol`, `DnsServerOptions` |
| P2-07 | Configuration Validation & Internal Scrubber/Stats Logging Isolation | Medium | `DnsServerOptions`, `DnsServerOptionsValidator`, `DnsCacheScrubberService` |

---

## Detailed Findings

### P2-01: Cache Eviction TOCTOU Race and Expired Entries Skewing Live Cache Stats
- **Location**: `Caching/DnsRecordCache.cs` (`TryGetEntry`, `TryGetDelegation`, `EvictExpiredOrOldest`, `GetStats`)
- **Problem**:
  1. Both `TryGetEntry` (on lazy read expiry) and the new background cache scrubber remove expired items using key-only `ConcurrentDictionary.TryRemove(key, out _)`. Under concurrent execution, Thread A (a request arriving just after `expiresAt` or the scrubber) can observe an expired `CachedRecordEntry`, get preempted, and after Thread B stores a brand-new live `CachedRecordEntry` under the exact same `key`, Thread A calls `TryRemove(key, out _)` — **deleting Thread B's fresh live entry**.
  2. `GetStats()` currently returns raw `_records.Count`, `_nxDomains.Count`, `_delegations.Count` without checking `ExpiresAtTicks`, so entries that expired in the interval before the background scrubber runs still count toward "cached and not expired" domain/entry metrics.
  3. A client request arriving immediately after `ExpiresAtTicks` elapses (but before the background scrubber sweeps) must never be served stale expired data; it must cleanly evict the specific expired instance, report a cache miss, and trigger fresh live resolution.
- **Possible Solutions**:
  - *Option A (Recommended)*:
    - Replace all expiry/eviction removals with atomic key-and-value compare-and-remove (`dict.TryRemove(new KeyValuePair<TKey, CachedRecordEntry>(key, entry))`). Because `CachedRecordEntry` / `CachedDelegationEntry` are immutable reference types replaced on every store, value-matched `TryRemove` deletes the entry **only** if no newer entry was concurrently stored.
    - Keep `TryGetEntry` rejecting any entry where `now >= entry.ExpiresAtTicks` (atomic compare-and-remove + return `false`), guaranteeing requests arriving between expiration and scrubber sweep always resolve fresh live data cleanly.
    - Compute live non-expired unique domains and live non-expired entries dynamically inside `GetStats()` using `now = Environment.TickCount64` (`now < entry.ExpiresAtTicks`).
  - *Option B*: Wrap every dictionary read/write in a global `ReaderWriterLockSlim` or `lock`. (Rejected: degrades read concurrency under high query load.)
- **Side-Effect & Compatibility Check**:
  - `ConcurrentDictionary<TKey, TValue>.TryRemove(KeyValuePair<TKey, TValue>)` uses `EqualityComparer<TValue>.Default` (reference equality on immutable records) and is lock-free/fine-grained inside `ConcurrentDictionary`. Zero side effects on throughput or ordering.

---

### P2-02: Priority List Threshold Boundary (`> 10`), Scrubber Pre-Expiry Spin Loop, and Internal Ticker Inflation
- **Location**: `Caching/DnsRecordCache.cs`, `Hosting/DnsCacheScrubberService.cs`, `Resolution/DnsRecursiveResolver.cs`
- **Problem**:
  1. The specification requires promoting a domain to the priority list when its lifetime request ticker **exceeds 10** (`count > 10`, i.e., starting on request 11). Using `>= 10` would promote prematurely at 10.
  2. If internal recursive sub-queries (`DS`, `DNSKEY`, glueless `NS`, namespace maximization fan-out, RFC 9156 ancestor prewarm, or background scrubber refreshes themselves) increment the domain ticker, a single client lookup could artificially rack up 10+ ticks and self-promote immediately.
  3. When a priority domain has a short upstream TTL (e.g., `30s` CDN `A` record, already `<= 60s` remaining TTL the instant it is cached!), a scrubber running every 10s would re-query upstream every 10s indefinitely — or multiple scrubber iterations could overlap.
- **Possible Solutions**:
  - *Option A (Recommended)*:
    - Expose `RecordDomainRequest(string domain, ushort qtype, ushort qclass, bool dnssecOk)` on `IDnsRecordCache`, called **exclusively** once per incoming external client request (`ResolveAsync` top-level and `ResolveNonRecursiveFromCacheOrReferral`). Track distinct requested `(QType, QClass)` tuples per domain so the refresher refreshes the actual RR types clients care about (plus core types).
    - Enforce strict `newCount > _options.PriorityDomainRequestThreshold` (default `10`).
    - In the scrubber pre-expiry refresh selector (`GetPriorityRefreshCandidates`), match priority entries where `ExpiresAtTicks - now <= leadTimeMs` (default `60_000ms`), skipping entries whose exact `ExpiresAtTicks` stamp was already refreshed or whose per-`(Domain, QType, QClass)` refresh cooldown (`>= 15s`, or `max(15s, min(30s, ttlMs / 2))`) has not elapsed, and bound concurrent refreshes with a `SemaphoreSlim(4)` + `SingleFlight`.
  - *Option B*: Refresh only every 60 seconds without cooldowns. (Rejected: a 55s-TTL entry refreshed once at `t=0` would expire at `t=55s` before the next 60s tick; a 10s scrub cadence with per-entry/cooldown deduplication catches `<= 60s` remaining TTL cleanly while preventing duplicate upstream traffic.)
- **Side-Effect & Compatibility Check**:
  - Short-TTL (`<= 30s`) priority records refresh safely once per TTL window instead of spinning every 10s, and normal (`>= 120s`) priority records proactively refresh ~50–60s before expiry so client lookups continue hitting live cache at `FromCache=true`.

---

### P2-03: Missing `DS`/`DNSKEY`/`NSEC3` Structured RDATA and Canonical DNSSEC Wire Encoding
- **Location**: `Models/RData/RDataRecords.cs`, `Protocol/DnsWireProtocol.cs`, `Dnssec/DnssecCanonicalizer.cs`
- **Problem**:
  1. `DnsWireProtocol.ParseRData` currently parses `RRSIG` (46) and `NSEC` (47) into structured records, but returns `ParsedData = null` for `DS` (43), `DNSKEY` (48), and `NSEC3` (50).
  2. Cryptographic signature verification (RFC 4034 §3.1, §6.2, §6.3) fails if cached or decompressed wire RDATA is hashed raw, because:
     - Upstream responses compress domain names inside `NS`, `CNAME`, `PTR`, `SOA` (`MName`/`RName`), `MX`, `MINFO`, etc., whereas `RRSIG` signs **uncompressed, lowercased canonical wire names** for owner name, `RRSIG.Signer`, and all RFC 4034 §6.2 legacy RDATA domain fields.
     - Cache reads decrement `rr.Ttl`, whereas `RRSIG` signs the fixed **`OriginalTtl`** from bytes `4..7` of `RRSIG.Header18`.
     - Multi-record RRSets must be sorted lexicographically by canonical RDATA octets before hashing (RFC 4034 §6.3), and wildcard answers (`RRSIG.Labels < ownerLabelCount`) must synthesize `*.<rightmost-Labels>` as the canonical owner name (RFC 4034 §3.1.3).
- **Possible Solutions**:
  - *Option A (Recommended)*:
    - Add `DsRecordData`, `DnskeyRecordData` (with RFC 4034 Appendix B KeyTag calculation), and `Nsec3RecordData` in `Models/RData/RDataRecords.cs` and populate them in `DnsWireProtocol.ParseRData`.
    - Implement a dedicated `DnssecCanonicalizer` helper that builds canonical lowercase uncompressed wire names (`EncodeCanonicalDomainName`), canonical RRSet member bytes (re-serializing RFC 4034 §6.2 RDATA types cleanly from structured RData with lowercased domain labels), canonical RDATA sorting, wildcard `*` owner reconstruction, and RFC 4034 §3.1.8 signed TBS (`To-Be-Signed`) byte assembly.
  - *Option B*: Cache original raw response packets alongside every RR. (Rejected: breaks TTL updates, RRSet deduplication across sections, and cache storage simplicity.)
- **Side-Effect & Compatibility Check**:
  - `RawRData` continues to hold exact wire octets for serialization fallback, while `DnssecCanonicalizer` ensures deterministic signature validation for both fresh upstream responses and cached RRSets.

---

### P2-04: .NET 10 `System.Security.Cryptography` Algorithm Support and Native Ed25519 (Alg 15) Gap
- **Location**: `Dnssec/DnssecCryptoVerifier.cs`, `Dnssec/Ed25519Verifier.cs`
- **Problem**:
  1. Using only first-party libraries (no external NuGet packages and no OS certificate store installation), `System.Security.Cryptography` in .NET 10 provides native `RSA` (supporting DNSSEC algorithms 5 `RSASHA1`, 7 `RSASHA1-NSEC3-SHA1`, 8 `RSASHA256`, 10 `RSASHA512`), `ECDsa` (supporting algorithms 13 `ECDSAP256SHA256` and 14 `ECDSAP384SHA384` via `DSASignatureFormat.IeeeP1363FixedFieldConcatenation`), and `SHA1`/`SHA256`/`SHA384` (supporting `DS` digest types 1, 2, 4 and `NSEC3` hash algorithm 1).
  2. **Critical .NET 10 Gap**: `System.Security.Cryptography` in .NET 10 still lacks a standalone public `Ed25519` / `EdDSA` signature verification API. Because modern DNS operators (Cloudflare, PowerDNS, Bind, `.nl`, etc.) increasingly sign zones with DNSSEC Algorithm `15` (`ED25519`, RFC 8080), lacking Algorithm 15 support would treat major signed domains as unsupported/`Insecure`.
  3. RSA `DNSKEY` public keys (RFC 3110) encode variable-length 1-byte or 3-byte exponent headers rather than ASN.1 DER SPKI, and ECDSA `DNSKEY` public keys (RFC 6605) omit the uncompressed `0x04` SEC1 prefix (storing raw `X || Y`).
- **Possible Solutions**:
  - *Option A (Recommended)*:
    - Decode RSA (`RFC 3110`) directly into `RSAParameters` (`RSA.Create().VerifyData(..., RSASignaturePadding.Pkcs1)`) and ECDSA (`RFC 6605`) directly into `ECParameters` (`ECCurve.NamedCurves.nistP256`/`nistP384`, `ECDsa.Create().VerifyData(..., DSASignatureFormat.IeeeP1363FixedFieldConcatenation)`) without installing certificates or using P/Invoke.
    - Implement a pure, self-contained RFC 8032 `Ed25519Verifier` using first-party `System.Security.Cryptography.SHA512` and `System.Numerics.BigInteger` (verifying `S * B == R + k * A` over Curve25519 twisted Edwards coordinates and enforcing canonical scalar bounds `0 <= S < L`), verified against official RFC 8032 test vectors.
    - For unsupported/deprecated algorithms (e.g., Alg 3 DSA, Alg 16 Ed448, DigestType 3 GOST): evaluate strictly per RFC 6840 §5.11 — if *no* supported digest/key algorithm exists in the zone's `DS`/`DNSKEY` set, treat the zone as `Insecure` rather than falsely failing `Bogus`; if a supported algorithm *is* present and fails cryptographic verification, return `Bogus`.
  - *Option B*: Add third-party `BouncyCastle.Cryptography` NuGet package. (Rejected: explicitly prohibited by constraint limiting external libraries to `Microsoft.Extensions.Hosting` / first-party libs.)
- **Side-Effect & Compatibility Check**:
  - Covers all active IETF-recommended DNSSEC algorithms (8, 10, 13, 14, 15, plus legacy 5/7) cleanly within first-party .NET 10 BCL APIs without touching any certificate store. Deprecated/rare Alg 16 (`Ed448`) falls back gracefully to RFC 6840 §5.11 `Insecure` handling (documented explicitly in `DOCS.md`).

---

### P2-05: DNSSEC `AD`/`CD`/`DO` Semantics, Negative Proofs (`NSEC`/`NSEC3`), and Validation Recursion
- **Location**: `Dnssec/DnssecValidator.cs`, `Dnssec/DnssecTrustAnchors.cs`, `Protocol/DnsWireProtocol.cs`, `Resolution/DnsRecursiveResolver.cs`, `Caching/DnsRecordCache.cs`
- **Problem**:
  1. **Blind `AD` or `DO=0` Misses**: `DnsWireProtocol.ParseIncomingQuery` does not currently parse the client's `AD` query flag (`0x0020`), and `DnsServerHost` only requests `DO=1` upstream when the client itself sets `DO=1`. Per RFC 4035 §3.2.1 & RFC 6840 §5.7, a security-aware resolver **must** query upstream with `DO=1` (when DNSSEC validation is enabled) even if a stub client sends `DO=0`, validate all responses, return `SERVFAIL` on `Bogus` (unless client sent `CD=1`), set `AD=1` when `Secure` and client sent `DO=1` or `AD=1`, and strip unrequested DNSSEC RRs (`RRSIG`, `NSEC`, `NSEC3`) when client sent `DO=0`.
  2. **Cache Loss of `DnssecStatus`**: Currently `CachedRecordResult` and `DnsMessage` do not carry `DnssecStatus` (`Secure`, `Insecure`, `Bogus`, `Indeterminate`). Returning a cached `Secure` answer on subsequent queries would lose `AuthenticData` (`AD=1`), or returning a cached `Bogus` entry stored during a `CD=1` query could bypass validation for a `CD=0` client.
  3. **Negative & Opt-Out Validation**: Without `NSEC` (RFC 4034/4035 §5.4) and `NSEC3` (RFC 5155 §8) verification, attackers could strip `DS` records during delegation (downgrade attack) or forge `NXDOMAIN`/`NODATA`. High `NSEC3` iteration counts can also act as CPU DoS vectors (RFC 9276 recommends rejecting excessive iterations; capping at e.g. `150` treats abusive params safely).
  4. **Validation Self-Recursion**: Fetching `DS` and `DNSKEY` while validating a client query would recurse infinitely if validation invokes itself for those helper `DS`/`DNSKEY` queries.
- **Possible Solutions**:
  - *Option A (Recommended)*:
    - Hardcode official IANA Root Zone KSK `DS` trust anchors (KeyTag `20326` KSK-2017 & `38696` KSK-2024, Alg 8, SHA-256).
    - Parse `AuthenticData` on `IncomingDnsQuery`; track `DnssecStatus` on `DnsMessage`, `CachedRecordResult`, and `CachedRecordEntry` (isolating `Bogus` so `CD=0` requests never receive cached `Bogus` data and never store unvalidated `Bogus` into normal cache).
    - Add a `skipDnssecValidation` internal parameter (only set by `DnssecValidator` when fetching chain `DS`/`DNSKEY` steps, which `DnssecValidator` itself validates top-down from Root Trust Anchors!).
    - Implement full `NSEC` canonical-order interval checking (exact owner NODATA + NXDOMAIN name-cover & wildcard-cover) and `NSEC3` SHA-1 iterated hash checking (closest encloser, next-closer cover, wildcard cover, plus RFC 5155 Opt-Out `0x01` `Insecure` transition on unsigned delegations, capping iterations `<= 150` per RFC 9276).
    - In `DnsWireProtocol.BuildWireResponse`, set header `AD` (`0x0020`) strictly from `(clientDnssecOk || request.AuthenticData) && resolved.IsAuthenticData` (RFC 6840 §5.7–5.8).
- **Side-Effect & Compatibility Check**:
  - Works seamlessly in both `RecursiveFromRoots` and `PredefinedUpstream` modes because chain validation queries `(cut, DS, DO=1)` and `(cut, DNSKEY, DO=1)` through the pooled TCP transport and caches validated zone trust state `(Secure / Insecure + validated DNSKEYs)` until key TTL expiry.

---

### P2-06: Namespace Maximization — Bailiwick Safety, RFC 8482 `ANY` Pitfalls, and Wire Section Placement
- **Location**: `Resolution/DnsRecursiveResolver.cs`, `Caching/DnsRecordCache.cs`, `Protocol/DnsWireProtocol.cs`, `Configuration/DnsServerOptions.cs`
- **Problem**:
  1. Upstream responses frequently include useful records beyond `(qname, qtype)` across `Answers` (e.g., `CNAME` targets + target `A`/`AAAA`), `Authorities` (`NS` delegations), and `Additionals` (glue `A`/`AAAA`, `MX` host IPs), which are currently discarded instead of cached.
  2. Querying `QTYPE=ANY (255)` upstream frequently returns minimal RFC 8482 `HINFO` stubs rather than the domain's real `A`, `AAAA`, `MX`, `TXT`, `NS`, `SOA`, `CAA`, `HTTPS` records.
  3. **Wire Compatibility Hazard**: If `MX`, `TXT`, `AAAA`, or subdomain records are injected directly into the DNS **`ANSWER`** section of an `A` query (`ANCOUNT`), strict stub resolvers (`systemd-resolved`, `glibc`, `.NET`, `dig +short`) or DNSSEC response matchers break (and a `NODATA` response with `ANCOUNT > 0` looks like a positive answer!). Conversely, keeping `MinimalResponses = true` strips `Authority` records on positive answers.
- **Possible Solutions**:
  - *Option A (Recommended)*:
    - **Step 1 (Opportunistic Harvesting into Cache)**: For every accepted upstream response, group all in-bailiwick RRs (`IsSubdomainOrEqual(rr.Name, answeringCut)`) across `Answers`, `Authorities`, and `Additionals` by `(NormalizeFqdn(Name), Type, RawClass)` (attaching matching `RRSIG`s), and cache them with proper RFC 2181 §5.4.1 `CredibilityRank` (`Authoritative` for Answers / authoritative NS, `AdditionalGlue` for non-Answer sections).
    - **Step 2 (Bounded Parallel Namespace Harvest)**: When `MaximizeNamespaceResponses` is `true` and resolving an external client query (`nsDepth == 0`, not a DNSSEC chain helper, and domain is not `NXDOMAIN`), issue a bounded parallel batch (`NamespaceHarvestTimeout`, default `1500ms`, via SingleFlight & cache) for configured `NamespaceHarvestTypes` (`["A", "AAAA", "NS", "MX", "TXT", "SOA", "CAA", "HTTPS"]` excluding already-queried `qType`) so all core records in the target namespace are stuffed into `_cache` (skipping types if the initial lookup returned `NXDOMAIN`).
    - **Step 3 (RFC-Safe Wire Augmentation)**: Keep `Answer` section strictly faithful to the client's `QName`/`QType` (plus CNAME chain & matching RRSIGs), default `MinimalResponses` to `false`, and when `MaximizeNamespaceResponses` is `true` on non-`NXDOMAIN` / non-`Bogus` responses, populate `Authorities` (zone `NS` if present) and `Additionals` with all live cached RRSets belonging to the target domain's namespace (`_cache.GetNamespaceRecords(normalizedQName)` — including sibling RR types at `qname` and cached subdomains `*.qname`), deduplicated against `Answers`/`Authorities` and filtered per `ShouldIncludeRecordForClient` (respecting `DO=1` and DNSSEC status). `DnsWireProtocol.BuildWireResponse` already packs `Additionals` atomically per RRSet up to `maxResponseBytes` without setting `TC=1` on Additional overflow!
  - *Option B*: Inject all namespace RRs into `Answer` section. (Rejected: violates RFC 1035/2308 Answer-section semantics and breaks `NODATA` / stub clients.)
- **Side-Effect & Compatibility Check**:
  - Cache gets populated across the entire queried domain namespace in one resolution pass (`FromCache` hits jump dramatically for subsequent `AAAA`/`MX`/`TXT`/`HTTPS` queries), while `dig`/TCP/EDNS clients see all available namespace records returned cleanly in `Answer` + `Authority` + `Additional` without breaking `NODATA`, `NXDOMAIN`, or UDP `TC=1` behavior.

---

### P2-07: Configuration Validation and Scrubber / 1-Minute Stats Logging Scope Discipline
- **Location**: `Configuration/DnsServerOptions.cs`, `Configuration/DnsServerOptionsValidator.cs`, `Hosting/DnsCacheScrubberService.cs`, `appsettings.json`
- **Problem**:
  - New options (`EnableDnssecValidation`, `DnssecClockSkewSeconds`, `MaximizeNamespaceResponses`, `NamespaceHarvestTimeout`, `NamespaceHarvestTypes`, `PriorityDomainRequestThreshold`, `PriorityRefreshLeadTimeSeconds`, `CacheScrubberIntervalSeconds`, `CacheStatsIntervalSeconds`) require startup validation (`IValidateOptions`) to reject zero/negative intervals, invalid harvest RR types, or threshold `< 0`.
  - Per `LOGGING.md`, `DnsCacheScrubberService` runs independently on background timers and must emit every cleanup, priority pre-expiry refresh, and 1-minute cache stats log under an explicit `ScopeType=Internal` scope (`InternalScope=DnsCacheScrubberService` and nested `DnsCacheScrubber.PriorityRefresh`)—never inheriting stale `Request` scopes.
- **Possible Solutions**:
  - *Option A (Recommended)*: Add all new properties cleanly with safe defaults, validate every field in `DnsServerOptionsValidator`, and structure `DnsCacheScrubberService` around `BackgroundService` with explicit `DnsLogScope` + `ExecutionContext.SuppressFlow()` safety around concurrent priority refresh tasks.
- **Side-Effect & Compatibility Check**:
  - Keeps 1-minute stats logging active at `LogLevel.Information` unconditionally (independent of `Verbose`), while debug scrub/refresh traces remain controllable via `-v`/`--verbose`.
