# Change Log & Impact Analysis — Turn 2 (`CHANGES-2.md`)

This document details all changes implemented across `InfinityOfficialNetwork.Utilities.DnsServer` (.NET 10) for full DNSSEC validation, namespace cache/response maximization, lifetime domain request tracking with Priority Domain List promotion, thread-safe background cache scrubbing with proactive pre-expiry priority refresh, post-expiry read safety, and 1-minute cache statistics logging.

---

## 1. Full DNSSEC Validation Using Built-In .NET 10 Cryptography (`P2-03`, `P2-04`, `P2-05`)

### Change 1.1: Structured `DS`, `DNSKEY`, and `NSEC3` Wire Models & Parsing
- **What Changed**:
  - `Models/RData/RDataRecords.cs`: Added `DsRecordData` (`DS`/`CDS`/`DLV`), `DnskeyRecordData` (with RFC 4034 Appendix B `ComputedKeyTag`), and `Nsec3RecordData` (`NSEC3`).
  - `Protocol/DnsWireProtocol.cs`: Implemented `ParseRData` decoding for `43`/`59`/`32769` (`DS`), `48`/`60` (`DNSKEY`, computing key tag via `DnssecCryptoVerifier.ComputeKeyTag`), and `50` (`NSEC3`), added `checkingDisabled` parameter (`CD=1` bit `0x0010`) to `BuildTcpDnsQuery`, and decoded/checked client `AD` (`0x0020`) on `IncomingDnsQuery` and `BuildWireResponse`.
  - `Models/IncomingDnsQuery.cs` & `Models/DnsMessage.cs`: Added `AuthenticData` to `IncomingDnsQuery` and `DnssecStatus` (`Indeterminate` default) + computed `IsAuthenticData` to `DnsMessage` and `DnsMessage.CreateError`.
  - `Transport/IDnsTcpConnectionPool.cs` & `Transport/DnsTcpConnectionPool.cs`: Forwarded `checkingDisabled` onto upstream TCP query generation.
- **Justification**: Without structured `DS`/`DNSKEY`/`NSEC3` parsing and `AD`/`CD` wire bit handling, chain-of-trust verification, NSEC3 hash matching, and RFC 6840 client signaling cannot operate.
- **Affected Systems**: Wire parser/serializer, RDATA models, TCP connection pool interface, and response flag stamping.

### Change 1.2: Canonical DNSSEC Encoding & First-Party BCL Cryptography (`Dnssec/*`)
- **What Changed**:
  - Created `Dnssec/DnssecStatus.cs` (`Indeterminate`, `Insecure`, `Secure`, `Bogus`).
  - Created `Dnssec/DnssecTrustAnchors.cs` with hardcoded IANA Root Zone KSK SHA-256 `DS` trust anchors (KSK-2017 `20326` and KSK-2024 `38696`) — no OS certificate store writes or lookups.
  - Created `Dnssec/DnssecCanonicalizer.cs` implementing RFC 4034 §6 uncompressed lowercase domain names, RFC 4034 §3.1.3 wildcard owner synthesis, canonical legacy RDATA re-encoding, lexicographical RRSet sorting/deduplication, `TryBuildSignedData` using `RRSIG.OriginalTtl`, RFC 1982 serial time-window validation with clock-skew tolerance, `CompareCanonicalDnsNames`, `NsecCoversName`, `TypeBitmapContains`, `ComputeNsec3Sha1Hash`, Base32Hex codecs, and `Nsec3CoversHash`.
  - Created `Dnssec/Ed25519Verifier.cs` implementing RFC 8032 §5.1.7 Curve25519 Ed25519 verification using first-party `SHA512` and `BigInteger` (covering DNSSEC Algorithm `15` / RFC 8080 without third-party NuGet dependencies).
  - Created `Dnssec/DnssecCryptoVerifier.cs` implementing RFC 4034 Appendix B key tag calculation, constant-time `DS` digest verification (SHA-1/256/384), RFC 3110 RSA (Algorithms `5`, `7`, `8`, `10`), RFC 6605 ECDSA P-256/P-384 (Algorithms `13`, `14`), and Algorithm `15` dispatch.
  - Created `Dnssec/IDnssecValidator.cs` and `Dnssec/DnssecValidator.cs` implementing top-down SingleFlight-cached zone trust establishment from `"."` down to zone cuts, `RRSIG` verification (including ancestor signer enforcement and wildcard checks), inline `CNAME`+`NXDOMAIN` verification (`ResolveTerminalAliasTarget`), RFC 4035 `NSEC` denial checking, RFC 5155 `NSEC3` + Opt-Out checking (iterations capped at `150` per RFC 9276), and `ScrubExpiredZoneTrustStates()`.
- **Justification**: Provides complete end-to-end cryptographic validation within the strict first-party BCL / no-external-NuGet / no-cert-store constraint.
- **Affected Systems**: `Dnssec` namespace, `DnsRecursiveResolver`, `DnsRecordCache`, `DnsWireProtocol`, `Program` DI registrations.

### Change 1.3: Resolver Integration, `DO=1` Validation, `SERVFAIL` on `Bogus`, and Cache Trust Isolation
- **What Changed** (`Resolution/DnsRecursiveResolver.cs`, `Caching/CachedRecordResult.cs`, `Caching/DnsRecordCache.cs`, `Hosting/DnsServerHost.cs`):
  - Resolver internally sets `effectiveDnssecOk = _options.EnableDnssecValidation || clientDnssecOk` so validation succeeds even for `DO=0` stub queries, then strips unrequested DNSSEC RRs (`FilterMessageToClientDo`) before returning to `DO=0` callers.
  - Validates upstream responses in both `RecursiveFromRoots` and `PredefinedUpstream` modes via non-validating `FetchDnssecChainRecordAsync` (`skipDnssecValidation: true`, `skipCacheStore: true`, `allowPrewarm: false`).
  - Returns `SERVFAIL` (`RCODE=2`) when resolved state is `Bogus` and client sent `CD=0`; permits with `AD=0` when client sent `CD=1`.
  - Refuses storing `DnssecStatus.Bogus` results in `DnsRecordCache.StorePositive` and `StoreNegative` and prevents lower/unvalidated `Indeterminate` records from overwriting live `Secure` records.
- **Justification**: Enforces RFC 4035 §3.2 / RFC 6840 compliance and eliminates cache poisoning with tampered or downgraded responses.
- **Affected Systems**: `DnsRecursiveResolver`, `DnsRecordCache`, and `DnsServerHost`.

---

## 2. Namespace Cache & Response Maximization (`P2-06`)

### Change 2.1: Opportunistic Section Harvesting, Parallel Namespace Harvest, and Response Enrichment
- **What Changed** (`Configuration/DnsServerOptions.cs`, `Caching/IDnsRecordCache.cs`, `Caching/DnsRecordCache.cs`, `Resolution/DnsRecursiveResolver.cs`, `appsettings.json`):
  - Added configuration options `MaximizeNamespaceResponses` (`true`), `NamespaceHarvestTimeout` (`1500ms`), `NamespaceHarvestTypes` (`["A", "AAAA", "NS", "MX", "TXT", "SOA", "CAA", "HTTPS"]`), and defaulted `MinimalResponses` to `false`.
  - Added `HarvestResponseRecordsToCache` in `DnsRecursiveResolver` to store supplementary in-bailiwick Answer RRSets (`CredibilityRank.Authoritative`) and Additional `A`/`AAAA` glue (`CredibilityRank.AdditionalGlue`).
  - Added `MaximizeNamespaceCacheAndResponseAsync` and `HarvestDiscoveredSubdomainAddressesAsync` to fetch uncached configured RR types for the queried domain plus `A`/`AAAA` records for newly discovered in-namespace subdomains (from `NS`, `MX`, `SRV` targets) concurrently within `NamespaceHarvestTimeout` without polluting client responses if any individual harvest query times out.
  - Added `IDnsRecordCache.GetNamespaceRecords(rootDomain, qclass, includeDnssec)` and `EnrichMessageWithNamespaceRecords(...)` so both recursive (`RD=1`) and cached non-recursive (`RD=0`) positive responses pack all live deduplicated namespace records (respecting `DO=1`) cleanly into `Authorities`/`Additionals` while preserving strict RFC `Answer` section semantics.
- **Justification**: Maximizes records harvested into cache and returned to clients in a single resolution pass while remaining 100% compatible with stub resolvers and RFC 1035/2181/2308 semantics.
- **Affected Systems**: `DnsRecordCache`, `DnsRecursiveResolver`, `DnsWireProtocol` response packing, and `DnsServerOptions`.

---

## 3. Domain Request Tracking, Priority Domain List, Background Scrubber, and 1-Minute Stats (`P2-01`, `P2-02`, `P2-07`)

### Change 3.1: Lifetime Domain Request Ticker & `> 10` Priority Domain Promotion
- **What Changed** (`Caching/IDnsRecordCache.cs`, `Caching/DnsRecordCache.cs`, `Caching/PriorityDomainRefreshTarget.cs`, `Resolution/DnsRecursiveResolver.cs`):
  - Added `RecordDomainRequest(domainName, qtype, qclass, dnssecOk)` invoked strictly once per top-level external client query (`ResolveAsync` and `ResolveNonRecursiveFromCacheOrReferral`), ensuring internal recursive sub-queries, namespace harvesting, DNSSEC `DS`/`DNSKEY` fetches, and background scrubber refreshes **never** inflate client domain tickers.
  - Tracks lifetime count per normalized FQDN in `_domainRequestTickers` and observed `(QType, QClass, DnssecOk)` tuples in `_domainObservedQueries`.
  - Promotes domain onto `_priorityDomains` once lifetime count strictly exceeds `PriorityDomainRequestThreshold` (`newCount > 10`, i.e., starting on request 11), emitting an `Information` promotion log.
- **Justification**: Ensures only genuinely popular client-requested domains enter the Priority Domain List at the exact `> 10` threshold.
- **Affected Systems**: `DnsRecordCache` and `DnsRecursiveResolver`.

### Change 3.2: Atomic Thread-Safe Scrubber, 1-Minute Pre-Expiry Priority Refresh, and Post-Expiry Read Safety
- **What Changed** (`Caching/DnsRecordCache.cs`, `Dnssec/DnssecValidator.cs`, `Resolution/IDnsRecursiveResolver.cs`, `Hosting/DnsCacheScrubberService.cs`, `Program.cs`):
  - Replaced all key-only expired removals in `DnsRecordCache` (`TryGetEntry`, `TryGetDelegation`, `EvictExpiredOrOldest`, `EvictExpiredOrOldestDelegations`) and added `ScrubExpiredEntries()` using atomic value-matched `TryRemove(new KeyValuePair<TKey, TValue>(key, entry))`.
  - Requests hitting an expired entry in `TryGetEntry` before the scrubber runs atomically remove only that stale instance, immediately report a cache miss (`false`), and trigger fresh live resolution without touching concurrently updated entries.
  - Implemented `GetPriorityRefreshTargets(leadTimeSeconds)` and `MarkPriorityRefreshAttempt(target, nowTicks)` to select priority-domain records within `PriorityRefreshLeadTimeSeconds` (`60` seconds = 1 minute) of expiry while deduplicating refreshed expiration stamps and clamping short-TTL cooldowns (`15s..30s`) so short-TTL domains do not spin endlessly.
  - Added `IDnsRecursiveResolver.RefreshCachedRecordAsync` (runs TCP-only lookup + DNSSEC validation + cache update without touching domain tickers).
  - Created `Hosting/DnsCacheScrubberService.cs` (`BackgroundService`) registered in `Program.cs`, running every `CacheScrubberIntervalSeconds` (`10s`), sweeping expired cache & DNSSEC zone trust entries, executing concurrent bounded (`4`) priority refreshes inside explicit `Internal` scopes (`DnsCacheScrubberService` / `DnsCacheScrubber.PriorityRefresh`) isolated via `ExecutionContext.SuppressFlow()`, and unconditionally logging `Cache Stats` (`LogLevel.Information`) every `CacheStatsIntervalSeconds` (`60s` = 1 minute) with live non-expired `CachedDomains`, live `CacheEntries`, partition counts, `PriorityDomains`, and `TrackedDomainRequests`.
- **Justification**: Guarantees thread safety across concurrent reads/writes/scrubbing, eliminates stale-cache service gaps for popular domains, enforces clean post-expiry behavior, and provides deterministic 1-minute cache visibility.
- **Affected Systems**: `Caching`, `DnssecValidator`, `DnsRecursiveResolver`, `Hosting`, `Program`, `Configuration`, and `appsettings.json`.

---

## 4. Configuration Validation, Structured Logging & Documentation Updates (`P2-07`)

### Change 4.1: Options Validation & Documentation Synchronization
- **What Changed** (`Configuration/DnsServerOptionsValidator.cs`, `PROBLEMS-2.md`, `LOGGING.md`, `DOCS.md`, `CHANGES-2.md`):
  - Extended `DnsServerOptionsValidator` to validate `DnssecClockSkewSeconds` (`0..86400`), `NamespaceHarvestTimeout` (`> 0`), `NamespaceHarvestTypes` (valid non-meta RR types), `PriorityDomainRequestThreshold` (`>= 0`), `PriorityRefreshLeadTimeSeconds` (`>= 1`), `CacheScrubberIntervalSeconds` (`>= 1`), and `CacheStatsIntervalSeconds` (`>= 1`).
  - Documented Turn 2 analysis in `PROBLEMS-2.md`, updated `LOGGING.md` with all new `Request` (`AD`, `CD`, `Dnssec`, domain ticker, DNSSEC/harvest events) and `Internal` (`DnsCacheScrubberService`, `DnsCacheScrubber.PriorityRefresh`) scopes and log levels, updated `DOCS.md` covering every new/modified class, record, interface, enum, and method (`public`, `internal`, `private`), and recorded all changes in `CHANGES-2.md`.
- **Justification**: Ensures startup fails fast on invalid configuration and keeps code comments, logging specification, and API documentation synchronized 1:1.
- **Affected Systems**: Startup configuration validation and project documentation.
