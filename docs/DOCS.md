# Codebase Reference Documentation (`DOCS.md`)

Complete API, architecture, and contract documentation covering every project, namespace, class, record, interface, enum, and method (`public`, `internal`, and `private`) across the 4-project `InfinityOfficialNetwork.Utilities.DnsServer.slnx` (.NET 10) solution.

## Solution Layout

- **`InfinityOfficialNetwork.Utilities.DnsServer.Protocol`** (class library): Zero-dependency DNS wire codec, models, RDATA records, `DnsNameUtil`, DNSSEC crypto/validator (`DnssecValidationOptions`), and `TcpWorkerExchangeStatus`.
- **`InfinityOfficialNetwork.Utilities.DnsServer.Services`** (class library): Configuration options/validation, mockable `Networking/` socket abstractions, logging/formatting, caching, TCP pool/workers, conditional routing, anomaly modeler, health manager, rate model, resolver, hosted services, and `DnsServerServiceCollectionExtensions`.
- **`InfinityOfficialNetwork.Utilities.DnsServer`** (NativeAOT console Exe host, `PublishAot=True`): `Program.cs`, `DnsCliParser.cs`, `appsettings.json`, and `Properties/PublishProfiles/`.
- **`InfinityOfficialNetwork.Utilities.DnsServer.Tests`** (MSTest 3.6 project): 130 comprehensive unit and integration tests across 16 test suites covering every component and protocol/network edge case via `FakeNetworkTransportFactory` and `InMemoryDuplexStream` (zero real OS socket bindings; documented across `docs/TESTS-1.md` through `docs/TESTS-6.md`).

---

## Namespace Hierarchy

1. [`InfinityOfficialNetwork.Utilities.DnsServer`](#1-infinityofficialnetworkutilitiesdnsserver)
2. [`InfinityOfficialNetwork.Utilities.DnsServer.Configuration`](#2-infinityofficialnetworkutilitiesdnsserverconfiguration)
3. [`InfinityOfficialNetwork.Utilities.DnsServer.Logging`](#3-infinityofficialnetworkutilitiesdnsserverlogging)
4. [`InfinityOfficialNetwork.Utilities.DnsServer.Models`](#4-infinityofficialnetworkutilitiesdnsservermodels)
5. [`InfinityOfficialNetwork.Utilities.DnsServer.Models.RData`](#5-infinityofficialnetworkutilitiesdnsservermodelsrdata)
6. [`InfinityOfficialNetwork.Utilities.DnsServer.Protocol`](#6-infinityofficialnetworkutilitiesdnsserverprotocol)
7. [`InfinityOfficialNetwork.Utilities.DnsServer.Caching`](#7-infinityofficialnetworkutilitiesdnsservercaching)
8. [`InfinityOfficialNetwork.Utilities.DnsServer.Dnssec`](#8-infinityofficialnetworkutilitiesdnsserverdnssec)
9. [`InfinityOfficialNetwork.Utilities.DnsServer.Transport`](#9-infinityofficialnetworkutilitiesdnsservertransport)
10. [`InfinityOfficialNetwork.Utilities.DnsServer.Resolution`](#10-infinityofficialnetworkutilitiesdnsserverresolution)
11. [`InfinityOfficialNetwork.Utilities.DnsServer.Hosting`](#11-infinityofficialnetworkutilitiesdnsserverhosting)
12. [`InfinityOfficialNetwork.Utilities.DnsServer.Networking`](#12-infinityofficialnetworkutilitiesdnsservernetworking)

---

## 1. `InfinityOfficialNetwork.Utilities.DnsServer`

### `internal static partial class Program` (`InfinityOfficialNetwork.Utilities.DnsServer/Program.cs`)
- **Purpose**: Lean NativeAOT application entry point configuring .NET 10 Generic Host DI, strict configuration precedence (`appsettings.json` < Environment Variables < CLI overrides), non-blocking `DnsServerLoggerProvider`, startup banner logging, and `builder.Services.AddDnsServerServices(...)`.
- **Contract**: Validates CLI arguments via `DnsCliParser` and nested `DnsServerOptions` prior to socket binding. Logs startup configuration (including `SocketKeepAlive`, `EnableIPv6`, `UpstreamTransport`, `MaxRetries`, `PriorityRefetch`, `MinTtl`, `ScrapeRpmPerUpstream`, `TrafficProtection`, and `Dnssec`) inside an explicit `Internal` (`Program.Main`) log scope. Returns exit code `0` on clean exit and `1` on CLI errors, validation errors, `SocketException (AccessDenied)`, or unhandled fatal host failures.
- **Source-Generated `[LoggerMessage]` Helpers (`private static partial`)**:
  - `Log_ServerStarting`, `Log_ServerExitedCleanly`, `Log_InvalidConfiguration`, `Log_PermissionDeniedBinding`, `Log_FatalServerError`.

### `internal static class DnsCliParser` & `internal sealed record CliOverrides` (`InfinityOfficialNetwork.Utilities.DnsServer/DnsCliParser.cs`)
- **Purpose**: Extracted CLI flag parser and host argument filter testable independently of `Program.Main`.
- **Methods**:
  - `public static bool TryParseCliOverrides(string[] args, out CliOverrides overrides, out string? error)`: Validates `--test`, `--timeout=X`, `--log-file=path`, `--request-logging`, `--no-request-logging`, `--host`, `--udp-port`, `--tcp-port`, `--mode`, `--upstream`, `-v`/`--verbose`.
  - `public static bool TryParseFlexibleTimeout(string raw, out TimeSpan duration)`: Parses finite bounded timeout durations (`ms`, `s`, `m`, `h`, bare seconds, or `TimeSpan` syntax).
  - `public static string[] FilterHostArgs(string[] args)`: Strips custom DNS CLI flags before passing residual arguments to `Host.CreateApplicationBuilder`.

### `public static class DnsServerServiceCollectionExtensions` (`InfinityOfficialNetwork.Utilities.DnsServer.Services/Hosting/DnsServerServiceCollectionExtensions.cs`)
- **Purpose**: Registers `IValidateOptions<DnsServerOptions>`, `INetworkTransportFactory` (`SocketNetworkTransportFactory`), `DnsRoutingMatcher`, `DnsTrafficAnomalyModeler`, `IDnsRecordCache`, `DnssecValidationOptions`/`IDnssecValidator`, `UpstreamServerHealthManager`, `IDnsTcpConnectionPool`, `UpstreamTransportExecutor`, `IDnsRecursiveResolver`, and hosted services (`DnsServerHost`, `DnsServerTelemetryService`, `DnsCacheScrubberService`).

---

## 2. `InfinityOfficialNetwork.Utilities.DnsServer.Configuration`

### `internal enum DnsResolutionMode` (`Configuration/DnsResolutionMode.cs`)
- **Purpose**: Selects how the server resolves uncached external queries (over UDP-first/TCP-fallback or TCP-only upstream transport; never OS/system DNS).
- **Members**:
  - `RecursiveFromRoots = 0`: Full iterative recursive resolution starting from hardcoded IANA Root Hints.
  - `PredefinedUpstream = 1`: Forwarding (`RD=1`) to configured `UpstreamForwarders`.

### Modular Configuration Section Classes:
1. **`internal sealed class DnsListenerOptions` (`Configuration/DnsListenerOptions.cs`)**:
   - `BindHost` (`"127.0.0.1"`), `UdpPort` (`53`), `TcpPort` (`53`), `MaxConcurrentClientHandlers` (`4096`), `MaxConcurrentTcpConnections` (`1024`), `MaxInFlightQueriesPerTcpConnection` (`100`), `ClientTcpIdleTimeoutSeconds` (`120`), `MaxUdpResponseSize` (`1232`).
2. **`internal sealed class DnsResolutionOptions` (`Configuration/DnsResolutionOptions.cs`)**:
   - `Mode` (`DnsResolutionMode.RecursiveFromRoots`), `UpstreamForwarders` (`List<string>`), `QueryBudget` (`25s`), `MinimalResponses` (`false`), `EnableSpecialUseLocalDomains` (`true`), `MaxCnameDepth` (`16`), `MaxDelegationHops` (`24`), `MaxNsResolutionDepth` (`6`), `UnreachableZoneCacheTtl` (`30s`), `MaxUnreachableZoneCacheEntries` (`50000`).
3. **`internal sealed class DnsUpstreamOptions`, `DnsUpstreamRetryOptions`, `DnsUpstreamThrottleOptions`, `DnsUpstreamKeepAliveOptions` (`Configuration/DnsUpstreamOptions.cs`)**:
   - `EnableUdp` (`true`, strict UDP-first without speculative parallel TCP sockets), `TcpConnectTimeout` (`1500ms`), `QueryTimeout` (`2500ms`). Obsolete `UdpFallbackDelay` and dummy-query options have been removed.
   - Nested `Retry`: `MaxRetries`, `BaseDelay`, `MaxDelay`, `BackoffBaseDuration`, `BackoffMaxDuration`, `TcpRejectionThreshold`, `TcpRejectionCooldown`, `TcpEstablishmentFailureThreshold`, `TcpEstablishmentBanDuration`, `TcpEstablishmentPermanentDisableCycles`.
   - Nested `Throttle`: `MaxGlobalRpm`, `MaxBackgroundRpm`, `MaxConcurrentRequests`, `ReservedLiveConcurrency`, `SpreadOverMinute`, `AdaptiveEnabled`, `AdaptiveMinMultiplier`, `AdaptiveDecayFactor`, `AdaptiveRecoveryStep`, `HighLatencyThresholdMs`, `ClientQuietWindow`, `PrioritizeLiveInTcpPool`, `StatisticalRateModelingEnabled`, `StatisticalEpochDuration`, `StatisticalMinSamplesPerEpoch`, `StatisticalMinAdaptiveRpm`, `StatisticalFailurePenaltyExponent`.
   - Nested `KeepAlive`: `IdleTimeout` (`2m`), `MinAdaptiveIdleTimeout` (`10s`), `ProbeInterval` (`25s`), `MinAdaptiveProbeInterval` (`5s`), `AdaptiveShrinkFactor` (`0.6`), `EnableSocketKeepAlive` (`true`), `SocketKeepAliveTime` (`15s`), `SocketKeepAliveInterval` (`5s`), `SocketKeepAliveRetryCount` (`3`), `EnableDsoProbe` (`true`, active only when `CountActiveRealInFlight() > 1`), `DsoUnsupportedCacheTtl` (`30m`).
4. **`internal sealed class DnssecOptions` (`Configuration/DnssecOptions.cs`)**:
   - `Enabled`, `ClockSkewSeconds` (`300`), `MaxNsec3Iterations` (`150`), `MaxZoneTrustCacheEntries` (`50000`), `ChainFetchTimeout` (`15s`), plus `ToValidationOptions(int minRecordTtlSeconds, int maxPositiveTtlSeconds, int maxNegativeTtlSeconds)` projecting into `Protocol`'s `DnssecValidationOptions`.
5. **`internal sealed class DnsCacheOptions` (`Configuration/DnsCacheOptions.cs`)** with nested **`DnsCachePriorityOptions`** (`Cache.Priority.*`) and **`DnsCacheScrapeOptions`** (`Cache.Scraping.*`):
   - Top-level `Cache`: `MaximizeNamespaceResponses`, `ScrubberIntervalSeconds`, `StatsIntervalSeconds`, `MinRecordTtlSeconds` (`300`), `MaxPositiveTtlSeconds` (`86400`), `MaxNegativeTtlSeconds` (`3600`), `FallbackNegativeTtlSeconds` (`30`), `MaxRecordEntries`, `MaxDelegationEntries`, `LruEvictionBatchSize`, `DomainTrackerPruneBatchSize`, `MinTrackedDomainsCapacity`, `ObservedQueryPruneThreshold`, `ObservedQueryStaleDuration`.
   - Nested `Cache.Priority`: `RequestThreshold`, `RefetchTtlPercentElapsed`, `RefetchMaxLeadTimeSeconds`, `MaxConcurrentRefreshes`, `MaxRefreshesPerMinute`, `MaxRefreshTargetsPerCycle`, `RefreshJitterMaxPercent`, `RefreshMissingCooldown`, `RefreshHistoryRetention`, `PersistInterval`, `FilePath`, `MaxObservedQueryTypesPerDomain`, `MaxObservedQueryTypesForPriorityDomain`.
   - Nested `Cache.Scraping`: `Timeout`, `MaxRequestsPerUpstreamPerMinute`, `MaxConsecutiveFailures`, `FailureDeferralDuration`, `QueueCapacity`, `StartupInitialDelay`, `MaxDomainsPerMinute`, `MaxConcurrentDomains`, `MaxTypeWorkersPerDomain`, `MaxPrimaryTypeFailures`, `MaxSecondaryTypeFailures`, `DedupWindow`, `Types` (34 queryable non-meta types).
6. **`internal sealed class DnsRoutingOptions` & `DnsRoutingRuleOptions` (`Configuration/DnsRoutingOptions.cs`, `DnsRoutingRuleOptions.cs`)**:
   - `Rules` (`List<DnsRoutingRuleOptions>`): Each rule defines `Zone` (domain, `.in-addr.arpa`, `.ip6.arpa`, or IPv4/IPv6 CIDR literal), `Nameservers` (list of IP or IP:Port endpoints), `BypassDnssecValidation` (`true`), and `RecursionDesired` (`true`).
7. **`internal sealed class DnsSecurityOptions` (`Configuration/DnsSecurityOptions.cs`)**:
   - `AllowPrivateNameserverIps` (`false`), `AllowLoopbackNameserverIps` (`false`).
8. **`internal sealed class DnsTrafficProtectionOptions` (`Configuration/DnsTrafficProtectionOptions.cs`)**:
   - Under `DnsServer:TrafficProtection`: `Enabled` (`true`), `EwmaWindowSeconds` (`30.0`), `ClientBurstQpsThreshold` (`120.0`), `ClientErrorRatioThreshold` (`0.65`), `MaxMalformedPacketsPerClientWindow` (`8`), `MalformedClientMuteDuration` (`30s`), `WaterTortureSubdomainRateThreshold` (`25.0`), `WaterTortureFailureRatioThreshold` (`0.70`), `WaterTortureDampenDuration` (`3m`), `DomainFailureStreakThreshold` (`4`), `DomainFailureBaseCooldown` (`15s`), `DomainFailureMaxCooldown` (`10m`), `MaxTrackedClients` (`8192`), `MaxTrackedZonesAndDomains` (`16384`).
9. **`internal sealed class DnsLoggingOptions` (`Configuration/DnsLoggingOptions.cs`)**:
   - `EnableRequestLogging`, `TelemetryIntervalSeconds` (`30`), `UpstreamStatsIntervalSeconds` (`60`), `TopUpstreamServersLimit` (`50`), `LogChannelCapacity` (`10000`), `Verbose` (`false`).
10. **`internal sealed class DnsServerOptions` (`Configuration/DnsServerOptions.cs`)**:
   - Composite options POCO bound from `"DnsServer"` holding top-level `EnableIPv6`, `Listener`, `Resolution`, `Upstream`, `Dnssec`, `Cache`, `Routing`, `Security`, `TrafficProtection`, and `Logging`.

### `internal sealed class DnsServerOptionsValidator : IValidateOptions<DnsServerOptions>` (`Configuration/DnsServerOptionsValidator.cs`)
- **Purpose**: Enforces configuration invariants across all nested sections before listener sockets bind.
- **Contract**: Rejects literal IPv6 `Listener.BindHost` when `EnableIPv6 == false`, validates port bounds (`1..65535`), non-hostname upstream IP endpoints, anti-self-loop rules, positive timeouts, `Upstream.KeepAlive` OS keep-alive and probe bounds (`SocketKeepAliveRetryCount` `1..20`, `MinAdaptiveProbeInterval <= ProbeInterval`, `MinAdaptiveIdleTimeout <= IdleTimeout`), `Upstream.Throttle` statistical rate bounds, `TrafficProtection` EWMA/threshold/capacity ranges, DNSSEC clock skew, cache capacities, `MinRecordTtlSeconds <= 2_592_000`, fallback negative TTL, and conditional forward/reverse CIDR routing syntax and endpoints.
- **Methods**:
  - `public ValidateOptionsResult Validate(string? name, DnsServerOptions options)`: Runs aggregated validation.
  - `public static bool TryParseUpstreamIpEndPoint(string raw, out IPEndPoint? endPoint)`: Parses bare IPs (default port `53`) or `IP:Port`/`[IPv6]:Port` strings.

---

## 3. `InfinityOfficialNetwork.Utilities.DnsServer.Logging`

### `internal sealed class DnsLogScope : IReadOnlyList<KeyValuePair<string, object?>>` (`Logging/DnsLogScope.cs`)
- **Purpose**: Lightweight NativeAOT-friendly structured logging scope capturing ordered key-value pairs and pre-rendering a deterministic `"Key=Value ..."` string.
- **Contract**: Immutable after construction and thread-safe to capture and replay across async worker boundaries; preserves ordered entries and renders `null` values explicitly as `"<null>"` for deterministic log output while exposing read-only indexed access for structured loggers without runtime reflection.
- **Constructors & Methods**:
  - `public DnsLogScope(params (string Key, object? Value)[] entries)`: Materializes tuple entries and formats `_formatted` (rendering `null` as `"<null>"`).
  - `public DnsLogScope(IReadOnlyDictionary<string, object?> merged)`: Wraps merged cumulative scope dictionary entries (rendering `null` as `"<null>"`) and formats `_formatted`.
  - `public int Count`, `public KeyValuePair<string, object?> this[int index]`, `public IEnumerator<KeyValuePair<string, object?>> GetEnumerator()`, `IEnumerator IEnumerable.GetEnumerator()`, `public override string ToString()`.

### `internal static class DnsRequestContextAccessor` (`Logging/DnsRequestContextAccessor.cs`)
- **Purpose**: Maintains cumulative per-flow request metadata inside `AsyncLocal<ScopeSnapshot?>` so decoupled worker loops (`TcpServerWorker`, `DnsTcpConnectionPool`) can re-attach full client attribution cleanly.
- **Contract**: Every `Push` / `PushWithLoggerDelta` call returns an idempotent `IDisposable` (`PopScope`) that restores both the async-local snapshot and `ILogger.BeginScope` on disposal.
- **Nested Types & Methods**:
  - `private sealed record ScopeSnapshot(IReadOnlyDictionary<string, object?> Merged, DnsLogScope FormattedScope, bool IsCurrentScopeRequest, bool IsCurrentScopeQueryRelated)`: Immutable async-local state node.
  - `public static DnsLogScope? CurrentScopeObject`: Gets current cumulative `DnsLogScope` or `null`.
  - `public static bool IsCurrentScopeRequest`: Returns whether the current async flow represents a client request.
  - `public static bool IsCurrentScopeQueryRelated`: Returns whether the current async flow carries client request or background query/scrape/transport attribution (`ScopeType=Request` or any query/worker attribution keys).
  - `public static object? GetValue(string key)`: Reads a single property from the active scope dictionary (`Ordinal`).
  - `public static IDisposable Push(ILogger logger, params (string Key, object? Value)[] entries)`: Updates cumulative scope and pushes all `entries` onto `logger`.
  - `public static IDisposable PushWithLoggerDelta(ILogger logger, (string Key, object? Value)[] loggerDeltaEntries, params (string Key, object? Value)[] extraContextEntries)`: Pushes only delta to `logger` while merging all entries into `CurrentScopeObject`.
  - `private static IDisposable PushInternal(ILogger logger, (string Key, object? Value)[] loggerEntries, (string Key, object? Value)[] contextEntries)`: Clones parent dictionary, builds delta + merged instances, and returns `PopScope`.
  - `private sealed class PopScope : IDisposable`: Single-shot `Interlocked.Exchange` guard restoring previous state.

### `internal sealed class DnsServerLoggerProvider : ILoggerProvider, ISupportExternalScope` (`Logging/DnsServerLoggerProvider.cs`)
- **Purpose**: Custom non-blocking scoped logging provider replacing default console logging with a bounded (`10,000` capacity, `BoundedChannelFullMode.DropWrite`) asynchronous queue drained by a dedicated `DnsServerLoggerWorker` background thread, cross-platform ANSI-colorized multi-line console output, Windows QuickEdit suppression, runtime query-related log suppression, and optional synchronized plain-text file logging.
- **Contract**:
  - Captures synchronous `IExternalScopeProvider` frames and formats message text on caller threads, never blocking packet/resolver execution if stdout/stderr stalls.
  - Wraps rendering and writing inside `ProcessLogQueue` in a unified crash-proof `try/catch`, checks `token.IsEmpty` bounds in token parsers, disables Windows QuickEdit mode to prevent console mouse-selection freezes, checks `NO_COLOR`/`CLICOLOR=0`/`TERM=dumb`/`FORCE_COLOR`, and invokes `SetConsoleMode` on Windows for virtual terminal processing.
  - When `_runtimeControl.EnableRequestLogging` is `false`, suppresses all query-related entries (`ScopeType=Request`, `IsCurrentScopeQueryRelated`, internal query sub-scopes `DnsCacheScrubber.DomainScrape`/`DnsCacheScrubber.PriorityRefresh`/`TcpServerWorker*`/`TcpKeepAliveProbe*`, and `IsQueryRelatedCategory` resolution/transport/wire/cache categories) while preserving operational lifecycle banners, bind events, and 1-minute `Cache Stats` / `Upstream Stats`.
  - Cancels and joins `_workerThread` before disposing `_cts` and `_fileWriter` in `Dispose()`.
- **Methods**:
  - `public DnsServerLoggerProvider(DnsServerRuntimeControl runtimeControl)`: Detects ANSI terminal support, opens optional file writer, disables QuickEdit, and starts the `DnsServerLoggerWorker` background thread.
  - `public ILogger CreateLogger(string categoryName)`: Returns a new `DnsServerLogger` instance for the category.
  - `public void SetScopeProvider(IExternalScopeProvider scopeProvider)`: Sets active scope provider.
  - `private static bool IsQueryRelatedCategory(string categoryName)`: Matches `DnsRecursiveResolver`, `UpstreamTransportExecutor`, `DnsTcpConnectionPool`, `UpstreamServerHealthManager`, `DnsTrafficAnomalyModeler`, `DnsSpecialUseHandler`, `DnssecValidator`, `DnsWireProtocol`, and `DnsRecordCache`.
  - `public void Dispose()`: Completes the channel, drains/joins `_workerThread` (with timeout fallback canceling `_cts`), and disposes `_cts` and `_fileWriter`.

---

## 4. `InfinityOfficialNetwork.Utilities.DnsServer.Models`

Immutable data-transfer records representing parsed wire queries, headers, EDNS state, resource records, messages, and resolution outcomes:
- `DnsHeader` (`Models/DnsHeader.cs`): 12-byte RFC header flags & section counts (`Id`, `RawFlags`, `IsResponse`, `Opcode`, `AuthoritativeAnswer`, `Truncated`, `RecursionDesired`, `RecursionAvailable`, `AuthenticData`, `CheckingDisabled`, `HeaderResponseCode`, `QuestionCount`, `AnswerCount`, `AuthorityCount`, `AdditionalCount`).
- `EdnsInfo` (`Models/EdnsInfo.cs`): Parsed OPT pseudo-RR (`ExtendedRcode`, `Version`, `UdpPayloadSize`, `DnssecOk`, `KeepaliveTimeoutCs`, `KeepaliveRequested`, `OptionsSummary`).
- `DnsQuestion` (`Models/DnsQuestion.cs`): `(string Name, ushort QType, ushort QClass)`.
- `DnsQuerySpec` (`Models/DnsQuerySpec.cs`): Normalized query specification `(string DomainName, ushort QType, ushort QClass)`.
- `IncomingDnsQuery` (`Models/IncomingDnsQuery.cs`): Decoded client request (`Id`, `Opcode`, `RecursionDesired`, `CheckingDisabled`, `Question`, `Edns`, `AuthenticData = false`).
- `DnsResourceRecord` (`Models/DnsResourceRecord.cs`): Parsed RR (`Name`, `Type`, `RawClass`, `Ttl`, `RdLength`, `RData`, `RawRData`, `ParsedData = null`) enabling zero-reflection re-serialization.
- `DnsMessage` (`Models/DnsMessage.cs`): Full message model (`Header`, `EffectiveResponseCode`, `EdnsInfo`, `Questions`, `Answers`, `Authorities`, `Additionals`, `DnssecStatus = Indeterminate`), computed `IsAuthenticData` (`DnssecStatus == Secure`), plus `public static DnsMessage CreateError(DnsQuestion? question, uint rcode, DnssecStatus dnssecStatus = Indeterminate)` synthesizing non-recursive error messages.
- `DnsQueryResult` (`Models/DnsQueryResult.cs`): Upstream exchange result (`RemoteEndPoint`, `ReusedConnection`, `ByteCount`, `NegotiatedIdleTimeout`, `Message`).
- `UpstreamExchangeResult` (`Models/UpstreamExchangeResult.cs`): Non-throwing transport exchange result wrapping `TcpWorkerExchangeStatus`, `DnsQueryResult?`, optional `SocketError?`, `WasReusedConnection`, `SocketAgeMs`, `ErrorMessage`, `Succeeded(...)`, and `Failed(...)`.
- `RecursiveResolutionResult` (`Models/RecursiveResolutionResult.cs`): Final resolver result (`Message`, `FromCache`, `Coalesced`, `FinalResponder`, `NetworkQueries`, `Elapsed`, `TraceSteps`).
- `WireResponsePacket` (`Models/WireResponsePacket.cs`): Serialized outgoing response packet (`Bytes`, `Truncated`, `AnswerCount`, `AuthorityCount`, `AdditionalCount`).
- `DnsServerKey` (`Models/DnsServerKey.cs`): Canonical endpoint identity (`NormalizedHost`, `Port`) normalizing host strings in constructor (`DnsServerKey(string host, int port)`) and formatting `"[ipv6]:port"` or `"host:port"` in `ToString()`.
- `UpstreamEndpointStats` (`Models/UpstreamEndpointStats.cs`): Thread-safe lock-free (`Interlocked`) per-upstream endpoint health ticker exposing `EndPoint`, `SuccessfulRequests`, `FailedRequests`, `TotalRequests`, `SuccessRate`, `IncrementSuccess()`, and `IncrementFailure()`.
- `UpstreamRequestPriority` & `UpstreamRequestContext` (`Models/UpstreamRequestPriority.cs`): Execution priority tier (`LiveClient = 0`, `BackgroundRefresh = 1`, `BackgroundScrape = 2`) and `AsyncLocal` ambient propagation (`BeginScope`, `Current`) ensuring all sub-queries, referrals, glueless NS lookups, and DNSSEC fetches retain accurate throttling & preemption priority.

---

## 5. `InfinityOfficialNetwork.Utilities.DnsServer.Models.RData`

- `internal abstract record DnsRDataDetails` (`Models/RData/DnsRDataDetails.cs`): Polymorphic base record enabling wire re-serialization of compressed domain names inside cached RDATA without runtime reflection.
- Concrete sealed subclasses (`Models/RData/RDataRecords.cs`):
  - `AddressRecordData(IPAddress Address)` (`A`/`AAAA`)
  - `DomainTargetRecordData(string TargetDomain)` (`NS`, `CNAME`, `PTR`, `DNAME`)
  - `TwoDomainRecordData(string First, string Second)` (`MINFO`, `RP`)
  - `PrefDomainRecordData(ushort Preference, string TargetDomain)` (`MX`, `AFSDB`, `RT`, `KX`)
  - `SrvRecordData(ushort Priority, ushort Weight, ushort Port, string Target)` (`SRV`)
  - `NaptrRecordData(ushort Order, ushort Preference, byte[] Flags, byte[] Services, byte[] Regexp, string Replacement)` (`NAPTR`)
  - `RrsigRecordData(byte[] Header18, string Signer, byte[] Signature)` (`RRSIG`)
  - `NsecRecordData(string NextDomain, byte[] TypeBitMaps)` (`NSEC`)
  - `SvcbRecordData(ushort Priority, string Target, byte[] SvcParams)` (`SVCB`/`HTTPS`)
  - `SoaRecordData(string MName, string RName, uint Serial, uint Refresh, uint Retry, uint Expire, uint Minimum)` (`SOA`)
  - `DsRecordData(ushort KeyTag, byte Algorithm, byte DigestType, byte[] Digest)` (`DS`/`CDS`/`DLV`)
  - `DnskeyRecordData(ushort Flags, byte Protocol, byte Algorithm, byte[] PublicKey, ushort ComputedKeyTag)` (`DNSKEY`/`CDNSKEY`)
  - `Nsec3RecordData(byte HashAlgorithm, byte Flags, ushort Iterations, byte[] Salt, byte[] NextHashedOwnerName, byte[] TypeBitMaps)` (`NSEC3`)

---

## 6. `InfinityOfficialNetwork.Utilities.DnsServer.Protocol`

### `internal static class DnsTypes` (`Protocol/DnsTypes.cs`)
- **Purpose**: Bidirectional DNS RR type mnemonic registry, class formatter, and extended RCODE formatter.
- **Contract**: Pure, read-only lookup maps requiring zero allocations on forward formatting.
- **Methods**:
  - `private static Dictionary<string, ushort> BuildReverseMap()`: Builds case-insensitive reverse mnemonic map (`A`→`1`, `NS`→`2`, ..., `HTTPS`→`65`, etc.) from `RecordTypeNames`.
  - `public static string FormatRecordType(ushort rrType)`: Maps RR type code to mnemonic or `"TYPE<N>"`.
  - `public static bool TryParseRecordType(string? value, out ushort rrType)`: Parses mnemonic strings (case-insensitive) or `"TYPE<N>"` presentation strings (`1..65535`); rejects `0` or out-of-range values.
  - `public static string FormatClass(ushort qclass)`: Formats `IN`, `CS`, `CH`, `HS`, `NONE`, `ANY`, or `"CLASS<N>"`.
  - `public static string FormatRCode(uint rcode)`: Formats RFC 1035/6891 extended RCodes (`NOERROR`, `FORMERR`, ..., `BADVERS`, etc.).

### `internal enum WireParseStatus` & `internal readonly record struct WireParseResult<T>` (`Protocol/DnsWireProtocol.cs`)
- **Purpose**: Structured non-throwing status and outcome wrapper returned by all packet parsing and domain encoding entry points in `DnsWireProtocol` (`Success`, `TruncatedHeader`, `InvalidHeaderFlags`, `TooManyRecords`, `InvalidSectionCount`, `TruncatedData`, `CompressionError`, `InvalidOpt`, `TrailingBytes`, `TransactionIdMismatch`, `QuestionMismatch`, `CorruptRData`, `InvalidDomainName`).

### `internal static partial class DnsWireProtocol` (`Protocol/DnsWireProtocol.cs`)
- **Purpose**: Strict RFC-compliant binary DNS wire serializer/deserializer without external libraries, emitting source-generated `[LoggerMessage]` diagnostic logs with `#if DEBUG` trace gating.
- **Contract**: Synchronous wire codec (zero `Span<T>` across `await`). Hot-path parsing and query encoding helpers return explicit non-throwing `WireParseResult<T>` failures on truncated headers, invalid query flags (`QR=1`, `TC=1`), forward compression pointers in queries, compression pointer loops/out-of-bounds jumps, misplaced/multiple `OPT` records, non-`.` OPT owners, mismatched upstream questions, or trailing query garbage. Enforces atomic RFC 2181 §9 RRSet inclusion in Answer, Authority, and Additional sections.
- **Public & Private Methods**:
  - `public static WireParseResult<IncomingDnsQuery> TryParseIncomingQuery(ReadOnlySpan<byte> packet, ILogger? logger = null)`: Validates incoming client requests without throwing, enforces `QDCOUNT=1` & `AN=NS=0` for `Opcode=0`, extracts client `AD`/`CD`/`RD` header bits, parses OPT EDNS0 options, checks packet boundaries, and emits `#if DEBUG`-gated trace parse logs.
  - `private static bool TrySkipRawResourceRecords(...)`: Bounds-checks and advances past non-question query sections while optionally banning misplaced OPT RRs.
  - `public static byte[] BuildSimpleErrorResponse(ReadOnlySpan<byte> rawRequest, byte rcode)`: Emits a minimal 12-byte error packet preserving TxId, Opcode, RD, and CD flags with `QR=1` and `RA=1`.
  - `public static WireResponsePacket BuildWireResponse(IncomingDnsQuery request, DnsMessage resolved, int maxBytes, int advertisedUdpPayloadSize, bool isTcp, int tcpKeepaliveSeconds, bool minimalResponses, bool enableIPv6 = true, bool dnssecEnabled = true, ILogger? logger = null)`: Reserves EDNS0 OPT budget, filters records via `ShouldIncludeRecordForClient`, writes `Answers`, `Authorities`, and `Additionals` grouped atomically per `(NormalizedName, Type, RawClass)` RRSet using `WriterCheckpoint` rollback on overflow (setting `TC=1` for Answer/Authority truncation), and stamps header flags including `AD` (`0x0020`) only when `dnssecEnabled && resolved.IsAuthenticData && !isBadVers && (clientDnssecOk || request.AuthenticData)` per RFC 6840 §5.7–5.8.
  - `private static bool ShouldIncludeRecordForClient(DnsResourceRecord rr, ushort clientQType, bool clientDnssecOk, bool enableIPv6, bool dnssecEnabled)`: Strips `AAAA` (`28`) when `!enableIPv6`, strips all DNSSEC RRs (`43, 46, 47, 48, 50, 51, 59, 60`) when `!dnssecEnabled`, and strips unrequested proof/key RRs (`RRSIG`, `NSEC`, `NSEC3`) when `DO=0`.
  - `public static WireParseResult<byte[]> TryBuildTcpDnsQuery(ushort txId, DnsQuerySpec spec, bool recursionDesired, bool includeEdns, bool dnssecOk, bool checkingDisabled = false)`: Encodes an upstream DNS TCP wire query without throwing on invalid labels.
  - `public static WireParseResult<byte[]> TryBuildUdpDnsQuery(ushort transactionId, DnsQuerySpec spec, bool recursionDesired, bool includeEdns, bool dnssecOk, bool checkingDisabled = false, ushort udpPayloadSize = 1232)`: Encodes an uncompressed upstream UDP DNS query datagram omitting RFC 7828 TCP keepalive option 11 (forbidden on UDP per RFC 7828 §3.2).
  - `public static WireParseResult<byte[]> TryEncodeDomainName(string domainName)`: Encodes normalized labels into RFC 1035 wire octets ending in `0x00` without throwing.
  - `public static WireParseResult<DnsMessage> TryParseDnsResponse(ReadOnlySpan<byte> packet, ushort expectedTxId, DnsQuerySpec expectedQuestion, ILogger? logger = null)`: Non-throwingly validates `QR=1`, matching TxId, echoed Question equivalence (`NormalizeFqdn`, `QType`, `QClass`), reads Answer/Authority/Additional RRs, extracts single root-owned OPT info, and computes 12-bit extended RCODE.
  - `private static bool TryReadResourceRecords(...)`: Decodes RRs sequentially without throwing and emits trace parse entries gated by `#if DEBUG`.
  - `private static bool TryParseOptRecord(...)`: Extracts EDNS version, extended RCODE, `DO` bit, and RFC 7828 `edns-tcp-keepalive` TLV (`code=11`, strict length validation `0` or `2`).
  - `private static bool TryReadDnsName(...)`: Decodes label sequences and compression pointers (`0xC0`), enforcing max 128 jumps, max 255 wire length, zero forward-pointer exploits, and RFC 1035 label escaping (`b <= 0x20` escaped as `\DDD`).
  - `private static bool TryParseRData(...)`: Parses known RDATA structures (`A`, `AAAA`, `NS`, `CNAME`, `PTR`, `DNAME`, `SOA`, `MX`, `TXT`, `SRV`, `CAA`, `DS`/`CDS`/`DLV` into `DsRecordData`, `DNSKEY`/`CDNSKEY` into `DnskeyRecordData` with computed KeyTag, `RRSIG` into `RrsigRecordData`, `NSEC` into `NsecRecordData`, `NSEC3` into `Nsec3RecordData`, `SVCB`, `HTTPS`, etc.) cleanly with typed `DnsRDataDetails` records for lossless compression re-encoding and DNSSEC verification.
  - `private static string DecodeTypeBitMaps(ReadOnlySpan<byte> span)`: Decodes RFC 4034 §4.1.2 / 5155 window bitmaps into mnemonic names.
  - `private static string ReadCharacterString(ReadOnlySpan<byte> packet, ref int pos, int end)` & `ReadRawCharString(...)`: Parses single length-prefixed `<character-string>`.
  - `private static string EscapeDnsLabel(ReadOnlySpan<byte> labelBytes)`: Lowercases ASCII A-Z and escapes `.`, `\`, and bytes `<= 0x20` or `>= 0x7F` as `\DDD` (preserving space `\032`).
  - `private static string FormatAsciiOrHex(ReadOnlySpan<byte> data)` & `ToBase32Hex(ReadOnlySpan<byte> data)`: Formats printable vs binary fields cleanly.
  - **Source-Generated `[LoggerMessage]` Helpers (`private static partial`)**:
    - `Log_ParsedIncomingQueryTrace` (`#if DEBUG`), `Log_ParsedResourceRecordTrace` (`#if DEBUG`), `Log_TruncatedSectionBeforeRrSet`, `Log_OmittedAdditionalRrSet`, `Log_UpstreamRrMsbTtlClamped`, `Log_UpstreamNonStandardCookieLength`.
  - **Nested Type `private sealed class DnsPacketWriter`**:
    - `public readonly record struct WriterCheckpoint(long StreamPos, int CompressionKeyCount)`: Snapshot enabling atomic RRSet rollback.
    - `CreateCheckpoint()`, `RollbackTo(WriterCheckpoint)`, `WriteZeros(int)`, `WriteByte(byte)`, `WriteUInt16(ushort)`, `WriteUInt32(uint)`, `WriteBytes(ReadOnlySpan<byte>)`, `WriteDomainNameCompressed(string)`, `WriteDomainNameUncompressed(string)`, `private void WriteDomainNameInternal(string domainName, bool allowCompression)` (tracks compression pointers below `16384` using `DnsNameUtil.BuildCanonicalSuffixKey`), `public bool TryWriteResourceRecord(DnsResourceRecord rr, int maxLength)` (checkpoints and re-encodes structured RDATA with wire compression), `private void WriteCharString(byte[])`, `public byte[] ToPacketWithHeader(...)`.

---

## 7. `InfinityOfficialNetwork.Utilities.DnsServer.Caching`

- `internal enum CredibilityRank` (`Caching/CredibilityRank.cs`): RFC 2181 §5.4.1 trust hierarchy (`AdditionalGlue=1`, `AuthorityGlue=2`, `AnswerDelegated=3`, `Authoritative=4`).
- `internal enum CachedResultKind` (`Caching/CachedResultKind.cs`): Cache outcome enum (`Positive`, `NxDomain`, `NoData`).
- `internal sealed record CachedRecordResult` (`Caching/CachedRecordResult.cs`): `(CachedResultKind Kind, bool IsCnameAlias, IReadOnlyList<DnsResourceRecord> Records, IReadOnlyList<DnsResourceRecord> AuthorityRecords, DnssecStatus DnssecStatus = DnssecStatus.Indeterminate)`.
- `internal sealed record NsTarget` (`Caching/NsTarget.cs`): `(string HostName, uint Ttl, IReadOnlyList<IPAddress> GlueAddresses)`.
- `internal sealed record PriorityDomainRefreshTarget` (`Caching/PriorityDomainRefreshTarget.cs`): `(string Domain, ushort QType, ushort QClass, bool DnssecOk, long ExpiresAtTicks, long RemainingMs, long EffectiveTtlMs)`.
- `internal sealed record DomainScrapeTarget` (`Caching/DomainScrapeTarget.cs`): `(string Domain, ushort QClass, bool DnssecOk)`. Represents a normalized domain queued by `IDnsRecordCache` for asynchronous non-recursive all-RR-type background scraping by `DnsCacheScrubberService`.
- `internal sealed record DnsRecordCacheStats` (`Caching/DnsRecordCacheStats.cs`): `(int RecordEntries, int NxDomainEntries, int DelegationEntries, int ActiveCachedDomains = 0, int ActiveCacheEntries = 0, int PriorityDomainCount = 0, long TotalTrackedDomainRequests = 0)`.
- `internal interface IDnsRecordCache` (`Caching/IDnsRecordCache.cs`): Contract for `TryGetEntry`, `TryGetNxDomain`, `StorePositive`, `StoreNegative`, `TryGetDelegation`, `StoreDelegation`, `RemoveDelegation`, `RecordDomainRequest`, `PromoteToPriorityDomainList`, `PriorityDomainsVersion`, `EnqueueDomainScrape`, `GetNamespaceRecords`, `ScrubExpiredEntries`, `GetPriorityRefreshTargets`, `MarkPriorityRefreshAttempt`, `GetPriorityDomainsSnapshot`, `ReadAllScrapeTargetsAsync`, and `GetStats`.
- `internal sealed partial class DnsRecordCache : IDnsRecordCache` (`Caching/DnsRecordCache.cs`):
  - **Purpose**: High-scale thread-safe concurrent cache enforcing TTL countdown, global minimum `MinRecordTtlSeconds` (`300`s) floor safely clamped against per-store max TTL ceilings, RFC 2181 credibility protection, RFC 2308 negative SOA caching, fallback negative TTL for SOA-less responses, DNSSEC `DO` & trust isolation (never caching `Bogus`), $O(1)$ per-domain key indexing via `_domainCacheIndex` (`DomainKeyBucket`) eliminating full `_records` scans on `GetNamespaceRecords`, `StoreNegative` NXDOMAIN purges, `SeedObservedQueriesFromCache`, and `GetPriorityRefreshTargets`, core-type priority NODATA filtering (`IsCorePriorityObservedType`) preventing exotic background scrapes from saturating observed-query refresh backlogs, durable observed-query tracking (`MaxObservedQueryTypesPerDomain` / `MaxObservedQueryTypesForPriorityDomain`), configurable priority scrape channel (`ScrapeQueueCapacity` default `250000`), `PriorityDomainsVersion` dirty counter, deterministic early-only refresh jitter (`PriorityRefreshJitterMaxPercent`), monotonic round-robin `_priorityRefreshCursor` fairness across the full priority list (scanning expiring cached entries first before cursor-bounded missing fills), exponential `ConsecutiveMisses` failure backoff in `MarkPriorityRefreshAttempt(..., bool succeeded = true)`, bounded cache capacity enforcement with expired-first + priority-preserving LRU eviction (`LruEvictionBatchSize`), atomic scrubber sweeps, and source-generated `[LoggerMessage]` logging.
  - **Methods & Nested Types**:
    - `public DnsRecordCache(IOptions<DnsServerOptions> options, ILogger<DnsRecordCache> logger)`: Validates dependencies and initializes bounded (`ScrapeQueueCapacity > 0`) or unbounded (`<= 0`) scrape channel and descending LRU sort comparer.
    - `public bool TryGetEntry(...)`, `public bool TryGetNxDomain(...)`, `public void StorePositive(...)`, `public void StoreNegative(...)`, `public bool TryGetDelegation(...)`, `public void StoreDelegation(...)`, `public bool RemoveDelegation(string zoneCut)`, `public void RecordDomainRequest(...)`, `public bool PromoteToPriorityDomainList(...)`, `public bool EnqueueDomainScrape(...)`, `public IAsyncEnumerable<DomainScrapeTarget> ReadAllScrapeTargetsAsync(...)`, `public List<DnsResourceRecord> GetNamespaceRecords(...)`, `public int ScrubExpiredEntries()`, `public IReadOnlyList<PriorityDomainRefreshTarget> GetPriorityRefreshTargets()`, `public void MarkPriorityRefreshAttempt(PriorityDomainRefreshTarget target, long nowTicks, bool succeeded = true)`, `public IReadOnlyList<string> GetPriorityDomainsSnapshot()`, `public DnsRecordCacheStats GetStats()`, `private void SetRecord(...)`, `private bool TryRemoveRecord(...)`, `private CacheKey[] SnapshotKeysForDomain(...)`, `private static bool IsCorePriorityObservedType(ushort qtype)`, `private static long ComputePriorityRefreshRemainingThresholdMs(...)`, `private static uint ComputeDeterministicJitterHash(...)`.
    - **Source-Generated `[LoggerMessage]` Helpers (`private partial`)**:
      - `Log_CacheNxDomainHit`, `Log_RemovedExpiredNxDomainOnRead`, `Log_CacheRecordHit`, `Log_RemovedExpiredRecordOnRead`, `Log_CacheCnameAliasHit`, `Log_RemovedExpiredCnameOnRead`, `Log_RefusedCachingBogusPositive`, `Log_SkippedZeroTtlPositive`, `Log_RefusedLowCredibilityOverwrite`, `Log_CachedPositive`, `Log_RefusedCachingBogusNegative`, `Log_SkippedNegativeMissingSoa`, `Log_SkippedNegativeZeroTtl`, `Log_CachedNxDomain`, `Log_CachedNoData`, `Log_RemovedExpiredDelegationOnRead`, `Log_CachedDelegation`, `Log_DomainRequestIncremented`, `Log_PromotedPriorityDomain`, `Log_PromotedPriorityDomainFromFile`, `Log_EnqueuedDomainScrape`, `Log_ScrapeQueueFullDropped`, `Log_EvictedCacheOverflowBatch`, `Log_EvictedDelegationBatch`.
    - Private nested classes/records: `CacheKey`, `DomainKey`, `ObservedQueryKey`, `RefreshCooldownState`, `DomainKeyBucket`, `CachedRecordEntry`, `CachedDelegationEntry`.

---

## 8. `InfinityOfficialNetwork.Utilities.DnsServer.Dnssec`

### `internal enum DnssecStatus` (`Dnssec/DnssecStatus.cs`)
- **Purpose**: RFC 4033 §5 DNSSEC validation status classifying resolved messages and cached entries.
- **Members**: `Indeterminate` (`0`), `Insecure` (`1`), `Secure` (`2`), `Bogus` (`3`).

### `internal static class DnssecTrustAnchors` (`Dnssec/DnssecTrustAnchors.cs`)
- **Purpose**: Anchors top-down DNSSEC verification at the DNS root (`"."`) without OS certificate installation.
- **Properties**: `public static IReadOnlyList<DsRecordData> RootDsAnchors` containing IANA KSK-2017 (`KeyTag=20326`, Alg `8`, SHA-256) and KSK-2024 (`KeyTag=38696`, Alg `8`, SHA-256).

### `internal static class DnssecCanonicalizer` (`Dnssec/DnssecCanonicalizer.cs`)
- **Purpose**: Produces canonical uncompressed lowercase DNS wire octets, wildcard owner synthesis, sorted RRSet TBS data, NSEC/NSEC3 order/hash calculations, and RFC 1982 validity checks.
- **Methods & Nested Types**:
  - `public static byte[] EncodeCanonicalDomainName(string domainName)`: Uncompressed lowercase RFC 4034 §6.2 wire encoding ending in `0x00`.
  - `public static bool TryBuildSignedOwnerWire(string ownerName, byte sigLabels, out byte[] canonicalOwnerWire)`: Handles exact matches and RFC 4034 §3.1.3 `*` wildcard synthesis when `sigLabels < labels.Length`.
  - `public static byte[] BuildCanonicalRData(DnsResourceRecord rr)`: Re-encodes RFC 4034 §6.2 compressible/name-bearing structured RDATA in canonical lowercase uncompressed wire format.
  - `public static bool TryBuildSignedData(IReadOnlyList<DnsResourceRecord> rrset, RrsigRecordData rrsig, out byte[] signedData)`: Sorts and deduplicates canonical RDATA lexicographically and prepends `RRSIG` fixed header + canonical `Signer` + RRSet entries with `OriginalTtl`.
  - `public static bool IsWithinValidityWindow(RrsigRecordData rrsig, long utcNowSeconds, int clockSkewSeconds)`: RFC 1982 serial comparison across `[Inception - skew, Expiration + skew]`.
  - `public static int CompareCanonicalDnsNames(string domainA, string domainB)`: RFC 4034 §6.1 rightmost-label-first lowercase canonical name comparator.
  - `public static bool NsecCoversName(string owner, string nextDomain, string targetName)`: Circular linear/wrap-around `NSEC` interval coverage check.
  - `public static bool TypeBitmapContains(ReadOnlySpan<byte> typeBitMaps, ushort rrType)`: RFC 4034/5155 bitmap window lookup.
  - `public static List<ushort> DecodeTypeBitmap(ReadOnlySpan<byte> typeBitMaps)`: Decodes all present DNS RR types from RFC 4034 window block bitmaps, skipping meta/pseudo types `0`, `OPT=41`, `RRSIG=46`, `NSEC=47`, `NSEC3=50`, and pseudo-types >= 249.
  - `public static byte[] ComputeNsec3Sha1Hash(string domainName, ReadOnlySpan<byte> salt, ushort iterations)`: Iterated SHA-1 `NSEC3` hash calculation (RFC 5155 §5).
  - `public static bool TryDecodeBase32Hex(string base32Hex, out byte[] bytes)` & `public static string ToBase32Hex(ReadOnlySpan<byte> data)`: RFC 4648 Base32Hex codecs.
  - `public static bool Nsec3CoversHash(ReadOnlySpan<byte> ownerHash, ReadOnlySpan<byte> nextHash, ReadOnlySpan<byte> targetHash)`: Circular 20-byte hash span check.
  - `private sealed class CanonicalByteComparer : IComparer<byte[]>` (`Instance`, `Compare`).

### `internal static class Ed25519Verifier` (`Dnssec/Ed25519Verifier.cs`)
- **Purpose**: Pure first-party BCL RFC 8032 §5.1.7 Ed25519 verifier using `SHA512` and `BigInteger` twisted Edwards Curve25519 arithmetic to support DNSSEC Algorithm `15` (`ED25519`, RFC 8080) on .NET 10 without external packages or certificate stores.
- **Methods & Nested Types**:
  - `public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)`: Validates point decompression (`A`, `R`), canonical `0 <= S < L`, computes `k = SHA512(R || A || M) mod L`, and checks cofactor-cleared `[8]([S]B - R - [k]A) == Identity` (`Z != 0`, `X == 0`, `Y == Z (mod p)`).
  - `private static ExtPoint BuildBasePoint()`, `TryDecompressPoint(...)`, `NegatePoint(...)`, `AddPoints(...)`, `DoublePoint(...)`, `ScalarMultiply(...)`, `Mod(...)`, `ModInverse(...)`.
  - `private readonly record struct ExtPoint(BigInteger X, BigInteger Y, BigInteger Z, BigInteger T)`.

### `internal static class DnssecCryptoVerifier` (`Dnssec/DnssecCryptoVerifier.cs`)
- **Purpose**: Performs RFC 4034 cryptographic verification using first-party `System.Security.Cryptography` (`RSA`, `ECDsa`, `SHA1`, `SHA256`, `SHA384`) + `Ed25519Verifier`.
- **Methods**:
  - `public static bool IsSupportedSigningAlgorithm(byte algorithm)`: Supports algorithms `5`, `7`, `8`, `10` (`RSA`), `13`, `14` (`ECDSA P-256/P-384`), and `15` (`Ed25519`). Note: rare Algorithm `16` (`Ed448`) is handled via RFC 6840 §5.11 graceful unsupported-algorithm `Insecure` fallback.
  - `public static bool IsSupportedDigestType(byte digestType)`: Supports `1` (SHA-1), `2` (SHA-256), `4` (SHA-384).
  - `public static ushort ComputeKeyTag(ReadOnlySpan<byte> dnskeyRdata)`: RFC 4034 Appendix B key tag calculation.
  - `public static bool VerifyDsMatchesDnskey(string zoneName, DnskeyRecordData dnskey, ReadOnlySpan<byte> rawDnskeyRdata, DsRecordData ds)`: Constant-time digest comparison (`CryptographicOperations.FixedTimeEquals`) over `canonicalOwner || DNSKEY_RDATA`.
  - `public static bool VerifyRrsigSignature(DnskeyRecordData dnskey, byte algorithm, ReadOnlySpan<byte> signedData, ReadOnlySpan<byte> signature)`: Verifies Zone Key (`0x0100`), non-Revoked (`0x0080`), `Protocol == 3`, and delegates to `VerifyRsa`, `VerifyEcdsa`, or `Ed25519Verifier.Verify`.
  - `private static bool VerifyRsa(...)`: Decodes RFC 3110 1-byte/3-byte exponent length + modulus into `RSAParameters` (`RSASignaturePadding.Pkcs1`).
  - `private static bool VerifyEcdsa(...)`: Decodes raw RFC 6605 `X || Y` into `ECParameters` (`DSASignatureFormat.IeeeP1363FixedFieldConcatenation`).

### `internal delegate Task<DnsMessage> DnssecRecordFetchAsync(...)` & `internal interface IDnssecValidator` (`Dnssec/IDnssecValidator.cs`)
- **Purpose**: Abstraction decoupling cryptographic validation (`ValidateMessageAsync`, `ScrubExpiredZoneTrustStates`) from TCP-only chain record fetching (`DS`/`DNSKEY`).

### `internal sealed partial class DnssecValidator : IDnssecValidator` (`Protocol/Dnssec/DnssecValidator.cs`, `.Logs.cs`, `.Chain.cs`, `.Negative.cs`)
- **Purpose**: Full top-down validator anchoring at IANA root KSKs, SingleFlight-caching per-zone key trust states, validating `RRSIG`s, wildcard expansions (`NSEC` & `NSEC3` Opt-Out), inline CNAME+NXDOMAIN chains, `NSEC` denial intervals (including wildcard `NODATA`), `NSEC3` hashed chains (strict RFC 5155 §7.2.2 closest-encloser/wildcard proofs, Opt-Out, and RFC 9276 iteration cap `<= 150`), deadlock-free `DS` denial checks, and intra-zone `CNAME`/`DNAME` alias trust transitions, using source-generated `[LoggerMessage]` diagnostics. Decoupled from `Configuration` via `DnssecValidationOptions` (carrying `MinRecordTtlSeconds`, `MaxPositiveTtlSeconds`, `MaxNegativeTtlSeconds`).
- **Methods & Nested Types**:
  - `public DnssecValidator(DnssecValidationOptions options, ILogger<DnssecValidator> logger)`
  - `public int ScrubExpiredZoneTrustStates()`: Atomically compare-and-removes expired `_zoneTrustCache` entries.
  - `public async Task<DnssecStatus> ValidateMessageAsync(...)`: Validates `spec` & `message` preconditions, returns `Indeterminate` immediately when `!_options.Dnssec.Enabled` or for meta/direct `QType == 46` (`RRSIG`) queries, routes positive RRSets (matching exact `RawClass` `RRSIG`s, plus wildcard non-existence proofs via `VerifyWildcardNonExistenceProofAsync` and inline `RCODE=3` CNAME+NXDOMAIN proofs via `ResolveTerminalAliasTarget`) and pure negative responses (`ValidateNegativeResponseAsync`), strictly requiring every RRSet in `Answers` to be `Secure` before promoting response status to `Secure`.
  - `private async Task<DnssecStatus> VerifyWildcardNonExistenceProofAsync(...)`: Validates RFC 4035 §5.3.4 / RFC 5155 §7.2.6 `NSEC` and `NSEC3` wildcard proofs when `RRSIG.Labels < ownerLabels` under verified signer zone apex equality (`ZoneName == signerZone`), returning `DnssecStatus.Insecure` if a covering `nextCloser` NSEC3 has Opt-Out (`0x01`) set.
  - `private static string ResolveTerminalAliasTarget(string startQName, IReadOnlyList<DnsResourceRecord> answers)`
  - `private async Task<DnssecStatus> ValidateNegativeResponseAsync(...)`: Establishes chain trust for the candidate zone (bypassing SOA fallback when `spec.QType == 43` `DS` misses `parent` SOA) and delegates to `ValidateNegativeProofWithZoneTrust`.
  - `private DnssecStatus ValidateNegativeProofWithZoneTrust(...)`: Directly verifies `RawClass`-matched Authority `SOA` + `NSEC`/`NSEC3` signatures and coverage against an already-validated `ZoneTrustEntry` without re-entering chain lookup (eliminating `DS` self-deadlock).
  - `private async Task<(DnssecStatus Status, bool ValidatedWithSupportedAlg, string? VerifiedSignerZone, RrsigRecordData? VerifiedSig)> VerifyRrSetWithSigsAsync(...)`: Checks ancestor signer rule (RFC 4035 §5.3.1), enforces exact signer zone apex matching (`ZoneName == signerZone`), tracks `sawBogusSignerChain`, and strictly returns `DnssecStatus.Bogus` when signer chains fail trust rather than falsely downgrading to RFC 6840 §5.11 `Insecure`.
  - `private async Task<ZoneTrustEntry> EstablishChainTrustForNameAsync(...)` & `EstablishChainTrustForZoneCutAsync(...)`: Walks `"." -> TLD -> zone -> child` top-down, requiring exact `ZoneName` match for cached `Secure` zone-cut hits.
  - `private Task<ZoneTrustEntry> GetOrValidateRootTrustAsync(...)` & `ComputeAndCacheRootTrustAsync(...)`: Bootstraps root `DNSKEY` against `DnssecTrustAnchors.RootDsAnchors` under SingleFlight using an isolated `15s` fetch timeout and non-throwing `AwaitZoneTrustWithCancellationAsync` so canceled or `SERVFAIL` root fetches return uncached `Indeterminate` rather than falsely caching `Bogus`.
  - `private Task<ZoneTrustEntry> ValidateChildStepAsync(...)` & `ComputeAndCacheChildStepAsync(...)`: Verifies `DS -> DNSKEY` positive transitions, signed `DS` non-existence (`Insecure` unsigned delegation cut vs intra-zone node via `ValidateNegativeProofWithZoneTrust` + `IsUnsignedDelegationProof`), guarding against Opt-Out false delegation matching when `isNxDomain == true` under an isolated `15s` fetch timeout, returning uncached `Indeterminate` on cancellation or `SERVFAIL`.
  - `private bool TryVerifyIntraZoneAliasOnDsResponse(...)`: Validates `CNAME`/`DNAME` + `RRSIG` returned when querying `DS` at an intra-zone alias node using `parentTrust`.
  - `private bool VerifyRrSetWithTrustedKeys(...)` & `VerifySingleRrsig(...)`
  - `private static bool VerifyNsecDenialProof(...)`: Verifies RFC 4035 §5.4 `NXDOMAIN` (`qname` + wildcard coverage) and `NODATA` (exact owner bitmap exclusion or RFC 4592 wildcard match with missing QTYPE bitmap + `qname` coverage).
  - `private static bool TryVerifyNsec3DenialProof(...)`: Strict RFC 5155 §7.2.2–7.2.5 `NSEC3` closest-encloser + `nextCloser` + `*.closestEncloser` wildcard coverage (`NXDOMAIN`) and `NODATA` / `DS` unsigned Opt-Out verification (`MaxNsec3Iterations = 150`).
  - `private static List<List<(byte[] OwnerHash, Nsec3RecordData Data)>> ParseConsistentNsec3Groups(string zoneApex, IReadOnlyList<DnsResourceRecord> nsec3Records)`: Groups parent-zone-scoped, base32hex-decoded NSEC3 records by identical hash parameters (`HashAlgorithm`, `Iterations`, `Salt`).
  - `private static bool IsUnsignedDelegationProof(string childName, string parentZoneApex, IReadOnlyList<DnsResourceRecord> authorities, bool isNxDomain)`: Distinguishes true unsigned delegations (`RCODE=0`) from intra-zone non-existent nodes (`RCODE=3`, which must retain parent trust).
  - `private static string? FindClosestNsecEncloser(...)`, `TryFindNsec3ClosestEncloser(...)`, `BuildTopDownHierarchy(...)`, `ExtractSoaOrDefaultTtl(...)`, and `private uint ClampTrustTtlSeconds(uint ttlSeconds)` (floors zone trust TTLs at `_options.Cache.MinRecordTtlSeconds`, clamped by `86_400`s).
  - **Source-Generated `[LoggerMessage]` Helpers (`private partial`)**:
    - `LogMissingRrsig`, `LogWildcardSignatureVerified`, `LogWildcardProofFailed`, `LogPositiveValidationCompleted`, `LogNegativeChainTrustFailed`, `LogNegativeSoaSigFailed`, `LogNegativeNoProofPresent`, `LogNsecSigFailed`, `LogNsecCoverageFailed`, `LogNsec3SigFailed`, `LogNsec3CoverageFailed`, `LogNonAncestorSigner`, `LogNoValidRrsig`, `LogRootBootstrapEmpty`, `LogRootAnchorMismatch`, `LogRootDnskeyRrsigFailed`, `LogRootTrustValidated`, `LogChildDsSigFailed`, `LogChildMissingDnskey`, `LogChildDsDigestMismatch`, `LogChildDnskeySigFailed`, `LogChildTrustVerified`, `LogUnsignedDelegationVerified`, `LogIntraZoneAliasVerified`, `LogChildDsDenialFailed`, `LogRrsigTimestampInvalid`.
  - Private records: `DnskeyWithRaw`, `ZoneTrustEntry`.

---

## 9. `InfinityOfficialNetwork.Utilities.DnsServer.Transport`

### `internal sealed record ConnectionSnapshot` (`Transport/ConnectionSnapshot.cs`)
- **Purpose**: Telemetry snapshot of an upstream `TcpServerWorker` (`ServerKey`, `RemoteEndPoint`, `IsUsable`, `ServerRequestedClose`, `IdleElapsed`, `IdleTimeout`, `TimeoutSource`, `QueriesCompleted`, `InFlightCount`, `SocketKeepAliveEnabled`, `KeepAliveProbesSent`, `KeepAliveProbesSucceeded`, `KeepAliveProbesFailed`, `LastKeepAliveUtc`).

### `internal enum TcpFrameReadStatus` & `internal readonly record struct TcpFrameReadResult` (`Transport/TcpStreamFraming.cs`)
- **Purpose**: Non-throwing async frame read outcome types (`Success`, `CleanEof`, `UnexpectedEof`, `Canceled`, `IoError`) carrying optional `SocketErrorCode` and error diagnostic without throwing exceptions across framing boundaries.

### `internal static class TcpStreamFraming` (`Transport/TcpStreamFraming.cs`)
- **Purpose**: Exact fixed-length async stream readers for 2-byte big-endian RFC 1035 §4.2.2 TCP DNS framing.
- **Methods**:
  - `public static async Task<TcpFrameReadResult> ReadExactOrCleanEofAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)`: Returns `CleanEof` on clean 0-byte EOF, or `UnexpectedEof` / `IoError` / `Canceled` without throwing.
  - `public static async Task<TcpFrameReadResult> ReadExactAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)`: Populates full `buffer.Length` bytes or returns `UnexpectedEof` / `IoError` / `Canceled` on premature EOF/faults.

### `internal enum TcpWorkerExchangeStatus` (`Protocol/Models/TcpWorkerExchangeStatus.cs`), `TcpWorkerExchangeResult` & `internal sealed class TcpQueryWorkItem` (`Transport/TcpQueryWorkItem.cs`)
- **Purpose**: Structured non-throwing upstream exchange statuses (`Success`, `ConnectRefused`, `ConnectTimedOut`, `ConnectFailed`, `ConnectionBroken`, `TimedOut`, `Canceled`, `ProtocolError`, `WorkerUnavailable`, `PoolDisposed`), clean peer-close attribution (`IsCleanPeerClose`), and per-query work item carrying payload factory (`Func<ushort, byte[]?>`), deadline ticks, caller cancellation vs timeout state (`MarkCallerCancelled`, `MarkTimedOut`), reused-socket flag, socket age, and captured `DnsLogScope` across `Channel<T>` boundaries.

### `internal readonly record struct KeepAliveSummary` & `internal interface IDnsTcpConnectionPool : IAsyncDisposable` (`Transport/IDnsTcpConnectionPool.cs`)
- **Purpose**: Abstraction managing strictly one persistent cached TCP socket and `TcpServerWorker` per upstream endpoint (`QueryEndPointAsync`, `GetSnapshots()`, `GetKeepAliveSummary()`), aggregating OS TCP keep-alive worker counts and cumulative probe metrics (`Sent`, `Succeeded`, `Failed`) across active and retired workers.

### `internal sealed class DnsTcpConnectionPool : IDnsTcpConnectionPool` (`Transport/DnsTcpConnectionPool.cs`)
- **Purpose**: Manages strictly one cached TCP socket and one `TcpServerWorker` per upstream `IPEndPoint` via injected `INetworkTransportFactory`, with EDNS0 fallback, per-attempt `AcquireUpstreamRequestPermitAsync` throttling, single shared-budget non-throwing reconnect retry, endpoint-level DSO-unsupported caching (`Upstream.KeepAlive.DsoUnsupportedCacheTtl`), retired worker keep-alive counter aggregation, coordination with `UpstreamServerHealthManager` (ignoring `IsCleanPeerClose` EOF drops when accounting TCP faults), `LiveClient` worker queue priority propagation, and source-generated `[LoggerMessage]` logging.

### `internal sealed partial class TcpServerWorker` (`Transport/TcpServerWorker.cs`)
- **Purpose**: Dedicated priority-preempting dual-queue (`_liveQueue` / `_bgQueue`) worker triggered via bounded-1 `_wakeupChannel` under `_lifecycleLock`, owning a persistent upstream TCP `Socket`/`NetworkStream`, OS TCP keep-alive socket tuning, RFC 8490 DSO keep-alive probing (strictly gated on `CountActiveRealInFlight() > 1`, allowing `<= 1` or idle sockets to close naturally on remote close without triggering faults or dummy queries), adaptive per-endpoint idle/keep-alive cadence from `UpstreamServerHealthManager`, idle timeout clamping, 2-strike timeout reset, response frame demultiplexing, short-circuit bypass when `_healthManager.IsTcpDisabled`, clean exit on initial `OpenSocketAsync` failure (`attemptedConnect`), non-throwing `SocketAsyncEventArgs` connects & `Task.WhenAny` wait loops, non-throwing `TcpWorkerExchangeResult` completions (`IsCleanPeerClose`), and source-generated `[LoggerMessage]` logging (`#if DEBUG`-gated hex traces).
- **Public & Private Methods / Nested Types**:
  - `public TcpServerWorker(...)`, `public void EnsureStarted()`, `public bool TryEnqueue(TcpQueryWorkItem item)`, `public void UpdateServerIdleTimeout(TimeSpan timeout, string source)`, `public void NotifyServerRequestedClose()`, `public void BeginShutdown()`, `public ConnectionSnapshot GetSnapshot()`.
  - `private async Task RunWorkerAsync()`: Runs under `"ScopeType=Internal"`, `"InternalScope=TcpServerWorker"`, waits for predecessor close, short-circuits queued items if `_healthManager.IsTcpDisabled`, lazily opens raw `Socket` connections (`OpenSocketAsync` returning `TcpSocketOpenResult`), drains queued items using non-throwing `pendingReadTask` + `Task.WhenAny` + `TryDelayAsync` under captured client `RequestScope`, sweeps expired in-flight queries, resets sockets on 2 consecutive timeouts, evicts idle connections after adaptive local idle timeout, exits cleanly when `socket is null && _inFlight.IsEmpty && (connectionUsedYet || attemptedConnect)`, and runs DSO keep-alive probes only when `CountActiveRealInFlight() > 1`.
  - `private int CountActiveRealInFlight()`, `private long GetEffectiveIdleTimeoutMs(DsoSupportState dsoState)`, and `private (KeepAliveProbeMode Mode, long IntervalMs) GetKeepAliveProbeModeAndInterval(DsoSupportState dsoState)`: Reads `UpstreamServerHealthManager.GetAdaptiveTcpTimings(_endPoint)` and activates DSO keep-alive probing & full local idle retention only when more than 1 non-probe query is simultaneously in flight.
  - `private void SweepExpiredInFlightItems()`: Purges expired items with current socket age and increments `_consecutiveTimeouts` on genuine non-probe timeouts.
  - `private async Task<TcpSocketOpenResult> OpenSocketAsync(CancellationToken shutdownToken)`: Establishes raw `Socket` connections non-throwingly via `SocketAsyncEventArgs` (classifying `ConnectRefused`, `ConnectTimedOut`, `ConnectFailed`, `Canceled`) with `NoDelay` and OS TCP KeepAlive (`15s/5s/3`).
  - `private async Task<bool> DispatchQueryItemAsync(NetworkStream stream, TcpQueryWorkItem item, CancellationToken shutdownToken)`: Allocates unique TxId, writes 2-byte length-prefixed query frame, and updates reuse/keep-alive timestamps.
  - `private async Task<ProbeResult> SendKeepAliveProbeAsync(...)`, `SendDsoKeepAliveProbeAsync(...)`, `WaitForProbeCompletionAsync(...)`: Dispatches RFC 8490 DSO probes non-throwingly under `InternalScope=TcpKeepAliveProbe`.
  - `private async Task ReadResponseFramesLoopAsync(NetworkStream stream, CancellationTokenSource deadCts)`: Reads 2-byte framed upstream responses via `TcpStreamFraming` under `InternalScope=TcpServerWorker.Reader`, sets `isCleanPeerClose = true` on `CleanEof`, and accurately gates `RecordTcpTransportFault` on `hasRealInFlight` (`CountActiveRealInFlight() > 0`).
  - `private ushort AllocateTxId(TcpQueryWorkItem item)` & `private ushort AllocateKeepAliveTxId()`: Cryptographic TxId assignment avoiding in-flight collisions.
  - `private void FailAllInFlight(TcpWorkerExchangeStatus status, string message, SocketError? socketError = null, bool isCleanPeerClose = false)`: Completes pending non-cancelled items on socket failure or clean remote close with socket age diagnostics.
  - `private static async Task CleanupSocketAsync(Socket? socket, NetworkStream? stream, CancellationTokenSource? readerCts, Task? readerTask)`: Safely cancels reader, closes stream/socket, and awaits reader teardown.
  - **Source-Generated `[LoggerMessage]` Helpers (`private partial`)**:
    - `Log_WritingFrameTrace` (`#if DEBUG`), `Log_ReceivedFrameTrace` (`#if DEBUG`), `Log_WaitingForPredecessor`, `Log_SkippingCanceledQuery`, `Log_ExpiredQueuedQuery`, `Log_OpenSocketFailed`, `Log_ResettingSuspectConnection`, `Log_ExitingNoSocket`, `Log_ExitingIdle`, `Log_KeepAliveDetectedBrokenSocket`, `Log_SweptExpiredInFlight`, `Log_OpeningSocket`, `Log_KeepAliveOptionsUnsupported`, `Log_ConnectedSocket`, `Log_WriteFrameFailed`, `Log_SendingDsoProbe`, `Log_DsoProbeConfirmed`, `Log_DsoProbeRejected`, `Log_DsoProbeTimedOut`, `Log_DsoProbeClosedSocket`, `Log_DsoProbeFailed`, `Log_UpstreamEof`, `Log_UpstreamInvalidFrameLength`, `Log_IgnoredServerRequest`, `Log_DroppedUnsolicitedFrame`, `Log_IdleSocketResetByPeer`, `Log_ReaderLoopFailedWhileInFlight`, `Log_PredecessorWaitException`.
  - Nested types: `private readonly record struct TcpSocketOpenResult(...)`, `private readonly record struct ProbeResult(...)`, `private enum DsoSupportState`, `private enum KeepAliveProbeMode`.

---

## 10. `InfinityOfficialNetwork.Utilities.DnsServer.Resolution`

### `internal sealed record MatchedRoutingRule` (`Resolution/MatchedRoutingRule.cs`)
- **Purpose**: Immutable target descriptor returned by `DnsRoutingMatcher.TryMatch` carrying the matched zone, ordered list of dedicated upstream TCP endpoints (`IPEndPoint`), rule-level DNSSEC bypass flag (`BypassDnssecValidation`), and recursion desired flag (`RecursionDesired`).

### `internal sealed class DnsRoutingMatcher` (`Resolution/DnsRoutingMatcher.cs`)
- **Purpose**: High-speed longest-match conditional router supporting forward domain names/subdomains (e.g. `infinityofficial.net`), reverse `.in-addr.arpa`/`.ip6.arpa` domains, and IPv4/IPv6 CIDR network prefixes (e.g. `10.0.0.0/24`).
- **Contract**: Zero allocations on queries when no rules match. When query is under `.in-addr.arpa` or `.ip6.arpa`, parses back to `IPAddress` and matches longest CIDR network prefix.
- **Methods**:
  - `public DnsRoutingMatcher(IOptions<DnsServerOptions> options)`: Compiles forward suffix rules and CIDR prefix ranges at startup.
  - `public bool TryMatch(string qname, out MatchedRoutingRule? matchedRule)`: Evaluates candidate query name against compiled forward and reverse CIDR routing rules.
  - `public static bool TryParseIpCidr(string raw, out IPAddress? network, out int prefixLength, out byte[]? networkBytes, out int totalBits)`: Parses CIDR network literals (`"10.0.0.0/24"`, `"10.0.0.2"`, `"fd00::/8"`).
  - `public static bool TryParseReverseArpaToIp(string qname, out IPAddress? ip)`: Reverse-decodes `.in-addr.arpa` (octet-reversed IPv4) and `.ip6.arpa` (nibble-reversed IPv6) domain names into `IPAddress`.

### `internal static class DnsNameUtil` (`Resolution/DnsNameUtil.cs`)
- **Purpose**: Domain name canonicalization, zone bailiwick comparison, non-throwing RFC 1035 wire label parsing/escaping, and RFC 6672 DNAME prefix rewriting.
- **Methods**:
  - `public static string NormalizeFqdn(string domainName)`: Trims, normalizes root, converts Unicode via `IdnMapping`, lowercases, and canonicalizes backslash/decimal escapes via `TryParseWireLabels` + `BuildCanonicalSuffixKey`.
  - `public static bool IsSubdomainOrEqual(string child, string parent)` & `IsStrictSubdomain(...)`: Checks label-boundary hierarchy respecting escaped dots.
  - `public static string? GetParentDomain(string domain)`: Returns parent cut or `null` for root.
  - `public static bool TrySubstituteDname(string qname, string dnameOwner, string dnameTarget, out string substituted, out string? error)`: Non-throwingly synthesizes RFC 6672 DNAME target strings within wire length bounds.
  - `public static bool TryParseWireLabels(string? domainName, out byte[][] labels, out string? error)`: Non-throwingly unescapes `\DDD` and `\X` labels, converts IDN, and validates `<= 63B` label & `<= 255B` wire bounds.
  - `public static string BuildCanonicalSuffixKey(byte[][] labels, int startIndex)`: Formats lowercased escaped label suffix keys (`\032` for space).
  - `private static bool TryGetAsciiIdn(string value, out string ascii)`, `IsEscapedAt(string s, int index)`, `FindFirstUnescapedDot(string s)`, `IsAsciiDigit(char c)`.

### `internal static class RootHints` (`Resolution/RootHints.cs`)
- **Purpose**: Provides hardcoded IANA root server hints (`a.root-servers.net` through `m.root-servers.net`, IPv4 + IPv6) so zero external/system DNS calls are needed to bootstrap iterative resolution.
- **Methods**:
  - `public static List<NsTarget> GetRootServers(bool enableIPv6 = true)`: Returns randomized copy of all 13 root `NsTarget` entries, filtering strictly to IPv4 glue addresses when `enableIPv6 == false`.
  - `private static NsTarget Create(string host, string ipv4, string ipv6)`: Helper constructing `NsTarget`.

### `internal static class DnsSpecialUseHandler` (`Resolution/DnsSpecialUseHandler.cs`)
- **Purpose**: Extracted non-throwing helper resolving RFC 6761 (`.localhost`, `.invalid`) and RFC 7686 (`.onion`) special-use domains locally and constructing synthetic `SOA` and `DnsMessage` objects without upstream queries.
- **Methods**: `TryResolveSpecialUseDomain(...)`, `BuildSyntheticSoa(...)`, `BuildSyntheticMessage(...)`.

### `internal enum TrafficAdmissionAction`, `TrafficAdmissionDecision` & `internal sealed partial class DnsTrafficAnomalyModeler` (`Resolution/DnsTrafficAnomalyModeler.cs`)
- **Purpose**: Lightweight bounded-memory statistical request anomaly modeler using decayed EWMA windows (`ClientTrafficState`, `ZoneTrafficState` with 64-entry FNV-1a distinct-subdomain ring, `DomainFailureState`) to detect and dampen malformed packet bursts (`DropMalformedFlood`), high-error client floods (`DampenReject`), random-subdomain water-torture zones (`WaterTortureZoneDampened` + `AllowNoPriorityPromotion`), and chronically failing domains (`DomainFailureCooldown`) with ~5% recovery sampling.
- **Methods & Source-Generated `[LoggerMessage]` Helpers**:
  - `EvaluateMalformedPacket(IPAddress clientAddress)`, `EvaluateQuery(IPAddress clientAddress, string qName, ushort qType, bool isCacheHit)`, `RecordOutcome(IPAddress clientAddress, string qName, uint rcode, bool wasCacheHit)`, `ScrubStaleEntries()`.
  - Logs: `Log_ClientMalformedMuted`, `Log_WaterTortureZoneDampened`.

### `internal sealed class UpstreamRateModel` (`Resolution/UpstreamRateModel.cs`)
- **Purpose**: Lightweight constant-time ($O(1)$, zero post-init allocation) per-upstream statistical rate-regime and goodput optimizer tracking 8 logarithmically spaced RPM buckets across `[StatisticalMinAdaptiveRpm, MaxBackgroundRequestsPerUpstreamPerMinute]` (or `600.0` unconstrained ceiling) to converge each server on the spread rate maximizing net successful completions per minute.
- **Contract**: Guarded by the owning `UpstreamServerHealthManager.EndpointHealthEntry.StateLock`. Differentiates overload failures (`Timeout`, `ConnectFailed`, `ConnectRefused`, `ConnectionBroken`, `SERVFAIL`, `REFUSED`) from soft mismatches (`0.35x` weight), tracks healthy baseline RTT vs queueing latency inflation, evaluates net goodput utility $U_b = G_b \cdot P_b^{\gamma} / (1 + 0.35 \cdot \max(0, q_b - 1.5))$ across epochs, applies fast overload-streak shock step-downs, uses UCB-style exploration above cliff thresholds when servers recover, and gently relaxes idle endpoints.
- **Methods**:
  - `RecordSuccess(double rttMs, bool isHighLatency, int configuredMaxRpm, DnsUpstreamThrottleOptions throttle, long nowTicks)`, `RecordFailure(bool isOverload, int configuredMaxRpm, DnsUpstreamThrottleOptions throttle, long nowTicks)`, `GetEffectiveOptimalRpm(int configuredBaseBgRpm, DnsUpstreamThrottleOptions throttle, long nowTicks)`, `GetMetrics(int configuredBaseBgRpm, DnsUpstreamThrottleOptions throttle, long nowTicks)`.

### `internal sealed partial class UpstreamServerHealthManager` (`Resolution/UpstreamServerHealthManager.cs`)
- **Purpose**: Thread-safe singleton coordinator tracking live client activity (`HasActiveClientTraffic`, `IsClientTrafficRecentlyActive()`, `IsClientQueryingDomain`, `EnterClientActivityScope`), per-upstream `UpstreamEndpointStats`, EWMA RTT scores, `UpstreamRateModel` goodput/capacity curves, exponential failure backoff isolating `BackgroundRefresh` & `BackgroundScrape` from client backoff/RTT penalties, TCP connection-rejection cooldowns, long-term TCP establishment banning (`TcpEstablishmentPermanentDisableCycles`), adaptive TCP `(IdleTimeoutMs, KeepAliveIntervalMs)` shrinking & recovery, bounded endpoint retention (`ScrubStaleEntries`), readiness-weighted background candidate spreading (`RankCandidates`), and request-level multi-tier upstream throttling (`AcquireUpstreamRequestPermitAsync` + RAII `UpstreamRequestPermit`) enforcing per-endpoint concurrency caps with `LiveClientReservedConcurrency`, global/unified-background/scrape/statistical RPM limits, smooth 60-second leaky-bucket spreading, adaptive overload attenuation (`BackgroundThrottleMultiplier` + `UpstreamRateModel`), and bounded client quiet-window yielding.
- **Methods & Source-Generated `[LoggerMessage]` Helpers**:
  - `HasActiveClientTraffic`, `IsClientTrafficRecentlyActive()`, `IsClientQueryingDomain(string)`, `EnterClientActivityScope(string)`, `GetStatsSnapshot()`, `GetActiveBackoffCount()`, `ScrubStaleEntries(long staleCutoffMs = 3_600_000L, int maxEntries = 10_000)`, `GetOrCreateStats(IPEndPoint)`, `IsBackedOff(...)`, `IsTcpRejected(...)`, `IsTcpDisabled(...)`, `GetEstimatedRttScore(...)`, `GetStatisticalRateMetrics(IPEndPoint)`, `GetEstimatedBackgroundWaitMs(IPEndPoint, UpstreamRequestPriority, long)`, `MarkBackgroundCandidateSelected(IPEndPoint)`, `GetAdaptiveTcpTimings(IPEndPoint)` returning `(long IdleTimeoutMs, long KeepAliveIntervalMs)`, `RecordTcpTransportConnectedOrReused(...)`, `RecordTcpTransportFault(...)`, `RecordEndpointSuccess(..., UpstreamRequestPriority priority = LiveClient)`, `RecordEndpointFailure(IPEndPoint, string, UpstreamRequestPriority, bool isOverload = true)`, `RankCandidates(IReadOnlyList<IPEndPoint>, bool preferUdp, UpstreamRequestPriority priority = LiveClient, bool advanceDispatchSeq = true)`, `AcquireUpstreamRequestPermitAsync(IPEndPoint, UpstreamRequestPriority, CancellationToken)`, `WaitForScrapePermitAsync(...)`, `TryDelayAsync(...)`.
  - Logs: `Log_EndpointBackedOff`, `Log_EndpointBackgroundFailureIsolated`, `Log_TcpEstablishmentTemporarilyDisabled`, `Log_TcpEstablishmentPermanentlyDisabled`, `Log_MarkedTcpRejected`, `Log_ShrunkAdaptiveTcpKeepAlive`, `Log_AdaptiveTcpRecovered`.

### `internal sealed partial class UpstreamTransportExecutor` (`Resolution/UpstreamTransportExecutor.cs`)
- **Purpose**: Executes simultaneous multi-server DNS races for live uncached client queries (`ExecuteSingleRaceRoundAsync`) and strict one-server-at-a-time sequential queries for background refreshes/scrapes (`ExecuteSequentialRoundAsync`) with priority-aware per-server candidate spreading and non-blocking swapping to zero-wait sibling servers when the lead server is pacing on its individual limit, live retry endpoint rotation, jittered exponential retry backoff, non-throwing `SocketAsyncEventArgs` strict UDP-first dispatch (`QueryEndpointUdpAsync`) without speculative parallel TCP opens, pooled TCP (`IDnsTcpConnectionPool`) fallback solely on `TC=1` truncation or allowed UDP failure/retry TCP escalation, `IsTcpDisabled` and TCP-rejection bypass, unanimous explicit refusal early-exit (`REFUSED`/`NOTIMP`), EDNS fallback on `FORMERR`/`NOTIMP`/`BADVERS`, overload vs soft failure classification in `QueryOneEndpointAsync`, `UpstreamRequestPriority` propagation & health isolation, non-throwing exchange loops, and full `UpstreamServerHealthManager` reporting.
- **Methods & Source-Generated `[LoggerMessage]` Helpers**:
  - `public async Task<(DnsMessage? Accepted, IPEndPoint? Responder, int QueriesSent, string? LastError)> ExecuteRaceWithRetriesAsync(..., bool isScrapeRequest = false)`
  - Private helpers: `ExecuteSingleRaceRoundAsync(...)`, `ExecuteSequentialRoundAsync(...)`, `QueryOneEndpointAsync(...)`, `QuerySingleEndpointTransportAsync(...)`, `QueryEndpointUdpAsync(...)`, `ExecuteSaeaOperationAsync(...)`, `private sealed record EndpointAttemptOutcome(...)`, `private sealed record RoundExecutionResult(...)`, `private sealed class SocketAbortState`.
  - Logs: `Log_QueryingEndpoint`, `Log_RetryingCandidateRound`, `Log_UpstreamResponseRejected`, `Log_UpstreamUdpFallbackTcp`, `Log_SkippingTcpFallbackForRejectedPeer`.

### `internal enum DnsScrapeOutcome` & `internal interface IDnsRecursiveResolver` (`Resolution/IDnsRecursiveResolver.cs`)
- **Purpose**: Resolver abstraction (`ResolveNonRecursiveFromCacheOrReferral`, `ResolveAsync(..., IPAddress? clientAddress = null)`, `Task<bool> RefreshCachedRecordAsync(...)`, `Task<DnsScrapeOutcome> ScrapeDomainAllTypesAsync(...)`, `ScrubTransientState()`, `GetActiveBackoffCount()`, `GetUpstreamEndpointStatsSnapshot()`), returning structured `DnsScrapeOutcome` (`Success`, `NxDomain`, `Failed`, `Skipped`, `PreemptedByClient`) for priority scrape requeue/deferral tracking.

### `internal sealed partial class DnsRecursiveResolver : IDnsRecursiveResolver` (`Resolution/DnsRecursiveResolver.cs`)
- **Purpose**: Streamlined recursive/forwarding resolver delegating transport, health/retry policies, anomaly gating (`DnsTrafficAnomalyModeler`), and RFC 6761/7686 local synthesis to `UpstreamTransportExecutor`, `UpstreamServerHealthManager`, and `DnsSpecialUseHandler`. Propagates explicit `UpstreamRequestPriority` via `UpstreamRequestContext.BeginScope(...)` across `ResolveAsync`, `RefreshCachedRecordAsync`, `ScrapeDomainAllTypesAsync`, `SingleFlightKey`, `FetchDnssecChainRecordAsync`, and glueless NS lookups (`ResolveZoneEndPointsAsync`, discovering up to `Math.Min(4, targets.Count)` uncached NS endpoints at `nsDepth == 0` during background queries for multi-server load spreading), tracks live client queries via `EnterClientActivityScope` (preempting overlapping/quiet-window background scrapes cleanly with `PreemptedByClient`), suppresses priority promotion for anomaly-flagged traffic, evicts stale cached zone delegations for live queries on zone failure to retry once from `RootHints.GetRootServers`, applies `_unreachableZoneCache` across all background priorities (`BackgroundRefresh` and `BackgroundScrape`), enforces `ApplyMinimumRecordTtl` (`>= MinRecordTtlSeconds`), implements SingleFlight deduplication, configurable recursion bounds (`MaxCnameDepth`, `MaxDelegationHops`, `MaxNsResolutionDepth`), `UnreachableZoneCacheTtl`/`MaxUnreachableZoneCacheEntries` plus health/anomaly state scrubbing (`ScrubTransientState`), conditional routing, CNAME/DNAME chasing, top-down DNSSEC validation, and configurable sequential/parallel RR-type scraping (`MaxScrapeTypeWorkersPerDomain`, `MaxPrimaryScrapeTypeFailures`, `MaxSecondaryScrapeTypeFailures`).
- **Key Methods**:
  - `ResolveNonRecursiveFromCacheOrReferral(...)`, `ResolveAsync(..., IPAddress? clientAddress = null)`, `RefreshCachedRecordAsync(...)`, `ScrapeDomainAllTypesAsync(...)`, `ScrubTransientState()`, `GetActiveBackoffCount()`, `GetUpstreamEndpointStatsSnapshot()`, `ResolveSingleStepAsync(...)`, `ResolveZoneEndPointsAsync(...)`, `CacheResolvedResponse(...)`, `ApplyMinimumRecordTtl(...)`.

---

## 11. `InfinityOfficialNetwork.Utilities.DnsServer.Hosting`

### `internal sealed class DnsServerRuntimeControl` (`Hosting/DnsServerRuntimeControl.cs`)
- **Purpose**: Immutable runtime control parameters passed into hosted services and logger providers: `IsTestMode`, `TestTimeout`, `LogFilePath`, and `EnableRequestLogging`.

### `internal sealed partial class DnsServerTelemetryService : BackgroundService` (`Hosting/DnsServerTelemetryService.cs`)
- **Purpose**: Emits configurable `UpstreamStatsIntervalSeconds` (default `60s`) top-`TopUpstreamServersLimit` descending active-endpoint `Upstream Stats ({ServerCount} servers): {Summary}` summaries (`Information`, excluding `0/0` uncontacted placeholders) plus optional periodic server metrics and per-worker snapshots (`TelemetryIntervalSeconds`, `Debug`) inside an `Internal` log scope via source-generated `[LoggerMessage]` helpers, with a cancellation-aware 1-second backoff delay on unexpected tick exceptions.

### `internal sealed partial class DnsCacheScrubberService : BackgroundService` (`Hosting/DnsCacheScrubberService.cs`)
- **Purpose**: High-scale background coordinator decoupling independent asynchronous workers for:
  1. **Startup Priority Domain Loading (`LoadAndScrapePriorityDomainsOnStartupAsync`)**: Streams `Cache.PriorityDomainsFilePath` asynchronously with periodic `Task.Yield()`, snapshots `PriorityDomainsVersion` before loading to preserve concurrent client-promotion dirty flags, waits `StartupScrapeInitialDelay` + live quiet windows, and enqueues scrapes smoothly without blocking live queries at `t=0`.
  2. **Paced Priority Domain Scraping (`ConsumeScrapeChannelAsync`)**: Delays `StartupScrapeInitialDelay`, yields cleanly on `IsClientTrafficRecentlyActive() || IsClientQueryingDomain(...)`, spreads domain dispatches evenly across 60 seconds via `MaxScrapeDomainsPerMinute` across `MaxConcurrentDomainScrapes` workers, tail-requeues `PreemptedByClient`/yielded/transient failures, and defers `MaxConsecutiveScrapeFailures` for `ScrapeFailureDeferralDuration`.
  3. **Independent Paced Priority Refresh Loop (`RunPriorityRefreshLoopAsync` / `RefreshExpiringPriorityDomainsAsync`)**: Runs on `ScrubberIntervalSeconds` cadence (or 250ms catch-up intervals when hitting `MaxPriorityRefreshTargetsPerCycle`) using a bounded `MaxConcurrentPriorityRefreshes` worker pool with smooth 60-second leaky-bucket pacing (`MaxPriorityRefreshesPerMinute`), yielding briefly to live bursts, and recording exact `succeeded` refresh outcomes in `finally` to drive exponential miss backoff.
  4. **Independent Cache Stats Loop (`RunCacheStatsLoopAsync`)**: Emits `Cache Stats` strictly on `StatsIntervalSeconds` cadence via `PeriodicTimer`.
  5. **Fast Periodic Scrubbing, Deferral Release & Dirty-Checked Persistence (`ExecuteAsync` / `PersistPriorityDomainsToDisk`)**: Sweeps expired cache/DNSSEC/resolver/anomaly entries, releases due deferred scrapes, and atomically writes `PriorityDomainsFilePath` on `PriorityDomainsPersistInterval` only when `_cache.PriorityDomainsVersion` has advanced.

### `internal sealed partial class DnsServerHost : IHostedService, IAsyncDisposable` (`Hosting/DnsServerHost.cs`)
- **Purpose**: UDP & TCP client DNS server host dispatching concurrent queries to `IDnsRecursiveResolver` with non-throwing framing/wire parsing (`TcpFrameReadStatus`, `TryParseIncomingQuery`, `TryEncodeDomainName`), `DnsTrafficAnomalyModeler` malformed flood muting, exception-free `Task.WhenAny` drain/shutdown timeouts, `EnableRequestLogging`-gated accept-loop client/socket diagnostics with 50ms error yield backoff, shutdown-safe semaphore release guards, explicit `TcpListener.Dispose()` cleanup, test mode harness support, `EnableIPv6` socket binding (`IsIPv4MappedToIPv6` unmapped to IPv4, `IPv6Any` mapped to `Any`, and dual-mode disabled when `EnableIPv6 == false`), `Dnssec.Enabled` masking (`clientDnssecOk`, `AD=0`, record stripping), and `UpstreamQueries` response metric logging.
- **Test Mode Enhancements**:
  - Arms a precision timer for `TestTimeout` in `StartAsync`, initiating clean application shutdown (`IHostApplicationLifetime.StopApplication()`) when timeout expires.
  - Recognizes `0.0.0.0` or `0.0.0.0.in-addr.arpa` queries in `ProcessQueryPacketAsync` as deterministic test sentinels, returning an immediate synthetic answer (`0.0.0.0` for `A`, `sentinel.shutdown.` for `PTR`) and calling `StopApplication()`.

### Split Partial Files Reference
Large classes (> ~1000 lines) are split into cohesive partial files without altering public contracts:
- `Protocol/Dnssec/DnssecValidator.cs` (`.Logs.cs`, `.Chain.cs`, `.Negative.cs`)
- `Protocol/Protocol/DnsWireProtocol.cs` (`.Parsing.cs`, `.RData.cs`, `.Writer.cs`) + `WireParseResult.cs`
- `Services/Caching/DnsRecordCache.cs` (`.Priority.cs`, `.Maintenance.cs`)
- `Services/Hosting/DnsServerHost.cs` (`.Udp.cs`, `.Tcp.cs`, `.QueryPipeline.cs`)
- `Services/Hosting/DnsCacheScrubberService.cs` (`.Workers.cs`)
- `Services/Logging/DnsServerLoggerProvider.cs` + `DnsLogConsoleFormatter.cs`
- `Services/Resolution/DnsRecursiveResolver.cs` (`.Scraping.cs`, `.Chasing.cs`, `.Iterative.cs`)
- `Services/Resolution/UpstreamServerHealthManager.cs` (`.Throttling.cs`)
- `Services/Resolution/UpstreamTransportExecutor.cs` (`.Transport.cs`)
- `Services/Transport/TcpServerWorker.cs` (`.Connection.cs`, `.KeepAlive.cs`)

---

## 12. `InfinityOfficialNetwork.Utilities.DnsServer.Networking`

Mockable singleton transport layer abstracting all UDP/TCP listener and upstream client sockets so `InfinityOfficialNetwork.Utilities.DnsServer.Tests` executes full integration pipelines in-memory without binding OS ports:
- `INetworkTransportFactory` (`SocketNetworkTransportFactory` in production, `FakeNetworkTransportFactory` in tests): `BindUdpListener`, `BindTcpListener`, `CreateUdpClient`, `ConnectTcpAsync`.
- `IUdpListenerSocket`: async datagram receive/send over `ArrayPool<byte>` buffers returning `Networking.UdpReceiveResult`.
- `ITcpListenerSocket`: async client accept returning `ITcpConnection`.
- `ITcpConnection`: duplex `Stream` + `LocalEndPoint`/`RemoteEndPoint` + OS TCP keep-alive configuration (`SocketKeepAliveEnabled`).
- `IUdpClientSocket`: ephemeral upstream UDP exchange socket.
