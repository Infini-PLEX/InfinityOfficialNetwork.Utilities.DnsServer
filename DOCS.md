# Codebase Reference Documentation (`DOCS.md`)

Complete API, architecture, and contract documentation covering every namespace, class, record, interface, enum, and method (`public`, `internal`, and `private`) across `InfinityOfficialNetwork.Utilities.DnsServer` (.NET 10).

---

## Namespace Hierarchy

1. [`InfinityOfficialNetwork.Utilities.DnsServer`](#1-infinityofficialnetworkutilitiesdnsserver)
2. [`InfinityOfficialNetwork.Utilities.DnsServer.Configuration`](#2-infinityofficialnetworkutilitiesdnsserverconfiguration)
3. [`InfinityOfficialNetwork.Utilities.DnsServer.Logging`](#3-infinityofficialnetworkutilitiesdnsserverlogging)
4. [`InfinityOfficialNetwork.Utilities.DnsServer.Models`](#4-infinityofficialnetworkutilitiesdnsservermodels)
5. [`InfinityOfficialNetwork.Utilities.DnsServer.Models.RData`](#5-infinityofficialnetworkutilitiesdnsservermodelsrdata)
6. [`InfinityOfficialNetwork.Utilities.DnsServer.Protocol`](#6-infinityofficialnetworkutilitiesdnsserverprotocol)
7. [`InfinityOfficialNetwork.Utilities.DnsServer.Caching`](#7-infinityofficialnetworkutilitiesdnsservercaching)
8. [`InfinityOfficialNetwork.Utilities.DnsServer.Transport`](#8-infinityofficialnetworkutilitiesdnsservertransport)
9. [`InfinityOfficialNetwork.Utilities.DnsServer.Resolution`](#9-infinityofficialnetworkutilitiesdnsserverresolution)
10. [`InfinityOfficialNetwork.Utilities.DnsServer.Hosting`](#10-infinityofficialnetworkutilitiesdnsserverhosting)

---

## 1. `InfinityOfficialNetwork.Utilities.DnsServer`

### `internal static class Program` (`Program.cs`)
- **Purpose**: Application entry point configuring .NET 10 Generic Host DI, strict configuration precedence (`appsettings.json` < Environment Variables < CLI overrides), strict CLI flag parsing, scoped multi-line console logging, and DNS hosted services under NativeAOT.
- **Contract**: Validates CLI arguments and `DnsServerOptions` prior to socket binding. Emits lifecycle logs inside an explicit `Internal` (`Program.Main`) log scope. Returns exit code `0` on clean exit and `1` on CLI errors, validation errors, `SocketException (AccessDenied)`, or unhandled fatal host failures.
- **Methods & Nested Types**:
  - `public static async Task<int> Main(string[] args)`:
    - Parses CLI overrides via `TryParseCliOverrides`, filters custom flags (`FilterHostArgs`), initializes `Host.CreateApplicationBuilder`, inserts `AppContext.BaseDirectory/appsettings.json` *before* environment/CLI sources when it differs from `ContentRootPath/appsettings.json`, configures `SimpleConsole` (`IncludeScopes=true`, `Trace` under `DEBUG`, `Debug` under `-v`/`--verbose` in Release), registers `IValidateOptions<DnsServerOptions>`, singleton services (`IDnsRecordCache`, `IDnsTcpConnectionPool`, `IDnsRecursiveResolver`), and hosted services (`DnsServerHost`, `DnsServerTelemetryService`), logs startup configuration, and executes `await host.RunAsync()`.
    - **Params**: `args` (process CLI arguments). **Returns**: Exit code `0` or `1`.
  - `private sealed record CliOverrides(bool Verbose, string? Host, int? UdpPort, int? TcpPort, DnsResolutionMode? Mode, List<string>? UpstreamServers)`:
    - Immutable container holding parsed CLI overrides prior to options binding.
  - `private static bool TryParseCliOverrides(string[] args, out CliOverrides overrides, out string? error)`:
    - Walks `args` once, validating `-v`/`--verbose`, `--host`, `--udp-port` (`1..65535`), `--tcp-port` (`1..65535`), `--mode` (`Enum.TryParse<DnsResolutionMode>`), and `--upstream` (non-empty CSV), returning `false` with descriptive `error` rather than silently ignoring bad values or consuming neighboring flags.
  - `private static bool TryMatchCliFlag(string[] args, ref int index, string flagName, out string? value, out string? error)`:
    - Parses `--flag=value` and `--flag value` syntax, rejecting empty inline values, missing trailing tokens, or next-token flags beginning with `-`.
  - `private static string[] FilterHostArgs(string[] args)`:
    - Strips custom DNS CLI flags (and their separate non-flag value tokens) before passing residual arguments to `Host.CreateApplicationBuilder`.

---

## 2. `InfinityOfficialNetwork.Utilities.DnsServer.Configuration`

### `internal enum DnsResolutionMode` (`Configuration/DnsResolutionMode.cs`)
- **Purpose**: Selects how the server resolves uncached external queries (always via TCP-only upstream transport; never OS/system DNS).
- **Members**:
  - `RecursiveFromRoots = 0`: Full iterative recursive resolution starting from hardcoded IANA Root Hints.
  - `PredefinedUpstream = 1`: TCP-only forwarding (`RD=1`) to configured `PredefinedUpstreamServers`.

### `internal sealed class DnsServerOptions` (`Configuration/DnsServerOptions.cs`)
- **Purpose**: Strongly-typed configuration POCO bound from `"DnsServer"` (`appsettings.json`, env vars, CLI) compatible with .NET 10 Configuration Binding Source Generator (`EnableConfigurationBindingGenerator=true`) and NativeAOT.
- **Properties**:
  - `BindHost` (`string = "127.0.0.1"`), `UdpPort` (`int = 53`), `TcpPort` (`int = 53`), `ResolutionMode` (`DnsResolutionMode = RecursiveFromRoots`), `PredefinedUpstreamServers` (`List<string> = ["1.1.1.1:53", "8.8.8.8:53"]`).
  - Hedging & Limits: `EnableUpstreamHedging` (`true`), `UpstreamHedgingDelay` (`450ms`), `MaxConcurrentClientHandlers` (`4096`), `MaxConcurrentTcpConnections` (`1024`), `MaxInFlightQueriesPerTcpConnection` (`100`), `ServerTcpIdleTimeoutSeconds` (`120`, RFC 7828 range `5..6553`).
  - Upstream TCP Timeouts & Keep-Alive: `PerClientQueryBudget` (`25s`), `UpstreamQueryTimeout` (`2500ms`), `UpstreamConnectTimeout` (`1500ms`), `UpstreamIdleTimeout` (`2m`), `UpstreamKeepAliveInterval` (`25s`), `EndpointBackoffDuration` (`45s`), `EnableDsoKeepAliveProbe` (`true`), `EnableDummyKeepAliveQuery` (`true`), `DummyKeepAliveQueryInterval` (`20s`), `DummyKeepAliveQueryName` (`"."`), `DummyKeepAliveQueryType` (`"NS"`).
  - Response & Cache Policies: `MinimalResponses` (`true`), `MaxResponseUdpSize` (`1232`), `MaxPositiveTtlSeconds` (`86400`), `MaxNegativeTtlSeconds` (`3600`), `MaxRecordCacheEntries` (`20000`), `MaxDelegationCacheEntries` (`10000`).
  - Security & Diagnostics: `EnableSpecialUseLocalDomains` (`true`), `AllowPrivateNameserverIps` (`false`), `AllowLoopbackNameserverIps` (`false`), `TelemetryIntervalSeconds` (`30`), `Verbose` (`false`).

### `internal sealed class DnsServerOptionsValidator : IValidateOptions<DnsServerOptions>` (`Configuration/DnsServerOptionsValidator.cs`)
- **Purpose**: Enforces configuration invariants before listener sockets bind.
- **Contract**: Validates IP literals, port bounds (`1..65535`), non-hostname upstream IP endpoints, anti-self-loop rules (including IPv4-mapped IPv6 loopback normalization), positive/bounded timeouts, dummy keep-alive QNAME (`DnsNameUtil.ParseWireLabels`) & non-meta QTYPE (`DnsTypes.TryParseRecordType`), and cache capacities.
- **Methods**:
  - `public ValidateOptionsResult Validate(string? name, DnsServerOptions options)`: Runs all checks and aggregates failure descriptions into `ValidateOptionsResult`.
  - `public static bool TryParseUpstreamIpEndPoint(string raw, out IPEndPoint? endPoint)`: Parses bare IPs (default port `53`) or `IP:Port`/`[IPv6]:Port` strings while strictly rejecting hostnames and explicit port `0`.

---

## 3. `InfinityOfficialNetwork.Utilities.DnsServer.Logging`

### `internal sealed class DnsLogScope : IReadOnlyList<KeyValuePair<string, object?>>` (`Logging/DnsLogScope.cs`)
- **Purpose**: Lightweight NativeAOT-friendly structured logging scope capturing ordered key-value pairs and pre-rendering a deterministic `"Key=Value, ..."` string.
- **Contract**: Filters out entries whose values are `null`; exposes read-only indexed access for structured loggers without runtime reflection.
- **Constructors & Methods**:
  - `public DnsLogScope(params (string Key, object? Value)[] entries)`: Materializes non-null tuple entries and formats `_formatted`.
  - `public DnsLogScope(IReadOnlyDictionary<string, object?> merged)`: Wraps merged cumulative scope dictionary entries (filtering `null` values) and formats `_formatted`.
  - `public int Count`, `public KeyValuePair<string, object?> this[int index]`, `public IEnumerator<KeyValuePair<string, object?>> GetEnumerator()`, `IEnumerator IEnumerable.GetEnumerator()`, `public override string ToString()`.

### `internal static class DnsRequestContextAccessor` (`Logging/DnsRequestContextAccessor.cs`)
- **Purpose**: Maintains cumulative per-flow request metadata inside `AsyncLocal<ScopeSnapshot?>` so decoupled worker loops (`TcpServerWorker`, `DnsTcpConnectionPool`) can re-attach full client attribution cleanly.
- **Contract**: Every `Push` / `PushWithLoggerDelta` call returns an idempotent `IDisposable` (`PopScope`) that restores both the async-local snapshot and `ILogger.BeginScope` on disposal.
- **Nested Types & Methods**:
  - `private sealed record ScopeSnapshot(IReadOnlyDictionary<string, object?> Merged, DnsLogScope FormattedScope)`: Immutable async-local state node.
  - `public static DnsLogScope? CurrentScopeObject`: Gets current cumulative `DnsLogScope` or `null`.
  - `public static object? GetValue(string key)`: Reads a single property from the active scope dictionary (`Ordinal`).
  - `public static IDisposable Push(ILogger logger, params (string Key, object? Value)[] entries)`: Updates cumulative scope and pushes all `entries` onto `logger`.
  - `public static IDisposable PushWithLoggerDelta(ILogger logger, (string Key, object? Value)[] loggerDeltaEntries, params (string Key, object? Value)[] extraContextEntries)`: Pushes only `loggerDeltaEntries` to `logger` (avoiding duplicate console scope keys inside nested scopes) while merging all entries into `CurrentScopeObject`.
  - `private static IDisposable PushInternal(ILogger logger, (string Key, object? Value)[] loggerEntries, (string Key, object? Value)[] contextEntries)`: Clones parent dictionary, builds delta + merged `DnsLogScope` instances, and returns `PopScope`.
  - `private sealed class PopScope : IDisposable` (`public PopScope(...)`, `public void Dispose()`): Single-shot `Interlocked.Exchange` guard restoring `_previous` and disposing `_loggerScope`.

---

## 4. `InfinityOfficialNetwork.Utilities.DnsServer.Models`

Immutable data-transfer records representing parsed wire queries, headers, EDNS state, resource records, messages, and resolution outcomes:
- `DnsHeader` (`Models/DnsHeader.cs`): 12-byte RFC header flags & section counts (`Id`, `RawFlags`, `IsResponse`, `Opcode`, `AuthoritativeAnswer`, `Truncated`, `RecursionDesired`, `RecursionAvailable`, `AuthenticData`, `CheckingDisabled`, `HeaderResponseCode`, `QuestionCount`, `AnswerCount`, `AuthorityCount`, `AdditionalCount`).
- `EdnsInfo` (`Models/EdnsInfo.cs`): Parsed OPT pseudo-RR (`ExtendedRcode`, `Version`, `UdpPayloadSize`, `DnssecOk`, `KeepaliveTimeoutCs`, `KeepaliveRequested`, `OptionsSummary`).
- `DnsQuestion` (`Models/DnsQuestion.cs`): `(string Name, ushort QType, ushort QClass)`.
- `DnsQuerySpec` (`Models/DnsQuerySpec.cs`): Normalized query specification `(string DomainName, ushort QType, ushort QClass)`.
- `IncomingDnsQuery` (`Models/IncomingDnsQuery.cs`): Decoded client request (`Id`, `Opcode`, `RecursionDesired`, `CheckingDisabled`, `Question`, `Edns`).
- `DnsResourceRecord` (`Models/DnsResourceRecord.cs`): Parsed RR (`Name`, `Type`, `RawClass`, `Ttl`, `RdLength`, `RData`, `RawRData`, `ParsedData = null`) enabling zero-reflection re-serialization.
- `DnsMessage` (`Models/DnsMessage.cs`): Full message model (`Header`, `EffectiveResponseCode`, `EdnsInfo`, `Questions`, `Answers`, `Authorities`, `Additionals`) plus `public static DnsMessage CreateError(DnsQuestion? question, uint rcode)` synthesizing non-recursive error messages.
- `DnsQueryResult` (`Models/DnsQueryResult.cs`): Upstream TCP exchange result (`RemoteEndPoint`, `ReusedConnection`, `ByteCount`, `NegotiatedIdleTimeout`, `Message`).
- `RecursiveResolutionResult` (`Models/RecursiveResolutionResult.cs`): Final resolver result (`Message`, `FromCache`, `Coalesced`, `FinalResponder`, `NetworkQueries`, `Elapsed`, `TraceSteps`).
- `WireResponsePacket` (`Models/WireResponsePacket.cs`): Serialized outgoing response packet (`Bytes`, `Truncated`, `AnswerCount`, `AuthorityCount`, `AdditionalCount`).
- `DnsServerKey` (`Models/DnsServerKey.cs`): Canonical endpoint identity (`NormalizedHost`, `Port`) normalizing host strings in constructor (`DnsServerKey(string host, int port)`) and formatting `"[ipv6]:port"` or `"host:port"` in `ToString()`.

---

## 5. `InfinityOfficialNetwork.Utilities.DnsServer.Models.RData`

- `internal abstract record DnsRDataDetails` (`Models/RData/DnsRDataDetails.cs`): Polymorphic base record enabling wire re-serialization of compressed domain names inside cached RDATA without runtime reflection.
- Concrete sealed subclasses (`Models/RData/RDataRecords.cs`):
  - `AddressRecordData(IPAddress Address)` (`A`/`AAAA`)
  - `DomainTargetRecordData(string TargetDomain)` (`NS`, `CNAME`, `PTR`, `DNAME`)
  - `TwoDomainRecordData(string First, string Second)` (`MINFO`, `RP`)
  - `PrefDomainRecordData(ushort Preference, string TargetDomain)` (`MX`, `AFSDB`, `RT`, `KX`)
  - `SrvRecordData(ushort Priority, ushort Weight, ushort Port, string Target)` (`SRV`)
  - `NaptrRecordData(ushort Order, ushort Preference, byte[] Flags, byte[] Service, byte[] Regexp, string Replacement)` (`NAPTR`)
  - `RrsigRecordData(byte[] Header18, string Signer, byte[] Signature)` (`RRSIG`)
  - `NsecRecordData(string NextDomain, byte[] TypeBitMaps)` (`NSEC`)
  - `SvcbRecordData(ushort Priority, string Target, byte[] SvcParams)` (`SVCB`/`HTTPS`)
  - `SoaRecordData(string MName, string RName, uint Serial, uint Refresh, uint Retry, uint Expire, uint Minimum)` (`SOA`)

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

### `internal static class DnsWireProtocol` (`Protocol/DnsWireProtocol.cs`)
- **Purpose**: Strict RFC-compliant binary DNS wire serializer/deserializer without external libraries.
- **Contract**: Synchronous wire codec (zero `Span<T>` across `await`). Throws `InvalidDataException` on truncated headers, invalid query flags (`QR=1`, `TC=1`), forward compression pointers in queries, compression pointer loops/out-of-bounds jumps, misplaced/multiple `OPT` records, non-`.` OPT owners, mismatched upstream questions, or trailing query garbage. Enforces atomic RFC 2181 §9 RRSet inclusion in Answer, Authority, and Additional sections.
- **Public & Private Methods**:
  - `public static IncomingDnsQuery ParseIncomingQuery(ReadOnlySpan<byte> packet, ILogger? logger = null)`: Validates incoming client requests, enforces `QDCOUNT=1` & `AN=NS=0` for `Opcode=0`, parses OPT EDNS0 options, and checks packet boundaries.
  - `private static void SkipRawResourceRecords(ReadOnlySpan<byte> packet, ref int offset, ushort count, bool rejectOpt, bool strictNoForwardPointers)`: Bounds-checks and advances past non-question query sections while optionally banning misplaced OPT RRs.
  - `public static byte[] BuildSimpleErrorResponse(ReadOnlySpan<byte> rawRequest, byte rcode)`: Emits a minimal 12-byte error packet preserving TxId, Opcode, RD, and CD flags with `QR=1` and `RA=1`.
  - `public static WireResponsePacket BuildWireResponse(IncomingDnsQuery request, DnsMessage resolved, int maxBytes, int advertisedUdpPayloadSize, bool isTcp, int tcpKeepaliveSeconds, bool minimalResponses, ILogger? logger = null)`: Reserves EDNS0 OPT budget, writes `Answers`, `Authorities`, and `Additionals` grouped atomically per `(NormalizedName, Type, RawClass)` RRSet using `WriterCheckpoint` rollback on overflow (setting `TC=1` for Answer/Authority truncation), and stamps header flags.
  - `private static bool ShouldIncludeRecordForClient(DnsResourceRecord rr, ushort clientQType, bool clientDnssecOk)`: Strips DNSSEC proof/key RRs unless `DO=1` or explicitly queried.
  - `public static byte[] BuildTcpDnsQuery(ushort txId, DnsQuerySpec spec, bool recursionDesired, bool includeEdns, bool dnssecOk)`: Encodes an upstream DNS wire query (uncompressed question + optional EDNS0 OPT with `UdpPayloadSize=4096` and RFC 7828 empty `edns-tcp-keepalive` option).
  - `public static byte[] EncodeDomainName(string domainName)`: Encodes normalized labels into RFC 1035 wire octets ending in `0x00`.
  - `public static DnsMessage ParseDnsResponse(ReadOnlySpan<byte> packet, ushort expectedTxId, DnsQuerySpec expectedQuestion, ILogger? logger = null)`: Validates `QR=1`, matching TxId, echoed Question equivalence (`NormalizeFqdn`, `QType`, `QClass`), reads Answer/Authority/Additional RRs, extracts single root-owned OPT info, and computes 12-bit extended RCODE.
  - `private static List<DnsResourceRecord> ReadResourceRecords(ReadOnlySpan<byte> packet, ref int offset, int count, string sectionName, ILogger? logger)`: Decodes RRs sequentially and emits trace parse entries under `#if DEBUG`.
  - `private static EdnsInfo ParseOptRecord(ReadOnlySpan<byte> rdata, ushort udpPayloadSize, uint ttlField, bool strictClientChecks, ILogger? logger)`: Extracts EDNS version, extended RCODE, `DO` bit, and RFC 7828 `edns-tcp-keepalive` TLV (`code=11`, strict length validation `0` or `2`).
  - `private static string ReadDnsName(ReadOnlySpan<byte> packet, ref int offset, bool strictNoForwardPointers)`: Decodes label sequences and compression pointers (`0xC0`), enforcing max 128 jumps, max 255 wire length, zero forward-pointer exploits, and RFC 1035 label escaping (`b <= 0x20` escaped as `\DDD`).
  - `private static (string Display, DnsRDataDetails? Structured) ParseRData(...)`: Parses known RDATA structures (`A`, `AAAA`, `NS`, `CNAME`, `PTR`, `DNAME`, `SOA`, `MX`, `TXT`, `SRV`, `CAA`, `DS`, `DNSKEY`, `RRSIG`, `NSEC`, `NSEC3`, `SVCB`, `HTTPS`, etc.) cleanly with typed `DnsRDataDetails` records for lossless compression re-encoding.
  - `private static string DecodeTypeBitMaps(ReadOnlySpan<byte> span)`: Decodes RFC 4034 §4.1.2 / 5155 window bitmaps into mnemonic names.
  - `private static string ReadCharacterString(ReadOnlySpan<byte> packet, ref int pos, int end)` & `ReadRawCharString(...)`: Parses single length-prefixed `<character-string>`.
  - `private static string EscapeDnsLabel(ReadOnlySpan<byte> labelBytes)`: Lowercases ASCII A-Z and escapes `.`, `\`, and bytes `<= 0x20` or `>= 0x7F` as `\DDD` (preserving space `\032`).
  - `private static string FormatAsciiOrHex(ReadOnlySpan<byte> data)` & `ToBase32Hex(ReadOnlySpan<byte> data)`: Formats printable vs binary fields cleanly.
  - **Nested Type `private sealed class DnsPacketWriter`**:
    - `public readonly record struct WriterCheckpoint(long StreamPos, int CompressionKeyCount)`: Snapshot enabling atomic RRSet rollback.
    - `CreateCheckpoint()`, `RollbackTo(WriterCheckpoint)`, `WriteZeros(int)`, `WriteByte(byte)`, `WriteUInt16(ushort)`, `WriteUInt32(uint)`, `WriteBytes(ReadOnlySpan<byte>)`, `WriteDomainNameCompressed(string)`, `WriteDomainNameUncompressed(string)`, `private void WriteDomainNameInternal(string domainName, bool allowCompression)` (tracks compression pointers below `16384` using `DnsNameUtil.BuildCanonicalSuffixKey`), `public bool TryWriteResourceRecord(DnsResourceRecord rr, int maxLength)` (checkpoints and re-encodes structured RDATA with wire compression), `private void WriteCharString(byte[])`, `public byte[] ToPacketWithHeader(...)`.

---

## 7. `InfinityOfficialNetwork.Utilities.DnsServer.Caching`

- `internal enum CredibilityRank` (`Caching/CredibilityRank.cs`): RFC 2181 §5.4.1 trust hierarchy (`AdditionalGlue=1`, `AuthorityGlue=2`, `AnswerDelegated=3`, `Authoritative=4`).
- `internal enum CachedResultKind` (`Caching/CachedResultKind.cs`): Cache outcome enum (`Positive`, `NxDomain`, `NoData`).
- `internal sealed record CachedRecordResult` (`Caching/CachedRecordResult.cs`): `(CachedResultKind Kind, bool IsCnameAlias, IReadOnlyList<DnsResourceRecord> Records, IReadOnlyList<DnsResourceRecord> AuthorityRecords)`.
- `internal sealed record NsTarget` (`Caching/NsTarget.cs`): `(string HostName, uint Ttl, IReadOnlyList<IPAddress> GlueAddresses)`.
- `internal sealed record DnsRecordCacheStats` (`Caching/DnsRecordCacheStats.cs`): `(int RecordEntries, int NxDomainEntries, int DelegationEntries)`.
- `internal interface IDnsRecordCache` (`Caching/IDnsRecordCache.cs`): Contract for `TryGetEntry`, `StorePositive`, `StoreNegative`, `TryGetDelegation`, `StoreDelegation`, and `GetStats`.
- `internal sealed class DnsRecordCache : IDnsRecordCache` (`Caching/DnsRecordCache.cs`):
  - **Purpose**: Thread-safe concurrent cache enforcing TTL countdown, RFC 2181 credibility protection, RFC 2308 negative SOA caching, DNSSEC `DO` isolation, and capacity eviction.
  - **Methods & Nested Types**:
    - `public DnsRecordCache(...)`: Initializes dependencies.
    - `public bool TryGetEntry(string qname, ushort qtype, ushort qclass, bool dnssecOk, out CachedRecordResult? result)`: Checks domain-wide NXDOMAIN partition, exact RR/NODATA partition, and `CNAME` indirection partition, decrementing remaining TTLs on hits and pruning expired entries. Emits `LogDebug` diagnostics visible in both DEBUG and Release `-v`.
    - `public void StorePositive(...)`: Computes uniform minimum TTL (rejecting MSB-negative/0 TTLs), guards higher-credibility existing records, triggers eviction when at capacity, and stores normalized RRs.
    - `public void StoreNegative(...)`: Enforces RFC 2308 §5 SOA presence, clamps negative TTL to `min(SOA.TTL, SOA.Minimum, MaxNegativeTtlSeconds)`, and caches in NXDOMAIN or NODATA partitions.
    - `public bool TryGetDelegation(string zoneCut, out List<NsTarget>? servers)` & `StoreDelegation(...)`: Manages zone cut NS delegation caching.
    - `public DnsRecordCacheStats GetStats()`: Returns snapshot dictionary counts.
    - `private void EvictExpiredOrOldest<TKey>(...)` & `private void EvictExpiredOrOldestDelegations(long now)`: Two-pass pruning (expired entries first, else oldest 10%).
    - Private records: `CacheKey`, `DomainKey`, `CachedRecordEntry`, `CachedDelegationEntry`.

---

## 8. `InfinityOfficialNetwork.Utilities.DnsServer.Transport`

### `internal sealed class ConnectionBrokenException : IOException` (`Transport/ConnectionBrokenException.cs`)
- **Purpose**: Distinguishes dead/broken pooled TCP transport failures from semantic DNS errors so `DnsTcpConnectionPool` retries cleanly once on a fresh socket.

### `internal sealed record ConnectionSnapshot` (`Transport/ConnectionSnapshot.cs`)
- **Purpose**: Telemetry snapshot of an upstream `TcpServerWorker` (`ServerKey`, `RemoteEndPoint`, `IsUsable`, `ServerRequestedClose`, `IdleElapsed`, `IdleTimeout`, `TimeoutSource`, `QueriesCompleted`, `InFlightCount`).

### `internal static class TcpStreamFraming` (`Transport/TcpStreamFraming.cs`)
- **Purpose**: Exact fixed-length async stream readers for 2-byte big-endian RFC 1035 §4.2.2 TCP DNS framing.
- **Methods**:
  - `public static async Task<bool> ReadExactOrCleanEofAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)`: Returns `false` on clean 0-byte EOF; throws `IOException` on mid-frame truncation.
  - `public static async Task ReadExactAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)`: Populates full `buffer.Length` bytes or throws `IOException` on premature EOF.

### `internal sealed class TcpQueryWorkItem` (`Transport/TcpQueryWorkItem.cs`)
- **Purpose**: Per-query dispatch item carrying payload factory, deadline ticks, caller cancellation vs timeout state, reused-socket flag, and captured `DnsLogScope` across `Channel<T>` boundaries.
- **Methods**: `public TcpQueryWorkItem(...)`, `public void MarkCallerCancelled()`, `public void MarkTimedOut(string message)` (distinguishes genuine upstream timeouts from caller cancellations so `_consecutiveTimeouts` triggers socket recycling reliably).

### `internal interface IDnsTcpConnectionPool : IAsyncDisposable` (`Transport/IDnsTcpConnectionPool.cs`)
- **Purpose**: Abstraction enforcing strictly TCP-only cached connections to all upstream endpoints.
- **Methods**: `QueryEndPointAsync(...)`, `GetSnapshots()`.

### `internal sealed class DnsTcpConnectionPool : IDnsTcpConnectionPool` (`Transport/DnsTcpConnectionPool.cs`)
- **Purpose**: Manages strictly one cached TCP socket and one `TcpServerWorker` per upstream `IPEndPoint`, with EDNS0 fallback, single shared-budget reconnect retry, and endpoint-level DSO-unsupported caching (`DsoUnsupportedCacheTtlMs = 30m`).
- **Methods**:
  - `public DnsTcpConnectionPool(...)`: Validates options/logger/factory dependencies.
  - `public async Task<DnsQueryResult> QueryEndPointAsync(...)`: Executes query with RFC 6891 §6.2.2 plain-DNS fallback on `BADVERS`/`FORMERR`/`NOTIMP`.
  - `private async Task<DnsQueryResult> SendViaWorkerWithRetryAsync(...)`: Computes single `exchangeDeadlineTicks` across up to 2 attempts, propagates `DnsRequestContextAccessor.CurrentScopeObject`, captures RFC 7828 idle/close notifications, and distinguishes `MarkCallerCancelled()` vs `MarkTimedOut()`.
  - `private TcpServerWorker EnqueueToActiveOrReplacementWorker(...)`: Fast lock-free enqueue onto live worker or serialized replacement worker chained behind draining predecessor completion.
  - `private bool IsDsoKnownUnsupported(IPEndPoint endPoint)` & `private void MarkDsoUnsupported(IPEndPoint endPoint)`: Tracks DSO-unsupported upstreams across worker rebuilds.
  - `public IReadOnlyList<ConnectionSnapshot> GetSnapshots()`: Returns all active worker snapshots.
  - `public async ValueTask DisposeAsync()`: Tears down all active/draining workers inside `"ScopeType=Internal"`, `"InternalScope=DnsTcpConnectionPool.Shutdown"`.

### `internal sealed class TcpServerWorker` (`Transport/TcpServerWorker.cs`)
- **Purpose**: Dedicated single-reader `Channel<TcpQueryWorkItem>` worker owning a persistent upstream TCP socket, OS TCP keep-alive socket tuning, RFC 8490 DSO / configurable lightweight dummy DNS keep-alive queries, idle timeout clamping, 2-strike timeout reset, and response frame demultiplexing.
- **Public & Private Methods / Nested Enums**:
  - `public TcpServerWorker(...)`, `public void EnsureStarted()`, `public bool TryEnqueue(TcpQueryWorkItem item)`, `public void UpdateServerIdleTimeout(TimeSpan timeout, string source)`, `public void NotifyServerRequestedClose()`, `public void BeginShutdown()`, `public ConnectionSnapshot GetSnapshot()`.
  - `private async Task RunWorkerAsync()`: Runs under `"ScopeType=Internal"`, `"InternalScope=TcpServerWorker"`, waits for predecessor close, lazily opens sockets, drains queued items under captured client `RequestScope`, sweeps expired in-flight queries, resets sockets on 2 consecutive timeouts, evicts idle connections after `_localIdleTimeoutMs`, and executes keep-alive probes at clamped cadences.
  - `private long GetEffectiveIdleTimeoutMs(DsoSupportState dsoState)`: Maintains local retention `UpstreamIdleTimeout` when active probing (DSO or dummy query) is enabled, else caps by negotiated server timeout.
  - `private (KeepAliveProbeMode Mode, long IntervalMs) GetKeepAliveProbeModeAndInterval(DsoSupportState dsoState)`: Chooses RFC 8490 DSO vs configurable dummy DNS query and clamps interval below `2/3 * _serverIdleTimeoutMs` (min 1s) when upstream advertises a shorter idle window.
  - `private void SweepExpiredInFlightItems()`: Purges expired items and increments `_consecutiveTimeouts` on genuine non-probe timeouts.
  - `private async Task<(TcpClient Client, NetworkStream Stream)> OpenSocketAsync(CancellationToken shutdownToken)`: Establishes TCP socket with `NoDelay`, connect timeout, and OS TCP KeepAlive (`15s/5s/3`).
  - `private async Task<bool> DispatchQueryItemAsync(NetworkStream stream, TcpQueryWorkItem item, CancellationToken shutdownToken)`: Allocates unique TxId, writes 2-byte length-prefixed query frame, and updates reuse/keep-alive timestamps.
  - `private async Task<(DsoSupportState NextDsoState, bool SocketBroken)> SendKeepAliveProbeAsync(...)`: Dispatches RFC 8490 DSO or dummy query probe.
  - `private async Task<(DsoSupportState NextDsoState, bool SocketBroken)> SendDsoKeepAliveProbeAsync(...)`: Sends 24-byte RFC 8490 KeepAlive TLV under `InternalScope=TcpKeepAliveProbe`; marks DSO unsupported in pool on rejection/timeout/reset.
  - `private async Task<bool> SendDummyQueryKeepAliveAsync(NetworkStream stream, CancellationToken shutdownToken)`: Sends configured lightweight `RD=0` TCP DNS query (default `. NS`) under `InternalScope=TcpKeepAliveProbe`, falling back to non-EDNS if rejected and parsing RFC 7828 keepalive replies.
  - `private async Task ReadResponseFramesLoopAsync(NetworkStream stream, CancellationTokenSource deadCts)`: Reads 2-byte framed upstream responses under `InternalScope=TcpServerWorker.Reader` and resolves matching `_inFlight` items under their captured client scope.
  - `private ushort AllocateTxId(TcpQueryWorkItem item)` & `private ushort AllocateKeepAliveTxId()`: Cryptographic TxId assignment avoiding in-flight collisions.
  - `private void FailAllInFlight(Exception ex)`: Completes pending non-cancelled items on socket failure.
  - `private static async Task CleanupSocketAsync(TcpClient? client, CancellationTokenSource? readerCts, Task? readerTask)`: Safely cancels reader, closes socket, and awaits reader teardown.
  - Nested enums: `private enum DsoSupportState` (`Untested`, `Supported`, `Unsupported`) and `private enum KeepAliveProbeMode` (`None`, `Rfc8490Dso`, `DummyDnsQuery`).

---

## 9. `InfinityOfficialNetwork.Utilities.DnsServer.Resolution`

### `internal static class DnsNameUtil` (`Resolution/DnsNameUtil.cs`)
- **Purpose**: Domain name canonicalization, zone bailiwick comparison, RFC 1035 wire label parsing/escaping, and RFC 6672 DNAME prefix rewriting.
- **Methods**:
  - `public static string NormalizeFqdn(string domainName)`: Trims, normalizes root, converts Unicode via `IdnMapping`, lowercases, and canonicalizes backslash/decimal escapes via `ParseWireLabels` + `BuildCanonicalSuffixKey`.
  - `public static bool IsSubdomainOrEqual(string child, string parent)` & `IsStrictSubdomain(...)`: Checks label-boundary hierarchy respecting escaped dots.
  - `public static string? GetParentDomain(string domain)`: Returns parent cut or `null` for root.
  - `public static string SubstituteDname(string qname, string dnameOwner, string dnameTarget)`: Implements RFC 6672 target synthesis.
  - `public static byte[][] ParseWireLabels(string domainName)`: Unescapes `\DDD` and `\X` labels, converts IDN, and validates `<= 63B` label & `<= 255B` wire bounds.
  - `public static string BuildCanonicalSuffixKey(byte[][] labels, int startIndex)`: Formats lowercased escaped label suffix keys (`\032` for space).
  - `private static bool IsEscapedAt(string s, int index)`, `FindFirstUnescapedDot(string s)`, `IsAsciiDigit(char c)`: Escape-aware string scanners.

### `internal static class RootHints` (`Resolution/RootHints.cs`)
- **Purpose**: Provides hardcoded IANA root server hints (`a.root-servers.net` through `m.root-servers.net`, IPv4 + IPv6) so zero external/system DNS calls are needed to bootstrap iterative resolution.
- **Methods**:
  - `public static List<NsTarget> GetRootServers()`: Returns fresh list of all 13 root `NsTarget` entries.
  - `private static NsTarget Create(string host, string ipv4, string ipv6)`: Helper constructing `NsTarget`.

### `internal interface IDnsRecursiveResolver` (`Resolution/IDnsRecursiveResolver.cs`)
- **Purpose**: Resolver abstraction for `RD=0` local cache/referral replies and `RD=1` asynchronous resolution over TCP-only upstream connections.
- **Methods**: `ResolveNonRecursiveFromCacheOrReferral(...)`, `ResolveAsync(...)`, `GetActiveBackoffCount()`.

### `internal sealed class DnsRecursiveResolver : IDnsRecursiveResolver` (`Resolution/DnsRecursiveResolver.cs`)
- **Purpose**: Full standards-compliant recursive/forwarding resolver implementing SingleFlight deduplication, staggered speculative hedging, EWMA RTT server scoring, unreachable backoff, RFC 9156 ancestor prewarm, CNAME/DNAME chasing, bailiwick Answer/Authority filtering, RFC 4035 `DS` (Type 43) parent-zone targeting, and glueless NS lookup.
- **Methods & Nested Types**:
  - `public DnsRecursiveResolver(...)`: Validates options/cache/pool/logger and initializes predefined upstream list via `DnsServerOptionsValidator`.
  - `public int GetActiveBackoffCount()`: Prunes expired backoffs and returns count of penalized upstream IPs.
  - `public DnsMessage ResolveNonRecursiveFromCacheOrReferral(DnsQuerySpec spec, bool dnssecOk = false)`: Serves special-use RFC 6761/7686 domains, live cache hits, or cached zone referrals (`RCODE=0`) with glue without network queries.
  - `public async Task<RecursiveResolutionResult> ResolveAsync(...)`: Establishes `ResolutionId` scope, resolves special-use local domains, enforces `totalBudget`, invokes `ResolveWithChasingAsync`, and builds `RecursiveResolutionResult`.
  - `private bool TryResolveSpecialUseDomain(DnsQuerySpec spec, string normalizedQName, out DnsMessage? message)`: Handles `localhost` (loopback `127.0.0.1`/`::1`/SOA), `invalid` (`NXDOMAIN`+SOA), and `onion` (`NXDOMAIN`+SOA).
  - `private async Task<DnsMessage> ResolveWithChasingAsync(...)`: Executes iterative CNAME/DNAME chain resolution up to `MaxCnameDepth = 16`, handles inline chain completion (`TryResolveChainLocally`), checks inline/hop-0 `NXDOMAIN`+`CNAME` via `TryCheckInlineTerminalNxDomain`, filters direct answers by bailiwick (`FilterMessageToBailiwick`), and synthesizes DNAME chains.
  - `private static DnsMessage FilterMessageToBailiwick(DnsMessage msg, string answeringCut)`: Strips out-of-bailiwick Answer RRs when `answeringCut != "."`.
  - `private async Task<SingleFlightResult> ResolveSingleStepCoalescedAsync(...)`: Serves cache (with DNAME ancestor match) or coalesces concurrent top-level lookups via SingleFlight (`SingleFlightEntry`) with `RequestId` attribution.
  - `private bool TryLookupCacheWithDname(...)`: Checks exact cache hit or live ancestor DNAME synthesis.
  - `private async Task<SingleFlightResult> RunCoalescedLookupAndCleanupAsync(...)`: Executes SingleFlight lookup under an isolated budget CTS (`Math.Clamp(totalBudget, 15s, 45s)`) and cleans `_singleFlight` map on completion.
  - `private Task<SingleFlightResult> ExecuteModeLookupAsync(...)`: Routes between `ExecutePredefinedUpstreamLookupAsync` and `ExecuteIterativeLookupAsync`.
  - `private async Task<SingleFlightResult> ExecutePredefinedUpstreamLookupAsync(...)`: Forwards (`RD=1`) over TCP-only with hedging/RTT ranking and caches positive/chain/negative outcomes.
  - `private void CacheReachableChainCnamesAndDnames(...)`: Caches contiguous CNAME/DNAME chains returned by forwarding upstreams.
  - `private async Task<SingleFlightResult> ExecuteIterativeLookupAsync(...)`: Triggers RFC 9156 prewarm (skipped for `DS` leaf boundary), walks delegations from closest cut (parent zone when `qtype == 43` `DS`), queries zone NS candidates (`RD=0`), resolves uncached glueless NS hostnames on fallback, validates and caches positive/negative responses, and follows strict child referrals up to `MaxDelegationHops = 20`.
  - `private Task<(DnsMessage? Accepted, ...)> QueryZoneCandidatesAsync(...)`: Validates iterative acceptability (authoritative answer, referral, valid NXDOMAIN/NODATA SOA, or non-AA SOA fallback on last candidate).
  - `private async Task<(DnsMessage? Accepted, ...)> QueryCandidatesWithHedgingAsync(...)`: Launches primary candidate and optional staggered hedge candidate after `UpstreamHedgingDelay`, checking cancellation promptly and disposing runner-up CTS safely via `ObserveAndDisposeCts`.
  - `private async Task<EndpointAttemptResult> QueryOneEndpointAsync(...)`: Checks cancellation prior to `onSent()`, dispatches via `IDnsTcpConnectionPool.QueryEndPointAsync`, records EWMA RTT, or marks endpoint unreachable on transport error.
  - `private static void ObserveAndDisposeCts(Task task, CancellationTokenSource cts)`: Fault-observes background canceled hedge tasks and disposes their CTS only after completion.
  - `private void RecordEndpointSuccessRtt(IPEndPoint ep, double rttMs)` & `GetEstimatedRttScore(IPEndPoint ep)`: EWMA RTT scoring (`0.7 * prev + 0.3 * sample`) with jitter.
  - `private void CacheInBailiwickCnameAndDname(...)` & `CacheValidNegativeSoa(...)`: Enforces zone bailiwick before caching aliases or negative SOA proofs.
  - `private async Task<int> PrewarmSharedAncestorDelegationsAsync(...)` & `RunPrewarmDelegationStepAsync(...)`: Prewarms top 3 ancestor zone delegations inside `InternalScope=Rfc9156AncestorPrewarm`.
  - `private static bool IsMatchingRrsig(DnsResourceRecord rr, ushort coveredType)`: Matches `RRSIG` Type Covered field.
  - `private static bool TryCheckInlineTerminalNxDomain(...)` & `TryResolveChainLocally(...)`: Walks inline answer CNAMEs within bailiwick.
  - `private (string ZoneCut, List<NsTarget> Servers) FindClosestDelegation(string qname, ushort qtype = 0)`: Searches ancestor delegation cuts upward (starting at parent when `qtype == 43`), falling back to `RootHints.GetRootServers()`.
  - `private async Task<(List<IPEndPoint> EndPoints, bool HasUncachedNsNames)> ResolveZoneEndPointsAsync(...)`: Gathers IPv4/IPv6 glue and cached A/AAAA NS addresses, or recursively resolves glueless NS names (`nsDepth < 4`) protected by cycle guard, sorted by backoff and EWMA RTT.
  - `private bool IsUsableNameserverIp(IPAddress rawIp, int port)`: Blocks `0.0.0.0`, `::`, broadcast, multicast, link-local, RFC 1918/CGNAT/ULA (unless `AllowPrivateNameserverIps`), loopback (unless `AllowLoopbackNameserverIps`), and self-loop port matches.
  - `private void MarkEndpointUnreachable(IPEndPoint ep, Exception ex)` & `IsBackedOff(IPEndPoint ep, long nowTicks)`: Manages endpoint backoff penalty window.
  - `private bool TryExtractReferral(...)`: Extracts strictly deeper in-bailiwick NS referrals (refusing `chosenCut == currentQName` descent on `DS` Type 43) and caches glue A/AAAA records.
  - `private static DnsResourceRecord BuildSyntheticSoa(...)` & `BuildSyntheticMessage(...)`: Constructs RFC-valid synthetic messages and SOAs.
  - Private nested types: `EndpointAttemptResult`, `SingleFlightKey`, `SingleFlightEntry` (`SingleFlightEntry(...)`, `TryClaimLeaderMetrics()`), `SingleFlightResult`, `ResolutionMetrics`.

---

## 10. `InfinityOfficialNetwork.Utilities.DnsServer.Hosting`

### `internal sealed class DnsServerTelemetryService : BackgroundService` (`Hosting/DnsServerTelemetryService.cs`)
- **Purpose**: Emits periodic server metrics (active upstream workers, cache partition occupancy, endpoint backoffs) and Release/DEBUG per-worker snapshots inside an `Internal` log scope.
- **Methods**:
  - `public DnsServerTelemetryService(...)`: Guards pool, cache, resolver, options, and logger dependencies.
  - `protected override async Task ExecuteAsync(CancellationToken stoppingToken)`: Opens `ScopeType=Internal`, `InternalScope=DnsServerTelemetryService`, ticks at `TelemetryIntervalSeconds`, logs aggregate counts when `Verbose` or `LogLevel.Debug` is enabled, and logs detailed per-worker snapshots at `LogLevel.Debug`.

### `internal sealed class DnsServerHost : IHostedService, IAsyncDisposable` (`Hosting/DnsServerHost.cs`)
- **Purpose**: Dual-stack UDP & TCP client DNS server host dispatching concurrent queries cleanly to `IDnsRecursiveResolver`.
- **Contract**: Uses `ExecutionContext.SuppressFlow()` across accept-loop/handler spawns so `Internal` loop scopes never leak into client `Request` scopes; uses atomic reference-counted participant cleanup (`activeParticipants`) on client TCP connections so `writeLock`, `perConnPipelineLimit`, `stream`, and `client` never suffer `ObjectDisposedException` races during shutdown or timeout.
- **Methods**:
  - `public DnsServerHost(...)`: Parses `BindHost` IP and initializes global client and TCP connection semaphores.
  - `public Task StartAsync(CancellationToken cancellationToken)`: Binds UDP (with IPv6 `DualMode` and Windows `SIO_UDP_CONNRESET` suppression) and TCP (`DualMode`, `NoDelay`, backlog 512) inside `InternalScope=DnsServerHost.Start`, then launches accept loops with suppressed flow.
  - `public async Task StopAsync(CancellationToken cancellationToken)`: Cancels accept loops, closes sockets, awaits accept loops, and drains `_activeTasks` up to 5 seconds inside `InternalScope=DnsServerHost.Stop`.
  - `private async Task RunUdpAcceptLoopAsync(CancellationToken cancellationToken)`: Receives UDP datagrams inside `InternalScope=RunUdpAcceptLoopAsync`, drops invalid source IPs, and spawns isolated `HandleUdpQuerySafeAsync` tasks.
  - `private async Task RunTcpAcceptLoopAsync(CancellationToken cancellationToken)`: Accepts TCP clients inside `InternalScope=RunTcpAcceptLoopAsync`, enforces source IP and `MaxConcurrentTcpConnections` limits, and spawns isolated `HandleTcpClientSafeAsync` tasks.
  - `private async Task HandleUdpQuerySafeAsync(...)`: Enforces `_clientConcurrencyLimit` (returning `SERVFAIL` if saturated), pushes `Request` scope, runs `ProcessQueryPacketAsync`, and sends UDP response.
  - `private async Task HandleTcpClientSafeAsync(TcpClient client, long connId, CancellationToken serverToken)`: Reads 2-byte length-prefixed client frames with idle timeout (`ServerTcpIdleTimeoutSeconds`), 10s slowloris payload timeout, and per-connection pipeline limit, coordinating resource disposal strictly via `activeParticipants` ref-counting and `ReleaseParticipantAndMaybeDispose()`.
  - `private async Task HandleTcpFrameSafeAsync(...)`: Pushes `RequestId` logger delta scope (preserving full `CurrentScopeObject` metadata), enforces global concurrency gate, executes `ProcessQueryPacketAsync`, writes framed reply via `WriteTcpFramedResponseAsync`, removes `reqId` from `inFlightClientTasks`, releases semaphores, and triggers participant cleanup.
  - `private async Task WriteTcpFramedResponseAsync(...)`: Validates `<= 65535` bytes and writes 2-byte big-endian length-prefixed payload under `writeLock`.
  - `private async Task<byte[]> ProcessQueryPacketAsync(...)`: Parses client request, appends `DnsTxId`/`QName`/`QType`/`QClass`/`RD`/`DO` scope metadata, enforces RFC 1035/6891/7828 gates (`NOTIMP`, `BADVERS`, `FORMERR`, `REFUSED`), calls `ResolveNonRecursiveFromCacheOrReferral` (`RD=0`) or `ResolveAsync` (`RD=1`), serializes via `DnsWireProtocol.BuildWireResponse`, and logs audit summary or `SERVFAIL`.
  - `private byte[] BuildAndLogErrorResponse(...)`: Builds EDNS-aware wire error responses and emits error summary log.
  - `private static bool IsValidClientSourceEndPoint(IPEndPoint ep)`: Rejects port 0, unspecified, broadcast, multicast, and `0.0.0.0/8` client sources.
  - `private void TrackBackgroundTask(Task task)`: Tracks tasks in `_activeTasks` and handles synchronous task completion cleanly to avoid stale entries.
  - `public async ValueTask DisposeAsync()`: Invokes `StopAsync` and disposes semaphores and server CTS.
