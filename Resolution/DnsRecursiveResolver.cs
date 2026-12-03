#nullable enable

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

/// <summary>
/// Thread-safe DNS resolver supporting conditional domain/reverse routing (<see cref="DnsRoutingMatcher"/>),
/// <see cref="DnsResolutionMode.RecursiveFromRoots"/> (iterative from IANA Root Hints), and
/// <see cref="DnsResolutionMode.PredefinedUpstream"/> (forwarding to configured IP endpoints),
/// using simultaneous multi-server upstream querying, optional UDP-first transport with 500ms fallback to persistent
/// pooled TCP (<see cref="IDnsTcpConnectionPool"/>), EWMA SRTT server ranking, per-server health tickers,
/// RFC 2181/9471 bailiwick validation, full IANA-root-anchored DNSSEC validation, priority-only zone scraping,
/// RFC 6672 <c>DNAME</c> synthesis, RFC 6761/7686 special-use local domains, and RFC 2308 negative caching.
/// Never invokes system DNS resolution.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Implements the complete recursive, routed, and forwarding DNS resolution state machine over
/// UDP-first/TCP-fallback or TCP-only upstream connections with zero system DNS dependencies.
/// </para>
/// <para>
/// <b>Contract:</b> Bounds every client lookup by <c>totalBudget</c>, enforces global <c>EnableIPv6</c> and <c>Dnssec.Enabled</c>
/// policies, enforces loop guards across CNAME/DNAME chasing and glueless NS dependencies, strips out-of-bailiwick injected
/// answers/SOAs, cryptographically verifies signed DNSSEC responses via <see cref="IDnssecValidator"/> when enabled,
/// keeps first-query latency low by delegating full zone RR-type scraping strictly to the priority-domain background channel
/// worker, and shares live work via <see cref="SingleFlightEntry"/> coalescing without corrupting per-request log scopes.
/// </para>
/// </remarks>
internal sealed partial class DnsRecursiveResolver : IDnsRecursiveResolver
{
    private const int MaxCnameDepth = 16;
    private const int MaxDelegationHops = 24;
    private const int MaxNsResolutionDepth = 6;
    private const int UdpFallbackToTcpDelayMs = 500;

    private readonly IDnsTcpConnectionPool _pool;
    private readonly IDnsRecordCache _cache;
    private readonly IDnssecValidator _dnssecValidator;
    private readonly DnsRoutingMatcher _routingMatcher;
    private readonly DnsServerOptions _options;
    private readonly IPAddress _selfBindIp;
    private readonly IReadOnlyList<IPEndPoint> _predefinedUpstreamEndPoints;
    private readonly ILogger<DnsRecursiveResolver> _logger;

    private readonly ConcurrentDictionary<IPEndPoint, long> _unreachableBackoffUntil = new();
    private readonly ConcurrentDictionary<IPEndPoint, double> _endpointRttMs = new();
    private readonly ConcurrentDictionary<IPEndPoint, UpstreamEndpointStats> _upstreamStats = new();
    private readonly ConcurrentDictionary<SingleFlightKey, SingleFlightEntry> _inFlightLookups = new();
    private long _nextResolutionSeq;

    /// <summary>
    /// Initializes a new <see cref="DnsRecursiveResolver"/> bound to the TCP connection pool, record cache, DNSSEC validator, and routing matcher.
    /// </summary>
    /// <param name="pool">Upstream TCP connection pool.</param>
    /// <param name="cache">DNS RRSet, negative, delegation, and priority-tracking cache.</param>
    /// <param name="dnssecValidator">Cryptographic DNSSEC validator anchored at IANA Root KSKs.</param>
    /// <param name="routingMatcher">Compiled conditional domain and reverse-DNS routing rule matcher.</param>
    /// <param name="options">Configured server options.</param>
    /// <param name="logger">Structured logger for resolution, routing, DNSSEC, scraping, and transport diagnostics.</param>
    public DnsRecursiveResolver(
        IDnsTcpConnectionPool pool,
        IDnsRecordCache cache,
        IDnssecValidator dnssecValidator,
        DnsRoutingMatcher routingMatcher,
        IOptions<DnsServerOptions> options,
        ILogger<DnsRecursiveResolver> logger)
    {
        _pool = pool ?? throw new ArgumentNullException(nameof(pool));
        _cache = cache ?? throw new ArgumentNullException(nameof(cache));
        _dnssecValidator = dnssecValidator ?? throw new ArgumentNullException(nameof(dnssecValidator));
        _routingMatcher = routingMatcher ?? throw new ArgumentNullException(nameof(routingMatcher));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _selfBindIp = IPAddress.TryParse(_options.Listener.BindHost, out IPAddress? parsed)
            ? (parsed.IsIPv4MappedToIPv6 ? parsed.MapToIPv4() : parsed)
            : IPAddress.Loopback;

        // Parse validated IP-only predefined upstreams at startup (respecting EnableIPv6); never perform hostname DNS lookups.
        var predefined = new List<IPEndPoint>();
        if (_options.Resolution.PredefinedUpstreamServers is not null)
        {
            foreach (string raw in _options.Resolution.PredefinedUpstreamServers)
            {
                if (DnsServerOptionsValidator.TryParseUpstreamIpEndPoint(raw, out IPEndPoint? ep) && ep is not null)
                {
                    IPAddress ip = ep.Address.IsIPv4MappedToIPv6 ? ep.Address.MapToIPv4() : ep.Address;
                    if (_options.EnableIPv6 || ip.AddressFamily != AddressFamily.InterNetworkV6)
                    {
                        predefined.Add(new IPEndPoint(ip, ep.Port));
                    }
                }
            }
        }
        _predefinedUpstreamEndPoints = predefined.Distinct().ToList();
    }

    /// <summary>Logs non-recursive (RD=0) local response served for a special-use domain.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "RD=0 special-use local response returned for {QName} {QType}.")]
    private partial void LogRd0SpecialUse(string qname, string qtype);

    /// <summary>Logs non-recursive (RD=0) positive answer hit served directly from cache.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "RD=0 positive cache hit for {QName} {QType} (Dnssec={Dnssec}).")]
    private partial void LogRd0PositiveHit(string qname, string qtype, DnssecStatus dnssec);

    /// <summary>Logs non-recursive (RD=0) NXDOMAIN hit served directly from cache.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "RD=0 NXDOMAIN cache hit for {QName} (Dnssec={Dnssec}).")]
    private partial void LogRd0NxDomainHit(string qname, DnssecStatus dnssec);

    /// <summary>Logs non-recursive (RD=0) NODATA hit served directly from cache.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "RD=0 NODATA cache hit for {QName} {QType} (Dnssec={Dnssec}).")]
    private partial void LogRd0NoDataHit(string qname, string qtype, DnssecStatus dnssec);

    /// <summary>Logs non-recursive (RD=0) cache miss falling back to root referral in predefined upstream mode.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "RD=0 cache miss in PredefinedUpstream mode for {QName}; returning root referral without querying upstream.")]
    private partial void LogRd0PredefinedMiss(string qname);

    /// <summary>Logs non-recursive (RD=0) cached delegation referral synthesized for a client.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "RD=0 returning referral for {QName} at zone cut '{ZoneCut}' ({NsCount} NS, {GlueCount} Glue).")]
    private partial void LogRd0Referral(string qname, string zoneCut, int nsCount, int glueCount);

    /// <summary>Logs local resolution of an RFC 6761/7686 special-use domain.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Resolved special-use domain '{QName}' ({QType}) locally per RFC 6761/7686.")]
    private partial void LogSpecialUseResolved(string qname, string qtype);

    /// <summary>Logs rejection of a DNSSEC-Bogus response returning SERVFAIL when CD=0.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "Returning SERVFAIL for '{QName}' {QType}: DNSSEC validation failed (Bogus) and CD=0.")]
    private partial void LogDnssecBogusServfail(string qname, string qtype);

    /// <summary>Logs pass-through of a DNSSEC-Bogus response with AD=0 per client CD=1.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "Allowing Bogus DNSSEC data for '{QName}' {QType} with AD=0 because client set CD=1.")]
    private partial void LogDnssecBogusAllowedCd(string qname, string qtype);

    /// <summary>Logs client resolution budget timeout.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "DNS resolution timed out after {BudgetSeconds}s for {QName} {QType}.")]
    private partial void LogResolutionTimedOut(double budgetSeconds, string qname, string qtype);

    /// <summary>Logs completion of a background priority pre-expiry record refresh.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Priority background refresh completed for ({QName}, {QType}): RCode={RCode}, Dnssec={Dnssec}, Queries={Queries}, Server={Server}.")]
    private partial void LogPriorityRefreshCompleted(string qname, string qtype, string rcode, DnssecStatus dnssec, int queries, string server);

    /// <summary>Logs initiation of a non-recursive background all-type domain scrape.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Starting background non-recursive scrape of {Count} uncached RR types for exact domain '{Domain}' (BudgetMs={BudgetMs}ms).")]
    private partial void LogDomainScrapeStarting(int count, string domain, long budgetMs);

    /// <summary>Logs early termination of a background domain scrape after confirming domain-wide NXDOMAIN.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Background domain scrape short-circuited for '{Domain}' after confirming NXDOMAIN.")]
    private partial void LogDomainScrapeNxDomainStop(string domain);

    /// <summary>Logs completion summary for a background non-recursive domain scrape.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Completed background domain scrape for '{Domain}': Scraped={Scraped}, Queries={Queries}, ElapsedMs={ElapsedMs}ms.")]
    private partial void LogDomainScrapeCompleted(string domain, int scraped, int queries, long elapsedMs);

    /// <summary>Logs a non-fatal upstream failure for an individual RR type during background domain scraping.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Background scrape query skipped/failed for ({Domain}, {QType}): {ErrorType} - {Message}")]
    private partial void LogDomainScrapeTypeFailed(string domain, string qtype, string errorType, string message);

    /// <summary>Logs detection of a CNAME/DNAME alias cycle during iterative chase.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "CNAME/DNAME alias loop detected at '{Target}' while resolving '{InitialQName}'.")]
    private partial void LogAliasLoopDetected(string target, string initialQName);

    /// <summary>Logs terminal in-bailiwick NXDOMAIN following an inline CNAME chain.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Confirmed in-bailiwick terminal NXDOMAIN at '{TerminalTarget}' after CNAME chain.")]
    private partial void LogInlineTerminalNxDomain(string? terminalTarget);

    /// <summary>Logs continuing an out-of-bailiwick CNAME chase after a parent returned NXDOMAIN on the target.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Continuing CNAME chase after out-of-bailiwick NXDOMAIN to '{NextTarget}'.")]
    private partial void LogContinuingOutOfBailiwickCname(string nextTarget);

    /// <summary>Logs advancing to the next CNAME hop during resolution.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Following CNAME hop #{Hop}: '{Source}' -> '{Target}'.")]
    private partial void LogFollowingCnameHop(int hop, string source, string target);

    /// <summary>Logs RFC 6672 DNAME query target synthesis during resolution.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Applying RFC 6672 DNAME '{Owner}' -> '{Target}': rewriting '{QName}' -> '{SynthesizedTarget}'.")]
    private partial void LogApplyingDnameSynthesis(string owner, string target, string qname, string synthesizedTarget);

    /// <summary>Logs aborting alias chasing after reaching the maximum hop ceiling.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "Exceeded maximum CNAME/DNAME hop depth ({MaxDepth}) resolving '{QName}'.")]
    private partial void LogExceededCnameDepth(int maxDepth, string qname);

    /// <summary>Logs a cache hit consumed during lookup resolution.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Cache HIT for ({QName}, {QType}, {QClass}, DO={DoFlag}, Dnssec={Dnssec}) -> {Kind}.")]
    private partial void LogCacheHit(string qname, string qtype, string qclass, bool doFlag, DnssecStatus dnssec, string kind);

#if DEBUG
    /// <summary>Logs a cache miss triggering upstream resolution (DEBUG builds only).</summary>
    [LoggerMessage(Level = LogLevel.Trace, Message = "Cache MISS for ({QName}, {QType}, {QClass}, DO={DoFlag}) at nsDepth={NsDepth}.")]
    private partial void LogCacheMiss(string qname, string qtype, string qclass, bool doFlag, int nsDepth);
#endif

    /// <summary>Logs nested lookup execution bypassing SingleFlight coalescing to avoid self-deadlocks.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Executing direct upstream lookup (bypassing SingleFlight) for ({QName}, {QType}, nsDepth={NsDepth}).")]
    private partial void LogDirectLookupBypassSingleFlight(string qname, string qtype, int nsDepth);

    /// <summary>Logs coalescing a concurrent lookup onto an existing in-flight SingleFlight leader.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "SingleFlight FOLLOWER coalesced onto active flight initiated by RequestId={LeaderRequestId} for ({QName}, {QType}, DO={DoFlag}).")]
    private partial void LogSingleFlightFollower(object? leaderRequestId, string qname, string qtype, bool doFlag);

    /// <summary>Logs starting a new in-flight SingleFlight leader lookup.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "SingleFlight LEADER initiated for ({QName}, {QType}, DO={DoFlag}).")]
    private partial void LogSingleFlightLeader(string qname, string qtype, bool doFlag);

    /// <summary>Logs failure when all configured predefined upstream servers fail to answer a query.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "All {Count} predefined upstream DNS servers failed resolving '{QName}': {Reason}")]
    private partial void LogAllPredefinedUpstreamsFailed(int count, string qname, string reason);

    /// <summary>Logs successful response receipt from a predefined upstream resolver.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Predefined upstream {Server} answered '{QName}' {QType}: RCode={RCode}, AN={An}, NS={Ns}, AR={Ar}")]
    private partial void LogPredefinedUpstreamAnswered(IPEndPoint server, string qname, string qtype, string rcode, int an, int ns, int ar);

    /// <summary>Logs rejection of DNSSEC-Bogus response from a predefined upstream resolver before cache storage.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC validation returned Bogus for predefined upstream answer ({QName}, {QType}); skipping cache store.")]
    private partial void LogPredefinedDnssecBogus(string qname, string qtype);

    /// <summary>Logs entry into iterative resolution starting from the deepest cached zone cut.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Starting iterative resolution for '{QName}' {QType} from closest zone cut '{ZoneCut}' ({NsCount} servers, nsDepth={NsDepth}).")]
    private partial void LogIterativeStarting(string qname, string qtype, string zoneCut, int nsCount, int nsDepth);

    /// <summary>Logs absence of usable or permitted nameserver IP addresses for a zone cut.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "No usable/reachable nameserver IPs for zone '{ZoneCut}' while resolving '{QName}'.")]
    private partial void LogNoReachableZoneIps(string zoneCut, string qname);

    /// <summary>Logs fallback to resolving uncached glueless NS hostnames after initial candidate failures.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "All {Count} initial endpoints failed for zone '{ZoneCut}'; resolving remaining glueless NS hostnames...")]
    private partial void LogFallingBackToGluelessNs(int count, string zoneCut);

    /// <summary>Logs exhaustive failure of all candidate nameservers for a zone cut.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "All candidate nameservers for zone '{ZoneCut}' failed resolving '{QName}': {Reason}")]
    private partial void LogAllZoneServersFailed(string zoneCut, string qname, string reason);

    /// <summary>Logs acceptance of a valid answer or referral from an iterative nameserver.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Accepted response from {Server} (Zone='{ZoneCut}'): RCode={RCode}, AA={AA}, AN={An}, NS={Ns}, AR={Ar}")]
    private partial void LogIterativeResponseAccepted(IPEndPoint server, string zoneCut, string rcode, bool aa, int an, int ns, int ar);

    /// <summary>Logs descending a zone delegation referral hop during iterative resolution.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Referral followed: '{OldCut}' -> '{NewCut}' ({NsCount} servers).")]
    private partial void LogReferralFollowed(string oldCut, string? newCut, int nsCount);

    /// <summary>Logs DNSSEC-Bogus outcome for an authoritative answer prior to cache omission.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC validation returned Bogus for authoritative response ({QName}, {QType}, Zone='{ZoneCut}'); skipping cache store.")]
    private partial void LogIterativeDnssecBogus(string qname, string qtype, string zoneCut);

    /// <summary>Logs exceeding the iterative delegation hop cap.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Exceeded maximum delegation hops ({MaxHops}) resolving '{QName}'.")]
    private partial void LogExceededDelegationHops(int maxHops, string qname);

    /// <summary>Logs fallback acceptance of a non-AA negative SOA response after authoritative attempts.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Accepting last-resort non-AA SOA response from {UpstreamEndPoint} for '{QName}'.")]
    private partial void LogAcceptedLastResortNonAaSoa(IPEndPoint upstreamEndPoint, string qname);

    /// <summary>Logs dispatching an upstream query to a specific endpoint.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Querying {UpstreamEndPoint} (Zone='{ZoneCut}') for '{QName}' {QType} (RD={RD}, EDNS={Edns}, DO={DoFlag}, CD={CD}).")]
    private partial void LogQueryingEndpoint(IPEndPoint upstreamEndPoint, string zoneCut, string qname, string qtype, bool rd, bool edns, bool doFlag, bool cd);

    /// <summary>Logs upstream UDP fallback to persistent pooled TCP.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Upstream UDP to {UpstreamEndPoint} for '{QName}' falling back to TCP ({Reason}).")]
    private partial void LogUpstreamUdpFallbackTcp(IPEndPoint upstreamEndPoint, string qname, string reason);

    /// <summary>Logs late UDP response winning after parallel TCP connection open already began.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Upstream UDP response from {UpstreamEndPoint} for '{QName}' arrived after parallel TCP open started; returning UDP immediately while TCP finishes opening.")]
    private partial void LogUpstreamUdpWonAfterTcpStarted(IPEndPoint upstreamEndPoint, string qname);

    /// <summary>Logs rejection of an IPv6 nameserver IP while IPv6 support is disabled.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Excluded IPv6 nameserver IP {Ip} because EnableIPv6 is false.")]
    private partial void LogRejectedDisabledIpv6Ns(IPAddress ip);

    /// <summary>Logs rejection of an unsuitable or failed upstream nameserver response during candidate iteration.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Nameserver {UpstreamEndPoint} (Zone='{ZoneCut}') response rejected for '{QName}': {Reason}")]
    private partial void LogUpstreamResponseRejected(IPEndPoint upstreamEndPoint, string zoneCut, string qname, string reason);

    /// <summary>Logs discovery of additional RR types enumerated from a zone NSEC TypeBitMaps field during scraping.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "NSEC type-bitmap enumeration for '{Domain}' added {AddedCount} extra RR types (TotalScheduled={TotalCount}).")]
    private partial void LogDomainScrapeDecodedNsecTypes(string domain, int addedCount, int totalCount);

    /// <summary>Logs serving a cached NXDOMAIN fast-path response to an ANY (255) query.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Cache HIT (ANY NXDOMAIN fast-path) for ({QName}, DO={DoFlag}, Dnssec={Dnssec}).")]
    private partial void LogSingleStepAnyNxDomainHit(string qname, bool doFlag, DnssecStatus dnssec);

    /// <summary>Logs matching a conditional domain or reverse-DNS routing rule before standard resolution.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Matched conditional routing rule '{RuleName}' for '{QName}' {QType} -> {EndpointCount} endpoint(s) (RD={RD}, BypassDnssec={BypassDnssec}).")]
    private partial void LogMatchedRoutingRule(string ruleName, string qname, string qtype, int endpointCount, bool rd, bool bypassDnssec);

    /// <summary>Logs failure when every endpoint configured on a matched conditional routing rule fails.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "All {Count} endpoints for routing rule '{RuleName}' failed resolving '{QName}': {Reason}")]
    private partial void LogAllRoutedUpstreamsFailed(string ruleName, int count, string qname, string reason);

    /// <summary>Logs successful response receipt from a conditional route upstream server.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Routed upstream [{RuleName}] {Server} answered '{QName}' {QType}: RCode={RCode}, AN={An}, NS={Ns}, AR={Ar}")]
    private partial void LogRoutedUpstreamAnswered(string ruleName, IPEndPoint server, string qname, string qtype, string rcode, int an, int ns, int ar);

    /// <summary>Logs rejection of a DNSSEC-Bogus response returned by a conditional route endpoint.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC validation returned Bogus for routed rule '{RuleName}' answer ({QName}, {QType}); skipping cache store.")]
    private partial void LogRoutedDnssecBogus(string ruleName, string qname, string qtype);

    /// <summary>Logs caching an authoritative SOA-less negative response using configured fallback negative TTL.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Cached fallback negative entry (NxDomain={IsNxDomain}, FallbackTtl={FallbackSeconds}s) for ({QName}, {QType}) without SOA.")]
    private partial void LogFallbackNegativeCached(string qname, string qtype, bool isNxDomain, uint fallbackSeconds);

    /// <summary>Logs rejection of an out-of-bailiwick SOA record inside a negative response.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "Rejected out-of-bailiwick SOA in negative response for '{QName}' from zone '{ZoneCut}'.")]
    private partial void LogRejectedOutOfBailiwickSoa(string qname, string zoneCut);

    /// <summary>Logs resolving glueless nameserver hostnames for a zone cut.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Resolving glueless NS hostnames for zone '{ZoneCut}' (nsDepth={NsDepth}, UncachedCount={Count}, Force={Force}).")]
    private partial void LogResolvingGluelessNs(string zoneCut, int nsDepth, int count, bool force);

    /// <summary>Logs skipping cyclic glueless nameserver recursion.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Skipping cyclic NS resolution for '{NsHost}'.")]
    private partial void LogSkippingCyclicNs(string nsHost);

    /// <summary>Logs non-fatal failure resolving a glueless nameserver hostname.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Failed resolving glueless nameserver '{NsHost}' for zone '{ZoneCut}': {ErrorType} - {Message}")]
    private partial void LogGluelessNsFailed(string nsHost, string zoneCut, string errorType, string message);

    /// <summary>Logs SSRF rejection of an unspecified or broadcast nameserver IP address.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "Rejected unspecified/broadcast nameserver IP {Ip}.")]
    private partial void LogRejectedUnspecifiedNsIp(IPAddress ip);

    /// <summary>Logs self-loop rejection targeting the server's own listener endpoint.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "Rejected self-referential nameserver endpoint {Ip}:{Port}.")]
    private partial void LogRejectedSelfNsEndpoint(IPAddress ip, int port);

    /// <summary>Logs SSRF rejection of a loopback nameserver glue address.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "Rejected loopback nameserver glue IP {Ip}.")]
    private partial void LogRejectedLoopbackNsIp(IPAddress ip);

    /// <summary>Logs SSRF rejection of non-routable or multicast IPv4 nameserver glue.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "Rejected non-routable/multicast IPv4 nameserver IP {Ip}.")]
    private partial void LogRejectedNonRoutableIpv4Ns(IPAddress ip);

    /// <summary>Logs SSRF rejection of private RFC 1918 or CGNAT IPv4 nameserver glue.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "Rejected private RFC1918/CGNAT nameserver IP {Ip}.")]
    private partial void LogRejectedPrivateIpv4Ns(IPAddress ip);

    /// <summary>Logs SSRF rejection of multicast or link-local IPv6 nameserver glue.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "Rejected multicast/link-local IPv6 nameserver IP {Ip}.")]
    private partial void LogRejectedMulticastLinkLocalIpv6Ns(IPAddress ip);

    /// <summary>Logs SSRF rejection of IPv6 Unique Local Address nameserver glue.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "Rejected IPv6 ULA nameserver IP {Ip}.")]
    private partial void LogRejectedIpv6UlaNs(IPAddress ip);

    /// <summary>Logs applying temporary reachability backoff penalty to an upstream endpoint.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Marking nameserver {EndPoint} unreachable for {BackoffSeconds}s due to {ErrorType}: {Message}")]
    private partial void LogMarkedEndpointUnreachable(IPEndPoint endPoint, double backoffSeconds, string errorType, string message);

    /// <summary>
    /// Counts active unreachable-endpoint backoff entries while pruning any expired backoffs atomically.
    /// </summary>
    /// <returns>Number of currently backed-off nameserver endpoints.</returns>
    public int GetActiveBackoffCount()
    {
        long now = Environment.TickCount64;
        int count = 0;
        foreach (KeyValuePair<IPEndPoint, long> kvp in _unreachableBackoffUntil)
        {
            if (now < kvp.Value) count++;
            else _unreachableBackoffUntil.TryRemove(kvp);
        }
        return count;
    }

    /// <summary>
    /// Returns an ordered snapshot of cumulative per-upstream-server success and failure health tickers.
    /// </summary>
    /// <returns>Snapshot list of <see cref="UpstreamEndpointStats"/> sorted by endpoint string.</returns>
    public IReadOnlyList<UpstreamEndpointStats> GetUpstreamEndpointStatsSnapshot() =>
        _upstreamStats.Values
            .OrderBy(static s => s.EndPoint.ToString(), StringComparer.Ordinal)
            .ToList();

    /// <summary>
    /// Atomically retrieves or registers the <see cref="UpstreamEndpointStats"/> ticker instance for <paramref name="endPoint"/>.
    /// </summary>
    private UpstreamEndpointStats GetOrCreateUpstreamStats(IPEndPoint endPoint) =>
        _upstreamStats.GetOrAdd(endPoint, static ep => new UpstreamEndpointStats(ep));

    /// <summary>
    /// Handles a non-recursive (<c>RD=0</c>) request purely from local special-use zones, live cache entries
    /// (including cached namespace enrichment), or the closest cached delegation referral, never opening upstream connections.
    /// </summary>
    /// <param name="spec">Normalized DNS question specification.</param>
    /// <param name="dnssecOk">Whether cached DNSSEC records should be exposed in the response (<c>DO=1</c>).</param>
    /// <returns>Constructed <see cref="DnsMessage"/> response.</returns>
    public DnsMessage ResolveNonRecursiveFromCacheOrReferral(DnsQuerySpec spec, bool dnssecOk = false)
    {
        ArgumentNullException.ThrowIfNull(spec);

        string normalized = DnsNameUtil.NormalizeFqdn(spec.DomainName);
        bool effectiveDnssecOk = _options.Dnssec.Enabled;
        bool clientDnssecOk = _options.Dnssec.Enabled && dnssecOk;

        // Track top-level domain request in lifetime ticker for priority promotion.
        _cache.RecordDomainRequest(normalized, spec.QType, spec.QClass, effectiveDnssecOk);

        // Serve RFC 6761/7686 special-use local domains first when enabled.
        if (_options.Resolution.EnableSpecialUseLocalDomains &&
            TryResolveSpecialUseDomain(spec, normalized, out DnsMessage? specialMsg))
        {
            LogRd0SpecialUse(normalized, DnsTypes.FormatRecordType(spec.QType));
            return specialMsg!;
        }

        // Return immediate NOERROR NODATA for AAAA (28) queries when IPv6 is globally disabled.
        if (!_options.EnableIPv6 && spec.QType == 28)
        {
            return BuildSyntheticMessage(
                spec,
                Array.Empty<DnsResourceRecord>(),
                Array.Empty<DnsResourceRecord>(),
                rcode: 0,
                dnssecStatus: _options.Dnssec.Enabled ? DnssecStatus.Insecure : DnssecStatus.Indeterminate);
        }

        // Fast-path ANY queries hitting a cached domain-wide NXDOMAIN.
        if (spec.QType == 255 && _cache.TryGetNxDomain(normalized, spec.QClass, effectiveDnssecOk, out CachedRecordResult? anyNx))
        {
            LogRd0NxDomainHit(normalized, anyNx!.DnssecStatus);
            return FilterMessageToClientDo(
                BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), anyNx.AuthorityRecords, 3, dnssecStatus: anyNx.DnssecStatus),
                spec.QType,
                clientDnssecOk);
        }

        // Check exact positive or negative cache entries for non-ANY queries.
        if (spec.QType != 255 && _cache.TryGetEntry(normalized, spec.QType, spec.QClass, effectiveDnssecOk, out CachedRecordResult? cached))
        {
            if (cached!.Kind == CachedResultKind.Positive && !cached.IsCnameAlias)
            {
                LogRd0PositiveHit(normalized, DnsTypes.FormatRecordType(spec.QType), cached.DnssecStatus);

                DnsMessage baseMsg = FilterMessageToClientDo(
                    BuildSyntheticMessage(spec, cached.Records, cached.AuthorityRecords, 0, dnssecStatus: cached.DnssecStatus),
                    spec.QType,
                    clientDnssecOk);

                return _options.Cache.MaximizeNamespaceResponses
                    ? EnrichMessageWithNamespaceRecords(normalized, spec, baseMsg, clientDnssecOk)
                    : baseMsg;
            }

            if (cached.Kind == CachedResultKind.NxDomain)
            {
                LogRd0NxDomainHit(normalized, cached.DnssecStatus);
                return FilterMessageToClientDo(
                    BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), cached.AuthorityRecords, 3, dnssecStatus: cached.DnssecStatus),
                    spec.QType,
                    clientDnssecOk);
            }

            if (cached.Kind == CachedResultKind.NoData)
            {
                LogRd0NoDataHit(normalized, DnsTypes.FormatRecordType(spec.QType), cached.DnssecStatus);
                return FilterMessageToClientDo(
                    BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), cached.AuthorityRecords, 0, dnssecStatus: cached.DnssecStatus),
                    spec.QType,
                    clientDnssecOk);
            }
        }

        if (_options.Resolution.Mode == DnsResolutionMode.PredefinedUpstream)
        {
            LogRd0PredefinedMiss(normalized);
        }

        // Fall back to the closest cached delegation (starting at parent for DS queries per RFC 4035 §3.1.4.1).
        (string zoneCut, List<NsTarget> targets) = FindClosestDelegation(normalized, spec.QType);
        var authorityNs = new List<DnsResourceRecord>(targets.Count);
        var additionals = new List<DnsResourceRecord>();

        foreach (NsTarget ns in targets)
        {
            byte[] nsRdata = DnsWireProtocol.EncodeDomainName(ns.HostName);
            authorityNs.Add(new DnsResourceRecord(
                zoneCut,
                Type: 2,
                RawClass: 1,
                ns.Ttl,
                (ushort)nsRdata.Length,
                ns.HostName,
                nsRdata,
                new DomainTargetRecordData(ns.HostName)));

            foreach (IPAddress ip in ns.GlueAddresses)
            {
                if (!IsUsableNameserverIp(ip, 53)) continue;
                ushort addrType = ip.AddressFamily == AddressFamily.InterNetwork ? (ushort)1 : (ushort)28;
                byte[] ipBytes = ip.GetAddressBytes();
                additionals.Add(new DnsResourceRecord(
                    ns.HostName,
                    addrType,
                    RawClass: 1,
                    ns.Ttl,
                    (ushort)ipBytes.Length,
                    ip.ToString(),
                    ipBytes,
                    new AddressRecordData(ip)));
            }
        }

        LogRd0Referral(normalized, zoneCut, authorityNs.Count, additionals.Count);

        return BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), authorityNs, rcode: 0, additionals);
    }

    /// <summary>
    /// Resolves a client DNS query asynchronously within <paramref name="totalBudget"/>, tracking lifetime domain request
    /// tickers (which automatically promote frequent domains onto the Priority Domain List and schedule background zone
    /// scraping in the scrubber channel worker), enforcing DNSSEC validation (<c>SERVFAIL</c> on <c>Bogus</c> unless <c>CD=1</c>),
    /// chasing CNAME/DNAME chains, and enriching replies from already-cached namespace records.
    /// </summary>
    /// <param name="spec">Query question specification.</param>
    /// <param name="useEdns">Whether to advertise EDNS0 upstream.</param>
    /// <param name="dnssecOk">Whether the client requested <c>DO=1</c>.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP query timeout.</param>
    /// <param name="totalBudget">Overall resolution wall-clock budget.</param>
    /// <param name="cancellationToken">Server/client cancellation token.</param>
    /// <param name="checkingDisabled">Whether client set <c>CD=1</c> disabling <c>Bogus</c> rejection.</param>
    /// <returns>Complete <see cref="RecursiveResolutionResult"/> with attribution metrics.</returns>
    public async Task<RecursiveResolutionResult> ResolveAsync(
        DnsQuerySpec spec,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        TimeSpan totalBudget,
        CancellationToken cancellationToken,
        bool checkingDisabled = false)
    {
        // Pre-validate QNAME wire encoding cleanly before allocating upstream flights.
        _ = DnsWireProtocol.EncodeDomainName(spec.DomainName);

        long resId = Interlocked.Increment(ref _nextResolutionSeq);
        using IDisposable scope = DnsRequestContextAccessor.Push(
            _logger,
            ("ResolutionId", resId),
            ("ResolutionMode", _options.Resolution.Mode),
            ("ResolveTarget", spec.DomainName),
            ("ResolveType", DnsTypes.FormatRecordType(spec.QType)));

        using var budgetCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budgetCts.CancelAfter(totalBudget);

        var metrics = new ResolutionMetrics();
        long startTicks = Environment.TickCount64;
        string normalized = DnsNameUtil.NormalizeFqdn(spec.DomainName);
        bool effectiveDnssecOk = _options.Dnssec.Enabled;
        bool effectiveClientDnssecOk = _options.Dnssec.Enabled && dnssecOk;

        // Track every client-requested domain; priority threshold promotion automatically triggers background channel scraping.
        _cache.RecordDomainRequest(normalized, spec.QType, spec.QClass, effectiveDnssecOk);

        try
        {
            // Answer RFC 6761/7686 special-use local domains directly without touching the network.
            if (_options.Resolution.EnableSpecialUseLocalDomains &&
                TryResolveSpecialUseDomain(spec, normalized, out DnsMessage? specialMsg))
            {
                LogSpecialUseResolved(normalized, DnsTypes.FormatRecordType(spec.QType));

                return new RecursiveResolutionResult(
                    specialMsg!,
                    FromCache: true,
                    Coalesced: false,
                    FinalResponder: null,
                    NetworkQueries: 0,
                    TimeSpan.FromMilliseconds(Math.Max(0, Environment.TickCount64 - startTicks)),
                    metrics.TraceSteps);
            }

            // Return immediate NOERROR NODATA for AAAA (28) queries when IPv6 is globally disabled.
            if (!_options.EnableIPv6 && spec.QType == 28)
            {
                DnsMessage noIpv6Msg = BuildSyntheticMessage(
                    spec,
                    Array.Empty<DnsResourceRecord>(),
                    Array.Empty<DnsResourceRecord>(),
                    rcode: 0,
                    dnssecStatus: _options.Dnssec.Enabled ? DnssecStatus.Insecure : DnssecStatus.Indeterminate);

                return new RecursiveResolutionResult(
                    noIpv6Msg,
                    FromCache: true,
                    Coalesced: false,
                    FinalResponder: null,
                    NetworkQueries: 0,
                    TimeSpan.FromMilliseconds(Math.Max(0, Environment.TickCount64 - startTicks)),
                    metrics.TraceSteps);
            }

            DnsMessage message = await ResolveWithChasingAsync(
                spec,
                nsDepth: 0,
                useEdns,
                effectiveDnssecOk,
                clientDnssecOk: effectiveClientDnssecOk,
                checkingDisabled,
                perExchangeTimeout,
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                metrics,
                budgetCts.Token);

            // Reject Bogus DNSSEC responses with SERVFAIL unless client explicitly sent CD=1 (RFC 4035 §3.2.2).
            if (_options.Dnssec.Enabled && message.DnssecStatus == DnssecStatus.Bogus)
            {
                if (!checkingDisabled)
                {
                    LogDnssecBogusServfail(normalized, DnsTypes.FormatRecordType(spec.QType));

                    var question = new DnsQuestion(normalized, spec.QType, spec.QClass);
                    DnsMessage bogusError = DnsMessage.CreateError(question, rcode: 2, DnssecStatus.Bogus);

                    return new RecursiveResolutionResult(
                        bogusError,
                        FromCache: false,
                        Coalesced: metrics.AnyCoalesced && metrics.NetworkQueries == 0,
                        metrics.LastResponder,
                        metrics.NetworkQueries,
                        TimeSpan.FromMilliseconds(Math.Max(0, Environment.TickCount64 - startTicks)),
                        metrics.TraceSteps);
                }

                LogDnssecBogusAllowedCd(normalized, DnsTypes.FormatRecordType(spec.QType));
            }

            // Enrich response immediately from already-cached records without enqueuing non-priority scrapes.
            if (_options.Cache.MaximizeNamespaceResponses &&
                message.EffectiveResponseCode == 0 &&
                message.DnssecStatus != DnssecStatus.Bogus &&
                spec.QType != 255)
            {
                message = EnrichMessageWithNamespaceRecords(normalized, spec, message, clientDnssecOk: effectiveClientDnssecOk);
            }

            return new RecursiveResolutionResult(
                message,
                FromCache: metrics.NetworkQueries == 0 && metrics.CacheHits > 0 && !metrics.AnyCoalesced,
                Coalesced: metrics.AnyCoalesced && metrics.NetworkQueries == 0,
                metrics.LastResponder,
                metrics.NetworkQueries,
                TimeSpan.FromMilliseconds(Math.Max(0, Environment.TickCount64 - startTicks)),
                metrics.TraceSteps);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            var timeoutEx = new TimeoutException(
                $"Resolution for {spec.DomainName} ({DnsTypes.FormatRecordType(spec.QType)}) exceeded {totalBudget.TotalSeconds:0.#}s budget.");
            LogResolutionTimedOut(Math.Round(totalBudget.TotalSeconds, 1), spec.DomainName, DnsTypes.FormatRecordType(spec.QType));
            throw timeoutEx;
        }
    }

    /// <summary>
    /// Refreshes an expiring or expired RRSet on a priority-listed domain in the background without incrementing
    /// lifetime domain request tickers, performing full DNSSEC validation before updating the cache.
    /// </summary>
    /// <param name="domainName">Priority domain name to refresh.</param>
    /// <param name="qtype">16-bit RR type code to refresh.</param>
    /// <param name="qclass">16-bit DNS class code.</param>
    /// <param name="dnssecOk">Effective DNSSEC partition flag.</param>
    /// <param name="cancellationToken">Scrubber shutdown cancellation token.</param>
    /// <returns>A task representing completion of the proactive refresh.</returns>
    public async Task RefreshCachedRecordAsync(
        string domainName,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        CancellationToken cancellationToken)
    {
        if (!_options.EnableIPv6 && qtype == 28)
        {
            return;
        }

        string normalized = DnsNameUtil.NormalizeFqdn(domainName);
        if (_options.Resolution.EnableSpecialUseLocalDomains &&
            TryResolveSpecialUseDomain(new DnsQuerySpec(normalized, qtype, qclass), normalized, out _))
        {
            return;
        }

        long resId = Interlocked.Increment(ref _nextResolutionSeq);
        using IDisposable scope = DnsRequestContextAccessor.Push(
            _logger,
            ("ResolutionId", resId),
            ("ResolutionMode", _options.Resolution.Mode),
            ("ResolveTarget", normalized),
            ("ResolveType", DnsTypes.FormatRecordType(qtype)));

        using var budgetCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budgetCts.CancelAfter(_options.Resolution.PerClientQueryBudget);

        bool effectiveDnssecOk = _options.Dnssec.Enabled;
        var activeNs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        SingleFlightResult refreshed = await ExecuteModeLookupAsync(
            normalized,
            qtype,
            qclass,
            nsDepth: 0,
            useEdns: true,
            dnssecOk: effectiveDnssecOk,
            _options.UpstreamTcp.QueryTimeout,
            activeNs,
            budgetCts.Token,
            checkingDisabled: false,
            skipDnssecValidation: false,
            skipCacheStore: false,
            harvestSupplementary: false);

        LogPriorityRefreshCompleted(
            normalized,
            DnsTypes.FormatRecordType(qtype),
            DnsTypes.FormatRCode(refreshed.Message.EffectiveResponseCode),
            refreshed.Message.DnssecStatus,
            refreshed.NetworkQueries,
            refreshed.LastResponder?.ToString() ?? "none");
    }

    /// <summary>
    /// Enumerates zone RR types for a priority domain (via seed list plus NSEC type-bitmap discovery),
    /// queries each uncached RR type individually without recursing to subdomains or following
    /// alias/nameserver targets, and stores each RR type as its own individual cache entry.
    /// </summary>
    /// <param name="domainName">Target priority domain name to enumerate and scrape.</param>
    /// <param name="qclass">16-bit DNS class code.</param>
    /// <param name="dnssecOk">Effective DNSSEC partition flag.</param>
    /// <param name="cancellationToken">Scrubber shutdown cancellation token.</param>
    /// <returns>A task completing when the non-recursive scrape finishes or hits its configured timeout.</returns>
    public async Task ScrapeDomainAllTypesAsync(
        string domainName,
        ushort qclass,
        bool dnssecOk,
        CancellationToken cancellationToken)
    {
        string normalized = DnsNameUtil.NormalizeFqdn(domainName);
        if (normalized == ".")
        {
            return;
        }

        if (_options.Resolution.EnableSpecialUseLocalDomains &&
            TryResolveSpecialUseDomain(new DnsQuerySpec(normalized, 1, qclass), normalized, out _))
        {
            return;
        }

        bool effectiveDnssecOk = _options.Dnssec.Enabled;

        if (_cache.TryGetNxDomain(normalized, qclass, effectiveDnssecOk, out _))
        {
            LogDomainScrapeNxDomainStop(normalized);
            return;
        }

        // Build candidate zone RR-type list starting from configured seed types and any already-cached NSEC bitmap.
        var scheduledTypes = new List<ushort>();
        var seenTypes = new HashSet<ushort>();

        void TryScheduleType(ushort rrType)
        {
            if (rrType is 0 or 41 or 46 or 47 or 50 or 249 or 250 or 251 or 252 or 253 or 254 or 255)
            {
                return;
            }
            if (!_options.EnableIPv6 && rrType == 28)
            {
                return;
            }
            if (!effectiveDnssecOk && rrType is 43 or 48 or 51 or 59 or 60)
            {
                return;
            }
            if (seenTypes.Add(rrType))
            {
                scheduledTypes.Add(rrType);
            }
        }

        foreach (string typeText in _options.Cache.ScrapeTypes)
        {
            if (DnsTypes.TryParseRecordType(typeText, out ushort rrType))
            {
                TryScheduleType(rrType);
            }
        }

        // Decode any already-cached NSEC TypeBitMaps for this exact owner to enumerate domain-specific RR types.
        if (effectiveDnssecOk &&
            _cache.TryGetEntry(normalized, 47, qclass, dnssecOk: true, out CachedRecordResult? cachedNsec) &&
            cachedNsec!.Kind == CachedResultKind.Positive)
        {
            foreach (DnsResourceRecord rr in cachedNsec.Records)
            {
                if (rr.Type == 47 &&
                    rr.ParsedData is NsecRecordData nsecData &&
                    string.Equals(DnsNameUtil.NormalizeFqdn(rr.Name), normalized, StringComparison.Ordinal))
                {
                    foreach (ushort mappedType in DnssecCanonicalizer.DecodeTypeBitmap(nsecData.TypeBitMaps))
                    {
                        TryScheduleType(mappedType);
                    }
                }
            }
        }

        long resId = Interlocked.Increment(ref _nextResolutionSeq);
        using IDisposable scope = DnsRequestContextAccessor.Push(
            _logger,
            ("ResolutionId", resId),
            ("ResolutionMode", _options.Resolution.Mode),
            ("ResolveTarget", normalized),
            ("ResolveType", "SCRAPE"));

        long startTicks = Environment.TickCount64;
        long timeoutMs = Math.Max(1000L, (long)_options.Cache.ScrapeTimeout.TotalMilliseconds);
        using var scrapeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        scrapeCts.CancelAfter(TimeSpan.FromMilliseconds(timeoutMs));

        int scrapedCount = 0;
        int totalQueries = 0;
        int observedNxDomain = 0;

        // Phase 1: Probe NSEC (47) when DNSSEC-OK is active and uncached to enumerate the domain's authoritative RRset bitmap.
        if (effectiveDnssecOk && !_cache.TryGetEntry(normalized, 47, qclass, dnssecOk: true, out _))
        {
            try
            {
                SingleFlightResult nsecProbe = await ExecuteModeLookupAsync(
                    normalized,
                    qtype: 47,
                    qclass,
                    nsDepth: 0,
                    useEdns: true,
                    dnssecOk: true,
                    _options.UpstreamTcp.QueryTimeout,
                    new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                    scrapeCts.Token,
                    checkingDisabled: false,
                    skipDnssecValidation: false,
                    skipCacheStore: false,
                    harvestSupplementary: false);

                Interlocked.Add(ref totalQueries, nsecProbe.NetworkQueries);

                if (nsecProbe.Message.EffectiveResponseCode == 3 &&
                    nsecProbe.Message.Answers.Count == 0 &&
                    nsecProbe.Message.DnssecStatus != DnssecStatus.Bogus)
                {
                    LogDomainScrapeNxDomainStop(normalized);
                    long nxElapsed = Math.Max(0L, Environment.TickCount64 - startTicks);
                    LogDomainScrapeCompleted(normalized, 0, totalQueries, nxElapsed);
                    return;
                }

                int addedFromNsec = 0;
                foreach (DnsResourceRecord rr in nsecProbe.Message.Answers.Concat(nsecProbe.Message.Authorities))
                {
                    if (rr.Type == 47 &&
                        rr.ParsedData is NsecRecordData nsecData &&
                        string.Equals(DnsNameUtil.NormalizeFqdn(rr.Name), normalized, StringComparison.Ordinal))
                    {
                        foreach (ushort mappedType in DnssecCanonicalizer.DecodeTypeBitmap(nsecData.TypeBitMaps))
                        {
                            int before = scheduledTypes.Count;
                            TryScheduleType(mappedType);
                            if (scheduledTypes.Count > before)
                            {
                                addedFromNsec++;
                            }
                        }
                    }
                }

                if (addedFromNsec > 0)
                {
                    LogDomainScrapeDecodedNsecTypes(normalized, addedFromNsec, scheduledTypes.Count);
                }
            }
            catch (OperationCanceledException) when (scrapeCts.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                LogDomainScrapeTypeFailed(normalized, "NSEC", ex.GetType().Name, ex.Message);
            }
        }

        // Filter out RR types already present in cache or short-circuit if NXDOMAIN was cached during NSEC probe.
        var typesToScrape = new List<ushort>(scheduledTypes.Count);
        foreach (ushort rrType in scheduledTypes)
        {
            if (_cache.TryGetEntry(normalized, rrType, qclass, effectiveDnssecOk, out CachedRecordResult? cached))
            {
                if (cached!.Kind == CachedResultKind.NxDomain)
                {
                    LogDomainScrapeNxDomainStop(normalized);
                    return;
                }
                continue;
            }

            typesToScrape.Add(rrType);
        }

        if (typesToScrape.Count == 0)
        {
            return;
        }

        LogDomainScrapeStarting(typesToScrape.Count, normalized, timeoutMs);

        using var concurrencyGate = new SemaphoreSlim(4, 4);

        // Phase 2: Query every uncached RR type individually over TCP-only and store each in its own cache entry (no cross-type coalescing).
        Task[] tasks = typesToScrape.Select(async hType =>
        {
            bool acquired = false;
            try
            {
                if (Volatile.Read(ref observedNxDomain) != 0 || scrapeCts.IsCancellationRequested)
                {
                    return;
                }

                await concurrencyGate.WaitAsync(scrapeCts.Token);
                acquired = true;

                if (Volatile.Read(ref observedNxDomain) != 0 || scrapeCts.IsCancellationRequested)
                {
                    return;
                }

                if (_cache.TryGetEntry(normalized, hType, qclass, effectiveDnssecOk, out _))
                {
                    return;
                }

                SingleFlightResult step = await ExecuteModeLookupAsync(
                    normalized,
                    hType,
                    qclass,
                    nsDepth: 0,
                    useEdns: true,
                    dnssecOk: effectiveDnssecOk,
                    _options.UpstreamTcp.QueryTimeout,
                    new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                    scrapeCts.Token,
                    checkingDisabled: false,
                    skipDnssecValidation: false,
                    skipCacheStore: false,
                    harvestSupplementary: false);

                Interlocked.Add(ref totalQueries, step.NetworkQueries);
                Interlocked.Increment(ref scrapedCount);

                // Short-circuit remaining RR types if domain-wide NXDOMAIN is observed without CNAME/DNAME answers.
                if (step.Message.EffectiveResponseCode == 3 &&
                    step.Message.Answers.Count == 0 &&
                    step.Message.DnssecStatus != DnssecStatus.Bogus)
                {
                    if (Interlocked.Exchange(ref observedNxDomain, 1) == 0)
                    {
                        LogDomainScrapeNxDomainStop(normalized);
                        scrapeCts.Cancel();
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Bounded scrape timeout, shutdown cancellation, or NXDOMAIN short-circuit.
            }
            catch (Exception ex)
            {
                LogDomainScrapeTypeFailed(normalized, DnsTypes.FormatRecordType(hType), ex.GetType().Name, ex.Message);
            }
            finally
            {
                if (acquired)
                {
                    concurrencyGate.Release();
                }
            }
        }).ToArray();

        try
        {
            await Task.WhenAll(tasks);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested || scrapeCts.IsCancellationRequested)
        {
            // Bounded scrape timeout, shutdown cancellation, or NXDOMAIN short-circuit.
        }
        catch (Exception ex)
        {
            LogDomainScrapeTypeFailed(normalized, "ALL", ex.GetType().Name, ex.Message);
        }

        long elapsedMs = Math.Max(0L, Environment.TickCount64 - startTicks);
        LogDomainScrapeCompleted(normalized, Volatile.Read(ref scrapedCount), Volatile.Read(ref totalQueries), elapsedMs);
    }

    /// <summary>
    /// Answers RFC 6761/7686 special-use names (<c>invalid</c>, <c>onion</c>, <c>localhost</c>) locally.
    /// </summary>
    /// <param name="spec">Original query question.</param>
    /// <param name="normalizedQName">Normalized lowercase FQDN.</param>
    /// <param name="message">Receives synthesized authoritative local <see cref="DnsMessage"/> on match.</param>
    /// <returns><see langword="true"/> if matched and handled locally; otherwise <see langword="false"/>.</returns>
    private bool TryResolveSpecialUseDomain(DnsQuerySpec spec, string normalizedQName, out DnsMessage? message)
    {
        DnssecStatus localStatus = _options.Dnssec.Enabled ? DnssecStatus.Insecure : DnssecStatus.Indeterminate;

        // RFC 6761 §6.4 (.invalid) and RFC 7686 (.onion) always resolve locally to NXDOMAIN.
        if (DnsNameUtil.IsSubdomainOrEqual(normalizedQName, "invalid") ||
            DnsNameUtil.IsSubdomainOrEqual(normalizedQName, "onion"))
        {
            string zone = DnsNameUtil.IsSubdomainOrEqual(normalizedQName, "invalid") ? "invalid" : "onion";
            DnsResourceRecord soa = BuildSyntheticSoa(zone, "localhost", "hostmaster.localhost", 3600);
            message = BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), new[] { soa }, rcode: 3, dnssecStatus: localStatus);
            return true;
        }

        // RFC 6761 §6.3 (.localhost) resolves A to 127.0.0.1 and (when EnableIPv6 is true) AAAA to ::1 (or NODATA with SOA for other types).
        if (DnsNameUtil.IsSubdomainOrEqual(normalizedQName, "localhost"))
        {
            var answers = new List<DnsResourceRecord>();
            if (spec.QType is 1 or 255)
            {
                byte[] v4 = IPAddress.Loopback.GetAddressBytes();
                answers.Add(new DnsResourceRecord(
                    normalizedQName, 1, 1, 3600, (ushort)v4.Length, "127.0.0.1", v4, new AddressRecordData(IPAddress.Loopback)));
            }
            if (_options.EnableIPv6 && spec.QType is 28 or 255)
            {
                byte[] v6 = IPAddress.IPv6Loopback.GetAddressBytes();
                answers.Add(new DnsResourceRecord(
                    normalizedQName, 28, 1, 3600, (ushort)v6.Length, "::1", v6, new AddressRecordData(IPAddress.IPv6Loopback)));
            }

            IReadOnlyList<DnsResourceRecord> auth = answers.Count == 0
                ? new[] { BuildSyntheticSoa("localhost", "localhost", "hostmaster.localhost", 3600) }
                : Array.Empty<DnsResourceRecord>();

            message = BuildSyntheticMessage(spec, answers, auth, rcode: 0, dnssecStatus: localStatus);
            return true;
        }

        message = null;
        return false;
    }

    /// <summary>
    /// Iteratively follows <c>CNAME</c> and RFC 6672 <c>DNAME</c> alias chains up to <see cref="MaxCnameDepth"/>,
    /// propagating per-hop DNSSEC trust states, handling inline hop-0 NXDOMAIN+CNAME referrals, and filtering
    /// out-of-bailiwick answers and unrequested DNSSEC records when <c>DO=0</c>.
    /// </summary>
    /// <param name="initialSpec">Initial question asked by the client.</param>
    /// <param name="nsDepth">Current recursion depth for glueless nameserver resolution.</param>
    /// <param name="useEdns">Whether to advertise EDNS0 upstream.</param>
    /// <param name="effectiveDnssecOk">Internal DNSSEC query/cache flag (<see langword="true"/> whenever DNSSEC validation or client DO=1 is active).</param>
    /// <param name="clientDnssecOk">Whether the client requested DNSSEC records (<c>DO=1</c>) in output sections.</param>
    /// <param name="checkingDisabled">Whether <c>CD=1</c> is active.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP timeout.</param>
    /// <param name="activeNsResolutions">Cycle-guard set tracking active glueless NS hostname lookups.</param>
    /// <param name="metrics">Accumulator updated with cache hits, coalescing, and query counts.</param>
    /// <param name="cancellationToken">Budget/shutdown cancellation token.</param>
    /// <returns>Complete final <see cref="DnsMessage"/> combining accumulated alias chain, terminal data, and aggregate <see cref="DnssecStatus"/>.</returns>
    private async Task<DnsMessage> ResolveWithChasingAsync(
        DnsQuerySpec initialSpec,
        int nsDepth,
        bool useEdns,
        bool effectiveDnssecOk,
        bool clientDnssecOk,
        bool checkingDisabled,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        ResolutionMetrics metrics,
        CancellationToken cancellationToken)
    {
        string currentQName = DnsNameUtil.NormalizeFqdn(initialSpec.DomainName);
        ushort qType = initialSpec.QType;
        ushort qClass = initialSpec.QClass;

        var accumulatedCnames = new List<DnsResourceRecord>();
        var visitedTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        DnssecStatus aggregateDnssecStatus = _options.Dnssec.Enabled ? DnssecStatus.Secure : DnssecStatus.Indeterminate;

        for (int cnameHop = 0; cnameHop <= MaxCnameDepth; cnameHop++)
        {
            if (!visitedTargets.Add(currentQName))
            {
                LogAliasLoopDetected(currentQName, initialSpec.DomainName);
                throw new InvalidDataException($"CNAME/DNAME loop detected at '{currentQName}'.");
            }

            SingleFlightResult step = await ResolveSingleStepCoalescedAsync(
                currentQName,
                qType,
                qClass,
                nsDepth,
                useEdns,
                effectiveDnssecOk,
                checkingDisabled,
                perExchangeTimeout,
                activeNsResolutions,
                metrics,
                cancellationToken);

            DnsMessage msg = step.Message;
            uint rcode = msg.EffectiveResponseCode;
            string answeringCut = step.AnsweringZoneCut ?? ".";

            aggregateDnssecStatus = CombineDnssecStatuses(aggregateDnssecStatus, msg.DnssecStatus);
            if (_options.Dnssec.Enabled && aggregateDnssecStatus == DnssecStatus.Bogus && !checkingDisabled)
            {
                return msg with { DnssecStatus = DnssecStatus.Bogus };
            }

            // Check inline CNAME even on hop-0 NXDOMAIN before treating RCODE=3 as final, because out-of-bailiwick CNAME targets need chasing.
            if (rcode == 3)
            {
                DnsResourceRecord? inlineCname = qType is not (5 or 43 or 46 or 47 or 48 or 50)
                    ? msg.Answers.FirstOrDefault(r =>
                        r.Type == 5 &&
                        DnsNameUtil.NormalizeFqdn(r.Name) == currentQName &&
                        DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                        r.ParsedData is DomainTargetRecordData)
                    : null;

                if (inlineCname is not null)
                {
                    string inlineNext = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)inlineCname.ParsedData!).TargetDomain);
                    accumulatedCnames.Add(inlineCname);
                    if (clientDnssecOk)
                    {
                        accumulatedCnames.AddRange(msg.Answers.Where(r =>
                            DnsNameUtil.NormalizeFqdn(r.Name) == currentQName && IsMatchingRrsig(r, 5)));
                    }

                    if (TryCheckInlineTerminalNxDomain(msg, inlineNext, answeringCut, clientDnssecOk, accumulatedCnames, visitedTargets, out string? nextHopTarget))
                    {
                        LogInlineTerminalNxDomain(nextHopTarget);
                        return FilterMessageToClientDo(
                            BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 3, dnssecStatus: aggregateDnssecStatus),
                            qType,
                            clientDnssecOk);
                    }

                    currentQName = nextHopTarget!;
                    LogContinuingOutOfBailiwickCname(currentQName);
                    continue;
                }

                if (accumulatedCnames.Count == 0)
                {
                    DnsMessage filtered = FilterMessageToBailiwick(msg, answeringCut);
                    return FilterMessageToClientDo(filtered with { DnssecStatus = aggregateDnssecStatus }, qType, clientDnssecOk);
                }

                return FilterMessageToClientDo(
                    BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 3, dnssecStatus: aggregateDnssecStatus),
                    qType,
                    clientDnssecOk);
            }

            // Check whether in-bailiwick direct target records satisfy the query directly.
            List<DnsResourceRecord> directMatches = msg.Answers
                .Where(r => DnsNameUtil.NormalizeFqdn(r.Name) == currentQName &&
                            DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                            (qType == 255 || r.Type == qType || (clientDnssecOk && IsMatchingRrsig(r, qType))))
                .ToList();

            if (directMatches.Any(r => qType == 255 || r.Type == qType))
            {
                if (accumulatedCnames.Count == 0)
                {
                    // Return only client-matching Answer records plus matching RRSIGs when DO=1.
                    DnsMessage filtered = FilterMessageToBailiwick(msg, answeringCut);
                    DnsMessage cleaned = qType == 255
                        ? filtered
                        : filtered with { Answers = directMatches };
                    return FilterMessageToClientDo(cleaned with { DnssecStatus = aggregateDnssecStatus }, qType, clientDnssecOk);
                }

                accumulatedCnames.AddRange(directMatches);
                return FilterMessageToClientDo(
                    BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 0, dnssecStatus: aggregateDnssecStatus),
                    qType,
                    clientDnssecOk);
            }

            // Follow CNAME indirection when the requested type itself is not CNAME/DNSSEC-zone metadata.
            DnsResourceRecord? cnameRec = qType is not (5 or 43 or 46 or 47 or 48 or 50)
                ? msg.Answers.FirstOrDefault(r =>
                    r.Type == 5 &&
                    DnsNameUtil.NormalizeFqdn(r.Name) == currentQName &&
                    DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                    r.ParsedData is DomainTargetRecordData)
                : null;

            if (cnameRec is not null)
            {
                string nextTarget = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)cnameRec.ParsedData!).TargetDomain);
                LogFollowingCnameHop(cnameHop + 1, currentQName, nextTarget);
                accumulatedCnames.Add(cnameRec);

                if (clientDnssecOk)
                {
                    accumulatedCnames.AddRange(msg.Answers.Where(r =>
                        DnsNameUtil.NormalizeFqdn(r.Name) == currentQName && IsMatchingRrsig(r, 5)));
                }

                if (TryResolveChainLocally(
                    msg.Answers,
                    answeringCut,
                    nextTarget,
                    qType,
                    effectiveDnssecOk,
                    clientDnssecOk,
                    accumulatedCnames,
                    visitedTargets,
                    out List<DnsResourceRecord>? cacheFinalMatches,
                    out string? remainingTarget))
                {
                    if (qType != 255 && cacheFinalMatches is not null &&
                        aggregateDnssecStatus != DnssecStatus.Bogus &&
                        DnsNameUtil.IsSubdomainOrEqual(remainingTarget!, answeringCut))
                    {
                        _cache.StorePositive(
                            remainingTarget!,
                            qType,
                            qClass,
                            effectiveDnssecOk,
                            isCnameAlias: false,
                            cacheFinalMatches,
                            msg.Authorities,
                            CredibilityRank.Authoritative,
                            aggregateDnssecStatus);
                    }

                    return FilterMessageToClientDo(
                        BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 0, dnssecStatus: aggregateDnssecStatus),
                        qType,
                        clientDnssecOk);
                }

                currentQName = remainingTarget ?? nextTarget;
                continue;
            }

            // Follow RFC 6672 DNAME synthesis when an ancestor zone returned a DNAME record.
            DnsResourceRecord? dnameRec = msg.Answers.FirstOrDefault(r =>
                r.Type == 39 &&
                r.ParsedData is DomainTargetRecordData &&
                DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                DnsNameUtil.IsStrictSubdomain(currentQName, DnsNameUtil.NormalizeFqdn(r.Name)));

            if (dnameRec is not null)
            {
                string owner = DnsNameUtil.NormalizeFqdn(dnameRec.Name);
                string target = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)dnameRec.ParsedData!).TargetDomain);
                string synthesizedTarget = DnsNameUtil.SubstituteDname(currentQName, owner, target);

                LogApplyingDnameSynthesis(owner, target, currentQName, synthesizedTarget);

                accumulatedCnames.Add(dnameRec);
                if (clientDnssecOk)
                {
                    accumulatedCnames.AddRange(msg.Answers.Where(r =>
                        DnsNameUtil.NormalizeFqdn(r.Name) == owner && IsMatchingRrsig(r, 39)));
                }

                byte[] cnameRdata = DnsWireProtocol.EncodeDomainName(synthesizedTarget);
                accumulatedCnames.Add(new DnsResourceRecord(
                    currentQName,
                    Type: 5,
                    RawClass: qClass,
                    dnameRec.Ttl,
                    (ushort)cnameRdata.Length,
                    synthesizedTarget,
                    cnameRdata,
                    new DomainTargetRecordData(synthesizedTarget)));

                currentQName = synthesizedTarget;
                continue;
            }

            if (accumulatedCnames.Count == 0)
            {
                DnsMessage filtered = FilterMessageToBailiwick(msg, answeringCut);
                return FilterMessageToClientDo(filtered with { DnssecStatus = aggregateDnssecStatus }, qType, clientDnssecOk);
            }

            return FilterMessageToClientDo(
                BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 0, dnssecStatus: aggregateDnssecStatus),
                qType,
                clientDnssecOk);
        }

        LogExceededCnameDepth(MaxCnameDepth, initialSpec.DomainName);
        throw new InvalidDataException($"Exceeded maximum CNAME/DNAME depth ({MaxCnameDepth}) resolving '{initialSpec.DomainName}'.");
    }

    /// <summary>
    /// Combines sequential DNSSEC validation statuses across CNAME/DNAME hops, treating <c>Bogus</c> as dominant,
    /// followed by <c>Insecure</c>, <c>Indeterminate</c>, and <c>Secure</c> (only when all hops verify cleanly).
    /// </summary>
    /// <param name="accumulated">Prior aggregate status across previous hops.</param>
    /// <param name="hopStatus">Status produced by the latest hop.</param>
    /// <returns>Combined <see cref="DnssecStatus"/>.</returns>
    private static DnssecStatus CombineDnssecStatuses(DnssecStatus accumulated, DnssecStatus hopStatus)
    {
        if (accumulated == DnssecStatus.Bogus || hopStatus == DnssecStatus.Bogus) return DnssecStatus.Bogus;
        if (accumulated == DnssecStatus.Indeterminate || hopStatus == DnssecStatus.Indeterminate) return DnssecStatus.Indeterminate;
        if (accumulated == DnssecStatus.Insecure || hopStatus == DnssecStatus.Insecure) return DnssecStatus.Insecure;
        return DnssecStatus.Secure;
    }

    /// <summary>
    /// Populates <see cref="DnsMessage.Authorities"/> (zone <c>NS</c> when appropriate) and <see cref="DnsMessage.Additionals"/>
    /// with every unique live record already cached directly for <paramref name="rootDomain"/>.
    /// </summary>
    /// <param name="rootDomain">Normalized queried domain name.</param>
    /// <param name="initialSpec">Original client question specification.</param>
    /// <param name="msg">Validated primary response message.</param>
    /// <param name="clientDnssecOk">Whether DNSSEC records (<c>RRSIG</c>, etc.) should be included in the client response.</param>
    /// <returns>Copy of <paramref name="msg"/> enriched with deduplicated namespace records.</returns>
    private DnsMessage EnrichMessageWithNamespaceRecords(
        string rootDomain,
        DnsQuerySpec initialSpec,
        DnsMessage msg,
        bool clientDnssecOk)
    {
        bool includeDnssec = _options.Dnssec.Enabled && clientDnssecOk;
        List<DnsResourceRecord> namespaceRecords = _cache.GetNamespaceRecords(rootDomain, initialSpec.QClass, includeDnssec);
        if (namespaceRecords.Count == 0)
        {
            return msg;
        }

        var existingKeys = new HashSet<RecordDeduplicationKey>();
        foreach (DnsResourceRecord r in msg.Answers) existingKeys.Add(RecordDeduplicationKey.From(r));
        foreach (DnsResourceRecord r in msg.Authorities) existingKeys.Add(RecordDeduplicationKey.From(r));

        List<DnsResourceRecord> updatedAuthorities = msg.Authorities.ToList();
        if (!_options.Resolution.MinimalResponses && updatedAuthorities.Count == 0 && msg.EffectiveResponseCode == 0)
        {
            foreach (DnsResourceRecord nsOrSig in namespaceRecords.Where(r =>
                DnsNameUtil.NormalizeFqdn(r.Name) == rootDomain &&
                (r.Type == 2 || (includeDnssec && IsMatchingRrsig(r, 2)))))
            {
                var dk = RecordDeduplicationKey.From(nsOrSig);
                if (existingKeys.Add(dk))
                {
                    updatedAuthorities.Add(nsOrSig);
                }
            }
        }

        var updatedAdditionals = new List<DnsResourceRecord>();
        foreach (DnsResourceRecord nsRec in namespaceRecords)
        {
            if (!_options.EnableIPv6 && nsRec.Type == 28) continue;
            if (!_options.Dnssec.Enabled && nsRec.Type is 43 or 46 or 47 or 48 or 50 or 51 or 59 or 60) continue;

            var dk = RecordDeduplicationKey.From(nsRec);
            if (existingKeys.Add(dk))
            {
                updatedAdditionals.Add(nsRec);
            }
        }

        foreach (DnsResourceRecord existingAdd in msg.Additionals)
        {
            if (existingAdd.Type == 41) continue;
            if (!_options.EnableIPv6 && existingAdd.Type == 28) continue;
            if (!_options.Dnssec.Enabled && existingAdd.Type is 43 or 46 or 47 or 48 or 50 or 51 or 59 or 60) continue;

            var dk = RecordDeduplicationKey.From(existingAdd);
            if (existingKeys.Add(dk))
            {
                updatedAdditionals.Add(existingAdd);
            }
        }

        return msg with
        {
            Authorities = updatedAuthorities,
            Additionals = updatedAdditionals
        };
    }

    /// <summary>
    /// Strips disabled IPv6 (<c>AAAA</c>), globally disabled DNSSEC records (plus clearing <c>AD</c>/<see cref="DnssecStatus"/>),
    /// or unrequested DNSSEC metadata RRs (<c>RRSIG</c>, <c>NSEC</c>, <c>NSEC3</c>, <c>DS</c>, <c>DNSKEY</c>)
    /// from response sections when the client did not set <c>DO=1</c> and did not explicitly query that type.
    /// </summary>
    /// <param name="msg">Message produced by local cache or recursive resolution.</param>
    /// <param name="requestedQType">Client's requested RR type.</param>
    /// <param name="clientDnssecOk">Effective client <c>DO</c> flag.</param>
    /// <returns>Filtered <see cref="DnsMessage"/> respecting server and client policies.</returns>
    private DnsMessage FilterMessageToClientDo(DnsMessage msg, ushort requestedQType, bool clientDnssecOk)
    {
        bool stripIpv6 = !_options.EnableIPv6;
        bool dnssecDisabled = !_options.Dnssec.Enabled;
        bool stripUnrequestedDnssec = !dnssecDisabled &&
                                      !clientDnssecOk &&
                                      requestedQType is not (43 or 46 or 47 or 48 or 50 or 51 or 255);

        if (!stripIpv6 && !dnssecDisabled && !stripUnrequestedDnssec)
        {
            return msg;
        }

        bool KeepRecord(DnsResourceRecord r)
        {
            if (stripIpv6 && r.Type == 28) return false;
            if (dnssecDisabled && r.Type is 43 or 46 or 47 or 48 or 50 or 51 or 59 or 60) return false;
            if (stripUnrequestedDnssec && r.Type != requestedQType && r.Type is 43 or 46 or 47 or 48 or 50 or 51) return false;
            return true;
        }

        List<DnsResourceRecord> answers = msg.Answers.Where(KeepRecord).ToList();
        List<DnsResourceRecord> auth = msg.Authorities.Where(KeepRecord).ToList();
        List<DnsResourceRecord> add = msg.Additionals.Where(KeepRecord).ToList();

        DnsMessage filtered = msg with { Answers = answers, Authorities = auth, Additionals = add };
        if (dnssecDisabled)
        {
            filtered = filtered with
            {
                Header = filtered.Header with { AuthenticData = false },
                DnssecStatus = DnssecStatus.Indeterminate
            };
        }

        return filtered;
    }

    /// <summary>
    /// Strips out-of-bailiwick records from direct upstream responses when resolving iteratively under a sub-root zone cut.
    /// </summary>
    /// <param name="msg">Raw accepted upstream response message.</param>
    /// <param name="answeringCut">Authoritative zone cut that answered the query (<c>"."</c> disables bailiwick stripping).</param>
    /// <returns>Original message if already clean/root, or copy with out-of-bailiwick Answers removed.</returns>
    private static DnsMessage FilterMessageToBailiwick(DnsMessage msg, string answeringCut)
    {
        if (answeringCut == "." || msg.Answers.Count == 0)
        {
            return msg;
        }

        if (msg.Answers.All(r => DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut)))
        {
            return msg;
        }

        List<DnsResourceRecord> filteredAnswers = msg.Answers
            .Where(r => DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut))
            .ToList();

        return msg with { Answers = filteredAnswers };
    }

    /// <summary>
    /// Resolves a single (QName, QType, QClass, DO, CD) step via cache first, bypassing SingleFlight for <c>ANY</c> or
    /// nested glueless NS resolution (<c>nsDepth &gt; 0</c>), and coalescing duplicate concurrent flights on SingleFlight.
    /// </summary>
    /// <param name="qname">Normalized target domain name.</param>
    /// <param name="qtype">16-bit RR type code.</param>
    /// <param name="qclass">16-bit DNS class code.</param>
    /// <param name="nsDepth">Recursion depth of glueless NS lookup.</param>
    /// <param name="useEdns">Whether EDNS0 is enabled.</param>
    /// <param name="dnssecOk">DNSSEC-OK bit.</param>
    /// <param name="checkingDisabled">Whether Checking Disabled (<c>CD=1</c>) is set.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP timeout.</param>
    /// <param name="activeNsResolutions">Cyclic NS lookup guard set.</param>
    /// <param name="metrics">Resolution metrics accumulator.</param>
    /// <param name="callerToken">Caller budget/cancellation token.</param>
    /// <returns>Step <see cref="SingleFlightResult"/> containing resolved message, DNSSEC status, and answering zone cut.</returns>
    private async Task<SingleFlightResult> ResolveSingleStepCoalescedAsync(
        string qname,
        ushort qtype,
        ushort qclass,
        int nsDepth,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        ResolutionMetrics metrics,
        CancellationToken callerToken)
    {
        // Fast path: check ANY NXDOMAIN first, then exact cache and ancestor DNAME cache before launching network work.
        if (qtype == 255 && _cache.TryGetNxDomain(qname, qclass, dnssecOk, out CachedRecordResult? anyNx))
        {
            metrics.CacheHits++;
            LogSingleStepAnyNxDomainHit(qname, dnssecOk, anyNx!.DnssecStatus);
            DnsMessage nxMsg = BuildSyntheticMessage(
                new DnsQuerySpec(qname, qtype, qclass),
                Array.Empty<DnsResourceRecord>(),
                anyNx.AuthorityRecords,
                3,
                dnssecStatus: anyNx.DnssecStatus);
            return new SingleFlightResult(nxMsg, NetworkQueries: 0, LastResponder: null, AnsweringZoneCut: qname);
        }

        if (qtype != 255 && TryLookupCacheWithDname(qname, qtype, qclass, dnssecOk, out SingleFlightResult? cachedStep))
        {
            metrics.CacheHits++;
            LogCacheHit(
                qname,
                DnsTypes.FormatRecordType(qtype),
                DnsTypes.FormatClass(qclass),
                dnssecOk,
                cachedStep!.Message.DnssecStatus,
                cachedStep.Message.EffectiveResponseCode == 3 ? "NXDOMAIN" :
                cachedStep.Message.Answers.Count > 0 ? "POSITIVE" : "NODATA");
            return cachedStep;
        }

#if DEBUG
        LogCacheMiss(qname, DnsTypes.FormatRecordType(qtype), DnsTypes.FormatClass(qclass), dnssecOk, nsDepth);
#endif

        // Bypass SingleFlight for ANY queries or nested NS lookups to avoid self-deadlock on cyclic NS dependencies.
        if (qtype == 255 || nsDepth > 0)
        {
            LogDirectLookupBypassSingleFlight(qname, DnsTypes.FormatRecordType(qtype), nsDepth);

            SingleFlightResult directResult = await ExecuteModeLookupAsync(
                qname, qtype, qclass, nsDepth, useEdns, dnssecOk, perExchangeTimeout, activeNsResolutions, callerToken,
                checkingDisabled: checkingDisabled, skipDnssecValidation: nsDepth > 0, skipCacheStore: false, harvestSupplementary: true);

            metrics.NetworkQueries += directResult.NetworkQueries;
            if (directResult.LastResponder is not null) metrics.LastResponder = directResult.LastResponder;
            return directResult;
        }

        // SingleFlight leader/follower deduplication across concurrent identical cache misses.
        var sfKey = new SingleFlightKey(qname, qtype, qclass, dnssecOk, checkingDisabled);
        object? currentReqId = DnsRequestContextAccessor.GetValue("RequestId");
        bool createdNew = false;

        SingleFlightEntry entry = _inFlightLookups.GetOrAdd(
            sfKey,
            key =>
            {
                createdNew = true;
                return new SingleFlightEntry(
                    currentReqId,
                    () => RunCoalescedLookupAndCleanupAsync(key, useEdns, perExchangeTimeout));
            });

        if (!createdNew)
        {
            metrics.AnyCoalesced = true;
            LogSingleFlightFollower(entry.InitiatorRequestId, qname, DnsTypes.FormatRecordType(qtype), dnssecOk);
        }
        else
        {
            LogSingleFlightLeader(qname, DnsTypes.FormatRecordType(qtype), dnssecOk);
        }

        SingleFlightResult sharedResult = await entry.LazyTask.Value.WaitAsync(callerToken);

        if (entry.TryClaimLeaderMetrics())
        {
            metrics.NetworkQueries += sharedResult.NetworkQueries;
            if (sharedResult.LastResponder is not null) metrics.LastResponder = sharedResult.LastResponder;
        }

        return sharedResult;
    }

    /// <summary>
    /// Queries <see cref="_cache"/> for direct hits, negative hits, or cached ancestor RFC 6672 <c>DNAME</c> records,
    /// preserving cached <see cref="DnssecStatus"/> metadata.
    /// </summary>
    /// <param name="qname">Target normalized domain name.</param>
    /// <param name="qtype">16-bit RR type.</param>
    /// <param name="qclass">16-bit DNS class.</param>
    /// <param name="dnssecOk">DNSSEC-OK partition flag.</param>
    /// <param name="result">Receives synthetic cache-hit <see cref="SingleFlightResult"/> on match.</param>
    /// <returns><see langword="true"/> on cache hit; otherwise <see langword="false"/>.</returns>
    private bool TryLookupCacheWithDname(string qname, ushort qtype, ushort qclass, bool dnssecOk, out SingleFlightResult? result)
    {
        if (_cache.TryGetEntry(qname, qtype, qclass, dnssecOk, out CachedRecordResult? cached))
        {
            DnsMessage cachedMsg = cached!.Kind switch
            {
                CachedResultKind.Positive => BuildSyntheticMessage(new DnsQuerySpec(qname, qtype, qclass), cached.Records, cached.AuthorityRecords, 0, dnssecStatus: cached.DnssecStatus),
                CachedResultKind.NxDomain => BuildSyntheticMessage(new DnsQuerySpec(qname, qtype, qclass), Array.Empty<DnsResourceRecord>(), cached.AuthorityRecords, 3, dnssecStatus: cached.DnssecStatus),
                _ => BuildSyntheticMessage(new DnsQuerySpec(qname, qtype, qclass), Array.Empty<DnsResourceRecord>(), cached.AuthorityRecords, 0, dnssecStatus: cached.DnssecStatus)
            };

            string answeringCut = cached.Records.Count > 0 ? DnsNameUtil.NormalizeFqdn(cached.Records[0].Name) : qname;
            result = new SingleFlightResult(cachedMsg, NetworkQueries: 0, LastResponder: null, AnsweringZoneCut: answeringCut);
            return true;
        }

        // Walk strict ancestors for cached RFC 6672 DNAME rewrites unless specifically querying DS at apex.
        if (qtype != 43)
        {
            string? ancestor = DnsNameUtil.GetParentDomain(qname);
            while (ancestor is not null)
            {
                if (_cache.TryGetEntry(ancestor, 39, qclass, dnssecOk, out CachedRecordResult? dnameCached) &&
                    dnameCached!.Kind == CachedResultKind.Positive &&
                    dnameCached.Records.Count > 0)
                {
                    DnsMessage dnameMsg = BuildSyntheticMessage(
                        new DnsQuerySpec(qname, qtype, qclass),
                        dnameCached.Records,
                        dnameCached.AuthorityRecords,
                        0,
                        dnssecStatus: dnameCached.DnssecStatus);
                    result = new SingleFlightResult(dnameMsg, NetworkQueries: 0, LastResponder: null, AnsweringZoneCut: ancestor);
                    return true;
                }

                ancestor = DnsNameUtil.GetParentDomain(ancestor);
            }
        }

        result = null;
        return false;
    }

    /// <summary>
    /// Executes the shared SingleFlight lookup under an isolated budget and removes the flight entry on completion.
    /// </summary>
    /// <param name="sfKey">SingleFlight deduplication key.</param>
    /// <param name="useEdns">Whether EDNS0 is enabled.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP timeout.</param>
    /// <returns>Resolved <see cref="SingleFlightResult"/> shared with leader and coalesced followers.</returns>
    private async Task<SingleFlightResult> RunCoalescedLookupAndCleanupAsync(
        SingleFlightKey sfKey,
        bool useEdns,
        TimeSpan perExchangeTimeout)
    {
        try
        {
            if (TryLookupCacheWithDname(sfKey.QName, sfKey.QType, sfKey.QClass, sfKey.DnssecOk, out SingleFlightResult? cachedStep))
            {
                return cachedStep!;
            }

            using var sharedBudgetCts = new CancellationTokenSource(_options.Resolution.PerClientQueryBudget);
            var isolatedActiveNs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            return await ExecuteModeLookupAsync(
                sfKey.QName,
                sfKey.QType,
                sfKey.QClass,
                nsDepth: 0,
                useEdns,
                sfKey.DnssecOk,
                perExchangeTimeout,
                isolatedActiveNs,
                sharedBudgetCts.Token,
                checkingDisabled: sfKey.CheckingDisabled,
                skipDnssecValidation: false,
                skipCacheStore: false,
                harvestSupplementary: true);
        }
        finally
        {
            _inFlightLookups.TryRemove(sfKey, out _);
        }
    }

    /// <summary>
    /// Fetches raw, unvalidated <c>DS</c> or <c>DNSKEY</c> records with <c>DO=1</c> on behalf of <see cref="IDnssecValidator"/>
    /// without recursing into validation or incrementing domain tickers.
    /// </summary>
    /// <param name="qname">Target zone cut domain name.</param>
    /// <param name="qtype">Record type (<c>43</c> = <c>DS</c> or <c>48</c> = <c>DNSKEY</c>).</param>
    /// <param name="qclass">DNS class (typically <c>1</c> = IN).</param>
    /// <param name="cancellationToken">Chain validation cancellation token.</param>
    /// <returns>Raw <see cref="DnsMessage"/> carrying keys/signatures/denial proofs.</returns>
    private async Task<DnsMessage> FetchDnssecChainRecordAsync(
        string qname,
        ushort qtype,
        ushort qclass,
        CancellationToken cancellationToken)
    {
        var activeNs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        SingleFlightResult res = await ExecuteModeLookupAsync(
            qname,
            qtype,
            qclass,
            nsDepth: 0,
            useEdns: true,
            dnssecOk: true,
            _options.UpstreamTcp.QueryTimeout,
            activeNs,
            cancellationToken,
            checkingDisabled: true,
            skipDnssecValidation: true,
            skipCacheStore: true,
            harvestSupplementary: false);

        return res.Message;
    }

    /// <summary>
    /// Dispatches a resolution step to conditional routing (<see cref="_routingMatcher"/>) when a domain or reverse
    /// CIDR rule matches, or otherwise dispatches to <see cref="ExecutePredefinedUpstreamLookupAsync"/> or
    /// <see cref="ExecuteIterativeLookupAsync"/> according to <see cref="DnsResolutionOptions.Mode"/>.
    /// </summary>
    /// <param name="qname">Normalized target FQDN.</param>
    /// <param name="qtype">16-bit RR type.</param>
    /// <param name="qclass">16-bit DNS class.</param>
    /// <param name="nsDepth">Glueless NS resolution recursion depth.</param>
    /// <param name="useEdns">Whether to advertise EDNS0.</param>
    /// <param name="dnssecOk">DNSSEC-OK bit.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP timeout.</param>
    /// <param name="activeNsResolutions">Cyclic NS lookup guard set.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <param name="checkingDisabled">Whether Checking Disabled (<c>CD=1</c>) bit should be propagated.</param>
    /// <param name="skipDnssecValidation">Skips invoking <see cref="IDnssecValidator"/> (used internally for DS/DNSKEY fetches and nested NS resolution).</param>
    /// <param name="skipCacheStore">Skips storing positive/negative RRSets in <see cref="_cache"/> (still caches zone delegations).</param>
    /// <param name="harvestSupplementary">Permits caching additional supplementary RR types alongside the primary lookup.</param>
    /// <returns>Step resolution result.</returns>
    private Task<SingleFlightResult> ExecuteModeLookupAsync(
        string qname,
        ushort qtype,
        ushort qclass,
        int nsDepth,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        CancellationToken cancellationToken,
        bool checkingDisabled,
        bool skipDnssecValidation,
        bool skipCacheStore,
        bool harvestSupplementary = true)
    {
        if (_routingMatcher.TryMatch(qname, out MatchedRoutingRule? matchedRoute) && matchedRoute is not null)
        {
            LogMatchedRoutingRule(
                matchedRoute.MatchedZone,
                qname,
                DnsTypes.FormatRecordType(qtype),
                matchedRoute.Endpoints.Count,
                matchedRoute.RecursionDesired,
                matchedRoute.BypassDnssecValidation);

            return ExecuteRoutedUpstreamLookupAsync(
                matchedRoute,
                qname,
                qtype,
                qclass,
                useEdns,
                dnssecOk,
                checkingDisabled,
                skipDnssecValidation,
                skipCacheStore,
                harvestSupplementary,
                perExchangeTimeout,
                cancellationToken);
        }

        return _options.Resolution.Mode switch
        {
            DnsResolutionMode.PredefinedUpstream => ExecutePredefinedUpstreamLookupAsync(
                qname, qtype, qclass, useEdns, dnssecOk, checkingDisabled, skipDnssecValidation, skipCacheStore, harvestSupplementary, perExchangeTimeout, cancellationToken),

            DnsResolutionMode.RecursiveFromRoots => ExecuteIterativeLookupAsync(
                qname, qtype, qclass, nsDepth, useEdns, dnssecOk, checkingDisabled, skipDnssecValidation, skipCacheStore, harvestSupplementary, perExchangeTimeout, activeNsResolutions, cancellationToken),

            _ => throw new InvalidOperationException($"Unsupported resolution mode '{_options.Resolution.Mode}'.")
        };
    }

    /// <summary>
    /// Resolves a lookup step over TCP-only against the target upstream endpoints specified by a matched conditional
    /// <see cref="MatchedRoutingRule"/> (domain suffix or reverse CIDR/arpa match), supporting private/explicitly routed
    /// endpoints while still guarding against self-loops and invalid multicast/unspecified addresses.
    /// </summary>
    /// <param name="route">Matched conditional routing rule.</param>
    /// <param name="qname">Normalized target FQDN.</param>
    /// <param name="qtype">16-bit RR type.</param>
    /// <param name="qclass">16-bit DNS class.</param>
    /// <param name="useEdns">Whether to include EDNS0.</param>
    /// <param name="dnssecOk">Whether to set <c>DO=1</c>.</param>
    /// <param name="checkingDisabled">Whether to set <c>CD=1</c>.</param>
    /// <param name="skipDnssecValidation">Whether to bypass validator execution.</param>
    /// <param name="skipCacheStore">Whether to bypass cache storage.</param>
    /// <param name="harvestSupplementary">Whether supplementary section records should be harvested individually.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP timeout.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Step result from the winning routed upstream endpoint.</returns>
    private async Task<SingleFlightResult> ExecuteRoutedUpstreamLookupAsync(
        MatchedRoutingRule route,
        string qname,
        ushort qtype,
        ushort qclass,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        bool skipDnssecValidation,
        bool skipCacheStore,
        bool harvestSupplementary,
        TimeSpan perExchangeTimeout,
        CancellationToken cancellationToken)
    {
        long now = Environment.TickCount64;
        List<IPEndPoint> orderedUpstreams = route.Endpoints
            .Where(IsUsableRoutedEndPoint)
            .OrderBy(ep => IsBackedOff(ep, now) ? 1 : 0)
            .ThenBy(ep => GetEstimatedRttScore(ep))
            .ToList();

        if (orderedUpstreams.Count == 0)
        {
            throw new IOException($"No usable endpoints available for routing rule '{route.MatchedZone}' resolving '{qname}'.");
        }

        var wireSpec = new DnsQuerySpec(qname, qtype, qclass);

        (DnsMessage? acceptedResponse, IPEndPoint? respondingServer, int networkQueries, Exception? lastErr) =
            await QueryCandidatesSimultaneouslyAsync(
                orderedUpstreams,
                zoneCutLabel: $"route:{route.MatchedZone}",
                wireSpec,
                recursionDesired: route.RecursionDesired,
                useEdns,
                dnssecOk,
                checkingDisabled,
                perExchangeTimeout,
                validateResponse: (qr, ep, isLast) =>
                {
                    if (qr.Message.Header.Truncated)
                    {
                        return (false, new IOException($"Routed upstream {ep} returned TC=1 over TCP."));
                    }

                    uint rcode = qr.Message.EffectiveResponseCode;
                    if (rcode is 1 or 2 or 4 or 5)
                    {
                        return (false, new IOException($"Routed upstream {ep} returned {DnsTypes.FormatRCode(rcode)}."));
                    }

                    if (route.RecursionDesired)
                    {
                        if (!qr.Message.Header.RecursionAvailable &&
                            qr.Message.Answers.Count == 0 &&
                            !qr.Message.Authorities.Any(a => a.Type == 6) &&
                            !isLast)
                        {
                            return (false, new IOException($"Routed upstream {ep} returned RA=0 without recursive answer/SOA."));
                        }
                    }
                    else
                    {
                        bool hasSoa = qr.Message.Authorities.Any(a => a.Type == 6);
                        if (rcode == 0 &&
                            !qr.Message.Header.AuthoritativeAnswer &&
                            qr.Message.Answers.Count == 0 &&
                            !hasSoa &&
                            qtype != 43 &&
                            !isLast)
                        {
                            return (false, new IOException($"Non-authoritative empty response from routed upstream {ep} without SOA."));
                        }
                    }

                    return (true, null);
                },
                cancellationToken);

        if (acceptedResponse is null || respondingServer is null)
        {
            LogAllRoutedUpstreamsFailed(route.MatchedZone, orderedUpstreams.Count, qname, lastErr?.Message ?? "no response");
            throw lastErr ?? new IOException($"All endpoints for routing rule '{route.MatchedZone}' failed resolving '{qname}'.");
        }

        uint finalRcode = acceptedResponse.EffectiveResponseCode;
        LogRoutedUpstreamAnswered(
            route.MatchedZone,
            respondingServer,
            qname,
            DnsTypes.FormatRecordType(qtype),
            DnsTypes.FormatRCode(finalRcode),
            acceptedResponse.Answers.Count,
            acceptedResponse.Authorities.Count,
            acceptedResponse.Additionals.Count);

        DnssecStatus dnssecStatus = DnssecStatus.Indeterminate;
        if (!skipDnssecValidation && _options.Dnssec.Enabled && !route.BypassDnssecValidation)
        {
            dnssecStatus = await _dnssecValidator.ValidateMessageAsync(
                wireSpec,
                acceptedResponse,
                FetchDnssecChainRecordAsync,
                cancellationToken);

            acceptedResponse = acceptedResponse with { DnssecStatus = dnssecStatus };

            if (dnssecStatus == DnssecStatus.Bogus)
            {
                LogRoutedDnssecBogus(route.MatchedZone, qname, DnsTypes.FormatRecordType(qtype));
                return new SingleFlightResult(acceptedResponse, networkQueries, respondingServer, ".");
            }
        }

        if (!skipCacheStore)
        {
            CacheResolvedResponse(
                acceptedResponse,
                qname,
                qtype,
                qclass,
                dnssecOk,
                dnssecStatus,
                zoneCut: ".",
                enforceBailiwick: false,
                harvestSupplementary);
        }

        return new SingleFlightResult(acceptedResponse, networkQueries, respondingServer, ".");
    }

    /// <summary>
    /// Resolves a lookup step by forwarding over TCP-only (<c>RD=1</c>) to configured <see cref="DnsResolutionOptions.PredefinedUpstreamServers"/>
    /// ranked by backoff status and EWMA RTT, validating DNSSEC and caching answers individually.
    /// </summary>
    /// <param name="qname">Normalized target FQDN.</param>
    /// <param name="qtype">16-bit RR type.</param>
    /// <param name="qclass">16-bit DNS class.</param>
    /// <param name="useEdns">Whether to include EDNS0.</param>
    /// <param name="dnssecOk">Whether to set <c>DO=1</c>.</param>
    /// <param name="checkingDisabled">Whether to set <c>CD=1</c>.</param>
    /// <param name="skipDnssecValidation">Whether to bypass validator execution.</param>
    /// <param name="skipCacheStore">Whether to bypass cache storage.</param>
    /// <param name="harvestSupplementary">Whether supplementary section records should be harvested individually.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP timeout.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Step result from the winning predefined upstream.</returns>
    private async Task<SingleFlightResult> ExecutePredefinedUpstreamLookupAsync(
        string qname,
        ushort qtype,
        ushort qclass,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        bool skipDnssecValidation,
        bool skipCacheStore,
        bool harvestSupplementary,
        TimeSpan perExchangeTimeout,
        CancellationToken cancellationToken)
    {
        if (_predefinedUpstreamEndPoints.Count == 0)
        {
            throw new InvalidOperationException("No valid PredefinedUpstreamServers are configured.");
        }

        // Order predefined upstream endpoints by health (not backed off first) and jittered EWMA RTT.
        long now = Environment.TickCount64;
        List<IPEndPoint> orderedUpstreams = _predefinedUpstreamEndPoints
            .OrderBy(ep => IsBackedOff(ep, now) ? 1 : 0)
            .ThenBy(ep => GetEstimatedRttScore(ep))
            .ToList();

        var wireSpec = new DnsQuerySpec(qname, qtype, qclass);

        (DnsMessage? acceptedResponse, IPEndPoint? respondingServer, int networkQueries, Exception? lastErr) =
            await QueryCandidatesSimultaneouslyAsync(
                orderedUpstreams,
                zoneCutLabel: "<predefined>",
                wireSpec,
                recursionDesired: true,
                useEdns,
                dnssecOk,
                checkingDisabled,
                perExchangeTimeout,
                validateResponse: (qr, ep, isLast) =>
                {
                    if (qr.Message.Header.Truncated)
                    {
                        return (false, new IOException($"Upstream {ep} returned TC=1 over TCP."));
                    }

                    uint rcode = qr.Message.EffectiveResponseCode;
                    if (rcode is 1 or 2 or 4 or 5)
                    {
                        return (false, new IOException($"Upstream {ep} returned {DnsTypes.FormatRCode(rcode)}."));
                    }

                    if (!qr.Message.Header.RecursionAvailable &&
                        qr.Message.Answers.Count == 0 &&
                        !qr.Message.Authorities.Any(a => a.Type == 6) &&
                        !isLast)
                    {
                        return (false, new IOException($"Predefined upstream {ep} returned RA=0 without recursive answer/SOA."));
                    }

                    return (true, null);
                },
                cancellationToken);

        if (acceptedResponse is null || respondingServer is null)
        {
            LogAllPredefinedUpstreamsFailed(orderedUpstreams.Count, qname, lastErr?.Message ?? "no response");
            throw lastErr ?? new IOException($"All predefined upstream DNS servers failed resolving '{qname}'.");
        }

        uint finalRcode = acceptedResponse.EffectiveResponseCode;
        LogPredefinedUpstreamAnswered(
            respondingServer,
            qname,
            DnsTypes.FormatRecordType(qtype),
            DnsTypes.FormatRCode(finalRcode),
            acceptedResponse.Answers.Count,
            acceptedResponse.Authorities.Count,
            acceptedResponse.Additionals.Count);

        // Validate DNSSEC chain anchored at IANA Root KSKs when enabled and not bypassed.
        DnssecStatus dnssecStatus = DnssecStatus.Indeterminate;
        if (!skipDnssecValidation && _options.Dnssec.Enabled)
        {
            dnssecStatus = await _dnssecValidator.ValidateMessageAsync(
                wireSpec,
                acceptedResponse,
                FetchDnssecChainRecordAsync,
                cancellationToken);

            acceptedResponse = acceptedResponse with { DnssecStatus = dnssecStatus };

            if (dnssecStatus == DnssecStatus.Bogus)
            {
                LogPredefinedDnssecBogus(qname, DnsTypes.FormatRecordType(qtype));
                return new SingleFlightResult(acceptedResponse, networkQueries, respondingServer, ".");
            }
        }

        if (!skipCacheStore)
        {
            CacheResolvedResponse(
                acceptedResponse,
                qname,
                qtype,
                qclass,
                dnssecOk,
                dnssecStatus,
                zoneCut: ".",
                enforceBailiwick: false,
                harvestSupplementary);
        }

        return new SingleFlightResult(acceptedResponse, networkQueries, respondingServer, ".");
    }

    /// <summary>
    /// Walks only the contiguous CNAME/DNAME chain starting at <paramref name="startQName"/> inside a forwarding response
    /// and caches those reachable aliases safely with validated <see cref="DnssecStatus"/>.
    /// </summary>
    /// <param name="msg">Upstream response message.</param>
    /// <param name="startQName">Normalized starting QNAME for the lookup step.</param>
    /// <param name="qclass">DNS class.</param>
    /// <param name="dnssecOk">Whether RRSIGs are bundled.</param>
    /// <param name="dnssecStatus">Validated DNSSEC status for the answer records.</param>
    /// <returns><see langword="true"/> if at least one alias record was cached.</returns>
    private bool CacheReachableChainCnamesAndDnames(
        DnsMessage msg,
        string startQName,
        ushort qclass,
        bool dnssecOk,
        DnssecStatus dnssecStatus)
    {
        if (dnssecStatus == DnssecStatus.Bogus) return false;

        bool storedAny = false;
        string cursor = startQName;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < MaxCnameDepth && seen.Add(cursor); i++)
        {
            DnsResourceRecord? cname = msg.Answers.FirstOrDefault(r =>
                r.Type == 5 &&
                DnsNameUtil.NormalizeFqdn(r.Name) == cursor &&
                r.ParsedData is DomainTargetRecordData);

            if (cname is not null)
            {
                var toStore = new List<DnsResourceRecord> { cname };
                if (dnssecOk)
                {
                    toStore.AddRange(msg.Answers.Where(r =>
                        DnsNameUtil.NormalizeFqdn(r.Name) == cursor && IsMatchingRrsig(r, 5)));
                }
                _cache.StorePositive(cursor, 5, qclass, dnssecOk, isCnameAlias: true, toStore, Array.Empty<DnsResourceRecord>(), CredibilityRank.Authoritative, dnssecStatus);
                storedAny = true;
                cursor = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)cname.ParsedData!).TargetDomain);
                continue;
            }

            DnsResourceRecord? dname = msg.Answers.FirstOrDefault(r =>
                r.Type == 39 &&
                r.ParsedData is DomainTargetRecordData &&
                DnsNameUtil.IsStrictSubdomain(cursor, DnsNameUtil.NormalizeFqdn(r.Name)));

            if (dname is not null)
            {
                string owner = DnsNameUtil.NormalizeFqdn(dname.Name);
                var toStore = new List<DnsResourceRecord> { dname };
                if (dnssecOk)
                {
                    toStore.AddRange(msg.Answers.Where(r =>
                        DnsNameUtil.NormalizeFqdn(r.Name) == owner && IsMatchingRrsig(r, 39)));
                }
                _cache.StorePositive(owner, 39, qclass, dnssecOk, isCnameAlias: false, toStore, Array.Empty<DnsResourceRecord>(), CredibilityRank.Authoritative, dnssecStatus);
                storedAny = true;
                cursor = DnsNameUtil.SubstituteDname(cursor, owner, DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)dname.ParsedData!).TargetDomain));
                continue;
            }

            break;
        }

        return storedAny;
    }

    /// <summary>
    /// Performs full iterative resolution (<c>RD=0</c>) over TCP-only from the closest cached delegation
    /// (parent cut for <c>DS</c> Type 43) or IANA Root Hints, following NS referrals, resolving glueless NS targets,
    /// validating terminal answers/denials via DNSSEC, and storing individual RR sets in cache.
    /// </summary>
    /// <param name="qname">Normalized target FQDN.</param>
    /// <param name="qtype">16-bit RR type code.</param>
    /// <param name="qclass">16-bit DNS class code.</param>
    /// <param name="nsDepth">Current recursion nesting depth for glueless NS resolution.</param>
    /// <param name="useEdns">Whether to advertise EDNS0.</param>
    /// <param name="dnssecOk">Whether to set <c>DO=1</c>.</param>
    /// <param name="checkingDisabled">Whether Checking Disabled (<c>CD=1</c>) bit should be propagated.</param>
    /// <param name="skipDnssecValidation">Whether to bypass <see cref="IDnssecValidator"/> execution.</param>
    /// <param name="skipCacheStore">Whether to skip positive/negative cache writes.</param>
    /// <param name="harvestSupplementary">Whether supplementary section records should be harvested individually.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP timeout.</param>
    /// <param name="activeNsResolutions">Cyclic NS lookup guard set.</param>
    /// <param name="cancellationToken">Budget/shutdown cancellation token.</param>
    /// <returns>Step result pairing the accepted upstream message with its answering zone cut.</returns>
    private async Task<SingleFlightResult> ExecuteIterativeLookupAsync(
        string qname,
        ushort qtype,
        ushort qclass,
        int nsDepth,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        bool skipDnssecValidation,
        bool skipCacheStore,
        bool harvestSupplementary,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        CancellationToken cancellationToken)
    {
        int totalNetworkQueries = 0;

        // RFC 4035 §3.1.4.1: DS records reside in the parent zone, so start from parent cut when qtype == 43.
        (string zoneCut, List<NsTarget> zoneServers) = FindClosestDelegation(qname, qtype);
        LogIterativeStarting(qname, DnsTypes.FormatRecordType(qtype), zoneCut, zoneServers.Count, nsDepth);

        for (int hop = 0; hop < MaxDelegationHops; hop++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            (List<IPEndPoint> candidateEndPoints, bool hasUncachedNsNames) = await ResolveZoneEndPointsAsync(
                zoneCut,
                zoneServers,
                nsDepth,
                useEdns,
                perExchangeTimeout,
                activeNsResolutions,
                forceResolveUncached: false,
                cancellationToken);

            if (candidateEndPoints.Count == 0)
            {
                LogNoReachableZoneIps(zoneCut, qname);
                throw new IOException($"No reachable nameserver IPs for zone '{zoneCut}' while resolving '{qname}'.");
            }

            var wireSpec = new DnsQuerySpec(qname, qtype, qclass);

            (DnsMessage? acceptedResponse, IPEndPoint? respondingServer, int hopQueries, Exception? lastErr) =
                await QueryZoneCandidatesAsync(
                    candidateEndPoints,
                    zoneCut,
                    wireSpec,
                    useEdns,
                    dnssecOk,
                    checkingDisabled,
                    perExchangeTimeout,
                    cancellationToken);

            totalNetworkQueries += hopQueries;

            // Fall back to resolving previously skipped glueless NS hostnames if all initial IPs failed.
            if (acceptedResponse is null && hasUncachedNsNames && nsDepth < MaxNsResolutionDepth)
            {
                LogFallingBackToGluelessNs(candidateEndPoints.Count, zoneCut);

                (List<IPEndPoint> fallbackEndPoints, _) = await ResolveZoneEndPointsAsync(
                    zoneCut,
                    zoneServers,
                    nsDepth,
                    useEdns,
                    perExchangeTimeout,
                    activeNsResolutions,
                    forceResolveUncached: true,
                    cancellationToken);

                var untriedEndPoints = fallbackEndPoints.Except(candidateEndPoints).ToList();
                if (untriedEndPoints.Count > 0)
                {
                    (acceptedResponse, respondingServer, int fallbackQueries, Exception? fallbackErr) =
                        await QueryZoneCandidatesAsync(
                            untriedEndPoints,
                            zoneCut,
                            wireSpec,
                            useEdns,
                            dnssecOk,
                            checkingDisabled,
                            perExchangeTimeout,
                            cancellationToken);

                    totalNetworkQueries += fallbackQueries;
                    lastErr = fallbackErr ?? lastErr;
                }
            }

            if (acceptedResponse is null || respondingServer is null)
            {
                LogAllZoneServersFailed(zoneCut, qname, lastErr?.Message ?? "no response");
                throw lastErr ?? new IOException($"All nameservers for zone '{zoneCut}' failed resolving '{qname}'.");
            }

            uint finalRcode = acceptedResponse.EffectiveResponseCode;

            LogIterativeResponseAccepted(
                respondingServer,
                zoneCut,
                DnsTypes.FormatRCode(finalRcode),
                acceptedResponse.Header.AuthoritativeAnswer,
                acceptedResponse.Answers.Count,
                acceptedResponse.Authorities.Count,
                acceptedResponse.Additionals.Count);

            // Determine whether this hop is an intermediate NS referral that should descend rather than terminate.
            bool hasAuthoritativeSoa = acceptedResponse.Header.AuthoritativeAnswer &&
                                       acceptedResponse.Authorities.Any(a => a.Type == 6);

            if (finalRcode != 3 &&
                acceptedResponse.Answers.Count == 0 &&
                !hasAuthoritativeSoa &&
                TryExtractReferral(acceptedResponse, zoneCut, qname, qtype, out string? nextZoneCut, out List<NsTarget>? nextServers))
            {
                LogReferralFollowed(zoneCut, nextZoneCut, nextServers!.Count);

                _cache.StoreDelegation(nextZoneCut!, nextServers);
                zoneCut = nextZoneCut!;
                zoneServers = nextServers;
                continue;
            }

            // Terminal answer, NXDOMAIN, or authoritative NODATA reached: validate DNSSEC if enabled.
            DnssecStatus dnssecStatus = DnssecStatus.Indeterminate;
            if (!skipDnssecValidation && _options.Dnssec.Enabled)
            {
                dnssecStatus = await _dnssecValidator.ValidateMessageAsync(
                    wireSpec,
                    acceptedResponse,
                    FetchDnssecChainRecordAsync,
                    cancellationToken);

                acceptedResponse = acceptedResponse with { DnssecStatus = dnssecStatus };

                if (dnssecStatus == DnssecStatus.Bogus)
                {
                    LogIterativeDnssecBogus(qname, DnsTypes.FormatRecordType(qtype), zoneCut);
                    return new SingleFlightResult(acceptedResponse, totalNetworkQueries, respondingServer, zoneCut);
                }
            }

            if (!skipCacheStore)
            {
                CacheResolvedResponse(
                    acceptedResponse,
                    qname,
                    qtype,
                    qclass,
                    dnssecOk,
                    dnssecStatus,
                    zoneCut,
                    enforceBailiwick: true,
                    harvestSupplementary);
            }

            return new SingleFlightResult(acceptedResponse, totalNetworkQueries, respondingServer, zoneCut);
        }

        LogExceededDelegationHops(MaxDelegationHops, qname);
        throw new InvalidDataException($"Exceeded maximum delegation hops ({MaxDelegationHops}) resolving '{qname}'.");
    }

    /// <summary>
    /// Stores positive answers, alias chains (plus terminal in-bailiwick <c>CNAME</c>+<c>NXDOMAIN</c> targets),
    /// <c>NODATA</c>/<c>NXDOMAIN</c> entries (with SOA bailiwick validation or fallback TTL when SOA-less negative replies arrive),
    /// and optional supplementary individual RR entries cleanly into <see cref="_cache"/>.
    /// </summary>
    /// <param name="acceptedResponse">Validated non-Bogus upstream DNS message.</param>
    /// <param name="qname">Normalized target FQDN.</param>
    /// <param name="qtype">16-bit RR type.</param>
    /// <param name="qclass">16-bit DNS class.</param>
    /// <param name="dnssecOk">Effective DNSSEC partition flag.</param>
    /// <param name="dnssecStatus">Validated DNSSEC status.</param>
    /// <param name="zoneCut">Answering zone cut (or <c>"."</c> for forwarding/routed paths).</param>
    /// <param name="enforceBailiwick">Whether strict subdomain-or-equal bailiwick filtering against <paramref name="zoneCut"/> applies.</param>
    /// <param name="harvestSupplementary">Whether supplementary section RR types should be harvested individually.</param>
    private void CacheResolvedResponse(
        DnsMessage acceptedResponse,
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        DnssecStatus dnssecStatus,
        string zoneCut,
        bool enforceBailiwick,
        bool harvestSupplementary)
    {
        if (dnssecStatus == DnssecStatus.Bogus)
        {
            return;
        }

        uint finalRcode = acceptedResponse.EffectiveResponseCode;
        bool isReferralLike = acceptedResponse.Authorities.Any(a => a.Type == 2) &&
                              !acceptedResponse.Header.AuthoritativeAnswer;
        bool allowFallbackWithoutSoa = !isReferralLike &&
                                       (acceptedResponse.Header.AuthoritativeAnswer ||
                                        acceptedResponse.Header.RecursionAvailable ||
                                        !enforceBailiwick);

        if (finalRcode == 3)
        {
            if (acceptedResponse.Answers.Count == 0)
            {
                CacheValidNegativeSoa(
                    qname,
                    qtype,
                    qclass,
                    dnssecOk,
                    isNxDomain: true,
                    zoneCut,
                    acceptedResponse.Authorities,
                    dnssecStatus,
                    allowFallbackWithoutSoa: true);
            }
            else
            {
                if (enforceBailiwick)
                {
                    CacheInBailiwickCnameAndDname(acceptedResponse, zoneCut, qclass, dnssecOk, dnssecStatus);
                }
                else
                {
                    CacheReachableChainCnamesAndDnames(acceptedResponse, qname, qclass, dnssecOk, dnssecStatus);
                }

                // Cache terminal target NXDOMAIN when an inline CNAME/DNAME terminates within the answering zone.
                string terminalTarget = ResolveTerminalAliasTarget(qname, acceptedResponse.Answers);
                if (!string.Equals(terminalTarget, qname, StringComparison.Ordinal) &&
                    (!enforceBailiwick || DnsNameUtil.IsSubdomainOrEqual(terminalTarget, zoneCut)))
                {
                    CacheValidNegativeSoa(
                        terminalTarget,
                        qtype,
                        qclass,
                        dnssecOk,
                        isNxDomain: true,
                        zoneCut,
                        acceptedResponse.Authorities,
                        dnssecStatus,
                        allowFallbackWithoutSoa: true);
                }
            }

            return;
        }

        if (acceptedResponse.Answers.Count > 0)
        {
            if (qtype != 255)
            {
                List<DnsResourceRecord> direct = acceptedResponse.Answers
                    .Where(r => DnsNameUtil.NormalizeFqdn(r.Name) == qname &&
                                (!enforceBailiwick || DnsNameUtil.IsSubdomainOrEqual(r.Name, zoneCut)) &&
                                (r.Type == qtype || (dnssecOk && IsMatchingRrsig(r, qtype))))
                    .ToList();

                if (direct.Any(r => r.Type == qtype))
                {
                    _cache.StorePositive(
                        qname,
                        qtype,
                        qclass,
                        dnssecOk,
                        isCnameAlias: false,
                        direct,
                        acceptedResponse.Authorities,
                        CredibilityRank.Authoritative,
                        dnssecStatus);
                }
                else
                {
                    bool storedAlias = enforceBailiwick
                        ? CacheInBailiwickCnameAndDname(acceptedResponse, zoneCut, qclass, dnssecOk, dnssecStatus)
                        : CacheReachableChainCnamesAndDnames(acceptedResponse, qname, qclass, dnssecOk, dnssecStatus);

                    if (!storedAlias)
                    {
                        CacheValidNegativeSoa(
                            qname,
                            qtype,
                            qclass,
                            dnssecOk,
                            isNxDomain: false,
                            zoneCut,
                            acceptedResponse.Authorities,
                            dnssecStatus,
                            allowFallbackWithoutSoa);
                    }
                }
            }

            if (harvestSupplementary)
            {
                HarvestResponseRecordsToCache(acceptedResponse, zoneCut, qname, qtype, qclass, dnssecOk, dnssecStatus);
            }

            return;
        }

        CacheValidNegativeSoa(
            qname,
            qtype,
            qclass,
            dnssecOk,
            isNxDomain: false,
            zoneCut,
            acceptedResponse.Authorities,
            dnssecStatus,
            allowFallbackWithoutSoa);

        if (harvestSupplementary)
        {
            HarvestResponseRecordsToCache(acceptedResponse, zoneCut, qname, qtype, qclass, dnssecOk, dnssecStatus);
        }
    }

    /// <summary>
    /// Walks inline <c>CNAME</c> and RFC 6672 <c>DNAME</c> hops starting at <paramref name="startQName"/>
    /// to identify the terminal target domain name referenced inside <paramref name="answers"/>.
    /// </summary>
    /// <param name="startQName">Normalized initial query domain name.</param>
    /// <param name="answers">Answer section records from the upstream message.</param>
    /// <returns>Final resolved alias target domain name.</returns>
    private static string ResolveTerminalAliasTarget(string startQName, IReadOnlyList<DnsResourceRecord> answers)
    {
        string cursor = startQName;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < MaxCnameDepth && seen.Add(cursor); i++)
        {
            DnsResourceRecord? cname = answers.FirstOrDefault(r =>
                r.Type == 5 &&
                DnsNameUtil.NormalizeFqdn(r.Name) == cursor &&
                r.ParsedData is DomainTargetRecordData);

            if (cname is not null)
            {
                cursor = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)cname.ParsedData!).TargetDomain);
                continue;
            }

            DnsResourceRecord? dname = answers.FirstOrDefault(r =>
                r.Type == 39 &&
                r.ParsedData is DomainTargetRecordData &&
                DnsNameUtil.IsStrictSubdomain(cursor, DnsNameUtil.NormalizeFqdn(r.Name)));

            if (dname is not null)
            {
                string owner = DnsNameUtil.NormalizeFqdn(dname.Name);
                string target = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)dname.ParsedData!).TargetDomain);
                cursor = DnsNameUtil.SubstituteDname(cursor, owner, target);
                continue;
            }

            break;
        }

        return cursor;
    }

    /// <summary>
    /// Opportunistically extracts and caches additional in-bailiwick RRSets returned in validated upstream
    /// Answer/Authority sections plus glue A/AAAA records in Additionals.
    /// </summary>
    /// <param name="msg">Validated non-Bogus upstream DNS message.</param>
    /// <param name="zoneCut">Authoritative zone cut bounding bailiwick.</param>
    /// <param name="primaryQName">Normalized primary QNAME already cached by the caller.</param>
    /// <param name="primaryQType">Primary QTYPE already cached by the caller.</param>
    /// <param name="qclass">DNS class code.</param>
    /// <param name="dnssecOk">Whether DNSSEC signatures are retained.</param>
    /// <param name="verifiedAnswerStatus">Validated DNSSEC status covering <see cref="DnsMessage.Answers"/>.</param>
    private void HarvestResponseRecordsToCache(
        DnsMessage msg,
        string zoneCut,
        string primaryQName,
        ushort primaryQType,
        ushort qclass,
        bool dnssecOk,
        DnssecStatus verifiedAnswerStatus)
    {
        if (verifiedAnswerStatus == DnssecStatus.Bogus) return;

        // Group supplementary in-bailiwick Answer RRSets (for ANY queries or bundled multi-type responses).
        foreach (var group in msg.Answers
            .Where(r => r.Type != 46 &&
                        r.Type != 41 &&
                        (_options.EnableIPv6 || r.Type != 28) &&
                        (_options.Dnssec.Enabled || r.Type is not (43 or 47 or 48 or 50 or 51 or 59 or 60)) &&
                        DnsNameUtil.IsSubdomainOrEqual(r.Name, zoneCut))
            .GroupBy(r => (Owner: DnsNameUtil.NormalizeFqdn(r.Name), r.Type, r.RawClass)))
        {
            if (group.Key.Owner == primaryQName && group.Key.Type == primaryQType) continue;

            var list = group.ToList();
            if (dnssecOk)
            {
                list.AddRange(msg.Answers.Where(r =>
                    DnsNameUtil.NormalizeFqdn(r.Name) == group.Key.Owner && IsMatchingRrsig(r, group.Key.Type)));
            }

            _cache.StorePositive(
                group.Key.Owner,
                group.Key.Type,
                group.Key.RawClass,
                dnssecOk,
                isCnameAlias: group.Key.Type == 5,
                list,
                Array.Empty<DnsResourceRecord>(),
                CredibilityRank.Authoritative,
                verifiedAnswerStatus);
        }

        // Opportunistically harvest in-bailiwick Additional A/AAAA address glue as lower-credibility AdditionalGlue.
        foreach (var glueGroup in msg.Additionals
            .Where(r => (r.Type == 1 || (_options.EnableIPv6 && r.Type == 28)) &&
                        r.RawClass == qclass &&
                        r.ParsedData is AddressRecordData &&
                        DnsNameUtil.IsSubdomainOrEqual(r.Name, zoneCut))
            .GroupBy(r => (Owner: DnsNameUtil.NormalizeFqdn(r.Name), r.Type)))
        {
            _cache.StorePositive(
                glueGroup.Key.Owner,
                glueGroup.Key.Type,
                qclass,
                dnssecOk: false,
                isCnameAlias: false,
                glueGroup.ToList(),
                Array.Empty<DnsResourceRecord>(),
                CredibilityRank.AdditionalGlue,
                DnssecStatus.Indeterminate);
        }
    }

    /// <summary>
    /// Queries a zone cut's sorted candidate nameservers simultaneously and validates authoritative/referral quality.
    /// </summary>
    /// <param name="candidateEndPoints">Sorted upstream endpoints for <paramref name="zoneCut"/>.</param>
    /// <param name="zoneCut">Zone cut domain name.</param>
    /// <param name="wireSpec">Query question specification.</param>
    /// <param name="useEdns">Whether to enable EDNS0.</param>
    /// <param name="dnssecOk">Whether to set <c>DO=1</c>.</param>
    /// <param name="checkingDisabled">Whether Checking Disabled (<c>CD=1</c>) bit should be propagated.</param>
    /// <param name="perExchangeTimeout">Per-exchange query timeout.</param>
    /// <param name="cancellationToken">Budget/shutdown cancellation token.</param>
    /// <returns>Accepted message, responding server endpoint, total queries transmitted, and last error if failed.</returns>
    private Task<(DnsMessage? Accepted, IPEndPoint? Responder, int QueriesSent, Exception? LastError)> QueryZoneCandidatesAsync(
        IReadOnlyList<IPEndPoint> candidateEndPoints,
        string zoneCut,
        DnsQuerySpec wireSpec,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        TimeSpan perExchangeTimeout,
        CancellationToken cancellationToken)
    {
        return QueryCandidatesSimultaneouslyAsync(
            candidateEndPoints,
            zoneCut,
            wireSpec,
            recursionDesired: false,
            useEdns,
            dnssecOk,
            checkingDisabled,
            perExchangeTimeout,
            validateResponse: (qr, ep, isLast) =>
            {
                if (qr.Message.Header.Truncated)
                {
                    return (false, new IOException($"Nameserver {ep} returned truncated response."));
                }

                uint rcode = qr.Message.EffectiveResponseCode;
                if (rcode is 1 or 2 or 4 or 5)
                {
                    return (false, new IOException($"Nameserver {ep} returned {DnsTypes.FormatRCode(rcode)}."));
                }

                bool hasReferral = TryExtractReferral(qr.Message, zoneCut, wireSpec.DomainName, wireSpec.QType, out _, out _);
                bool hasSoa = qr.Message.Authorities.Any(a => a.Type == 6);

                if (rcode == 3 && !qr.Message.Header.AuthoritativeAnswer && !hasSoa)
                {
                    return (false, new IOException($"Non-authoritative NXDOMAIN without SOA from {ep}."));
                }

                if (rcode == 0 &&
                    !qr.Message.Header.AuthoritativeAnswer &&
                    qr.Message.Answers.Count == 0 &&
                    !hasReferral)
                {
                    // Accept non-AA empty-answer DS responses carrying parent-zone DNSSEC denial proofs (NSEC/NSEC3/NS)
                    // rather than rejecting them as lame when TryExtractReferral blocked descending into child QNAME.
                    bool hasDsAuthorityProof = wireSpec.QType == 43 &&
                                               qr.Message.Authorities.Any(a => a.Type is 43 or 47 or 50 or 2);
                    if (hasDsAuthorityProof)
                    {
                        return (true, null);
                    }

                    if (hasSoa && isLast)
                    {
                        LogAcceptedLastResortNonAaSoa(ep, wireSpec.DomainName);
                        return (true, null);
                    }

                    return (false, new IOException($"Lame response from {ep} for zone '{zoneCut}'."));
                }

                return (true, null);
            },
            cancellationToken);
    }

    /// <summary>
    /// Dispatches queries simultaneously to ALL candidate upstream endpoints in <paramref name="candidates"/>,
    /// returning the first strictly valid response, falling back gracefully to soft-accepted responses if all
    /// strict checks fail, and attributing genuine successes vs. errors to per-server <see cref="UpstreamEndpointStats"/>
    /// without penalizing canceled race losers.
    /// </summary>
    /// <param name="candidates">Unique list of upstream IP endpoints.</param>
    /// <param name="zoneCutLabel">Diagnostic zone cut label for logging.</param>
    /// <param name="wireSpec">DNS question to transmit.</param>
    /// <param name="recursionDesired"><c>RD</c> header flag.</param>
    /// <param name="useEdns">Whether to advertise EDNS0.</param>
    /// <param name="dnssecOk">Whether to set <c>DO=1</c>.</param>
    /// <param name="checkingDisabled">Whether Checking Disabled (<c>CD=1</c>) bit should be set.</param>
    /// <param name="perExchangeTimeout">Per-exchange timeout.</param>
    /// <param name="validateResponse">Domain-specific response acceptability predicate.</param>
    /// <param name="cancellationToken">Budget/shutdown cancellation token.</param>
    /// <returns>Accepted <see cref="DnsMessage"/>, responder endpoint, queries transmitted, and last observed exception.</returns>
    private async Task<(DnsMessage? Accepted, IPEndPoint? Responder, int QueriesSent, Exception? LastError)> QueryCandidatesSimultaneouslyAsync(
        IReadOnlyList<IPEndPoint> candidates,
        string zoneCutLabel,
        DnsQuerySpec wireSpec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        TimeSpan perExchangeTimeout,
        Func<DnsQueryResult, IPEndPoint, bool, (bool Valid, Exception? Error)> validateResponse,
        CancellationToken cancellationToken)
    {
        if (candidates.Count == 0)
        {
            return (null, null, 0, new IOException($"No candidate endpoints for '{zoneCutLabel}'."));
        }

        cancellationToken.ThrowIfCancellationRequested();

        int queriesSent = 0;
        Exception? lastErr = null;
        (DnsMessage Message, IPEndPoint Responder, double RttMs)? softFallback = null;

        var pending = new List<(Task<EndpointAttemptResult> Task, CancellationTokenSource Cts)>(candidates.Count);
        foreach (IPEndPoint ep in candidates)
        {
            var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            Task<EndpointAttemptResult> attemptTask = QueryOneEndpointAsync(
                ep,
                zoneCutLabel,
                wireSpec,
                recursionDesired,
                useEdns,
                dnssecOk,
                checkingDisabled,
                perExchangeTimeout,
                validateResponse,
                () => Interlocked.Increment(ref queriesSent),
                attemptCts.Token);

            pending.Add((attemptTask, attemptCts));
        }

        try
        {
            while (pending.Count > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();

                Task<EndpointAttemptResult> finishedTask = await Task.WhenAny(pending.Select(static p => p.Task));
                int finishedIndex = pending.FindIndex(p => ReferenceEquals(p.Task, finishedTask));
                (Task<EndpointAttemptResult> _, CancellationTokenSource finishedCts) = pending[finishedIndex];
                pending.RemoveAt(finishedIndex);

                EndpointAttemptResult res;
                try
                {
                    res = await finishedTask;
                }
                finally
                {
                    finishedCts.Dispose();
                }

                if (res.Accepted is not null)
                {
                    GetOrCreateUpstreamStats(res.Responder).IncrementSuccess();
                    RecordEndpointSuccessRtt(res.Responder, res.RttMs);

                    foreach ((Task<EndpointAttemptResult> otherTask, CancellationTokenSource otherCts) in pending)
                    {
                        try { otherCts.Cancel(); } catch (ObjectDisposedException) { }
                        ObserveAndDisposeCts(otherTask, otherCts);
                    }
                    pending.Clear();

                    return (res.Accepted, res.Responder, queriesSent, null);
                }

                if (res.SoftAccepted is not null && softFallback is null)
                {
                    softFallback = (res.SoftAccepted, res.Responder, res.RttMs);
                    continue;
                }

                if (res.Error is not null && res.Error is not OperationCanceledException)
                {
                    lastErr = res.Error;
                }
            }

            if (softFallback is { } chosenFallback)
            {
                GetOrCreateUpstreamStats(chosenFallback.Responder).IncrementSuccess();
                RecordEndpointSuccessRtt(chosenFallback.Responder, chosenFallback.RttMs);
                return (chosenFallback.Message, chosenFallback.Responder, queriesSent, null);
            }

            return (null, null, queriesSent, lastErr);
        }
        finally
        {
            if (pending.Count > 0)
            {
                foreach ((Task<EndpointAttemptResult> remainingTask, CancellationTokenSource remainingCts) in pending)
                {
                    try { remainingCts.Cancel(); } catch (ObjectDisposedException) { }
                    ObserveAndDisposeCts(remainingTask, remainingCts);
                }
                pending.Clear();
            }
        }
    }

    /// <summary>
    /// Queries a single upstream <see cref="IPEndPoint"/> (via UDP-first with 500ms parallel TCP fallback when
    /// <see cref="DnsResolutionOptions.EnableUpstreamUdp"/> is enabled, or persistent TCP directly),
    /// evaluates strict and soft response validity, and updates <see cref="UpstreamEndpointStats"/> failures on real errors.
    /// </summary>
    private async Task<EndpointAttemptResult> QueryOneEndpointAsync(
        IPEndPoint ep,
        string zoneCutLabel,
        DnsQuerySpec wireSpec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        TimeSpan perExchangeTimeout,
        Func<DnsQueryResult, IPEndPoint, bool, (bool Valid, Exception? Error)> validateResponse,
        Action onSent,
        CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return new EndpointAttemptResult(null, null, ep, 0, new OperationCanceledException("Query canceled before dispatch."));
        }

        long startTicks = Environment.TickCount64;
        try
        {
            LogQueryingEndpoint(ep, zoneCutLabel, wireSpec.DomainName, DnsTypes.FormatRecordType(wireSpec.QType), recursionDesired, useEdns, dnssecOk, checkingDisabled);

            onSent();

            DnsQueryResult queryResult = await QuerySingleEndpointTransportAsync(
                ep,
                wireSpec,
                recursionDesired,
                useEdns,
                dnssecOk,
                checkingDisabled,
                perExchangeTimeout,
                cancellationToken);

            double rttMs = Math.Max(1.0, Environment.TickCount64 - startTicks);
            (bool strictValid, Exception? validationErr) = validateResponse(queryResult, ep, false);
            if (strictValid)
            {
                return new EndpointAttemptResult(queryResult.Message, null, ep, rttMs, null);
            }

            (bool softValid, _) = validateResponse(queryResult, ep, true);
            if (softValid)
            {
                return new EndpointAttemptResult(null, queryResult.Message, ep, rttMs, validationErr);
            }

            GetOrCreateUpstreamStats(ep).IncrementFailure();
            LogUpstreamResponseRejected(ep, zoneCutLabel, wireSpec.DomainName, validationErr?.Message ?? "invalid");
            return new EndpointAttemptResult(null, null, ep, rttMs, validationErr);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return new EndpointAttemptResult(null, null, ep, 0, new OperationCanceledException("Query canceled by caller or superseded by simultaneous winner."));
        }
        catch (Exception ex) when (ex is TimeoutException or SocketException or IOException or InvalidDataException)
        {
            GetOrCreateUpstreamStats(ep).IncrementFailure();
            MarkEndpointUnreachable(ep, ex);
            return new EndpointAttemptResult(null, null, ep, 0, ex);
        }
    }

    /// <summary>
    /// Executes an upstream DNS exchange using either persistent pooled TCP directly or UDP-first with a 500ms fallback
    /// timer into parallel persistent TCP; if a valid UDP response arrives after TCP opening starts, returns the UDP
    /// response immediately while keeping the TCP connection opening in the background pool.
    /// </summary>
    private async Task<DnsQueryResult> QuerySingleEndpointTransportAsync(
        IPEndPoint ep,
        DnsQuerySpec wireSpec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        TimeSpan perExchangeTimeout,
        CancellationToken cancellationToken)
    {
        if (!_options.Resolution.EnableUpstreamUdp)
        {
            return await _pool.QueryEndPointAsync(
                ep,
                wireSpec,
                recursionDesired,
                useEdns,
                dnssecOk,
                perExchangeTimeout,
                cancellationToken,
                checkingDisabled);
        }

        var udpCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Task<DnsQueryResult> udpTask = QueryEndpointUdpAsync(
            ep,
            wireSpec,
            recursionDesired,
            useEdns,
            dnssecOk,
            checkingDisabled,
            perExchangeTimeout,
            udpCts.Token);

        using var delayCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Task delayTask = Task.Delay(UdpFallbackToTcpDelayMs, delayCts.Token);
        Task firstCompleted = await Task.WhenAny(udpTask, delayTask);

        if (firstCompleted == udpTask)
        {
            delayCts.Cancel();
            if (cancellationToken.IsCancellationRequested)
            {
                ObserveAndDisposeCts(udpTask, udpCts);
                cancellationToken.ThrowIfCancellationRequested();
            }

            try
            {
                DnsQueryResult udpResult = await udpTask;
                udpCts.Dispose();

                if (!udpResult.Message.Header.Truncated)
                {
                    return udpResult;
                }

                LogUpstreamUdpFallbackTcp(ep, wireSpec.DomainName, "TC=1 truncated datagram");
            }
            catch (Exception ex) when (ex is TimeoutException or SocketException or IOException or InvalidDataException)
            {
                udpCts.Dispose();
                LogUpstreamUdpFallbackTcp(ep, wireSpec.DomainName, $"{ex.GetType().Name}: {ex.Message}");
            }

            return await _pool.QueryEndPointAsync(
                ep,
                wireSpec,
                recursionDesired,
                useEdns,
                dnssecOk,
                perExchangeTimeout,
                cancellationToken,
                checkingDisabled);
        }

        if (cancellationToken.IsCancellationRequested)
        {
            ObserveAndDisposeCts(udpTask, udpCts);
            cancellationToken.ThrowIfCancellationRequested();
        }

        LogUpstreamUdpFallbackTcp(ep, wireSpec.DomainName, "500ms timeout elapsed; opening TCP in parallel");

        // Launch pooled TCP with CancellationToken.None so TCP finishes opening in the pool even if UDP wins first.
        Task<DnsQueryResult> tcpTask = _pool.QueryEndPointAsync(
            ep,
            wireSpec,
            recursionDesired,
            useEdns,
            dnssecOk,
            perExchangeTimeout,
            CancellationToken.None,
            checkingDisabled);

        Task parallelWinner;
        try
        {
            parallelWinner = await Task.WhenAny(udpTask, tcpTask).WaitAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            try { udpCts.Cancel(); } catch (ObjectDisposedException) { }
            ObserveAndDisposeCts(udpTask, udpCts);
            ObserveTaskFault(tcpTask);
            throw;
        }

        if (parallelWinner == udpTask)
        {
            if (udpTask.IsCompletedSuccessfully && !udpTask.Result.Message.Header.Truncated)
            {
                udpCts.Dispose();
                ObserveTaskFault(tcpTask);
                LogUpstreamUdpWonAfterTcpStarted(ep, wireSpec.DomainName);
                return udpTask.Result;
            }

            ObserveTaskFault(udpTask);
            udpCts.Dispose();

            try
            {
                return await tcpTask.WaitAsync(cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                ObserveTaskFault(tcpTask);
                throw;
            }
        }

        if (tcpTask.IsCompletedSuccessfully)
        {
            try { udpCts.Cancel(); } catch (ObjectDisposedException) { }
            ObserveAndDisposeCts(udpTask, udpCts);
            return await tcpTask;
        }

        if (!udpTask.IsCompleted)
        {
            try
            {
                DnsQueryResult lateUdp = await udpTask.WaitAsync(cancellationToken);
                udpCts.Dispose();
                if (!lateUdp.Message.Header.Truncated)
                {
                    ObserveTaskFault(tcpTask);
                    return lateUdp;
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                try { udpCts.Cancel(); } catch (ObjectDisposedException) { }
                ObserveAndDisposeCts(udpTask, udpCts);
                ObserveTaskFault(tcpTask);
                throw;
            }
            catch (Exception ex) when (ex is TimeoutException or SocketException or IOException or InvalidDataException)
            {
                udpCts.Dispose();
                LogUpstreamUdpFallbackTcp(ep, wireSpec.DomainName, $"Late UDP attempt also failed ({ex.Message})");
            }
        }
        else
        {
            ObserveAndDisposeCts(udpTask, udpCts);
        }

        try
        {
            return await tcpTask.WaitAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            ObserveTaskFault(tcpTask);
            throw;
        }
    }

    /// <summary>
    /// Performs a single raw DNS-over-UDP datagram exchange with <paramref name="ep"/> (supporting RFC 6891 §6.2.2
    /// plain-DNS fallback on <c>BADVERS</c>/<c>FORMERR</c>/<c>NOTIMP</c> without <c>OPT</c>).
    /// </summary>
    private async Task<DnsQueryResult> QueryEndpointUdpAsync(
        IPEndPoint ep,
        DnsQuerySpec wireSpec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        TimeSpan perExchangeTimeout,
        CancellationToken cancellationToken)
    {
        bool attemptEdns = useEdns;
        long deadlineTicks = Environment.TickCount64 + Math.Max(1L, (long)perExchangeTimeout.TotalMilliseconds);

        for (int ednsAttempt = 0; ednsAttempt < 2; ednsAttempt++)
        {
            long remainingMs = deadlineTicks - Environment.TickCount64;
            if (remainingMs <= 0)
            {
                throw new TimeoutException($"Upstream UDP query to {ep} timed out after {perExchangeTimeout.TotalSeconds:0.#}s.");
            }

            using var socket = new Socket(ep.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            using var exchangeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            exchangeCts.CancelAfter(TimeSpan.FromMilliseconds(remainingMs));

            try
            {
                await socket.ConnectAsync(ep, exchangeCts.Token);

                ushort txId = (ushort)RandomNumberGenerator.GetInt32(1, ushort.MaxValue + 1);
                byte[] queryBytes = DnsWireProtocol.BuildUdpDnsQuery(
                    txId,
                    wireSpec,
                    recursionDesired,
                    attemptEdns,
                    dnssecOk,
                    checkingDisabled,
                    (ushort)Math.Clamp(_options.Listener.MaxResponseUdpSize, 512, 4096));

                await socket.SendAsync(queryBytes, SocketFlags.None, exchangeCts.Token);

                byte[] recvBuffer = new byte[4096];
                while (true)
                {
                    int received = await socket.ReceiveAsync(recvBuffer, SocketFlags.None, exchangeCts.Token);
                    if (received < 12)
                    {
                        throw new InvalidDataException($"UDP DNS response from {ep} too short ({received} bytes).");
                    }

                    ushort respId = BinaryPrimitives.ReadUInt16BigEndian(recvBuffer.AsSpan(0, 2));
                    if (respId != txId)
                    {
                        continue;
                    }

                    DnsMessage parsed = DnsWireProtocol.ParseDnsResponse(recvBuffer.AsSpan(0, received), txId, wireSpec, _logger);
                    uint effectiveRcode = parsed.EffectiveResponseCode;
                    if (attemptEdns &&
                        ((parsed.EdnsInfo is null && effectiveRcode is 1 or 4) || effectiveRcode == 16))
                    {
                        attemptEdns = false;
                        break;
                    }

                    return new DnsQueryResult(ep, ReusedConnection: false, received, TimeSpan.Zero, parsed);
                }
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException($"Upstream UDP query to {ep} timed out after {perExchangeTimeout.TotalSeconds:0.#}s.");
            }
        }

        throw new IOException($"Upstream UDP query to {ep} failed after EDNS fallback.");
    }

    /// <summary>
    /// Attaches a synchronous exception observer to a detached background task so unobserved exceptions never escalate.
    /// </summary>
    private static void ObserveTaskFault(Task task)
    {
        if (task.IsCompleted)
        {
            _ = task.Exception;
            return;
        }

        _ = task.ContinueWith(
            static t => _ = t.Exception,
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously | TaskContinuationOptions.OnlyOnFaulted,
            TaskScheduler.Default);
    }

    /// <summary>
    /// Attaches a continuation observing any fault exception on a canceled background attempt
    /// and disposing its linked <see cref="CancellationTokenSource"/> safely only after completion.
    /// </summary>
    /// <param name="task">Detached background attempt task.</param>
    /// <param name="cts">Linked <see cref="CancellationTokenSource"/> dedicated to <paramref name="task"/>.</param>
    private static void ObserveAndDisposeCts(Task task, CancellationTokenSource cts)
    {
        _ = task.ContinueWith(
            static (t, state) =>
            {
                _ = t.Exception;
                ((CancellationTokenSource)state!).Dispose();
            },
            cts,
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    /// <summary>
    /// Updates the exponentially weighted moving average (EWMA) smoothed RTT estimate for <paramref name="ep"/>.
    /// </summary>
    /// <param name="ep">Upstream server endpoint.</param>
    /// <param name="rttMs">Observed exchange round-trip latency in milliseconds.</param>
    private void RecordEndpointSuccessRtt(IPEndPoint ep, double rttMs)
    {
        _endpointRttMs.AddOrUpdate(
            ep,
            rttMs,
            (_, existing) => (existing * 0.7) + (rttMs * 0.3));
    }

    /// <summary>
    /// Computes candidate sort score combining smoothed EWMA RTT (default 75ms) plus small cryptographic jitter.
    /// </summary>
    /// <param name="ep">Candidate upstream endpoint.</param>
    /// <returns>Composite latency score in milliseconds.</returns>
    private double GetEstimatedRttScore(IPEndPoint ep)
    {
        double baseRtt = _endpointRttMs.TryGetValue(ep, out double rtt) ? rtt : 75.0;
        return baseRtt + RandomNumberGenerator.GetInt32(0, 20);
    }

    /// <summary>
    /// Stores only in-bailiwick <c>CNAME</c> and <c>DNAME</c> records found in an iterative Answer section.
    /// </summary>
    /// <param name="msg">Upstream response message.</param>
    /// <param name="zoneCut">Authoritative zone cut bounding bailiwick.</param>
    /// <param name="qclass">DNS class.</param>
    /// <param name="dnssecOk">Whether accompanying RRSIG records are included.</param>
    /// <param name="dnssecStatus">Validated DNSSEC status assigned to cached alias records.</param>
    /// <returns><see langword="true"/> if at least one in-bailiwick alias record was cached.</returns>
    private bool CacheInBailiwickCnameAndDname(
        DnsMessage msg,
        string zoneCut,
        ushort qclass,
        bool dnssecOk,
        DnssecStatus dnssecStatus)
    {
        if (dnssecStatus == DnssecStatus.Bogus) return false;

        bool storedAny = false;

        foreach (DnsResourceRecord cname in msg.Answers.Where(r =>
            r.Type == 5 &&
            DnsNameUtil.IsSubdomainOrEqual(r.Name, zoneCut)))
        {
            string owner = DnsNameUtil.NormalizeFqdn(cname.Name);
            var toStore = new List<DnsResourceRecord> { cname };
            if (dnssecOk)
            {
                toStore.AddRange(msg.Answers.Where(r =>
                    DnsNameUtil.NormalizeFqdn(r.Name) == owner && IsMatchingRrsig(r, 5)));
            }
            _cache.StorePositive(owner, 5, qclass, dnssecOk, isCnameAlias: true, toStore, Array.Empty<DnsResourceRecord>(), CredibilityRank.Authoritative, dnssecStatus);
            storedAny = true;
        }

        foreach (DnsResourceRecord dname in msg.Answers.Where(r =>
            r.Type == 39 &&
            DnsNameUtil.IsSubdomainOrEqual(r.Name, zoneCut)))
        {
            string owner = DnsNameUtil.NormalizeFqdn(dname.Name);
            var toStore = new List<DnsResourceRecord> { dname };
            if (dnssecOk)
            {
                toStore.AddRange(msg.Answers.Where(r =>
                    DnsNameUtil.NormalizeFqdn(r.Name) == owner && IsMatchingRrsig(r, 39)));
            }
            _cache.StorePositive(owner, 39, qclass, dnssecOk, isCnameAlias: false, toStore, Array.Empty<DnsResourceRecord>(), CredibilityRank.Authoritative, dnssecStatus);
            storedAny = true;
        }

        return storedAny;
    }

    /// <summary>
    /// Validates SOA owner bailiwick before storing an RFC 2308 NXDOMAIN or NODATA negative cache entry,
    /// optionally falling back to <see cref="DnsCacheOptions.FallbackNegativeTtlSeconds"/> for legitimate SOA-less negative replies.
    /// </summary>
    /// <param name="qname">Queried domain name.</param>
    /// <param name="qtype">Queried RR type.</param>
    /// <param name="qclass">Queried class.</param>
    /// <param name="dnssecOk">DNSSEC-OK partition flag.</param>
    /// <param name="isNxDomain"><see langword="true"/> for NXDOMAIN; <see langword="false"/> for NODATA.</param>
    /// <param name="answeringZoneCut">Answering zone cut.</param>
    /// <param name="authorities">Authority section records.</param>
    /// <param name="dnssecStatus">Validated DNSSEC status.</param>
    /// <param name="allowFallbackWithoutSoa">Permits caching short-lived negative entries when an authoritative/recursive reply omitted an SOA.</param>
    private void CacheValidNegativeSoa(
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        bool isNxDomain,
        string answeringZoneCut,
        IReadOnlyList<DnsResourceRecord> authorities,
        DnssecStatus dnssecStatus,
        bool allowFallbackWithoutSoa = false)
    {
        if (dnssecStatus == DnssecStatus.Bogus) return;

        DnsResourceRecord? validSoa = authorities.FirstOrDefault(a =>
            a.Type == 6 &&
            a.ParsedData is SoaRecordData &&
            DnsNameUtil.IsSubdomainOrEqual(qname, a.Name) &&
            DnsNameUtil.IsSubdomainOrEqual(a.Name, answeringZoneCut));

        if (validSoa is null)
        {
            if (authorities.Any(a => a.Type == 6))
            {
                LogRejectedOutOfBailiwickSoa(qname, answeringZoneCut);
                return;
            }

            if (allowFallbackWithoutSoa && _options.Cache.FallbackNegativeTtlSeconds > 0)
            {
                IReadOnlyList<DnsResourceRecord> fallbackAuth = dnssecOk ? authorities : Array.Empty<DnsResourceRecord>();
                _cache.StoreNegative(
                    qname,
                    qtype,
                    qclass,
                    dnssecOk,
                    isNxDomain,
                    fallbackAuth,
                    dnssecStatus,
                    allowFallbackWithoutSoa: true);

                LogFallbackNegativeCached(
                    qname,
                    DnsTypes.FormatRecordType(qtype),
                    isNxDomain,
                    _options.Cache.FallbackNegativeTtlSeconds);
            }

            return;
        }

        IReadOnlyList<DnsResourceRecord> toStoreAuth = dnssecOk ? authorities : new[] { validSoa };
        _cache.StoreNegative(
            qname,
            qtype,
            qclass,
            dnssecOk,
            isNxDomain,
            toStoreAuth,
            dnssecStatus,
            allowFallbackWithoutSoa: false);
    }

    /// <summary>
    /// Determines whether <paramref name="rr"/> is an <c>RRSIG</c> (46) record whose Type Covered field matches <paramref name="coveredType"/>.
    /// </summary>
    /// <param name="rr">Candidate DNS resource record.</param>
    /// <param name="coveredType">Expected covered RR type code.</param>
    /// <returns><see langword="true"/> if matching RRSIG.</returns>
    private static bool IsMatchingRrsig(DnsResourceRecord rr, ushort coveredType) =>
        rr.Type == 46 &&
        rr.ParsedData is RrsigRecordData sig &&
        BinaryPrimitives.ReadUInt16BigEndian(sig.Header18.AsSpan(0, 2)) == coveredType;

    /// <summary>
    /// Walks inline <c>CNAME</c> records in an <c>NXDOMAIN</c> packet to determine whether the chain ends
    /// at an in-bailiwick authoritative <c>SOA</c> (terminal NXDOMAIN) or exits bailiwick for further chasing.
    /// </summary>
    /// <param name="msg">Upstream NXDOMAIN response message.</param>
    /// <param name="startTarget">Initial CNAME target domain.</param>
    /// <param name="answeringCut">Zone cut that answered this response.</param>
    /// <param name="clientDnssecOk">Whether covering CNAME RRSIGs should be retained.</param>
    /// <param name="accumulated">Accumulated client response answers extended with traversed inline CNAMEs.</param>
    /// <param name="visitedTargets">Alias loop-detection set.</param>
    /// <param name="nextHopTarget">Receives the terminal alias target domain.</param>
    /// <returns><see langword="true"/> if proven terminal NXDOMAIN inside <paramref name="answeringCut"/>; <see langword="false"/> to continue chasing.</returns>
    private static bool TryCheckInlineTerminalNxDomain(
        DnsMessage msg,
        string startTarget,
        string answeringCut,
        bool clientDnssecOk,
        List<DnsResourceRecord> accumulated,
        HashSet<string> visitedTargets,
        out string? nextHopTarget)
    {
        string cursor = startTarget;
        for (int i = 0; i < MaxCnameDepth; i++)
        {
            DnsResourceRecord? nextCname = msg.Answers.FirstOrDefault(r =>
                r.Type == 5 &&
                DnsNameUtil.NormalizeFqdn(r.Name) == cursor &&
                DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                r.ParsedData is DomainTargetRecordData);

            if (nextCname is null)
            {
                nextHopTarget = cursor;
                bool terminalInBailiwick = DnsNameUtil.IsSubdomainOrEqual(cursor, answeringCut) &&
                                          msg.Authorities.Any(a => a.Type == 6 &&
                                                                   DnsNameUtil.IsSubdomainOrEqual(cursor, a.Name) &&
                                                                   DnsNameUtil.IsSubdomainOrEqual(a.Name, answeringCut));
                return terminalInBailiwick;
            }

            if (!visitedTargets.Add(cursor))
            {
                throw new InvalidDataException($"CNAME loop detected inside response at '{cursor}'.");
            }

            accumulated.Add(nextCname);
            if (clientDnssecOk)
            {
                accumulated.AddRange(msg.Answers.Where(r =>
                    DnsNameUtil.NormalizeFqdn(r.Name) == cursor && IsMatchingRrsig(r, 5)));
            }
            cursor = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)nextCname.ParsedData!).TargetDomain);
        }

        nextHopTarget = cursor;
        return false;
    }

    /// <summary>
    /// Attempts to finish resolving a CNAME chain directly from additional in-bailiwick records already supplied
    /// inside the same <paramref name="answers"/> list without issuing redundant upstream network queries.
    /// </summary>
    /// <param name="answers">Answer section records from the upstream packet.</param>
    /// <param name="answeringCut">Zone cut bounding bailiwick.</param>
    /// <param name="startTarget">Next CNAME target domain.</param>
    /// <param name="qType">Requested terminal RR type.</param>
    /// <param name="effectiveDnssecOk">Internal DNSSEC flag used when returning cache-ready matches.</param>
    /// <param name="clientDnssecOk">Whether RRSIG records should be retained for client output.</param>
    /// <param name="accumulated">Accumulated client response answers extended locally.</param>
    /// <param name="visitedTargets">Alias loop guard set.</param>
    /// <param name="cacheFinalMatches">Receives terminal direct matches (with RRSIGs if internally enabled) ready for cache store.</param>
    /// <param name="remainingTarget">Receives the furthest target name reached inline.</param>
    /// <returns><see langword="true"/> if target data was found inline; <see langword="false"/> if chasing must continue remotely.</returns>
    private static bool TryResolveChainLocally(
        IReadOnlyList<DnsResourceRecord> answers,
        string answeringCut,
        string startTarget,
        ushort qType,
        bool effectiveDnssecOk,
        bool clientDnssecOk,
        List<DnsResourceRecord> accumulated,
        HashSet<string> visitedTargets,
        out List<DnsResourceRecord>? cacheFinalMatches,
        out string? remainingTarget)
    {
        string cursor = startTarget;
        for (int i = 0; i < MaxCnameDepth; i++)
        {
            List<DnsResourceRecord> clientDirect = answers
                .Where(r => DnsNameUtil.NormalizeFqdn(r.Name) == cursor &&
                            DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                            (qType == 255 || r.Type == qType || (clientDnssecOk && IsMatchingRrsig(r, qType))))
                .ToList();

            if (clientDirect.Any(r => qType == 255 || r.Type == qType))
            {
                accumulated.AddRange(clientDirect);
                cacheFinalMatches = effectiveDnssecOk
                    ? answers.Where(r => DnsNameUtil.NormalizeFqdn(r.Name) == cursor &&
                                         DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                                         (qType == 255 || r.Type == qType || IsMatchingRrsig(r, qType))).ToList()
                    : clientDirect;
                remainingTarget = cursor;
                return true;
            }

            DnsResourceRecord? nextCname = answers.FirstOrDefault(r =>
                r.Type == 5 &&
                DnsNameUtil.NormalizeFqdn(r.Name) == cursor &&
                DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                r.ParsedData is DomainTargetRecordData);

            if (nextCname is null)
            {
                cacheFinalMatches = null;
                remainingTarget = cursor;
                return false;
            }

            if (!visitedTargets.Add(cursor))
            {
                throw new InvalidDataException($"CNAME loop detected inside response at '{cursor}'.");
            }

            accumulated.Add(nextCname);
            if (clientDnssecOk)
            {
                accumulated.AddRange(answers.Where(r =>
                    DnsNameUtil.NormalizeFqdn(r.Name) == cursor && IsMatchingRrsig(r, 5)));
            }
            cursor = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)nextCname.ParsedData!).TargetDomain);
        }

        cacheFinalMatches = null;
        remainingTarget = cursor;
        return false;
    }

    /// <summary>
    /// Walks ancestor labels upward from <paramref name="qname"/> (or its immediate parent when <paramref name="qtype"/> is <c>DS</c>/43)
    /// to locate the closest live cached delegation, falling back to randomized IANA Root Hints.
    /// </summary>
    /// <param name="qname">Normalized target domain name.</param>
    /// <param name="qtype">Optional 16-bit RR type (<c>43</c> starts search at parent zone per RFC 4035 §3.1.4.1).</param>
    /// <returns>Closest zone cut and its candidate nameserver targets.</returns>
    private (string ZoneCut, List<NsTarget> Servers) FindClosestDelegation(string qname, ushort qtype = 0)
    {
        string normalized = DnsNameUtil.NormalizeFqdn(qname);
        string? cursor = (qtype == 43 && normalized != ".")
            ? DnsNameUtil.GetParentDomain(normalized)
            : normalized;

        while (cursor is not null)
        {
            if (_cache.TryGetDelegation(cursor, out List<NsTarget>? cachedServers) && cachedServers!.Count > 0)
            {
                return (cursor, cachedServers);
            }
            cursor = DnsNameUtil.GetParentDomain(cursor);
        }

        return (".", RootHints.GetRootServers(_options.EnableIPv6));
    }

    /// <summary>
    /// Resolves usable, non-self, security-filtered IPv4/IPv6 nameserver endpoints for a zone delegation,
    /// drawing from glue, record cache, or recursive NS resolution when glueless targets are required.
    /// </summary>
    /// <param name="zoneCut">Zone cut domain name.</param>
    /// <param name="targets">Delegated <see cref="NsTarget"/> hostnames and glue IPs.</param>
    /// <param name="nsDepth">Current glueless resolution nesting depth.</param>
    /// <param name="useEdns">Whether EDNS0 is enabled.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP timeout.</param>
    /// <param name="activeNsResolutions">Cyclic NS resolution guard set.</param>
    /// <param name="forceResolveUncached">Forces resolution of uncached NS names even when glued IPs exist.</param>
    /// <param name="cancellationToken">Budget/shutdown cancellation token.</param>
    /// <returns>Sorted candidate <see cref="IPEndPoint"/> list and flag indicating whether glueless NS names exist.</returns>
    private async Task<(List<IPEndPoint> EndPoints, bool HasUncachedNsNames)> ResolveZoneEndPointsAsync(
        string zoneCut,
        IReadOnlyList<NsTarget> targets,
        int nsDepth,
        bool useEdns,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        bool forceResolveUncached,
        CancellationToken cancellationToken)
    {
        var allIps = new List<IPAddress>();
        var uncachedNsNames = new List<string>();

        // Gather usable glue and cached A/AAAA records for each delegated NS host.
        foreach (NsTarget ns in targets)
        {
            bool foundFromGlueOrCache = false;
            if (ns.GlueAddresses.Count > 0)
            {
                foreach (IPAddress ip in ns.GlueAddresses)
                {
                    if (IsUsableNameserverIp(ip, 53))
                    {
                        allIps.Add(ip);
                        foundFromGlueOrCache = true;
                    }
                }
            }

            if (!foundFromGlueOrCache)
            {
                if (_cache.TryGetEntry(ns.HostName, 1, 1, dnssecOk: false, out CachedRecordResult? cachedA) &&
                    cachedA!.Kind == CachedResultKind.Positive)
                {
                    foreach (DnsResourceRecord rr in cachedA.Records)
                    {
                        if (rr.ParsedData is AddressRecordData addr && IsUsableNameserverIp(addr.Address, 53))
                        {
                            allIps.Add(addr.Address);
                            foundFromGlueOrCache = true;
                        }
                    }
                }

                if (_options.EnableIPv6 &&
                    _cache.TryGetEntry(ns.HostName, 28, 1, dnssecOk: false, out CachedRecordResult? cachedAaaa) &&
                    cachedAaaa!.Kind == CachedResultKind.Positive)
                {
                    foreach (DnsResourceRecord rr in cachedAaaa.Records)
                    {
                        if (rr.ParsedData is AddressRecordData addr && IsUsableNameserverIp(addr.Address, 53))
                        {
                            allIps.Add(addr.Address);
                            foundFromGlueOrCache = true;
                        }
                    }
                }
            }

            if (!foundFromGlueOrCache)
            {
                uncachedNsNames.Add(ns.HostName);
            }
        }

        // Resolve uncached glueless NS hostnames lazily if no healthy cached/glued IPs are ready or fallback is forced.
        long now = Environment.TickCount64;
        bool needMoreAddresses = forceResolveUncached ||
                                 allIps.Count == 0 ||
                                 allIps.All(ip => IsBackedOff(new IPEndPoint(ip, 53), now));

        if (needMoreAddresses && uncachedNsNames.Count > 0 && nsDepth < MaxNsResolutionDepth)
        {
            LogResolvingGluelessNs(zoneCut, nsDepth, uncachedNsNames.Count, forceResolveUncached);

            int newlyAddedIps = 0;
            foreach (string nsHost in uncachedNsNames.Take(6))
            {
                if (!activeNsResolutions.Add(nsHost))
                {
                    LogSkippingCyclicNs(nsHost);
                    continue;
                }

                try
                {
                    DnsMessage nsResp = await ResolveWithChasingAsync(
                        new DnsQuerySpec(nsHost, QType: 1, QClass: 1),
                        nsDepth + 1,
                        useEdns,
                        effectiveDnssecOk: false,
                        clientDnssecOk: false,
                        checkingDisabled: false,
                        perExchangeTimeout,
                        activeNsResolutions,
                        new ResolutionMetrics(),
                        cancellationToken);

                    foreach (DnsResourceRecord rr in nsResp.Answers)
                    {
                        if (rr.Type == 1 && rr.ParsedData is AddressRecordData addr && IsUsableNameserverIp(addr.Address, 53))
                        {
                            allIps.Add(addr.Address);
                            newlyAddedIps++;
                        }
                    }

                    if (newlyAddedIps > 0) break;

                    if (_options.EnableIPv6)
                    {
                        DnsMessage nsAaaaResp = await ResolveWithChasingAsync(
                            new DnsQuerySpec(nsHost, QType: 28, QClass: 1),
                            nsDepth + 1,
                            useEdns,
                            effectiveDnssecOk: false,
                            clientDnssecOk: false,
                            checkingDisabled: false,
                            perExchangeTimeout,
                            activeNsResolutions,
                            new ResolutionMetrics(),
                            cancellationToken);

                        foreach (DnsResourceRecord rr in nsAaaaResp.Answers)
                        {
                            if (rr.Type == 28 && rr.ParsedData is AddressRecordData addr && IsUsableNameserverIp(addr.Address, 53))
                            {
                                allIps.Add(addr.Address);
                                newlyAddedIps++;
                            }
                        }

                        if (newlyAddedIps > 0) break;
                    }
                }
                catch (Exception ex) when (ex is TimeoutException or IOException or SocketException or InvalidDataException)
                {
                    LogGluelessNsFailed(nsHost, zoneCut, ex.GetType().Name, ex.Message);
                }
                finally
                {
                    activeNsResolutions.Remove(nsHost);
                }
            }
        }

        // Rank endpoints by availability, IPv4 preference (to minimize IPv6 unreachable delays where needed), and jittered RTT.
        now = Environment.TickCount64;
        List<IPEndPoint> sorted = allIps
            .Distinct()
            .Select(ip => new IPEndPoint(ip, 53))
            .OrderBy(ep => IsBackedOff(ep, now) ? 1 : 0)
            .ThenBy(ep => ep.AddressFamily == AddressFamily.InterNetwork ? 0 : 1)
            .ThenBy(ep => GetEstimatedRttScore(ep))
            .ToList();

        return (sorted, uncachedNsNames.Count > 0);
    }

    /// <summary>
    /// Validates whether an explicitly configured conditional-route target <see cref="IPEndPoint"/> is free of
    /// self-loops, unspecified/broadcast/port-0, or multicast addresses while permitting private/explicit loopback targets.
    /// </summary>
    /// <param name="ep">Routed target endpoint.</param>
    /// <returns><see langword="true"/> if safe to query over TCP; otherwise <see langword="false"/>.</returns>
    private bool IsUsableRoutedEndPoint(IPEndPoint ep)
    {
        if (ep.Port is < 1 or > 65535)
        {
            return false;
        }

        IPAddress ip = ep.Address.IsIPv4MappedToIPv6 ? ep.Address.MapToIPv4() : ep.Address;
        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ||
            ip.Equals(IPAddress.Broadcast) || ip.Equals(IPAddress.IPv6None))
        {
            LogRejectedUnspecifiedNsIp(ep.Address);
            return false;
        }

        if (ep.Port == _options.Listener.TcpPort &&
            (ip.Equals(_selfBindIp) ||
             ((_selfBindIp.Equals(IPAddress.Any) || _selfBindIp.Equals(IPAddress.IPv6Any)) && IPAddress.IsLoopback(ip))))
        {
            LogRejectedSelfNsEndpoint(ep.Address, ep.Port);
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            if (b[0] == 0 || b[0] >= 224)
            {
                LogRejectedNonRoutableIpv4Ns(ep.Address);
                return false;
            }
        }
        else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (!_options.EnableIPv6)
            {
                LogRejectedDisabledIpv6Ns(ep.Address);
                return false;
            }

            if (ip.IsIPv6Multicast)
            {
                LogRejectedMulticastLinkLocalIpv6Ns(ep.Address);
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// Validates whether a discovered remote nameserver IP address is safe and permitted per anti-SSRF, self-loop,
    /// IPv6 toggle, loopback, link-local, multicast, and private network policies.
    /// </summary>
    /// <param name="rawIp">Candidate IPv4/IPv6 address.</param>
    /// <param name="port">Target upstream TCP/UDP port.</param>
    /// <returns><see langword="true"/> if permissible to query; <see langword="false"/> if rejected.</returns>
    private bool IsUsableNameserverIp(IPAddress rawIp, int port)
    {
        IPAddress ip = rawIp.IsIPv4MappedToIPv6 ? rawIp.MapToIPv4() : rawIp;

        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ||
            ip.Equals(IPAddress.Broadcast) || ip.Equals(IPAddress.IPv6None))
        {
            LogRejectedUnspecifiedNsIp(rawIp);
            return false;
        }

        if (port == _options.Listener.TcpPort &&
            (ip.Equals(_selfBindIp) ||
             ((_selfBindIp.Equals(IPAddress.Any) || _selfBindIp.Equals(IPAddress.IPv6Any)) && IPAddress.IsLoopback(ip))))
        {
            LogRejectedSelfNsEndpoint(rawIp, port);
            return false;
        }

        if (IPAddress.IsLoopback(ip) && !_options.Security.AllowLoopbackNameserverIps)
        {
            LogRejectedLoopbackNsIp(rawIp);
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            if (b[0] == 0 || (b[0] == 169 && b[1] == 254) || b[0] >= 224)
            {
                LogRejectedNonRoutableIpv4Ns(rawIp);
                return false;
            }

            if (!_options.Security.AllowPrivateNameserverIps)
            {
                bool isPrivate = b[0] == 10 ||
                                 (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                                 (b[0] == 192 && b[1] == 168) ||
                                 (b[0] == 100 && b[1] >= 64 && b[1] <= 127);
                if (isPrivate)
                {
                    LogRejectedPrivateIpv4Ns(rawIp);
                    return false;
                }
            }
        }
        else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (!_options.EnableIPv6)
            {
                LogRejectedDisabledIpv6Ns(rawIp);
                return false;
            }

            if (ip.IsIPv6Multicast || ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal)
            {
                LogRejectedMulticastLinkLocalIpv6Ns(rawIp);
                return false;
            }

            if (!_options.Security.AllowPrivateNameserverIps)
            {
                byte first = ip.GetAddressBytes()[0];
                if ((first & 0xFE) == 0xFC)
                {
                    LogRejectedIpv6UlaNs(rawIp);
                    return false;
                }
            }
        }

        return true;
    }

    /// <summary>
    /// Places <paramref name="ep"/> in unreachable backoff for <see cref="DnsUpstreamTcpOptions.EndpointBackoffDuration"/>
    /// and penalizes its estimated RTT to <c>5000ms</c>.
    /// </summary>
    /// <param name="ep">Failing upstream endpoint.</param>
    /// <param name="ex">Triggering transport/timeout exception.</param>
    private void MarkEndpointUnreachable(IPEndPoint ep, Exception ex)
    {
        _unreachableBackoffUntil[ep] = Environment.TickCount64 + (long)_options.UpstreamTcp.EndpointBackoffDuration.TotalMilliseconds;
        _endpointRttMs[ep] = 5000.0;
        LogMarkedEndpointUnreachable(ep, Math.Round(_options.UpstreamTcp.EndpointBackoffDuration.TotalSeconds, 1), ex.GetType().Name, ex.Message);
    }

    /// <summary>
    /// Checks whether <paramref name="ep"/> is currently within an active unreachable backoff window.
    /// </summary>
    /// <param name="ep">Candidate endpoint.</param>
    /// <param name="nowTicks">Current monotonic millisecond tick count.</param>
    /// <returns><see langword="true"/> if still backed off.</returns>
    private bool IsBackedOff(IPEndPoint ep, long nowTicks)
    {
        if (_unreachableBackoffUntil.TryGetValue(ep, out long until))
        {
            if (nowTicks < until) return true;
            _unreachableBackoffUntil.TryRemove(new KeyValuePair<IPEndPoint, long>(ep, until));
        }
        return false;
    }

    /// <summary>
    /// Extracts a strictly deeper, in-bailiwick <c>NS</c> referral delegation and usable glue IPs from an upstream response.
    /// Enforces RFC 4035 §3.1.4.1 by refusing to descend into <c>chosenCut == currentQName</c> when resolving <c>DS</c> (43).
    /// </summary>
    /// <param name="msg">Upstream response message.</param>
    /// <param name="currentZoneCut">Zone cut queried during this hop.</param>
    /// <param name="currentQName">Current queried QNAME.</param>
    /// <param name="qtype">Current query QTYPE.</param>
    /// <param name="delegatedZone">Receives the chosen child delegation cut name.</param>
    /// <param name="servers">Receives extracted <see cref="NsTarget"/> list with filtered glue IPs.</param>
    /// <returns><see langword="true"/> if a valid deeper delegation referral exists.</returns>
    private bool TryExtractReferral(
        DnsMessage msg,
        string currentZoneCut,
        string currentQName,
        ushort qtype,
        out string? delegatedZone,
        out List<NsTarget>? servers)
    {
        List<DnsResourceRecord> nsRecords = msg.Authorities
            .Where(r => r.Type == 2 &&
                        r.ParsedData is DomainTargetRecordData &&
                        DnsNameUtil.IsStrictSubdomain(r.Name, currentZoneCut) &&
                        DnsNameUtil.IsSubdomainOrEqual(currentQName, r.Name))
            .ToList();

        if (nsRecords.Count == 0)
        {
            delegatedZone = null;
            servers = null;
            return false;
        }

        string chosenCut = nsRecords
            .Select(r => DnsNameUtil.NormalizeFqdn(r.Name))
            .OrderByDescending(z => z.Length)
            .First();

        // RFC 4035 §3.1.4.1: DS belongs in the parent zone; never follow an NS referral down into the child QNAME itself.
        if (qtype == 43 && string.Equals(chosenCut, DnsNameUtil.NormalizeFqdn(currentQName), StringComparison.Ordinal))
        {
            delegatedZone = null;
            servers = null;
            return false;
        }

        var nsList = new List<NsTarget>();
        var seenHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (DnsResourceRecord ns in nsRecords.Where(r => DnsNameUtil.NormalizeFqdn(r.Name) == chosenCut))
        {
            string nsHost = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)ns.ParsedData!).TargetDomain);
            if (nsHost == "." || !seenHosts.Add(nsHost)) continue;

            var glueIps = new List<IPAddress>();
            if (DnsNameUtil.IsSubdomainOrEqual(nsHost, currentZoneCut))
            {
                foreach (DnsResourceRecord add in msg.Additionals)
                {
                    if ((add.Type == 1 || add.Type == 28) &&
                        DnsNameUtil.NormalizeFqdn(add.Name) == nsHost &&
                        add.ParsedData is AddressRecordData addrData &&
                        IsUsableNameserverIp(addrData.Address, 53))
                    {
                        glueIps.Add(addrData.Address);
                    }
                }
            }

            nsList.Add(new NsTarget(nsHost, ns.Ttl, glueIps));
        }

        delegatedZone = chosenCut;
        servers = nsList;
        return nsList.Count > 0;
    }

    /// <summary>
    /// Constructs a synthetic <c>SOA</c> resource record for locally served RFC 6761/7686 negative or NODATA responses.
    /// </summary>
    /// <param name="zone">Zone owner domain name.</param>
    /// <param name="mname">Primary master name.</param>
    /// <param name="rname">Responsible mailbox domain name.</param>
    /// <param name="ttl">Record and SOA MINIMUM TTL in seconds.</param>
    /// <returns>Synthesized SOA <see cref="DnsResourceRecord"/>.</returns>
    private static DnsResourceRecord BuildSyntheticSoa(string zone, string mname, string rname, uint ttl)
    {
        byte[] mnameWire = DnsWireProtocol.EncodeDomainName(mname);
        byte[] rnameWire = DnsWireProtocol.EncodeDomainName(rname);
        byte[] rdata = new byte[mnameWire.Length + rnameWire.Length + 20];
        mnameWire.CopyTo(rdata, 0);
        rnameWire.CopyTo(rdata, mnameWire.Length);
        int pos = mnameWire.Length + rnameWire.Length;
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos, 4), 1);
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos + 4, 4), 3600);
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos + 8, 4), 900);
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos + 12, 4), 604800);
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos + 16, 4), ttl);

        return new DnsResourceRecord(
            zone,
            Type: 6,
            RawClass: 1,
            ttl,
            (ushort)rdata.Length,
            $"{mname} {rname} 1 3600 900 604800 {ttl}",
            rdata,
            new SoaRecordData(mname, rname, 1, 3600, 900, 604800, ttl));
    }

    /// <summary>
    /// Builds a synthetic <see cref="DnsMessage"/> wrapper from cached, local, or stitched CNAME-chain section collections.
    /// </summary>
    /// <param name="initialSpec">Client question specification.</param>
    /// <param name="answers">Answer section resource records.</param>
    /// <param name="authorities">Authority section resource records.</param>
    /// <param name="rcode">4-bit response code (<c>0</c>=NOERROR, <c>3</c>=NXDOMAIN).</param>
    /// <param name="additionals">Optional Additional glue/namespace records.</param>
    /// <param name="dnssecStatus">DNSSEC trust classification carried into the built message.</param>
    /// <returns>Assembled <see cref="DnsMessage"/>.</returns>
    private static DnsMessage BuildSyntheticMessage(
        DnsQuerySpec initialSpec,
        IReadOnlyList<DnsResourceRecord> answers,
        IReadOnlyList<DnsResourceRecord> authorities,
        byte rcode,
        IReadOnlyList<DnsResourceRecord>? additionals = null,
        DnssecStatus dnssecStatus = DnssecStatus.Indeterminate)
    {
        IReadOnlyList<DnsResourceRecord> addList = additionals ?? Array.Empty<DnsResourceRecord>();
        ushort rawFlags = (ushort)(0x8080 | (rcode & 0x0F));
        var header = new DnsHeader(
            Id: 0,
            RawFlags: rawFlags,
            IsResponse: true,
            Opcode: 0,
            AuthoritativeAnswer: false,
            Truncated: false,
            RecursionDesired: false,
            RecursionAvailable: true,
            AuthenticData: dnssecStatus == DnssecStatus.Secure,
            CheckingDisabled: false,
            HeaderResponseCode: rcode,
            QuestionCount: 1,
            AnswerCount: (ushort)Math.Min(answers.Count, ushort.MaxValue),
            AuthorityCount: (ushort)Math.Min(authorities.Count, ushort.MaxValue),
            AdditionalCount: (ushort)Math.Min(addList.Count, ushort.MaxValue));

        var questions = new[]
        {
            new DnsQuestion(DnsNameUtil.NormalizeFqdn(initialSpec.DomainName), initialSpec.QType, initialSpec.QClass)
        };

        return new DnsMessage(
            header,
            rcode,
            EdnsInfo: null,
            questions,
            answers.ToList(),
            authorities.ToList(),
            addList.ToList(),
            dnssecStatus);
    }

    /// <summary>Structural equality key used to deduplicate records across Answer, Authority, and Additional sections.</summary>
    private readonly struct RecordDeduplicationKey : IEquatable<RecordDeduplicationKey>
    {
        private readonly string _owner;
        private readonly ushort _type;
        private readonly ushort _rawClass;
        private readonly string _rdataHex;

        /// <summary>Initializes a new <see cref="RecordDeduplicationKey"/> from normalized record fields.</summary>
        private RecordDeduplicationKey(string owner, ushort type, ushort rawClass, string rdataHex)
        {
            _owner = owner;
            _type = type;
            _rawClass = rawClass;
            _rdataHex = rdataHex;
        }

        /// <summary>Constructs a canonical deduplication key from <paramref name="rr"/>.</summary>
        /// <param name="rr">Target DNS resource record.</param>
        /// <returns>Deduplication key instance.</returns>
        public static RecordDeduplicationKey From(DnsResourceRecord rr) =>
            new(DnsNameUtil.NormalizeFqdn(rr.Name), rr.Type, rr.RawClass, Convert.ToHexString(rr.RawRData));

        /// <summary>Compares two keys for structural RR equality.</summary>
        public bool Equals(RecordDeduplicationKey other) =>
            _type == other._type &&
            _rawClass == other._rawClass &&
            string.Equals(_owner, other._owner, StringComparison.Ordinal) &&
            string.Equals(_rdataHex, other._rdataHex, StringComparison.Ordinal);

        /// <inheritdoc />
        public override bool Equals(object? obj) => obj is RecordDeduplicationKey other && Equals(other);

        /// <inheritdoc />
        public override int GetHashCode() => HashCode.Combine(_owner, _type, _rawClass, _rdataHex);
    }

    /// <summary>Result returned by an individual upstream endpoint attempt during simultaneous resolution.</summary>
    private sealed record EndpointAttemptResult(DnsMessage? Accepted, DnsMessage? SoftAccepted, IPEndPoint Responder, double RttMs, Exception? Error);

    /// <summary>Deduplication key identifying an active SingleFlight resolution step.</summary>
    private sealed record SingleFlightKey(string QName, ushort QType, ushort QClass, bool DnssecOk, bool CheckingDisabled);

    /// <summary>Thread-safe lazy SingleFlight flight coordinator attributing network counts strictly once to the first claimer.</summary>
    private sealed class SingleFlightEntry
    {
        private int _metricsClaimed;

        /// <summary>RequestId that initiated this flight (used for follower coalescing log correlation).</summary>
        public object? InitiatorRequestId { get; }

        /// <summary>Shared lazy execution task shared by leader and all coalesced followers.</summary>
        public Lazy<Task<SingleFlightResult>> LazyTask { get; }

        /// <summary>
        /// Initializes a <see cref="SingleFlightEntry"/> with leader attribution and execution factory.
        /// </summary>
        /// <param name="initiatorRequestId">RequestId of the leader request.</param>
        /// <param name="factory">Asynchronous lookup task factory executed once via <see cref="LazyThreadSafetyMode.ExecutionAndPublication"/>.</param>
        public SingleFlightEntry(object? initiatorRequestId, Func<Task<SingleFlightResult>> factory)
        {
            InitiatorRequestId = initiatorRequestId;
            LazyTask = new Lazy<Task<SingleFlightResult>>(factory, LazyThreadSafetyMode.ExecutionAndPublication);
        }

        /// <summary>Atomically claims leader metric attribution exactly once across leader and followers.</summary>
        /// <returns><see langword="true"/> for the first caller claiming metrics; otherwise <see langword="false"/>.</returns>
        public bool TryClaimLeaderMetrics() => Interlocked.CompareExchange(ref _metricsClaimed, 1, 0) == 0;
    }

    /// <summary>Outcome of a single lookup step containing the message, query count, responder, and zone cut.</summary>
    private sealed record SingleFlightResult(
        DnsMessage Message,
        int NetworkQueries,
        IPEndPoint? LastResponder,
        string? AnsweringZoneCut = null);

    /// <summary>Mutable accumulator tracking total network queries, cache hits, coalescing, and trace steps for a request.</summary>
    private sealed class ResolutionMetrics
    {
        /// <summary>Cumulative upstream TCP queries triggered for this resolution.</summary>
        public int NetworkQueries;

        /// <summary>Count of cache hits consumed across chase hops.</summary>
        public int CacheHits;

        /// <summary>Indicates whether at least one hop coalesced onto an existing SingleFlight leader.</summary>
        public bool AnyCoalesced;

        /// <summary>Most recent upstream endpoint that answered a step.</summary>
        public IPEndPoint? LastResponder;

        /// <summary>Optional diagnostic step trace list.</summary>
        public List<string> TraceSteps { get; } = new();
    }
}
