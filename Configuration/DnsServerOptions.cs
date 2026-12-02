#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Strongly-typed configuration model bound from the <c>DnsServer</c> section in <c>appsettings.json</c>,
/// environment variables, and CLI overrides.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Centralizes listener bindings, upstream TCP transport timeouts, keep-alive and dummy-query probing
/// frequencies, cache bounds, security policies (private/loopback NS filtering), and diagnostic telemetry intervals.
/// </para>
/// <para>
/// <b>Contract:</b> Validated at host startup by <see cref="DnsServerOptionsValidator"/>; all properties use NativeAOT-compatible
/// primitives, <see cref="TimeSpan"/>, <see cref="DnsResolutionMode"/>, and <see cref="List{T}"/> for source-generated binding.
/// </para>
/// </remarks>
internal sealed class DnsServerOptions
{
    /// <summary>IPv4 or IPv6 address literal on which UDP and TCP DNS listeners bind.</summary>
    public string BindHost { get; set; } = "127.0.0.1";

    /// <summary>Listening UDP port number (<c>1..65535</c>).</summary>
    public int UdpPort { get; set; } = 53;

    /// <summary>Listening TCP port number (<c>1..65535</c>).</summary>
    public int TcpPort { get; set; } = 53;

    /// <summary>Resolution mode (<see cref="DnsResolutionMode.RecursiveFromRoots"/> or <see cref="DnsResolutionMode.PredefinedUpstream"/>).</summary>
    public DnsResolutionMode ResolutionMode { get; set; } = DnsResolutionMode.RecursiveFromRoots;

    /// <summary>
    /// Predefined upstream DNS endpoint strings (<c>IP</c> or <c>IP:Port</c>) used in <see cref="DnsResolutionMode.PredefinedUpstream"/> mode.
    /// Hostnames are disallowed because system DNS is strictly prohibited.
    /// </summary>
    public List<string> PredefinedUpstreamServers { get; set; } = new() { "1.1.1.1:53", "8.8.8.8:53" };

    /// <summary>Enables staggered speculative hedging to a secondary upstream server after <see cref="UpstreamHedgingDelay"/>.</summary>
    public bool EnableUpstreamHedging { get; set; } = true;

    /// <summary>Delay before firing a concurrent hedged TCP attempt against the next candidate server.</summary>
    public TimeSpan UpstreamHedgingDelay { get; set; } = TimeSpan.FromMilliseconds(450);

    /// <summary>Maximum number of client queries permitted to execute concurrently across UDP and TCP.</summary>
    public int MaxConcurrentClientHandlers { get; set; } = 4096;

    /// <summary>Maximum simultaneous accepted client TCP connections.</summary>
    public int MaxConcurrentTcpConnections { get; set; } = 1024;

    /// <summary>Maximum pipelined in-flight requests allowed concurrently on a single client TCP connection.</summary>
    public int MaxInFlightQueriesPerTcpConnection { get; set; } = 100;

    /// <summary>Server-side idle timeout in seconds for client TCP connections and RFC 7828 advertisements (<c>5..6553</c>).</summary>
    public int ServerTcpIdleTimeoutSeconds { get; set; } = 120; // RFC 1035 §4.2.2

    /// <summary>End-to-end resolution time budget per client query.</summary>
    public TimeSpan PerClientQueryBudget { get; set; } = TimeSpan.FromSeconds(25);

    /// <summary>Maximum timeout allocated per individual upstream DNS-over-TCP exchange.</summary>
    public TimeSpan UpstreamQueryTimeout { get; set; } = TimeSpan.FromMilliseconds(2500);

    /// <summary>Maximum TCP connect timeout per upstream socket open attempt.</summary>
    public TimeSpan UpstreamConnectTimeout { get; set; } = TimeSpan.FromMilliseconds(1500);

    /// <summary>Duration an upstream TCP connection may remain idle (no real client queries) before pool eviction.</summary>
    public TimeSpan UpstreamIdleTimeout { get; set; } = TimeSpan.FromMinutes(2);

    /// <summary>Target interval between RFC 8490 DSO KeepAlive probes while an upstream TCP connection is idle.</summary>
    public TimeSpan UpstreamKeepAliveInterval { get; set; } = TimeSpan.FromSeconds(25);

    /// <summary>Duration an unreachable or erroring upstream endpoint is deprioritized in candidate selection.</summary>
    public TimeSpan EndpointBackoffDuration { get; set; } = TimeSpan.FromSeconds(45);

    /// <summary>Omits optional Authority/Additional records on recursive positive answers per DNS minimalism guidance (defaults to false to support full namespace responses).</summary>
    public bool MinimalResponses { get; set; } = false;

    /// <summary>Enables full DNSSEC chain-of-trust validation anchored at IANA Root KSKs using built-in .NET cryptography.</summary>
    public bool EnableDnssecValidation { get; set; } = true;

    /// <summary>Clock-skew tolerance in seconds applied when evaluating <c>RRSIG</c> inception and expiration windows.</summary>
    public int DnssecClockSkewSeconds { get; set; } = 300;

    /// <summary>Maximizes returned DNS information by harvesting and stuffing all namespace records into the cache and response.</summary>
    public bool MaximizeNamespaceResponses { get; set; } = true;

    /// <summary>Bounded sub-budget applied per background domain scrape across all configured RR types.</summary>
    public TimeSpan NamespaceHarvestTimeout { get; set; } = TimeSpan.FromSeconds(8);

    /// <summary>Comprehensive queryable DNS RR types scraped non-recursively in the background for queried domains.</summary>
    public List<string> NamespaceHarvestTypes { get; set; } = new()
    {
        "A", "AAAA", "NS", "SOA", "MX", "TXT", "CNAME", "PTR", "SRV", "CAA",
        "HTTPS", "SVCB", "NAPTR", "TLSA", "SSHFP", "URI", "LOC", "HINFO",
        "RP", "AFSDB", "KX", "RT", "DNAME", "SPF", "DS", "DNSKEY",
        "CDS", "CDNSKEY", "SMIMEA", "OPENPGPKEY", "CERT", "NSEC3PARAM", "CSYNC", "ZONEMD"
    };

    /// <summary>Lifetime request count threshold above which a requested domain enters the Priority Domain List (count &gt; threshold).</summary>
    public int PriorityDomainRequestThreshold { get; set; } = 10;

    /// <summary>TTL remaining window in seconds triggering proactive background refresh for priority-listed domains.</summary>
    public int PriorityRefreshLeadTimeSeconds { get; set; } = 60;

    /// <summary>Cadence in seconds at which the background cache scrubber evicts expired entries and refreshes expiring priority domains.</summary>
    public int CacheScrubberIntervalSeconds { get; set; } = 10;

    /// <summary>Cadence in seconds at which unconditional cache summary stats are logged (default 60s = 1 minute).</summary>
    public int CacheStatsIntervalSeconds { get; set; } = 60;

    /// <summary>Maximum UDP response payload size clamped to <c>512..4096</c> (default 1232 per DNS Flag Day 2020).</summary>
    public int MaxResponseUdpSize { get; set; } = 1232;

    /// <summary>Maximum positive RR TTL accepted into the cache (seconds).</summary>
    public uint MaxPositiveTtlSeconds { get; set; } = 86400;

    /// <summary>Maximum negative (NXDOMAIN / NODATA) TTL accepted into the cache (seconds).</summary>
    public uint MaxNegativeTtlSeconds { get; set; } = 3600;

    /// <summary>Soft capacity bound for positive and NXDOMAIN cache dictionaries before expiration/oldest eviction triggers.</summary>
    public int MaxRecordCacheEntries { get; set; } = 20_000;

    /// <summary>Soft capacity bound for cached zone delegation NS sets.</summary>
    public int MaxDelegationCacheEntries { get; set; } = 10_000;

    /// <summary>Enables local authoritative RFC 6761/7686 responses for <c>localhost</c>, <c>invalid</c>, and <c>onion</c>.</summary>
    public bool EnableSpecialUseLocalDomains { get; set; } = true;

    /// <summary>Allows RFC 1918/CGNAT/ULA nameserver IP addresses encountered during iterative delegation resolution.</summary>
    public bool AllowPrivateNameserverIps { get; set; } = false;

    /// <summary>Allows loopback (<c>127.0.0.0/8</c>, <c>::1</c>) nameserver IP addresses (always blocking self-loop to this server's port).</summary>
    public bool AllowLoopbackNameserverIps { get; set; } = false;

    /// <summary>Enables RFC 8490 DNS Stateful Operations (DSO) KeepAlive probes on idle upstream TCP connections.</summary>
    public bool EnableDsoKeepAliveProbe { get; set; } = true;

    /// <summary>
    /// Enables sending a lightweight standard DNS-over-TCP dummy query (<c>RD=0</c>) on idle cached upstream TCP connections
    /// when RFC 8490 DSO is disabled or unsupported by the remote server, resetting application-layer server idle timers.
    /// </summary>
    public bool EnableDummyKeepAliveQuery { get; set; } = true;

    /// <summary>
    /// Frequency at which idle cached upstream TCP connections send dummy keep-alive DNS queries (automatically clamped
    /// below any shorter RFC 7828 <c>edns-tcp-keepalive</c> timeout advertised by the upstream server).
    /// </summary>
    public TimeSpan DummyKeepAliveQueryInterval { get; set; } = TimeSpan.FromSeconds(20);

    /// <summary>
    /// Target domain name queried by dummy keep-alive probes (default root <c>"."</c> so both recursive and root/authoritative servers answer cleanly).
    /// </summary>
    public string DummyKeepAliveQueryName { get; set; } = ".";

    /// <summary>
    /// DNS RR type mnemonic queried by dummy keep-alive probes (default <c>"NS"</c>; supports mnemonics such as <c>A</c>, <c>NS</c>, <c>SOA</c>, <c>TXT</c>, or <c>TYPE&lt;N&gt;</c>).
    /// </summary>
    public string DummyKeepAliveQueryType { get; set; } = "NS";

    /// <summary>Interval in seconds for periodic telemetry logging (<c>0</c> disables periodic telemetry ticks).</summary>
    public int TelemetryIntervalSeconds { get; set; } = 30;

    /// <summary>Enables <c>Debug</c>-level logging and periodic telemetry output in Release builds.</summary>
    public bool Verbose { get; set; }
}
