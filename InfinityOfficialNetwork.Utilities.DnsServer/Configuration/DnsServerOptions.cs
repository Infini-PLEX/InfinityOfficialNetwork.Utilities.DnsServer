#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Root strongly-typed configuration model bound from the nested <c>DnsServer</c> section in <c>appsettings.json</c>,
/// environment variables, and CLI overrides.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Organizes listener bindings, resolution strategy, upstream transport/retry/keep-alive policies,
/// DNSSEC validation, caching/scraping, conditional forward/reverse routing, SSRF security, and logging options
/// into cohesive nested sections.
/// </para>
/// <para>
/// <b>Contract:</b> Validated at startup by <see cref="DnsServerOptionsValidator"/> before any sockets are bound;
/// every nested section object is initialized non-null with safe defaults.
/// </para>
/// </remarks>
internal sealed class DnsServerOptions
{
    /// <summary>
    /// Master toggle enabling or disabling IPv6 support across the entire server.
    /// When <see langword="false"/>, IPv6 listener sockets are disabled, IPv6 root hints and referral nameservers are excluded,
    /// client queries for <c>AAAA</c> return immediate <c>NOERROR</c> NODATA, and all <c>AAAA</c> records are stripped from outgoing responses.
    /// </summary>
    public bool EnableIPv6 { get; set; } = false;

    /// <summary>Local UDP/TCP listener socket bindings, concurrency gates, and client TCP idle policy.</summary>
    public DnsListenerOptions Listener { get; set; } = new();

    /// <summary>Global recursive vs. predefined forwarding strategy, client query budgets, and local special-use zones.</summary>
    public DnsResolutionOptions Resolution { get; set; } = new();

    /// <summary>Upstream transport selection (UDP-first/TCP-fallback), timeouts, aggressive retries, health backoffs, and TCP keep-alives.</summary>
    public DnsUpstreamOptions Upstream { get; set; } = new();

    /// <summary>DNSSEC chain-of-trust verification and <c>RRSIG</c> clock-skew settings.</summary>
    public DnssecOptions Dnssec { get; set; } = new();

    /// <summary>Positive/negative caching bounds, priority domain promotion, 75%/10m prefetching, throttled background scraping, and scrubber intervals.</summary>
    public DnsCacheOptions Cache { get; set; } = new();

    /// <summary>Conditional forward domain and reverse-IP routing overrides targeting explicit upstream DNS servers.</summary>
    public DnsRoutingOptions Routing { get; set; } = new();

    /// <summary>Anti-SSRF restrictions governing private and loopback IP addresses discovered in public referrals.</summary>
    public DnsSecurityOptions Security { get; set; } = new();

    /// <summary>Lightweight statistical anomaly modeling, malformed-packet dampening, and water-torture suppression.</summary>
    public DnsTrafficProtectionOptions TrafficProtection { get; set; } = new();

    /// <summary>Per-request logging suppression toggle, periodic telemetry cadence, and verbose logging controls.</summary>
    public DnsLoggingOptions Logging { get; set; } = new();
}
