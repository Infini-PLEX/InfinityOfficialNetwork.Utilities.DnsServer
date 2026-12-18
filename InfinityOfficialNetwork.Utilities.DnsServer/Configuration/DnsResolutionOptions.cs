#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Configuration options selecting the default DNS resolution strategy, predefined upstream endpoints,
/// client query time budgets, and local special-use zone handling.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Controls global recursive vs. forwarding behavior under the nested <c>DnsServer:Resolution</c>
/// configuration section without using OS/system DNS APIs.
/// </para>
/// <para>
/// <b>Contract:</b> All predefined upstream targets must be valid <c>IP</c> or <c>IP:Port</c> strings (no hostnames)
/// and are queried simultaneously across candidate pools via the active upstream transport policy (<see cref="DnsUpstreamOptions"/>).
/// </para>
/// </remarks>
internal sealed class DnsResolutionOptions
{
    /// <summary>Default resolution strategy (<see cref="DnsResolutionMode.RecursiveFromRoots"/> or <see cref="DnsResolutionMode.PredefinedUpstream"/>).</summary>
    public DnsResolutionMode Mode { get; set; } = DnsResolutionMode.RecursiveFromRoots;

    /// <summary>
    /// Predefined upstream DNS endpoint strings (<c>IP</c> or <c>IP:Port</c>) used in <see cref="DnsResolutionMode.PredefinedUpstream"/> mode.
    /// Hostnames are disallowed because system DNS is strictly prohibited.
    /// </summary>
    public List<string> PredefinedUpstreamServers { get; set; } = new() { "1.1.1.1:53", "8.8.8.8:53" };

    /// <summary>End-to-end resolution wall-clock time budget per client query.</summary>
    public TimeSpan PerClientQueryBudget { get; set; } = TimeSpan.FromSeconds(25);

    /// <summary>Omits optional Authority/Additional records on recursive positive answers when <see langword="true"/>.</summary>
    public bool MinimalResponses { get; set; } = false;

    /// <summary>Enables local authoritative RFC 6761/7686 responses for <c>localhost</c>, <c>invalid</c>, and <c>onion</c>.</summary>
    public bool EnableSpecialUseLocalDomains { get; set; } = true;

    /// <summary>Optional resolution-section override for server-wide IPv6 support.</summary>
    public bool? EnableIPv6 { get; set; }

    /// <summary>Maximum sequential CNAME/DNAME alias hops followed per lookup (default <c>16</c>).</summary>
    public int MaxCnameDepth { get; set; } = 16;

    /// <summary>Maximum iterative zone delegation hops followed per lookup (default <c>24</c>).</summary>
    public int MaxDelegationHops { get; set; } = 24;

    /// <summary>Maximum nested glueless nameserver resolution depth (default <c>6</c>).</summary>
    public int MaxNsResolutionDepth { get; set; } = 6;

    /// <summary>Duration during which background scrapes skip a zone cut whose nameservers all failed (default <c>30s</c>).</summary>
    public TimeSpan UnreachableZoneCacheTtl { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Maximum entries held in the transient scrape unreachable-zone backoff map (default <c>50000</c>).</summary>
    public int MaxUnreachableZoneCacheEntries { get; set; } = 50_000;
}
