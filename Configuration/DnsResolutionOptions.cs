#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Configuration options selecting the default DNS resolution strategy, predefined upstream endpoints,
/// speculative hedging behavior, client query time budgets, and local special-use zone handling.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Controls global recursive vs. forwarding behavior under the nested <c>DnsServer:Resolution</c>
/// configuration section without using OS/system DNS APIs.
/// </para>
/// <para>
/// <b>Contract:</b> All predefined upstream targets must be valid <c>IP</c> or <c>IP:Port</c> strings (no hostnames)
/// and are always contacted exclusively over pooled TCP connections.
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

    /// <summary>Enables staggered speculative hedging to a secondary upstream server after <see cref="UpstreamHedgingDelay"/>.</summary>
    public bool EnableUpstreamHedging { get; set; } = true;

    /// <summary>Delay before firing a concurrent hedged TCP attempt against the next candidate server.</summary>
    public TimeSpan UpstreamHedgingDelay { get; set; } = TimeSpan.FromMilliseconds(450);

    /// <summary>End-to-end resolution wall-clock time budget per client query.</summary>
    public TimeSpan PerClientQueryBudget { get; set; } = TimeSpan.FromSeconds(25);

    /// <summary>Omits optional Authority/Additional records on recursive positive answers when <see langword="true"/>.</summary>
    public bool MinimalResponses { get; set; } = false;

    /// <summary>Enables local authoritative RFC 6761/7686 responses for <c>localhost</c>, <c>invalid</c>, and <c>onion</c>.</summary>
    public bool EnableSpecialUseLocalDomains { get; set; } = true;

    /// <summary>
    /// Enables upstream UDP transport before falling back to TCP.
    /// When <see langword="true"/>, queries upstreams over UDP first with a 500ms fallback to TCP.
    /// If UDP returns <c>TC=1</c> (truncated), falls back to TCP immediately. If a UDP response arrives after TCP
    /// has started opening, the UDP response is used immediately while keeping the TCP connection opening in the background.
    /// </summary>
    public bool EnableUpstreamUdp { get; set; } = true;

    /// <summary>Resolution-level toggle for IPv6 support.</summary>
    public bool? EnableIPv6 { get; set; }
}
