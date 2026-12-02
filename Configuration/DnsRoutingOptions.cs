#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Container configuration section holding ordered conditional forward and reverse DNS routing rules.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Bound from <c>DnsServer:Routing</c> to configure domain-subtree and reverse-IP overrides
/// without polluting general iterative resolution or predefined forwarding configuration.
/// </para>
/// <para>
/// <b>Contract:</b> Evaluated by <see cref="DnsServerOptionsValidator"/> at startup and compiled once into an immutable
/// longest-match lookup table by <see cref="Resolution.DnsRoutingMatcher"/>.
/// </para>
/// </remarks>
internal sealed class DnsRoutingOptions
{
    /// <summary>Ordered list of conditional domain and reverse DNS routing rules.</summary>
    public List<DnsRoutingRuleOptions> Rules { get; set; } = new();
}
