#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Configuration entry defining a conditional DNS routing override directing matching forward domain subtrees
/// or reverse DNS (<c>.in-addr.arpa</c> / <c>.ip6.arpa</c> / IPv4-or-IPv6 CIDR) queries to dedicated TCP upstream servers.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Enables split-horizon or private/authoritative zone delegation overrides (for example routing
/// all <c>infinityofficial.net</c> queries and <c>10.0.0.0/24</c> reverse PTR lookups directly to <c>10.0.0.2</c>).
/// </para>
/// <para>
/// <b>Contract:</b> <see cref="Zone"/> must be a valid DNS domain name (or reverse <c>.in-addr.arpa</c>/<c>.ip6.arpa</c> suffix)
/// or an IPv4/IPv6 CIDR prefix or single IP address. All <see cref="Nameservers"/> entries must be valid <c>IP</c> or
/// <c>IP:Port</c> strings contacted strictly over pooled TCP connections.
/// </para>
/// </remarks>
internal sealed class DnsRoutingRuleOptions
{
    /// <summary>
    /// Target zone suffix (e.g., <c>"infinityofficial.net"</c>, <c>"10.in-addr.arpa"</c>) or IPv4/IPv6 IP/CIDR
    /// (e.g., <c>"10.0.0.0/24"</c>, <c>"fd00::/8"</c>) matched on forward and reverse DNS queries.
    /// </summary>
    public string Zone { get; set; } = string.Empty;

    /// <summary>List of dedicated upstream DNS server endpoints (<c>IP</c> or <c>IP:Port</c>) contacted exclusively over TCP.</summary>
    public List<string> Nameservers { get; set; } = new();

    /// <summary>
    /// When <see langword="true"/> (default), skips public IANA-root DNSSEC chain validation for answers served by this route
    /// and classifies them as <see cref="Dnssec.DnssecStatus.Indeterminate"/> (recommended for unsigned internal/split-horizon zones).
    /// </summary>
    public bool BypassDnssecValidation { get; set; } = true;

    /// <summary>Value of the upstream <c>RD</c> query header bit sent to the routed nameservers (default <see langword="true"/>).</summary>
    public bool RecursionDesired { get; set; } = true;
}
