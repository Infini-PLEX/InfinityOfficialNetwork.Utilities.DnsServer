#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Anti-SSRF security configuration options restricting which remote nameserver IP ranges discovered
/// in public referral glue may be contacted during iterative resolution.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Groups network access control toggles under <c>DnsServer:Security</c> to protect internal
/// infrastructure from spoofed RFC 1918/CGNAT/loopback referrals while keeping self-loop checks unconditional.
/// </para>
/// <para>
/// <b>Contract:</b> Applies to iterative referral glue and NS hostname resolution; explicitly configured
/// <c>Routing.Rules</c> endpoints remain reachable even when private/loopback referral glue is blocked.
/// </para>
/// </remarks>
internal sealed class DnsSecurityOptions
{
    /// <summary>Allows RFC 1918/CGNAT/ULA nameserver IP addresses encountered during iterative delegation resolution.</summary>
    public bool AllowPrivateNameserverIps { get; set; } = false;

    /// <summary>Allows loopback (<c>127.0.0.0/8</c>, <c>::1</c>) nameserver IP addresses (always blocking self-loop to this server's port).</summary>
    public bool AllowLoopbackNameserverIps { get; set; } = false;
}
