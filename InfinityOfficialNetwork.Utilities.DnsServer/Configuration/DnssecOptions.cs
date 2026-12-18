#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Configuration options enabling and tuning DNSSEC cryptographic validation anchored at IANA Root KSKs.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Separates DNSSEC verification and <c>RRSIG</c> clock-skew policy under the nested
/// <c>DnsServer:Dnssec</c> configuration section.
/// </para>
/// <para>
/// <b>Contract:</b> Clock skew is validated to fall within <c>0..86400</c> seconds at startup.
/// </para>
/// </remarks>
internal sealed class DnssecOptions
{
    /// <summary>Enables full DNSSEC chain-of-trust validation anchored at IANA Root KSKs using built-in .NET cryptography.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Clock-skew tolerance in seconds applied when evaluating <c>RRSIG</c> inception and expiration windows (<c>0..86400</c>).</summary>
    public int ClockSkewSeconds { get; set; } = 300;

    /// <summary>Maximum <c>NSEC3</c> SHA-1 hash iterations accepted during verification per RFC 9276 CPU-DoS defense (default <c>150</c>).</summary>
    public int MaxNsec3Iterations { get; set; } = 150;

    /// <summary>Maximum entries retained in the DNSSEC zone-trust cache before expired/LRU eviction triggers (default <c>50000</c>).</summary>
    public int MaxZoneTrustCacheEntries { get; set; } = 50_000;

    /// <summary>Timeout budget allocated per DNSSEC <c>DS</c>/<c>DNSKEY</c> chain-of-trust validation step (default <c>15s</c>).</summary>
    public TimeSpan ChainFetchTimeout { get; set; } = TimeSpan.FromSeconds(15);
}
