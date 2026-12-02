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
}
