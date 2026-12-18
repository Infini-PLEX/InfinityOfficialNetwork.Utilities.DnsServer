#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;

/// <summary>
/// Protocol-layer options controlling DNSSEC cryptographic validation without coupling to host configuration types.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Supplies <see cref="DnssecValidator"/> with validation toggles, clock-skew tolerance,
/// NSEC3 CPU-DoS iteration limits, zone-trust cache sizing, and chain-fetch timeouts.
/// </para>
/// <para>
/// <b>Contract:</b> All numeric and duration values are validated prior to constructing <see cref="DnssecValidator"/>.
/// </para>
/// </remarks>
internal sealed class DnssecValidationOptions
{
    /// <summary>Enables full DNSSEC chain-of-trust validation anchored at IANA Root KSKs.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Clock-skew tolerance in seconds applied when evaluating <c>RRSIG</c> inception and expiration windows.</summary>
    public int ClockSkewSeconds { get; set; } = 300;

    /// <summary>Maximum <c>NSEC3</c> SHA-1 hash iterations accepted during verification per RFC 9276.</summary>
    public int MaxNsec3Iterations { get; set; } = 150;

    /// <summary>Maximum entries retained in the DNSSEC zone-trust cache before eviction triggers.</summary>
    public int MaxZoneTrustCacheEntries { get; set; } = 50_000;

    /// <summary>Minimum TTL floor in seconds enforced on cached zone trust entries.</summary>
    public uint MinRecordTtlSeconds { get; set; } = 300;

    /// <summary>Maximum positive TTL ceiling in seconds enforced on cached zone trust entries.</summary>
    public uint MaxPositiveTtlSeconds { get; set; } = 86_400;

    /// <summary>Maximum negative TTL ceiling in seconds enforced on cached insecure/denial zone trust entries.</summary>
    public uint MaxNegativeTtlSeconds { get; set; } = 3_600;

    /// <summary>Timeout budget allocated per DNSSEC <c>DS</c>/<c>DNSKEY</c> chain-of-trust fetch.</summary>
    public TimeSpan ChainFetchTimeout { get; set; } = TimeSpan.FromSeconds(15);
}
