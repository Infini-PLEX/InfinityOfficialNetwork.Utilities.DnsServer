#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Configuration parameters governing lightweight statistical request modeling, malformed packet dampening,
/// client flood protection, water-torture random-subdomain detection, and priority-promotion gating under
/// <c>DnsServer:TrafficProtection</c>.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Protects upstream nameservers, resolver workers, and the priority domain list from spoofed floods,
/// malformed query storms, random-subdomain water-torture attacks, and endlessly failing domains while keeping
/// valid low-volume client traffic on a fast, zero-allocation pass-through path.
/// </para>
/// <para>
/// <b>Contract:</b> Bound optionally from <c>DnsServer:TrafficProtection</c> with production defaults enabled out of the box
/// and validated by <see cref="DnsServerOptionsValidator"/> at startup.
/// </para>
/// </remarks>
internal sealed class DnsTrafficProtectionOptions
{
    /// <summary>Master toggle enabling statistical request anomaly modeling and spam dampening.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Half-life window in seconds used to decay per-client, per-zone, and per-domain EWMA request metrics.</summary>
    public double EwmaWindowSeconds { get; set; } = 30.0;

    /// <summary>EWMA client queries-per-second threshold above which high-error/flooding clients are probabilistically dampened.</summary>
    public double ClientBurstQpsThreshold { get; set; } = 120.0;

    /// <summary>Minimum cumulative error ratio (<c>0.05..1.0</c>) required alongside <see cref="ClientBurstQpsThreshold"/> before dampening an abusive client.</summary>
    public double ClientErrorRatioThreshold { get; set; } = 0.65;

    /// <summary>Maximum consecutive malformed packets from a single client before silently dropping subsequent malformed frames during cooldown.</summary>
    public int MaxMalformedPacketsPerClientWindow { get; set; } = 8;

    /// <summary>Duration a client remains muted after exceeding <see cref="MaxMalformedPacketsPerClientWindow"/>.</summary>
    public TimeSpan MalformedClientMuteDuration { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// EWMA distinct-subdomain velocity per parent zone threshold above which high-NXDOMAIN/high-failure bursts
    /// are classified as random-subdomain water-torture spam and suppressed from priority promotion and further upstream blast.
    /// </summary>
    public double WaterTortureSubdomainRateThreshold { get; set; } = 25.0;

    /// <summary>Minimum NXDOMAIN/upstream-failure ratio (<c>0.05..1.0</c>) combined with subdomain burst velocity to flag water-torture zones.</summary>
    public double WaterTortureFailureRatioThreshold { get; set; } = 0.70;

    /// <summary>Duration a detected water-torture parent zone remains dampened and blocked from priority promotion.</summary>
    public TimeSpan WaterTortureDampenDuration { get; set; } = TimeSpan.FromMinutes(3);

    /// <summary>Consecutive upstream resolution failures on a domain before imposing per-domain exponential backoff dampening.</summary>
    public int DomainFailureStreakThreshold { get; set; } = 4;

    /// <summary>Initial dampening cooldown applied once a domain reaches <see cref="DomainFailureStreakThreshold"/>.</summary>
    public TimeSpan DomainFailureBaseCooldown { get; set; } = TimeSpan.FromSeconds(15);

    /// <summary>Maximum dampening cooldown cap applied to chronically failing domains.</summary>
    public TimeSpan DomainFailureMaxCooldown { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>Maximum tracked client IP statistical states retained simultaneously in memory.</summary>
    public int MaxTrackedClients { get; set; } = 8192;

    /// <summary>Maximum tracked parent-zone / failing-domain statistical states retained simultaneously in memory.</summary>
    public int MaxTrackedZonesAndDomains { get; set; } = 16384;
}
