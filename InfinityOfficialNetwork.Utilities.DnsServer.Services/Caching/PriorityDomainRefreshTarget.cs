#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Caching;

/// <summary>
/// Immutable descriptor identifying a cached or observed RRSet belonging to a priority-listed domain
/// that requires proactive background refresh ahead of TTL expiration.
/// </summary>
/// <param name="Domain">Normalized lowercase FQDN on the Priority Domain List.</param>
/// <param name="QType">16-bit DNS resource record type code to refresh.</param>
/// <param name="QClass">16-bit DNS class code (typically <c>1</c> = IN).</param>
/// <param name="DnssecOk">Whether DNSSEC signatures (<c>DO=1</c>) are partitioned for this refresh target.</param>
/// <param name="ExpiresAtTicks">Existing cache expiration instant in <c>Environment.TickCount64</c> ticks (or <c>0</c> if already missing/expired).</param>
/// <param name="RemainingMs">Remaining TTL in milliseconds at inspection time (may be negative or zero if already expired).</param>
/// <param name="EffectiveTtlMs">Original cached TTL duration in milliseconds used to calibrate per-target refresh cooldowns.</param>
internal sealed record PriorityDomainRefreshTarget(
    string Domain,
    ushort QType,
    ushort QClass,
    bool DnssecOk,
    long ExpiresAtTicks,
    long RemainingMs,
    long EffectiveTtlMs);
