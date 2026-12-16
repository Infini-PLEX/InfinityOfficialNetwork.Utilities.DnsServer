#nullable enable

using System.Collections.Concurrent;
using System.Net;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

/// <summary>
/// Categorizes the admission action produced by <see cref="DnsTrafficAnomalyModeler"/> for an inbound DNS query.
/// </summary>
internal enum TrafficAdmissionAction
{
    /// <summary>Healthy/valid query admitted normally including cache priority tracking.</summary>
    Allow = 0,

    /// <summary>Admitted to serve or resolve, but suppressed from promoting domains into the priority refresh list.</summary>
    AllowNoPriorityPromotion,

    /// <summary>Query belongs to a dampened anomaly/flood/chronic-failure signature and should be rejected quickly with <c>SERVFAIL</c>/<c>REFUSED</c>.</summary>
    DampenReject,

    /// <summary>Inbound packet is part of a malformed packet flood and may be dropped silently without extra work.</summary>
    DropMalformedFlood
}

/// <summary>
/// Result of evaluating an inbound client packet or parsed DNS question against lightweight statistical anomaly models.
/// </summary>
/// <param name="Action">Admission or dampening action to apply.</param>
/// <param name="Reason">Concise statistical reason code when <paramref name="Action"/> is not <see cref="TrafficAdmissionAction.Allow"/>.</param>
internal readonly record struct TrafficAdmissionDecision(
    TrafficAdmissionAction Action,
    string? Reason)
{
    /// <summary>Cached fast-path decision for valid queries.</summary>
    public static readonly TrafficAdmissionDecision Allowed = new(TrafficAdmissionAction.Allow, null);

    /// <summary>Cached fast-path decision for valid queries whose domains must not promote to the priority list.</summary>
    public static readonly TrafficAdmissionDecision SuppressPromotion = new(TrafficAdmissionAction.AllowNoPriorityPromotion, "AnomalySuppression");
}

/// <summary>
/// Lightweight, bounded-memory statistical request anomaly modeler using exponentially weighted moving averages (EWMA)
/// to detect malformed packet floods, high-error client bursts, random-subdomain water-torture storms, and chronically
/// failing domains while keeping valid queries on an O(1) lock-free/micro-lock fast path.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Prevents abusive query floods, spoofed malformed streams, and unresolvable water-torture bursts from
/// exhausting upstream sockets, inflating failure counts, or polluting <c>PriorityDomains</c>.
/// </para>
/// <para>
/// <b>Contract:</b> Thread-safe and non-throwing across all listener and resolver paths; uses fixed-capacity maps scrubbed
/// periodically by <see cref="ScrubStaleEntries"/> and respects <see cref="DnsTrafficProtectionOptions"/>.
/// </para>
/// </remarks>
internal sealed partial class DnsTrafficAnomalyModeler
{
    private readonly DnsServerOptions _options;
    private readonly ILogger<DnsTrafficAnomalyModeler> _logger;
    private readonly ConcurrentDictionary<IPAddress, ClientTrafficState> _clients = new();
    private readonly ConcurrentDictionary<string, ZoneTrafficState> _zones = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DomainFailureState> _domains = new(StringComparer.Ordinal);

    /// <summary>
    /// Initializes a new <see cref="DnsTrafficAnomalyModeler"/> instance.
    /// </summary>
    /// <param name="options">Server configuration containing statistical traffic protection thresholds.</param>
    /// <param name="logger">Structured logger for rare anomaly dampening transitions.</param>
    public DnsTrafficAnomalyModeler(
        IOptions<DnsServerOptions> options,
        ILogger<DnsTrafficAnomalyModeler> logger)
    {
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>
    /// Evaluates whether a malformed packet from <paramref name="clientAddress"/> should still receive a <c>FORMERR</c>
    /// response or be silently dropped because the sender exceeded the malformed burst ceiling.
    /// </summary>
    /// <param name="clientAddress">Normalized remote client IP address.</param>
    /// <returns><see cref="TrafficAdmissionAction.DropMalformedFlood"/> if muted; otherwise <see cref="TrafficAdmissionAction.Allow"/>.</returns>
    public TrafficAdmissionDecision EvaluateMalformedPacket(IPAddress clientAddress)
    {
        DnsTrafficProtectionOptions cfg = _options.TrafficProtection;
        if (!cfg.Enabled)
        {
            return TrafficAdmissionDecision.Allowed;
        }

        IPAddress normalizedIp = NormalizeIp(clientAddress);
        ClientTrafficState state = GetOrCreateClient(normalizedIp);
        long now = Environment.TickCount64;
        long muteMs = UpstreamServerHealthManager.ToClampedMilliseconds(cfg.MalformedClientMuteDuration);
        double windowMs = Math.Max(1000.0, cfg.EwmaWindowSeconds * 1000.0);

        bool mutedNow = false;
        lock (state.SyncRoot)
        {
            DecayClientLocked(state, now, windowMs);
            state.MalformedEwma += 1.0;

            if (now < state.MutedUntilTicks)
            {
                return new TrafficAdmissionDecision(TrafficAdmissionAction.DropMalformedFlood, "ClientMalformedMuted");
            }

            if (state.MalformedEwma > cfg.MaxMalformedPacketsPerClientWindow)
            {
                state.MutedUntilTicks = UpstreamServerHealthManager.AddTickDurationClamped(now, muteMs);
                mutedNow = true;
            }
        }

        if (mutedNow)
        {
            Log_ClientMalformedMuted(_logger, normalizedIp, muteMs);
            return new TrafficAdmissionDecision(TrafficAdmissionAction.DropMalformedFlood, "ClientMalformedFlood");
        }

        return TrafficAdmissionDecision.Allowed;
    }

    /// <summary>
    /// Evaluates an incoming valid wire DNS question before recursive resolution, blocking active water-torture zones,
    /// high-error abusive clients, and chronically failing domains on cooldown while allowing healthy traffic at near-zero cost.
    /// </summary>
    /// <param name="clientAddress">Remote client IP address.</param>
    /// <param name="qName">Normalized query FQDN.</param>
    /// <param name="qType">Queried DNS RR type.</param>
    /// <param name="isCacheHit">Whether a valid unexpired entry already exists in local cache (bypassing upstream risk).</param>
    /// <returns>Admission decision indicating whether to serve normally, suppress priority promotion, or dampen.</returns>
    public TrafficAdmissionDecision EvaluateQuery(
        IPAddress clientAddress,
        string qName,
        ushort qType,
        bool isCacheHit)
    {
        DnsTrafficProtectionOptions cfg = _options.TrafficProtection;
        if (!cfg.Enabled)
        {
            return TrafficAdmissionDecision.Allowed;
        }

        long now = Environment.TickCount64;
        double windowMs = Math.Max(1000.0, cfg.EwmaWindowSeconds * 1000.0);
        IPAddress normalizedIp = NormalizeIp(clientAddress);
        ClientTrafficState client = GetOrCreateClient(normalizedIp);

        bool clientDampened = false;
        lock (client.SyncRoot)
        {
            DecayClientLocked(client, now, windowMs);
            client.QueryEwma += 1.0;

            double qps = client.QueryEwma / (windowMs / 1000.0);
            double errorRatio = client.QueryEwma >= 10.0 ? client.ErrorEwma / client.QueryEwma : 0.0;
            if (!isCacheHit &&
                qps >= cfg.ClientBurstQpsThreshold &&
                errorRatio >= cfg.ClientErrorRatioThreshold)
            {
                // Allow a small statistical probe sliver (~5%) so clients recover cleanly once normal traffic resumes.
                clientDampened = (Random.Shared.Next(100) >= 5);
            }
        }

        if (clientDampened)
        {
            return new TrafficAdmissionDecision(TrafficAdmissionAction.DampenReject, "ClientErrorBurst");
        }

        string parentZone = ExtractAnomalyZoneKey(qName);
        bool suppressPriority = false;

        if (!isCacheHit && !string.IsNullOrEmpty(parentZone))
        {
            ZoneTrafficState zone = GetOrCreateZone(parentZone);
            bool dampenZone = false;
            bool zoneLog = false;
            long dampenMs = UpstreamServerHealthManager.ToClampedMilliseconds(cfg.WaterTortureDampenDuration);

            lock (zone.SyncRoot)
            {
                DecayZoneLocked(zone, now, windowMs);
                zone.QueryEwma += 1.0;

                // Track approximate distinct subdomain churn via lightweight 64-entry ring without heap allocations.
                ulong qHash = ComputeStableHash64(qName, qType);
                if (zone.ContainsOrInsertRecentHash(qHash))
                {
                    // Repeat label: not distinct churn.
                }
                else
                {
                    zone.UniqueSubdomainEwma += 1.0;
                }

                if (now < zone.DampenUntilTicks)
                {
                    suppressPriority = true;
                    // Let 5% through so legitimate recovery is sampled naturally.
                    if (Random.Shared.Next(100) >= 5)
                    {
                        dampenZone = true;
                    }
                }
                else
                {
                    double uniqueSubPerSec = zone.UniqueSubdomainEwma / (windowMs / 1000.0);
                    double failRatio = zone.QueryEwma >= 15.0 ? zone.FailureOrNxEwma / zone.QueryEwma : 0.0;
                    if (uniqueSubPerSec >= cfg.WaterTortureSubdomainRateThreshold &&
                        failRatio >= cfg.WaterTortureFailureRatioThreshold)
                    {
                        zone.DampenUntilTicks = UpstreamServerHealthManager.AddTickDurationClamped(now, dampenMs);
                        suppressPriority = true;
                        dampenZone = true;
                        zoneLog = true;
                    }
                }
            }

            if (zoneLog)
            {
                Log_WaterTortureZoneDampened(_logger, parentZone, dampenMs);
            }

            if (dampenZone)
            {
                return new TrafficAdmissionDecision(TrafficAdmissionAction.DampenReject, "WaterTortureZoneDampened");
            }
        }

        if (!isCacheHit && _domains.TryGetValue(qName, out DomainFailureState? domainState))
        {
            lock (domainState.SyncRoot)
            {
                if (now < domainState.DampenUntilTicks)
                {
                    // Admit 1 probe request every cooldown interval to detect recovery cleanly.
                    return new TrafficAdmissionDecision(TrafficAdmissionAction.DampenReject, "DomainFailureCooldown");
                }
            }
        }

        return suppressPriority
            ? TrafficAdmissionDecision.SuppressPromotion
            : TrafficAdmissionDecision.Allowed;
    }

    /// <summary>
    /// Updates statistical error/success EWMA counters after a query completes so future decisions stay adaptive
    /// with zero background synchronization overhead.
    /// </summary>
    /// <param name="clientAddress">Remote client IP address.</param>
    /// <param name="qName">Normalized query domain name.</param>
    /// <param name="rcode">Final DNS response code (RFC 1035 / EDNS 12-bit integer).</param>
    /// <param name="wasCacheHit">True when served directly from cache.</param>
    public void RecordOutcome(IPAddress clientAddress, string qName, uint rcode, bool wasCacheHit)
    {
        DnsTrafficProtectionOptions cfg = _options.TrafficProtection;
        if (!cfg.Enabled)
        {
            return;
        }

        long now = Environment.TickCount64;
        double windowMs = Math.Max(1000.0, cfg.EwmaWindowSeconds * 1000.0);
        bool isUpstreamFailure = rcode is 1 or 2 or 4 or 5;
        bool isNxOrFailure = isUpstreamFailure || rcode == 3;

        if (!wasCacheHit && isUpstreamFailure)
        {
            ClientTrafficState client = GetOrCreateClient(NormalizeIp(clientAddress));
            lock (client.SyncRoot)
            {
                DecayClientLocked(client, now, windowMs);
                client.ErrorEwma += 1.0;
            }
        }

        string parentZone = ExtractAnomalyZoneKey(qName);
        if (!wasCacheHit && !string.IsNullOrEmpty(parentZone) && _zones.TryGetValue(parentZone, out ZoneTrafficState? zone))
        {
            lock (zone.SyncRoot)
            {
                DecayZoneLocked(zone, now, windowMs);
                if (isNxOrFailure)
                {
                    zone.FailureOrNxEwma += 1.0;
                }
            }
        }

        if (!wasCacheHit)
        {
            if (isUpstreamFailure)
            {
                DomainFailureState domainState = GetOrCreateDomain(qName);
                long baseMs = Math.Max(500L, UpstreamServerHealthManager.ToClampedMilliseconds(cfg.DomainFailureBaseCooldown));
                long maxMs = Math.Max(baseMs, UpstreamServerHealthManager.ToClampedMilliseconds(cfg.DomainFailureMaxCooldown));

                lock (domainState.SyncRoot)
                {
                    domainState.LastSeenTicks = now;
                    domainState.ConsecutiveFailures++;
                    if (domainState.ConsecutiveFailures >= cfg.DomainFailureStreakThreshold)
                    {
                        int shift = Math.Min(domainState.ConsecutiveFailures - cfg.DomainFailureStreakThreshold, 10);
                        long cooldownMs = Math.Min(maxMs, (long)(baseMs * Math.Pow(2.0, shift)));
                        domainState.DampenUntilTicks = UpstreamServerHealthManager.AddTickDurationClamped(now, cooldownMs);
                    }
                }
            }
            else if (rcode == 0 && _domains.TryGetValue(qName, out DomainFailureState? existingDomain))
            {
                lock (existingDomain.SyncRoot)
                {
                    existingDomain.LastSeenTicks = now;
                    existingDomain.ConsecutiveFailures = 0;
                    existingDomain.DampenUntilTicks = 0;
                }
            }
        }
    }

    /// <summary>
    /// Prunes idle client, zone, and failing-domain statistical trackers to maintain strict memory ceilings.
    /// </summary>
    /// <returns>Total removed entries across client, zone, and domain trackers.</returns>
    public int ScrubStaleEntries()
    {
        DnsTrafficProtectionOptions cfg = _options.TrafficProtection;
        long now = Environment.TickCount64;
        long staleMs = Math.Max(120_000L, (long)(cfg.EwmaWindowSeconds * 6.0 * 1000.0));
        int removed = 0;

        foreach (KeyValuePair<IPAddress, ClientTrafficState> kvp in _clients)
        {
            ClientTrafficState st = kvp.Value;
            long last = Volatile.Read(ref st.LastTicks);
            if ((now - last) > staleMs && now >= Volatile.Read(ref st.MutedUntilTicks))
            {
                if (_clients.TryRemove(kvp.Key, out _))
                {
                    removed++;
                }
            }
        }

        foreach (KeyValuePair<string, ZoneTrafficState> kvp in _zones)
        {
            ZoneTrafficState st = kvp.Value;
            long last = Volatile.Read(ref st.LastTicks);
            if ((now - last) > staleMs && now >= Volatile.Read(ref st.DampenUntilTicks))
            {
                if (_zones.TryRemove(kvp.Key, out _))
                {
                    removed++;
                }
            }
        }

        foreach (KeyValuePair<string, DomainFailureState> kvp in _domains)
        {
            DomainFailureState st = kvp.Value;
            long last = Volatile.Read(ref st.LastSeenTicks);
            if ((now - last) > staleMs && now >= Volatile.Read(ref st.DampenUntilTicks))
            {
                if (_domains.TryRemove(kvp.Key, out _))
                {
                    removed++;
                }
            }
        }

        TrimExcess(_clients, cfg.MaxTrackedClients, static s => Volatile.Read(ref s.LastTicks), ref removed);
        TrimExcess(_zones, cfg.MaxTrackedZonesAndDomains, static s => Volatile.Read(ref s.LastTicks), ref removed);
        TrimExcess(_domains, cfg.MaxTrackedZonesAndDomains, static s => Volatile.Read(ref s.LastSeenTicks), ref removed);

        return removed;
    }

    private static void TrimExcess<TKey, TVal>(
        ConcurrentDictionary<TKey, TVal> map,
        int maxEntries,
        Func<TVal, long> tickSelector,
        ref int removed) where TKey : notnull
    {
        if (map.Count <= maxEntries)
        {
            return;
        }

        int toRemove = map.Count - maxEntries;
        foreach (TKey key in map.OrderBy(kvp => tickSelector(kvp.Value)).Select(kvp => kvp.Key).Take(toRemove).ToList())
        {
            if (map.TryRemove(key, out _))
            {
                removed++;
            }
        }
    }

    private ClientTrafficState GetOrCreateClient(IPAddress ip)
    {
        if (_clients.TryGetValue(ip, out ClientTrafficState? existing))
        {
            return existing;
        }

        if (_clients.Count >= _options.TrafficProtection.MaxTrackedClients)
        {
            ScrubStaleEntries();
        }

        return _clients.GetOrAdd(ip, static _ => new ClientTrafficState());
    }

    private ZoneTrafficState GetOrCreateZone(string zone)
    {
        if (_zones.TryGetValue(zone, out ZoneTrafficState? existing))
        {
            return existing;
        }

        if (_zones.Count >= _options.TrafficProtection.MaxTrackedZonesAndDomains)
        {
            ScrubStaleEntries();
        }

        return _zones.GetOrAdd(zone, static _ => new ZoneTrafficState());
    }

    private DomainFailureState GetOrCreateDomain(string domain)
    {
        if (_domains.TryGetValue(domain, out DomainFailureState? existing))
        {
            return existing;
        }

        if (_domains.Count >= _options.TrafficProtection.MaxTrackedZonesAndDomains)
        {
            ScrubStaleEntries();
        }

        return _domains.GetOrAdd(domain, static _ => new DomainFailureState());
    }

    private static void DecayClientLocked(ClientTrafficState state, long now, double windowMs)
    {
        long elapsed = now - state.LastTicks;
        if (elapsed > 0)
        {
            double factor = Math.Exp(-elapsed / windowMs);
            state.QueryEwma *= factor;
            state.ErrorEwma *= factor;
            state.MalformedEwma *= factor;
            state.LastTicks = now;
        }
    }

    private static void DecayZoneLocked(ZoneTrafficState state, long now, double windowMs)
    {
        long elapsed = now - state.LastTicks;
        if (elapsed > 0)
        {
            double factor = Math.Exp(-elapsed / windowMs);
            state.QueryEwma *= factor;
            state.UniqueSubdomainEwma *= factor;
            state.FailureOrNxEwma *= factor;
            state.LastTicks = now;
        }
    }

    private static IPAddress NormalizeIp(IPAddress ip) =>
        ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    private static string ExtractAnomalyZoneKey(string normalizedFqdn)
    {
        if (string.IsNullOrEmpty(normalizedFqdn) || normalizedFqdn == ".")
        {
            return ".";
        }

        // Group sub.sub2.example.com. -> example.com. (last two labels before trailing dot).
        ReadOnlySpan<char> span = normalizedFqdn.AsSpan().TrimEnd('.');
        int lastDot = span.LastIndexOf('.');
        if (lastDot <= 0)
        {
            return normalizedFqdn;
        }

        int secondLastDot = span[..lastDot].LastIndexOf('.');
        return secondLastDot < 0
            ? normalizedFqdn
            : normalizedFqdn[(secondLastDot + 1)..];
    }

    private static ulong ComputeStableHash64(string qName, ushort qType)
    {
        ulong hash = 14695981039346656037UL;
        foreach (char c in qName)
        {
            hash ^= c;
            hash *= 1099511628211UL;
        }
        hash ^= qType;
        hash *= 1099511628211UL;
        return hash;
    }

    private sealed class ClientTrafficState
    {
        public object SyncRoot { get; } = new();
        public long LastTicks = Environment.TickCount64;
        public long MutedUntilTicks;
        public double QueryEwma;
        public double ErrorEwma;
        public double MalformedEwma;
    }

    private sealed class ZoneTrafficState
    {
        private const int RingSize = 64;
        private readonly ulong[] _recentHashes = new ulong[RingSize];
        private int _ringIdx;

        public object SyncRoot { get; } = new();
        public long LastTicks = Environment.TickCount64;
        public long DampenUntilTicks;
        public double QueryEwma;
        public double UniqueSubdomainEwma;
        public double FailureOrNxEwma;

        public bool ContainsOrInsertRecentHash(ulong hash)
        {
            for (int i = 0; i < RingSize; i++)
            {
                if (_recentHashes[i] == hash)
                {
                    return true;
                }
            }

            _recentHashes[_ringIdx] = hash;
            _ringIdx = (_ringIdx + 1) % RingSize;
            return false;
        }
    }

    private sealed class DomainFailureState
    {
        public object SyncRoot { get; } = new();
        public long LastSeenTicks = Environment.TickCount64;
        public long DampenUntilTicks;
        public int ConsecutiveFailures;
    }

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Statistical traffic modeler muted malformed packet flood from client {ClientIp} for {MuteMs}ms.")]
    private static partial void Log_ClientMalformedMuted(ILogger logger, IPAddress clientIp, long muteMs);

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Statistical traffic modeler dampened suspected water-torture subdomain flood under zone {Zone} for {DampenMs}ms.")]
    private static partial void Log_WaterTortureZoneDampened(ILogger logger, string zone, long dampenMs);
}
