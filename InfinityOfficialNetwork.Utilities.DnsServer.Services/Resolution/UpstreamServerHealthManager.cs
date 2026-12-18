#nullable enable

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

/// <summary>
/// Thread-safe singleton manager tracking per-upstream <see cref="IPEndPoint"/> health telemetry,
/// EWMA latency ranking, exponential failure backoff, TCP connection-rejection cooldowns,
/// adaptive TCP idle/keep-alive shrinking, and sliding-window priority scrape rate limits.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Centralizes all upstream server reliability metrics and adaptive transport state across
/// UDP exchanges, pooled TCP connections, live multi-server races, and background domain scrapes.
/// </para>
/// <para>
/// <b>Contract:</b> All lock acquisitions are strictly non-blocking (<see cref="object"/> micro-locks never held
/// across <see langword="await"/> boundaries). All public and internal methods are thread-safe and never throw
/// operational exceptions on upstream fault paths.
/// </para>
/// </remarks>
internal sealed partial class UpstreamServerHealthManager
{
    private readonly DnsServerOptions _options;
    private readonly ILogger<UpstreamServerHealthManager> _logger;
    private readonly ConcurrentDictionary<IPEndPoint, EndpointHealthEntry> _endpoints = new();
    private readonly object _clientActivityLock = new();
    private readonly Dictionary<string, int> _activeClientDomains = new(StringComparer.Ordinal);
    private int _activeClientQueries;
    private long _lastClientActivityTicks;
    private long _backgroundDispatchSeq;
    private long _keepAliveProbesSent;
    private long _keepAliveProbesSucceeded;
    private long _keepAliveProbesFailed;

    /// <summary>
    /// Initializes a new <see cref="UpstreamServerHealthManager"/> instance.
    /// </summary>
    /// <param name="options">Server configuration containing retry backoff, adaptive keep-alive, and scrape RPM limits.</param>
    /// <param name="logger">Structured logger for health state transitions and adaptive backoff telemetry.</param>
    public UpstreamServerHealthManager(
        IOptions<DnsServerOptions> options,
        ILogger<UpstreamServerHealthManager> logger)
    {
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>
    /// Returns a point-in-time list of cumulative request success/failure counters across all contacted upstream endpoints.
    /// </summary>
    /// <returns>Immutable snapshot of endpoints with at least one recorded request, ordered by total request count descending.</returns>
    public IReadOnlyList<UpstreamEndpointStats> GetStatsSnapshot() =>
        _endpoints.Values
            .Select(e => e.Stats)
            .Where(s => s.TotalRequests > 0)
            .OrderByDescending(s => s.TotalRequests)
            .ThenByDescending(s => s.SuccessfulRequests)
            .ThenBy(s => s.EndPoint.ToString(), StringComparer.Ordinal)
            .ToList();

    /// <summary>
    /// Gets whether one or more live client recursive/forwarding queries are currently executing,
    /// allowing background domain scraping to yield priority immediately.
    /// </summary>
    public bool HasActiveClientTraffic => Volatile.Read(ref _activeClientQueries) > 0;

    /// <summary>
    /// Gets whether live client queries are currently active or ran within the configured
    /// <see cref="DnsUpstreamThrottleOptions.ClientQuietWindow"/> quiet window.
    /// </summary>
    public bool IsClientTrafficRecentlyActive()
    {
        if (Volatile.Read(ref _activeClientQueries) > 0)
        {
            return true;
        }

        long lastTicks = Volatile.Read(ref _lastClientActivityTicks);
        if (lastTicks == 0)
        {
            return false;
        }

        long quietWindowMs = ToClampedMilliseconds(_options.Upstream.Throttle.ClientQuietWindow);
        return quietWindowMs > 0 && (Environment.TickCount64 - lastTicks) < quietWindowMs;
    }

    /// <summary>
    /// Determines whether a live client query is actively resolving <paramref name="normalizedDomain"/>,
    /// allowing background scraping for that domain to step aside cleanly.
    /// </summary>
    /// <param name="normalizedDomain">Normalized FQDN to check.</param>
    /// <returns><see langword="true"/> if at least one live client query is resolving <paramref name="normalizedDomain"/>.</returns>
    public bool IsClientQueryingDomain(string normalizedDomain)
    {
        if (string.IsNullOrEmpty(normalizedDomain) || Volatile.Read(ref _activeClientQueries) == 0)
        {
            return false;
        }

        lock (_clientActivityLock)
        {
            return _activeClientDomains.TryGetValue(normalizedDomain, out int count) && count > 0;
        }
    }

    /// <summary>
    /// Registers an active live-client resolution scope for <paramref name="normalizedDomain"/> so background
    /// scrapes can prioritize and avoid contending with incoming client queries.
    /// </summary>
    /// <param name="normalizedDomain">Normalized client query domain name.</param>
    /// <returns>Single-shot <see cref="IDisposable"/> scope releasing client demand registration on exit.</returns>
    public IDisposable EnterClientActivityScope(string normalizedDomain)
    {
        string key = string.IsNullOrEmpty(normalizedDomain) ? "." : normalizedDomain;
        Volatile.Write(ref _lastClientActivityTicks, Environment.TickCount64);
        lock (_clientActivityLock)
        {
            _activeClientQueries++;
            _activeClientDomains[key] = _activeClientDomains.TryGetValue(key, out int existing) ? existing + 1 : 1;
        }

        return new ClientActivityScope(this, key);
    }

    private void ExitClientActivityScope(string normalizedDomain)
    {
        Volatile.Write(ref _lastClientActivityTicks, Environment.TickCount64);
        lock (_clientActivityLock)
        {
            if (_activeClientQueries > 0)
            {
                _activeClientQueries--;
            }

            if (_activeClientDomains.TryGetValue(normalizedDomain, out int existing))
            {
                if (existing <= 1)
                {
                    _activeClientDomains.Remove(normalizedDomain);
                }
                else
                {
                    _activeClientDomains[normalizedDomain] = existing - 1;
                }
            }
        }
    }

    /// <summary>Records transmission of an upstream TCP keep-alive probe.</summary>
    public void RecordKeepAliveProbeSent() => Interlocked.Increment(ref _keepAliveProbesSent);

    /// <summary>Records successful acknowledgment of an upstream TCP keep-alive probe.</summary>
    public void RecordKeepAliveProbeSucceeded() => Interlocked.Increment(ref _keepAliveProbesSucceeded);

    /// <summary>Records a failed, timed-out, or rejected upstream TCP keep-alive probe.</summary>
    public void RecordKeepAliveProbeFailed() => Interlocked.Increment(ref _keepAliveProbesFailed);

    /// <summary>Returns cumulative upstream TCP keep-alive probe counters.</summary>
    public (long Sent, long Succeeded, long Failed) GetKeepAliveCounters() => (
        Interlocked.Read(ref _keepAliveProbesSent),
        Interlocked.Read(ref _keepAliveProbesSucceeded),
        Interlocked.Read(ref _keepAliveProbesFailed));


    /// <summary>
    /// Returns the number of tracked upstream endpoints currently inside an active exponential backoff window.
    /// </summary>
    /// <returns>Count of endpoints currently marked backed off.</returns>
    public int GetActiveBackoffCount()
    {
        long now = Environment.TickCount64;
        int count = 0;
        foreach (EndpointHealthEntry entry in _endpoints.Values)
        {
            lock (entry.StateLock)
            {
                if (now < entry.BackoffUntilTicks)
                {
                    count++;
                }
            }
        }
        return count;
    }

    /// <summary>
    /// Evicts stale inactive endpoint health entries that have no in-flight requests, active backoffs,
    /// or TCP bans, and caps total retained endpoints at <paramref name="maxEntries"/> to prevent unbounded
    /// growth when contacting arbitrary authoritative nameservers over long uptimes.
    /// </summary>
    /// <param name="staleCutoffMs">Inactivity age threshold in milliseconds before a quiescent entry is pruned.</param>
    /// <param name="maxEntries">Maximum endpoint entries to retain after pruning stale entries.</param>
    /// <returns>Number of endpoint entries removed.</returns>
    public int ScrubStaleEntries(long staleCutoffMs = 3_600_000L, int maxEntries = 10_000)
    {
        if (_endpoints.IsEmpty)
        {
            return 0;
        }

        long now = Environment.TickCount64;
        int removed = 0;

        foreach (KeyValuePair<IPEndPoint, EndpointHealthEntry> kvp in _endpoints)
        {
            EndpointHealthEntry entry = kvp.Value;
            long lastTicks = Volatile.Read(ref entry.LastActivityTicks);
            if ((now - lastTicks) < staleCutoffMs)
            {
                continue;
            }

            bool canRemove;
            lock (entry.StateLock)
            {
                canRemove = entry.InFlightTotal == 0 &&
                            !entry.IsTcpPermanentlyDisabled &&
                            now >= entry.BackoffUntilTicks &&
                            now >= entry.TcpDisabledUntilTicks &&
                            now >= entry.TcpRejectedUntilTicks;
            }

            if (canRemove && _endpoints.TryRemove(new KeyValuePair<IPEndPoint, EndpointHealthEntry>(kvp.Key, entry)))
            {
                removed++;
            }
        }

        int cap = Math.Max(256, maxEntries);
        if (_endpoints.Count > cap)
        {
            var excessCandidates = new List<(IPEndPoint Ep, EndpointHealthEntry Entry, long LastTicks)>();
            foreach (KeyValuePair<IPEndPoint, EndpointHealthEntry> kvp in _endpoints)
            {
                EndpointHealthEntry entry = kvp.Value;
                lock (entry.StateLock)
                {
                    if (entry.InFlightTotal == 0 && !entry.IsTcpPermanentlyDisabled && now >= entry.BackoffUntilTicks)
                    {
                        excessCandidates.Add((kvp.Key, entry, Volatile.Read(ref entry.LastActivityTicks)));
                    }
                }
            }

            int excessCount = _endpoints.Count - cap;
            if (excessCount > 0 && excessCandidates.Count > 0)
            {
                foreach ((IPEndPoint ep, EndpointHealthEntry entry, _) in excessCandidates.OrderBy(c => c.LastTicks).Take(excessCount))
                {
                    if (_endpoints.TryRemove(new KeyValuePair<IPEndPoint, EndpointHealthEntry>(ep, entry)))
                    {
                        removed++;
                    }
                }
            }
        }

        return removed;
    }

    /// <summary>
    /// Ensures a telemetry entry exists for <paramref name="endPoint"/> and returns its stats counter object.
    /// </summary>
    /// <param name="endPoint">Remote upstream server endpoint.</param>
    /// <returns>Associated <see cref="UpstreamEndpointStats"/> instance.</returns>
    public UpstreamEndpointStats GetOrCreateStats(IPEndPoint endPoint) =>
        GetOrCreateEntry(endPoint).Stats;

    /// <summary>
    /// Determines whether <paramref name="endPoint"/> is currently within its exponential failure backoff cooldown window.
    /// </summary>
    /// <param name="endPoint">Candidate upstream server endpoint.</param>
    /// <param name="nowTicks">Current monotonic millisecond clock (<see cref="Environment.TickCount64"/>).</param>
    /// <returns><see langword="true"/> if currently backed off; otherwise <see langword="false"/>.</returns>
    public bool IsBackedOff(IPEndPoint endPoint, long nowTicks)
    {
        if (!_endpoints.TryGetValue(endPoint, out EndpointHealthEntry? entry))
        {
            return false;
        }

        lock (entry.StateLock)
        {
            return nowTicks < entry.BackoffUntilTicks;
        }
    }

    /// <summary>
    /// Determines whether TCP has been disabled/banned for <paramref name="endPoint"/> due to repeated failures
    /// to establish or sustain a working TCP connection.
    /// </summary>
    /// <param name="endPoint">Candidate upstream server endpoint.</param>
    /// <param name="nowTicks">Current monotonic millisecond clock (<see cref="Environment.TickCount64"/>).</param>
    /// <returns><see langword="true"/> if TCP socket opens should be completely avoided; otherwise <see langword="false"/>.</returns>
    public bool IsTcpDisabled(IPEndPoint endPoint, long nowTicks)
    {
        if (!_endpoints.TryGetValue(endPoint, out EndpointHealthEntry? entry))
        {
            return false;
        }

        lock (entry.StateLock)
        {
            return entry.IsTcpPermanentlyDisabled || nowTicks < entry.TcpDisabledUntilTicks;
        }
    }

    /// <summary>
    /// Determines whether <paramref name="endPoint"/> recently exceeded consecutive TCP connection rejections
    /// or has TCP disabled, and is inside its cooldown window.
    /// </summary>
    /// <param name="endPoint">Candidate upstream server endpoint.</param>
    /// <param name="nowTicks">Current monotonic millisecond clock.</param>
    /// <returns><see langword="true"/> if TCP socket opens should be avoided in favor of UDP/healthy peers.</returns>
    public bool IsTcpRejected(IPEndPoint endPoint, long nowTicks)
    {
        if (!_endpoints.TryGetValue(endPoint, out EndpointHealthEntry? entry))
        {
            return false;
        }

        lock (entry.StateLock)
        {
            return entry.IsTcpPermanentlyDisabled || nowTicks < entry.TcpRejectedUntilTicks || nowTicks < entry.TcpDisabledUntilTicks;
        }
    }

    /// <summary>
    /// Retrieves the current exponentially weighted moving average RTT estimate in milliseconds for endpoint ranking.
    /// </summary>
    /// <param name="endPoint">Candidate upstream endpoint.</param>
    /// <returns>EWMA latency in milliseconds (defaults to <c>50.0</c> ms for uncontacted servers).</returns>
    public double GetEstimatedRttScore(IPEndPoint endPoint)
    {
        if (!_endpoints.TryGetValue(endPoint, out EndpointHealthEntry? entry))
        {
            return 50.0;
        }

        lock (entry.StateLock)
        {
            return entry.EwmaRttMs;
        }
    }

    /// <summary>
    /// Returns the current adaptive TCP idle eviction timeout and keep-alive probe interval (in milliseconds)
    /// learned for <paramref name="endPoint"/> from observed premature drops and timeouts.
    /// </summary>
    /// <param name="endPoint">Target remote upstream endpoint.</param>
    /// <returns>Tuple of adaptive <c>IdleTimeoutMs</c> and <c>KeepAliveIntervalMs</c>.</returns>
    public (long IdleTimeoutMs, long KeepAliveIntervalMs) GetAdaptiveTcpTimings(IPEndPoint endPoint)
    {
        EndpointHealthEntry entry = GetOrCreateEntry(endPoint);
        lock (entry.StateLock)
        {
            return (entry.AdaptiveIdleTimeoutMs, entry.AdaptiveKeepAliveIntervalMs);
        }
    }

    /// <summary>
    /// Records a successful TCP handshake or reused socket response, clearing active TCP rejection / timeout streaks,
    /// clearing TCP establishment failure streaks only after proven long-term connection reuse/lifetime,
    /// and gradually recovering shrunk adaptive keep-alive timings toward baseline configuration.
    /// </summary>
    /// <param name="endPoint">Remote upstream endpoint.</param>
    /// <param name="wasReused"><see langword="true"/> if an already-open pooled TCP connection handled the exchange successfully.</param>
    /// <param name="socketAgeMs">Observed lifetime of the TCP socket in milliseconds.</param>
    public void RecordTcpTransportConnectedOrReused(IPEndPoint endPoint, bool wasReused, long socketAgeMs)
    {
        EndpointHealthEntry entry = GetOrCreateEntry(endPoint);
        long baselineIdleMs = Math.Max(1000L, (long)_options.Upstream.KeepAlive.IdleTimeout.TotalMilliseconds);
        long baselineKaMs = Math.Max(1000L, (long)_options.Upstream.KeepAlive.ProbeInterval.TotalMilliseconds);

        bool recovered = false;
        long recoveredIdle = 0;

        lock (entry.StateLock)
        {
            entry.ConsecutiveTcpRejections = 0;
            entry.TcpRejectedUntilTicks = 0;
            entry.ConsecutiveTcpTimeouts = 0;

            if (!entry.IsTcpPermanentlyDisabled && (wasReused || socketAgeMs >= 10_000L))
            {
                entry.ConsecutiveTcpEstablishmentFailures = 0;
                entry.TcpDisabledUntilTicks = 0;
                if (wasReused && socketAgeMs >= 10_000L)
                {
                    entry.TcpEstablishmentBanCount = 0;
                }
            }

            if (wasReused &&
                (entry.AdaptiveIdleTimeoutMs < baselineIdleMs ||
                 entry.AdaptiveKeepAliveIntervalMs < baselineKaMs))
            {
                entry.TcpReuseSuccessStreak++;
                if (entry.TcpReuseSuccessStreak >= 5)
                {
                    entry.TcpReuseSuccessStreak = 0;
                    entry.AdaptiveIdleTimeoutMs = Math.Min(baselineIdleMs, (long)Math.Ceiling(entry.AdaptiveIdleTimeoutMs * 1.15));
                    entry.AdaptiveKeepAliveIntervalMs = Math.Min(baselineKaMs, (long)Math.Ceiling(entry.AdaptiveKeepAliveIntervalMs * 1.15));
                    recovered = true;
                    recoveredIdle = entry.AdaptiveIdleTimeoutMs;
                }
            }
        }

        if (recovered)
        {
            Log_AdaptiveTcpRecovered(endPoint, recoveredIdle);
        }
    }

    /// <summary>
    /// Records a TCP transport-level fault (refused handshake, connect/exchange timeout, or peer connection reset/EOF)
    /// to trigger TCP-rejection throttling, temporary/permanent TCP banning, or adaptively shorten persistent TCP keep-alive durations.
    /// </summary>
    /// <param name="endPoint">Remote upstream endpoint.</param>
    /// <param name="status">Classified <see cref="TcpWorkerExchangeStatus"/> describing the TCP fault.</param>
    /// <param name="socketError">Optional OS socket error code.</param>
    /// <param name="socketAgeMs">Observed lifetime of the TCP socket in milliseconds when dropped or timed out.</param>
    public void RecordTcpTransportFault(
        IPEndPoint endPoint,
        TcpWorkerExchangeStatus status,
        SocketError? socketError,
        long socketAgeMs)
    {
        if (status is TcpWorkerExchangeStatus.Success or TcpWorkerExchangeStatus.Canceled or TcpWorkerExchangeStatus.PoolDisposed)
        {
            return;
        }

        EndpointHealthEntry entry = GetOrCreateEntry(endPoint);
        long now = Environment.TickCount64;
        bool logTcpRejected = false;
        int rejCount = 0;
        long rejCooldownMs = 0;
        bool logTcpTempDisabled = false;
        bool logTcpPermDisabled = false;
        int estFailures = 0;
        int banCount = 0;
        int permBanCycles = 0;
        double banMinutes = 0;
        bool logAdaptiveShrink = false;
        long newIdleMs = 0;
        long newKaMs = 0;

        lock (entry.StateLock)
        {
            entry.TcpReuseSuccessStreak = 0;

            bool isRefusal = status == TcpWorkerExchangeStatus.ConnectRefused ||
                             (socketError is SocketError.ConnectionRefused or SocketError.ConnectionReset &&
                              status == TcpWorkerExchangeStatus.ConnectFailed);

            bool isEstablishmentFailure = status is TcpWorkerExchangeStatus.ConnectTimedOut or TcpWorkerExchangeStatus.ConnectRefused or TcpWorkerExchangeStatus.ConnectFailed ||
                                          (status == TcpWorkerExchangeStatus.ConnectionBroken && socketAgeMs < 10_000L);

            if (isEstablishmentFailure && !entry.IsTcpPermanentlyDisabled && now >= entry.TcpDisabledUntilTicks)
            {
                entry.ConsecutiveTcpEstablishmentFailures++;
                int threshold = Math.Max(1, _options.Upstream.Retry.TcpEstablishmentFailureThreshold);
                if (entry.ConsecutiveTcpEstablishmentFailures >= threshold)
                {
                    estFailures = entry.ConsecutiveTcpEstablishmentFailures;
                    entry.ConsecutiveTcpEstablishmentFailures = 0;
                    entry.TcpEstablishmentBanCount++;
                    banCount = entry.TcpEstablishmentBanCount;

                    permBanCycles = Math.Max(0, _options.Upstream.Retry.TcpEstablishmentPermanentDisableCycles);
                    long banMs = Math.Max(0L, ToClampedMilliseconds(_options.Upstream.Retry.TcpEstablishmentBanDuration));

                    if (banMs == 0 || (permBanCycles > 0 && entry.TcpEstablishmentBanCount >= permBanCycles))
                    {
                        entry.IsTcpPermanentlyDisabled = true;
                        entry.TcpDisabledUntilTicks = long.MaxValue;
                        logTcpPermDisabled = true;
                    }
                    else
                    {
                        entry.TcpDisabledUntilTicks = AddTickDurationClamped(now, banMs);
                        banMinutes = banMs / 60000.0;
                        logTcpTempDisabled = true;
                    }
                }
            }

            if (isRefusal)
            {
                entry.ConsecutiveTcpRejections++;
                int threshold = Math.Max(1, _options.Upstream.Retry.TcpRejectionThreshold);
                if (entry.ConsecutiveTcpRejections >= threshold)
                {
                    rejCooldownMs = Math.Max(1000L, ToClampedMilliseconds(_options.Upstream.Retry.TcpRejectionCooldown));
                    entry.TcpRejectedUntilTicks = AddTickDurationClamped(now, rejCooldownMs);
                    logTcpRejected = true;
                    rejCount = entry.ConsecutiveTcpRejections;
                }
            }
            else if (status is TcpWorkerExchangeStatus.ConnectionBroken or TcpWorkerExchangeStatus.TimedOut or TcpWorkerExchangeStatus.ConnectTimedOut)
            {
                long minIdleMs = Math.Max(1000L, (long)_options.Upstream.KeepAlive.MinAdaptiveIdleTimeout.TotalMilliseconds);
                long minIntervalMs = Math.Max(1000L, (long)_options.Upstream.KeepAlive.MinAdaptiveProbeInterval.TotalMilliseconds);
                double shrinkFactor = Math.Clamp(_options.Upstream.KeepAlive.AdaptiveShrinkFactor, 0.2, 0.95);

                if (status == TcpWorkerExchangeStatus.ConnectionBroken && socketAgeMs > 0 && socketAgeMs < entry.AdaptiveIdleTimeoutMs)
                {
                    long peerObservedCap = Math.Max(minIdleMs, (long)(socketAgeMs * 0.85));
                    long shrunkIdle = (long)(entry.AdaptiveIdleTimeoutMs * shrinkFactor);
                    long nextIdle = Math.Clamp(Math.Min(shrunkIdle, peerObservedCap), minIdleMs, entry.AdaptiveIdleTimeoutMs);

                    if (nextIdle < entry.AdaptiveIdleTimeoutMs)
                    {
                        entry.AdaptiveIdleTimeoutMs = nextIdle;
                        entry.AdaptiveKeepAliveIntervalMs = Math.Clamp(
                            Math.Min((long)(entry.AdaptiveKeepAliveIntervalMs * shrinkFactor), Math.Max(minIntervalMs, nextIdle / 2L)),
                            minIntervalMs,
                            entry.AdaptiveKeepAliveIntervalMs);

                        logAdaptiveShrink = true;
                        newIdleMs = entry.AdaptiveIdleTimeoutMs;
                        newKaMs = entry.AdaptiveKeepAliveIntervalMs;
                    }
                }
                else
                {
                    entry.ConsecutiveTcpTimeouts++;
                    if (entry.ConsecutiveTcpTimeouts >= 2)
                    {
                        long nextIdle = Math.Max(minIdleMs, (long)(entry.AdaptiveIdleTimeoutMs * shrinkFactor));
                        if (nextIdle < entry.AdaptiveIdleTimeoutMs)
                        {
                            entry.AdaptiveIdleTimeoutMs = nextIdle;
                            entry.AdaptiveKeepAliveIntervalMs = Math.Max(minIntervalMs, (long)(entry.AdaptiveKeepAliveIntervalMs * shrinkFactor));
                            logAdaptiveShrink = true;
                            newIdleMs = entry.AdaptiveIdleTimeoutMs;
                            newKaMs = entry.AdaptiveKeepAliveIntervalMs;
                        }
                    }
                }
            }

            if (_options.Upstream.Throttle.AdaptiveEnabled &&
                status is TcpWorkerExchangeStatus.TimedOut or TcpWorkerExchangeStatus.ConnectTimedOut or TcpWorkerExchangeStatus.ConnectionBroken or TcpWorkerExchangeStatus.ConnectRefused)
            {
                double minMult = Math.Clamp(_options.Upstream.Throttle.AdaptiveMinMultiplier, 0.05, 1.0);
                double decay = Math.Clamp(_options.Upstream.Throttle.AdaptiveDecayFactor, 0.2, 0.95);
                entry.BackgroundThrottleMultiplier = Math.Max(minMult, entry.BackgroundThrottleMultiplier * decay);
            }
        }

        if (logTcpPermDisabled)
        {
            Log_TcpEstablishmentPermanentlyDisabled(endPoint, estFailures, banCount);
        }
        else if (logTcpTempDisabled)
        {
            Log_TcpEstablishmentTemporarilyDisabled(endPoint, estFailures, banMinutes, banCount, permBanCycles);
        }

        if (logTcpRejected)
        {
            Log_MarkedTcpRejected(endPoint, rejCount, rejCooldownMs);
        }

        if (logAdaptiveShrink)
        {
            Log_ShrunkAdaptiveTcpKeepAlive(endPoint, newIdleMs, newKaMs, status.ToString(), socketAgeMs);
        }
    }


    private readonly record struct BackgroundCandidateScore(
        IPEndPoint EndPoint,
        int HealthTier,
        int WaitTier,
        long WaitMs,
        double NormalizedLoad,
        long LastSelectedSeq,
        double EwmaRttMs);

    internal sealed class EndpointHealthEntry
    {
        public UpstreamEndpointStats Stats { get; }
        public object StateLock { get; } = new();
        public UpstreamRateModel RateModel { get; } = new();
        public Queue<long> AllTimestampsMs { get; } = new();
        public Queue<long> BackgroundTimestampsMs { get; } = new();
        public Queue<long> ScrapeTimestampsMs { get; } = new();
        public long NextBackgroundAllowedTicks { get; set; }
        public long NextScrapeAllowedTicks { get; set; }
        public long LastActivityTicks = Environment.TickCount64;
        public long LastBackgroundSelectedSeq;
        public int InFlightTotal;
        public double BackgroundThrottleMultiplier { get; set; } = 1.0;

        public double EwmaRttMs { get; set; } = 50.0;
        public int ConsecutiveFailures { get; set; }
        public long BackoffUntilTicks { get; set; }

        public int ConsecutiveTcpRejections { get; set; }
        public long TcpRejectedUntilTicks { get; set; }
        public int ConsecutiveTcpTimeouts { get; set; }
        public int ConsecutiveTcpEstablishmentFailures { get; set; }
        public int TcpEstablishmentBanCount { get; set; }
        public long TcpDisabledUntilTicks { get; set; }
        public bool IsTcpPermanentlyDisabled { get; set; }

        public long AdaptiveIdleTimeoutMs { get; set; }
        public long AdaptiveKeepAliveIntervalMs { get; set; }
        public int TcpReuseSuccessStreak { get; set; }

        public EndpointHealthEntry(IPEndPoint ep, long baseIdleMs, long baseKaMs)
        {
            Stats = new UpstreamEndpointStats(ep);
            AdaptiveIdleTimeoutMs = baseIdleMs;
            AdaptiveKeepAliveIntervalMs = baseKaMs;
        }
    }

    /// <summary>
    /// Single-release RAII permit decrementing per-endpoint in-flight upstream concurrency on disposal.
    /// </summary>
    internal sealed class UpstreamRequestPermit : IDisposable
    {
        private readonly EndpointHealthEntry _entry;
        private int _disposed;

        internal UpstreamRequestPermit(EndpointHealthEntry entry)
        {
            _entry = entry;
        }

        /// <summary>Releases the reserved per-endpoint concurrency slot exactly once.</summary>
        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                lock (_entry.StateLock)
                {
                    if (_entry.InFlightTotal > 0)
                    {
                        _entry.InFlightTotal--;
                    }
                }
            }
        }
    }

    private sealed class ClientActivityScope : IDisposable
    {
        private readonly UpstreamServerHealthManager _owner;
        private readonly string _domain;
        private int _disposed;

        public ClientActivityScope(UpstreamServerHealthManager owner, string domain)
        {
            _owner = owner;
            _domain = domain;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _owner.ExitClientActivityScope(_domain);
            }
        }
    }

    /// <summary>Logs exponential backoff activation for a failing upstream endpoint.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Upstream {EndPoint} backed off after {Failures} consecutive failures (BackoffMs={BackoffMs}ms): {Reason}")]
    private partial void Log_EndpointBackedOff(IPEndPoint endPoint, int failures, long backoffMs, string reason);

    /// <summary>Logs isolated background refresh/scrape failure without penalizing client server backoff.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "{Priority} query to {EndPoint} failed (client health backoff isolated): {Reason}")]
    private partial void Log_EndpointBackgroundFailureIsolated(IPEndPoint endPoint, string priority, string reason);

    /// <summary>Logs temporary TCP ban activation after consecutive short-lived TCP establishment failures.</summary>
    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Upstream server {EndPoint} failed to establish a long-term TCP connection ({Failures} consecutive failures, Cycle={Cycle}/{MaxCycles}); disabling TCP for {BanMinutes:0.#}m.")]
    private partial void Log_TcpEstablishmentTemporarilyDisabled(IPEndPoint endPoint, int failures, double banMinutes, int cycle, int maxCycles);

    /// <summary>Logs permanent TCP ban after exhausting TCP establishment ban cycles.</summary>
    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Upstream server {EndPoint} permanently disabled for TCP after repeated long-term connection establishment failures ({Failures} failures in Cycle={Cycle}); TCP opens will no longer be attempted.")]
    private partial void Log_TcpEstablishmentPermanentlyDisabled(IPEndPoint endPoint, int failures, int cycle);

    /// <summary>Logs marking an upstream endpoint as TCP-rejected after consecutive handshake refusals.</summary>
    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Upstream {EndPoint} consistently rejected TCP connections ({Count}x); marking TCP-rejected for {CooldownMs}ms.")]
    private partial void Log_MarkedTcpRejected(IPEndPoint endPoint, int count, long cooldownMs);

    /// <summary>Logs adaptive shrinking of TCP idle timeout and keep-alive cadence after premature drops or timeouts.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Shrunk adaptive TCP keepalive for {EndPoint}: IdleTimeout={IdleMs}ms, KeepAlive={KeepAliveMs}ms (Trigger={Trigger}, SocketAgeMs={SocketAgeMs}ms).")]
    private partial void Log_ShrunkAdaptiveTcpKeepAlive(IPEndPoint endPoint, long idleMs, long keepAliveMs, string trigger, long socketAgeMs);

    /// <summary>Logs gradual relaxation of adaptive TCP keepalive timings after sustained healthy reuse.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Relaxed adaptive TCP idle timeout for {EndPoint} to {IdleMs}ms after sustained connection reuse.")]
    private partial void Log_AdaptiveTcpRecovered(IPEndPoint endPoint, long idleMs);
}
