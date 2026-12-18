#nullable enable

using System.Net;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

internal sealed partial class UpstreamServerHealthManager
{
    /// <summary>
    /// Returns the modeled optimal background requests-per-minute capacity and predicted request success probability
    /// (<c>0.0..1.0</c>) for <paramref name="endPoint"/>.
    /// </summary>
    /// <param name="endPoint">Target upstream server endpoint.</param>
    /// <returns>Tuple containing modeled <c>OptimalRpm</c> and <c>PredictedSuccessRate</c>.</returns>
    public (double OptimalRpm, double PredictedSuccessRate) GetStatisticalRateMetrics(IPEndPoint endPoint)
    {
        DnsUpstreamThrottleOptions throttle = _options.Upstream.Throttle;
        double fallbackMax = throttle.MaxBackgroundRpm > 0
            ? throttle.MaxBackgroundRpm
            : 600.0;

        if (!_endpoints.TryGetValue(endPoint, out EndpointHealthEntry? entry))
        {
            return (fallbackMax, 1.0);
        }

        long now = Environment.TickCount64;
        lock (entry.StateLock)
        {
            return entry.RateModel.GetMetrics(throttle.MaxBackgroundRpm, throttle, now);
        }
    }

    /// <summary>
    /// Estimates the remaining delay in milliseconds before <paramref name="endPoint"/> can immediately issue
    /// another network request at <paramref name="priority"/> without waiting on per-endpoint concurrency,
    /// sliding-window RPM, or leaky-bucket minute spreading gates.
    /// </summary>
    /// <param name="endPoint">Target upstream server endpoint.</param>
    /// <param name="priority">Execution priority tier of the pending request.</param>
    /// <param name="nowTicks">Current monotonic millisecond clock (<see cref="Environment.TickCount64"/>).</param>
    /// <returns><c>0</c> when immediately ready; otherwise positive estimated wait duration in milliseconds.</returns>
    public long GetEstimatedBackgroundWaitMs(IPEndPoint endPoint, UpstreamRequestPriority priority, long nowTicks)
    {
        if (!_endpoints.TryGetValue(endPoint, out EndpointHealthEntry? entry))
        {
            return 0L;
        }

        lock (entry.StateLock)
        {
            return GetEstimatedBackgroundWaitMsLocked(entry, priority, nowTicks, out _, out _);
        }
    }

    /// <summary>
    /// Advances the global background dispatch sequence cursor on <paramref name="endPoint"/> so concurrent
    /// workers spread domains across sibling servers instead of piling onto index zero.
    /// </summary>
    /// <param name="endPoint">Selected upstream server endpoint.</param>
    public void MarkBackgroundCandidateSelected(IPEndPoint endPoint)
    {
        EndpointHealthEntry entry = GetOrCreateEntry(endPoint);
        Volatile.Write(ref entry.LastBackgroundSelectedSeq, Interlocked.Increment(ref _backgroundDispatchSeq));
    }

    /// <summary>
    /// Records a valid upstream query completion, updating cumulative success stats, EWMA latency,
    /// per-endpoint statistical goodput modeling, live failure backoff reset, and adaptive throttle multiplier recovery.
    /// </summary>
    /// <param name="endPoint">Responding upstream endpoint.</param>
    /// <param name="rttMs">Observed round-trip latency in milliseconds.</param>
    /// <param name="priority">Execution priority tier of the completed request.</param>
    public void RecordEndpointSuccess(
        IPEndPoint endPoint,
        double rttMs,
        UpstreamRequestPriority priority = UpstreamRequestPriority.LiveClient)
    {
        EndpointHealthEntry entry = GetOrCreateEntry(endPoint);
        entry.Stats.IncrementSuccess();

        DnsUpstreamThrottleOptions throttle = _options.Upstream.Throttle;
        int highLatMs = throttle.HighLatencyThresholdMs;
        bool isHighLatency = highLatMs > 0 && rttMs > highLatMs;
        long now = Environment.TickCount64;

        lock (entry.StateLock)
        {
            if (priority == UpstreamRequestPriority.LiveClient)
            {
                entry.EwmaRttMs = (entry.EwmaRttMs * 0.7) + (Math.Clamp(rttMs, 1.0, 5000.0) * 0.3);
                entry.ConsecutiveFailures = 0;
                entry.BackoffUntilTicks = 0;
            }
            else if (entry.Stats.TotalRequests <= 16)
            {
                // Seed initial RTT estimate gently for servers only seen on background scrapes without overwriting live EWMA later.
                entry.EwmaRttMs = (entry.EwmaRttMs * 0.85) + (Math.Clamp(rttMs, 1.0, 5000.0) * 0.15);
            }

            entry.RateModel.RecordSuccess(
                rttMs,
                isHighLatency,
                throttle.MaxBackgroundRpm,
                throttle,
                now);

            if (throttle.AdaptiveEnabled)
            {
                double minMult = Math.Clamp(throttle.AdaptiveMinMultiplier, 0.05, 1.0);
                double decay = Math.Clamp(throttle.AdaptiveDecayFactor, 0.2, 0.95);
                double recover = Math.Clamp(throttle.AdaptiveRecoveryStep, 0.005, 0.5);

                if (isHighLatency)
                {
                    entry.BackgroundThrottleMultiplier = Math.Max(minMult, entry.BackgroundThrottleMultiplier * decay);
                }
                else
                {
                    entry.BackgroundThrottleMultiplier = Math.Min(1.0, entry.BackgroundThrottleMultiplier + recover);
                }
            }
        }
    }

    /// <summary>
    /// Records an upstream query or response-validation failure (<c>SERVFAIL</c>, <c>REFUSED</c>, timeout, drop, etc.),
    /// feeding the per-endpoint statistical goodput model, decaying adaptive background rates, and advancing
    /// exponential health backoff for live queries while isolating background traffic from poisoning live selection.
    /// </summary>
    /// <param name="endPoint">Failing upstream endpoint.</param>
    /// <param name="reason">Concise failure summary.</param>
    /// <param name="priority">Execution priority tier of the failed request.</param>
    /// <param name="isOverload"><see langword="true"/> if failure signals timeout, drop, or overload/rate-limit rejection.</param>
    public void RecordEndpointFailure(
        IPEndPoint endPoint,
        string reason,
        UpstreamRequestPriority priority,
        bool isOverload = true)
    {
        EndpointHealthEntry entry = GetOrCreateEntry(endPoint);
        entry.Stats.IncrementFailure();

        DnsUpstreamThrottleOptions throttle = _options.Upstream.Throttle;
        long now = Environment.TickCount64;

        if (priority != UpstreamRequestPriority.LiveClient)
        {
            lock (entry.StateLock)
            {
                entry.RateModel.RecordFailure(
                    isOverload,
                    throttle.MaxBackgroundRpm,
                    throttle,
                    now);

                if (throttle.AdaptiveEnabled)
                {
                    double minMult = Math.Clamp(throttle.AdaptiveMinMultiplier, 0.05, 1.0);
                    double decay = Math.Clamp(throttle.AdaptiveDecayFactor, 0.2, 0.95);
                    entry.BackgroundThrottleMultiplier = Math.Max(minMult, entry.BackgroundThrottleMultiplier * decay);
                }
            }

            Log_EndpointBackgroundFailureIsolated(endPoint, priority.ToString(), reason);
            return;
        }

        long baseMs = Math.Max(100L, ToClampedMilliseconds(_options.Upstream.Retry.BackoffBaseDuration));
        long maxMs = Math.Max(baseMs, ToClampedMilliseconds(_options.Upstream.Retry.BackoffMaxDuration));

        int failures;
        long appliedBackoffMs;
        lock (entry.StateLock)
        {
            entry.RateModel.RecordFailure(
                isOverload,
                throttle.MaxBackgroundRpm,
                throttle,
                now);

            if (throttle.AdaptiveEnabled)
            {
                double minMult = Math.Clamp(throttle.AdaptiveMinMultiplier, 0.05, 1.0);
                double decay = Math.Clamp(throttle.AdaptiveDecayFactor, 0.2, 0.95);
                entry.BackgroundThrottleMultiplier = Math.Max(minMult, entry.BackgroundThrottleMultiplier * decay);
            }

            entry.ConsecutiveFailures++;
            failures = entry.ConsecutiveFailures;

            int shift = Math.Min(failures - 1, 20);
            double scaled = baseMs * Math.Pow(2.0, shift);
            long deterministicMs = scaled >= maxMs ? maxMs : (long)scaled;
            int maxJitterMs = (int)Math.Clamp(deterministicMs * 15L / 100L, 1L, 30_000L);
            long jitterMs = Random.Shared.Next(0, maxJitterMs + 1);
            appliedBackoffMs = Math.Min(maxMs, deterministicMs + jitterMs);

            entry.BackoffUntilTicks = AddTickDurationClamped(now, appliedBackoffMs);
            entry.EwmaRttMs = Math.Min(5000.0, (entry.EwmaRttMs * 0.7) + (1500.0 * 0.3));
        }

        Log_EndpointBackedOff(endPoint, failures, appliedBackoffMs, reason);
    }

    /// <summary>
    /// Convenience overload forwarding to <see cref="RecordEndpointFailure(IPEndPoint, string, UpstreamRequestPriority, bool)"/>.
    /// </summary>
    /// <param name="endPoint">Failing upstream endpoint.</param>
    /// <param name="reason">Concise failure summary.</param>
    /// <param name="isScrapeRequest">Whether the failure occurred during background scraping.</param>
    public void RecordEndpointFailure(IPEndPoint endPoint, string reason, bool isScrapeRequest = false) =>
        RecordEndpointFailure(
            endPoint,
            reason,
            isScrapeRequest ? UpstreamRequestPriority.BackgroundScrape : UpstreamRequestPriority.LiveClient);

    /// <summary>
    /// Ranks candidate upstream endpoints for the next dispatch round:
    /// <list type="bullet">
    /// <item><description><b>Live client traffic:</b> prefers healthy non-backed-off endpoints ordered by EWMA RTT and tie-breaker jitter.</description></item>
    /// <item><description><b>Background refresh/scrape traffic:</b> spreads domains and queries evenly across all healthy ready peers weighted by per-server statistical goodput capacity, immediate readiness (<c>WaitMs == 0</c>), and least-recently-dispatched sequence.</description></item>
    /// </list>
    /// </summary>
    /// <param name="candidates">Candidate upstream endpoints.</param>
    /// <param name="preferUdp">Whether UDP is enabled as primary transport (reduces TCP-rejection penalty slightly when UDP can handle traffic).</param>
    /// <param name="priority">Execution priority tier driving ranking policy.</param>
    /// <param name="advanceDispatchSeq">Whether to advance the background dispatch sequence counter on the top candidate (<see langword="true"/> when immediately dispatching).</param>
    /// <returns>Sorted candidate list ensuring all candidates remain reachable for aggressive fallback.</returns>
    public List<IPEndPoint> RankCandidates(
        IReadOnlyList<IPEndPoint> candidates,
        bool preferUdp,
        UpstreamRequestPriority priority = UpstreamRequestPriority.LiveClient,
        bool advanceDispatchSeq = true)
    {
        if (candidates.Count <= 1)
        {
            var single = new List<IPEndPoint>(candidates);
            if (advanceDispatchSeq && priority != UpstreamRequestPriority.LiveClient && single.Count == 1)
            {
                MarkBackgroundCandidateSelected(single[0]);
            }
            return single;
        }

        long now = Environment.TickCount64;
        if (priority == UpstreamRequestPriority.LiveClient)
        {
            return candidates
                .OrderBy(ep => IsBackedOff(ep, now) ? 1 : 0)
                .ThenBy(ep => IsTcpDisabled(ep, now) ? 1 : 0)
                .ThenBy(ep => (!preferUdp && IsTcpRejected(ep, now)) ? 1 : 0)
                .ThenBy(ep =>
                {
                    (_, double predictedSuccess) = GetStatisticalRateMetrics(ep);
                    double overloadPenalty = predictedSuccess < 0.35 ? 100.0 : 0.0;
                    return GetEstimatedRttScore(ep)
                           + Random.Shared.Next(0, 16)
                           + (IsTcpRejected(ep, now) || IsTcpDisabled(ep, now) ? 250.0 : 0.0)
                           + overloadPenalty;
                })
                .ToList();
        }

        DnsUpstreamThrottleOptions throttle = _options.Upstream.Throttle;
        int baseBgRpm = throttle.MaxBackgroundRpm;
        int baseScrapeRpm = _options.Cache.Scraping.MaxRequestsPerUpstreamPerMinute;
        var scored = new List<BackgroundCandidateScore>(candidates.Count);

        for (int i = 0; i < candidates.Count; i++)
        {
            IPEndPoint ep = candidates[i];
            if (!_endpoints.TryGetValue(ep, out EndpointHealthEntry? entry))
            {
                double defaultCap = Math.Max(1.0, baseBgRpm > 0 ? baseBgRpm : 600.0);
                scored.Add(new BackgroundCandidateScore(
                    ep,
                    HealthTier: 0,
                    WaitTier: 0,
                    WaitMs: 0L,
                    NormalizedLoad: 0.0 / defaultCap,
                    LastSelectedSeq: 0L,
                    EwmaRttMs: 50.0));
                continue;
            }

            lock (entry.StateLock)
            {
                bool backedOff = now < entry.BackoffUntilTicks;
                bool tcpUnavailable = entry.IsTcpPermanentlyDisabled ||
                                      now < entry.TcpDisabledUntilTicks ||
                                      (!preferUdp && now < entry.TcpRejectedUntilTicks);
                long waitMs = GetEstimatedBackgroundWaitMsLocked(entry, priority, now, out _, out _);
                (double optimalRpm, double predictedSuccess) = entry.RateModel.GetMetrics(baseBgRpm, throttle, now);

                int healthTier = backedOff
                    ? 3
                    : (tcpUnavailable ? 2 : (predictedSuccess < 0.65 ? 1 : 0));
                int waitTier = waitMs == 0L ? 0 : 1;

                int recentUsed = (priority == UpstreamRequestPriority.BackgroundScrape && baseScrapeRpm > 0)
                    ? Math.Max(entry.BackgroundTimestampsMs.Count, entry.ScrapeTimestampsMs.Count)
                    : entry.BackgroundTimestampsMs.Count;
                double effectiveCapacity = Math.Max(1.0, optimalRpm * Math.Max(0.10, predictedSuccess));
                double normalizedLoad = ((entry.InFlightTotal * 4.0) + recentUsed) / effectiveCapacity;
                long lastSeq = Volatile.Read(ref entry.LastBackgroundSelectedSeq);

                scored.Add(new BackgroundCandidateScore(
                    ep,
                    healthTier,
                    waitTier,
                    waitMs,
                    normalizedLoad,
                    lastSeq,
                    entry.EwmaRttMs));
            }
        }

        scored.Sort(static (a, b) =>
        {
            int cmp = a.HealthTier.CompareTo(b.HealthTier);
            if (cmp != 0) return cmp;
            cmp = a.WaitTier.CompareTo(b.WaitTier);
            if (cmp != 0) return cmp;
            cmp = a.WaitMs.CompareTo(b.WaitMs);
            if (cmp != 0) return cmp;
            cmp = a.NormalizedLoad.CompareTo(b.NormalizedLoad);
            if (cmp != 0) return cmp;
            cmp = a.LastSelectedSeq.CompareTo(b.LastSelectedSeq);
            if (cmp != 0) return cmp;
            return a.EwmaRttMs.CompareTo(b.EwmaRttMs);
        });

        var result = new List<IPEndPoint>(scored.Count);
        for (int i = 0; i < scored.Count; i++)
        {
            result.Add(scored[i].EndPoint);
        }

        if (advanceDispatchSeq && result.Count > 0)
        {
            MarkBackgroundCandidateSelected(result[0]);
        }

        return result;
    }

    /// <summary>
    /// Acquires a request-level send permit for a single outgoing upstream UDP packet or TCP exchange attempt
    /// against <paramref name="endPoint"/>, enforcing per-endpoint concurrency limits (with reserved live-client slots),
    /// global/background/scrape sliding-window RPM ceilings, even 60-second leaky-bucket spreading, adaptive overload
    /// attenuation, and short-lived client quiet-window yielding without blocking live traffic.
    /// </summary>
    /// <param name="endPoint">Target upstream server endpoint.</param>
    /// <param name="priority">Execution priority tier of the request.</param>
    /// <param name="cancellationToken">Cancellation token aborting wait cleanly without exceptions.</param>
    /// <returns>A disposable <see cref="UpstreamRequestPermit"/> releasing the in-flight slot on completion, or <see langword="null"/> if canceled.</returns>
    public async ValueTask<UpstreamRequestPermit?> AcquireUpstreamRequestPermitAsync(
        IPEndPoint endPoint,
        UpstreamRequestPriority priority,
        CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return null;
        }

        DnsUpstreamThrottleOptions throttle = _options.Upstream.Throttle;

        // Yield briefly to live client bursts before acquiring a background send permit (bounded so continuous traffic never starves TTL refreshes).
        if (priority != UpstreamRequestPriority.LiveClient && IsClientTrafficRecentlyActive())
        {
            long quietMs = ToClampedMilliseconds(throttle.ClientQuietWindow);
            long maxYieldMs = priority == UpstreamRequestPriority.BackgroundScrape
                ? Math.Clamp(Math.Max(500L, quietMs * 4L), 500L, 2_000L)
                : Math.Clamp(quietMs, 100L, 500L);
            long yieldDeadline = AddTickDurationClamped(Environment.TickCount64, maxYieldMs);

            while (!cancellationToken.IsCancellationRequested &&
                   IsClientTrafficRecentlyActive() &&
                   Environment.TickCount64 < yieldDeadline)
            {
                if (!await TryDelayAsync(TimeSpan.FromMilliseconds(50), cancellationToken))
                {
                    return null;
                }
            }
        }

        EndpointHealthEntry entry = GetOrCreateEntry(endPoint);
        int globalRpm = throttle.MaxGlobalRpm;
        bool spreadBg = throttle.SpreadOverMinute;

        while (!cancellationToken.IsCancellationRequested)
        {
            long now = Environment.TickCount64;
            long waitMs;

            lock (entry.StateLock)
            {
                waitMs = GetEstimatedBackgroundWaitMsLocked(entry, priority, now, out int effBgRpm, out int effScrapeRpm);

                // Atomically reserve concurrency + all active sliding-window slots only when every check passes.
                if (waitMs <= 0L)
                {
                    if (globalRpm > 0)
                    {
                        entry.AllTimestampsMs.Enqueue(now);
                    }

                    if (priority != UpstreamRequestPriority.LiveClient)
                    {
                        if (effBgRpm > 0)
                        {
                            entry.BackgroundTimestampsMs.Enqueue(now);
                            if (spreadBg)
                            {
                                entry.NextBackgroundAllowedTicks = now + (long)Math.Ceiling(60_000.0 / effBgRpm);
                            }
                        }

                        if (priority == UpstreamRequestPriority.BackgroundScrape && effScrapeRpm > 0)
                        {
                            entry.ScrapeTimestampsMs.Enqueue(now);
                            if (spreadBg)
                            {
                                entry.NextScrapeAllowedTicks = now + (long)Math.Ceiling(60_000.0 / effScrapeRpm);
                            }
                        }

                        Volatile.Write(ref entry.LastBackgroundSelectedSeq, Interlocked.Increment(ref _backgroundDispatchSeq));
                    }

                    entry.InFlightTotal++;
                    return new UpstreamRequestPermit(entry);
                }
            }

            long clampedDelayMs = Math.Clamp(waitMs, 15L, 60_000L);
            if (!await TryDelayAsync(TimeSpan.FromMilliseconds(clampedDelayMs), cancellationToken))
            {
                return null;
            }
        }

        return null;
    }

    private long GetEstimatedBackgroundWaitMsLocked(
        EndpointHealthEntry entry,
        UpstreamRequestPriority priority,
        long now,
        out int effBgRpm,
        out int effScrapeRpm)
    {
        DnsUpstreamThrottleOptions throttle = _options.Upstream.Throttle;
        int maxConc = throttle.MaxConcurrentRequests;
        int globalRpm = throttle.MaxGlobalRpm;
        int baseBgRpm = throttle.MaxBackgroundRpm;
        int baseScrapeRpm = _options.Cache.Scraping.MaxRequestsPerUpstreamPerMinute;
        bool spreadBg = throttle.SpreadOverMinute;
        bool adaptiveEnabled = throttle.AdaptiveEnabled;

        int reservedSlots = maxConc > 0
            ? Math.Min(maxConc - 1, Math.Max(0, throttle.ReservedLiveConcurrency))
            : 0;
        int allowedConc = maxConc > 0
            ? (priority == UpstreamRequestPriority.LiveClient ? maxConc : Math.Max(1, maxConc - reservedSlots))
            : int.MaxValue;

        while (entry.AllTimestampsMs.Count > 0 && now - entry.AllTimestampsMs.Peek() >= 60_000L)
        {
            entry.AllTimestampsMs.Dequeue();
        }
        while (entry.BackgroundTimestampsMs.Count > 0 && now - entry.BackgroundTimestampsMs.Peek() >= 60_000L)
        {
            entry.BackgroundTimestampsMs.Dequeue();
        }
        while (entry.ScrapeTimestampsMs.Count > 0 && now - entry.ScrapeTimestampsMs.Peek() >= 60_000L)
        {
            entry.ScrapeTimestampsMs.Dequeue();
        }

        long waitMs = 0L;
        if (maxConc > 0 && entry.InFlightTotal >= allowedConc)
        {
            waitMs = Math.Max(waitMs, 20L);
        }

        if (globalRpm > 0 && entry.AllTimestampsMs.Count >= globalRpm)
        {
            waitMs = Math.Max(waitMs, (entry.AllTimestampsMs.Peek() + 60_000L) - now + 10L);
        }

        effBgRpm = 0;
        effScrapeRpm = 0;

        if (priority != UpstreamRequestPriority.LiveClient)
        {
            double mult = adaptiveEnabled ? entry.BackgroundThrottleMultiplier : 1.0;
            double statisticalBgRpm = (adaptiveEnabled && throttle.StatisticalRateModelingEnabled)
                ? entry.RateModel.GetEffectiveOptimalRpm(baseBgRpm, throttle, now)
                : 0.0;

            if (baseBgRpm > 0)
            {
                int multBgRpm = Math.Max(1, (int)Math.Floor(baseBgRpm * mult));
                effBgRpm = statisticalBgRpm > 0.0
                    ? Math.Max(1, Math.Min(multBgRpm, (int)Math.Round(statisticalBgRpm)))
                    : multBgRpm;
            }
            else if (statisticalBgRpm > 0.0)
            {
                effBgRpm = Math.Max(1, (int)Math.Round(statisticalBgRpm));
            }

            if (effBgRpm > 0)
            {
                if (entry.BackgroundTimestampsMs.Count >= effBgRpm)
                {
                    waitMs = Math.Max(waitMs, (entry.BackgroundTimestampsMs.Peek() + 60_000L) - now + 10L);
                }

                if (spreadBg && now < entry.NextBackgroundAllowedTicks)
                {
                    waitMs = Math.Max(waitMs, entry.NextBackgroundAllowedTicks - now);
                }
            }

            if (priority == UpstreamRequestPriority.BackgroundScrape && baseScrapeRpm > 0)
            {
                double effectiveScale = mult;
                if (baseBgRpm > 0 && effBgRpm > 0)
                {
                    effectiveScale = Math.Min(effectiveScale, (double)effBgRpm / baseBgRpm);
                }
                else if (statisticalBgRpm > 0.0)
                {
                    effectiveScale = Math.Min(effectiveScale, statisticalBgRpm / 600.0);
                }

                effScrapeRpm = Math.Max(1, (int)Math.Floor(baseScrapeRpm * effectiveScale));
                if (effBgRpm > 0)
                {
                    effScrapeRpm = Math.Min(effScrapeRpm, effBgRpm);
                }

                if (entry.ScrapeTimestampsMs.Count >= effScrapeRpm)
                {
                    waitMs = Math.Max(waitMs, (entry.ScrapeTimestampsMs.Peek() + 60_000L) - now + 10L);
                }

                if (spreadBg && now < entry.NextScrapeAllowedTicks)
                {
                    waitMs = Math.Max(waitMs, entry.NextScrapeAllowedTicks - now);
                }
            }
        }

        return waitMs;
    }

    /// <summary>
    /// Enforces <c>DnsServer:Cache:Scraping:MaxRequestsPerUpstreamPerMinute</c> strictly on background domain scraping requests
    /// using a sliding 60-second window per upstream <see cref="IPEndPoint"/> without throwing on cancellation.
    /// </summary>
    /// <param name="endPoint">Target upstream endpoint.</param>
    /// <param name="cancellationToken">Cancellation token aborting wait cleanly.</param>
    /// <returns><see langword="true"/> if a scrape request permit was granted; <see langword="false"/> if canceled.</returns>
    public async Task<bool> WaitForScrapePermitAsync(IPEndPoint endPoint, CancellationToken cancellationToken)
    {
        using UpstreamRequestPermit? permit = await AcquireUpstreamRequestPermitAsync(
            endPoint,
            UpstreamRequestPriority.BackgroundScrape,
            cancellationToken);
        return permit is not null;
    }

    /// <summary>
    /// Adds a non-negative millisecond duration to <paramref name="nowTicks"/>, saturating at <see cref="long.MaxValue"/>.
    /// </summary>
    /// <param name="nowTicks">Current monotonic millisecond tick count.</param>
    /// <param name="durationMs">Duration in milliseconds.</param>
    /// <returns>Clamped deadline tick value.</returns>
    public static long AddTickDurationClamped(long nowTicks, long durationMs)
    {
        if (durationMs <= 0)
        {
            return nowTicks;
        }

        return durationMs > long.MaxValue - nowTicks
            ? long.MaxValue
            : nowTicks + durationMs;
    }

    /// <summary>
    /// Converts a <see cref="TimeSpan"/> to clamped 64-bit milliseconds without <see cref="double"/> overflow.
    /// </summary>
    /// <param name="duration">Duration to convert.</param>
    /// <returns>Clamped millisecond count (<c>0..long.MaxValue/2</c>).</returns>
    public static long ToClampedMilliseconds(TimeSpan duration)
    {
        if (duration <= TimeSpan.Zero)
        {
            return 0L;
        }

        double totalMs = duration.TotalMilliseconds;
        const double maxSafeMs = 4_611_686_018_427_387_903.0; // long.MaxValue / 2
        return totalMs >= maxSafeMs ? (long)maxSafeMs : (long)totalMs;
    }

    /// <summary>
    /// Waits for <paramref name="delay"/> without throwing <see cref="OperationCanceledException"/> when canceled,
    /// chunking delays above <see cref="int.MaxValue"/> milliseconds to avoid <see cref="Timer"/> limits.
    /// </summary>
    /// <param name="delay">Delay duration.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns><see langword="true"/> if the full delay elapsed; <see langword="false"/> if canceled early.</returns>
    public static async Task<bool> TryDelayAsync(TimeSpan delay, CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return false;
        }

        long remainingMs = ToClampedMilliseconds(delay);
        if (remainingMs <= 0L)
        {
            return true;
        }

        while (remainingMs > 0L)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return false;
            }

            long stepMs = Math.Min(remainingMs, int.MaxValue);
            remainingMs -= stepMs;

            var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var timer = new Timer(
                static state => ((TaskCompletionSource<bool>)state!).TrySetResult(true),
                tcs,
                TimeSpan.FromMilliseconds(stepMs),
                Timeout.InfiniteTimeSpan);
            using CancellationTokenRegistration reg = cancellationToken.Register(
                static state => ((TaskCompletionSource<bool>)state!).TrySetResult(false),
                tcs);

            if (!await tcs.Task)
            {
                return false;
            }
        }

        return true;
    }

    private EndpointHealthEntry GetOrCreateEntry(IPEndPoint endPoint)
    {
        EndpointHealthEntry entry = _endpoints.GetOrAdd(endPoint, ep => new EndpointHealthEntry(
            ep,
            Math.Max(1000L, (long)_options.Upstream.KeepAlive.IdleTimeout.TotalMilliseconds),
            Math.Max(1000L, (long)_options.Upstream.KeepAlive.ProbeInterval.TotalMilliseconds)));
        Volatile.Write(ref entry.LastActivityTicks, Environment.TickCount64);
        return entry;
    }
}
