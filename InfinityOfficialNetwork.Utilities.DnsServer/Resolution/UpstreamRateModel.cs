#nullable enable

using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

/// <summary>
/// Lightweight per-upstream statistical rate-regime and goodput optimizer tracking response probability,
/// queueing latency inflation against baseline RTT, and net goodput across logarithmically spaced RPM buckets
/// to converge each upstream server on the spread request rate that maximizes successful completions per minute.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Replaces blind static multipliers on congested or rate-limited nameservers with
/// multi-regime utility scoring (<c>Goodput * SuccessProb^gamma / QueueLatencyPenalty</c>), shock detection on
/// overload streaks, and UCB-style exploration back toward higher throughput when servers recover.
/// </para>
/// <para>
/// <b>Contract:</b> All methods execute in constant O(1) time without heap allocations after initialization and
/// must be invoked while holding the owning <see cref="UpstreamServerHealthManager.EndpointHealthEntry.StateLock"/>.
/// </para>
/// </remarks>
internal sealed class UpstreamRateModel
{
    private const int BucketCount = 8;
    private const double DefaultUnconstrainedCeilingRpm = 600.0;
    private const double MinimumBaselineRttMs = 10.0;
    private const double LatencyPenaltyFloorMs = 15.0;

    private readonly double[] _bucketSuccessProb = new double[BucketCount];
    private readonly double[] _bucketGoodputRpm = new double[BucketCount];
    private readonly double[] _bucketRttMs = new double[BucketCount];
    private readonly double[] _bucketWeight = new double[BucketCount];

    private long _epochStartTicks;
    private long _lastObservationTicks;
    private long _lastIdleRelaxTicks;
    private int _epochSuccesses;
    private int _epochOverloadFailures;
    private int _epochSoftFailures;
    private double _epochRttSumMs;
    private int _consecutiveOverloadFailures;

    private double _baselineRttMs = 50.0;
    private bool _hasBaselineRtt;
    private double _optimalTargetRpm;
    private double _predictedSuccessRate = 1.0;

    /// <summary>
    /// Initializes a new <see cref="UpstreamRateModel"/> with neutral prior regime estimates.
    /// </summary>
    public UpstreamRateModel()
    {
        for (int i = 0; i < BucketCount; i++)
        {
            _bucketSuccessProb[i] = 1.0;
            _bucketRttMs[i] = 50.0;
        }
    }

    /// <summary>
    /// Records one completed valid upstream response into the active statistical observation epoch,
    /// updating healthy minimum RTT baseline and triggering epoch scoring when the time/sample threshold is met.
    /// </summary>
    /// <param name="rttMs">Observed round-trip time in milliseconds.</param>
    /// <param name="isHighLatency">Whether the observed RTT exceeded the configured high-latency threshold.</param>
    /// <param name="configuredMaxRpm">Configured maximum background RPM ceiling (<c>0</c> if uncapped).</param>
    /// <param name="throttle">Active upstream throttle configuration.</param>
    /// <param name="nowTicks">Current monotonic millisecond clock (<see cref="Environment.TickCount64"/>).</param>
    public void RecordSuccess(
        double rttMs,
        bool isHighLatency,
        int configuredMaxRpm,
        DnsUpstreamThrottleOptions throttle,
        long nowTicks)
    {
        if (_epochStartTicks == 0)
        {
            _epochStartTicks = nowTicks;
        }

        double safeRtt = double.IsFinite(rttMs) ? Math.Clamp(rttMs, 1.0, 30_000.0) : 50.0;
        _epochSuccesses++;
        _epochRttSumMs += safeRtt;
        _consecutiveOverloadFailures = 0;

        if (!_hasBaselineRtt)
        {
            _baselineRttMs = Math.Max(MinimumBaselineRttMs, safeRtt);
            _hasBaselineRtt = true;
        }
        else if (!isHighLatency)
        {
            // Asymmetric tracking: follow genuine RTT drops faster while rising very slowly on mild jitter.
            _baselineRttMs = safeRtt < _baselineRttMs
                ? Math.Max(MinimumBaselineRttMs, (_baselineRttMs * 0.70) + (safeRtt * 0.30))
                : Math.Max(MinimumBaselineRttMs, (_baselineRttMs * 0.995) + (safeRtt * 0.005));
        }

        _lastObservationTicks = nowTicks;
        _lastIdleRelaxTicks = nowTicks;
        MaybeEvaluateEpoch(configuredMaxRpm, throttle, nowTicks, forceShock: false);
    }

    /// <summary>
    /// Records a failed upstream attempt into the active statistical epoch, differentiating overload/rate-limit signals
    /// (timeouts, connection resets/refusals, <c>SERVFAIL</c>, <c>REFUSED</c>) from soft protocol/referral mismatches.
    /// </summary>
    /// <param name="isOverload"><see langword="true"/> for timeout, transport, or <c>SERVFAIL</c>/<c>REFUSED</c> overload signals.</param>
    /// <param name="configuredMaxRpm">Configured maximum background RPM ceiling (<c>0</c> if uncapped).</param>
    /// <param name="throttle">Active upstream throttle configuration.</param>
    /// <param name="nowTicks">Current monotonic millisecond clock (<see cref="Environment.TickCount64"/>).</param>
    public void RecordFailure(
        bool isOverload,
        int configuredMaxRpm,
        DnsUpstreamThrottleOptions throttle,
        long nowTicks)
    {
        if (_epochStartTicks == 0)
        {
            _epochStartTicks = nowTicks;
        }

        if (isOverload)
        {
            _epochOverloadFailures++;
            _consecutiveOverloadFailures++;
        }
        else
        {
            _epochSoftFailures++;
        }

        _lastObservationTicks = nowTicks;
        _lastIdleRelaxTicks = nowTicks;

        bool shock = _consecutiveOverloadFailures >= 3;
        MaybeEvaluateEpoch(configuredMaxRpm, throttle, nowTicks, forceShock: shock);
    }

    /// <summary>
    /// Computes the effective statistically optimal background requests-per-minute target for this upstream endpoint,
    /// applying gradual idle relaxation when an endpoint has been quiet.
    /// Returns <c>0.0</c> when <paramref name="configuredBaseBgRpm"/> is <c>0</c> and no congestion constraint has been learned.
    /// </summary>
    /// <param name="configuredBaseBgRpm">Configured baseline background RPM limit (<c>0</c> if uncapped).</param>
    /// <param name="throttle">Active upstream throttle configuration.</param>
    /// <param name="nowTicks">Current monotonic millisecond clock (<see cref="Environment.TickCount64"/>).</param>
    /// <returns>Effective background RPM cap, or <c>0.0</c> when unconstrained.</returns>
    public double GetEffectiveOptimalRpm(
        int configuredBaseBgRpm,
        DnsUpstreamThrottleOptions throttle,
        long nowTicks)
    {
        if (!throttle.StatisticalRateModelingEnabled || !throttle.AdaptiveThrottleEnabled)
        {
            return configuredBaseBgRpm > 0 ? configuredBaseBgRpm : 0.0;
        }

        (double minRpm, double maxRpm) = ResolveBounds(configuredBaseBgRpm, throttle);
        if (_optimalTargetRpm <= 0.0)
        {
            _optimalTargetRpm = maxRpm;
        }
        else
        {
            _optimalTargetRpm = Math.Clamp(_optimalTargetRpm, minRpm, maxRpm);
        }

        ApplyIdleRelaxation(minRpm, maxRpm, nowTicks);

        if (configuredBaseBgRpm > 0)
        {
            return Math.Clamp(_optimalTargetRpm, minRpm, configuredBaseBgRpm);
        }

        return _optimalTargetRpm < (maxRpm * 0.99)
            ? Math.Max(minRpm, _optimalTargetRpm)
            : 0.0;
    }

    /// <summary>
    /// Returns the endpoint's current modeled optimal RPM capacity and predicted request success probability
    /// (<c>0.0..1.0</c>) for capacity-weighted background load spreading.
    /// </summary>
    /// <param name="configuredBaseBgRpm">Configured baseline background RPM limit (<c>0</c> if uncapped).</param>
    /// <param name="throttle">Active upstream throttle configuration.</param>
    /// <param name="nowTicks">Current monotonic millisecond clock (<see cref="Environment.TickCount64"/>).</param>
    /// <returns>Tuple of <c>OptimalRpm</c> and <c>PredictedSuccessRate</c>.</returns>
    public (double OptimalRpm, double PredictedSuccessRate) GetMetrics(
        int configuredBaseBgRpm,
        DnsUpstreamThrottleOptions throttle,
        long nowTicks)
    {
        (double minRpm, double maxRpm) = ResolveBounds(configuredBaseBgRpm, throttle);
        if (!throttle.StatisticalRateModelingEnabled)
        {
            return (maxRpm, 1.0);
        }

        if (_optimalTargetRpm <= 0.0)
        {
            _optimalTargetRpm = maxRpm;
        }

        ApplyIdleRelaxation(minRpm, maxRpm, nowTicks);
        return (Math.Clamp(_optimalTargetRpm, minRpm, maxRpm), Math.Clamp(_predictedSuccessRate, 0.0, 1.0));
    }

    private void ApplyIdleRelaxation(double minRpm, double maxRpm, long nowTicks)
    {
        if (_lastObservationTicks == 0 || _optimalTargetRpm >= maxRpm)
        {
            return;
        }

        long idleStepAnchor = Math.Max(_lastObservationTicks, _lastIdleRelaxTicks);
        long idleElapsedMs = nowTicks - idleStepAnchor;
        if (idleElapsedMs < 60_000L)
        {
            return;
        }

        long idleMinutes = Math.Min(30L, idleElapsedMs / 60_000L);
        double recoveryFactor = Math.Pow(1.05, idleMinutes);
        _optimalTargetRpm = Math.Clamp(_optimalTargetRpm * recoveryFactor, minRpm, maxRpm);
        _predictedSuccessRate = Math.Min(1.0, _predictedSuccessRate + (0.04 * idleMinutes));
        _lastIdleRelaxTicks = nowTicks;
    }

    private void MaybeEvaluateEpoch(
        int configuredMaxRpm,
        DnsUpstreamThrottleOptions throttle,
        long nowTicks,
        bool forceShock)
    {
        if (!throttle.StatisticalRateModelingEnabled)
        {
            return;
        }

        (double minRpm, double maxRpm) = ResolveBounds(configuredMaxRpm, throttle);
        if (_optimalTargetRpm <= 0.0)
        {
            _optimalTargetRpm = maxRpm;
        }
        else
        {
            _optimalTargetRpm = Math.Clamp(_optimalTargetRpm, minRpm, maxRpm);
        }

        int totalSamples = _epochSuccesses + _epochOverloadFailures + _epochSoftFailures;
        long epochMs = Math.Max(1000L, (long)throttle.StatisticalEpochDuration.TotalMilliseconds);
        int minSamples = Math.Max(1, throttle.StatisticalMinSamplesPerEpoch);
        long elapsedMs = Math.Max(1L, nowTicks - _epochStartTicks);

        bool normalReady = elapsedMs >= epochMs && totalSamples >= minSamples;
        bool staleLowVolumeReady = elapsedMs >= (epochMs * 3L) && totalSamples >= 2;
        bool shockReady = forceShock && totalSamples >= 3;
        if (!normalReady && !staleLowVolumeReady && !shockReady)
        {
            return;
        }

        double evalDurationMs = Math.Max(1000.0, elapsedMs);
        double rawSendRpm = (totalSamples * 60_000.0) / evalDurationMs;
        double weightedFails = _epochOverloadFailures + (0.35 * _epochSoftFailures);
        double effectiveTotal = Math.Max(1.0, _epochSuccesses + weightedFails);
        double epochSuccessProb = Math.Clamp(_epochSuccesses / effectiveTotal, 0.0, 1.0);
        double epochGoodputRpm = Math.Min(
            maxRpm,
            (_epochSuccesses * 60_000.0) / evalDurationMs);
        if (forceShock)
        {
            // Prevent tiny shock windows with 1 prior success from overstating sustainable goodput.
            epochGoodputRpm = Math.Min(epochGoodputRpm, _optimalTargetRpm * epochSuccessProb);
        }

        double epochRttMs = _epochSuccesses > 0
            ? (_epochRttSumMs / _epochSuccesses)
            : (_hasBaselineRtt ? Math.Min(5000.0, _baselineRttMs * 3.0) : 250.0);

        _predictedSuccessRate = epochSuccessProb < _predictedSuccessRate
            ? (_predictedSuccessRate * 0.45) + (epochSuccessProb * 0.55)
            : (_predictedSuccessRate * 0.70) + (epochSuccessProb * 0.30);

        // Gently forget old congestion regimes so previously throttled servers can re-expand once healthy.
        for (int i = 0; i < BucketCount; i++)
        {
            if (_bucketWeight[i] > 0.0)
            {
                _bucketWeight[i] *= 0.985;
            }
        }

        int bucketIdx = GetBucketIndex(rawSendRpm, minRpm, maxRpm);
        double alpha = _bucketWeight[bucketIdx] < 0.5 ? 1.0 : 0.35;
        _bucketSuccessProb[bucketIdx] = (_bucketSuccessProb[bucketIdx] * (1.0 - alpha)) + (epochSuccessProb * alpha);
        _bucketGoodputRpm[bucketIdx] = (_bucketGoodputRpm[bucketIdx] * (1.0 - alpha)) + (epochGoodputRpm * alpha);
        _bucketRttMs[bucketIdx] = (_bucketRttMs[bucketIdx] * (1.0 - alpha)) + (epochRttMs * alpha);
        _bucketWeight[bucketIdx] = Math.Min(25.0, _bucketWeight[bucketIdx] + Math.Min(3.0, totalSamples / (double)minSamples));

        double baseRtt = Math.Max(LatencyPenaltyFloorMs, _baselineRttMs);
        double queueRatio = Math.Max(1.0, epochRttMs / baseRtt);
        double gamma = Math.Clamp(throttle.StatisticalFailurePenaltyExponent, 0.5, 5.0);

        int bestBucket = -1;
        double bestUtility = -1.0;
        int bestHealthyLowerBucket = -1;
        double bestHealthyLowerUtility = -1.0;

        for (int i = 0; i < BucketCount; i++)
        {
            if (_bucketWeight[i] < 0.85)
            {
                continue;
            }

            double qi = Math.Max(1.0, _bucketRttMs[i] / baseRtt);
            double latencyPenalty = 1.0 + (0.35 * Math.Max(0.0, qi - 1.5));
            double utility = (_bucketGoodputRpm[i] * Math.Pow(Math.Max(0.01, _bucketSuccessProb[i]), gamma)) / latencyPenalty;

            if (utility > bestUtility)
            {
                bestUtility = utility;
                bestBucket = i;
            }

            if (i <= bucketIdx && _bucketSuccessProb[i] >= 0.88 && utility > bestHealthyLowerUtility)
            {
                bestHealthyLowerUtility = utility;
                bestHealthyLowerBucket = i;
            }
        }

        if (forceShock || epochSuccessProb < 0.85 || queueRatio >= 1.8)
        {
            if (forceShock)
            {
                _consecutiveOverloadFailures = 0;
            }

            double stepDownFactor = forceShock
                ? 0.60
                : (epochSuccessProb < 0.50 ? 0.65 : (epochSuccessProb < 0.85 ? 0.80 : 0.88));

            double candidateTarget = _optimalTargetRpm * stepDownFactor;
            if ((forceShock || epochSuccessProb < 0.80) && rawSendRpm > 0.0 && (rawSendRpm * stepDownFactor) < candidateTarget)
            {
                candidateTarget = Math.Max(minRpm, rawSendRpm * stepDownFactor);
            }

            if (bestHealthyLowerBucket >= 0)
            {
                double healthyBucketRpm = GetBucketCenterRpm(bestHealthyLowerBucket, minRpm, maxRpm);
                if (healthyBucketRpm < _optimalTargetRpm)
                {
                    candidateTarget = (candidateTarget * 0.55) + (healthyBucketRpm * 0.45);
                }
            }

            _optimalTargetRpm = Math.Clamp(candidateTarget, minRpm, maxRpm);
        }
        else if (epochSuccessProb >= 0.90 && queueRatio < 1.5)
        {
            double bestBucketRpm = bestBucket >= 0
                ? GetBucketCenterRpm(bestBucket, minRpm, maxRpm)
                : _optimalTargetRpm;

            bool nearCliffAbove = false;
            int probeBucket = GetBucketIndex(_optimalTargetRpm * 1.15, minRpm, maxRpm);
            if (probeBucket < BucketCount &&
                _bucketWeight[probeBucket] >= 2.0 &&
                _bucketSuccessProb[probeBucket] < 0.80)
            {
                nearCliffAbove = true;
            }

            if (rawSendRpm >= (_optimalTargetRpm * 0.55) || (bestBucket >= 0 && bestBucketRpm > _optimalTargetRpm && _bucketSuccessProb[bestBucket] >= 0.90))
            {
                double growthFactor = nearCliffAbove ? 1.04 : 1.15;
                double nextTarget = Math.Max(_optimalTargetRpm * growthFactor, rawSendRpm * growthFactor);
                if (nearCliffAbove && bestBucket >= 0)
                {
                    nextTarget = Math.Min(nextTarget, bestBucketRpm * 1.08);
                }

                _optimalTargetRpm = Math.Clamp(nextTarget, minRpm, maxRpm);
            }
        }
        else if (bestBucket >= 0)
        {
            double bestBucketRpm = GetBucketCenterRpm(bestBucket, minRpm, maxRpm);
            _optimalTargetRpm = Math.Clamp((_optimalTargetRpm * 0.70) + (bestBucketRpm * 0.30), minRpm, maxRpm);
        }

        _epochStartTicks = nowTicks;
        _epochSuccesses = 0;
        _epochOverloadFailures = 0;
        _epochSoftFailures = 0;
        _epochRttSumMs = 0.0;
    }

    private static (double MinRpm, double MaxRpm) ResolveBounds(int configuredMaxRpm, DnsUpstreamThrottleOptions throttle)
    {
        double maxRpm = configuredMaxRpm > 0 ? configuredMaxRpm : DefaultUnconstrainedCeilingRpm;
        double minRpm = Math.Min(maxRpm, Math.Max(1.0, throttle.StatisticalMinAdaptiveRpm));
        return (minRpm, maxRpm);
    }

    private static int GetBucketIndex(double rpm, double minRpm, double maxRpm)
    {
        if (maxRpm <= minRpm * 1.001)
        {
            return 0;
        }

        double logSpan = Math.Log(maxRpm / minRpm);
        double t = Math.Clamp(Math.Log(Math.Max(minRpm, rpm) / minRpm) / logSpan, 0.0, 1.0);
        return Math.Clamp((int)(t * (BucketCount - 0.001)), 0, BucketCount - 1);
    }

    private static double GetBucketCenterRpm(int bucketIndex, double minRpm, double maxRpm)
    {
        if (maxRpm <= minRpm * 1.001)
        {
            return maxRpm;
        }

        double fraction = (bucketIndex + 0.5) / BucketCount;
        return minRpm * Math.Exp(fraction * Math.Log(maxRpm / minRpm));
    }
}
