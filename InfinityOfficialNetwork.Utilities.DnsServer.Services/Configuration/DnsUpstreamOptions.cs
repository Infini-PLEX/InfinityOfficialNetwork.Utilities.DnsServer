#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Configuration options governing upstream DNS transport selection (strict UDP-first with TCP on truncation or failure),
/// socket timeouts, retries, throttling, statistical rate modeling, and basic TCP keep-alive under <c>DnsServer:Upstream</c>.
/// </summary>
internal sealed class DnsUpstreamOptions
{
    /// <summary>
    /// Enables upstream UDP transport before falling back to persistent TCP.
    /// When <see langword="true"/>, queries use UDP first and fall back to pooled TCP only on <c>TC=1</c> truncation,
    /// allowed UDP failure, or live retry TCP escalation.
    /// </summary>
    public bool EnableUdp { get; set; } = true;

    /// <summary>Maximum TCP connect timeout per upstream socket open attempt.</summary>
    public TimeSpan TcpConnectTimeout { get; set; } = TimeSpan.FromMilliseconds(1500);

    /// <summary>Maximum timeout allocated per individual upstream DNS exchange (UDP or TCP).</summary>
    public TimeSpan QueryTimeout { get; set; } = TimeSpan.FromMilliseconds(2500);

    /// <summary>Retry, exponential failure backoff, TCP rejection, and establishment ban policies.</summary>
    public DnsUpstreamRetryOptions Retry { get; set; } = new();

    /// <summary>Per-upstream request throttling, minute pacing, adaptive/statistical rate modeling, and live-client preemption.</summary>
    public DnsUpstreamThrottleOptions Throttle { get; set; } = new();

    /// <summary>Persistent upstream TCP idle retention, OS TCP keep-alive, and RFC 8490 DSO probing policies.</summary>
    public DnsUpstreamKeepAliveOptions KeepAlive { get; set; } = new();
}

/// <summary>
/// Nested request-level upstream throttling and statistical goodput rate-modeling options under <c>DnsServer:Upstream:Throttle</c>.
/// </summary>
internal sealed class DnsUpstreamThrottleOptions
{
    /// <summary>Optional global ceiling of total outgoing requests per upstream endpoint per minute (<c>0</c> = uncapped).</summary>
    public int MaxGlobalRpm { get; set; } = 0;

    /// <summary>Maximum background network requests (scrapes + refreshes + sub-queries) per upstream endpoint per minute (<c>0</c> = uncapped).</summary>
    public int MaxBackgroundRpm { get; set; } = 360;

    /// <summary>Maximum simultaneous in-flight network requests permitted per upstream endpoint across UDP and TCP (<c>0</c> = uncapped).</summary>
    public int MaxConcurrentRequests { get; set; } = 16;

    /// <summary>Per-upstream in-flight slots strictly reserved for live client queries ahead of background traffic.</summary>
    public int ReservedLiveConcurrency { get; set; } = 4;

    /// <summary>Enforces smooth leaky-bucket spacing (<c>60000ms / effectiveRpm</c>) for background requests across each minute.</summary>
    public bool SpreadOverMinute { get; set; } = true;

    /// <summary>Enables automatic attenuation of background rates when an upstream endpoint degrades or rejects traffic.</summary>
    public bool AdaptiveEnabled { get; set; } = true;

    /// <summary>Minimum adaptive background rate multiplier (<c>0.05..1.0</c>).</summary>
    public double AdaptiveMinMultiplier { get; set; } = 0.25;

    /// <summary>Multiplicative decay factor applied to an endpoint's background multiplier on failure (<c>0.2..0.95</c>).</summary>
    public double AdaptiveDecayFactor { get; set; } = 0.75;

    /// <summary>Linear step added back toward <c>1.0</c> on each healthy upstream response (<c>0.005..0.5</c>).</summary>
    public double AdaptiveRecoveryStep { get; set; } = 0.05;

    /// <summary>RTT threshold in milliseconds above which background rate recovery attenuates due to latency degradation.</summary>
    public int HighLatencyThresholdMs { get; set; } = 1000;

    /// <summary>Quiet grace window after live client query completion during which background work yields cleanly.</summary>
    public TimeSpan ClientQuietWindow { get; set; } = TimeSpan.FromMilliseconds(500);

    /// <summary>Enqueues live client TCP requests strictly ahead of queued background items inside pooled TCP workers.</summary>
    public bool PrioritizeLiveInTcpPool { get; set; } = true;

    /// <summary>Enables per-upstream statistical goodput optimization across rate regimes and latency inflation tracking.</summary>
    public bool StatisticalRateModelingEnabled { get; set; } = true;

    /// <summary>Observation epoch duration for per-upstream statistical goodput evaluation (default <c>10s</c>).</summary>
    public TimeSpan StatisticalEpochDuration { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>Minimum completed samples required before scoring an epoch (default <c>5</c>).</summary>
    public int StatisticalMinSamplesPerEpoch { get; set; } = 5;

    /// <summary>Minimum adaptive background RPM floor permitted during severe upstream congestion (default <c>6</c> RPM).</summary>
    public int StatisticalMinAdaptiveRpm { get; set; } = 6;

    /// <summary>Exponent weighting success probability inside statistical utility (<c>Goodput * SuccessProb^exponent</c>).</summary>
    public double StatisticalFailurePenaltyExponent { get; set; } = 1.5;
}

/// <summary>
/// Nested retry, endpoint health backoff, and TCP ban policies under <c>DnsServer:Upstream:Retry</c>.
/// </summary>
internal sealed class DnsUpstreamRetryOptions
{
    /// <summary>Maximum number of retry rounds executed after the initial upstream attempt fails.</summary>
    public int MaxRetries { get; set; } = 3;

    /// <summary>Initial inter-round retry delay before re-attempting candidate upstream endpoints.</summary>
    public TimeSpan BaseDelay { get; set; } = TimeSpan.FromMilliseconds(75);

    /// <summary>Maximum inter-round delay cap applied during exponential retry backoff.</summary>
    public TimeSpan MaxDelay { get; set; } = TimeSpan.FromMilliseconds(800);

    /// <summary>Base duration an upstream endpoint enters exponential backoff after its first live failure.</summary>
    public TimeSpan BackoffBaseDuration { get; set; } = TimeSpan.FromSeconds(15);

    /// <summary>Maximum exponential backoff duration cap applied to repeatedly failing endpoints.</summary>
    public TimeSpan BackoffMaxDuration { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>Consecutive TCP connection rejections before marking an endpoint as TCP-rejected during cooldown.</summary>
    public int TcpRejectionThreshold { get; set; } = 2;

    /// <summary>Cooldown duration during which TCP-rejected endpoints avoid redundant proactive TCP opens.</summary>
    public TimeSpan TcpRejectionCooldown { get; set; } = TimeSpan.FromMinutes(3);

    /// <summary>Consecutive failures to establish or sustain a working TCP connection before banning TCP for an endpoint.</summary>
    public int TcpEstablishmentFailureThreshold { get; set; } = 3;

    /// <summary>Duration during which a failing endpoint is banned from TCP socket opens (<see cref="TimeSpan.Zero"/> escalates immediately).</summary>
    public TimeSpan TcpEstablishmentBanDuration { get; set; } = TimeSpan.FromHours(2);

    /// <summary>Number of TCP establishment ban cycles before permanently disabling TCP (<c>0</c> disables permanent escalation).</summary>
    public int TcpEstablishmentPermanentDisableCycles { get; set; } = 2;
}

/// <summary>
/// Nested persistent upstream TCP idle retention, OS-level TCP keep-alive, and RFC 8490 DSO probing options
/// under <c>DnsServer:Upstream:KeepAlive</c>.
/// </summary>
internal sealed class DnsUpstreamKeepAliveOptions
{
    /// <summary>Baseline maximum duration an upstream TCP connection remains idle before pool eviction.</summary>
    public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromMinutes(2);

    /// <summary>Minimum adaptive TCP idle timeout floor when an upstream server prematurely drops or times out connections.</summary>
    public TimeSpan MinAdaptiveIdleTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>Baseline interval between RFC 8490 DSO KeepAlive probes while multiple real queries are active.</summary>
    public TimeSpan ProbeInterval { get; set; } = TimeSpan.FromSeconds(25);

    /// <summary>Minimum adaptive keep-alive probe interval floor.</summary>
    public TimeSpan MinAdaptiveProbeInterval { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>Multiplicative shrink factor (<c>0.2..0.95</c>) applied upon premature TCP drops or consecutive timeouts.</summary>
    public double AdaptiveShrinkFactor { get; set; } = 0.6;

    /// <summary>Enables basic OS-level TCP socket keep-alive probes (<c>SO_KEEPALIVE</c>) on persistent upstream connections.</summary>
    public bool EnableSocketKeepAlive { get; set; } = true;

    /// <summary>Idle time before the OS sends its first TCP keep-alive probe (default <c>15s</c>).</summary>
    public TimeSpan SocketKeepAliveTime { get; set; } = TimeSpan.FromSeconds(15);

    /// <summary>Interval between subsequent OS TCP keep-alive probes (default <c>5s</c>).</summary>
    public TimeSpan SocketKeepAliveInterval { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>Maximum unacknowledged OS TCP keep-alive probes before dropping the connection (default <c>3</c>).</summary>
    public int SocketKeepAliveRetryCount { get; set; } = 3;

    /// <summary>Enables RFC 8490 DSO KeepAlive probing strictly when more than 1 real query is simultaneously outstanding.</summary>
    public bool EnableDsoProbe { get; set; } = true;

    /// <summary>Duration for which a remote peer known not to support RFC 8490 DSO skips repeat DSO probes (default <c>30m</c>).</summary>
    public TimeSpan DsoUnsupportedCacheTtl { get; set; } = TimeSpan.FromMinutes(30);
}
