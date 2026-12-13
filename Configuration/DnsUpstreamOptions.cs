#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Configuration options governing upstream DNS transport selection (UDP-first with parallel TCP fallback),
/// socket timeouts, aggressive failure retries, exponential health backoff, TCP rejection cooldowns,
/// and adaptive TCP keep-alive intervals under <c>DnsServer:Upstream</c>.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Centralizes all upstream query transport, retry, health, and persistent connection liveness settings
/// in cohesive nested groups replacing legacy <c>UpstreamTcp</c> and hedging options.
/// </para>
/// <para>
/// <b>Contract:</b> Validated at startup by <see cref="DnsServerOptionsValidator"/> before any upstream sockets open.
/// </para>
/// </remarks>
internal sealed class DnsUpstreamOptions
{
    /// <summary>
    /// Enables upstream UDP transport before falling back to persistent TCP.
    /// When <see langword="true"/>, queries upstreams over UDP first and triggers parallel pooled TCP fallback after
    /// <see cref="UdpFallbackDelay"/> (or immediately on <c>TC=1</c>/UDP failure). Late UDP responses are used
    /// immediately while leaving any started TCP connection opening in the pool.
    /// </summary>
    public bool EnableUdp { get; set; } = true;

    /// <summary>Delay before launching a parallel pooled TCP fallback attempt when an upstream UDP query is still pending.</summary>
    public TimeSpan UdpFallbackDelay { get; set; } = TimeSpan.FromMilliseconds(500);

    /// <summary>Maximum TCP connect timeout per upstream socket open attempt.</summary>
    public TimeSpan ConnectTimeout { get; set; } = TimeSpan.FromMilliseconds(1500);

    /// <summary>Maximum timeout allocated per individual upstream DNS exchange (UDP or TCP).</summary>
    public TimeSpan QueryTimeout { get; set; } = TimeSpan.FromMilliseconds(2500);

    /// <summary>Aggressive retry, exponential failure backoff, and TCP rejection throttling policies.</summary>
    public DnsUpstreamRetryOptions Retry { get; set; } = new();

    /// <summary>Per-upstream request-level throttling, even minute pacing, concurrency reservations, and live-client preemption policies.</summary>
    public DnsUpstreamThrottleOptions Throttle { get; set; } = new();

    /// <summary>Adaptive TCP idle retention, RFC 8490 DSO probing, and dummy DNS keep-alive query policies.</summary>
    public DnsUpstreamKeepAliveOptions KeepAlive { get; set; } = new();
}

/// <summary>
/// Nested request-level upstream throttling, spread-over-minute pacing, adaptive overload attenuation,
/// and live-client priority preemption policies under <c>DnsServer:Upstream:Throttle</c>.
/// </summary>
internal sealed class DnsUpstreamThrottleOptions
{
    /// <summary>
    /// Optional global hard ceiling of total outgoing network requests per upstream endpoint per minute
    /// across all traffic (<c>0</c> disables global hard ceiling; live client queries retain priority).
    /// </summary>
    public int MaxRequestsPerUpstreamPerMinute { get; set; } = 0;

    /// <summary>
    /// Maximum total individual background network requests (domain scrapes + priority refreshes + sub-queries)
    /// sent per upstream endpoint per minute (<c>0</c> disables unified background RPM throttling).
    /// </summary>
    public int MaxBackgroundRequestsPerUpstreamPerMinute { get; set; } = 360;

    /// <summary>
    /// Maximum simultaneous in-flight network requests permitted per upstream endpoint across UDP and TCP
    /// (<c>0</c> disables per-endpoint in-flight cap).
    /// </summary>
    public int MaxConcurrentRequestsPerUpstream { get; set; } = 16;

    /// <summary>
    /// Number of per-upstream in-flight request slots strictly reserved for live client queries so background
    /// scrapes and refreshes never saturate an endpoint ahead of client traffic.
    /// </summary>
    public int LiveClientReservedConcurrency { get; set; } = 4;

    /// <summary>
    /// Enforces smooth leaky-bucket spacing (<c>60000ms / effectiveRpm</c>) for background requests across the full minute
    /// rather than allowing full-minute bursts at window boundaries.
    /// </summary>
    public bool SpreadBackgroundRequestsOverMinute { get; set; } = true;

    /// <summary>
    /// Enables automatic adaptive attenuation of background request rates when an upstream endpoint experiences
    /// timeouts, <c>SERVFAIL</c>/<c>REFUSED</c>, high latency, or TCP connection faults.
    /// </summary>
    public bool AdaptiveThrottleEnabled { get; set; } = true;

    /// <summary>Minimum adaptive background rate multiplier (<c>0.05..1.0</c>, default <c>0.25</c>).</summary>
    public double AdaptiveThrottleMinMultiplier { get; set; } = 0.25;

    /// <summary>Multiplicative decay factor applied to an endpoint's background throttle multiplier on failure (<c>0.2..0.95</c>).</summary>
    public double AdaptiveThrottleDecayFactor { get; set; } = 0.75;

    /// <summary>Linear step added back toward <c>1.0</c> on each healthy upstream response (<c>0.01..0.5</c>).</summary>
    public double AdaptiveThrottleRecoveryStep { get; set; } = 0.05;

    /// <summary>RTT threshold in milliseconds above which background rate recovery pauses due to upstream latency degradation.</summary>
    public int AdaptiveHighLatencyThresholdMs { get; set; } = 1000;

    /// <summary>Quiet grace window after live client query completion during which background work yields cleanly.</summary>
    public TimeSpan ClientTrafficQuietWindow { get; set; } = TimeSpan.FromMilliseconds(500);

    /// <summary>Enqueues live client TCP requests strictly ahead of queued background scrape/refresh items inside pooled TCP workers.</summary>
    public bool PrioritizeLiveRequestsInTcpPool { get; set; } = true;
}

/// <summary>
/// Nested retry and endpoint health backoff configuration under <c>DnsServer:Upstream:Retry</c>.
/// </summary>
internal sealed class DnsUpstreamRetryOptions
{
    /// <summary>Maximum number of retry rounds executed after the initial multi-server race fails within budget.</summary>
    public int MaxRetries { get; set; } = 3;

    /// <summary>Initial inter-round retry delay before re-racing candidate upstream endpoints (grows exponentially per round).</summary>
    public TimeSpan RetryBaseDelay { get; set; } = TimeSpan.FromMilliseconds(75);

    /// <summary>Maximum inter-round delay cap applied during exponential retry backoff.</summary>
    public TimeSpan RetryMaxDelay { get; set; } = TimeSpan.FromMilliseconds(800);

    /// <summary>Base duration an upstream endpoint enters exponential backoff after its first failure.</summary>
    public TimeSpan BaseBackoffDuration { get; set; } = TimeSpan.FromSeconds(15);

    /// <summary>Maximum exponential backoff duration cap applied to repeatedly failing endpoints.</summary>
    public TimeSpan MaxBackoffDuration { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>Consecutive TCP connection rejections before marking an endpoint as TCP-rejected during cooldown.</summary>
    public int TcpRejectionThreshold { get; set; } = 2;

    /// <summary>Cooldown duration during which TCP-rejected endpoints avoid redundant proactive TCP opens.</summary>
    public TimeSpan TcpRejectionCooldown { get; set; } = TimeSpan.FromMinutes(3);

    /// <summary>Consecutive failures to establish or sustain a working TCP connection before banning TCP for an upstream endpoint.</summary>
    public int TcpEstablishmentFailureThreshold { get; set; } = 3;

    /// <summary>Duration during which an endpoint that repeatedly failed TCP establishment is banned from TCP socket opens (TimeSpan.Zero escalates immediately).</summary>
    public TimeSpan TcpEstablishmentBanDuration { get; set; } = TimeSpan.FromHours(2);

    /// <summary>Number of TCP establishment failure ban cycles before permanently disabling TCP for an upstream endpoint (0 disables permanent escalation).</summary>
    public int TcpEstablishmentPermanentDisableCycles { get; set; } = 2;
}

/// <summary>
/// Nested persistent upstream TCP idle retention, adaptive keep-alive shrinking, and probing policies under <c>DnsServer:Upstream:KeepAlive</c>.
/// </summary>
internal sealed class DnsUpstreamKeepAliveOptions
{
    /// <summary>Baseline maximum duration an upstream TCP connection remains idle before pool eviction.</summary>
    public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromMinutes(2);

    /// <summary>Minimum adaptive TCP idle timeout floor enforced when an upstream server prematurely drops or times out connections.</summary>
    public TimeSpan MinAdaptiveIdleTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>Baseline target interval between RFC 8490 DSO KeepAlive probes while an upstream TCP connection is idle.</summary>
    public TimeSpan Interval { get; set; } = TimeSpan.FromSeconds(25);

    /// <summary>Minimum adaptive keep-alive probe interval floor when backing off for impatient peers.</summary>
    public TimeSpan MinAdaptiveInterval { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>Multiplicative shrink factor (<c>0.2..0.95</c>) applied to idle/keep-alive durations upon premature TCP drops or consecutive TCP timeouts.</summary>
    public double AdaptiveShrinkFactor { get; set; } = 0.6;

    /// <summary>Enables RFC 8490 DNS Stateful Operations (DSO) KeepAlive probes on idle upstream TCP connections.</summary>
    public bool EnableDsoProbe { get; set; } = true;

    /// <summary>Duration for which a remote peer known not to support RFC 8490 DSO skips repeat DSO probes (default <c>30m</c>).</summary>
    public TimeSpan DsoUnsupportedCacheTtl { get; set; } = TimeSpan.FromMinutes(30);

    /// <summary>
    /// Enables sending a lightweight standard DNS-over-TCP dummy query (<c>RD=0</c>) on idle cached upstream TCP connections
    /// when RFC 8490 DSO is disabled or unsupported by the remote server, resetting upstream idle timers.
    /// </summary>
    public bool EnableDummyQuery { get; set; } = true;

    /// <summary>Baseline frequency at which idle cached upstream TCP connections send dummy keep-alive DNS queries.</summary>
    public TimeSpan DummyQueryInterval { get; set; } = TimeSpan.FromSeconds(20);

    /// <summary>Target domain name queried by dummy keep-alive probes (default root <c>"."</c>).</summary>
    public string DummyQueryName { get; set; } = ".";

    /// <summary>DNS RR type mnemonic queried by dummy keep-alive probes (default <c>"NS"</c>).</summary>
    public string DummyQueryType { get; set; } = "NS";
}
