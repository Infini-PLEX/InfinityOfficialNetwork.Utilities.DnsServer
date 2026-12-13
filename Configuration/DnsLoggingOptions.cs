#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Configuration options controlling per-request logging suppression, periodic telemetry emission cadence,
/// and release-mode verbose diagnostic verbosity.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Consolidates logging and operational telemetry switches under the nested
/// <c>DnsServer:Logging</c> configuration section.
/// </para>
/// <para>
/// <b>Contract:</b> Setting <see cref="EnableRequestLogging"/> to <see langword="false"/> suppresses all log records
/// carrying <c>ScopeType=Request</c> while keeping all <c>ScopeType=Internal</c> lifecycle, scrubber, cache-stats,
/// keep-alive, telemetry, and test sentinel logs enabled.
/// </para>
/// </remarks>
internal sealed class DnsLoggingOptions
{
    /// <summary>Enables emitting logs generated under client request scopes (<c>ScopeType=Request</c>); when <see langword="false"/>, only <c>Internal</c> logs are emitted.</summary>
    public bool EnableRequestLogging { get; set; } = true;

    /// <summary>Interval in seconds for periodic telemetry logging (<c>0</c> disables periodic telemetry ticks).</summary>
    public int TelemetryIntervalSeconds { get; set; } = 30;

    /// <summary>Interval in seconds for periodic upstream server request health statistics logging (<c>0</c> disables periodic upstream stats logs).</summary>
    public int UpstreamStatsIntervalSeconds { get; set; } = 60;

    /// <summary>Maximum number of upstream endpoints displayed in each periodic upstream health summary (default <c>50</c>).</summary>
    public int TopUpstreamServersLimit { get; set; } = 50;

    /// <summary>Bounded asynchronous log message queue capacity before drop-write backpressure activates (default <c>10000</c>).</summary>
    public int LogChannelCapacity { get; set; } = 10_000;

    /// <summary>Enables <c>Debug</c>-level logging and periodic telemetry output in Release builds.</summary>
    public bool Verbose { get; set; } = false;
}
