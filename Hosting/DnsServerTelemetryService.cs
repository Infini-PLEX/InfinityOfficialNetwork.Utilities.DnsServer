#nullable enable

using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Hosting;

/// <summary>
/// Periodic internal telemetry hosted service emitting cache occupancy, active upstream TCP worker metrics,
/// and per-worker idle/keep-alive diagnostics inside an explicit <c>Internal</c> log scope.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Gives operators periodic visibility into DNS cache saturation, upstream TCP connection reuse,
/// negotiated keep-alive timers, and endpoint penalty backoffs without mixing telemetry into client request scopes.
/// </para>
/// <para>
/// <b>Contract:</b> Emits periodic aggregate telemetry when <see cref="DnsLoggingOptions.TelemetryIntervalSeconds"/>
/// is positive and <see cref="DnsLoggingOptions.Verbose"/> (or <see cref="LogLevel.Debug"/>) is active,
/// and unconditionally emits per-upstream-server health tickers (<see cref="Models.UpstreamEndpointStats"/>) every 60 seconds
/// at <see cref="LogLevel.Information"/>.
/// </para>
/// </remarks>
internal sealed partial class DnsServerTelemetryService : BackgroundService
{
    private readonly IDnsTcpConnectionPool _pool;
    private readonly IDnsRecordCache _cache;
    private readonly IDnsRecursiveResolver _resolver;
    private readonly DnsServerOptions _options;
    private readonly ILogger<DnsServerTelemetryService> _logger;

    /// <summary>
    /// Initializes a new <see cref="DnsServerTelemetryService"/> bound to cache, TCP pool, resolver, options, and logger dependencies.
    /// </summary>
    /// <param name="pool">Upstream persistent TCP connection pool supplying active worker snapshots.</param>
    /// <param name="cache">DNS record and delegation cache supplying occupancy counters.</param>
    /// <param name="resolver">Recursive resolver reporting currently backed-off upstream endpoints and per-server health tickers.</param>
    /// <param name="options">Configured server options controlling telemetry cadence and verbosity.</param>
    /// <param name="logger">Structured logger for emitting periodic telemetry diagnostics.</param>
    /// <exception cref="ArgumentNullException">Thrown when any required dependency is <see langword="null"/>.</exception>
    public DnsServerTelemetryService(
        IDnsTcpConnectionPool pool,
        IDnsRecordCache cache,
        IDnsRecursiveResolver resolver,
        IOptions<DnsServerOptions> options,
        ILogger<DnsServerTelemetryService> logger)
    {
        _pool = pool ?? throw new ArgumentNullException(nameof(pool));
        _cache = cache ?? throw new ArgumentNullException(nameof(cache));
        _resolver = resolver ?? throw new ArgumentNullException(nameof(resolver));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>
    /// Runs the periodic telemetry and unconditional 60-second upstream server stats timer loop under an explicit <c>Internal</c> scope until host shutdown.
    /// </summary>
    /// <param name="stoppingToken">Cancellation token signaled when the generic host begins shutdown.</param>
    /// <returns>A task representing the background telemetry loop lifetime.</returns>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Tag every telemetry log entry with an explicit Internal scope so it is unambiguously distinguished from client request logs.
        using IDisposable? scope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", nameof(DnsServerTelemetryService)),
            ("Component", nameof(DnsServerTelemetryService))));

        int telIntervalSeconds = _options.Logging.TelemetryIntervalSeconds;
        int tickSeconds = telIntervalSeconds > 0 ? Math.Min(telIntervalSeconds, 60) : 60;
        long telIntervalMs = telIntervalSeconds > 0 ? telIntervalSeconds * 1000L : long.MaxValue;
        const long UpstreamStatsIntervalMs = 60_000L;

        Log_TelemetryServiceActive(telIntervalSeconds, _options.Logging.Verbose);

        long lastTelemetryTicks = Environment.TickCount64;
        long lastUpstreamStatsTicks = Environment.TickCount64;

        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(tickSeconds));
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                try
                {
                    long nowTicks = Environment.TickCount64;

                    if (telIntervalSeconds > 0 &&
                        (nowTicks - lastTelemetryTicks) >= telIntervalMs &&
                        (_options.Logging.Verbose || _logger.IsEnabled(LogLevel.Debug)))
                    {
                        lastTelemetryTicks = nowTicks;

                        DnsRecordCacheStats stats = _cache.GetStats();
                        IReadOnlyList<ConnectionSnapshot> workers = _pool.GetSnapshots();
                        int backoffCount = _resolver.GetActiveBackoffCount();

                        Log_ServerTelemetrySnapshot(
                            _options.Resolution.Mode,
                            workers.Count,
                            stats.RecordEntries,
                            stats.NxDomainEntries,
                            stats.DelegationEntries,
                            backoffCount);

                        if (_logger.IsEnabled(LogLevel.Debug))
                        {
                            foreach (ConnectionSnapshot w in workers)
                            {
                                Log_WorkerSnapshot(
                                    w.RemoteEndPoint,
                                    w.IsUsable,
                                    w.ServerRequestedClose,
                                    (long)Math.Round(w.IdleElapsed.TotalMilliseconds),
                                    (long)Math.Round(w.IdleTimeout.TotalMilliseconds),
                                    w.TimeoutSource,
                                    w.QueriesCompleted,
                                    w.InFlightCount);
                            }
                        }
                    }
                    else if (telIntervalSeconds > 0 && (nowTicks - lastTelemetryTicks) >= telIntervalMs)
                    {
                        lastTelemetryTicks = nowTicks;
                    }

                    if ((nowTicks - lastUpstreamStatsTicks) >= UpstreamStatsIntervalMs)
                    {
                        lastUpstreamStatsTicks = nowTicks;

                        IReadOnlyList<Models.UpstreamEndpointStats> endpointStats = _resolver.GetUpstreamEndpointStatsSnapshot();
                        if (endpointStats.Count > 0)
                        {
                            string summary = string.Join(
                                "; ",
                                endpointStats.OrderBy(ep => ep.TotalRequests)
                                             .Take(50)
                                             .Select(ep => $"{ep.EndPoint}={ep.SuccessfulRequests}/{ep.TotalRequests} ({ep.SuccessRate:0.#}%) [fail={ep.FailedRequests}]"));
                            Log_UpstreamServersStatsSummary(endpointStats.Count, summary);
                        }
                        else
                        {
                            Log_UpstreamServersStatsEmpty();
                        }
                    }
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    Log_TelemetryTickUnexpectedError(ex, ex.Message);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal termination when the host signals shutdown.
            Log_TelemetryServiceStopping();
        }
    }

    /// <summary>Logs activation of the periodic telemetry background service.</summary>
    /// <param name="intervalSeconds">Configured telemetry cadence in seconds.</param>
    /// <param name="verbose">Whether verbose debug output is enabled.</param>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Telemetry service active (IntervalSeconds={IntervalSeconds}, Verbose={Verbose}).")]
    private partial void Log_TelemetryServiceActive(int intervalSeconds, bool verbose);

    /// <summary>Logs combined per-upstream-server request health metrics in one single line every minute.</summary>
    /// <param name="serverCount">Number of upstream endpoints reported.</param>
    /// <param name="summary">Formatted semicolon-delimited success/total/rate/failure counters for each endpoint.</param>
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Upstream Stats ({ServerCount} servers): {Summary}")]
    private partial void Log_UpstreamServersStatsSummary(int serverCount, string summary);

    /// <summary>Logs that no upstream queries have been recorded yet during the 1-minute upstream stats interval.</summary>
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Upstream Stats (0 servers): No upstream server requests recorded yet.")]
    private partial void Log_UpstreamServersStatsEmpty();

    /// <summary>Logs aggregate server cache, worker pool, and endpoint backoff metrics.</summary>
    /// <param name="mode">Active DNS resolution mode.</param>
    /// <param name="activeWorkers">Count of pooled upstream TCP workers.</param>
    /// <param name="records">Positive/NODATA cache entry count.</param>
    /// <param name="nxDomains">NXDOMAIN cache entry count.</param>
    /// <param name="delegations">Delegation cache entry count.</param>
    /// <param name="backoffs">Count of actively backed-off endpoints.</param>
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Server Telemetry: Mode={Mode}, ActiveUpstreamWorkers={ActiveWorkers}, CachedRecords={Records}, CachedNxDomains={NxDomains}, CachedDelegations={Delegations}, ActiveEndpointBackoffs={Backoffs}")]
    private partial void Log_ServerTelemetrySnapshot(
        DnsResolutionMode mode,
        int activeWorkers,
        int records,
        int nxDomains,
        int delegations,
        int backoffs);

    /// <summary>Logs detailed idle/keep-alive and in-flight state for a single pooled upstream worker.</summary>
    /// <param name="endpoint">Remote upstream IP endpoint.</param>
    /// <param name="usable">Whether the worker is accepting requests.</param>
    /// <param name="serverClose">Whether the remote peer requested close.</param>
    /// <param name="idleElapsedMs">Elapsed idle duration in milliseconds.</param>
    /// <param name="idleTimeoutMs">Active idle timeout ceiling in milliseconds.</param>
    /// <param name="source">Origin of the current idle timeout setting.</param>
    /// <param name="queriesCompleted">Total queries completed over this worker.</param>
    /// <param name="inFlight">Currently outstanding pipelined queries.</param>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Worker Snapshot: Endpoint={Endpoint}, Usable={Usable}, ServerClose={ServerClose}, IdleElapsedMs={IdleElapsedMs}, IdleTimeoutMs={IdleTimeoutMs}, Source={Source}, QueriesCompleted={QueriesCompleted}, InFlight={InFlight}")]
    private partial void Log_WorkerSnapshot(
        System.Net.IPEndPoint endpoint,
        bool usable,
        bool serverClose,
        long idleElapsedMs,
        long idleTimeoutMs,
        string source,
        long queriesCompleted,
        int inFlight);

    /// <summary>Logs shutdown termination of the telemetry service loop.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Telemetry background service stopping.")]
    private partial void Log_TelemetryServiceStopping();

    /// <summary>Logs an unexpected exception during a periodic telemetry timer tick.</summary>
    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Unexpected error in telemetry service tick: {Message}")]
    private partial void Log_TelemetryTickUnexpectedError(Exception ex, string message);
}
