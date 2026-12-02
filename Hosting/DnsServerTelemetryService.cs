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
/// <b>Contract:</b> Disabled automatically when <see cref="DnsLoggingOptions.TelemetryIntervalSeconds"/> is <c>0</c>.
/// Emits summary entries when <see cref="DnsLoggingOptions.Verbose"/> or <see cref="LogLevel.Debug"/> is active,
/// and writes detailed per-worker snapshots at <see cref="LogLevel.Debug"/> / <see cref="LogLevel.Trace"/>.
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
    /// <param name="pool">Upstream TCP-only connection pool supplying active worker snapshots.</param>
    /// <param name="cache">DNS record and delegation cache supplying occupancy counters.</param>
    /// <param name="resolver">Recursive resolver reporting currently backed-off upstream endpoints.</param>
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
    /// Runs the periodic telemetry timer loop under an explicit <c>Internal</c> scope until host shutdown.
    /// </summary>
    /// <param name="stoppingToken">Cancellation token signaled when the generic host begins shutdown.</param>
    /// <returns>A task representing the background telemetry loop lifetime.</returns>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Exit immediately when periodic telemetry is configured off.
        if (_options.Logging.TelemetryIntervalSeconds <= 0)
        {
            return;
        }

        // Tag every telemetry log entry with an explicit Internal scope so it is unambiguously distinguished from client request logs.
        using IDisposable? scope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", nameof(DnsServerTelemetryService)),
            ("Component", nameof(DnsServerTelemetryService))));

        Log_TelemetryServiceActive(_options.Logging.TelemetryIntervalSeconds, _options.Logging.Verbose);

        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(_options.Logging.TelemetryIntervalSeconds));
        try
        {
            // Sample and emit aggregate metrics + per-worker snapshots on each configured tick when verbosity/debug is active.
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                if (!_options.Logging.Verbose && !_logger.IsEnabled(LogLevel.Debug))
                {
                    continue;
                }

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
}
