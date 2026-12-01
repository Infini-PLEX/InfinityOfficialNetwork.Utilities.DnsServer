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
/// <b>Contract:</b> Disabled automatically when <see cref="DnsServerOptions.TelemetryIntervalSeconds"/> is <c>0</c>.
/// Emits summary entries when <see cref="DnsServerOptions.Verbose"/> or <see cref="LogLevel.Debug"/> is active,
/// and writes detailed per-worker snapshots at <see cref="LogLevel.Debug"/> / <see cref="LogLevel.Trace"/>.
/// </para>
/// </remarks>
internal sealed class DnsServerTelemetryService : BackgroundService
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
        if (_options.TelemetryIntervalSeconds <= 0)
        {
            return;
        }

        // Tag every telemetry log entry with an explicit Internal scope so it is unambiguously distinguished from client request logs.
        using IDisposable? scope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", nameof(DnsServerTelemetryService)),
            ("Component", nameof(DnsServerTelemetryService))));

        _logger.LogDebug(
            "Telemetry service active (IntervalSeconds={IntervalSeconds}, Verbose={Verbose}).",
            _options.TelemetryIntervalSeconds,
            _options.Verbose);

        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(_options.TelemetryIntervalSeconds));
        try
        {
            // Sample and emit aggregate metrics + per-worker snapshots on each configured tick when verbosity/debug is active.
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                if (!_options.Verbose && !_logger.IsEnabled(LogLevel.Debug))
                {
                    continue;
                }

                DnsRecordCacheStats stats = _cache.GetStats();
                IReadOnlyList<ConnectionSnapshot> workers = _pool.GetSnapshots();
                int backoffCount = _resolver.GetActiveBackoffCount();

                _logger.LogInformation(
                    "Server Telemetry: Mode={Mode}, ActiveUpstreamWorkers={ActiveWorkers}, CachedRecords={Records}, " +
                    "CachedNxDomains={NxDomains}, CachedDelegations={Delegations}, ActiveEndpointBackoffs={Backoffs}",
                    _options.ResolutionMode,
                    workers.Count,
                    stats.RecordEntries,
                    stats.NxDomainEntries,
                    stats.DelegationEntries,
                    backoffCount);

                if (_logger.IsEnabled(LogLevel.Debug))
                {
                    foreach (ConnectionSnapshot w in workers)
                    {
                        _logger.LogDebug(
                            "Worker Snapshot: Endpoint={Endpoint}, Usable={Usable}, ServerClose={ServerClose}, " +
                            "IdleElapsedMs={IdleElapsedMs:0}, IdleTimeoutMs={IdleTimeoutMs:0}, Source={Source}, " +
                            "QueriesCompleted={QueriesCompleted}, InFlight={InFlight}",
                            w.RemoteEndPoint,
                            w.IsUsable,
                            w.ServerRequestedClose,
                            w.IdleElapsed.TotalMilliseconds,
                            w.IdleTimeout.TotalMilliseconds,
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
            _logger.LogDebug("Telemetry background service stopping.");
        }
    }
}
