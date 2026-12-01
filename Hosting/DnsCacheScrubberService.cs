#nullable enable

using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Hosting;

/// <summary>
/// Periodic internal hosted service responsible for scrubbing expired DNS cache and DNSSEC zone-trust entries,
/// proactively refreshing expiring records on the Priority Domain List ahead of TTL expiration, and emitting
/// unconditional 1-minute cache summary statistics under an explicit <c>Internal</c> log scope.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Prevents stale cache buildup over long uptimes, keeps popular domain records permanently warm
/// in cache before TTL expiration (<see cref="DnsServerOptions.PriorityRefreshLeadTimeSeconds"/>), and gives operators
/// consistent 1-minute visibility into active domains, cache occupancy, and priority list growth.
/// </para>
/// <para>
/// <b>Contract:</b> All sweeps use atomic compare-and-remove operations so concurrent requests never race with eviction.
/// Priority refreshes execute under a nested <c>Internal</c> scope (<c>DnsCacheScrubber.PriorityRefresh</c>) and never
/// inflate client domain request tickers.
/// </para>
/// </remarks>
internal sealed class DnsCacheScrubberService : BackgroundService
{
    private const int MaxConcurrentPriorityRefreshes = 4;

    private readonly IDnsRecordCache _cache;
    private readonly IDnssecValidator _dnssecValidator;
    private readonly IDnsRecursiveResolver _resolver;
    private readonly DnsServerOptions _options;
    private readonly ILogger<DnsCacheScrubberService> _logger;

    /// <summary>
    /// Initializes a new <see cref="DnsCacheScrubberService"/> bound to cache, validator, resolver, options, and logger services.
    /// </summary>
    /// <param name="cache">Thread-safe record cache supplying scrub, priority target, and statistics APIs.</param>
    /// <param name="dnssecValidator">DNSSEC validator whose expired zone trust states are swept alongside the record cache.</param>
    /// <param name="resolver">Resolver executing non-ticker background priority refreshes over TCP-only upstream transport.</param>
    /// <param name="options">Configured server options governing scrubber cadence, lead time, and stats interval.</param>
    /// <param name="logger">Structured logger for emitting scrubber and 1-minute cache statistics logs.</param>
    public DnsCacheScrubberService(
        IDnsRecordCache cache,
        IDnssecValidator dnssecValidator,
        IDnsRecursiveResolver resolver,
        IOptions<DnsServerOptions> options,
        ILogger<DnsCacheScrubberService> logger)
    {
        _cache = cache ?? throw new ArgumentNullException(nameof(cache));
        _dnssecValidator = dnssecValidator ?? throw new ArgumentNullException(nameof(dnssecValidator));
        _resolver = resolver ?? throw new ArgumentNullException(nameof(resolver));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>
    /// Runs the periodic scrubber loop until host shutdown, evicting expired entries, refreshing priority domains
    /// approaching expiration, and logging cache statistics every <see cref="DnsServerOptions.CacheStatsIntervalSeconds"/>.
    /// </summary>
    /// <param name="stoppingToken">Cancellation token signaled when the generic host shuts down.</param>
    /// <returns>A task representing the background scrubber service lifetime.</returns>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using IDisposable? scope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", nameof(DnsCacheScrubberService)),
            ("Component", nameof(DnsCacheScrubberService))));

        _logger.LogDebug(
            "Cache scrubber service active (ScrubInterval={ScrubSeconds}s, PriorityLeadTime={LeadSeconds}s, StatsInterval={StatsSeconds}s).",
            _options.CacheScrubberIntervalSeconds,
            _options.PriorityRefreshLeadTimeSeconds,
            _options.CacheStatsIntervalSeconds);

        long lastStatsTicks = Environment.TickCount64;
        long statsIntervalMs = Math.Max(1, _options.CacheStatsIntervalSeconds) * 1000L;
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(Math.Max(1, _options.CacheScrubberIntervalSeconds)));

        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                // Phase 1: Atomically evict expired records, NXDOMAINs, delegations, and DNSSEC zone trust entries.
                int evictedCacheEntries = _cache.ScrubExpiredEntries();
                int evictedZoneStates = _dnssecValidator.ScrubExpiredZoneTrustStates();
                if (evictedCacheEntries > 0 || evictedZoneStates > 0)
                {
                    _logger.LogDebug(
                        "Cache scrubber swept {EvictedCache} expired cache entries and {EvictedZoneStates} expired DNSSEC zone states.",
                        evictedCacheEntries, evictedZoneStates);
                }

                // Phase 2: Proactively refresh any priority-listed domains expiring within the configured lead window.
                await RefreshExpiringPriorityDomainsAsync(stoppingToken);

                // Phase 3: Emit unconditional cache summary statistics every CacheStatsIntervalSeconds (default 60s / 1 minute).
                long nowTicks = Environment.TickCount64;
                if (nowTicks - lastStatsTicks >= statsIntervalMs)
                {
                    lastStatsTicks = nowTicks;
                    EmitCacheStats();
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            _logger.LogDebug("Cache scrubber background service stopping.");
        }
    }

    /// <summary>
    /// Fetches eligible priority domain refresh targets and refreshes them with bounded concurrency under isolated internal scopes.
    /// </summary>
    /// <param name="stoppingToken">Host shutdown cancellation token.</param>
    /// <returns>A task completing when the current batch of priority refreshes settles.</returns>
    private async Task RefreshExpiringPriorityDomainsAsync(CancellationToken stoppingToken)
    {
        IReadOnlyList<PriorityDomainRefreshTarget> targets =
            _cache.GetPriorityRefreshTargets(_options.PriorityRefreshLeadTimeSeconds);

        if (targets.Count == 0)
        {
            return;
        }

        _logger.LogDebug("Priority cache scrubber found {TargetCount} expiring priority targets to refresh.", targets.Count);

        using var concurrencyGate = new SemaphoreSlim(MaxConcurrentPriorityRefreshes, MaxConcurrentPriorityRefreshes);
        var refreshTasks = new List<Task>(targets.Count);

        // Suppress ExecutionContext flow cleanly before spawning per-target refresh tasks.
        using (ExecutionContext.SuppressFlow())
        {
            foreach (PriorityDomainRefreshTarget target in targets)
            {
                refreshTasks.Add(Task.Run(
                    () => RefreshSingleTargetAsync(target, concurrencyGate, stoppingToken),
                    CancellationToken.None));
            }
        }

        await Task.WhenAll(refreshTasks);
    }

    /// <summary>
    /// Executes an individual priority-domain record refresh under a dedicated nested <c>Internal</c> log scope
    /// and updates refresh cooldown bookkeeping so short-TTL entries do not spin continuously.
    /// </summary>
    /// <param name="target">Priority target descriptor to refresh.</param>
    /// <param name="gate">Concurrency limiter bounding simultaneous upstream refreshes.</param>
    /// <param name="stoppingToken">Host shutdown cancellation token.</param>
    /// <returns>A task representing completion of this target refresh.</returns>
    private async Task RefreshSingleTargetAsync(
        PriorityDomainRefreshTarget target,
        SemaphoreSlim gate,
        CancellationToken stoppingToken)
    {
        using IDisposable? refreshScope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", "DnsCacheScrubber.PriorityRefresh"),
            ("PriorityDomain", target.Domain),
            ("PriorityQType", DnsTypes.FormatRecordType(target.QType))));

        bool acquired = false;
        try
        {
            await gate.WaitAsync(stoppingToken);
            acquired = true;

            _cache.MarkPriorityRefreshAttempt(target, Environment.TickCount64);
            _logger.LogDebug(
                "Refreshing expiring priority record ({Domain}, {QType}, RemainingMs={RemainingMs}ms).",
                target.Domain, DnsTypes.FormatRecordType(target.QType), target.RemainingMs);

            await _resolver.RefreshCachedRecordAsync(
                target.Domain,
                target.QType,
                target.QClass,
                target.DnssecOk,
                stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            _logger.LogDebug("Priority refresh canceled due to host shutdown.");
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex,
                "Priority pre-expiry refresh failed for ({Domain}, {QType}): {Message}",
                target.Domain, DnsTypes.FormatRecordType(target.QType), ex.Message);
        }
        finally
        {
            if (acquired)
            {
                gate.Release();
            }
        }
    }

    /// <summary>
    /// Samples live cache occupancy and priority tracking counters and emits an unconditional
    /// <see cref="LogLevel.Information"/> summary entry plus optional debug priority-domain details.
    /// </summary>
    private void EmitCacheStats()
    {
        DnsRecordCacheStats stats = _cache.GetStats();

        _logger.LogInformation(
            "Cache Stats: CachedDomains={CachedDomains}, CacheEntries={CacheEntries} " +
            "(Records={Records}, NxDomains={NxDomains}, Delegations={Delegations}), " +
            "PriorityDomains={PriorityDomains}, TrackedDomainRequests={TrackedDomainRequests}",
            stats.ActiveCachedDomains,
            stats.ActiveCacheEntries,
            stats.RecordEntries,
            stats.NxDomainEntries,
            stats.DelegationEntries,
            stats.PriorityDomainCount,
            stats.TotalTrackedDomainRequests);

        if (_logger.IsEnabled(LogLevel.Debug) && stats.PriorityDomainCount > 0)
        {
            IReadOnlyList<string> priorityDomains = _cache.GetPriorityDomainsSnapshot();
            _logger.LogDebug("Priority Domain List ({Count}): {PriorityDomains}",
                priorityDomains.Count,
                string.Join(", ", priorityDomains));
        }
    }
}
