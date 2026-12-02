#nullable enable

using System.Collections.Concurrent;
using System.IO;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Hosting;

/// <summary>
/// Periodic internal hosted service responsible for scrubbing expired DNS cache and DNSSEC zone-trust entries,
/// asynchronously draining cache-queued non-recursive domain scrapes, proactively refreshing expiring records
/// on the Priority Domain List ahead of TTL expiration, and emitting unconditional 1-minute cache summary statistics
/// under explicit <c>Internal</c> log scopes.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Keeps client query latency minimal by offloading full-record-type domain scraping to background
/// scrubber workers, prevents stale cache buildup over long uptimes, keeps popular domain records permanently warm
/// in cache before TTL expiration (<see cref="DnsServerOptions.PriorityRefreshLeadTimeSeconds"/>), and gives operators
/// consistent 1-minute visibility into active domains, cache occupancy, and priority list growth.
/// </para>
/// <para>
/// <b>Contract:</b> All sweeps use atomic compare-and-remove operations so concurrent requests never race with eviction.
/// Priority refreshes execute under a nested <c>Internal</c> scope (<c>DnsCacheScrubber.PriorityRefresh</c>), domain
/// scrapes execute non-recursively under <c>DnsCacheScrubber.DomainScrape</c>, and neither inflates client domain
/// request tickers.
/// </para>
/// </remarks>
internal sealed partial class DnsCacheScrubberService : BackgroundService
{
    private const int MaxConcurrentPriorityRefreshes = 4;
    private const int MaxConcurrentDomainScrapes = 4;

    private readonly IDnsRecordCache _cache;
    private readonly IDnssecValidator _dnssecValidator;
    private readonly IDnsRecursiveResolver _resolver;
    private readonly DnsServerOptions _options;
    private readonly ILogger<DnsCacheScrubberService> _logger;
    private readonly ConcurrentDictionary<Task, byte> _activeScrapeTasks = new();

    /// <summary>
    /// Initializes a new <see cref="DnsCacheScrubberService"/> bound to cache, validator, resolver, options, and logger services.
    /// </summary>
    /// <param name="cache">Thread-safe record cache supplying scrub, scrape queue, priority target, and statistics APIs.</param>
    /// <param name="dnssecValidator">DNSSEC validator whose expired zone trust states are swept alongside the record cache.</param>
    /// <param name="resolver">Resolver executing non-ticker background priority refreshes and domain scrapes over TCP-only upstream transport.</param>
    /// <param name="options">Configured server options governing scrubber cadence, lead time, and stats interval.</param>
    /// <param name="logger">Structured logger for emitting scrubber, scrape, and 1-minute cache statistics logs.</param>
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
    /// Runs the background scrubber and scrape-drain loop until host shutdown: immediately draining cache-queued
    /// non-recursive domain scrapes as they arrive while preserving periodic expired-entry scrubbing, priority
    /// pre-expiry refreshes, and unconditional cache statistics reporting every <see cref="DnsServerOptions.CacheStatsIntervalSeconds"/>.
    /// </summary>
    /// <param name="stoppingToken">Cancellation token signaled when the generic host shuts down.</param>
    /// <returns>A task representing the background scrubber service lifetime.</returns>
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using IDisposable? scope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", nameof(DnsCacheScrubberService)),
            ("Component", nameof(DnsCacheScrubberService))));

        Log_ServiceActive(
            _options.CacheScrubberIntervalSeconds,
            _options.PriorityRefreshLeadTimeSeconds,
            _options.CacheStatsIntervalSeconds,
            _options.MaxRecordCacheEntries);

        long scrubIntervalMs = Math.Max(1, _options.CacheScrubberIntervalSeconds) * 1000L;
        long statsIntervalMs = Math.Max(1, _options.CacheStatsIntervalSeconds) * 1000L;
        long lastScrubTicks = Environment.TickCount64;
        long lastStatsTicks = lastScrubTicks;

        using var scrapeGate = new SemaphoreSlim(MaxConcurrentDomainScrapes, MaxConcurrentDomainScrapes);

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                // Phase 0: Immediately drain any queued background domain scrapes up to MaxConcurrentDomainScrapes.
                DrainScrapeQueue(scrapeGate, stoppingToken);

                // Phase 1 & 2: Run periodic cache/DNSSEC expiration sweeps and priority pre-expiry refreshes on schedule.
                long nowTicks = Environment.TickCount64;
                if (nowTicks - lastScrubTicks >= scrubIntervalMs)
                {
                    lastScrubTicks = nowTicks;

                    int evictedCacheEntries = _cache.ScrubExpiredEntries();
                    int evictedZoneStates = _dnssecValidator.ScrubExpiredZoneTrustStates();
                    if (evictedCacheEntries > 0 || evictedZoneStates > 0)
                    {
                        Log_ScrubberSweptExpired(evictedCacheEntries, evictedZoneStates);
                    }

                    await RefreshExpiringPriorityDomainsAsync(stoppingToken);
                }

                // Phase 3: Emit unconditional cache summary statistics every CacheStatsIntervalSeconds (default 60s / 1 minute).
                nowTicks = Environment.TickCount64;
                if (nowTicks - lastStatsTicks >= statsIntervalMs)
                {
                    lastStatsTicks = nowTicks;
                    EmitCacheStats();
                }

                // Re-drain scrape work queued during priority refresh before computing next wait deadline.
                DrainScrapeQueue(scrapeGate, stoppingToken);

                nowTicks = Environment.TickCount64;
                long scrubRemainingMs = Math.Max(0L, (lastScrubTicks + scrubIntervalMs) - nowTicks);
                long statsRemainingMs = Math.Max(0L, (lastStatsTicks + statsIntervalMs) - nowTicks);
                long waitMs = Math.Min(scrubRemainingMs, statsRemainingMs);

                if (waitMs <= 0)
                {
                    continue;
                }

                TimeSpan waitDuration = TimeSpan.FromMilliseconds(Math.Min(waitMs, int.MaxValue));

                // Avoid busy-spinning on WaitForScrapeWorkAsync when all domain scrape slots are saturated.
                if (scrapeGate.CurrentCount > 0)
                {
                    await _cache.WaitForScrapeWorkAsync(waitDuration, stoppingToken);
                }
                else
                {
                    if (await scrapeGate.WaitAsync(waitDuration, stoppingToken))
                    {
                        scrapeGate.Release();
                    }
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            Log_ServiceStopping();
        }
        finally
        {
            // Wait for any in-flight domain scrape tasks before disposing scrapeGate.
            Task[] activeScrapes = _activeScrapeTasks.Keys.ToArray();
            if (activeScrapes.Length > 0)
            {
                try
                {
                    await Task.WhenAll(activeScrapes);
                }
                catch
                {
                    // Individual scrape tasks handle and log their own cancellation/errors cleanly.
                }
            }
        }
    }

    /// <summary>
    /// Drains queued <see cref="DomainScrapeTarget"/> items from <see cref="_cache"/> up to <see cref="MaxConcurrentDomainScrapes"/>
    /// concurrent background tasks without blocking caller threads or overflowing task queues.
    /// </summary>
    /// <param name="scrapeGate">Semaphore bounding simultaneous background domain scrape operations.</param>
    /// <param name="stoppingToken">Host shutdown cancellation token.</param>
    private void DrainScrapeQueue(SemaphoreSlim scrapeGate, CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            if (!scrapeGate.Wait(0))
            {
                break;
            }

            if (!_cache.TryDequeueDomainScrape(out DomainScrapeTarget? target) || target is null)
            {
                scrapeGate.Release();
                break;
            }

            // Suppress ExecutionContext flow so background scrape tasks never inherit loop scopes or AsyncLocal state.
            Task scrapeTask;
            using (ExecutionContext.SuppressFlow())
            {
                scrapeTask = Task.Run(
                    () => ScrapeSingleDomainAsync(target, scrapeGate, stoppingToken),
                    CancellationToken.None);
            }

            _activeScrapeTasks[scrapeTask] = 0;
            _ = scrapeTask.ContinueWith(
                t => _activeScrapeTasks.TryRemove(t, out _),
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);

            if (scrapeTask.IsCompleted)
            {
                _activeScrapeTasks.TryRemove(scrapeTask, out _);
            }
        }
    }

    /// <summary>
    /// Executes an individual background non-recursive domain scrape under a dedicated <c>DnsCacheScrubber.DomainScrape</c>
    /// scope and always releases its <paramref name="scrapeGate"/> concurrency slot.
    /// </summary>
    /// <param name="target">Queued domain, QCLASS, and DO partition flag to scrape.</param>
    /// <param name="scrapeGate">Semaphore slot acquired prior to queuing this task.</param>
    /// <param name="stoppingToken">Host shutdown cancellation token.</param>
    /// <returns>A task representing completion of this single-domain scrape.</returns>
    private async Task ScrapeSingleDomainAsync(
        DomainScrapeTarget target,
        SemaphoreSlim scrapeGate,
        CancellationToken stoppingToken)
    {
        using IDisposable? scrapeScope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", "DnsCacheScrubber.DomainScrape"),
            ("ScrapeDomain", target.Domain),
            ("ScrapeQClass", DnsTypes.FormatClass(target.QClass)),
            ("DnssecOk", target.DnssecOk)));

        try
        {
            Log_DomainScrapeStarted(target.Domain, DnsTypes.FormatClass(target.QClass), target.DnssecOk);
            await _resolver.ScrapeDomainAllTypesAsync(
                target.Domain,
                target.QClass,
                target.DnssecOk,
                stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            Log_DomainScrapeCanceled(target.Domain);
        }
        catch (Exception ex) when (ex is TimeoutException or ConnectionBrokenException or IOException or SocketException)
        {
            Log_DomainScrapeExpectedFailure(target.Domain, ex.GetType().Name, ex.Message);
        }
        catch (Exception ex)
        {
            Log_DomainScrapeUnexpectedFailure(ex, target.Domain, ex.Message);
        }
        finally
        {
            scrapeGate.Release();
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

        Log_PriorityTargetsFound(targets.Count);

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
        string qtypeName = DnsTypes.FormatRecordType(target.QType);
        using IDisposable? refreshScope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", "DnsCacheScrubber.PriorityRefresh"),
            ("PriorityDomain", target.Domain),
            ("PriorityQType", qtypeName)));

        bool acquired = false;
        try
        {
            await gate.WaitAsync(stoppingToken);
            acquired = true;

            _cache.MarkPriorityRefreshAttempt(target, Environment.TickCount64);
            Log_RefreshingPriorityRecord(target.Domain, qtypeName, target.RemainingMs);

            await _resolver.RefreshCachedRecordAsync(
                target.Domain,
                target.QType,
                target.QClass,
                target.DnssecOk,
                stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            Log_PriorityRefreshCanceled();
        }
        catch (Exception ex) when (ex is TimeoutException or ConnectionBrokenException or IOException or SocketException)
        {
            Log_PriorityRefreshExpectedFailure(target.Domain, qtypeName, ex.GetType().Name, ex.Message);
        }
        catch (Exception ex)
        {
            Log_PriorityRefreshUnexpectedFailure(ex, target.Domain, qtypeName, ex.Message);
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

        Log_CacheStats(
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
            Log_PriorityDomainList(priorityDomains.Count, string.Join(", ", priorityDomains));
        }
    }

    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Cache scrubber service active (ScrubInterval={ScrubSeconds}s, PriorityLeadTime={LeadSeconds}s, StatsInterval={StatsSeconds}s, MaxEntries={MaxEntries}).")]
    private partial void Log_ServiceActive(int scrubSeconds, int leadSeconds, int statsSeconds, int maxEntries);

    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Cache scrubber swept {EvictedCache} expired cache entries and {EvictedZoneStates} expired DNSSEC zone states.")]
    private partial void Log_ScrubberSweptExpired(int evictedCache, int evictedZoneStates);

    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Cache scrubber background service stopping.")]
    private partial void Log_ServiceStopping();

    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Starting background non-recursive domain scrape for {Domain} ({QClass}, DO={DnssecOk}).")]
    private partial void Log_DomainScrapeStarted(string domain, string qClass, bool dnssecOk);

    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Background domain scrape for {Domain} canceled due to host shutdown.")]
    private partial void Log_DomainScrapeCanceled(string domain);

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Background domain scrape for {Domain} encountered upstream {ErrorType}: {Message}")]
    private partial void Log_DomainScrapeExpectedFailure(string domain, string errorType, string message);

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Background domain scrape failed unexpectedly for {Domain}: {Message}")]
    private partial void Log_DomainScrapeUnexpectedFailure(Exception ex, string domain, string message);

    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Priority cache scrubber found {TargetCount} expiring priority targets to refresh.")]
    private partial void Log_PriorityTargetsFound(int targetCount);

    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Refreshing expiring priority record ({Domain}, {QType}, RemainingMs={RemainingMs}ms).")]
    private partial void Log_RefreshingPriorityRecord(string domain, string qType, long remainingMs);

    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Priority refresh canceled due to host shutdown.")]
    private partial void Log_PriorityRefreshCanceled();

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Priority pre-expiry refresh for ({Domain}, {QType}) encountered upstream {ErrorType}: {Message}")]
    private partial void Log_PriorityRefreshExpectedFailure(string domain, string qType, string errorType, string message);

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Priority pre-expiry refresh failed unexpectedly for ({Domain}, {QType}): {Message}")]
    private partial void Log_PriorityRefreshUnexpectedFailure(Exception ex, string domain, string qType, string message);

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Cache Stats: CachedDomains={CachedDomains}, CacheEntries={CacheEntries} (Records={Records}, NxDomains={NxDomains}, Delegations={Delegations}), PriorityDomains={PriorityDomains}, TrackedDomainRequests={TrackedDomainRequests}")]
    private partial void Log_CacheStats(
        int cachedDomains,
        int cacheEntries,
        int records,
        int nxDomains,
        int delegations,
        int priorityDomains,
        long trackedDomainRequests);

    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Priority Domain List ({Count}): {PriorityDomains}")]
    private partial void Log_PriorityDomainList(int count, string priorityDomains);
}
