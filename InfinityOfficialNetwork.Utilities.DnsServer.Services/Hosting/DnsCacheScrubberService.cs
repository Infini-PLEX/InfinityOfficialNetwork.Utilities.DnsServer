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
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Hosting;

/// <summary>
/// Periodic internal hosted service responsible for scrubbing expired DNS cache and DNSSEC zone-trust entries,
/// consuming priority-domain zone scrapes via a dedicated background channel worker with tail requeue and 10-failure
/// deferral recovery, proactively refreshing expiring records on the Priority Domain List ahead of TTL expiration,
/// and emitting unconditional 1-minute cache summary statistics under explicit <c>Internal</c> log scopes.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Keeps client query latency minimal by offloading zone-wide RR-type enumeration and scraping exclusively
/// onto a dedicated background channel worker once domains reach priority status, prevents stale cache buildup over long
/// uptimes, keeps popular domain records permanently warm in cache using the 75%/10-minute prefetch policy
/// (<see cref="DnsCachePriorityOptions.RefetchTtlPercentElapsed"/> / <see cref="DnsCachePriorityOptions.RefetchMaxLeadTimeSeconds"/>),
/// and gives operators consistent 1-minute visibility into active domains, cache occupancy, and priority list growth.
/// </para>
/// <para>
/// <b>Contract:</b> All sweeps use atomic compare-and-remove operations so concurrent requests never race with eviction.
/// Failed domain scrapes are requeued to the tail of the scrape queue; 10 consecutive scrape failures defer the domain
/// for 10 minutes (<see cref="DnsCacheScrapeOptions.FailureDeferralDuration"/>). Priority refreshes execute under a
/// nested <c>Internal</c> scope (<c>DnsCacheScrubber.PriorityRefresh</c>), domain scrapes execute non-recursively under
/// <c>DnsCacheScrubber.DomainScrape</c>, and neither inflates client domain request tickers.
/// </para>
/// </remarks>
internal sealed partial class DnsCacheScrubberService : BackgroundService
{
    private readonly IDnsRecordCache _cache;
    private readonly IDnssecValidator _dnssecValidator;
    private readonly IDnsRecursiveResolver _resolver;
    private readonly UpstreamServerHealthManager _healthManager;
    private readonly DnsServerOptions _options;
    private readonly ILogger<DnsCacheScrubberService> _logger;
    private readonly ConcurrentDictionary<Task, byte> _activeScrapeTasks = new();
    private readonly ConcurrentDictionary<(string Domain, ushort QClass, bool DnssecOk), int> _consecutiveScrapeFailures = new();
    private readonly ConcurrentDictionary<(string Domain, ushort QClass, bool DnssecOk), (long ReleaseAtTicks, DomainScrapeTarget Target)> _deferredScrapes = new();
    private long _lastPersistedPriorityVersion = -1;

    /// <summary>
    /// Initializes a new <see cref="DnsCacheScrubberService"/> bound to cache, validator, resolver, upstream health manager, options, and logger services.
    /// </summary>
    /// <param name="cache">Thread-safe record cache supplying scrub, scrape channel, priority target, and statistics APIs.</param>
    /// <param name="dnssecValidator">DNSSEC validator whose expired zone trust states are swept alongside the record cache.</param>
    /// <param name="resolver">Resolver executing non-ticker background priority refreshes and domain scrapes over upstream transport.</param>
    /// <param name="healthManager">Shared upstream server health manager signaling active live client query traffic for background scrape pacing.</param>
    /// <param name="options">Configured server options governing scrubber cadence, lead time, and stats interval.</param>
    /// <param name="logger">Structured logger for emitting scrubber, scrape, and 1-minute cache statistics logs.</param>
    public DnsCacheScrubberService(
        IDnsRecordCache cache,
        IDnssecValidator dnssecValidator,
        IDnsRecursiveResolver resolver,
        UpstreamServerHealthManager healthManager,
        IOptions<DnsServerOptions> options,
        ILogger<DnsCacheScrubberService> logger)
    {
        _cache = cache ?? throw new ArgumentNullException(nameof(cache));
        _dnssecValidator = dnssecValidator ?? throw new ArgumentNullException(nameof(dnssecValidator));
        _resolver = resolver ?? throw new ArgumentNullException(nameof(resolver));
        _healthManager = healthManager ?? throw new ArgumentNullException(nameof(healthManager));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>
    /// Launches dedicated independent workers for priority-domain zone scraping, proactive priority pre-expiry refreshes,
    /// cache statistics emission, non-blocking startup priority domain loading, and fast periodic expired-entry scrubbing
    /// and dirty-checked disk persistence until host shutdown.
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
            _options.Cache.ScrubberIntervalSeconds,
            _options.Cache.Priority.RefetchTtlPercentElapsed,
            _options.Cache.Priority.RefetchMaxLeadTimeSeconds,
            _options.Cache.Scraping.MaxRequestsPerUpstreamPerMinute,
            _options.Cache.Scraping.MaxConsecutiveFailures,
            _options.Cache.StatsIntervalSeconds,
            _options.Cache.MaxRecordEntries);

        long scrubIntervalMs = Math.Max(1, _options.Cache.ScrubberIntervalSeconds) * 1000L;
        long persistIntervalMs = Math.Max(5_000L, UpstreamServerHealthManager.ToClampedMilliseconds(_options.Cache.Priority.PersistInterval));
        int maxConcurrentScrapes = Math.Max(1, _options.Cache.Scraping.MaxConcurrentDomains);
        long lastScrubTicks = Environment.TickCount64;
        long lastPriorityPersistTicks = lastScrubTicks;

        using var workerCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        using var scrapeGate = new SemaphoreSlim(maxConcurrentScrapes, maxConcurrentScrapes);
        Task? scrapeConsumerTask = null;
        Task? cacheStatsTask = null;
        Task? priorityRefreshTask = null;
        Task? startupLoadTask = null;

        try
        {
            // Run scrape consumption, priority pre-expiry refreshes, cache stats logging, and startup disk loading
            // on independent tasks so fast scrubbing, persistence, and stats reporting never stall behind network I/O.
            using (ExecutionContext.SuppressFlow())
            {
                scrapeConsumerTask = Task.Run(
                    () => ConsumeScrapeChannelAsync(scrapeGate, workerCts.Token),
                    CancellationToken.None);

                cacheStatsTask = Task.Run(
                    () => RunCacheStatsLoopAsync(workerCts.Token),
                    CancellationToken.None);

                priorityRefreshTask = Task.Run(
                    () => RunPriorityRefreshLoopAsync(workerCts.Token),
                    CancellationToken.None);

                startupLoadTask = Task.Run(
                    () => LoadAndScrapePriorityDomainsOnStartupAsync(workerCts.Token),
                    CancellationToken.None);
            }

            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    long nowTicks = Environment.TickCount64;
                    if (nowTicks - lastScrubTicks >= scrubIntervalMs)
                    {
                        lastScrubTicks = nowTicks;

                        int evictedCacheEntries = _cache.ScrubExpiredEntries();
                        int evictedZoneStates = _dnssecValidator.ScrubExpiredZoneTrustStates();
                        _ = _resolver.ScrubTransientState();
                        if (evictedCacheEntries > 0 || evictedZoneStates > 0)
                        {
                            Log_ScrubberSweptExpired(evictedCacheEntries, evictedZoneStates);
                        }
                    }

                    // Persist the Priority Domain List to disk when changed on configured interval.
                    nowTicks = Environment.TickCount64;
                    if (nowTicks - lastPriorityPersistTicks >= persistIntervalMs)
                    {
                        lastPriorityPersistTicks = nowTicks;
                        PersistPriorityDomainsToDisk();
                    }

                    // Re-enqueue any priority domains whose 10-minute consecutive-failure deferral timer has elapsed.
                    nowTicks = Environment.TickCount64;
                    long nextDeferredRemainingMs = ReleaseDueDeferredScrapes(nowTicks);

                    nowTicks = Environment.TickCount64;
                    long scrubRemainingMs = Math.Max(0L, (lastScrubTicks + scrubIntervalMs) - nowTicks);
                    long persistRemainingMs = Math.Max(0L, (lastPriorityPersistTicks + persistIntervalMs) - nowTicks);
                    long waitMs = Math.Min(scrubRemainingMs, Math.Min(persistRemainingMs, nextDeferredRemainingMs));

                    if (waitMs > 0)
                    {
                        await Task.Delay(TimeSpan.FromMilliseconds(Math.Min(waitMs, int.MaxValue)), stoppingToken);
                    }
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    Log_ScrubberIterationUnexpectedError(ex, ex.Message);
                    await Task.Delay(TimeSpan.FromSeconds(1), stoppingToken);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            Log_ServiceStopping();
        }
        finally
        {
            workerCts.Cancel();

            if (startupLoadTask is not null)
            {
                try
                {
                    await startupLoadTask;
                }
                catch (OperationCanceledException) when (workerCts.IsCancellationRequested)
                {
                }
                catch (Exception ex)
                {
                    Log_ScrubberShutdownWarning(ex, "startup loader task");
                }
            }

            if (priorityRefreshTask is not null)
            {
                try
                {
                    await priorityRefreshTask;
                }
                catch (OperationCanceledException) when (workerCts.IsCancellationRequested)
                {
                }
                catch (Exception ex)
                {
                    Log_ScrubberShutdownWarning(ex, "priority refresh task");
                }
            }

            if (cacheStatsTask is not null)
            {
                try
                {
                    await cacheStatsTask;
                }
                catch (OperationCanceledException) when (workerCts.IsCancellationRequested)
                {
                    // Cache stats task canceled cleanly during host shutdown.
                }
                catch (Exception ex)
                {
                    Log_ScrubberShutdownWarning(ex, "cache stats task");
                }
            }

            if (scrapeConsumerTask is not null)
            {
                try
                {
                    await scrapeConsumerTask;
                }
                catch (OperationCanceledException) when (workerCts.IsCancellationRequested)
                {
                    // Consumer canceled cleanly during host shutdown.
                }
                catch (Exception ex)
                {
                    Log_ScrubberShutdownWarning(ex, "scrape consumer task");
                }
            }

            // Wait for any in-flight domain scrape tasks before disposing scrapeGate.
            Task[] activeScrapes = _activeScrapeTasks.Keys.ToArray();
            if (activeScrapes.Length > 0)
            {
                try
                {
                    await Task.WhenAll(activeScrapes);
                }
                catch (OperationCanceledException) when (workerCts.IsCancellationRequested)
                {
                    // Individual scrape tasks canceled cleanly during host shutdown.
                }
                catch (Exception ex)
                {
                    Log_ScrubberShutdownWarning(ex, "in-flight domain scrape tasks");
                }
            }
        }
    }


    /// <summary>Logs background cache scrubber initialization and configured scheduling thresholds.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Cache scrubber service active (ScrubInterval={ScrubSeconds}s, PriorityRefetchPct={RefetchPercent}%, PriorityMaxLead={MaxLeadSeconds}s, ScrapeRpmPerUpstream={ScrapeRpm}, MaxConsecutiveScrapeFailures={MaxFailures}, StatsInterval={StatsSeconds}s, MaxEntries={MaxEntries}).")]
    private partial void Log_ServiceActive(int scrubSeconds, int refetchPercent, int maxLeadSeconds, int scrapeRpm, int maxFailures, int statsSeconds, int maxEntries);

    /// <summary>Logs eviction counts swept during a periodic cache scrub cycle.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Cache scrubber swept {EvictedCache} expired cache entries and {EvictedZoneStates} expired DNSSEC zone states.")]
    private partial void Log_ScrubberSweptExpired(int evictedCache, int evictedZoneStates);

    /// <summary>Logs shutdown termination of the cache scrubber service.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Cache scrubber background service stopping.")]
    private partial void Log_ServiceStopping();

    /// <summary>Logs starting an asynchronous non-recursive priority domain scrape.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Starting background non-recursive domain scrape for {Domain} ({QClass}, DO={DnssecOk}).")]
    private partial void Log_DomainScrapeStarted(string domain, string qClass, bool dnssecOk);

    /// <summary>Logs cancellation of an in-flight background scrape on shutdown.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Background domain scrape for {Domain} canceled due to host shutdown.")]
    private partial void Log_DomainScrapeCanceled(string domain);

    /// <summary>Logs expected transient network failure during background domain scraping.</summary>
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Background domain scrape for {Domain} encountered upstream {ErrorType}: {Message}")]
    private partial void Log_DomainScrapeExpectedFailure(string domain, string errorType, string message);

    /// <summary>Logs unexpected exception failure during background domain scraping.</summary>
    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Background domain scrape failed unexpectedly for {Domain}: {Message}")]
    private partial void Log_DomainScrapeUnexpectedFailure(Exception ex, string domain, string message);

    /// <summary>Logs immediate tail requeue of a failed background priority domain scrape.</summary>
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Background domain scrape failed for {Domain} (ConsecutiveFailures={Streak}/{Threshold}); RequeuedAtTail={Requeued}.")]
    private partial void Log_DomainScrapeFailedRequeued(string domain, int streak, int threshold, bool requeued);

    /// <summary>Logs 10-minute deferral of a domain scrape after reaching consecutive failure limit.</summary>
    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Background domain scrape for {Domain} reached {Streak} consecutive failures; deferred requeue for {DeferMinutes:0.#} minute(s).")]
    private partial void Log_DomainScrapeDeferredAfterFailures(string domain, int streak, double deferMinutes);

    /// <summary>Logs releasing a previously deferred priority domain scrape back onto the scrape queue.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Deferral period elapsed for priority domain {Domain}; Requeued={Requeued}.")]
    private partial void Log_DomainScrapeDeferralElapsed(string domain, bool requeued);

    /// <summary>Logs count of priority targets eligible for background pre-expiry refresh.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Priority cache scrubber found {TargetCount} expiring priority targets to refresh.")]
    private partial void Log_PriorityTargetsFound(int targetCount);

    /// <summary>Logs execution of a single priority-domain pre-expiry refresh query.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Refreshing expiring priority record ({Domain}, {QType}, RemainingMs={RemainingMs}ms).")]
    private partial void Log_RefreshingPriorityRecord(string domain, string qType, long remainingMs);

    /// <summary>Logs cancellation of an in-flight priority refresh on shutdown.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Priority refresh canceled due to host shutdown.")]
    private partial void Log_PriorityRefreshCanceled();

    /// <summary>Logs expected transient network failure during priority pre-expiry refresh.</summary>
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Priority pre-expiry refresh for ({Domain}, {QType}) encountered upstream {ErrorType}: {Message}")]
    private partial void Log_PriorityRefreshExpectedFailure(string domain, string qType, string errorType, string message);

    /// <summary>Logs unexpected exception failure during priority pre-expiry refresh.</summary>
    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Priority pre-expiry refresh failed unexpectedly for ({Domain}, {QType}): {Message}")]
    private partial void Log_PriorityRefreshUnexpectedFailure(Exception ex, string domain, string qType, string message);

    /// <summary>Logs periodic cache domain, entry, and priority list statistics.</summary>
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

    /// <summary>Logs the current Priority Domain List names at debug verbosity.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Priority Domain List ({Count}): {PriorityDomains}")]
    private partial void Log_PriorityDomainList(int count, string priorityDomains);

    /// <summary>Logs loading persisted priority domains from disk at startup.</summary>
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Loaded {LoadedCount} priority domains from '{FilePath}' and queued {QueuedCount} for immediate individual record scraping.")]
    private partial void Log_PriorityFileLoaded(string filePath, int loadedCount, int queuedCount);

    /// <summary>Logs skipping an invalid domain line in PRIORITY_DOMAINS.txt.</summary>
    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Skipped invalid domain entry '{Domain}' in PRIORITY_DOMAINS.txt: {Reason}")]
    private partial void Log_PriorityFileInvalidDomain(string domain, string reason);

    /// <summary>Logs failure reading PRIORITY_DOMAINS.txt at startup.</summary>
    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Failed reading priority domains file '{FilePath}': {Message}")]
    private partial void Log_PriorityFileReadFailed(Exception ex, string filePath, string message);

    /// <summary>Logs failure persisting PRIORITY_DOMAINS.txt atomically.</summary>
    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Failed writing priority domains file '{FilePath}': {Message}")]
    private partial void Log_PriorityFileWriteFailed(Exception ex, string filePath, string message);

    /// <summary>Logs non-fatal warning while awaiting background scrape shutdown tasks.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Scrubber shutdown warning while awaiting {Component}.")]
    private partial void Log_ScrubberShutdownWarning(Exception ex, string component);

    /// <summary>Logs an unexpected exception caught during a periodic scrubber loop tick.</summary>
    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Unexpected error in cache scrubber iteration: {Message}")]
    private partial void Log_ScrubberIterationUnexpectedError(Exception ex, string message);

    /// <summary>Logs an unexpected exception terminating the priority domain scrape channel worker.</summary>
    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Unexpected error in priority domain scrape channel worker: {Message}")]
    private partial void Log_ScrapeWorkerUnexpectedError(Exception ex, string message);

    /// <summary>Logs an unexpected exception caught during a periodic cache statistics emission tick.</summary>
    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Unexpected error emitting periodic cache stats: {Message}")]
    private partial void Log_CacheStatsUnexpectedError(Exception ex, string message);
}
