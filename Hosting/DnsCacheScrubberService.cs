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
/// (<see cref="DnsCacheOptions.PriorityRefetchTtlPercentElapsed"/> / <see cref="DnsCacheOptions.PriorityRefetchMaxLeadTimeSeconds"/>),
/// and gives operators consistent 1-minute visibility into active domains, cache occupancy, and priority list growth.
/// </para>
/// <para>
/// <b>Contract:</b> All sweeps use atomic compare-and-remove operations so concurrent requests never race with eviction.
/// Failed domain scrapes are requeued to the tail of the scrape queue; 10 consecutive scrape failures defer the domain
/// for 10 minutes (<see cref="DnsCacheOptions.ScrapeFailureDeferralDuration"/>). Priority refreshes execute under a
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
            _options.Cache.PriorityRefetchTtlPercentElapsed,
            _options.Cache.PriorityRefetchMaxLeadTimeSeconds,
            _options.Cache.MaxScrapeRequestsPerUpstreamPerMinute,
            _options.Cache.MaxConsecutiveScrapeFailures,
            _options.Cache.StatsIntervalSeconds,
            _options.Cache.MaxRecordCacheEntries);

        long scrubIntervalMs = Math.Max(1, _options.Cache.ScrubberIntervalSeconds) * 1000L;
        long persistIntervalMs = Math.Max(5_000L, UpstreamServerHealthManager.ToClampedMilliseconds(_options.Cache.PriorityDomainsPersistInterval));
        int maxConcurrentScrapes = Math.Max(1, _options.Cache.MaxConcurrentDomainScrapes);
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

    /// <summary>
    /// Dedicated background channel consumer reading promoted <see cref="DomainScrapeTarget"/> items from <see cref="_cache"/>
    /// and launching bounded concurrent zone scrapes evenly spread across each minute without blocking live client traffic.
    /// </summary>
    /// <param name="scrapeGate">Semaphore bounding simultaneous background domain scrape operations.</param>
    /// <param name="stoppingToken">Host shutdown cancellation token.</param>
    /// <returns>A task completing when the scrape channel ends or shutdown is requested.</returns>
    private async Task ConsumeScrapeChannelAsync(SemaphoreSlim scrapeGate, CancellationToken stoppingToken)
    {
        using IDisposable? workerScope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", "DnsCacheScrubber.ScrapeChannelWorker"),
            ("Component", nameof(DnsCacheScrubberService))));

        try
        {
            long initialDelayMs = UpstreamServerHealthManager.ToClampedMilliseconds(_options.Cache.StartupScrapeInitialDelay);
            if (initialDelayMs > 0 && !await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(initialDelayMs), stoppingToken))
            {
                return;
            }

            int domainsPerMinute = _options.Cache.MaxScrapeDomainsPerMinute;
            double domainIntervalMs = domainsPerMinute > 0 ? 60_000.0 / domainsPerMinute : 0.0;
            double nextSlotTicks = Environment.TickCount64;

            await foreach (DomainScrapeTarget target in _cache.ReadAllScrapeTargetsAsync(stoppingToken))
            {
                // Yield while live client traffic is active or within its quiet window so startup/backlog scrapes never contend with client queries.
                for (int yieldStep = 0; yieldStep < 50 && (_healthManager.IsClientTrafficRecentlyActive() || _healthManager.IsClientQueryingDomain(target.Domain)); yieldStep++)
                {
                    if (!await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(100), stoppingToken))
                    {
                        return;
                    }
                }

                // Spread domain scrapes evenly across the 60-second minute instead of bursting the channel at startup.
                if (domainIntervalMs > 0.0)
                {
                    long nowTicks = Environment.TickCount64;
                    if (nowTicks < (long)nextSlotTicks)
                    {
                        long waitMs = (long)Math.Ceiling(nextSlotTicks - nowTicks);
                        if (waitMs > 0 && !await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(waitMs), stoppingToken))
                        {
                            return;
                        }
                    }

                    long afterWaitTicks = Environment.TickCount64;
                    nextSlotTicks = Math.Max(afterWaitTicks, nextSlotTicks) + domainIntervalMs;
                }

                await scrapeGate.WaitAsync(stoppingToken);

                // Suppress ExecutionContext flow so background scrape tasks never inherit channel worker scopes.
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
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Expected shutdown cancellation while waiting on scrape channel or semaphore.
        }
        catch (Exception ex)
        {
            Log_ScrapeWorkerUnexpectedError(ex, ex.Message);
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

        var key = (target.Domain, target.QClass, target.DnssecOk);
        DnsScrapeOutcome outcome = DnsScrapeOutcome.Skipped;

        try
        {
            Log_DomainScrapeStarted(target.Domain, DnsTypes.FormatClass(target.QClass), target.DnssecOk);
            outcome = await _resolver.ScrapeDomainAllTypesAsync(
                target.Domain,
                target.QClass,
                target.DnssecOk,
                stoppingToken);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            outcome = DnsScrapeOutcome.Skipped;
            Log_DomainScrapeCanceled(target.Domain);
        }
        catch (Exception ex) when (ex is TimeoutException or IOException or SocketException)
        {
            outcome = DnsScrapeOutcome.Failed;
            Log_DomainScrapeExpectedFailure(target.Domain, ex.GetType().Name, ex.Message);
        }
        catch (Exception ex)
        {
            outcome = DnsScrapeOutcome.Failed;
            Log_DomainScrapeUnexpectedFailure(ex, target.Domain, ex.Message);
        }
        finally
        {
            scrapeGate.Release();
        }

        if (stoppingToken.IsCancellationRequested)
        {
            return;
        }

        if (outcome is DnsScrapeOutcome.Success or DnsScrapeOutcome.NxDomain)
        {
            _consecutiveScrapeFailures.TryRemove(key, out _);
            return;
        }

        if (outcome == DnsScrapeOutcome.PreemptedByClient ||
            (outcome == DnsScrapeOutcome.Skipped && _healthManager.IsClientTrafficRecentlyActive()))
        {
            // Requeue at the tail without advancing the failure streak when preempted by a live client lookup.
            _ = _cache.EnqueueDomainScrape(
                target.Domain,
                target.QClass,
                target.DnssecOk,
                bypassMaximizeCheck: true,
                forceRequeue: true);
            return;
        }

        if (outcome == DnsScrapeOutcome.Failed)
        {
            HandleFailedDomainScrape(key, target);
        }
    }

    /// <summary>
    /// Handles failed background scrapes by re-queueing immediately to the tail of the scrape queue
    /// or deferring the domain for <see cref="DnsCacheOptions.ScrapeFailureDeferralDuration"/> (default 10 minutes)
    /// once <see cref="DnsCacheOptions.MaxConsecutiveScrapeFailures"/> consecutive failures are observed.
    /// </summary>
    /// <param name="key">Composite domain/class/DO scrape key.</param>
    /// <param name="target">Original scrape queue target descriptor.</param>
    private void HandleFailedDomainScrape(
        (string Domain, ushort QClass, bool DnssecOk) key,
        DomainScrapeTarget target)
    {
        int maxConsecutive = Math.Max(1, _options.Cache.MaxConsecutiveScrapeFailures);
        int streak = _consecutiveScrapeFailures.AddOrUpdate(key, 1, static (_, current) => current + 1);

        if (streak >= maxConsecutive)
        {
            _consecutiveScrapeFailures.TryRemove(key, out _);
            long deferMs = Math.Max(1000L, UpstreamServerHealthManager.ToClampedMilliseconds(_options.Cache.ScrapeFailureDeferralDuration));
            _deferredScrapes[key] = (UpstreamServerHealthManager.AddTickDurationClamped(Environment.TickCount64, deferMs), target);

            Log_DomainScrapeDeferredAfterFailures(
                target.Domain,
                streak,
                _options.Cache.ScrapeFailureDeferralDuration.TotalMinutes);
            return;
        }

        bool requeued = _cache.EnqueueDomainScrape(
            target.Domain,
            target.QClass,
            target.DnssecOk,
            bypassMaximizeCheck: true,
            forceRequeue: true);

        Log_DomainScrapeFailedRequeued(target.Domain, streak, maxConsecutive, requeued);
    }

    /// <summary>
    /// Releases any deferred priority domain scrapes whose deferral duration has elapsed back onto the tail of the scrape queue.
    /// </summary>
    /// <param name="nowTicks">Current monotonic millisecond tick count.</param>
    /// <returns>Milliseconds until the next earliest deferred release, or <see cref="long.MaxValue"/> if none are deferred.</returns>
    private long ReleaseDueDeferredScrapes(long nowTicks)
    {
        if (_deferredScrapes.IsEmpty)
        {
            return long.MaxValue;
        }

        long nextRemainingMs = long.MaxValue;
        foreach (KeyValuePair<(string Domain, ushort QClass, bool DnssecOk), (long ReleaseAtTicks, DomainScrapeTarget Target)> kvp in _deferredScrapes)
        {
            long remainingMs = kvp.Value.ReleaseAtTicks - nowTicks;
            if (remainingMs <= 0)
            {
                if (_deferredScrapes.TryRemove(new KeyValuePair<(string, ushort, bool), (long, DomainScrapeTarget)>(kvp.Key, kvp.Value)))
                {
                    using IDisposable? deferredScope = _logger.BeginScope(new DnsLogScope(
                        ("ScopeType", "Internal"),
                        ("InternalScope", "DnsCacheScrubber.DomainScrape"),
                        ("ScrapeDomain", kvp.Value.Target.Domain),
                        ("ScrapeQClass", DnsTypes.FormatClass(kvp.Value.Target.QClass)),
                        ("DnssecOk", kvp.Value.Target.DnssecOk)));

                    bool requeued = _cache.EnqueueDomainScrape(
                        kvp.Value.Target.Domain,
                        kvp.Value.Target.QClass,
                        kvp.Value.Target.DnssecOk,
                        bypassMaximizeCheck: true,
                        forceRequeue: true);
                    Log_DomainScrapeDeferralElapsed(kvp.Value.Target.Domain, requeued);
                }
            }
            else if (remainingMs < nextRemainingMs)
            {
                nextRemainingMs = remainingMs;
            }
        }

        return nextRemainingMs;
    }

    /// <summary>
    /// Independent background timer loop driving proactive pre-expiry refreshes for expiring priority domain records
    /// on <see cref="DnsCacheOptions.ScrubberIntervalSeconds"/> cadence without stalling cache scrubbing or statistics emission.
    /// </summary>
    /// <param name="stoppingToken">Linked shutdown cancellation token.</param>
    /// <returns>A task completing when host shutdown is signaled.</returns>
    private async Task RunPriorityRefreshLoopAsync(CancellationToken stoppingToken)
    {
        using IDisposable? scope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", "DnsCacheScrubber.PriorityRefreshLoop"),
            ("Component", nameof(DnsCacheScrubberService))));

        int intervalSeconds = Math.Max(1, _options.Cache.ScrubberIntervalSeconds);
        TimeSpan normalInterval = TimeSpan.FromSeconds(intervalSeconds);
        TimeSpan catchupDelay = TimeSpan.FromMilliseconds(250);

        while (!stoppingToken.IsCancellationRequested)
        {
            bool batchFull = false;
            try
            {
                batchFull = await RefreshExpiringPriorityDomainsAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                Log_ScrubberIterationUnexpectedError(ex, ex.Message);
            }

            if (!await UpstreamServerHealthManager.TryDelayAsync(batchFull ? catchupDelay : normalInterval, stoppingToken))
            {
                break;
            }
        }
    }

    /// <summary>
    /// Fetches eligible priority domain refresh targets (sorted earliest-expiring first and bounded by config)
    /// and executes them via a fixed worker pool with smooth 60-second leaky-bucket pacing and live-client yielding.
    /// </summary>
    /// <param name="stoppingToken">Host shutdown cancellation token.</param>
    /// <returns><see langword="true"/> when the cycle hit <c>MaxPriorityRefreshTargetsPerCycle</c> and more overdue targets may remain.</returns>
    private async Task<bool> RefreshExpiringPriorityDomainsAsync(CancellationToken stoppingToken)
    {
        IReadOnlyList<PriorityDomainRefreshTarget> targets = _cache.GetPriorityRefreshTargets();

        if (targets.Count == 0)
        {
            return false;
        }

        Log_PriorityTargetsFound(targets.Count);

        int workerCount = Math.Min(Math.Max(1, _options.Cache.MaxConcurrentPriorityRefreshes), targets.Count);
        int refreshRpm = _options.Cache.MaxPriorityRefreshesPerMinute;
        double refreshIntervalMs = refreshRpm > 0 ? 60_000.0 / refreshRpm : 0.0;
        double nextSlotTicks = Environment.TickCount64;
        int nextTargetIndex = -1;

        using var paceGate = new SemaphoreSlim(1, 1);

        async Task RunRefreshWorkerAsync()
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                int index = Interlocked.Increment(ref nextTargetIndex);
                if (index >= targets.Count)
                {
                    return;
                }

                PriorityDomainRefreshTarget target = targets[index];

                // Yield briefly during active live client bursts when the record still has comfortable headroom before expiry.
                if (target.EffectiveTtlMs == 0 || target.RemainingMs > 5_000L)
                {
                    for (int yieldStep = 0; yieldStep < 10 && _healthManager.IsClientTrafficRecentlyActive(); yieldStep++)
                    {
                        if (!await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(50), stoppingToken))
                        {
                            return;
                        }
                    }
                }

                // Smoothly pace priority refreshes across the full 60-second minute without reserving unused future slots.
                if (refreshIntervalMs > 0.0)
                {
                    await paceGate.WaitAsync(stoppingToken);
                    try
                    {
                        long nowTicks = Environment.TickCount64;
                        if (nowTicks < (long)nextSlotTicks)
                        {
                            long waitMs = (long)Math.Ceiling(nextSlotTicks - nowTicks);
                            if (waitMs > 0 && !await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(waitMs), stoppingToken))
                            {
                                return;
                            }
                        }

                        long afterWaitTicks = Environment.TickCount64;
                        nextSlotTicks = Math.Max(afterWaitTicks, nextSlotTicks) + refreshIntervalMs;
                    }
                    finally
                    {
                        paceGate.Release();
                    }
                }

                await RefreshSingleTargetAsync(target, stoppingToken);
            }
        }

        var workers = new Task[workerCount];
        using (ExecutionContext.SuppressFlow())
        {
            for (int i = 0; i < workerCount; i++)
            {
                workers[i] = Task.Run(RunRefreshWorkerAsync, CancellationToken.None);
            }
        }

        await Task.WhenAll(workers);

        int maxPerCycle = _options.Cache.MaxPriorityRefreshTargetsPerCycle;
        return maxPerCycle > 0 && targets.Count >= maxPerCycle;
    }

    /// <summary>
    /// Executes an individual priority-domain record refresh under a dedicated nested <c>Internal</c> log scope
    /// and updates refresh cooldown bookkeeping with success or failure streak so dead domains back off exponentially.
    /// </summary>
    /// <param name="target">Priority target descriptor to refresh.</param>
    /// <param name="stoppingToken">Host shutdown cancellation token.</param>
    /// <returns>A task representing completion of this target refresh.</returns>
    private async Task RefreshSingleTargetAsync(
        PriorityDomainRefreshTarget target,
        CancellationToken stoppingToken)
    {
        string qtypeName = DnsTypes.FormatRecordType(target.QType);
        using IDisposable? refreshScope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", "DnsCacheScrubber.PriorityRefresh"),
            ("PriorityDomain", target.Domain),
            ("PriorityQType", qtypeName)));

        bool succeeded = false;
        try
        {
            Log_RefreshingPriorityRecord(target.Domain, qtypeName, target.RemainingMs);

            succeeded = await _resolver.RefreshCachedRecordAsync(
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
        catch (Exception ex) when (ex is TimeoutException or IOException or SocketException)
        {
            Log_PriorityRefreshExpectedFailure(target.Domain, qtypeName, ex.GetType().Name, ex.Message);
        }
        catch (Exception ex)
        {
            Log_PriorityRefreshUnexpectedFailure(ex, target.Domain, qtypeName, ex.Message);
        }
        finally
        {
            _cache.MarkPriorityRefreshAttempt(target, Environment.TickCount64, succeeded);
        }
    }

    /// <summary>
    /// Independent background timer loop emitting cache statistics on <see cref="DnsCacheOptions.StatsIntervalSeconds"/>
    /// cadence without ever blocking behind priority domain refreshes or scrubbing sweeps.
    /// </summary>
    /// <param name="stoppingToken">Linked shutdown cancellation token.</param>
    /// <returns>A task completing when host shutdown is signaled.</returns>
    private async Task RunCacheStatsLoopAsync(CancellationToken stoppingToken)
    {
        using IDisposable? statsScope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", "DnsCacheScrubber.CacheStats"),
            ("Component", nameof(DnsCacheScrubberService))));

        int statsIntervalSeconds = Math.Max(1, _options.Cache.StatsIntervalSeconds);
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(statsIntervalSeconds));

        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                try
                {
                    EmitCacheStats();
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    Log_CacheStatsUnexpectedError(ex, ex.Message);
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal termination when the host signals shutdown.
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

    private string ResolvePriorityDomainsFilePath()
    {
        string configured = string.IsNullOrWhiteSpace(_options.Cache.PriorityDomainsFilePath)
            ? "PRIORITY_DOMAINS.txt"
            : _options.Cache.PriorityDomainsFilePath.Trim();

        return Path.IsPathRooted(configured)
            ? configured
            : Path.Combine(Directory.GetCurrentDirectory(), configured);
    }

    /// <summary>
    /// Asynchronously loads persisted priority domain names from <see cref="DnsCacheOptions.PriorityDomainsFilePath"/>
    /// without blocking service startup or live client queries, registers them on the Priority Domain List, and waits
    /// for startup settle before enqueueing uncached/all-type background scrapes.
    /// </summary>
    /// <param name="stoppingToken">Linked shutdown cancellation token.</param>
    /// <returns>A task completing when startup priority domain registration and queueing finishes.</returns>
    private async Task LoadAndScrapePriorityDomainsOnStartupAsync(CancellationToken stoppingToken)
    {
        using IDisposable? loadScope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", "DnsCacheScrubber.StartupLoader"),
            ("Component", nameof(DnsCacheScrubberService))));

        string filePath = ResolvePriorityDomainsFilePath();
        if (!File.Exists(filePath))
        {
            return;
        }

        try
        {
            var domainsToQueue = new List<string>();
            long versionBeforeLoad = _cache.PriorityDomainsVersion;
            int loadedCount = 0;
            int lineIndex = 0;
            bool hadInvalidLines = false;
            bool dnssecOk = _options.Dnssec.Enabled;

            using (var reader = new StreamReader(filePath))
            {
                string? rawLine;
                while ((rawLine = await reader.ReadLineAsync(stoppingToken)) is not null)
                {
                    if ((++lineIndex & 511) == 0)
                    {
                        await Task.Yield();
                    }

                    string trimmed = rawLine.Trim();
                    if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith('#'))
                    {
                        continue;
                    }

                    if (!DnsNameUtil.TryParseWireLabels(trimmed, out _, out string? parseError))
                    {
                        hadInvalidLines = true;
                        Log_PriorityFileInvalidDomain(trimmed, parseError ?? "Invalid domain syntax.");
                        continue;
                    }

                    if (_cache.PromoteToPriorityDomainList(trimmed))
                    {
                        loadedCount++;
                    }

                    domainsToQueue.Add(DnsNameUtil.NormalizeFqdn(trimmed));
                }
            }

            if (!hadInvalidLines && _cache.PriorityDomainsVersion == versionBeforeLoad + loadedCount)
            {
                Interlocked.CompareExchange(ref _lastPersistedPriorityVersion, _cache.PriorityDomainsVersion, -1);
            }

            if (domainsToQueue.Count == 0)
            {
                return;
            }

            long initialDelayMs = UpstreamServerHealthManager.ToClampedMilliseconds(_options.Cache.StartupScrapeInitialDelay);
            if (initialDelayMs > 0 && !await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(initialDelayMs), stoppingToken))
            {
                return;
            }

            // Step aside briefly if live client traffic is active right at startup before flooding the scrape queue.
            for (int step = 0; step < 30 && _healthManager.IsClientTrafficRecentlyActive(); step++)
            {
                if (!await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(100), stoppingToken))
                {
                    return;
                }
            }

            int queuedCount = 0;
            for (int i = 0; i < domainsToQueue.Count; i++)
            {
                if (stoppingToken.IsCancellationRequested)
                {
                    return;
                }

                if ((i & 511) == 0 && i > 0)
                {
                    await Task.Yield();
                }

                if (_cache.EnqueueDomainScrape(domainsToQueue[i], qclass: 1, dnssecOk, bypassMaximizeCheck: true))
                {
                    queuedCount++;
                }
            }

            if (loadedCount > 0 || queuedCount > 0)
            {
                Log_PriorityFileLoaded(filePath, loadedCount, queuedCount);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal termination during shutdown.
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log_PriorityFileReadFailed(ex, filePath, ex.Message);
        }
    }

    /// <summary>
    /// Atomically persists the Priority Domain List to <see cref="DnsCacheOptions.PriorityDomainsFilePath"/>
    /// only when new domains have been promoted since the last successful disk synchronization.
    /// </summary>
    private void PersistPriorityDomainsToDisk()
    {
        long currentVersion = _cache.PriorityDomainsVersion;
        if (currentVersion == Volatile.Read(ref _lastPersistedPriorityVersion) || currentVersion == 0)
        {
            return;
        }

        string targetPath = ResolvePriorityDomainsFilePath();
        string tempPath = $"{targetPath}.tmp";

        try
        {
            string? parentDir = Path.GetDirectoryName(targetPath);
            if (!string.IsNullOrEmpty(parentDir))
            {
                Directory.CreateDirectory(parentDir);
            }

            IReadOnlyList<string> domains = _cache.GetPriorityDomainsSnapshot();
            File.WriteAllLines(tempPath, domains);
            File.Move(tempPath, targetPath, overwrite: true);
            Volatile.Write(ref _lastPersistedPriorityVersion, currentVersion);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log_PriorityFileWriteFailed(ex, targetPath, ex.Message);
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
