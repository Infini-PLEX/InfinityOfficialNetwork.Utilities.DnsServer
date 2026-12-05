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
    private const int MaxConcurrentPriorityRefreshes = 8;
    private const int MaxConcurrentDomainScrapes = 2;
    private const long PriorityDomainsPersistIntervalMs = 60_000L;
    private const string PriorityDomainsFileName = "PRIORITY_DOMAINS.txt";

    private readonly IDnsRecordCache _cache;
    private readonly IDnssecValidator _dnssecValidator;
    private readonly IDnsRecursiveResolver _resolver;
    private readonly UpstreamServerHealthManager _healthManager;
    private readonly DnsServerOptions _options;
    private readonly ILogger<DnsCacheScrubberService> _logger;
    private readonly ConcurrentDictionary<Task, byte> _activeScrapeTasks = new();
    private readonly ConcurrentDictionary<(string Domain, ushort QClass, bool DnssecOk), int> _consecutiveScrapeFailures = new();
    private readonly ConcurrentDictionary<(string Domain, ushort QClass, bool DnssecOk), (long ReleaseAtTicks, DomainScrapeTarget Target)> _deferredScrapes = new();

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
    /// Launches the dedicated priority-domain scrape channel worker alongside the periodic expired-entry scrubbing,
    /// priority pre-expiry refresh, and unconditional cache statistics reporting loop until host shutdown.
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
        long lastScrubTicks = Environment.TickCount64;
        long lastPriorityPersistTicks = lastScrubTicks;

        using var workerCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        using var scrapeGate = new SemaphoreSlim(MaxConcurrentDomainScrapes, MaxConcurrentDomainScrapes);
        Task? scrapeConsumerTask = null;
        Task? cacheStatsTask = null;

        try
        {
            // Spin up dedicated background tasks for domain scrapes and cache stats emission so priority refreshes never stall stats logging.
            using (ExecutionContext.SuppressFlow())
            {
                scrapeConsumerTask = Task.Run(
                    () => ConsumeScrapeChannelAsync(scrapeGate, workerCts.Token),
                    CancellationToken.None);

                cacheStatsTask = Task.Run(
                    () => RunCacheStatsLoopAsync(workerCts.Token),
                    CancellationToken.None);
            }

            // Load persisted priority domains from disk at startup and immediately schedule full individual record scrapes.
            LoadAndScrapePriorityDomainsOnStartup();

            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    // Phase 1 & 2: Refresh expiring priority records BEFORE sweeping expired entries so observed records stay warm.
                    long nowTicks = Environment.TickCount64;
                    if (nowTicks - lastScrubTicks >= scrubIntervalMs)
                    {
                        lastScrubTicks = nowTicks;

                        await RefreshExpiringPriorityDomainsAsync(workerCts.Token);

                        int evictedCacheEntries = _cache.ScrubExpiredEntries();
                        int evictedZoneStates = _dnssecValidator.ScrubExpiredZoneTrustStates();
                        _ = _resolver.ScrubTransientState();
                        if (evictedCacheEntries > 0 || evictedZoneStates > 0)
                        {
                            Log_ScrubberSweptExpired(evictedCacheEntries, evictedZoneStates);
                        }
                    }

                    // Phase 3: Persist the Priority Domain List to PRIORITY_DOMAINS.txt every 60 seconds.
                    nowTicks = Environment.TickCount64;
                    if (nowTicks - lastPriorityPersistTicks >= PriorityDomainsPersistIntervalMs)
                    {
                        lastPriorityPersistTicks = nowTicks;
                        PersistPriorityDomainsToDisk();
                    }

                    // Phase 4: Re-enqueue any priority domains whose 10-minute consecutive-failure deferral timer has elapsed.
                    nowTicks = Environment.TickCount64;
                    long nextDeferredRemainingMs = ReleaseDueDeferredScrapes(nowTicks);

                    nowTicks = Environment.TickCount64;
                    long scrubRemainingMs = Math.Max(0L, (lastScrubTicks + scrubIntervalMs) - nowTicks);
                    long persistRemainingMs = Math.Max(0L, (lastPriorityPersistTicks + PriorityDomainsPersistIntervalMs) - nowTicks);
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
    /// and launching bounded concurrent zone scrapes without blocking caller threads or timer ticks.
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
            await foreach (DomainScrapeTarget target in _cache.ReadAllScrapeTargetsAsync(stoppingToken))
            {
                // Yield briefly while live client traffic is active so startup/backlog scrapes never contend with client queries.
                for (int yieldStep = 0; yieldStep < 30 && (_healthManager.HasActiveClientTraffic || _healthManager.IsClientQueryingDomain(target.Domain)); yieldStep++)
                {
                    if (!await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(100), stoppingToken))
                    {
                        return;
                    }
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

                // Inter-domain pacing delay to smooth upstream bursts when loading hundreds of startup domains.
                await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(50), stoppingToken);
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

        if (outcome == DnsScrapeOutcome.Skipped && _healthManager.HasActiveClientTraffic)
        {
            // Requeue at the tail without advancing the failure streak when yielded to a live client lookup.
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
    /// Fetches eligible priority domain refresh targets (using the 75%-elapsed / 10-minute-prior rule)
    /// and refreshes them with bounded concurrency under isolated internal scopes.
    /// </summary>
    /// <param name="stoppingToken">Host shutdown cancellation token.</param>
    /// <returns>A task completing when the current batch of priority refreshes settles.</returns>
    private async Task RefreshExpiringPriorityDomainsAsync(CancellationToken stoppingToken)
    {
        IReadOnlyList<PriorityDomainRefreshTarget> targets = _cache.GetPriorityRefreshTargets();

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
            if (acquired)
            {
                gate.Release();
            }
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

    /// <summary>
    /// Reads persisted priority domain names from <c>PRIORITY_DOMAINS.txt</c> in the working directory at startup,
    /// registers each valid domain on the Priority Domain List, and immediately enqueues each domain for full
    /// individual record-type scraping in the background worker.
    /// </summary>
    private void LoadAndScrapePriorityDomainsOnStartup()
    {
        string filePath = Path.Combine(Directory.GetCurrentDirectory(), PriorityDomainsFileName);
        if (!File.Exists(filePath))
        {
            return;
        }

        try
        {
            string[] lines = File.ReadAllLines(filePath);
            int loadedCount = 0;
            int queuedCount = 0;
            bool dnssecOk = _options.Dnssec.Enabled;

            foreach (string rawLine in lines)
            {
                string trimmed = rawLine.Trim();
                if (string.IsNullOrEmpty(trimmed) || trimmed.StartsWith('#'))
                {
                    continue;
                }

                if (!DnsNameUtil.TryParseWireLabels(trimmed, out _, out string? parseError))
                {
                    Log_PriorityFileInvalidDomain(trimmed, parseError ?? "Invalid domain syntax.");
                    continue;
                }

                if (_cache.PromoteToPriorityDomainList(trimmed))
                {
                    loadedCount++;
                }

                if (_cache.EnqueueDomainScrape(trimmed, qclass: 1, dnssecOk, bypassMaximizeCheck: true))
                {
                    queuedCount++;
                }
            }

            if (loadedCount > 0 || queuedCount > 0)
            {
                Log_PriorityFileLoaded(filePath, loadedCount, queuedCount);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log_PriorityFileReadFailed(ex, filePath, ex.Message);
        }
    }

    /// <summary>
    /// Atomically persists all domains currently promoted to the Priority Domain List to
    /// <c>PRIORITY_DOMAINS.txt</c> in the current working directory (one domain per line).
    /// </summary>
    private void PersistPriorityDomainsToDisk()
    {
        string targetPath = Path.Combine(Directory.GetCurrentDirectory(), PriorityDomainsFileName);
        string tempPath = $"{targetPath}.tmp";

        try
        {
            IReadOnlyList<string> domains = _cache.GetPriorityDomainsSnapshot();
            File.WriteAllLines(tempPath, domains);
            File.Move(tempPath, targetPath, overwrite: true);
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
