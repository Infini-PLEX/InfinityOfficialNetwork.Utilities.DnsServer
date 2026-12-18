#nullable enable

using System.IO;
using System.Net.Sockets;
using System.Threading.Channels;
using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Hosting;

internal sealed partial class DnsCacheScrubberService
{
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
            long initialDelayMs = UpstreamServerHealthManager.ToClampedMilliseconds(_options.Cache.Scraping.StartupInitialDelay);
            if (initialDelayMs > 0 && !await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(initialDelayMs), stoppingToken))
            {
                return;
            }

            int domainsPerMinute = _options.Cache.Scraping.MaxDomainsPerMinute;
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
    /// or deferring the domain for <see cref="DnsCacheScrapeOptions.FailureDeferralDuration"/> (default 10 minutes)
    /// once <see cref="DnsCacheScrapeOptions.MaxConsecutiveFailures"/> consecutive failures are observed.
    /// </summary>
    /// <param name="key">Composite domain/class/DO scrape key.</param>
    /// <param name="target">Original scrape queue target descriptor.</param>
    private void HandleFailedDomainScrape(
        (string Domain, ushort QClass, bool DnssecOk) key,
        DomainScrapeTarget target)
    {
        int maxConsecutive = Math.Max(1, _options.Cache.Scraping.MaxConsecutiveFailures);
        int streak = _consecutiveScrapeFailures.AddOrUpdate(key, 1, static (_, current) => current + 1);

        if (streak >= maxConsecutive)
        {
            _consecutiveScrapeFailures.TryRemove(key, out _);
            long deferMs = Math.Max(1000L, UpstreamServerHealthManager.ToClampedMilliseconds(_options.Cache.Scraping.FailureDeferralDuration));
            _deferredScrapes[key] = (UpstreamServerHealthManager.AddTickDurationClamped(Environment.TickCount64, deferMs), target);

            Log_DomainScrapeDeferredAfterFailures(
                target.Domain,
                streak,
                _options.Cache.Scraping.FailureDeferralDuration.TotalMinutes);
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
    /// <returns><see langword="true"/> when the cycle hit <c>Priority.MaxRefreshTargetsPerCycle</c> and more overdue targets may remain.</returns>
    private async Task<bool> RefreshExpiringPriorityDomainsAsync(CancellationToken stoppingToken)
    {
        IReadOnlyList<PriorityDomainRefreshTarget> targets = _cache.GetPriorityRefreshTargets();

        if (targets.Count == 0)
        {
            return false;
        }

        Log_PriorityTargetsFound(targets.Count);

        int workerCount = Math.Min(Math.Max(1, _options.Cache.Priority.MaxConcurrentRefreshes), targets.Count);
        int refreshRpm = _options.Cache.Priority.MaxRefreshesPerMinute;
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

        int maxPerCycle = _options.Cache.Priority.MaxRefreshTargetsPerCycle;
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
        string configured = string.IsNullOrWhiteSpace(_options.Cache.Priority.FilePath)
            ? "PRIORITY_DOMAINS.txt"
            : _options.Cache.Priority.FilePath.Trim();

        return Path.IsPathRooted(configured)
            ? configured
            : Path.Combine(Directory.GetCurrentDirectory(), configured);
    }

    /// <summary>
    /// Asynchronously loads persisted priority domain names from <see cref="DnsCachePriorityOptions.FilePath"/>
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

            long initialDelayMs = UpstreamServerHealthManager.ToClampedMilliseconds(_options.Cache.Scraping.StartupInitialDelay);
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
    /// Atomically persists the Priority Domain List to <see cref="DnsCachePriorityOptions.FilePath"/>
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
}
