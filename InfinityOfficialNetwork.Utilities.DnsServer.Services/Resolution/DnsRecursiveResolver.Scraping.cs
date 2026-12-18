#nullable enable

using System.Collections.Concurrent;
using System.Net;
using System.Threading.Channels;
using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

internal sealed partial class DnsRecursiveResolver
{
    /// <summary>
    /// Refreshes an expiring or expired RRSet on a priority-listed domain in the background without incrementing
    /// lifetime domain request tickers or consuming background scrape RPM quota, performing full DNSSEC validation before updating the cache.
    /// </summary>
    /// <param name="domainName">Priority domain name to refresh.</param>
    /// <param name="qtype">16-bit RR type code to refresh.</param>
    /// <param name="qclass">16-bit DNS class code.</param>
    /// <param name="dnssecOk">Effective DNSSEC partition flag.</param>
    /// <param name="cancellationToken">Scrubber shutdown cancellation token.</param>
    /// <returns><see langword="true"/> if upstream resolution succeeded cleanly; <see langword="false"/> on failure or timeout.</returns>
    public async Task<bool> RefreshCachedRecordAsync(
        string domainName,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        CancellationToken cancellationToken)
    {
        if (!_options.EnableIPv6 && qtype == 28)
        {
            return true;
        }

        string normalized = DnsNameUtil.NormalizeFqdn(domainName);
        if (_options.Resolution.EnableSpecialUseLocalDomains &&
            DnsSpecialUseHandler.TryResolveSpecialUseDomain(new DnsQuerySpec(normalized, qtype, qclass), normalized, _options.EnableIPv6, _options.Dnssec.Enabled, out _))
        {
            return true;
        }

        long resId = Interlocked.Increment(ref _nextResolutionSeq);
        using IDisposable scope = DnsRequestContextAccessor.Push(
            _logger,
            ("ResolutionId", resId),
            ("ResolutionMode", _options.Resolution.Mode),
            ("ResolveTarget", normalized),
            ("ResolveType", DnsTypes.FormatRecordType(qtype)));

        using IDisposable priorityScope = UpstreamRequestContext.BeginScope(UpstreamRequestPriority.BackgroundRefresh);
        using var budgetCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budgetCts.CancelAfter(_options.Resolution.QueryBudget);

        bool effectiveDnssecOk = _options.Dnssec.Enabled && dnssecOk;
        var activeNs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            SingleFlightResult refreshed = await ExecuteModeLookupAsync(
                normalized,
                qtype,
                qclass,
                nsDepth: 0,
                useEdns: true,
                dnssecOk: effectiveDnssecOk,
                _options.Upstream.QueryTimeout,
                activeNs,
                budgetCts.Token,
                checkingDisabled: false,
                skipDnssecValidation: false,
                skipCacheStore: false,
                harvestSupplementary: true,
                isScrapeRequest: false);

            // Chase returned CNAME/DNAME aliases cleanly if the terminal requested RRSet was not included inline.
            if (!refreshed.IsFailure &&
                refreshed.Message.EffectiveResponseCode == 0 &&
                refreshed.Message.DnssecStatus != DnssecStatus.Bogus &&
                qtype is not (5 or 43 or 46 or 47 or 48 or 50 or 255) &&
                !refreshed.Message.Answers.Any(r =>
                    DnsNameUtil.NormalizeFqdn(r.Name) == normalized &&
                    r.Type == qtype))
            {
                string terminalAlias = ResolveTerminalAliasTarget(normalized, refreshed.Message.Answers);
                if (!string.Equals(terminalAlias, normalized, StringComparison.Ordinal))
                {
                    await ResolveWithChasingAsync(
                        new DnsQuerySpec(terminalAlias, qtype, qclass),
                        nsDepth: 0,
                        useEdns: true,
                        effectiveDnssecOk: effectiveDnssecOk,
                        clientDnssecOk: effectiveDnssecOk,
                        checkingDisabled: false,
                        _options.Upstream.QueryTimeout,
                        activeNs,
                        new ResolutionMetrics(),
                        budgetCts.Token);
                }
            }

            Log_PriorityRefreshCompleted(
                normalized,
                DnsTypes.FormatRecordType(qtype),
                DnsTypes.FormatRCode(refreshed.Message.EffectiveResponseCode),
                refreshed.Message.DnssecStatus,
                refreshed.NetworkQueries,
                refreshed.LastResponder?.ToString() ?? "none",
                refreshed.IsFailure);

            return !refreshed.IsFailure && refreshed.Message.DnssecStatus != DnssecStatus.Bogus;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            Log_PriorityRefreshTimedOut(normalized, DnsTypes.FormatRecordType(qtype));
            return false;
        }
    }

    /// <summary>
    /// Enumerates zone RR types for a priority domain (via configured seed list plus NSEC type-bitmap discovery),
    /// queries core delegation-warming types sequentially before querying secondary uncached RR types with bounded concurrency,
    /// yields/preempts cleanly when live client traffic arrives for the domain, and returns an explicit
    /// <see cref="DnsScrapeOutcome"/> for retry/deferral tracking.
    /// </summary>
    /// <param name="domainName">Target priority domain name to enumerate and scrape.</param>
    /// <param name="qclass">16-bit DNS class code.</param>
    /// <param name="dnssecOk">Effective DNSSEC partition flag.</param>
    /// <param name="cancellationToken">Scrubber shutdown cancellation token.</param>
    /// <returns>Outcome classifying success, confirmed NXDOMAIN, skipped, or complete upstream failure.</returns>
    public async Task<DnsScrapeOutcome> ScrapeDomainAllTypesAsync(
        string domainName,
        ushort qclass,
        bool dnssecOk,
        CancellationToken cancellationToken)
    {
        string normalized = DnsNameUtil.NormalizeFqdn(domainName);
        if (normalized == ".")
        {
            return DnsScrapeOutcome.Skipped;
        }

        if (_options.Resolution.EnableSpecialUseLocalDomains &&
            DnsSpecialUseHandler.TryResolveSpecialUseDomain(new DnsQuerySpec(normalized, 1, qclass), normalized, _options.EnableIPv6, _options.Dnssec.Enabled, out _))
        {
            return DnsScrapeOutcome.Skipped;
        }

        if (_healthManager.IsClientQueryingDomain(normalized))
        {
            return DnsScrapeOutcome.PreemptedByClient;
        }

        bool effectiveDnssecOk = _options.Dnssec.Enabled && dnssecOk;

        if (_cache.TryGetNxDomain(normalized, qclass, effectiveDnssecOk, out _))
        {
            Log_DomainScrapeNxDomainStop(normalized);
            return DnsScrapeOutcome.NxDomain;
        }

        // Build candidate zone RR-type list starting from configured seed types and any already-cached NSEC bitmap.
        var scheduledTypes = new List<ushort>();
        var seenTypes = new HashSet<ushort>();

        void TryScheduleType(ushort rrType)
        {
            if (rrType is 0 or 41 or 46 or 47 or 50 or 249 or 250 or 251 or 252 or 253 or 254 or 255)
            {
                return;
            }
            if (!_options.EnableIPv6 && rrType == 28)
            {
                return;
            }
            if (!effectiveDnssecOk && rrType is 43 or 48 or 51 or 59 or 60)
            {
                return;
            }
            if (seenTypes.Add(rrType))
            {
                scheduledTypes.Add(rrType);
            }
        }

        foreach (string typeText in _options.Cache.Scraping.Types)
        {
            if (DnsTypes.TryParseRecordType(typeText, out ushort rrType))
            {
                TryScheduleType(rrType);
            }
        }

        // Decode any already-cached NSEC TypeBitMaps for this exact owner to enumerate domain-specific RR types.
        if (effectiveDnssecOk &&
            _cache.TryGetEntry(normalized, 47, qclass, dnssecOk: true, out CachedRecordResult? cachedNsec) &&
            cachedNsec!.Kind == CachedResultKind.Positive)
        {
            foreach (DnsResourceRecord rr in cachedNsec.Records)
            {
                if (rr.Type == 47 &&
                    rr.ParsedData is NsecRecordData nsecData &&
                    string.Equals(DnsNameUtil.NormalizeFqdn(rr.Name), normalized, StringComparison.Ordinal))
                {
                    foreach (ushort mappedType in DnssecCanonicalizer.DecodeTypeBitmap(nsecData.TypeBitMaps))
                    {
                        TryScheduleType(mappedType);
                    }
                }
            }
        }

        using IDisposable priorityScope = UpstreamRequestContext.BeginScope(UpstreamRequestPriority.BackgroundScrape);
        long resId = Interlocked.Increment(ref _nextResolutionSeq);
        using IDisposable scope = DnsRequestContextAccessor.Push(
            _logger,
            ("ResolutionId", resId),
            ("ResolutionMode", _options.Resolution.Mode),
            ("ResolveTarget", normalized),
            ("ResolveType", "SCRAPE"));

        long startTicks = Environment.TickCount64;
        long timeoutMs = Math.Clamp(UpstreamServerHealthManager.ToClampedMilliseconds(_options.Cache.Scraping.Timeout), 1000L, int.MaxValue);
        using var scrapeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        scrapeCts.CancelAfter(TimeSpan.FromMilliseconds(timeoutMs));

        int attemptedTypes = 0;
        int succeededTypes = 0;
        int totalQueries = 0;
        int observedNxDomain = 0;
        int preemptedByClient = 0;
        int consecutiveUpstreamFailures = 0;

        // Warm core primary RR types sequentially first (A, optional AAAA, NS) so zone delegations & DNSSEC keys cache cleanly
        // before any NSEC probe or secondary RR fan-out runs.
        var primaryCandidates = new List<ushort>(3);
        if (scheduledTypes.Contains(1)) primaryCandidates.Add(1);
        if (_options.EnableIPv6 && scheduledTypes.Contains(28)) primaryCandidates.Add(28);
        if (scheduledTypes.Contains(2)) primaryCandidates.Add(2);

        foreach (ushort primaryType in primaryCandidates)
        {
            if (_healthManager.IsClientQueryingDomain(normalized))
            {
                return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.PreemptedByClient;
            }
            if (scrapeCts.IsCancellationRequested)
            {
                return Volatile.Read(ref succeededTypes) > 0
                    ? DnsScrapeOutcome.Success
                    : (cancellationToken.IsCancellationRequested || Volatile.Read(ref attemptedTypes) == 0 ? DnsScrapeOutcome.Skipped : DnsScrapeOutcome.Failed);
            }

            if (_cache.TryGetEntry(normalized, primaryType, qclass, effectiveDnssecOk, out CachedRecordResult? cachedPrimary))
            {
                if (cachedPrimary!.Kind == CachedResultKind.NxDomain)
                {
                    Log_DomainScrapeNxDomainStop(normalized);
                    return DnsScrapeOutcome.NxDomain;
                }
                continue;
            }

            if (_healthManager.IsClientTrafficRecentlyActive())
            {
                _ = await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(75), scrapeCts.Token);
                if (_healthManager.IsClientQueryingDomain(normalized))
                {
                    return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.PreemptedByClient;
                }
                if (scrapeCts.IsCancellationRequested)
                {
                    return Volatile.Read(ref succeededTypes) > 0
                        ? DnsScrapeOutcome.Success
                        : (cancellationToken.IsCancellationRequested || Volatile.Read(ref attemptedTypes) == 0 ? DnsScrapeOutcome.Skipped : DnsScrapeOutcome.Failed);
                }
            }

            Interlocked.Increment(ref attemptedTypes);
            SingleFlightResult primaryStep = await ExecuteModeLookupAsync(
                normalized,
                primaryType,
                qclass,
                nsDepth: 0,
                useEdns: true,
                dnssecOk: effectiveDnssecOk,
                _options.Upstream.QueryTimeout,
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                scrapeCts.Token,
                checkingDisabled: false,
                skipDnssecValidation: false,
                skipCacheStore: false,
                harvestSupplementary: false,
                isScrapeRequest: true);

            Interlocked.Add(ref totalQueries, primaryStep.NetworkQueries);

            if (_healthManager.IsClientQueryingDomain(normalized))
            {
                return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.PreemptedByClient;
            }
            if (cancellationToken.IsCancellationRequested)
            {
                return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.Skipped;
            }

            if (scrapeCts.IsCancellationRequested)
            {
                long abortMs = Math.Max(0L, Environment.TickCount64 - startTicks);
                Log_DomainScrapeCompleted(normalized, Volatile.Read(ref succeededTypes), totalQueries, abortMs);
                return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.Failed;
            }

            if (primaryStep.IsFailure)
            {
                Log_DomainScrapeTypeFailed(normalized, DnsTypes.FormatRecordType(primaryType), "UpstreamFailure", primaryStep.ErrorReason ?? "failed");
                int fails = Interlocked.Increment(ref consecutiveUpstreamFailures);
                int maxPrimaryFails = Math.Max(1, _options.Cache.Scraping.MaxPrimaryTypeFailures);
                if (fails >= maxPrimaryFails && Volatile.Read(ref succeededTypes) == 0)
                {
                    Log_DomainScrapeAbortedDueToUnreachableServers(normalized, fails);
                    long abortMs = Math.Max(0L, Environment.TickCount64 - startTicks);
                    Log_DomainScrapeCompleted(normalized, 0, totalQueries, abortMs);
                    return DnsScrapeOutcome.Failed;
                }
                continue;
            }

            Interlocked.Increment(ref succeededTypes);
            Interlocked.Exchange(ref consecutiveUpstreamFailures, 0);

            if (primaryStep.Message.EffectiveResponseCode == 3 &&
                primaryStep.Message.Answers.Count == 0 &&
                primaryStep.Message.DnssecStatus != DnssecStatus.Bogus)
            {
                Log_DomainScrapeNxDomainStop(normalized);
                long nxElapsed = Math.Max(0L, Environment.TickCount64 - startTicks);
                Log_DomainScrapeCompleted(normalized, Volatile.Read(ref succeededTypes), totalQueries, nxElapsed);
                return DnsScrapeOutcome.NxDomain;
            }
        }

        // Phase 1: Probe NSEC (47) when DNSSEC-OK is active and uncached to enumerate the domain's authoritative RRset bitmap.
        // Do not advance consecutiveUpstreamFailures if NSEC is rejected (e.g., NSEC3/unsigned authoritative zones).
        if (effectiveDnssecOk &&
            !_cache.TryGetEntry(normalized, 47, qclass, dnssecOk: true, out _) &&
            !scrapeCts.IsCancellationRequested &&
            !_healthManager.IsClientQueryingDomain(normalized))
        {
            if (_healthManager.IsClientTrafficRecentlyActive())
            {
                _ = await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(75), scrapeCts.Token);
            }

            if (!scrapeCts.IsCancellationRequested && _healthManager.IsClientQueryingDomain(normalized))
            {
                return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.PreemptedByClient;
            }
            if (!scrapeCts.IsCancellationRequested && !_healthManager.IsClientQueryingDomain(normalized))
            {
                Interlocked.Increment(ref attemptedTypes);

            SingleFlightResult nsecProbe = await ExecuteModeLookupAsync(
                normalized,
                qtype: 47,
                qclass,
                nsDepth: 0,
                useEdns: true,
                dnssecOk: true,
                _options.Upstream.QueryTimeout,
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                scrapeCts.Token,
                checkingDisabled: false,
                skipDnssecValidation: false,
                skipCacheStore: false,
                harvestSupplementary: false,
                isScrapeRequest: true);

            Interlocked.Add(ref totalQueries, nsecProbe.NetworkQueries);

            if (_healthManager.IsClientQueryingDomain(normalized))
            {
                return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.PreemptedByClient;
            }
            if (cancellationToken.IsCancellationRequested)
            {
                return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.Skipped;
            }

            if (scrapeCts.IsCancellationRequested)
            {
                long abortMs = Math.Max(0L, Environment.TickCount64 - startTicks);
                Log_DomainScrapeCompleted(normalized, Volatile.Read(ref succeededTypes), totalQueries, abortMs);
                return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.Failed;
            }

            if (nsecProbe.IsFailure)
            {
                Log_DomainScrapeTypeFailed(normalized, "NSEC", "UpstreamFailure", nsecProbe.ErrorReason ?? "failed");
            }
            else
            {
                Interlocked.Increment(ref succeededTypes);
                Interlocked.Exchange(ref consecutiveUpstreamFailures, 0);

                if (nsecProbe.Message.EffectiveResponseCode == 3 &&
                    nsecProbe.Message.Answers.Count == 0 &&
                    nsecProbe.Message.DnssecStatus != DnssecStatus.Bogus)
                {
                    Log_DomainScrapeNxDomainStop(normalized);
                    long nxElapsed = Math.Max(0L, Environment.TickCount64 - startTicks);
                    Log_DomainScrapeCompleted(normalized, Volatile.Read(ref succeededTypes), totalQueries, nxElapsed);
                    return DnsScrapeOutcome.NxDomain;
                }

                int addedFromNsec = 0;
                foreach (DnsResourceRecord rr in nsecProbe.Message.Answers.Concat(nsecProbe.Message.Authorities))
                {
                    if (rr.Type == 47 &&
                        rr.ParsedData is NsecRecordData nsecData &&
                        string.Equals(DnsNameUtil.NormalizeFqdn(rr.Name), normalized, StringComparison.Ordinal))
                    {
                        foreach (ushort mappedType in DnssecCanonicalizer.DecodeTypeBitmap(nsecData.TypeBitMaps))
                        {
                            int before = scheduledTypes.Count;
                            TryScheduleType(mappedType);
                            if (scheduledTypes.Count > before)
                            {
                                addedFromNsec++;
                            }
                        }
                    }
                }

                if (addedFromNsec > 0)
                {
                    Log_DomainScrapeDecodedNsecTypes(normalized, addedFromNsec, scheduledTypes.Count);
                }
            }
            }
        }

        // Filter out RR types already present in cache or short-circuit if NXDOMAIN was cached.
        var typesToScrape = new List<ushort>(scheduledTypes.Count);
        foreach (ushort rrType in scheduledTypes)
        {
            if (_cache.TryGetEntry(normalized, rrType, qclass, effectiveDnssecOk, out CachedRecordResult? cached))
            {
                if (cached!.Kind == CachedResultKind.NxDomain)
                {
                    Log_DomainScrapeNxDomainStop(normalized);
                    return DnsScrapeOutcome.NxDomain;
                }
                continue;
            }

            typesToScrape.Add(rrType);
        }

        if (typesToScrape.Count == 0)
        {
            return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.Skipped;
        }

        Log_DomainScrapeStarting(typesToScrape.Count, normalized, timeoutMs);

        // Phase 2: Query remaining uncached RR types via bounded workers while yielding to active client traffic.
        int workerCount = Math.Min(Math.Max(1, _options.Cache.Scraping.MaxTypeWorkersPerDomain), typesToScrape.Count);
        int maxSecondaryFails = Math.Max(1, _options.Cache.Scraping.MaxSecondaryTypeFailures);
        int nextIndex = -1;
        var workerTasks = new Task[workerCount];

        for (int w = 0; w < workerCount; w++)
        {
            workerTasks[w] = Task.Run(async () =>
            {
                while (!scrapeCts.IsCancellationRequested &&
                       Volatile.Read(ref observedNxDomain) == 0)
                {
                    if (_healthManager.IsClientQueryingDomain(normalized))
                    {
                        Interlocked.Exchange(ref preemptedByClient, 1);
                        break;
                    }

                    int index = Interlocked.Increment(ref nextIndex);
                    if (index >= typesToScrape.Count)
                    {
                        break;
                    }

                    ushort hType = typesToScrape[index];
                    if (_cache.TryGetEntry(normalized, hType, qclass, effectiveDnssecOk, out _))
                    {
                        continue;
                    }

                    if (_healthManager.IsClientTrafficRecentlyActive())
                    {
                        _ = await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(75), scrapeCts.Token);
                        if (_healthManager.IsClientQueryingDomain(normalized))
                        {
                            Interlocked.Exchange(ref preemptedByClient, 1);
                            break;
                        }
                        if (scrapeCts.IsCancellationRequested)
                        {
                            break;
                        }
                    }

                    Interlocked.Increment(ref attemptedTypes);

                    SingleFlightResult step = await ExecuteModeLookupAsync(
                        normalized,
                        hType,
                        qclass,
                        nsDepth: 0,
                        useEdns: true,
                        dnssecOk: effectiveDnssecOk,
                        _options.Upstream.QueryTimeout,
                        new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                        scrapeCts.Token,
                        checkingDisabled: false,
                        skipDnssecValidation: false,
                        skipCacheStore: false,
                        harvestSupplementary: false,
                        isScrapeRequest: true);

                    Interlocked.Add(ref totalQueries, step.NetworkQueries);

                    if (_healthManager.IsClientQueryingDomain(normalized))
                    {
                        Interlocked.Exchange(ref preemptedByClient, 1);
                        break;
                    }
                    if (scrapeCts.IsCancellationRequested)
                    {
                        break;
                    }

                    if (step.IsFailure)
                    {
                        Log_DomainScrapeTypeFailed(normalized, DnsTypes.FormatRecordType(hType), "UpstreamFailure", step.ErrorReason ?? "failed");
                        int fails = Interlocked.Increment(ref consecutiveUpstreamFailures);
                        if (fails >= maxSecondaryFails && Volatile.Read(ref succeededTypes) == 0)
                        {
                            Log_DomainScrapeAbortedDueToUnreachableServers(normalized, fails);
                            try { scrapeCts.Cancel(); } catch (ObjectDisposedException) { }
                        }
                        continue;
                    }

                    Interlocked.Increment(ref succeededTypes);
                    Interlocked.Exchange(ref consecutiveUpstreamFailures, 0);

                    // Short-circuit remaining RR types if domain-wide NXDOMAIN is observed without CNAME/DNAME answers.
                    if (step.Message.EffectiveResponseCode == 3 &&
                        step.Message.Answers.Count == 0 &&
                        step.Message.DnssecStatus != DnssecStatus.Bogus)
                    {
                        if (Interlocked.Exchange(ref observedNxDomain, 1) == 0)
                        {
                            Log_DomainScrapeNxDomainStop(normalized);
                            try { scrapeCts.Cancel(); } catch (ObjectDisposedException) { }
                        }
                        break;
                    }
                }
            }, CancellationToken.None);
        }

        await Task.WhenAll(workerTasks);

        long elapsedMs = Math.Max(0L, Environment.TickCount64 - startTicks);
        int finalSucceeded = Volatile.Read(ref succeededTypes);
        int finalAttempted = Volatile.Read(ref attemptedTypes);
        Log_DomainScrapeCompleted(normalized, finalSucceeded, Volatile.Read(ref totalQueries), elapsedMs);

        if (Volatile.Read(ref observedNxDomain) != 0)
        {
            return DnsScrapeOutcome.NxDomain;
        }

        if (finalSucceeded > 0)
        {
            return DnsScrapeOutcome.Success;
        }

        if (Volatile.Read(ref preemptedByClient) != 0 || _healthManager.IsClientQueryingDomain(normalized))
        {
            return DnsScrapeOutcome.PreemptedByClient;
        }

        return finalAttempted > 0 ? DnsScrapeOutcome.Failed : DnsScrapeOutcome.Skipped;
    }
}
