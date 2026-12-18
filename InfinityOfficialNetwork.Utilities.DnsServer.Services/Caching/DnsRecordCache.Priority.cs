#nullable enable

using System.Collections.Concurrent;
using System.Text;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Caching;

internal sealed partial class DnsRecordCache
{
    /// <summary>
    /// Increments the lifetime ticker for <paramref name="domainName"/>, records the observed query signature,
    /// promotes the domain to the Priority Domain List once the lifetime count meets or exceeds
    /// <see cref="DnsCachePriorityOptions.RequestThreshold"/>, seeds existing cached signatures, and enqueues
    /// a background zone scrape in the scrubber channel worker.
    /// </summary>
    /// <param name="domainName">Requested domain name.</param>
    /// <param name="qtype">Requested RR type code.</param>
    /// <param name="qclass">Requested DNS class code.</param>
    /// <param name="dnssecOk">Effective DNSSEC partition flag for refresh scheduling.</param>
    public void RecordDomainRequest(string domainName, ushort qtype, ushort qclass, bool dnssecOk)
    {
        if (string.IsNullOrWhiteSpace(domainName)) return;

        string norm = DnsNameUtil.NormalizeFqdn(domainName);
        long now = Environment.TickCount64;

        if (!_domainRequestTickers.ContainsKey(norm) && _domainRequestTickers.Count >= MaxTrackedDomains)
        {
            PruneNonPriorityDomainTrackers(now);
        }

        long newCount = _domainRequestTickers.AddOrUpdate(norm, 1L, static (_, current) => current + 1L);
        bool isPriority = _priorityDomains.ContainsKey(norm);

        // Track concrete query signatures (skip pseudo/RRSIG types) so pre-expiry refresh keeps all types active.
        RegisterObservedQueryForDomain(norm, qtype, qclass, dnssecOk, now, isPriority);

        Log_DomainRequestIncremented(norm, newCount);

        // Promote once ticker reaches or exceeds configured threshold (default 10; 0 or 1 promotes on 1st query)
        // and immediately trigger zone scraping exclusively for newly promoted priority domains.
        int promotionThreshold = Math.Max(1, _options.Cache.Priority.RequestThreshold);
        if (newCount >= promotionThreshold &&
            _priorityDomains.TryAdd(norm, now))
        {
            Interlocked.Increment(ref _priorityDomainsVersion);
            SeedObservedQueriesFromCache(norm, now);
            Log_PromotedPriorityDomain(norm, newCount, _options.Cache.Priority.RequestThreshold);

            if (_options.Cache.MaximizeNamespaceResponses && norm != ".")
            {
                ushort scrapeClass = qclass is 0 or 255 ? (ushort)1 : qclass;
                _ = EnqueueDomainScrape(norm, scrapeClass, dnssecOk);
            }
        }
    }

    /// <summary>
    /// Enqueues <paramref name="domainName"/> into the bounded channel-backed background scrape queue managed
    /// by the cache so <c>DnsCacheScrubberService</c> asynchronously scrapes all configured/zone record types for that
    /// exact domain without blocking client queries or recursing into subdomains.
    /// </summary>
    /// <param name="domainName">Normalized priority domain name.</param>
    /// <param name="qclass">16-bit DNS class code.</param>
    /// <param name="dnssecOk">Effective DNSSEC partition flag.</param>
    /// <param name="bypassMaximizeCheck">When <see langword="true"/>, bypasses <c>Cache.MaximizeNamespaceResponses</c> gating for startup priority pre-warming or retry requeues.</param>
    /// <param name="forceRequeue">When <see langword="true"/>, bypasses the scrape deduplication cooldown so a failed priority scrape is placed at the tail of the queue.</param>
    /// <returns><see langword="true"/> if newly queued; <see langword="false"/> if skipped or deduplicated.</returns>
    public bool EnqueueDomainScrape(
        string domainName,
        ushort qclass,
        bool dnssecOk,
        bool bypassMaximizeCheck = false,
        bool forceRequeue = false)
    {
        if ((!bypassMaximizeCheck && !_options.Cache.MaximizeNamespaceResponses) || string.IsNullOrWhiteSpace(domainName))
        {
            return false;
        }

        string norm = DnsNameUtil.NormalizeFqdn(domainName);
        if (norm == ".")
        {
            return false;
        }

        long now = Environment.TickCount64;
        var dk = new DomainKey(norm, qclass, dnssecOk);

        // Do not enqueue domains already covered by a live domain-wide NXDOMAIN proof.
        if (_nxDomains.TryGetValue(dk, out CachedRecordEntry? nxEntry) && now < nxEntry.ExpiresAtTicks)
        {
            return false;
        }

        long scrapeDedupWindowMs = Math.Max(0L, (long)_options.Cache.Scraping.DedupWindow.TotalMilliseconds);
        long assignedExpiry = now + scrapeDedupWindowMs;
        if (forceRequeue)
        {
            _scrapeCooldowns[dk] = assignedExpiry;
        }
        else
        {
            // Deduplicate concurrent bursts and rapid re-queues within configured cooldown using atomic CAS.
            while (true)
            {
                if (_scrapeCooldowns.TryGetValue(dk, out long eligibleAt))
                {
                    if (now < eligibleAt)
                    {
                        return false;
                    }

                    assignedExpiry = now + scrapeDedupWindowMs;
                    if (_scrapeCooldowns.TryUpdate(dk, assignedExpiry, eligibleAt))
                    {
                        break;
                    }
                }
                else
                {
                    assignedExpiry = now + scrapeDedupWindowMs;
                    if (_scrapeCooldowns.TryAdd(dk, assignedExpiry))
                    {
                        break;
                    }
                }
            }
        }

        var target = new DomainScrapeTarget(norm, qclass, dnssecOk);
        if (_scrapeQueue.Writer.TryWrite(target))
        {
            Log_EnqueuedDomainScrape(norm, DnsTypes.FormatClass(qclass), dnssecOk);
            return true;
        }

        // Roll back the cooldown stamp atomically when the bounded channel dropped the enqueue attempt.
        _scrapeCooldowns.TryRemove(new KeyValuePair<DomainKey, long>(dk, assignedExpiry));
        Log_ScrapeQueueFullDropped(norm);
        return false;
    }

    /// <summary>
    /// Streams queued <see cref="DomainScrapeTarget"/> items directly from the bounded channel for
    /// consumption by the dedicated scrubber background channel worker.
    /// </summary>
    /// <param name="cancellationToken">Service shutdown cancellation token.</param>
    /// <returns>Asynchronous stream of pending scrape targets.</returns>
    public IAsyncEnumerable<DomainScrapeTarget> ReadAllScrapeTargetsAsync(CancellationToken cancellationToken)
    {
        return _scrapeQueue.Reader.ReadAllAsync(cancellationToken);
    }


    /// <summary>
    /// Identifies priority-listed domain query tuples whose TTL has expired or reached the configured
    /// 75%-elapsed / 10-minute-prior threshold, scanning every priority domain for expiring cached entries first
    /// and advancing a persistent round-robin cursor for missing/unpopulated entries with exponential backoff on misses.
    /// </summary>
    /// <returns>Ordered list of targets ready for proactive background refresh.</returns>
    public IReadOnlyList<PriorityDomainRefreshTarget> GetPriorityRefreshTargets()
    {
        if (_priorityDomains.IsEmpty)
        {
            return Array.Empty<PriorityDomainRefreshTarget>();
        }

        string[] priorityList = _priorityDomains.Keys.ToArray();
        if (priorityList.Length == 0)
        {
            return Array.Empty<PriorityDomainRefreshTarget>();
        }

        Array.Sort(priorityList, StringComparer.Ordinal);
        int domainCount = priorityList.Length;
        int startIndex = (int)((uint)Volatile.Read(ref _priorityRefreshCursor) % (uint)domainCount);

        long now = Environment.TickCount64;
        int percentElapsed = Math.Clamp(_options.Cache.Priority.RefetchTtlPercentElapsed, 1, 99);
        long maxLeadMs = Math.Max(1, _options.Cache.Priority.RefetchMaxLeadTimeSeconds) * 1000L;
        int jitterMaxPercent = Math.Clamp(_options.Cache.Priority.RefreshJitterMaxPercent, 0, 25);
        long missingCooldownMs = Math.Max(1_000L, (long)_options.Cache.Priority.RefreshMissingCooldown.TotalMilliseconds);
        int maxTargetsPerCycle = _options.Cache.Priority.MaxRefreshTargetsPerCycle;
        bool defaultDnssecOk = _options.Dnssec.Enabled;

        var cachedTargets = new List<PriorityDomainRefreshTarget>();
        var missingTargets = new List<PriorityDomainRefreshTarget>();
        int missingCap = maxTargetsPerCycle > 0 ? maxTargetsPerCycle : int.MaxValue;
        int missingDomainsAdvanced = 0;

        for (int step = 0; step < domainCount; step++)
        {
            int idx = startIndex + step;
            if (idx >= domainCount)
            {
                idx -= domainCount;
            }

            string priorityDomain = priorityList[idx];
            var keysToCheck = new HashSet<ObservedQueryKey>();

            // Include observed live query tuples + cached authoritative positive/core tuples for this priority domain.
            if (_domainObservedQueries.TryGetValue(priorityDomain, out ConcurrentDictionary<ObservedQueryKey, long>? observed))
            {
                foreach (ObservedQueryKey obs in observed.Keys)
                {
                    if (obs.QType is 0 or 41 or 46 or 255) continue;
                    if (!_options.EnableIPv6 && obs.QType == 28) continue;
                    keysToCheck.Add(new ObservedQueryKey(obs.QType, obs.QClass, defaultDnssecOk));
                }
            }

            foreach (CacheKey domainKey in SnapshotKeysForDomain(priorityDomain))
            {
                if (domainKey.DnssecOk == defaultDnssecOk &&
                    domainKey.QType is not (0 or 41 or 46 or 255) &&
                    (_options.EnableIPv6 || domainKey.QType != 28) &&
                    _records.TryGetValue(domainKey, out CachedRecordEntry? domainEntry) &&
                    domainEntry.Credibility == CredibilityRank.Authoritative &&
                    (domainEntry.Kind == CachedResultKind.Positive ||
                     (domainEntry.Kind == CachedResultKind.NoData && IsCorePriorityObservedType(domainKey.QType))))
                {
                    keysToCheck.Add(new ObservedQueryKey(domainKey.QType, domainKey.QClass, defaultDnssecOk));
                }
            }

            if (keysToCheck.Count == 0)
            {
                keysToCheck.Add(new ObservedQueryKey(1, 1, defaultDnssecOk));
            }

            bool collectMissingForThisDomain = missingTargets.Count < missingCap;
            if (collectMissingForThisDomain)
            {
                missingDomainsAdvanced++;
            }

            foreach (ObservedQueryKey queryKey in keysToCheck)
            {
                var cacheKey = new CacheKey(priorityDomain, queryKey.QType, queryKey.QClass, queryKey.DnssecOk);

                if (_records.TryGetValue(cacheKey, out CachedRecordEntry? existing))
                {
                    long remainingMs = existing.ExpiresAtTicks - now;
                    long refreshLeadThresholdMs = ComputePriorityRefreshRemainingThresholdMs(
                        existing.EffectiveTtlMs,
                        percentElapsed,
                        maxLeadMs,
                        jitterMaxPercent,
                        cacheKey,
                        existing.ExpiresAtTicks);

                    if (remainingMs > refreshLeadThresholdMs)
                    {
                        continue;
                    }

                    if (_priorityRefreshHistory.TryGetValue(cacheKey, out RefreshCooldownState? hist))
                    {
                        long baseCooldownMs = ComputeCooldownMs(existing.EffectiveTtlMs);
                        long effectiveCooldownMs = hist.RefreshedForExpiresAtTicks == existing.ExpiresAtTicks
                            ? (remainingMs > 0
                                ? Math.Clamp(remainingMs / 3L, 1_500L, Math.Min(baseCooldownMs, 15_000L))
                                : Math.Min(baseCooldownMs, 10_000L))
                            : baseCooldownMs;

                        if (hist.ConsecutiveMisses > 0)
                        {
                            long failBackoff = effectiveCooldownMs << Math.Min(hist.ConsecutiveMisses - 1, 6);
                            effectiveCooldownMs = Math.Min(Math.Max(effectiveCooldownMs, failBackoff), 900_000L);
                        }

                        if (now - hist.LastAttemptTicks < effectiveCooldownMs)
                        {
                            continue;
                        }
                    }

                    cachedTargets.Add(new PriorityDomainRefreshTarget(
                        priorityDomain,
                        queryKey.QType,
                        queryKey.QClass,
                        queryKey.DnssecOk,
                        existing.ExpiresAtTicks,
                        remainingMs,
                        existing.EffectiveTtlMs));
                }
                else if (collectMissingForThisDomain && missingTargets.Count < missingCap)
                {
                    // Skip missing non-CNAME types when a fresh live CNAME entry covers the owner.
                    if (queryKey.QType is not (5 or 43 or 46 or 47 or 48 or 50 or 255) &&
                        _records.TryGetValue(new CacheKey(priorityDomain, 5, queryKey.QClass, queryKey.DnssecOk), out CachedRecordEntry? cnameCover) &&
                        cnameCover.Kind == CachedResultKind.Positive &&
                        cnameCover.IsCnameAlias &&
                        cnameCover.Records.Count > 0)
                    {
                        long cnameRemainingMs = cnameCover.ExpiresAtTicks - now;
                        long cnameThresholdMs = ComputePriorityRefreshRemainingThresholdMs(
                            cnameCover.EffectiveTtlMs,
                            percentElapsed,
                            maxLeadMs,
                            jitterMaxPercent,
                            new CacheKey(priorityDomain, 5, queryKey.QClass, queryKey.DnssecOk),
                            cnameCover.ExpiresAtTicks);

                        if (cnameRemainingMs > cnameThresholdMs)
                        {
                            continue;
                        }
                    }

                    // Skip missing record refresh when an active NXDOMAIN proof has not yet reached its refresh window.
                    var nxKey = new DomainKey(priorityDomain, queryKey.QClass, queryKey.DnssecOk);
                    if (_nxDomains.TryGetValue(nxKey, out CachedRecordEntry? nxEntry))
                    {
                        long nxRemainingMs = nxEntry.ExpiresAtTicks - now;
                        long nxRefreshThresholdMs = ComputePriorityRefreshRemainingThresholdMs(
                            nxEntry.EffectiveTtlMs,
                            percentElapsed,
                            maxLeadMs,
                            jitterMaxPercent,
                            cacheKey,
                            nxEntry.ExpiresAtTicks);

                        if (nxRemainingMs > nxRefreshThresholdMs)
                        {
                            continue;
                        }
                    }

                    if (_priorityRefreshHistory.TryGetValue(cacheKey, out RefreshCooldownState? hist))
                    {
                        long effectiveMissingCooldownMs = hist.ConsecutiveMisses <= 1
                            ? missingCooldownMs
                            : Math.Min(missingCooldownMs << Math.Min(hist.ConsecutiveMisses - 1, 7), 1_800_000L);

                        if (now - hist.LastAttemptTicks < effectiveMissingCooldownMs)
                        {
                            continue;
                        }
                    }

                    missingTargets.Add(new PriorityDomainRefreshTarget(
                        priorityDomain,
                        queryKey.QType,
                        queryKey.QClass,
                        queryKey.DnssecOk,
                        ExpiresAtTicks: 0,
                        RemainingMs: 0,
                        EffectiveTtlMs: 0));
                }
            }
        }

        if (missingDomainsAdvanced > 0)
        {
            Interlocked.Add(ref _priorityRefreshCursor, missingDomainsAdvanced);
        }

        // Order live cached/expiring targets by earliest remaining TTL first, then append cursor-rotated missing targets.
        if (cachedTargets.Count > 1)
        {
            cachedTargets.Sort(static (a, b) =>
            {
                int remCmp = a.RemainingMs.CompareTo(b.RemainingMs);
                return remCmp != 0 ? remCmp : string.CompareOrdinal(a.Domain, b.Domain);
            });
        }

        var targets = new List<PriorityDomainRefreshTarget>(Math.Min(
            maxTargetsPerCycle > 0 ? maxTargetsPerCycle : cachedTargets.Count + missingTargets.Count,
            cachedTargets.Count + missingTargets.Count));

        foreach (PriorityDomainRefreshTarget cached in cachedTargets)
        {
            targets.Add(cached);
            if (maxTargetsPerCycle > 0 && targets.Count >= maxTargetsPerCycle)
            {
                return targets;
            }
        }

        foreach (PriorityDomainRefreshTarget missing in missingTargets)
        {
            targets.Add(missing);
            if (maxTargetsPerCycle > 0 && targets.Count >= maxTargetsPerCycle)
            {
                return targets;
            }
        }

        return targets;
    }

    /// <summary>
    /// Computes the remaining-TTL millisecond threshold for triggering proactive priority refresh at either
    /// <paramref name="percentElapsed"/>% of TTL elapsed or <paramref name="maxLeadMs"/> prior to expiry,
    /// whichever occurs first (or strictly <paramref name="percentElapsed"/>% elapsed when total TTL is shorter than
    /// <paramref name="maxLeadMs"/>), optionally adding deterministic early-only jitter so synchronized cohorts spread smoothly.
    /// </summary>
    private static long ComputePriorityRefreshRemainingThresholdMs(
        long rawEffectiveTtlMs,
        int percentElapsed,
        long maxLeadMs,
        int jitterMaxPercent = 0,
        CacheKey? jitterKey = null,
        long generationTicks = 0)
    {
        long effectiveTtlMs = Math.Max(1000L, rawEffectiveTtlMs);
        long remainingTriggerByPctMs = (effectiveTtlMs * (100 - percentElapsed)) / 100L;
        long baseThresholdMs = effectiveTtlMs < maxLeadMs
            ? remainingTriggerByPctMs
            : Math.Max(maxLeadMs, remainingTriggerByPctMs);

        if (jitterMaxPercent <= 0 || jitterKey is null)
        {
            return baseThresholdMs;
        }

        long maxEarlyHeadroomMs = Math.Min(
            (effectiveTtlMs * jitterMaxPercent) / 100L,
            Math.Max(0L, (effectiveTtlMs - baseThresholdMs) / 2L));
        if (maxEarlyHeadroomMs <= 0)
        {
            return baseThresholdMs;
        }

        uint hash = ComputeDeterministicJitterHash(
            jitterKey.QName,
            jitterKey.QType,
            jitterKey.QClass,
            jitterKey.DnssecOk,
            generationTicks);
        long earlyOffsetMs = (long)((hash % 10_000u) / 10_000.0 * maxEarlyHeadroomMs);
        return Math.Min(effectiveTtlMs - 1000L, baseThresholdMs + earlyOffsetMs);
    }

    private static uint ComputeDeterministicJitterHash(
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        long generationTicks)
    {
        unchecked
        {
            uint h = 2166136261u;
            for (int i = 0; i < qname.Length; i++)
            {
                h ^= qname[i];
                h *= 16777619u;
            }

            h ^= qtype;
            h *= 16777619u;
            h ^= qclass;
            h *= 16777619u;
            h ^= dnssecOk ? 1u : 0u;
            h *= 16777619u;
            h ^= (uint)generationTicks;
            h *= 16777619u;
            h ^= (uint)(generationTicks >> 32);
            h *= 16777619u;
            return h;
        }
    }

    /// <summary>
    /// Stores the latest refresh attempt timestamp, outcome streak, and entry expiration generation for cooldown enforcement.
    /// </summary>
    /// <param name="target">Refreshed priority domain target.</param>
    /// <param name="nowTicks">Current monotonic millisecond tick count.</param>
    /// <param name="succeeded"><see langword="true"/> when upstream resolution succeeded; <see langword="false"/> to trigger exponential failure backoff.</param>
    public void MarkPriorityRefreshAttempt(PriorityDomainRefreshTarget target, long nowTicks, bool succeeded = true)
    {
        ArgumentNullException.ThrowIfNull(target);

        var key = new CacheKey(target.Domain, target.QType, target.QClass, target.DnssecOk);
        if (succeeded)
        {
            _priorityRefreshHistory[key] = new RefreshCooldownState(target.ExpiresAtTicks, nowTicks, ConsecutiveMisses: 0);
        }
        else
        {
            _priorityRefreshHistory.AddOrUpdate(
                key,
                _ => new RefreshCooldownState(target.ExpiresAtTicks, nowTicks, ConsecutiveMisses: 1),
                (_, prev) => new RefreshCooldownState(target.ExpiresAtTicks, nowTicks, Math.Min(prev.ConsecutiveMisses + 1, 16)));
        }
    }

    /// <summary>
    /// Explicitly registers <paramref name="domainName"/> on the Priority Domain List (e.g., when loaded from
    /// <c>PRIORITY_DOMAINS.txt</c> at startup), seeding any cached authoritative query signatures without requiring
    /// prior lifetime request count accumulation.
    /// </summary>
    /// <param name="domainName">Target domain name to promote.</param>
    /// <returns><see langword="true"/> if newly registered; <see langword="false"/> if invalid, root, or already listed.</returns>
    public bool PromoteToPriorityDomainList(string domainName)
    {
        if (string.IsNullOrWhiteSpace(domainName))
        {
            return false;
        }

        string norm = DnsNameUtil.NormalizeFqdn(domainName);
        if (norm == ".")
        {
            return false;
        }

        long now = Environment.TickCount64;
        if (_priorityDomains.TryAdd(norm, now))
        {
            Interlocked.Increment(ref _priorityDomainsVersion);
            SeedObservedQueriesFromCache(norm, now);
            Log_PromotedPriorityDomainFromFile(norm);
            return true;
        }

        return false;
    }

    private void RegisterObservedQueryForDomain(
        string norm,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        long now,
        bool isPriority)
    {
        if (qtype is 0 or 41 or 46 or 255)
        {
            return;
        }

        ConcurrentDictionary<ObservedQueryKey, long> observed = _domainObservedQueries.GetOrAdd(
            norm,
            static _ => new ConcurrentDictionary<ObservedQueryKey, long>());

        var obsKey = new ObservedQueryKey(qtype, qclass, dnssecOk);
        int limit = Math.Max(1, isPriority
            ? _options.Cache.Priority.MaxObservedQueryTypesForPriorityDomain
            : _options.Cache.Priority.MaxObservedQueryTypesPerDomain);
        if (observed.ContainsKey(obsKey) || observed.Count < limit)
        {
            observed[obsKey] = now;
        }
    }

    private void SeedObservedQueriesFromCache(string norm, long now)
    {
        foreach (CacheKey cacheKey in SnapshotKeysForDomain(norm))
        {
            if (_records.TryGetValue(cacheKey, out CachedRecordEntry? entry) &&
                entry.Credibility == CredibilityRank.Authoritative &&
                (entry.Kind == CachedResultKind.Positive ||
                 (entry.Kind == CachedResultKind.NoData && IsCorePriorityObservedType(cacheKey.QType))))
            {
                RegisterObservedQueryForDomain(norm, cacheKey.QType, cacheKey.QClass, cacheKey.DnssecOk, now, isPriority: true);
            }
        }
    }

    private static bool IsCorePriorityObservedType(ushort qtype) =>
        qtype is 1 or 2 or 5 or 6 or 12 or 15 or 16 or 28 or 33 or 64 or 65;

    /// <summary>
    /// Returns a sorted snapshot of all domain names currently promoted onto the Priority Domain List.
    /// </summary>
    /// <returns>Sorted priority domain list.</returns>
    public IReadOnlyList<string> GetPriorityDomainsSnapshot()
    {
        return _priorityDomains.Keys.OrderBy(k => k, StringComparer.Ordinal).ToList();
    }
}
