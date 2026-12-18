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
    /// Scans all cache dictionaries and atomically compare-and-removes expired entries, also pruning stale cooldown histories.
    /// </summary>
    /// <returns>Total number of expired entries removed across record, NXDOMAIN, and delegation partitions.</returns>
    public int ScrubExpiredEntries()
    {
        long now = Environment.TickCount64;
        int removed = 0;

        // Sweep positive/NODATA record cache using value-matched TryRemove so live concurrent updates are preserved.
        foreach (KeyValuePair<CacheKey, CachedRecordEntry> kvp in _records)
        {
            if (now >= kvp.Value.ExpiresAtTicks &&
                TryRemoveRecord(new KeyValuePair<CacheKey, CachedRecordEntry>(kvp.Key, kvp.Value)))
            {
                removed++;
            }
        }

        // Sweep NXDOMAIN negative cache atomically.
        foreach (KeyValuePair<DomainKey, CachedRecordEntry> kvp in _nxDomains)
        {
            if (now >= kvp.Value.ExpiresAtTicks &&
                _nxDomains.TryRemove(new KeyValuePair<DomainKey, CachedRecordEntry>(kvp.Key, kvp.Value)))
            {
                removed++;
            }
        }

        // Sweep delegation cache atomically.
        foreach (KeyValuePair<string, CachedDelegationEntry> kvp in _delegations)
        {
            if (now >= kvp.Value.ExpiresAtTicks &&
                _delegations.TryRemove(new KeyValuePair<string, CachedDelegationEntry>(kvp.Key, kvp.Value)))
            {
                removed++;
            }
        }

        // Prune old priority refresh tracking entries no longer corresponding to active priorities/expiries.
        long refreshHistoryRetentionMs = Math.Max(0L, (long)_options.Cache.Priority.RefreshHistoryRetention.TotalMilliseconds);
        foreach (KeyValuePair<CacheKey, RefreshCooldownState> kvp in _priorityRefreshHistory)
        {
            if (now - kvp.Value.LastAttemptTicks > refreshHistoryRetentionMs &&
                !_records.ContainsKey(kvp.Key))
            {
                _priorityRefreshHistory.TryRemove(new KeyValuePair<CacheKey, RefreshCooldownState>(kvp.Key, kvp.Value));
            }
        }

        // Prune expired domain scrape deduplication cooldown timestamps.
        foreach (KeyValuePair<DomainKey, long> kvp in _scrapeCooldowns)
        {
            if (now >= kvp.Value)
            {
                _scrapeCooldowns.TryRemove(new KeyValuePair<DomainKey, long>(kvp.Key, kvp.Value));
            }
        }

        // Prune stale per-domain observed-query maps for non-priority domains to prevent random-subdomain heap growth.
        int observedPruneThreshold = Math.Max(100, _options.Cache.ObservedQueryPruneThreshold);
        long observedStaleMs = Math.Max(1_000L, (long)_options.Cache.ObservedQueryStaleDuration.TotalMilliseconds);
        if (_domainObservedQueries.Count > observedPruneThreshold)
        {
            foreach (KeyValuePair<string, ConcurrentDictionary<ObservedQueryKey, long>> kvp in _domainObservedQueries)
            {
                if (_priorityDomains.ContainsKey(kvp.Key))
                {
                    continue;
                }

                long newestObserved = 0;
                foreach (long obsTicks in kvp.Value.Values)
                {
                    if (obsTicks > newestObserved)
                    {
                        newestObserved = obsTicks;
                    }
                }

                if (now - newestObserved > observedStaleMs)
                {
                    _domainObservedQueries.TryRemove(new KeyValuePair<string, ConcurrentDictionary<ObservedQueryKey, long>>(kvp.Key, kvp.Value));
                }
            }
        }

        if (_domainRequestTickers.Count > MaxTrackedDomains)
        {
            PruneNonPriorityDomainTrackers(now);
        }

        return removed;
    }


    /// <summary>
    /// Handles record/NXDOMAIN cache overflow above <see cref="DnsCacheOptions.MaxRecordEntries"/> by first sweeping
    /// genuinely expired entries and then evicting the <see cref="DnsCacheOptions.LruEvictionBatchSize"/> entries accessed furthest
    /// back in time using an O(N log 1000) bounded heap and atomic compare-and-remove.
    /// </summary>
    /// <param name="now">Current monotonic millisecond tick count.</param>
    private void EvictRecordOverflowBatch(long now)
    {
        // Prevent concurrent writer threads from triggering duplicate simultaneous LRU batch sweeps.
        if (Interlocked.CompareExchange(ref _recordEvictionInProgress, 1, 0) != 0)
        {
            return;
        }

        try
        {
            int limit = _options.Cache.MaxRecordEntries;
            if ((_records.Count + _nxDomains.Count) < limit)
            {
                return;
            }

            // Pass 1: Sweep genuinely expired entries from both record and NXDOMAIN partitions atomically.
            int expiredRemoved = 0;
            foreach (KeyValuePair<CacheKey, CachedRecordEntry> kvp in _records)
            {
                if (now >= kvp.Value.ExpiresAtTicks && TryRemoveRecord(kvp))
                {
                    expiredRemoved++;
                }
            }

            foreach (KeyValuePair<DomainKey, CachedRecordEntry> kvp in _nxDomains)
            {
                if (now >= kvp.Value.ExpiresAtTicks && _nxDomains.TryRemove(kvp))
                {
                    expiredRemoved++;
                }
            }

            // Pass 2: If total entries remain at/above limit, evict least-recently-used entries in configured batch sizes.
            int lruBatchSize = Math.Max(1, _options.Cache.LruEvictionBatchSize);
            int lruRemoved = 0;
            int safetyPasses = 0;
            while ((_records.Count + _nxDomains.Count) >= limit && safetyPasses < 4)
            {
                safetyPasses++;

                // Maintain a bounded max-heap keyed by descending LastAccessedTicks so the top holds the newest
                // among the oldest-accessed entries across _records and _nxDomains without sign negation.
                var oldestHeap = new PriorityQueue<(bool IsNx, object Key, CachedRecordEntry Value), long>(
                    lruBatchSize + 1,
                    DescendingLongComparer);

                void ConsiderCandidate(bool isNx, object keyObj, CachedRecordEntry value)
                {
                    long lastUsed = value.LastAccessedTicks;
                    if (oldestHeap.Count < lruBatchSize)
                    {
                        oldestHeap.Enqueue((isNx, keyObj, value), lastUsed);
                    }
                    else if (oldestHeap.TryPeek(out _, out long newestInBatch) && lastUsed < newestInBatch)
                    {
                        oldestHeap.EnqueueDequeue((isNx, keyObj, value), lastUsed);
                    }
                }

                void CollectOldestCandidates(bool includePriority)
                {
                    foreach (KeyValuePair<CacheKey, CachedRecordEntry> kvp in _records)
                    {
                        if (!includePriority && _priorityDomains.ContainsKey(kvp.Key.QName))
                        {
                            continue;
                        }
                        ConsiderCandidate(false, kvp.Key, kvp.Value);
                    }

                    foreach (KeyValuePair<DomainKey, CachedRecordEntry> kvp in _nxDomains)
                    {
                        if (!includePriority && _priorityDomains.ContainsKey(kvp.Key.QName))
                        {
                            continue;
                        }
                        ConsiderCandidate(true, kvp.Key, kvp.Value);
                    }
                }

                // Prefer evicting non-priority entries before touching priority-listed domain records.
                CollectOldestCandidates(includePriority: false);
                if (oldestHeap.Count == 0)
                {
                    CollectOldestCandidates(includePriority: true);
                }

                if (oldestHeap.Count == 0)
                {
                    break;
                }

                int removedInBatch = 0;
                while (oldestHeap.TryDequeue(out (bool IsNx, object Key, CachedRecordEntry Value) victim, out _))
                {
                    bool deleted = victim.IsNx
                        ? _nxDomains.TryRemove(new KeyValuePair<DomainKey, CachedRecordEntry>((DomainKey)victim.Key, victim.Value))
                        : TryRemoveRecord(new KeyValuePair<CacheKey, CachedRecordEntry>((CacheKey)victim.Key, victim.Value));

                    if (deleted)
                    {
                        removedInBatch++;
                    }
                }

                lruRemoved += removedInBatch;
                if (removedInBatch == 0)
                {
                    break;
                }
            }

            Log_EvictedCacheOverflowBatch(
                expiredRemoved + lruRemoved,
                expiredRemoved,
                lruRemoved,
                _records.Count + _nxDomains.Count,
                limit);
        }
        finally
        {
            Volatile.Write(ref _recordEvictionInProgress, 0);
        }
    }

    /// <summary>
    /// Sweeps expired delegation entries or evicts up to 1,000 oldest-accessed entries when delegation capacity is full.
    /// </summary>
    /// <param name="now">Current monotonic tick count in milliseconds.</param>
    private void EvictExpiredOrLruDelegations(long now)
    {
        if (Interlocked.CompareExchange(ref _delegationEvictionInProgress, 1, 0) != 0)
        {
            return;
        }

        try
        {
            if (_delegations.Count < _options.Cache.MaxDelegationEntries)
            {
                return;
            }

            int expiredRemoved = 0;
            foreach (KeyValuePair<string, CachedDelegationEntry> kvp in _delegations)
            {
                if (now >= kvp.Value.ExpiresAtTicks && _delegations.TryRemove(kvp))
                {
                    expiredRemoved++;
                }
            }

            int lruRemoved = 0;
            if (_delegations.Count >= _options.Cache.MaxDelegationEntries)
            {
                int lruBatchSize = Math.Max(1, _options.Cache.LruEvictionBatchSize);
                int batchSize = Math.Min(lruBatchSize, _delegations.Count);
                var oldestHeap = new PriorityQueue<KeyValuePair<string, CachedDelegationEntry>, long>(
                    batchSize + 1,
                    DescendingLongComparer);

                foreach (KeyValuePair<string, CachedDelegationEntry> kvp in _delegations)
                {
                    long lastUsed = kvp.Value.LastAccessedTicks;
                    if (oldestHeap.Count < batchSize)
                    {
                        oldestHeap.Enqueue(kvp, lastUsed);
                    }
                    else if (oldestHeap.TryPeek(out _, out long newestInBatch) && lastUsed < newestInBatch)
                    {
                        oldestHeap.EnqueueDequeue(kvp, lastUsed);
                    }
                }

                while (oldestHeap.TryDequeue(out KeyValuePair<string, CachedDelegationEntry> victim, out _))
                {
                    if (_delegations.TryRemove(victim))
                    {
                        lruRemoved++;
                    }
                }
            }

            Log_EvictedDelegationBatch(expiredRemoved + lruRemoved, _delegations.Count);
        }
        finally
        {
            Volatile.Write(ref _delegationEvictionInProgress, 0);
        }
    }

    /// <summary>
    /// Prunes low-count/stale non-priority domain request counters and observed-query dictionaries when tracked
    /// domains exceed <see cref="MaxTrackedDomains"/>, strictly preserving all promoted priority domains.
    /// </summary>
    /// <param name="now">Current monotonic tick count in milliseconds.</param>
    private void PruneNonPriorityDomainTrackers(long now)
    {
        if (Interlocked.CompareExchange(ref _domainTrackerPruneInProgress, 1, 0) != 0)
        {
            return;
        }

        try
        {
            int limit = MaxTrackedDomains;
            if (_domainRequestTickers.Count < limit)
            {
                return;
            }

            int pruneBatchSize = Math.Max(1, _options.Cache.DomainTrackerPruneBatchSize);
            long observedStaleMs = Math.Max(1_000L, (long)_options.Cache.ObservedQueryStaleDuration.TotalMilliseconds);
            int pruned = 0;

            // Pass 1: Evict single-hit or stale non-priority entries first.
            foreach (KeyValuePair<string, long> kvp in _domainRequestTickers)
            {
                if (_priorityDomains.ContainsKey(kvp.Key))
                {
                    continue;
                }

                bool isSingleHit = kvp.Value <= 1L;
                bool isStaleObserved = _domainObservedQueries.TryGetValue(kvp.Key, out ConcurrentDictionary<ObservedQueryKey, long>? obs) &&
                                       obs.Values.All(ts => now - ts > observedStaleMs);

                if (isSingleHit || isStaleObserved)
                {
                    if (_domainRequestTickers.TryRemove(kvp))
                    {
                        _domainObservedQueries.TryRemove(kvp.Key, out _);
                        pruned++;
                    }
                }

                if (_domainRequestTickers.Count < limit - (pruneBatchSize / 2) && pruned >= pruneBatchSize)
                {
                    break;
                }
            }

            // Pass 2: If still at or above limit (e.g., repeated flood hits below threshold), trim lowest-count non-priority entries.
            if (_domainRequestTickers.Count >= limit)
            {
                var victims = new List<KeyValuePair<string, long>>(pruneBatchSize);
                foreach (KeyValuePair<string, long> kvp in _domainRequestTickers)
                {
                    if (_priorityDomains.ContainsKey(kvp.Key))
                    {
                        continue;
                    }

                    victims.Add(kvp);
                    if (victims.Count >= pruneBatchSize * 2)
                    {
                        break;
                    }
                }

                foreach (KeyValuePair<string, long> victim in victims.OrderBy(static v => v.Value).Take(pruneBatchSize))
                {
                    if (_domainRequestTickers.TryRemove(victim))
                    {
                        _domainObservedQueries.TryRemove(victim.Key, out _);
                    }
                }
            }
        }
        finally
        {
            Volatile.Write(ref _domainTrackerPruneInProgress, 0);
        }
    }

    private void SetRecord(CacheKey key, CachedRecordEntry entry)
    {
        _records[key] = entry;
        while (true)
        {
            DomainKeyBucket bucket = _domainCacheIndex.GetOrAdd(key.QName, static _ => new DomainKeyBucket());
            lock (bucket.Sync)
            {
                if (bucket.Removed)
                {
                    continue;
                }

                if (_records.ContainsKey(key))
                {
                    bucket.Keys.Add(key);
                }
                else if (bucket.Keys.Count == 0)
                {
                    bucket.Removed = true;
                    _domainCacheIndex.TryRemove(new KeyValuePair<string, DomainKeyBucket>(key.QName, bucket));
                }

                break;
            }
        }
    }

    private bool TryRemoveRecord(KeyValuePair<CacheKey, CachedRecordEntry> kvp)
    {
        if (!_records.TryRemove(kvp))
        {
            return false;
        }

        if (_domainCacheIndex.TryGetValue(kvp.Key.QName, out DomainKeyBucket? bucket))
        {
            lock (bucket.Sync)
            {
                if (!bucket.Removed && !_records.ContainsKey(kvp.Key))
                {
                    bucket.Keys.Remove(kvp.Key);
                    if (bucket.Keys.Count == 0)
                    {
                        bucket.Removed = true;
                        _domainCacheIndex.TryRemove(new KeyValuePair<string, DomainKeyBucket>(kvp.Key.QName, bucket));
                    }
                }
            }
        }

        return true;
    }

    private CacheKey[] SnapshotKeysForDomain(string normalizedDomain)
    {
        if (!_domainCacheIndex.TryGetValue(normalizedDomain, out DomainKeyBucket? bucket))
        {
            return Array.Empty<CacheKey>();
        }

        lock (bucket.Sync)
        {
            if (bucket.Removed || bucket.Keys.Count == 0)
            {
                return Array.Empty<CacheKey>();
            }

            var snapshot = new CacheKey[bucket.Keys.Count];
            bucket.Keys.CopyTo(snapshot);
            return snapshot;
        }
    }

    /// <summary>
    /// Computes the minimum backoff cooldown between consecutive failed priority pre-expiry refresh attempts for expired records.
    /// </summary>
    /// <param name="effectiveTtlMs">Original cached TTL duration in milliseconds.</param>
    /// <returns>Cooldown duration in milliseconds clamped to <c>5_000..30_000</c>.</returns>
    private static long ComputeCooldownMs(long effectiveTtlMs) =>
        effectiveTtlMs <= 0 ? 15_000 : Math.Clamp(effectiveTtlMs / 4, 5_000, 30_000);

    /// <summary>Returns <see langword="true"/> for DNSSEC cryptographic metadata types stripped from <c>DO=0</c> responses.</summary>
    /// <param name="rrType">16-bit DNS resource record type code.</param>
    /// <returns><see langword="true"/> if <paramref name="rrType"/> is <c>DS</c>, <c>RRSIG</c>, <c>NSEC</c>, <c>DNSKEY</c>, <c>NSEC3</c>, or <c>NSEC3PARAM</c>.</returns>
    private static bool IsDnssecMetaType(ushort rrType) => rrType is 43 or 46 or 47 or 48 or 50 or 51;

    // -------------------------------------------------------------------------
    // Source-generated compile-time logging delegates
    // -------------------------------------------------------------------------

    /// <summary>Logs a domain-wide NXDOMAIN cache hit.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "RecordCache NXDOMAIN hit for ({QName}, Class={QClass}, DO={DO}, Dnssec={Dnssec}, RemainingTtl={Ttl}s).")]

    private partial void Log_CacheNxDomainHit(string qName, string qClass, bool @do, DnssecStatus dnssec, uint ttl);

    /// <summary>Logs eviction of an expired NXDOMAIN entry discovered on read.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Removed expired NXDOMAIN entry on read for ({QName}, DO={DO}).")]
    private partial void Log_RemovedExpiredNxDomainOnRead(string qName, bool @do);

    /// <summary>Logs a positive or NODATA record cache hit.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "RecordCache {Kind} hit for ({QName}, {QType}, DO={DO}, Dnssec={Dnssec}, Count={Count}, RemainingTtl={Ttl}s).")]
    private partial void Log_CacheRecordHit(CachedResultKind kind, string qName, string qType, bool @do, DnssecStatus dnssec, int count, uint ttl);

    /// <summary>Logs removal of an expired positive or NODATA entry discovered on read.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Removed expired {Kind} entry on read for ({QName}, {QType}, DO={DO}).")]
    private partial void Log_RemovedExpiredRecordOnRead(CachedResultKind kind, string qName, string qType, bool @do);

    /// <summary>Logs a cached CNAME alias hit.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "RecordCache CNAME alias hit for ({QName}, ReqType={QType}, DO={DO}, Dnssec={Dnssec}, RemainingTtl={Ttl}s).")]
    private partial void Log_CacheCnameAliasHit(string qName, string qType, bool @do, DnssecStatus dnssec, uint ttl);

    /// <summary>Logs removal of an expired CNAME entry discovered on read.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Removed expired CNAME alias entry on read for ({QName}, DO={DO}).")]
    private partial void Log_RemovedExpiredCnameOnRead(string qName, bool @do);

    /// <summary>Logs refusal to cache a Bogus positive RRSet.</summary>
    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Refused caching Bogus DNSSEC RRSet for ({QName}, {QType}).")]
    private partial void Log_RefusedCachingBogusPositive(string qName, string qType);

    /// <summary>Logs skipping positive store when effective TTL clamps to 0.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Skipping cache store for ({QName}, {QType}): effective TTL is 0.")]
    private partial void Log_SkippedZeroTtlPositive(string qName, string qType);

    /// <summary>Logs refusal to overwrite a higher-credibility cached RRSet.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Refused cache overwrite ({NewCred}/{NewSec}) for ({QName}, {QType}); keeping ({ExistingCred}/{ExistingSec}).")]
    private partial void Log_RefusedLowCredibilityOverwrite(
        CredibilityRank newCred,
        DnssecStatus newSec,
        string qName,
        string qType,
        CredibilityRank existingCred,
        DnssecStatus existingSec);

    /// <summary>Logs positive RRSet storage.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Cached POSITIVE ({QName}, {QType}, DO={DO}, Dnssec={Dnssec}, Count={Count}, TTL={Ttl}s, Cred={Cred}).")]
    private partial void Log_CachedPositive(
        string qName,
        string qType,
        bool @do,
        DnssecStatus dnssec,
        int count,
        uint ttl,
        CredibilityRank cred);

    /// <summary>Logs refusal to cache a Bogus negative response.</summary>
    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Refused caching Bogus DNSSEC negative response for '{QName}'.")]
    private partial void Log_RefusedCachingBogusNegative(string qName);

    /// <summary>Logs skipping negative caching when no valid SOA is present per RFC 2308.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Skipping negative cache store for '{QName}': no valid SOA record present per RFC 2308 §5.")]
    private partial void Log_SkippedNegativeMissingSoa(string qName);

    /// <summary>Logs skipping negative caching when effective negative TTL is 0.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Skipping negative cache store for '{QName}': effective negative TTL is 0.")]
    private partial void Log_SkippedNegativeZeroTtl(string qName);

    /// <summary>Logs storage of a domain-wide NXDOMAIN negative proof.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Cached NXDOMAIN ({QName}, DO={DO}, Dnssec={Dnssec}, TTL={Ttl}s, SOA={SoaOwner}).")]
    private partial void Log_CachedNxDomain(string qName, bool @do, DnssecStatus dnssec, uint ttl, string soaOwner);

    /// <summary>Logs storage of a per-type NODATA negative proof.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Cached NODATA ({QName}, {QType}, DO={DO}, Dnssec={Dnssec}, TTL={Ttl}s, SOA={SoaOwner}).")]
    private partial void Log_CachedNoData(string qName, string qType, bool @do, DnssecStatus dnssec, uint ttl, string soaOwner);

    /// <summary>Logs removal of an expired delegation entry discovered on read.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Removed expired delegation entry on read for zone '{ZoneCut}'.")]
    private partial void Log_RemovedExpiredDelegationOnRead(string zoneCut);

    /// <summary>Logs storage of zone cut NS delegation targets.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Cached delegation for zone '{ZoneCut}' ({NsCount} servers, TTL={Ttl}s).")]
    private partial void Log_CachedDelegation(string zoneCut, int nsCount, uint ttl);

    /// <summary>Logs lifetime domain request ticker increment.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Domain request ticker incremented: Domain={Domain}, LifetimeRequests={Count}.")]
    private partial void Log_DomainRequestIncremented(string domain, long count);

    /// <summary>Logs promotion of a domain onto the Priority Domain List.</summary>
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Promoted domain '{Domain}' to Priority Domain List (LifetimeRequests={Count}, Threshold={Threshold}).")]
    private partial void Log_PromotedPriorityDomain(string domain, long count, int threshold);

    /// <summary>Logs promotion of a domain loaded from the persisted priority domains file.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Loaded domain '{Domain}' onto Priority Domain List from persisted disk state.")]
    private partial void Log_PromotedPriorityDomainFromFile(string domain);

    /// <summary>Logs queueing of a domain for background non-recursive record scraping.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Queued domain '{Domain}' (Class={QClass}, DO={DO}) for background scrubber record scrape.")]
    private partial void Log_EnqueuedDomainScrape(string domain, string qClass, bool @do);

    /// <summary>Logs dropping a background domain scrape request because the bounded queue is full.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Skipped background scrape enqueue for '{Domain}': bounded scrape queue is currently full.")]
    private partial void Log_ScrapeQueueFullDropped(string domain);

    /// <summary>Logs record/NXDOMAIN overflow eviction results including LRU batch size and remaining count.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Evicted {TotalEvicted} cache entries (Expired={Expired}, LruBatch={Lru}, Remaining={Remaining}, Limit={Limit}).")]
    private partial void Log_EvictedCacheOverflowBatch(int totalEvicted, int expired, int lru, int remaining, int limit);

    /// <summary>Logs delegation cache eviction count.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Evicted {Count} entries from DelegationCache (Remaining={Remaining}).")]
    private partial void Log_EvictedDelegationBatch(int count, int remaining);
}
