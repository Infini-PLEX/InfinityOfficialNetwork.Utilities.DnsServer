#nullable enable

using System.Collections.Concurrent;
using System.Threading.Channels;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Caching;

/// <summary>
/// Thread-safe, bounded, TTL-respecting DNS RRSet, negative response, delegation, scrape-queue, and priority-tracking cache
/// conforming to RFC 1034, RFC 2181 §5.2/§5.4.1/§8, and RFC 2308 §5/§6.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Eliminates redundant upstream DNS-over-TCP round trips while preserving authoritative credibility
/// ordering, domain-wide NXDOMAIN semantics, per-type NODATA caching, DNSSEC (<c>DO</c>/<c>AD</c>) partitioning,
/// lifetime per-domain request counters, Priority Domain List promotion, background all-record scrape queueing,
/// strict capacity bounding (<c>MaxRecordCacheEntries</c> default <c>20,000</c>, minimum <c>5,000</c>) with 1,000-entry
/// LRU batch eviction, and atomic background scrubbing.
/// </para>
/// <para>
/// <b>Contract:</b> Every stored and returned TTL is clamped and decremented by elapsed monotonic wall time
/// (<c>Environment.TickCount64</c>). Read hits update <c>LastAccessedTicks</c> atomically for true LRU tracking,
/// and all removals use value-matched <see cref="ConcurrentDictionary{TKey, TValue}.TryRemove(KeyValuePair{TKey, TValue})"/>
/// so concurrent request handlers racing with the scrubber or LRU evictor never delete newly stored entries.
/// </para>
/// </remarks>
internal sealed partial class DnsRecordCache : IDnsRecordCache
{
    private const int MaxObservedQueryTypesPerDomain = 24;
    private const int MaxObservedQueryTypesForPriorityDomain = 64;
    private const int LruEvictionBatchSize = 1000;
    private const int DomainTrackerPruneBatchSize = 2000;
    private const int ScrapeQueueCapacity = 4096;
    private const long ScrapeDedupWindowMs = 60_000L;
    private const long ObservedQueryStaleMs = 1_800_000L;
    private static readonly IComparer<long> DescendingLongComparer = Comparer<long>.Create(static (a, b) => b.CompareTo(a));

    private readonly DnsServerOptions _options;
    private readonly ILogger<DnsRecordCache> _logger;

    private readonly ConcurrentDictionary<CacheKey, CachedRecordEntry> _records = new();
    private readonly ConcurrentDictionary<DomainKey, CachedRecordEntry> _nxDomains = new();
    private readonly ConcurrentDictionary<string, CachedDelegationEntry> _delegations = new(StringComparer.OrdinalIgnoreCase);

    private readonly ConcurrentDictionary<string, long> _domainRequestTickers = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, long> _priorityDomains = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<ObservedQueryKey, long>> _domainObservedQueries = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<CacheKey, RefreshCooldownState> _priorityRefreshHistory = new();

    private readonly ConcurrentDictionary<DomainKey, long> _scrapeCooldowns = new();
    private readonly Channel<DomainScrapeTarget> _scrapeQueue = Channel.CreateBounded<DomainScrapeTarget>(
        new BoundedChannelOptions(ScrapeQueueCapacity)
        {
            FullMode = BoundedChannelFullMode.DropWrite,
            SingleReader = false,
            SingleWriter = false
        });

    private int _recordEvictionInProgress;
    private int _delegationEvictionInProgress;
    private int _domainTrackerPruneInProgress;

    private int MaxTrackedDomains => Math.Max(50_000, _options.Cache.MaxRecordCacheEntries * 4);

    /// <summary>
    /// Initializes a new <see cref="DnsRecordCache"/> bound to server cache TTL and capacity limits.
    /// </summary>
    /// <param name="options">Validated DNS server configuration options.</param>
    /// <param name="logger">Structured logger for cache hit/store/eviction/promotion/scrape-queue diagnostics.</param>
    public DnsRecordCache(IOptions<DnsServerOptions> options, ILogger<DnsRecordCache> logger)
    {
        // Guard injected dependencies cleanly at construction time.
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>
    /// Looks up a live positive RRSet, cached CNAME indirection, domain-wide NXDOMAIN, or type-specific NODATA entry.
    /// Updates monotonic <c>LastAccessedTicks</c> on hits and guarantees expired entries are rejected even if un-scrubbed.
    /// </summary>
    /// <param name="qname">Domain name to query.</param>
    /// <param name="qtype">16-bit RR type code.</param>
    /// <param name="qclass">16-bit DNS class code.</param>
    /// <param name="dnssecOk">Whether the caller requires DNSSEC (<c>DO=1</c>) records/proofs.</param>
    /// <param name="result">When found and non-expired, receives the TTL-adjusted <see cref="CachedRecordResult"/>.</param>
    /// <returns><see langword="true"/> on a live cache hit; <see langword="false"/> if absent or expired.</returns>
    public bool TryGetEntry(string qname, ushort qtype, ushort qclass, bool dnssecOk, out CachedRecordResult? result)
    {
        string norm = DnsNameUtil.NormalizeFqdn(qname);
        long now = Environment.TickCount64;

        // Step 1: Check RFC 2308 domain-wide NXDOMAIN cache first so non-existent names short-circuit all types.
        if (TryGetNxDomain(norm, qclass, dnssecOk, out result))
        {
            return true;
        }

        // Step 2: Check exact (QName, QType, QClass, DO) record or NODATA entry.
        var key = new CacheKey(norm, qtype, qclass, dnssecOk);
        if (_records.TryGetValue(key, out CachedRecordEntry? entry))
        {
            if (now < entry.ExpiresAtTicks)
            {
                entry.Touch(now);
                uint remainingTtl = (uint)Math.Max(1, (entry.ExpiresAtTicks - now) / 1000);
                List<DnsResourceRecord> adjustedRecords = entry.Records
                    .Select(r => r with { Ttl = remainingTtl })
                    .ToList();
                List<DnsResourceRecord> adjustedAuth = entry.AuthorityRecords
                    .Select(r => r with { Ttl = remainingTtl })
                    .ToList();

                Log_CacheRecordHit(
                    entry.Kind,
                    norm,
                    DnsTypes.FormatRecordType(qtype),
                    dnssecOk,
                    entry.DnssecStatus,
                    adjustedRecords.Count,
                    remainingTtl);

                result = new CachedRecordResult(
                    entry.Kind,
                    entry.IsCnameAlias,
                    adjustedRecords,
                    adjustedAuth,
                    entry.DnssecStatus);
                return true;
            }

            if (entry.Credibility == CredibilityRank.Authoritative && _priorityDomains.ContainsKey(norm))
            {
                RegisterObservedQueryForDomain(norm, qtype, qclass, dnssecOk, now, isPriority: true);
            }

            if (_records.TryRemove(new KeyValuePair<CacheKey, CachedRecordEntry>(key, entry)))
            {
                Log_RemovedExpiredRecordOnRead(entry.Kind, norm, DnsTypes.FormatRecordType(qtype), dnssecOk);
            }
        }

        // Step 3: Check cached positive CNAME alias when querying non-CNAME/non-DNSSEC-meta types per RFC 1034 §3.6.2.
        if (qtype is not (5 or 43 or 46 or 47 or 48 or 50 or 255))
        {
            var cnameKey = new CacheKey(norm, 5, qclass, dnssecOk);
            if (_records.TryGetValue(cnameKey, out CachedRecordEntry? cnameEntry))
            {
                if (now < cnameEntry.ExpiresAtTicks)
                {
                    if (cnameEntry.Kind == CachedResultKind.Positive &&
                        cnameEntry.IsCnameAlias &&
                        cnameEntry.Records.Count > 0)
                    {
                        cnameEntry.Touch(now);
                        uint remainingTtl = (uint)Math.Max(1, (cnameEntry.ExpiresAtTicks - now) / 1000);
                        List<DnsResourceRecord> adjustedCname = cnameEntry.Records
                            .Select(r => r with { Ttl = remainingTtl })
                            .ToList();

                        Log_CacheCnameAliasHit(norm, DnsTypes.FormatRecordType(qtype), dnssecOk, cnameEntry.DnssecStatus, remainingTtl);

                        result = new CachedRecordResult(
                            CachedResultKind.Positive,
                            IsCnameAlias: true,
                            adjustedCname,
                            Array.Empty<DnsResourceRecord>(),
                            cnameEntry.DnssecStatus);
                        return true;
                    }
                }
                else
                {
                    if (cnameEntry.Credibility == CredibilityRank.Authoritative && _priorityDomains.ContainsKey(norm))
                    {
                        RegisterObservedQueryForDomain(norm, 5, qclass, dnssecOk, now, isPriority: true);
                    }

                    if (_records.TryRemove(new KeyValuePair<CacheKey, CachedRecordEntry>(cnameKey, cnameEntry)))
                    {
                        Log_RemovedExpiredCnameOnRead(norm, dnssecOk);
                    }
                }
            }
        }

        result = null;
        return false;
    }

    /// <summary>
    /// Looks up a non-expired domain-wide <c>NXDOMAIN</c> proof across any RR type for
    /// <paramref name="qname"/>, <paramref name="qclass"/>, and <paramref name="dnssecOk"/>,
    /// updating LRU access ticks and TTLs or atomically evicting expired entries.
    /// </summary>
    /// <param name="qname">Domain name to check.</param>
    /// <param name="qclass">16-bit DNS class code.</param>
    /// <param name="dnssecOk">DNSSEC-OK partition flag.</param>
    /// <param name="result">When <see langword="true"/>, receives the TTL-adjusted NXDOMAIN <see cref="CachedRecordResult"/>.</param>
    /// <returns><see langword="true"/> on a live NXDOMAIN cache hit; <see langword="false"/> if absent or expired.</returns>
    public bool TryGetNxDomain(string qname, ushort qclass, bool dnssecOk, out CachedRecordResult? result)
    {
        string norm = DnsNameUtil.NormalizeFqdn(qname);
        long now = Environment.TickCount64;
        var nxKey = new DomainKey(norm, qclass, dnssecOk);

        if (_nxDomains.TryGetValue(nxKey, out CachedRecordEntry? nxEntry))
        {
            if (now < nxEntry.ExpiresAtTicks)
            {
                nxEntry.Touch(now);
                uint remainingTtl = (uint)Math.Max(1, (nxEntry.ExpiresAtTicks - now) / 1000);
                List<DnsResourceRecord> adjustedAuth = nxEntry.AuthorityRecords
                    .Select(r => r with { Ttl = remainingTtl })
                    .ToList();

                Log_CacheNxDomainHit(norm, DnsTypes.FormatClass(qclass), dnssecOk, nxEntry.DnssecStatus, remainingTtl);

                result = new CachedRecordResult(
                    CachedResultKind.NxDomain,
                    IsCnameAlias: false,
                    Array.Empty<DnsResourceRecord>(),
                    adjustedAuth,
                    nxEntry.DnssecStatus);
                return true;
            }

            if (_nxDomains.TryRemove(new KeyValuePair<DomainKey, CachedRecordEntry>(nxKey, nxEntry)))
            {
                Log_RemovedExpiredNxDomainOnRead(norm, dnssecOk);
            }
        }

        result = null;
        return false;
    }

    /// <summary>
    /// Stores a positive RRSet in the cache normalized to a uniform RRSet TTL per RFC 2181 §5.2,
    /// enforcing configured maximum positive TTL, RFC 2181 §5.4.1 credibility precedence, 1,000-entry LRU batch eviction
    /// on <see cref="DnsCacheOptions.MaxRecordCacheEntries"/> overflow, and rejecting <c>Bogus</c> entries.
    /// </summary>
    /// <param name="qname">Owner domain name of the stored RRSet.</param>
    /// <param name="qtype">16-bit RR type code.</param>
    /// <param name="qclass">16-bit DNS class code.</param>
    /// <param name="dnssecOk">Whether DNSSEC signatures are included in <paramref name="records"/>.</param>
    /// <param name="isCnameAlias"><see langword="true"/> when storing a CNAME alias RRSet.</param>
    /// <param name="records">Non-empty RRSet records to store.</param>
    /// <param name="authorities">Authority section records associated with the response.</param>
    /// <param name="credibility">RFC 2181 credibility tier.</param>
    /// <param name="dnssecStatus">Validated DNSSEC status assigned to this entry.</param>
    public void StorePositive(
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        bool isCnameAlias,
        IReadOnlyList<DnsResourceRecord> records,
        IReadOnlyList<DnsResourceRecord> authorities,
        CredibilityRank credibility,
        DnssecStatus dnssecStatus = DnssecStatus.Indeterminate)
    {
        ArgumentNullException.ThrowIfNull(qname);
        ArgumentNullException.ThrowIfNull(records);
        ArgumentNullException.ThrowIfNull(authorities);

        if (records.Count == 0) return;

        // Never store cryptographically Bogus data in the cache per RFC 4035.
        if (dnssecStatus == DnssecStatus.Bogus)
        {
            Log_RefusedCachingBogusPositive(qname, DnsTypes.FormatRecordType(qtype));
            return;
        }

        // Compute uniform RRSet TTL clamped by RFC 2181 §8 MSB rule, MinRecordTtlSeconds floor, and MaxPositiveTtlSeconds ceiling.
        uint maxTtl = _options.Cache.MaxPositiveTtlSeconds;
        if (maxTtl == 0)
        {
            Log_SkippedZeroTtlPositive(qname, DnsTypes.FormatRecordType(qtype));
            return;
        }

        uint rawMinTtl = records.Min(r => (r.Ttl & 0x80000000u) != 0 ? 0u : r.Ttl);
        uint floorTtl = Math.Min(_options.Cache.MinRecordTtlSeconds, maxTtl);
        uint minTtl = Math.Clamp(rawMinTtl, floorTtl, maxTtl);

        string norm = DnsNameUtil.NormalizeFqdn(qname);
        long now = Environment.TickCount64;
        long ttlMs = minTtl * 1000L;
        long expiresAt = now + ttlMs;
        var key = new CacheKey(norm, qtype, qclass, dnssecOk);

        // Enforce RFC 2181 §5.4.1: lower-credibility glue may never replace live authoritative entries.
        bool alreadyPresent = _records.TryGetValue(key, out CachedRecordEntry? existing);
        if (alreadyPresent &&
            now < existing!.ExpiresAtTicks &&
            (existing.Credibility > credibility ||
             (existing.Credibility == credibility && existing.DnssecStatus == DnssecStatus.Secure && dnssecStatus == DnssecStatus.Indeterminate)))
        {
            Log_RefusedLowCredibilityOverwrite(
                credibility,
                dnssecStatus,
                norm,
                DnsTypes.FormatRecordType(qtype),
                existing.Credibility,
                existing.DnssecStatus);
            return;
        }

        // Enforce capacity bound with expired sweep + 1,000-entry LRU batch eviction before inserting a new entry.
        if (!alreadyPresent && (_records.Count + _nxDomains.Count) >= _options.Cache.MaxRecordCacheEntries)
        {
            EvictRecordOverflowBatch(now);
        }

        List<DnsResourceRecord> normalizedRecords = records.Select(r => r with { Ttl = minTtl }).ToList();
        _records[key] = new CachedRecordEntry(
            CachedResultKind.Positive,
            isCnameAlias,
            credibility,
            dnssecStatus,
            normalizedRecords,
            authorities.ToList(),
            expiresAt,
            ttlMs,
            now);

        // Clear older/equal NXDOMAIN proofs and preserve authoritative priority query signatures indefinitely.
        if (credibility == CredibilityRank.Authoritative)
        {
            if (_priorityDomains.ContainsKey(norm))
            {
                RegisterObservedQueryForDomain(norm, qtype, qclass, dnssecOk, now, isPriority: true);
            }

            var nxKey = new DomainKey(norm, qclass, dnssecOk);
            if (_nxDomains.TryGetValue(nxKey, out CachedRecordEntry? staleNx) && staleNx.CreatedAtTicks <= now)
            {
                _nxDomains.TryRemove(new KeyValuePair<DomainKey, CachedRecordEntry>(nxKey, staleNx));
            }
        }

        Log_CachedPositive(
            norm,
            DnsTypes.FormatRecordType(qtype),
            dnssecOk,
            dnssecStatus,
            normalizedRecords.Count,
            minTtl,
            credibility);
    }

    /// <summary>
    /// Stores an authoritative negative response (NXDOMAIN or NODATA) using <c>min(SOA.TTL, SOA.Minimum, Cache.MaxNegativeTtlSeconds)</c>
    /// in compliance with RFC 2308 §5, or optionally falls back to <see cref="DnsCacheOptions.FallbackNegativeTtlSeconds"/>
    /// when <paramref name="allowFallbackWithoutSoa"/> is <see langword="true"/> and an authoritative/forwarder negative reply
    /// omits an SOA record. Enforces 1,000-entry LRU batch eviction on overflow and refuses <see cref="DnssecStatus.Bogus"/>.
    /// </summary>
    /// <param name="qname">Queried domain name.</param>
    /// <param name="qtype">Queried RR type.</param>
    /// <param name="qclass">Queried class.</param>
    /// <param name="dnssecOk">DNSSEC-OK flag for partition isolation.</param>
    /// <param name="isNxDomain"><see langword="true"/> for NXDOMAIN (<c>RCODE=3</c>); <see langword="false"/> for NODATA.</param>
    /// <param name="authorities">Authority section records containing an <c>SOA</c> when provided.</param>
    /// <param name="dnssecStatus">Validated DNSSEC status assigned to this negative entry.</param>
    /// <param name="allowFallbackWithoutSoa">When <see langword="true"/>, permits caching SOA-less non-referral negative answers with <see cref="DnsCacheOptions.FallbackNegativeTtlSeconds"/>.</param>
    public void StoreNegative(
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        bool isNxDomain,
        IReadOnlyList<DnsResourceRecord> authorities,
        DnssecStatus dnssecStatus = DnssecStatus.Indeterminate,
        bool allowFallbackWithoutSoa = false)
    {
        ArgumentNullException.ThrowIfNull(qname);
        ArgumentNullException.ThrowIfNull(authorities);

        if (dnssecStatus == DnssecStatus.Bogus)
        {
            Log_RefusedCachingBogusNegative(qname);
            return;
        }

        uint maxNegTtl = _options.Cache.MaxNegativeTtlSeconds;
        if (maxNegTtl == 0)
        {
            Log_SkippedNegativeZeroTtl(qname);
            return;
        }

        uint negFloorTtl = Math.Min(_options.Cache.MinRecordTtlSeconds, maxNegTtl);
        uint ttl;
        string soaOwner;
        List<DnsResourceRecord> normalizedAuth;

        // Prefer RFC 2308 §5 min(SOA.TTL, SOA.Minimum) clamped between MinRecordTtlSeconds and MaxNegativeTtlSeconds.
        DnsResourceRecord? soa = authorities.FirstOrDefault(a => a.Type == 6 && a.ParsedData is SoaRecordData);
        if (soa?.ParsedData is SoaRecordData soaData)
        {
            uint soaTtl = (soa.Ttl & 0x80000000u) != 0 ? 0u : soa.Ttl;
            uint soaMin = (soaData.Minimum & 0x80000000u) != 0 ? 0u : soaData.Minimum;
            ttl = Math.Clamp(Math.Min(soaTtl, soaMin), negFloorTtl, maxNegTtl);
            soaOwner = soa.Name;
            normalizedAuth = authorities.Select(a => a with { Ttl = ttl }).ToList();
        }
        else if (allowFallbackWithoutSoa && (_options.Cache.FallbackNegativeTtlSeconds > 0 || negFloorTtl > 0))
        {
            // Non-referral SOA-less authoritative/forwarder negative reply: clamp between MinRecordTtlSeconds and MaxNegativeTtlSeconds.
            ttl = Math.Clamp(_options.Cache.FallbackNegativeTtlSeconds, negFloorTtl, maxNegTtl);
            soaOwner = "<fallback-no-soa>";
            normalizedAuth = new List<DnsResourceRecord>();
        }
        else
        {
            Log_SkippedNegativeMissingSoa(qname);
            return;
        }

        if (ttl == 0)
        {
            Log_SkippedNegativeZeroTtl(qname);
            return;
        }

        string norm = DnsNameUtil.NormalizeFqdn(qname);
        long now = Environment.TickCount64;
        long ttlMs = ttl * 1000L;
        long expiresAt = now + ttlMs;

        // Store either in the domain-wide NXDOMAIN partition or the per-QType NODATA partition.
        if (isNxDomain)
        {
            var nxKey = new DomainKey(norm, qclass, dnssecOk);
            if (!_nxDomains.ContainsKey(nxKey) && (_records.Count + _nxDomains.Count) >= _options.Cache.MaxRecordCacheEntries)
            {
                EvictRecordOverflowBatch(now);
            }

            _nxDomains[nxKey] = new CachedRecordEntry(
                CachedResultKind.NxDomain,
                isCnameAlias: false,
                CredibilityRank.Authoritative,
                dnssecStatus,
                Array.Empty<DnsResourceRecord>(),
                normalizedAuth,
                expiresAt,
                ttlMs,
                now);

            // Evict any older positive/NODATA entries for this domain partition so GetNamespaceRecords stays consistent.
            foreach (KeyValuePair<CacheKey, CachedRecordEntry> kvp in _records)
            {
                if (kvp.Key.QClass == qclass &&
                    kvp.Key.DnssecOk == dnssecOk &&
                    kvp.Value.CreatedAtTicks <= now &&
                    string.Equals(kvp.Key.QName, norm, StringComparison.Ordinal))
                {
                    _records.TryRemove(kvp);
                }
            }

            Log_CachedNxDomain(norm, dnssecOk, dnssecStatus, ttl, soaOwner);
        }
        else
        {
            var key = new CacheKey(norm, qtype, qclass, dnssecOk);
            if (!_records.ContainsKey(key) && (_records.Count + _nxDomains.Count) >= _options.Cache.MaxRecordCacheEntries)
            {
                EvictRecordOverflowBatch(now);
            }

            _records[key] = new CachedRecordEntry(
                CachedResultKind.NoData,
                isCnameAlias: false,
                CredibilityRank.Authoritative,
                dnssecStatus,
                Array.Empty<DnsResourceRecord>(),
                normalizedAuth,
                expiresAt,
                ttlMs,
                now);

            if (_priorityDomains.ContainsKey(norm))
            {
                RegisterObservedQueryForDomain(norm, qtype, qclass, dnssecOk, now, isPriority: true);
            }

            Log_CachedNoData(norm, DnsTypes.FormatRecordType(qtype), dnssecOk, dnssecStatus, ttl, soaOwner);
        }
    }

    /// <summary>
    /// Retrieves cached nameserver delegation targets for a zone cut if still within TTL, updating LRU access ticks.
    /// </summary>
    /// <param name="zoneCut">Zone cut domain name (e.g., <c>"example.com"</c>).</param>
    /// <param name="servers">Receives a copy of live <see cref="NsTarget"/> entries on hit.</param>
    /// <returns><see langword="true"/> if live delegation exists; otherwise <see langword="false"/>.</returns>
    public bool TryGetDelegation(string zoneCut, out List<NsTarget>? servers)
    {
        string norm = DnsNameUtil.NormalizeFqdn(zoneCut);
        long now = Environment.TickCount64;
        if (_delegations.TryGetValue(norm, out CachedDelegationEntry? entry))
        {
            if (now < entry.ExpiresAtTicks)
            {
                entry.Touch(now);
                servers = entry.Servers.ToList();
                return true;
            }

            if (_delegations.TryRemove(new KeyValuePair<string, CachedDelegationEntry>(norm, entry)))
            {
                Log_RemovedExpiredDelegationOnRead(norm);
            }
        }

        servers = null;
        return false;
    }

    /// <summary>
    /// Stores delegated nameserver targets for a zone cut using the minimum NS record TTL capped by configuration,
    /// triggering 1,000-entry batch LRU eviction when delegation capacity overflows.
    /// </summary>
    /// <param name="zoneCut">Delegated zone cut name.</param>
    /// <param name="servers">Non-empty list of <see cref="NsTarget"/> entries.</param>
    public void StoreDelegation(string zoneCut, IReadOnlyList<NsTarget> servers)
    {
        ArgumentNullException.ThrowIfNull(zoneCut);
        ArgumentNullException.ThrowIfNull(servers);

        if (servers.Count == 0) return;

        // Clamp TTL against RFC 2181 MSB rule, MinRecordTtlSeconds floor, and Cache.MaxPositiveTtlSeconds.
        uint maxDelTtl = _options.Cache.MaxPositiveTtlSeconds;
        if (maxDelTtl == 0) return;

        uint rawMinTtl = servers.Min(s => (s.Ttl & 0x80000000u) != 0 ? 0u : s.Ttl);
        uint floorDelTtl = Math.Min(_options.Cache.MinRecordTtlSeconds, maxDelTtl);
        uint minTtl = Math.Clamp(rawMinTtl, floorDelTtl, maxDelTtl);

        string norm = DnsNameUtil.NormalizeFqdn(zoneCut);
        long now = Environment.TickCount64;
        if (!_delegations.ContainsKey(norm) && _delegations.Count >= _options.Cache.MaxDelegationCacheEntries)
        {
            EvictExpiredOrLruDelegations(now);
        }

        List<NsTarget> normalizedServers = servers.Select(s => s with { Ttl = minTtl }).ToList();
        _delegations[norm] = new CachedDelegationEntry(normalizedServers, now + (minTtl * 1000L), now);
        Log_CachedDelegation(norm, normalizedServers.Count, minTtl);
    }

    /// <summary>
    /// Increments the lifetime ticker for <paramref name="domainName"/>, records the observed query signature,
    /// promotes the domain to the Priority Domain List once the lifetime count meets or exceeds
    /// <see cref="DnsCacheOptions.PriorityDomainRequestThreshold"/>, seeds existing cached signatures, and enqueues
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
        int promotionThreshold = Math.Max(1, _options.Cache.PriorityDomainRequestThreshold);
        if (newCount >= promotionThreshold &&
            _priorityDomains.TryAdd(norm, now))
        {
            SeedObservedQueriesFromCache(norm, now);
            Log_PromotedPriorityDomain(norm, newCount, _options.Cache.PriorityDomainRequestThreshold);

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

        long assignedExpiry = now + ScrapeDedupWindowMs;
        if (forceRequeue)
        {
            _scrapeCooldowns[dk] = assignedExpiry;
        }
        else
        {
            // Deduplicate concurrent bursts and rapid re-queues within ScrapeDedupWindowMs using atomic CAS.
            while (true)
            {
                if (_scrapeCooldowns.TryGetValue(dk, out long eligibleAt))
                {
                    if (now < eligibleAt)
                    {
                        return false;
                    }

                    assignedExpiry = now + ScrapeDedupWindowMs;
                    if (_scrapeCooldowns.TryUpdate(dk, assignedExpiry, eligibleAt))
                    {
                        break;
                    }
                }
                else
                {
                    assignedExpiry = now + ScrapeDedupWindowMs;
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
    /// Collects all live positive resource records across cached entries matching <paramref name="rootDomain"/>
    /// (updating LRU access timestamps) with TTLs decremented by elapsed monotonic time.
    /// </summary>
    /// <param name="rootDomain">Root domain namespace.</param>
    /// <param name="qclass">DNS class filter.</param>
    /// <param name="includeDnssec">Whether DNSSEC RR types (<c>RRSIG</c>, <c>NSEC</c>, <c>NSEC3</c>, <c>DS</c>, <c>DNSKEY</c>) should be retained.</param>
    /// <returns>Sorted, deduplicated list of live resource records in the namespace.</returns>
    public List<DnsResourceRecord> GetNamespaceRecords(string rootDomain, ushort qclass, bool includeDnssec)
    {
        string rootNorm = DnsNameUtil.NormalizeFqdn(rootDomain);
        long now = Environment.TickCount64;

        // Deduplicate DO=0 and DO=1 partitions by selecting the highest-credibility / DO=1 entry per (QName, QType).
        var bestByOwnerType = new Dictionary<(string Owner, ushort QType), (CredibilityRank Cred, bool DoFlag, List<DnsResourceRecord> Records)>();

        foreach (KeyValuePair<CacheKey, CachedRecordEntry> kvp in _records)
        {
            CachedRecordEntry entry = kvp.Value;
            if (kvp.Key.QClass != qclass ||
                entry.Kind != CachedResultKind.Positive ||
                entry.DnssecStatus == DnssecStatus.Bogus ||
                now >= entry.ExpiresAtTicks)
            {
                continue;
            }

            if (!string.Equals(kvp.Key.QName, rootNorm, StringComparison.Ordinal))
            {
                continue;
            }

            if (!includeDnssec && IsDnssecMetaType(kvp.Key.QType))
            {
                continue;
            }

            entry.Touch(now);
            uint remainingTtl = (uint)Math.Max(1, (entry.ExpiresAtTicks - now) / 1000);
            IEnumerable<DnsResourceRecord> sourceRecords = includeDnssec
                ? entry.Records
                : entry.Records.Where(r => !IsDnssecMetaType(r.Type));

            List<DnsResourceRecord> adjusted = sourceRecords.Select(r => r with { Ttl = remainingTtl }).ToList();
            if (adjusted.Count == 0) continue;

            var bucketKey = (kvp.Key.QName, kvp.Key.QType);
            if (!bestByOwnerType.TryGetValue(bucketKey, out (CredibilityRank Cred, bool DoFlag, List<DnsResourceRecord> Records) existing) ||
                entry.Credibility > existing.Cred ||
                (entry.Credibility == existing.Cred && kvp.Key.DnssecOk && !existing.DoFlag))
            {
                bestByOwnerType[bucketKey] = (entry.Credibility, kvp.Key.DnssecOk, adjusted);
            }
        }

        // Order returned domain records deterministically by RRType ascending.
        return bestByOwnerType
            .OrderBy(kv => kv.Key.QType)
            .SelectMany(kv => kv.Value.Records)
            .ToList();
    }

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
                _records.TryRemove(new KeyValuePair<CacheKey, CachedRecordEntry>(kvp.Key, kvp.Value)))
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
        foreach (KeyValuePair<CacheKey, RefreshCooldownState> kvp in _priorityRefreshHistory)
        {
            if (now - kvp.Value.LastAttemptTicks > 300_000 &&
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
        if (_domainObservedQueries.Count > 1000)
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

                if (now - newestObserved > ObservedQueryStaleMs)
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
    /// Identifies all priority-listed domain query tuples whose TTL has expired or reached the configured
    /// 75%-elapsed / 10-minute-prior threshold (whichever occurs first, using strictly 75% elapsed when total TTL is
    /// shorter than the configured lead time), deduplicating against already-refreshed generations and per-target cooldowns.
    /// </summary>
    /// <returns>Ordered list of targets ready for proactive background refresh.</returns>
    public IReadOnlyList<PriorityDomainRefreshTarget> GetPriorityRefreshTargets()
    {
        if (_priorityDomains.IsEmpty)
        {
            return Array.Empty<PriorityDomainRefreshTarget>();
        }

        long now = Environment.TickCount64;
        int percentElapsed = Math.Clamp(_options.Cache.PriorityRefetchTtlPercentElapsed, 1, 99);
        long maxLeadMs = Math.Max(1, _options.Cache.PriorityRefetchMaxLeadTimeSeconds) * 1000L;
        bool defaultDnssecOk = _options.Dnssec.Enabled;
        var targets = new List<PriorityDomainRefreshTarget>();

        foreach (string priorityDomain in _priorityDomains.Keys)
        {
            var keysToCheck = new HashSet<ObservedQueryKey>();

            // Include every observed query tuple for this priority domain (normalized to active DNSSEC/IPv6 flags).
            if (_domainObservedQueries.TryGetValue(priorityDomain, out ConcurrentDictionary<ObservedQueryKey, long>? observed))
            {
                foreach (ObservedQueryKey obs in observed.Keys)
                {
                    if (obs.QType is 0 or 41 or 46 or 255) continue;
                    if (!_options.EnableIPv6 && obs.QType == 28) continue;
                    keysToCheck.Add(new ObservedQueryKey(obs.QType, obs.QClass, defaultDnssecOk));
                }
            }

            // Include any authoritative positive or NODATA cached RRSet types currently held for this exact priority domain.
            foreach (KeyValuePair<CacheKey, CachedRecordEntry> kvp in _records)
            {
                if (kvp.Key.DnssecOk == defaultDnssecOk &&
                    kvp.Key.QType is not (0 or 41 or 46 or 255) &&
                    (_options.EnableIPv6 || kvp.Key.QType != 28) &&
                    kvp.Value.Credibility == CredibilityRank.Authoritative &&
                    kvp.Value.Kind is CachedResultKind.Positive or CachedResultKind.NoData &&
                    string.Equals(kvp.Key.QName, priorityDomain, StringComparison.Ordinal))
                {
                    keysToCheck.Add(new ObservedQueryKey(kvp.Key.QType, kvp.Key.QClass, defaultDnssecOk));
                }
            }

            if (keysToCheck.Count == 0)
            {
                keysToCheck.Add(new ObservedQueryKey(1, 1, defaultDnssecOk));
            }

            // Evaluate 75% / 10-minute expiration window and pre-expiry retry cooldown per candidate tuple.
            foreach (ObservedQueryKey queryKey in keysToCheck)
            {
                var cacheKey = new CacheKey(priorityDomain, queryKey.QType, queryKey.QClass, queryKey.DnssecOk);

                if (_records.TryGetValue(cacheKey, out CachedRecordEntry? existing))
                {
                    long remainingMs = existing.ExpiresAtTicks - now;
                    long refreshLeadThresholdMs = ComputePriorityRefreshRemainingThresholdMs(
                        existing.EffectiveTtlMs,
                        percentElapsed,
                        maxLeadMs);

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

                        if (now - hist.LastAttemptTicks < effectiveCooldownMs)
                        {
                            continue;
                        }
                    }

                    targets.Add(new PriorityDomainRefreshTarget(
                        priorityDomain,
                        queryKey.QType,
                        queryKey.QClass,
                        queryKey.DnssecOk,
                        existing.ExpiresAtTicks,
                        remainingMs,
                        existing.EffectiveTtlMs));
                }
                else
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
                            maxLeadMs);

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
                            maxLeadMs);

                        if (nxRemainingMs > nxRefreshThresholdMs)
                        {
                            continue;
                        }
                    }

                    if (_priorityRefreshHistory.TryGetValue(cacheKey, out RefreshCooldownState? hist) &&
                        now - hist.LastAttemptTicks < 10_000)
                    {
                        continue;
                    }

                    targets.Add(new PriorityDomainRefreshTarget(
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

        return targets;
    }

    /// <summary>
    /// Computes the remaining-TTL millisecond threshold for triggering proactive priority refresh at either
    /// <paramref name="percentElapsed"/>% of TTL elapsed or <paramref name="maxLeadMs"/> prior to expiry,
    /// whichever occurs first (or strictly <paramref name="percentElapsed"/>% elapsed when total TTL is shorter than <paramref name="maxLeadMs"/>).
    /// </summary>
    /// <param name="rawEffectiveTtlMs">Stored original TTL duration in milliseconds.</param>
    /// <param name="percentElapsed">Configured elapsed percentage threshold (<c>1..99</c>).</param>
    /// <param name="maxLeadMs">Configured maximum lead-time threshold in milliseconds.</param>
    /// <returns>Remaining TTL threshold in milliseconds below which refresh triggers.</returns>
    private static long ComputePriorityRefreshRemainingThresholdMs(long rawEffectiveTtlMs, int percentElapsed, long maxLeadMs)
    {
        long effectiveTtlMs = Math.Max(1000L, rawEffectiveTtlMs);
        long remainingTriggerByPctMs = (effectiveTtlMs * (100 - percentElapsed)) / 100L;
        return effectiveTtlMs < maxLeadMs
            ? remainingTriggerByPctMs
            : Math.Max(maxLeadMs, remainingTriggerByPctMs);
    }

    /// <summary>
    /// Stores the latest refresh attempt timestamp and entry expiration generation for cooldown enforcement.
    /// </summary>
    /// <param name="target">Refreshed priority domain target.</param>
    /// <param name="nowTicks">Current monotonic millisecond tick count.</param>
    public void MarkPriorityRefreshAttempt(PriorityDomainRefreshTarget target, long nowTicks)
    {
        ArgumentNullException.ThrowIfNull(target);

        var key = new CacheKey(target.Domain, target.QType, target.QClass, target.DnssecOk);
        _priorityRefreshHistory[key] = new RefreshCooldownState(target.ExpiresAtTicks, nowTicks);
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
        int limit = isPriority ? MaxObservedQueryTypesForPriorityDomain : MaxObservedQueryTypesPerDomain;
        if (observed.ContainsKey(obsKey) || observed.Count < limit)
        {
            observed[obsKey] = now;
        }
    }

    private void SeedObservedQueriesFromCache(string norm, long now)
    {
        foreach (KeyValuePair<CacheKey, CachedRecordEntry> kvp in _records)
        {
            if (kvp.Value.Credibility == CredibilityRank.Authoritative &&
                kvp.Value.Kind is CachedResultKind.Positive or CachedResultKind.NoData &&
                string.Equals(kvp.Key.QName, norm, StringComparison.Ordinal))
            {
                RegisterObservedQueryForDomain(norm, kvp.Key.QType, kvp.Key.QClass, kvp.Key.DnssecOk, now, isPriority: true);
            }
        }
    }

    /// <summary>
    /// Returns a sorted snapshot of all domain names currently promoted onto the Priority Domain List.
    /// </summary>
    /// <returns>Sorted priority domain list.</returns>
    public IReadOnlyList<string> GetPriorityDomainsSnapshot()
    {
        return _priorityDomains.Keys.OrderBy(k => k, StringComparer.Ordinal).ToList();
    }

    /// <summary>
    /// Computes accurate live (non-expired) cached domain counts, live entry counts, dictionary totals,
    /// priority domain list size, and cumulative tracked domain requests.
    /// </summary>
    /// <returns>Current <see cref="DnsRecordCacheStats"/> snapshot.</returns>
    public DnsRecordCacheStats GetStats()
    {
        long now = Environment.TickCount64;
        var activeDomains = new HashSet<string>(StringComparer.Ordinal);
        int activeEntries = 0;

        foreach (KeyValuePair<CacheKey, CachedRecordEntry> kvp in _records)
        {
            if (now < kvp.Value.ExpiresAtTicks)
            {
                activeEntries++;
                activeDomains.Add(kvp.Key.QName);
            }
        }

        foreach (KeyValuePair<DomainKey, CachedRecordEntry> kvp in _nxDomains)
        {
            if (now < kvp.Value.ExpiresAtTicks)
            {
                activeEntries++;
                activeDomains.Add(kvp.Key.QName);
            }
        }

        foreach (KeyValuePair<string, CachedDelegationEntry> kvp in _delegations)
        {
            if (now < kvp.Value.ExpiresAtTicks)
            {
                activeEntries++;
                activeDomains.Add(kvp.Key);
            }
        }

        long totalTrackedRequests = 0;
        foreach (long count in _domainRequestTickers.Values)
        {
            totalTrackedRequests += count;
        }

        return new DnsRecordCacheStats(
            RecordEntries: _records.Count,
            NxDomainEntries: _nxDomains.Count,
            DelegationEntries: _delegations.Count,
            ActiveCachedDomains: activeDomains.Count,
            ActiveCacheEntries: activeEntries,
            PriorityDomainCount: _priorityDomains.Count,
            TotalTrackedDomainRequests: totalTrackedRequests);
    }

    /// <summary>
    /// Handles record/NXDOMAIN cache overflow above <see cref="DnsCacheOptions.MaxRecordCacheEntries"/> by first sweeping
    /// genuinely expired entries and then evicting the <see cref="LruEvictionBatchSize"/> (1,000) entries accessed furthest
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
            int limit = _options.Cache.MaxRecordCacheEntries;
            if ((_records.Count + _nxDomains.Count) < limit)
            {
                return;
            }

            // Pass 1: Sweep genuinely expired entries from both record and NXDOMAIN partitions atomically.
            int expiredRemoved = 0;
            foreach (KeyValuePair<CacheKey, CachedRecordEntry> kvp in _records)
            {
                if (now >= kvp.Value.ExpiresAtTicks && _records.TryRemove(kvp))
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

            // Pass 2: If total entries remain at/above limit, evict least-recently-used entries in 1,000-entry batches.
            int lruRemoved = 0;
            int safetyPasses = 0;
            while ((_records.Count + _nxDomains.Count) >= limit && safetyPasses < 4)
            {
                safetyPasses++;

                // Maintain a bounded max-heap keyed by descending LastAccessedTicks so the top holds the newest
                // among the 1,000 oldest-accessed entries across _records and _nxDomains without sign negation.
                var oldestHeap = new PriorityQueue<(bool IsNx, object Key, CachedRecordEntry Value), long>(
                    LruEvictionBatchSize + 1,
                    DescendingLongComparer);

                void ConsiderCandidate(bool isNx, object keyObj, CachedRecordEntry value)
                {
                    long lastUsed = value.LastAccessedTicks;
                    if (oldestHeap.Count < LruEvictionBatchSize)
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
                        : _records.TryRemove(new KeyValuePair<CacheKey, CachedRecordEntry>((CacheKey)victim.Key, victim.Value));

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
            if (_delegations.Count < _options.Cache.MaxDelegationCacheEntries)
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
            if (_delegations.Count >= _options.Cache.MaxDelegationCacheEntries)
            {
                int batchSize = Math.Min(LruEvictionBatchSize, _delegations.Count);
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
                                       obs.Values.All(ts => now - ts > ObservedQueryStaleMs);

                if (isSingleHit || isStaleObserved)
                {
                    if (_domainRequestTickers.TryRemove(kvp))
                    {
                        _domainObservedQueries.TryRemove(kvp.Key, out _);
                        pruned++;
                    }
                }

                if (_domainRequestTickers.Count < limit - (DomainTrackerPruneBatchSize / 2) && pruned >= DomainTrackerPruneBatchSize)
                {
                    break;
                }
            }

            // Pass 2: If still at or above limit (e.g., repeated flood hits below threshold), trim lowest-count non-priority entries.
            if (_domainRequestTickers.Count >= limit)
            {
                var victims = new List<KeyValuePair<string, long>>(DomainTrackerPruneBatchSize);
                foreach (KeyValuePair<string, long> kvp in _domainRequestTickers)
                {
                    if (_priorityDomains.ContainsKey(kvp.Key))
                    {
                        continue;
                    }

                    victims.Add(kvp);
                    if (victims.Count >= DomainTrackerPruneBatchSize * 2)
                    {
                        break;
                    }
                }

                foreach (KeyValuePair<string, long> victim in victims.OrderBy(static v => v.Value).Take(DomainTrackerPruneBatchSize))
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

    /// <summary>
    /// Composite cache lookup key for positive RRSets and per-type NODATA entries.
    /// </summary>
    /// <param name="QName">Normalized lowercase FQDN owner name.</param>
    /// <param name="QType">16-bit RR type code.</param>
    /// <param name="QClass">16-bit DNS class code.</param>
    /// <param name="DnssecOk">Whether DNSSEC RRSIG/NSEC proof data is included.</param>
    private sealed record CacheKey(string QName, ushort QType, ushort QClass, bool DnssecOk);

    /// <summary>
    /// Composite domain-wide cache key for NXDOMAIN entries (independent of QType).
    /// </summary>
    /// <param name="QName">Normalized lowercase FQDN.</param>
    /// <param name="QClass">16-bit DNS class code.</param>
    /// <param name="DnssecOk">Whether DNSSEC NSEC/NSEC3 proof authorities are stored.</param>
    private sealed record DomainKey(string QName, ushort QClass, bool DnssecOk);

    /// <summary>
    /// Client-observed query signature tuple tracked per domain for priority background pre-expiry refresh.
    /// </summary>
    /// <param name="QType">16-bit DNS RR type observed for the domain.</param>
    /// <param name="QClass">16-bit DNS class.</param>
    /// <param name="DnssecOk">DNSSEC cache partition flag.</param>
    private sealed record ObservedQueryKey(ushort QType, ushort QClass, bool DnssecOk);

    /// <summary>
    /// Tracks the last refresh attempt timestamp and refreshed cache generation expiration for a priority target.
    /// </summary>
    /// <param name="RefreshedForExpiresAtTicks">Expiration tick value targeted during the most recent refresh attempt.</param>
    /// <param name="LastAttemptTicks">Monotonic millisecond tick when the last refresh attempt ran.</param>
    private sealed record RefreshCooldownState(long RefreshedForExpiresAtTicks, long LastAttemptTicks);

    /// <summary>
    /// Thread-safe cache value storing records, credibility tier, DNSSEC status, effective TTL, expiration timestamp,
    /// and atomic monotonic LRU <see cref="LastAccessedTicks"/> timestamp.
    /// </summary>
    private sealed class CachedRecordEntry
    {
        private long _lastAccessedTicks;

        /// <summary>Positive, NXDOMAIN, or NODATA indicator.</summary>
        public CachedResultKind Kind { get; }

        /// <summary>Indicates stored CNAME alias indirection.</summary>
        public bool IsCnameAlias { get; }

        /// <summary>RFC 2181 §5.4.1 credibility rank.</summary>
        public CredibilityRank Credibility { get; }

        /// <summary>Verified DNSSEC status for this entry.</summary>
        public DnssecStatus DnssecStatus { get; }

        /// <summary>Cached RRSet normalized to uniform TTL.</summary>
        public IReadOnlyList<DnsResourceRecord> Records { get; }

        /// <summary>Cached authority SOA/NS proof records.</summary>
        public IReadOnlyList<DnsResourceRecord> AuthorityRecords { get; }

        /// <summary>Monotonic millisecond creation instant from <c>Environment.TickCount64</c>.</summary>
        public long CreatedAtTicks { get; }

        /// <summary>Monotonic millisecond expiration instant from <c>Environment.TickCount64</c>.</summary>
        public long ExpiresAtTicks { get; }

        /// <summary>Original cached TTL window in milliseconds.</summary>
        public long EffectiveTtlMs { get; }

        /// <summary>Gets the most recent access timestamp in <c>Environment.TickCount64</c> ticks.</summary>
        public long LastAccessedTicks => Volatile.Read(ref _lastAccessedTicks);

        /// <summary>
        /// Initializes a new <see cref="CachedRecordEntry"/> with initial access timestamp <paramref name="createdAtTicks"/>.
        /// </summary>
        public CachedRecordEntry(
            CachedResultKind kind,
            bool isCnameAlias,
            CredibilityRank credibility,
            DnssecStatus dnssecStatus,
            IReadOnlyList<DnsResourceRecord> records,
            IReadOnlyList<DnsResourceRecord> authorityRecords,
            long expiresAtTicks,
            long effectiveTtlMs,
            long createdAtTicks)
        {
            Kind = kind;
            IsCnameAlias = isCnameAlias;
            Credibility = credibility;
            DnssecStatus = dnssecStatus;
            Records = records;
            AuthorityRecords = authorityRecords;
            CreatedAtTicks = createdAtTicks;
            ExpiresAtTicks = expiresAtTicks;
            EffectiveTtlMs = effectiveTtlMs;
            _lastAccessedTicks = createdAtTicks;
        }

        /// <summary>Atomically updates <see cref="LastAccessedTicks"/> to <paramref name="nowTicks"/>.</summary>
        /// <param name="nowTicks">Current monotonic millisecond tick count.</param>
        public void Touch(long nowTicks) => Volatile.Write(ref _lastAccessedTicks, nowTicks);
    }

    /// <summary>
    /// Thread-safe cache value storing zone cut nameserver targets, expiration instant, and atomic LRU access ticks.
    /// </summary>
    private sealed class CachedDelegationEntry
    {
        private long _lastAccessedTicks;

        /// <summary>Delegated <see cref="NsTarget"/> entries with glue IP lists.</summary>
        public IReadOnlyList<NsTarget> Servers { get; }

        /// <summary>Monotonic millisecond expiration instant from <c>Environment.TickCount64</c>.</summary>
        public long ExpiresAtTicks { get; }

        /// <summary>Gets the most recent access timestamp in <c>Environment.TickCount64</c> ticks.</summary>
        public long LastAccessedTicks => Volatile.Read(ref _lastAccessedTicks);

        /// <summary>
        /// Initializes a new <see cref="CachedDelegationEntry"/> with initial access timestamp <paramref name="createdAtTicks"/>.
        /// </summary>
        public CachedDelegationEntry(IReadOnlyList<NsTarget> servers, long expiresAtTicks, long createdAtTicks)
        {
            Servers = servers;
            ExpiresAtTicks = expiresAtTicks;
            _lastAccessedTicks = createdAtTicks;
        }

        /// <summary>Atomically updates <see cref="LastAccessedTicks"/> to <paramref name="nowTicks"/>.</summary>
        /// <param name="nowTicks">Current monotonic millisecond tick count.</param>
        public void Touch(long nowTicks) => Volatile.Write(ref _lastAccessedTicks, nowTicks);
    }
}
