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
/// strict capacity bounding (<c>MaxRecordEntries</c> default <c>20,000</c>, minimum <c>5,000</c>) with 1,000-entry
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
    private static readonly IComparer<long> DescendingLongComparer = Comparer<long>.Create(static (a, b) => b.CompareTo(a));

    private readonly DnsServerOptions _options;
    private readonly ILogger<DnsRecordCache> _logger;

    private readonly ConcurrentDictionary<CacheKey, CachedRecordEntry> _records = new();
    private readonly ConcurrentDictionary<string, DomainKeyBucket> _domainCacheIndex = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<DomainKey, CachedRecordEntry> _nxDomains = new();
    private readonly ConcurrentDictionary<string, CachedDelegationEntry> _delegations = new(StringComparer.OrdinalIgnoreCase);

    private readonly ConcurrentDictionary<string, long> _domainRequestTickers = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, long> _priorityDomains = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<ObservedQueryKey, long>> _domainObservedQueries = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<CacheKey, RefreshCooldownState> _priorityRefreshHistory = new();

    private readonly ConcurrentDictionary<DomainKey, long> _scrapeCooldowns = new();
    private readonly Channel<DomainScrapeTarget> _scrapeQueue;

    private int _recordEvictionInProgress;
    private int _delegationEvictionInProgress;
    private int _domainTrackerPruneInProgress;
    private long _priorityDomainsVersion;
    private int _priorityRefreshCursor;

    private int MaxTrackedDomains => Math.Max(
        Math.Max(1000, _options.Cache.MinTrackedDomainsCapacity),
        _options.Cache.MaxRecordEntries * 4);

    /// <summary>
    /// Gets a monotonically increasing counter incremented whenever a domain is newly promoted
    /// onto the Priority Domain List.
    /// </summary>
    public long PriorityDomainsVersion => Volatile.Read(ref _priorityDomainsVersion);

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

        int queueCapacity = _options.Cache.Scraping.QueueCapacity;
        _scrapeQueue = queueCapacity <= 0
            ? Channel.CreateUnbounded<DomainScrapeTarget>(new UnboundedChannelOptions
            {
                SingleReader = false,
                SingleWriter = false
            })
            : Channel.CreateBounded<DomainScrapeTarget>(new BoundedChannelOptions(queueCapacity)
            {
                FullMode = BoundedChannelFullMode.DropWrite,
                SingleReader = false,
                SingleWriter = false
            });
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

            if (entry.Credibility == CredibilityRank.Authoritative &&
                _priorityDomains.ContainsKey(norm) &&
                (entry.Kind == CachedResultKind.Positive || IsCorePriorityObservedType(qtype)))
            {
                RegisterObservedQueryForDomain(norm, qtype, qclass, dnssecOk, now, isPriority: true);
            }

            if (TryRemoveRecord(new KeyValuePair<CacheKey, CachedRecordEntry>(key, entry)))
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

                    if (TryRemoveRecord(new KeyValuePair<CacheKey, CachedRecordEntry>(cnameKey, cnameEntry)))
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
    /// on <see cref="DnsCacheOptions.MaxRecordEntries"/> overflow, and rejecting <c>Bogus</c> entries.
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
        if (!alreadyPresent && (_records.Count + _nxDomains.Count) >= _options.Cache.MaxRecordEntries)
        {
            EvictRecordOverflowBatch(now);
        }

        List<DnsResourceRecord> normalizedRecords = records.Select(r => r with { Ttl = minTtl }).ToList();
        SetRecord(key, new CachedRecordEntry(
            CachedResultKind.Positive,
            isCnameAlias,
            credibility,
            dnssecStatus,
            normalizedRecords,
            authorities.ToList(),
            expiresAt,
            ttlMs,
            now));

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
            if (!_nxDomains.ContainsKey(nxKey) && (_records.Count + _nxDomains.Count) >= _options.Cache.MaxRecordEntries)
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

            // Evict any older positive/NODATA entries for this domain partition via O(1) domain index lookup.
            foreach (CacheKey domainKey in SnapshotKeysForDomain(norm))
            {
                if (domainKey.QClass == qclass &&
                    domainKey.DnssecOk == dnssecOk &&
                    _records.TryGetValue(domainKey, out CachedRecordEntry? existingEntry) &&
                    existingEntry.CreatedAtTicks <= now)
                {
                    TryRemoveRecord(new KeyValuePair<CacheKey, CachedRecordEntry>(domainKey, existingEntry));
                }
            }

            Log_CachedNxDomain(norm, dnssecOk, dnssecStatus, ttl, soaOwner);
        }
        else
        {
            var key = new CacheKey(norm, qtype, qclass, dnssecOk);
            if (!_records.ContainsKey(key) && (_records.Count + _nxDomains.Count) >= _options.Cache.MaxRecordEntries)
            {
                EvictRecordOverflowBatch(now);
            }

            SetRecord(key, new CachedRecordEntry(
                CachedResultKind.NoData,
                isCnameAlias: false,
                CredibilityRank.Authoritative,
                dnssecStatus,
                Array.Empty<DnsResourceRecord>(),
                normalizedAuth,
                expiresAt,
                ttlMs,
                now));

            if (_priorityDomains.ContainsKey(norm) &&
                (UpstreamRequestContext.Current != UpstreamRequestPriority.BackgroundScrape ||
                 IsCorePriorityObservedType(qtype)))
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
        if (!_delegations.ContainsKey(norm) && _delegations.Count >= _options.Cache.MaxDelegationEntries)
        {
            EvictExpiredOrLruDelegations(now);
        }

        List<NsTarget> normalizedServers = servers.Select(s => s with { Ttl = minTtl }).ToList();
        _delegations[norm] = new CachedDelegationEntry(normalizedServers, now + (minTtl * 1000L), now);
        Log_CachedDelegation(norm, normalizedServers.Count, minTtl);
    }

    /// <summary>
    /// Removes a cached delegation entry for <paramref name="zoneCut"/> so live iterative resolution can re-discover
    /// nameservers from Root Hints when cached NS addresses become unreachable or stale.
    /// </summary>
    /// <param name="zoneCut">Delegated zone cut domain name.</param>
    /// <returns><see langword="true"/> if an existing entry was removed; otherwise <see langword="false"/>.</returns>
    public bool RemoveDelegation(string zoneCut)
    {
        if (string.IsNullOrWhiteSpace(zoneCut))
        {
            return false;
        }

        string norm = DnsNameUtil.NormalizeFqdn(zoneCut);
        return _delegations.TryRemove(norm, out _);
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

        foreach (CacheKey cacheKey in SnapshotKeysForDomain(rootNorm))
        {
            if (cacheKey.QClass != qclass)
            {
                continue;
            }

            if (!includeDnssec && IsDnssecMetaType(cacheKey.QType))
            {
                continue;
            }

            if (!_records.TryGetValue(cacheKey, out CachedRecordEntry? entry) ||
                entry.Kind != CachedResultKind.Positive ||
                entry.DnssecStatus == DnssecStatus.Bogus ||
                now >= entry.ExpiresAtTicks)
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

            var bucketKey = (cacheKey.QName, cacheKey.QType);
            if (!bestByOwnerType.TryGetValue(bucketKey, out (CredibilityRank Cred, bool DoFlag, List<DnsResourceRecord> Records) existing) ||
                entry.Credibility > existing.Cred ||
                (entry.Credibility == existing.Cred && cacheKey.DnssecOk && !existing.DoFlag))
            {
                bestByOwnerType[bucketKey] = (entry.Credibility, cacheKey.DnssecOk, adjusted);
            }
        }

        // Order returned domain records deterministically by RRType ascending.
        return bestByOwnerType
            .OrderBy(kv => kv.Key.QType)
            .SelectMany(kv => kv.Value.Records)
            .ToList();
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
    /// Tracks the last refresh attempt timestamp, failure streak, and refreshed cache generation expiration for a priority target.
    /// </summary>
    /// <param name="RefreshedForExpiresAtTicks">Expiration tick value targeted during the most recent refresh attempt.</param>
    /// <param name="LastAttemptTicks">Monotonic millisecond tick when the last refresh attempt ran.</param>
    /// <param name="ConsecutiveMisses">Consecutive failed refresh attempts for exponential backoff.</param>
    private sealed record RefreshCooldownState(long RefreshedForExpiresAtTicks, long LastAttemptTicks, int ConsecutiveMisses);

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

    /// <summary>
    /// Synchronized per-domain key bucket backing the O(1) <c>_domainCacheIndex</c>.
    /// </summary>
    private sealed class DomainKeyBucket
    {
        public object Sync { get; } = new();
        public HashSet<CacheKey> Keys { get; } = new();
        public bool Removed;
    }
}
