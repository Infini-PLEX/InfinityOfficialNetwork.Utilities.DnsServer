#nullable enable

using System.Collections.Concurrent;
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
/// Thread-safe, bounded, TTL-respecting DNS RRSet, negative response, delegation, and priority-tracking cache
/// conforming to RFC 1034, RFC 2181 §5.2/§5.4.1/§8, and RFC 2308 §5/§6.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Eliminates redundant upstream DNS-over-TCP round trips while preserving authoritative credibility
/// ordering, domain-wide NXDOMAIN semantics, per-type NODATA caching, DNSSEC (<c>DO</c>/<c>AD</c>) partitioning,
/// lifetime per-domain request counters, Priority Domain List promotion, and atomic background scrubbing.
/// </para>
/// <para>
/// <b>Contract:</b> Every stored and returned TTL is clamped and decremented by elapsed monotonic wall time
/// (<c>Environment.TickCount64</c>). All expired removals use value-matched <see cref="ConcurrentDictionary{TKey, TValue}.TryRemove(KeyValuePair{TKey, TValue})"/>
/// so concurrent request handlers racing with the scrubber never observe partial state or delete newly stored entries.
/// </para>
/// </remarks>
internal sealed class DnsRecordCache : IDnsRecordCache
{
    private const int MaxObservedQueryTypesPerDomain = 24;

    private readonly DnsServerOptions _options;
    private readonly ILogger<DnsRecordCache> _logger;

    private readonly ConcurrentDictionary<CacheKey, CachedRecordEntry> _records = new();
    private readonly ConcurrentDictionary<DomainKey, CachedRecordEntry> _nxDomains = new();
    private readonly ConcurrentDictionary<string, CachedDelegationEntry> _delegations = new(StringComparer.OrdinalIgnoreCase);

    private readonly ConcurrentDictionary<string, long> _domainRequestTickers = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, long> _priorityDomains = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<ObservedQueryKey, long>> _domainObservedQueries = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<CacheKey, RefreshCooldownState> _priorityRefreshHistory = new();

    /// <summary>
    /// Initializes a new <see cref="DnsRecordCache"/> bound to server cache TTL and capacity limits.
    /// </summary>
    /// <param name="options">Validated DNS server configuration options.</param>
    /// <param name="logger">Structured logger for cache hit/store/eviction/promotion diagnostics.</param>
    public DnsRecordCache(IOptions<DnsServerOptions> options, ILogger<DnsRecordCache> logger)
    {
        // Guard injected dependencies cleanly at construction time.
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>
    /// Looks up a live positive RRSet, cached CNAME indirection, domain-wide NXDOMAIN, or type-specific NODATA entry.
    /// Guarantees expired entries are rejected even if the background scrubber has not yet swept them.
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
        var nxKey = new DomainKey(norm, qclass, dnssecOk);
        if (_nxDomains.TryGetValue(nxKey, out CachedRecordEntry? nxEntry))
        {
            if (now < nxEntry.ExpiresAtTicks)
            {
                uint remainingTtl = (uint)Math.Max(1, (nxEntry.ExpiresAtTicks - now) / 1000);
                List<DnsResourceRecord> adjustedAuth = nxEntry.AuthorityRecords
                    .Select(r => r with { Ttl = remainingTtl })
                    .ToList();

                _logger.LogDebug(
                    "RecordCache NXDOMAIN hit for ({QName}, Class={QClass}, DO={DO}, Dnssec={Dnssec}, RemainingTtl={Ttl}s).",
                    norm, DnsTypes.FormatClass(qclass), dnssecOk, nxEntry.DnssecStatus, remainingTtl);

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
                _logger.LogDebug("Removed expired NXDOMAIN entry on read for ({QName}, DO={DO}).", norm, dnssecOk);
            }
        }

        // Step 2: Check exact (QName, QType, QClass, DO) record or NODATA entry.
        var key = new CacheKey(norm, qtype, qclass, dnssecOk);
        if (_records.TryGetValue(key, out CachedRecordEntry? entry))
        {
            if (now < entry.ExpiresAtTicks)
            {
                uint remainingTtl = (uint)Math.Max(1, (entry.ExpiresAtTicks - now) / 1000);
                List<DnsResourceRecord> adjustedRecords = entry.Records
                    .Select(r => r with { Ttl = remainingTtl })
                    .ToList();
                List<DnsResourceRecord> adjustedAuth = entry.AuthorityRecords
                    .Select(r => r with { Ttl = remainingTtl })
                    .ToList();

                _logger.LogDebug(
                    "RecordCache {Kind} hit for ({QName}, {QType}, DO={DO}, Dnssec={Dnssec}, Count={Count}, RemainingTtl={Ttl}s).",
                    entry.Kind, norm, DnsTypes.FormatRecordType(qtype), dnssecOk, entry.DnssecStatus, adjustedRecords.Count, remainingTtl);

                result = new CachedRecordResult(
                    entry.Kind,
                    entry.IsCnameAlias,
                    adjustedRecords,
                    adjustedAuth,
                    entry.DnssecStatus);
                return true;
            }

            if (_records.TryRemove(new KeyValuePair<CacheKey, CachedRecordEntry>(key, entry)))
            {
                _logger.LogDebug("Removed expired {Kind} entry on read for ({QName}, {QType}, DO={DO}).",
                    entry.Kind, norm, DnsTypes.FormatRecordType(qtype), dnssecOk);
            }
        }

        // Step 3: Check cached CNAME alias when querying non-CNAME/non-DNSSEC-meta types per RFC 1034 §3.6.2.
        if (qtype is not (5 or 43 or 46 or 47 or 48 or 50 or 255))
        {
            var cnameKey = new CacheKey(norm, 5, qclass, dnssecOk);
            if (_records.TryGetValue(cnameKey, out CachedRecordEntry? cnameEntry))
            {
                if (now < cnameEntry.ExpiresAtTicks)
                {
                    uint remainingTtl = (uint)Math.Max(1, (cnameEntry.ExpiresAtTicks - now) / 1000);
                    List<DnsResourceRecord> adjustedCname = cnameEntry.Records
                        .Select(r => r with { Ttl = remainingTtl })
                        .ToList();

                    _logger.LogDebug(
                        "RecordCache CNAME alias hit for ({QName}, ReqType={QType}, DO={DO}, Dnssec={Dnssec}, RemainingTtl={Ttl}s).",
                        norm, DnsTypes.FormatRecordType(qtype), dnssecOk, cnameEntry.DnssecStatus, remainingTtl);

                    result = new CachedRecordResult(
                        CachedResultKind.Positive,
                        IsCnameAlias: true,
                        adjustedCname,
                        Array.Empty<DnsResourceRecord>(),
                        cnameEntry.DnssecStatus);
                    return true;
                }

                if (_records.TryRemove(new KeyValuePair<CacheKey, CachedRecordEntry>(cnameKey, cnameEntry)))
                {
                    _logger.LogDebug("Removed expired CNAME alias entry on read for ({QName}, DO={DO}).", norm, dnssecOk);
                }
            }
        }

        result = null;
        return false;
    }

    /// <summary>
    /// Stores a positive RRSet in the cache normalized to a uniform RRSet TTL per RFC 2181 §5.2,
    /// enforcing configured maximum positive TTL, RFC 2181 §5.4.1 credibility precedence, and rejecting <c>Bogus</c> entries.
    /// </summary>
    /// <param name="qname">Owner domain name of the RRSet.</param>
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
        if (records.Count == 0) return;

        // Never store cryptographically Bogus data in the cache per RFC 4035.
        if (dnssecStatus == DnssecStatus.Bogus)
        {
            _logger.LogWarning("Refused caching Bogus DNSSEC RRSet for ({QName}, {QType}).",
                qname, DnsTypes.FormatRecordType(qtype));
            return;
        }

        // Compute uniform RRSet TTL clamped by RFC 2181 §8 MSB rule and configured ceiling.
        uint minTtl = records.Min(r => (r.Ttl & 0x80000000u) != 0 ? 0u : r.Ttl);
        minTtl = Math.Min(minTtl, _options.MaxPositiveTtlSeconds);
        if (minTtl == 0)
        {
            _logger.LogDebug("Skipping cache store for ({QName}, {QType}): effective TTL is 0.", qname, DnsTypes.FormatRecordType(qtype));
            return;
        }

        string norm = DnsNameUtil.NormalizeFqdn(qname);
        long now = Environment.TickCount64;
        long ttlMs = minTtl * 1000L;
        long expiresAt = now + ttlMs;
        var key = new CacheKey(norm, qtype, qclass, dnssecOk);

        // Enforce RFC 2181 §5.4.1: lower-credibility glue may never replace live authoritative entries.
        if (_records.TryGetValue(key, out CachedRecordEntry? existing) &&
            now < existing.ExpiresAtTicks &&
            (existing.Credibility > credibility ||
             (existing.Credibility == credibility && existing.DnssecStatus == DnssecStatus.Secure && dnssecStatus == DnssecStatus.Indeterminate)))
        {
            _logger.LogDebug("Refused cache overwrite ({NewCred}/{NewSec}) for ({QName}, {QType}); keeping ({ExistingCred}/{ExistingSec}).",
                credibility, dnssecStatus, norm, DnsTypes.FormatRecordType(qtype), existing.Credibility, existing.DnssecStatus);
            return;
        }

        // Enforce soft capacity bound before inserting new entries.
        if (_records.Count >= _options.MaxRecordCacheEntries)
        {
            EvictExpiredOrOldest(_records, _options.MaxRecordCacheEntries, now, "RecordCache");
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
            ttlMs);

        _logger.LogDebug("Cached POSITIVE ({QName}, {QType}, DO={DO}, Dnssec={Dnssec}, Count={Count}, TTL={Ttl}s, Cred={Cred}).",
            norm, DnsTypes.FormatRecordType(qtype), dnssecOk, dnssecStatus, normalizedRecords.Count, minTtl, credibility);
    }

    /// <summary>
    /// Stores an authoritative negative response (NXDOMAIN or NODATA) using <c>min(SOA.TTL, SOA.Minimum, MaxNegativeTtlSeconds)</c>
    /// in compliance with RFC 2308 §5, refusing storage if <paramref name="dnssecStatus"/> is <see cref="DnssecStatus.Bogus"/>.
    /// </summary>
    /// <param name="qname">Queried domain name.</param>
    /// <param name="qtype">Queried RR type.</param>
    /// <param name="qclass">Queried class.</param>
    /// <param name="dnssecOk">DNSSEC-OK flag for partition isolation.</param>
    /// <param name="isNxDomain"><see langword="true"/> for NXDOMAIN (<c>RCODE=3</c>); <see langword="false"/> for NODATA.</param>
    /// <param name="authorities">Authority section records; must contain a valid parsed <c>SOA</c>.</param>
    /// <param name="dnssecStatus">Validated DNSSEC status assigned to this negative entry.</param>
    public void StoreNegative(
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        bool isNxDomain,
        IReadOnlyList<DnsResourceRecord> authorities,
        DnssecStatus dnssecStatus = DnssecStatus.Indeterminate)
    {
        if (dnssecStatus == DnssecStatus.Bogus)
        {
            _logger.LogWarning("Refused caching Bogus DNSSEC negative response for '{QName}'.", qname);
            return;
        }

        // RFC 2308 §5 forbids negative caching unless a valid SOA record is present in Authority.
        DnsResourceRecord? soa = authorities.FirstOrDefault(a => a.Type == 6 && a.ParsedData is SoaRecordData);
        if (soa?.ParsedData is not SoaRecordData soaData)
        {
            _logger.LogDebug("Skipping negative cache store for '{QName}': no valid SOA record present per RFC 2308 §5.", qname);
            return;
        }

        uint soaTtl = (soa.Ttl & 0x80000000u) != 0 ? 0u : soa.Ttl;
        uint soaMin = (soaData.Minimum & 0x80000000u) != 0 ? 0u : soaData.Minimum;
        uint ttl = Math.Min(Math.Min(soaTtl, soaMin), _options.MaxNegativeTtlSeconds);
        if (ttl == 0)
        {
            _logger.LogDebug("Skipping negative cache store for '{QName}': effective negative TTL is 0.", qname);
            return;
        }

        string norm = DnsNameUtil.NormalizeFqdn(qname);
        long now = Environment.TickCount64;
        long ttlMs = ttl * 1000L;
        long expiresAt = now + ttlMs;
        List<DnsResourceRecord> normalizedAuth = authorities.Select(a => a with { Ttl = ttl }).ToList();

        // Store either in the domain-wide NXDOMAIN partition or the per-QType NODATA partition.
        if (isNxDomain)
        {
            if (_nxDomains.Count >= _options.MaxRecordCacheEntries)
            {
                EvictExpiredOrOldest(_nxDomains, _options.MaxRecordCacheEntries, now, "NxDomainCache");
            }

            _nxDomains[new DomainKey(norm, qclass, dnssecOk)] = new CachedRecordEntry(
                CachedResultKind.NxDomain,
                IsCnameAlias: false,
                CredibilityRank.Authoritative,
                dnssecStatus,
                Array.Empty<DnsResourceRecord>(),
                normalizedAuth,
                expiresAt,
                ttlMs);

            _logger.LogDebug("Cached NXDOMAIN ({QName}, DO={DO}, Dnssec={Dnssec}, TTL={Ttl}s, SOA={SoaOwner}).",
                norm, dnssecOk, dnssecStatus, ttl, soa.Name);
        }
        else
        {
            if (_records.Count >= _options.MaxRecordCacheEntries)
            {
                EvictExpiredOrOldest(_records, _options.MaxRecordCacheEntries, now, "RecordCache");
            }

            _records[new CacheKey(norm, qtype, qclass, dnssecOk)] = new CachedRecordEntry(
                CachedResultKind.NoData,
                IsCnameAlias: false,
                CredibilityRank.Authoritative,
                dnssecStatus,
                Array.Empty<DnsResourceRecord>(),
                normalizedAuth,
                expiresAt,
                ttlMs);

            _logger.LogDebug("Cached NODATA ({QName}, {QType}, DO={DO}, Dnssec={Dnssec}, TTL={Ttl}s, SOA={SoaOwner}).",
                norm, DnsTypes.FormatRecordType(qtype), dnssecOk, dnssecStatus, ttl, soa.Name);
        }
    }

    /// <summary>
    /// Retrieves cached nameserver delegation targets for a zone cut if still within TTL.
    /// </summary>
    /// <param name="zoneCut">Zone cut domain name (e.g., <c>"example.com"</c>).</param>
    /// <param name="servers">Receives a copy of live <see cref="NsTarget"/> entries on hit.</param>
    /// <returns><see langword="true"/> if live delegation exists; otherwise <see langword="false"/>.</returns>
    public bool TryGetDelegation(string zoneCut, out List<NsTarget>? servers)
    {
        string norm = DnsNameUtil.NormalizeFqdn(zoneCut);
        if (_delegations.TryGetValue(norm, out CachedDelegationEntry? entry))
        {
            if (Environment.TickCount64 < entry.ExpiresAtTicks)
            {
                servers = entry.Servers.ToList();
                return true;
            }

            if (_delegations.TryRemove(new KeyValuePair<string, CachedDelegationEntry>(norm, entry)))
            {
                _logger.LogDebug("Removed expired delegation entry on read for zone '{ZoneCut}'.", norm);
            }
        }

        servers = null;
        return false;
    }

    /// <summary>
    /// Stores delegated nameserver targets for a zone cut using the minimum NS record TTL capped by configuration.
    /// </summary>
    /// <param name="zoneCut">Delegated zone cut name.</param>
    /// <param name="servers">Non-empty list of <see cref="NsTarget"/> entries.</param>
    public void StoreDelegation(string zoneCut, IReadOnlyList<NsTarget> servers)
    {
        if (servers.Count == 0) return;

        // Clamp TTL against RFC 2181 MSB rule and MaxPositiveTtlSeconds.
        uint minTtl = servers.Min(s => (s.Ttl & 0x80000000u) != 0 ? 0u : s.Ttl);
        minTtl = Math.Min(minTtl, _options.MaxPositiveTtlSeconds);
        if (minTtl == 0) return;

        long now = Environment.TickCount64;
        if (_delegations.Count >= _options.MaxDelegationCacheEntries)
        {
            EvictExpiredOrOldestDelegations(now);
        }

        string norm = DnsNameUtil.NormalizeFqdn(zoneCut);
        _delegations[norm] = new CachedDelegationEntry(servers.ToList(), now + (minTtl * 1000L));

        _logger.LogDebug("Cached delegation for zone '{ZoneCut}' ({NsCount} servers, TTL={Ttl}s).", norm, servers.Count, minTtl);
    }

    /// <summary>
    /// Increments the lifetime ticker for <paramref name="domainName"/>, logs debug count progression,
    /// tracks observed query signatures, and promotes the domain to the Priority Domain List once the
    /// lifetime count strictly exceeds <see cref="DnsServerOptions.PriorityDomainRequestThreshold"/>.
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
        long newCount = _domainRequestTickers.AddOrUpdate(norm, 1L, static (_, current) => current + 1L);

        // Track concrete query signatures (skip ANY=255) so pre-expiry refresh knows which types to refresh.
        if (qtype is not (0 or 41 or 255))
        {
            ConcurrentDictionary<ObservedQueryKey, long> observed = _domainObservedQueries.GetOrAdd(
                norm,
                static _ => new ConcurrentDictionary<ObservedQueryKey, long>());

            var obsKey = new ObservedQueryKey(qtype, qclass, dnssecOk);
            if (observed.ContainsKey(obsKey) || observed.Count < MaxObservedQueryTypesPerDomain)
            {
                observed[obsKey] = now;
            }
        }

        _logger.LogDebug("Domain request ticker incremented: Domain={Domain}, LifetimeRequests={Count}.", norm, newCount);

        // Promote once when ticker strictly exceeds configured threshold (default > 10 => on 11th request).
        if (newCount > _options.PriorityDomainRequestThreshold &&
            _priorityDomains.TryAdd(norm, now))
        {
            _logger.LogInformation(
                "Promoted domain '{Domain}' to Priority Domain List (LifetimeRequests={Count}, Threshold={Threshold}).",
                norm, newCount, _options.PriorityDomainRequestThreshold);
        }
    }

    /// <summary>
    /// Collects all live positive resource records across the entire namespace rooted at <paramref name="rootDomain"/>
    /// (both exact owner records and cached subdomains) with decremented TTLs.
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

            if (!DnsNameUtil.IsSubdomainOrEqual(kvp.Key.QName, rootNorm))
            {
                continue;
            }

            if (!includeDnssec && IsDnssecMetaType(kvp.Key.QType))
            {
                continue;
            }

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

        // Order exact root domain records first, followed by subdomains alphabetically and RRType ascending.
        return bestByOwnerType
            .OrderBy(kv => kv.Key.Owner == rootNorm ? 0 : 1)
            .ThenBy(kv => kv.Key.Owner, StringComparer.Ordinal)
            .ThenBy(kv => kv.Key.QType)
            .SelectMany(kv => kv.Value.Records)
            .ToList();
    }

    /// <summary>
    /// Scans all cache dictionaries and atomically compare-and-removes expired entries, also pruning stale cooldown history.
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

        return removed;
    }

    /// <summary>
    /// Identifies all priority-listed domain query tuples whose TTL has expired or is within <paramref name="leadTimeSeconds"/>
    /// of expiration, deduplicating against already-refreshed generations and per-target cooldowns.
    /// </summary>
    /// <param name="leadTimeSeconds">Pre-expiration threshold in seconds (default 60s).</param>
    /// <returns>Ordered list of targets ready for proactive background refresh.</returns>
    public IReadOnlyList<PriorityDomainRefreshTarget> GetPriorityRefreshTargets(int leadTimeSeconds)
    {
        if (_priorityDomains.IsEmpty)
        {
            return Array.Empty<PriorityDomainRefreshTarget>();
        }

        long now = Environment.TickCount64;
        long leadTimeMs = Math.Max(1, leadTimeSeconds) * 1000L;
        bool defaultDnssecOk = _options.EnableDnssecValidation;
        var targets = new List<PriorityDomainRefreshTarget>();

        foreach (string priorityDomain in _priorityDomains.Keys)
        {
            var keysToCheck = new HashSet<ObservedQueryKey>();

            // Include every client-observed query tuple for this priority domain.
            if (_domainObservedQueries.TryGetValue(priorityDomain, out ConcurrentDictionary<ObservedQueryKey, long>? observed))
            {
                foreach (ObservedQueryKey obs in observed.Keys)
                {
                    keysToCheck.Add(obs);
                }
            }

            // Include any live or expiring cached RRSet types currently held for this exact priority domain.
            foreach (KeyValuePair<CacheKey, CachedRecordEntry> kvp in _records)
            {
                if (kvp.Key.QName == priorityDomain && kvp.Value.Kind == CachedResultKind.Positive)
                {
                    keysToCheck.Add(new ObservedQueryKey(kvp.Key.QType, kvp.Key.QClass, kvp.Key.DnssecOk));
                }
            }

            if (keysToCheck.Count == 0)
            {
                keysToCheck.Add(new ObservedQueryKey(1, 1, defaultDnssecOk));
            }

            // Evaluate expiration remaining time and short-TTL cooldown per candidate tuple.
            foreach (ObservedQueryKey queryKey in keysToCheck)
            {
                var cacheKey = new CacheKey(priorityDomain, queryKey.QType, queryKey.QClass, queryKey.DnssecOk);

                if (_records.TryGetValue(cacheKey, out CachedRecordEntry? existing))
                {
                    long remainingMs = existing.ExpiresAtTicks - now;
                    if (remainingMs > leadTimeMs)
                    {
                        continue;
                    }

                    if (_priorityRefreshHistory.TryGetValue(cacheKey, out RefreshCooldownState? hist))
                    {
                        if (hist.RefreshedForExpiresAtTicks == existing.ExpiresAtTicks && remainingMs > 0)
                        {
                            continue;
                        }

                        long cooldownMs = ComputeCooldownMs(existing.EffectiveTtlMs);
                        if (now - hist.LastAttemptTicks < cooldownMs)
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
                    // Skip missing record refresh when a long-lived NXDOMAIN proof already covers this domain cleanly.
                    var nxKey = new DomainKey(priorityDomain, queryKey.QClass, queryKey.DnssecOk);
                    if (_nxDomains.TryGetValue(nxKey, out CachedRecordEntry? nxEntry) &&
                        nxEntry.ExpiresAtTicks - now > leadTimeMs)
                    {
                        continue;
                    }

                    if (_priorityRefreshHistory.TryGetValue(cacheKey, out RefreshCooldownState? hist) &&
                        now - hist.LastAttemptTicks < 15_000)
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
    /// Stores the latest refresh attempt timestamp and entry expiration generation for cooldown enforcement.
    /// </summary>
    /// <param name="target">Refreshed priority domain target.</param>
    /// <param name="nowTicks">Current monotonic millisecond tick count.</param>
    public void MarkPriorityRefreshAttempt(PriorityDomainRefreshTarget target, long nowTicks)
    {
        var key = new CacheKey(target.Domain, target.QType, target.QClass, target.DnssecOk);
        _priorityRefreshHistory[key] = new RefreshCooldownState(target.ExpiresAtTicks, nowTicks);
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
    /// Sweeps expired entries from a record/NXDOMAIN dictionary or evicts the oldest-expiring 10% slice under memory pressure
    /// using atomic value-matched removals.
    /// </summary>
    /// <typeparam name="TKey">Dictionary key type (<see cref="CacheKey"/> or <see cref="DomainKey"/>).</typeparam>
    /// <param name="dict">Target dictionary to prune.</param>
    /// <param name="maxEntries">Configured entry limit used to size fallback eviction batch.</param>
    /// <param name="now">Current monotonic tick count in milliseconds.</param>
    /// <param name="cacheName">Logical partition name emitted in diagnostics.</param>
    private void EvictExpiredOrOldest<TKey>(
        ConcurrentDictionary<TKey, CachedRecordEntry> dict,
        int maxEntries,
        long now,
        string cacheName) where TKey : notnull
    {
        int removed = 0;

        // First pass: atomically remove genuinely expired entries without touching concurrently refreshed values.
        foreach (KeyValuePair<TKey, CachedRecordEntry> kvp in dict)
        {
            if (now >= kvp.Value.ExpiresAtTicks && dict.TryRemove(kvp))
            {
                removed++;
            }
        }

        // Second pass: if capacity is still exhausted by live entries, evict oldest-expiring 10% atomically.
        if (removed == 0)
        {
            int toEvict = Math.Max(1, maxEntries / 10);
            foreach (KeyValuePair<TKey, CachedRecordEntry> kvp in dict.OrderBy(k => k.Value.ExpiresAtTicks).Take(toEvict))
            {
                if (dict.TryRemove(kvp)) removed++;
            }
        }

        _logger.LogDebug("Evicted {Count} entries from {CacheName} (Remaining={Remaining}).", removed, cacheName, dict.Count);
    }

    /// <summary>
    /// Sweeps expired delegation entries or evicts the oldest-expiring 10% slice when delegation capacity is full.
    /// </summary>
    /// <param name="now">Current monotonic tick count in milliseconds.</param>
    private void EvictExpiredOrOldestDelegations(long now)
    {
        int removed = 0;

        // Remove expired delegation entries first using value-matched TryRemove.
        foreach (KeyValuePair<string, CachedDelegationEntry> kvp in _delegations)
        {
            if (now >= kvp.Value.ExpiresAtTicks && _delegations.TryRemove(kvp))
            {
                removed++;
            }
        }

        // Fall back to evicting nearest-to-expiry 10% if no entries were expired.
        if (removed == 0)
        {
            int toEvict = Math.Max(1, _options.MaxDelegationCacheEntries / 10);
            foreach (KeyValuePair<string, CachedDelegationEntry> kvp in _delegations.OrderBy(k => k.Value.ExpiresAtTicks).Take(toEvict))
            {
                if (_delegations.TryRemove(kvp)) removed++;
            }
        }

        _logger.LogDebug("Evicted {Count} entries from DelegationCache (Remaining={Remaining}).", removed, _delegations.Count);
    }

    /// <summary>
    /// Computes the minimum backoff cooldown between consecutive priority pre-expiry refreshes for short-TTL records.
    /// </summary>
    /// <param name="effectiveTtlMs">Original cached TTL duration in milliseconds.</param>
    /// <returns>Cooldown duration in milliseconds clamped to <c>15_000..30_000</c>.</returns>
    private static long ComputeCooldownMs(long effectiveTtlMs) =>
        effectiveTtlMs <= 0 ? 15_000 : Math.Clamp(effectiveTtlMs / 2, 15_000, 30_000);

    /// <summary>Returns <see langword="true"/> for DNSSEC cryptographic metadata types stripped from <c>DO=0</c> responses.</summary>
    /// <param name="rrType">16-bit DNS resource record type code.</param>
    /// <returns><see langword="true"/> if <paramref name="rrType"/> is <c>DS</c>, <c>RRSIG</c>, <c>NSEC</c>, <c>DNSKEY</c>, <c>NSEC3</c>, or <c>NSEC3PARAM</c>.</returns>
    private static bool IsDnssecMetaType(ushort rrType) => rrType is 43 or 46 or 47 or 48 or 50 or 51;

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
    /// Internal cache value storing records, credibility tier, DNSSEC status, effective TTL, and monotonic expiration timestamp.
    /// </summary>
    /// <param name="Kind">Positive, NXDOMAIN, or NODATA indicator.</param>
    /// <param name="IsCnameAlias">Indicates stored CNAME alias indirection.</param>
    /// <param name="Credibility">RFC 2181 §5.4.1 credibility rank.</param>
    /// <param name="DnssecStatus">Verified DNSSEC status for this entry.</param>
    /// <param name="Records">Cached RRSet normalized to uniform TTL.</param>
    /// <param name="AuthorityRecords">Cached authority SOA/NS proof records.</param>
    /// <param name="ExpiresAtTicks">Monotonic millisecond expiration instant from <c>Environment.TickCount64</c>.</param>
    /// <param name="EffectiveTtlMs">Original cached TTL window in milliseconds.</param>
    private sealed record CachedRecordEntry(
        CachedResultKind Kind,
        bool IsCnameAlias,
        CredibilityRank Credibility,
        DnssecStatus DnssecStatus,
        IReadOnlyList<DnsResourceRecord> Records,
        IReadOnlyList<DnsResourceRecord> AuthorityRecords,
        long ExpiresAtTicks,
        long EffectiveTtlMs);

    /// <summary>
    /// Internal cache value storing zone cut nameserver targets and monotonic expiration timestamp.
    /// </summary>
    /// <param name="Servers">Delegated <see cref="NsTarget"/> entries with glue IP lists.</param>
    /// <param name="ExpiresAtTicks">Monotonic millisecond expiration instant from <c>Environment.TickCount64</c>.</param>
    private sealed record CachedDelegationEntry(IReadOnlyList<NsTarget> Servers, long ExpiresAtTicks);
}
