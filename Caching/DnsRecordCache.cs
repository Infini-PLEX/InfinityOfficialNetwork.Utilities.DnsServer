#nullable enable

using System.Collections.Concurrent;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Caching;

/// <summary>
/// Thread-safe, bounded, TTL-respecting DNS RRSet, negative response, and delegation cache
/// conforming to RFC 1034, RFC 2181 §5.2/§5.4.1/§8, and RFC 2308 §5/§6.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Eliminates redundant upstream DNS-over-TCP round trips while preserving authoritative
/// credibility ordering, domain-wide NXDOMAIN semantics, per-type NODATA caching, and DNSSEC (<c>DO</c>) partitioning.
/// </para>
/// <para>
/// <b>Contract:</b> Every stored and returned TTL is dynamically clamped and decremented by elapsed wall time
/// (<c>Environment.TickCount64</c>). All mutations and evictions are logged via <see cref="ILogger{DnsRecordCache}"/>
/// under the active request scope or explicit internal cache context.
/// </para>
/// </remarks>
internal sealed class DnsRecordCache : IDnsRecordCache
{
    private readonly DnsServerOptions _options;
    private readonly ILogger<DnsRecordCache> _logger;

    private readonly ConcurrentDictionary<CacheKey, CachedRecordEntry> _records = new();
    private readonly ConcurrentDictionary<DomainKey, CachedRecordEntry> _nxDomains = new();
    private readonly ConcurrentDictionary<string, CachedDelegationEntry> _delegations = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Initializes a new <see cref="DnsRecordCache"/> bound to server cache TTL and capacity limits.
    /// </summary>
    /// <param name="options">Validated DNS server configuration options.</param>
    /// <param name="logger">Structured logger for cache hit/store/eviction diagnostics.</param>
    public DnsRecordCache(IOptions<DnsServerOptions> options, ILogger<DnsRecordCache> logger)
    {
        // Guard injected dependencies cleanly at construction time.
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>
    /// Looks up a live positive RRSet, cached CNAME indirection, domain-wide NXDOMAIN, or type-specific NODATA entry.
    /// </summary>
    /// <param name="qname">Domain name to query.</param>
    /// <param name="qtype">16-bit RR type code.</param>
    /// <param name="qclass">16-bit DNS class code.</param>
    /// <param name="dnssecOk">Whether the caller requires DNSSEC (<c>DO=1</c>) records/proofs.</param>
    /// <param name="result">When found and non-expired, receives the TTL-adjusted <see cref="CachedRecordResult"/>.</param>
    /// <returns><see langword="true"/> on a cache hit; <see langword="false"/> if absent or expired.</returns>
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

                _logger.LogDebug("RecordCache NXDOMAIN hit for ({QName}, Class={QClass}, DO={DO}, RemainingTtl={Ttl}s).",
                    norm, DnsTypes.FormatClass(qclass), dnssecOk, remainingTtl);

                result = new CachedRecordResult(CachedResultKind.NxDomain, false, Array.Empty<DnsResourceRecord>(), adjustedAuth);
                return true;
            }

            if (_nxDomains.TryRemove(nxKey, out _))
            {
                _logger.LogDebug("Removed expired NXDOMAIN entry for ({QName}, DO={DO}).", norm, dnssecOk);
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

                _logger.LogDebug("RecordCache {Kind} hit for ({QName}, {QType}, DO={DO}, Count={Count}, RemainingTtl={Ttl}s).",
                    entry.Kind, norm, DnsTypes.FormatRecordType(qtype), dnssecOk, adjustedRecords.Count, remainingTtl);

                result = new CachedRecordResult(entry.Kind, entry.IsCnameAlias, adjustedRecords, adjustedAuth);
                return true;
            }

            if (_records.TryRemove(key, out _))
            {
                _logger.LogDebug("Removed expired {Kind} entry for ({QName}, {QType}, DO={DO}).",
                    entry.Kind, norm, DnsTypes.FormatRecordType(qtype), dnssecOk);
            }
        }

        // Step 3: Check cached CNAME alias when querying non-CNAME/non-DNSSEC-meta types per RFC 1034 §3.6.2.
        if (qtype is not (5 or 43 or 46 or 47 or 48 or 255))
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

                    _logger.LogDebug("RecordCache CNAME alias hit for ({QName}, ReqType={QType}, DO={DO}, RemainingTtl={Ttl}s).",
                        norm, DnsTypes.FormatRecordType(qtype), dnssecOk, remainingTtl);

                    result = new CachedRecordResult(CachedResultKind.Positive, true, adjustedCname, Array.Empty<DnsResourceRecord>());
                    return true;
                }

                if (_records.TryRemove(cnameKey, out _))
                {
                    _logger.LogDebug("Removed expired CNAME alias entry for ({QName}, DO={DO}).", norm, dnssecOk);
                }
            }
        }

        result = null;
        return false;
    }

    /// <summary>
    /// Stores a positive RRSet in the cache normalized to a uniform RRSet TTL per RFC 2181 §5.2,
    /// enforcing configured maximum positive TTL and RFC 2181 §5.4.1 credibility precedence.
    /// </summary>
    /// <param name="qname">Owner domain name of the RRSet.</param>
    /// <param name="qtype">16-bit RR type code.</param>
    /// <param name="qclass">16-bit DNS class code.</param>
    /// <param name="dnssecOk">Whether DNSSEC signatures are included in <paramref name="records"/>.</param>
    /// <param name="isCnameAlias"><see langword="true"/> when storing a CNAME alias RRSet.</param>
    /// <param name="records">Non-empty RRSet records to store.</param>
    /// <param name="authorities">Authority section records associated with the response.</param>
    /// <param name="credibility">RFC 2181 credibility tier.</param>
    public void StorePositive(
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        bool isCnameAlias,
        IReadOnlyList<DnsResourceRecord> records,
        IReadOnlyList<DnsResourceRecord> authorities,
        CredibilityRank credibility)
    {
        if (records.Count == 0) return;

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
        long expiresAt = now + (minTtl * 1000L);
        var key = new CacheKey(norm, qtype, qclass, dnssecOk);

        // Enforce RFC 2181 §5.4.1: lower-credibility glue may never replace live authoritative entries.
        if (_records.TryGetValue(key, out CachedRecordEntry? existing) &&
            now < existing.ExpiresAtTicks &&
            existing.Credibility > credibility)
        {
            _logger.LogDebug("Refused lower-credibility ({NewCred}) cache overwrite for ({QName}, {QType}); keeping ({ExistingCred}).",
                credibility, norm, DnsTypes.FormatRecordType(qtype), existing.Credibility);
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
            normalizedRecords,
            authorities.ToList(),
            expiresAt);

        _logger.LogDebug("Cached POSITIVE ({QName}, {QType}, DO={DO}, Count={Count}, TTL={Ttl}s, Cred={Cred}).",
            norm, DnsTypes.FormatRecordType(qtype), dnssecOk, normalizedRecords.Count, minTtl, credibility);
    }

    /// <summary>
    /// Stores an authoritative negative response (NXDOMAIN or NODATA) using <c>min(SOA.TTL, SOA.Minimum, MaxNegativeTtlSeconds)</c>
    /// in compliance with RFC 2308 §5.
    /// </summary>
    /// <param name="qname">Queried domain name.</param>
    /// <param name="qtype">Queried RR type.</param>
    /// <param name="qclass">Queried class.</param>
    /// <param name="dnssecOk">DNSSEC-OK flag for partition isolation.</param>
    /// <param name="isNxDomain"><see langword="true"/> for NXDOMAIN (<c>RCODE=3</c>); <see langword="false"/> for NODATA.</param>
    /// <param name="authorities">Authority section records; must contain a valid parsed <c>SOA</c>.</param>
    public void StoreNegative(
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        bool isNxDomain,
        IReadOnlyList<DnsResourceRecord> authorities)
    {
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
        long expiresAt = now + (ttl * 1000L);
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
                Array.Empty<DnsResourceRecord>(),
                normalizedAuth,
                expiresAt);

            _logger.LogDebug("Cached NXDOMAIN ({QName}, DO={DO}, TTL={Ttl}s, SOA={SoaOwner}).", norm, dnssecOk, ttl, soa.Name);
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
                Array.Empty<DnsResourceRecord>(),
                normalizedAuth,
                expiresAt);

            _logger.LogDebug("Cached NODATA ({QName}, {QType}, DO={DO}, TTL={Ttl}s, SOA={SoaOwner}).",
                norm, DnsTypes.FormatRecordType(qtype), dnssecOk, ttl, soa.Name);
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

            if (_delegations.TryRemove(norm, out _))
            {
                _logger.LogDebug("Removed expired delegation entry for zone '{ZoneCut}'.", norm);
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
    /// Returns instantaneous entry counts across record, NXDOMAIN, and delegation dictionaries.
    /// </summary>
    /// <returns>Current <see cref="DnsRecordCacheStats"/> snapshot.</returns>
    public DnsRecordCacheStats GetStats() => new(_records.Count, _nxDomains.Count, _delegations.Count);

    /// <summary>
    /// Sweeps expired entries from a record/NXDOMAIN dictionary or evicts the oldest-expiring 10% slice under memory pressure.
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

        // First pass: remove genuinely expired entries without touching valid data.
        foreach (KeyValuePair<TKey, CachedRecordEntry> kvp in dict)
        {
            if (now >= kvp.Value.ExpiresAtTicks && dict.TryRemove(kvp.Key, out _))
            {
                removed++;
            }
        }

        // Second pass: if capacity is still exhausted by live entries, evict oldest-expiring 10%.
        if (removed == 0)
        {
            int toEvict = Math.Max(1, maxEntries / 10);
            foreach (KeyValuePair<TKey, CachedRecordEntry> kvp in dict.OrderBy(k => k.Value.ExpiresAtTicks).Take(toEvict))
            {
                if (dict.TryRemove(kvp.Key, out _)) removed++;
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

        // Remove expired delegation entries first.
        foreach (KeyValuePair<string, CachedDelegationEntry> kvp in _delegations)
        {
            if (now >= kvp.Value.ExpiresAtTicks && _delegations.TryRemove(kvp.Key, out _))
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
                if (_delegations.TryRemove(kvp.Key, out _)) removed++;
            }
        }

        _logger.LogDebug("Evicted {Count} entries from DelegationCache (Remaining={Remaining}).", removed, _delegations.Count);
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
    /// Internal cache value storing records, credibility tier, and monotonic expiration timestamp.
    /// </summary>
    /// <param name="Kind">Positive, NXDOMAIN, or NODATA indicator.</param>
    /// <param name="IsCnameAlias">Indicates stored CNAME alias indirection.</param>
    /// <param name="Credibility">RFC 2181 §5.4.1 credibility rank.</param>
    /// <param name="Records">Cached RRSet normalized to uniform TTL.</param>
    /// <param name="AuthorityRecords">Cached authority SOA/NS proof records.</param>
    /// <param name="ExpiresAtTicks">Monotonic millisecond expiration instant from <c>Environment.TickCount64</c>.</param>
    private sealed record CachedRecordEntry(
        CachedResultKind Kind,
        bool IsCnameAlias,
        CredibilityRank Credibility,
        IReadOnlyList<DnsResourceRecord> Records,
        IReadOnlyList<DnsResourceRecord> AuthorityRecords,
        long ExpiresAtTicks);

    /// <summary>
    /// Internal cache value storing zone cut nameserver targets and monotonic expiration timestamp.
    /// </summary>
    /// <param name="Servers">Delegated <see cref="NsTarget"/> entries with glue IP lists.</param>
    /// <param name="ExpiresAtTicks">Monotonic millisecond expiration instant from <c>Environment.TickCount64</c>.</param>
    private sealed record CachedDelegationEntry(IReadOnlyList<NsTarget> Servers, long ExpiresAtTicks);
}
