#nullable enable

using InfinityOfficialNetwork.Utilities.DnsServer.Models;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Caching;

/// <summary>
/// Thread-safe, TTL-enforcing cache abstraction storing positive RRSets, RFC 2308 negative responses,
/// and iterative zone delegation NS targets.
/// </summary>
/// <remarks>
/// <para>
/// <b>Contract:</b> Implementations MUST normalize domain names, decrement remaining TTL on reads,
/// respect <see cref="CredibilityRank"/> precedence, and enforce configured capacity bounds.
/// </para>
/// </remarks>
internal interface IDnsRecordCache
{
    /// <summary>
    /// Attempts to look up a non-expired positive, CNAME-alias, NXDOMAIN, or NODATA entry matching the lookup key.
    /// </summary>
    /// <param name="qname">Queried domain name.</param>
    /// <param name="qtype">16-bit DNS query type.</param>
    /// <param name="qclass">16-bit DNS query class.</param>
    /// <param name="dnssecOk">Whether DNSSEC (<c>DO=1</c>) signatures/proofs are partitioned into the lookup.</param>
    /// <param name="result">When <see langword="true"/>, receives the TTL-adjusted <see cref="CachedRecordResult"/>.</param>
    /// <returns><see langword="true"/> on a live cache hit; <see langword="false"/> on miss or expiry.</returns>
    bool TryGetEntry(string qname, ushort qtype, ushort qclass, bool dnssecOk, out CachedRecordResult? result);

    /// <summary>
    /// Stores a positive RRSet in the cache using the minimum RR TTL capped by configured <c>MaxPositiveTtlSeconds</c>,
    /// refusing overwrites when a live higher-credibility entry already exists.
    /// </summary>
    /// <param name="qname">Owner domain name of the stored RRSet.</param>
    /// <param name="qtype">16-bit RR type of the cached set.</param>
    /// <param name="qclass">16-bit DNS class.</param>
    /// <param name="dnssecOk">Whether <c>RRSIG</c> records are bundled in <paramref name="records"/>.</param>
    /// <param name="isCnameAlias"><see langword="true"/> when caching a <c>CNAME</c> indirection RRSet.</param>
    /// <param name="records">Non-empty list of resource records to cache.</param>
    /// <param name="authorities">Associated authority records (stored as fallback context).</param>
    /// <param name="credibility">RFC 2181 §5.4.1 trustworthiness rank.</param>
    void StorePositive(
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        bool isCnameAlias,
        IReadOnlyList<DnsResourceRecord> records,
        IReadOnlyList<DnsResourceRecord> authorities,
        CredibilityRank credibility);

    /// <summary>
    /// Stores an RFC 2308 negative response (NXDOMAIN or NODATA) bounded by <c>min(SOA.TTL, SOA.Minimum, MaxNegativeTtlSeconds)</c>.
    /// </summary>
    /// <param name="qname">Queried domain name.</param>
    /// <param name="qtype">Queried RR type (ignored key component for NXDOMAIN domain-wide caching).</param>
    /// <param name="qclass">Queried DNS class.</param>
    /// <param name="dnssecOk">DNSSEC-OK partition flag.</param>
    /// <param name="isNxDomain"><see langword="true"/> for NXDOMAIN (<c>RCODE=3</c>); <see langword="false"/> for NODATA.</param>
    /// <param name="authorities">Authority section records containing at least one valid parsed <c>SOA</c> record.</param>
    void StoreNegative(
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        bool isNxDomain,
        IReadOnlyList<DnsResourceRecord> authorities);

    /// <summary>
    /// Attempts to retrieve live delegated nameserver targets for an exact normalized zone cut.
    /// </summary>
    /// <param name="zoneCut">Zone cut domain name (e.g., <c>"com"</c>, <c>"example.com"</c>).</param>
    /// <param name="servers">When <see langword="true"/>, receives a defensive copy of live <see cref="NsTarget"/> entries.</param>
    /// <returns><see langword="true"/> if a non-expired delegation entry exists.</returns>
    bool TryGetDelegation(string zoneCut, out List<NsTarget>? servers);

    /// <summary>
    /// Caches delegated nameservers for <paramref name="zoneCut"/> using the minimum NS TTL capped by configuration.
    /// </summary>
    /// <param name="zoneCut">Delegated zone cut domain name.</param>
    /// <param name="servers">Non-empty list of <see cref="NsTarget"/> entries.</param>
    void StoreDelegation(string zoneCut, IReadOnlyList<NsTarget> servers);

    /// <summary>
    /// Returns current entry counts across record, NXDOMAIN, and delegation cache partitions.
    /// </summary>
    /// <returns>An immutable <see cref="DnsRecordCacheStats"/> snapshot.</returns>
    DnsRecordCacheStats GetStats();
}
