#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Caching;

/// <summary>
/// Classifies the outcome represented by a cached DNS entry returned by <see cref="IDnsRecordCache.TryGetEntry"/>.
/// </summary>
internal enum CachedResultKind
{
    /// <summary>Positive RRSet or CNAME alias cache entry.</summary>
    Positive,

    /// <summary>RFC 2308 domain-wide non-existent name negative entry (<c>RCODE=3</c>).</summary>
    NxDomain,

    /// <summary>RFC 2308 empty-non-terminal or missing-RRtype negative entry (<c>RCODE=0</c>, empty Answer).</summary>
    NoData
}
