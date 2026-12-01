#nullable enable

using InfinityOfficialNetwork.Utilities.DnsServer.Models;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Caching;

/// <summary>
/// Snapshot returned on a cache hit containing TTL-decremented resource records and negative authority SOA records.
/// </summary>
/// <param name="Kind">Classification of the cached result (<see cref="CachedResultKind.Positive"/>, <see cref="CachedResultKind.NxDomain"/>, or <see cref="CachedResultKind.NoData"/>).</param>
/// <param name="IsCnameAlias"><see langword="true"/> if the hit matched a cached <c>CNAME</c> alias for a non-CNAME query type.</param>
/// <param name="Records">TTL-adjusted answer records (empty for negative entries).</param>
/// <param name="AuthorityRecords">TTL-adjusted authority records (contains zone SOA for negative hits or optional NS for positive hits).</param>
internal sealed record CachedRecordResult(
    CachedResultKind Kind,
    bool IsCnameAlias,
    IReadOnlyList<DnsResourceRecord> Records,
    IReadOnlyList<DnsResourceRecord> AuthorityRecords);
