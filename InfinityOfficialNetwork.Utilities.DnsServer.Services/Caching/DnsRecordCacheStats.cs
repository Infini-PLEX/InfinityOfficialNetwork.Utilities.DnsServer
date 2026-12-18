#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Caching;

/// <summary>
/// Point-in-time occupancy metrics snapshot across the DNS server's positive/NODATA, NXDOMAIN, delegation caches,
/// live non-expired domain metrics, and priority domain tracking counters.
/// </summary>
/// <param name="RecordEntries">Total entries currently held in the positive/NODATA record dictionary (including un-scrubbed expired keys until swept).</param>
/// <param name="NxDomainEntries">Total entries currently held in the domain-wide NXDOMAIN dictionary.</param>
/// <param name="DelegationEntries">Total zone-cut entries currently held in the NS delegation dictionary.</param>
/// <param name="ActiveCachedDomains">Distinct normalized domain names with at least one non-expired entry across cache partitions.</param>
/// <param name="ActiveCacheEntries">Total non-expired live entries currently cached across records, NXDOMAINs, and delegations.</param>
/// <param name="PriorityDomainCount">Total number of domains promoted onto the Priority Domain List.</param>
/// <param name="TotalTrackedDomainRequests">Cumulative lifetime client requests counted across all domain tickers.</param>
internal sealed record DnsRecordCacheStats(
    int RecordEntries,
    int NxDomainEntries,
    int DelegationEntries,
    int ActiveCachedDomains = 0,
    int ActiveCacheEntries = 0,
    int PriorityDomainCount = 0,
    long TotalTrackedDomainRequests = 0);
