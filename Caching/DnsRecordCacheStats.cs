#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Caching;

/// <summary>
/// Point-in-time occupancy metrics snapshot across the DNS server's positive/NODATA, NXDOMAIN, and delegation caches.
/// </summary>
/// <param name="RecordEntries">Number of entries currently held in the positive/NODATA record dictionary.</param>
/// <param name="NxDomainEntries">Number of entries currently held in the domain-wide NXDOMAIN dictionary.</param>
/// <param name="DelegationEntries">Number of zone-cut entries currently held in the NS delegation dictionary.</param>
internal sealed record DnsRecordCacheStats(int RecordEntries, int NxDomainEntries, int DelegationEntries);
