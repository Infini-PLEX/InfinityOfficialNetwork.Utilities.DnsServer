#nullable enable

using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Caching;

/// <summary>
/// Thread-safe, TTL-enforcing cache abstraction storing positive RRSets, RFC 2308 negative responses,
/// iterative zone delegation NS targets, lifetime domain request tickers, priority domain tracking, and background scrubbing.
/// </summary>
/// <remarks>
/// <para>
/// <b>Contract:</b> Implementations MUST normalize domain names, decrement remaining TTL on reads,
/// respect <see cref="CredibilityRank"/> precedence, enforce configured capacity bounds, use atomic compare-and-remove
/// when evicting expired entries, and refuse to cache <see cref="DnssecStatus.Bogus"/> records.
/// </para>
/// </remarks>
internal interface IDnsRecordCache
{
    /// <summary>
    /// Attempts to look up a non-expired positive, CNAME-alias, NXDOMAIN, or NODATA entry matching the lookup key.
    /// Never serves expired entries even if the background scrubber has not yet swept them.
    /// </summary>
    /// <param name="qname">Queried domain name.</param>
    /// <param name="qtype">16-bit DNS query type.</param>
    /// <param name="qclass">16-bit DNS query class.</param>
    /// <param name="dnssecOk">Whether DNSSEC (<c>DO=1</c>) signatures/proofs are partitioned into the lookup.</param>
    /// <param name="result">When <see langword="true"/>, receives the TTL-adjusted <see cref="CachedRecordResult"/>.</param>
    /// <returns><see langword="true"/> on a live cache hit; <see langword="false"/> on miss or expiry.</returns>
    bool TryGetEntry(string qname, ushort qtype, ushort qclass, bool dnssecOk, out CachedRecordResult? result);

    /// <summary>
    /// Attempts to look up a non-expired domain-wide <c>NXDOMAIN</c> cache entry matching <paramref name="qname"/>,
    /// <paramref name="qclass"/>, and <paramref name="dnssecOk"/>, updating LRU access ticks and TTLs cleanly.
    /// </summary>
    /// <param name="qname">Queried domain name.</param>
    /// <param name="qclass">16-bit DNS query class.</param>
    /// <param name="dnssecOk">Whether DNSSEC (<c>DO=1</c>) proofs are partitioned into the lookup.</param>
    /// <param name="result">When <see langword="true"/>, receives the TTL-adjusted <see cref="CachedRecordResult"/>.</param>
    /// <returns><see langword="true"/> on a live NXDOMAIN cache hit; <see langword="false"/> on miss or expiry.</returns>
    bool TryGetNxDomain(string qname, ushort qclass, bool dnssecOk, out CachedRecordResult? result);

    /// <summary>
    /// Stores a positive RRSet in the cache using the minimum RR TTL clamped by <c>Cache.MinRecordTtlSeconds</c>
    /// and <c>Cache.MaxPositiveTtlSeconds</c>, refusing overwrites when a live higher-credibility entry already exists
    /// or when <paramref name="dnssecStatus"/> is <see cref="DnssecStatus.Bogus"/>.
    /// </summary>
    /// <param name="qname">Owner domain name of the stored RRSet.</param>
    /// <param name="qtype">16-bit RR type of the cached set.</param>
    /// <param name="qclass">16-bit DNS class.</param>
    /// <param name="dnssecOk">Whether <c>RRSIG</c> records are bundled in <paramref name="records"/>.</param>
    /// <param name="isCnameAlias"><see langword="true"/> when caching a <c>CNAME</c> indirection RRSet.</param>
    /// <param name="records">Non-empty list of resource records to cache.</param>
    /// <param name="authorities">Associated authority records (stored as fallback context).</param>
    /// <param name="credibility">RFC 2181 §5.4.1 trustworthiness rank.</param>
    /// <param name="dnssecStatus">DNSSEC cryptographic trust status verified for this RRSet.</param>
    void StorePositive(
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        bool isCnameAlias,
        IReadOnlyList<DnsResourceRecord> records,
        IReadOnlyList<DnsResourceRecord> authorities,
        CredibilityRank credibility,
        DnssecStatus dnssecStatus = DnssecStatus.Indeterminate);

    /// <summary>
    /// Stores an RFC 2308 negative response (NXDOMAIN or NODATA) bounded by <c>Cache.MinRecordTtlSeconds</c> and
    /// <c>Cache.MaxNegativeTtlSeconds</c> around <c>min(SOA.TTL, SOA.Minimum)</c>, optionally using
    /// <c>Cache.FallbackNegativeTtlSeconds</c> for SOA-less non-referral authoritative/forwarder negative replies,
    /// refusing storage when <paramref name="dnssecStatus"/> is <see cref="DnssecStatus.Bogus"/>.
    /// </summary>
    /// <param name="qname">Queried domain name.</param>
    /// <param name="qtype">Queried RR type (ignored key component for NXDOMAIN domain-wide caching).</param>
    /// <param name="qclass">Queried DNS class.</param>
    /// <param name="dnssecOk">DNSSEC-OK partition flag.</param>
    /// <param name="isNxDomain"><see langword="true"/> for NXDOMAIN (<c>RCODE=3</c>); <see langword="false"/> for NODATA.</param>
    /// <param name="authorities">Authority section records containing a valid parsed <c>SOA</c> when authoritative.</param>
    /// <param name="dnssecStatus">DNSSEC cryptographic trust status verified for this negative proof.</param>
    /// <param name="allowFallbackWithoutSoa">When <see langword="true"/>, allows bounded negative caching using <c>Cache.FallbackNegativeTtlSeconds</c> when no SOA is attached.</param>
    void StoreNegative(
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        bool isNxDomain,
        IReadOnlyList<DnsResourceRecord> authorities,
        DnssecStatus dnssecStatus = DnssecStatus.Indeterminate,
        bool allowFallbackWithoutSoa = false);

    /// <summary>
    /// Attempts to retrieve live delegated nameserver targets for an exact normalized zone cut.
    /// </summary>
    /// <param name="zoneCut">Zone cut domain name (e.g., <c>"com"</c>, <c>"example.com"</c>).</param>
    /// <param name="servers">When <see langword="true"/>, receives a defensive copy of live <see cref="NsTarget"/> entries.</param>
    /// <returns><see langword="true"/> if a non-expired delegation entry exists.</returns>
    bool TryGetDelegation(string zoneCut, out List<NsTarget>? servers);

    /// <summary>
    /// Caches delegated nameservers for <paramref name="zoneCut"/> using the minimum NS TTL clamped between
    /// <c>Cache.MinRecordTtlSeconds</c> and <c>Cache.MaxPositiveTtlSeconds</c>.
    /// </summary>
    /// <param name="zoneCut">Delegated zone cut name.</param>
    /// <param name="servers">Non-empty list of <see cref="NsTarget"/> entries.</param>
    void StoreDelegation(string zoneCut, IReadOnlyList<NsTarget> servers);

    /// <summary>
    /// Evicts a cached delegation entry for <paramref name="zoneCut"/> (for example when cached NS targets all fail
    /// so a live query can re-discover updated delegation from Root Hints).
    /// </summary>
    /// <param name="zoneCut">Delegated zone cut name.</param>
    /// <returns><see langword="true"/> if an existing entry was removed; otherwise <see langword="false"/>.</returns>
    bool RemoveDelegation(string zoneCut);

    /// <summary>
    /// Increments the lifetime request ticker for <paramref name="domainName"/> on an incoming client request,
    /// records the observed query signature, and promotes the domain onto the Priority Domain List once the lifetime
    /// count meets or exceeds <c>Cache.PriorityDomainRequestThreshold</c>.
    /// </summary>
    /// <param name="domainName">Requested domain name.</param>
    /// <param name="qtype">16-bit RR type requested by the client.</param>
    /// <param name="qclass">16-bit DNS class requested by the client.</param>
    /// <param name="dnssecOk">Effective DNSSEC partition flag used when caching this domain.</param>
    void RecordDomainRequest(string domainName, ushort qtype, ushort qclass, bool dnssecOk);

    /// <summary>
    /// Returns all live, non-expired positive resource records cached directly for <paramref name="rootDomain"/>
    /// (all RR types at the exact owner name) with TTLs decremented by elapsed monotonic time.
    /// </summary>
    /// <param name="rootDomain">Normalized target domain name (e.g., <c>"google.com"</c>).</param>
    /// <param name="qclass">DNS class filter (typically <c>1</c> = IN).</param>
    /// <param name="includeDnssec">Whether to include DNSSEC records (<c>RRSIG</c>, <c>NSEC</c>, <c>NSEC3</c>, <c>DS</c>, <c>DNSKEY</c>).</param>
    /// <returns>Ordered list of live TTL-adjusted resource records for <paramref name="rootDomain"/>.</returns>
    List<DnsResourceRecord> GetNamespaceRecords(string rootDomain, ushort qclass, bool includeDnssec);

    /// <summary>
    /// Atomically scrubs all expired entries from the positive/NODATA, NXDOMAIN, and delegation caches
    /// without removing entries concurrently refreshed or overwritten by request threads.
    /// </summary>
    /// <returns>Total number of expired entries removed across all cache partitions.</returns>
    int ScrubExpiredEntries();

    /// <summary>
    /// Inspects all domains on the Priority Domain List and returns targets whose cached TTL has expired
    /// or reached the configured 75%/10-minute proactive refresh threshold, subject to deduplication and cooldowns.
    /// </summary>
    /// <returns>List of priority refresh targets eligible for background refresh.</returns>
    IReadOnlyList<PriorityDomainRefreshTarget> GetPriorityRefreshTargets();

    /// <summary>
    /// Records the attempt timestamp, outcome, and refreshed expiration generation for a priority domain target so repeated
    /// scrubber sweeps back off exponentially on persistent failures and do not redundantly re-query short-TTL entries.
    /// </summary>
    /// <param name="target">The priority target that was refreshed.</param>
    /// <param name="nowTicks">Current <c>Environment.TickCount64</c> timestamp in milliseconds.</param>
    /// <param name="succeeded"><see langword="true"/> if the upstream refresh resolved cleanly; <see langword="false"/> if it failed or timed out.</param>
    void MarkPriorityRefreshAttempt(PriorityDomainRefreshTarget target, long nowTicks, bool succeeded = true);

    /// <summary>
    /// Explicitly registers <paramref name="domainName"/> on the Priority Domain List (e.g. loaded from disk at startup).
    /// </summary>
    /// <param name="domainName">Target domain name to promote.</param>
    /// <returns><see langword="true"/> if newly registered; <see langword="false"/> if already on the list.</returns>
    bool PromoteToPriorityDomainList(string domainName);

    /// <summary>
    /// Gets a monotonically increasing version counter incremented whenever a domain is newly promoted
    /// onto the Priority Domain List, allowing the persistence loop to skip disk writes when unchanged.
    /// </summary>
    long PriorityDomainsVersion { get; }

    /// <summary>
    /// Returns an immutable snapshot of all domain names currently promoted to the Priority Domain List.
    /// </summary>
    /// <returns>Sorted list of normalized priority domain names.</returns>
    IReadOnlyList<string> GetPriorityDomainsSnapshot();

    /// <summary>
    /// Enqueues <paramref name="domainName"/> into the cache-managed background scrape queue for asynchronous
    /// non-recursive all-record-type population by the cache scrubber worker, deduplicating recent/active entries
    /// unless <paramref name="forceRequeue"/> is <see langword="true"/>.
    /// </summary>
    /// <param name="domainName">Normalized target domain name.</param>
    /// <param name="qclass">16-bit DNS class code.</param>
    /// <param name="dnssecOk">Effective DNSSEC partition flag.</param>
    /// <param name="bypassMaximizeCheck">When <see langword="true"/>, allows enqueueing even if <c>Cache.MaximizeNamespaceResponses</c> is disabled (used for startup <c>PRIORITY_DOMAINS.txt</c> pre-warming).</param>
    /// <param name="forceRequeue">When <see langword="true"/>, bypasses the scrape deduplication cooldown so a failed priority scrape is placed at the tail of the queue.</param>
    /// <returns><see langword="true"/> if newly queued; <see langword="false"/> if suppressed by deduplication or capacity.</returns>
    bool EnqueueDomainScrape(
        string domainName,
        ushort qclass,
        bool dnssecOk,
        bool bypassMaximizeCheck = false,
        bool forceRequeue = false);

    /// <summary>
    /// Returns an asynchronous stream yielding queued <see cref="DomainScrapeTarget"/> items as they arrive
    /// in the cache-managed scrape channel for consumption by the dedicated scrubber background worker.
    /// </summary>
    /// <param name="cancellationToken">Shutdown cancellation token.</param>
    /// <returns>Asynchronous stream of pending <see cref="DomainScrapeTarget"/> items.</returns>
    IAsyncEnumerable<DomainScrapeTarget> ReadAllScrapeTargetsAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Returns live and dictionary occupancy counts across record, NXDOMAIN, delegation, domain, and priority partitions.
    /// </summary>
    /// <returns>An immutable <see cref="DnsRecordCacheStats"/> snapshot.</returns>
    DnsRecordCacheStats GetStats();
}
