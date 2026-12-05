#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Configuration options governing positive/negative DNS record caching, priority domain promotion,
/// 75%/10-minute proactive prefetching, rate-limited channel-backed zone scraping, failure requeuing/deferral,
/// background scrubbing intervals, and LRU capacity ceilings.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Consolidates all cache sizing, TTL ceiling, negative fallback, priority refetch,
/// and throttled domain scraping parameters under the nested <c>DnsServer:Cache</c> configuration section.
/// </para>
/// <para>
/// <b>Contract:</b> <see cref="MaxRecordCacheEntries"/> enforces a minimum floor of <c>5,000</c> entries (default <c>20,000</c>);
/// priority domain prefetching triggers at <see cref="PriorityRefetchTtlPercentElapsed"/>% of TTL elapsed or
/// <see cref="PriorityRefetchMaxLeadTimeSeconds"/>s prior to expiry (whichever occurs first, or strictly percentage-based
/// when total TTL is shorter than <see cref="PriorityRefetchMaxLeadTimeSeconds"/>s).
/// </para>
/// </remarks>
internal sealed class DnsCacheOptions
{
    /// <summary>Enables asynchronous background zone scraping once a domain promotes onto the Priority Domain List and enriches replies with cached domain records.</summary>
    public bool MaximizeNamespaceResponses { get; set; } = true;

    /// <summary>Bounded sub-budget applied per background priority domain scrape across all enumerated zone RR types.</summary>
    public TimeSpan ScrapeTimeout { get; set; } = TimeSpan.FromSeconds(8);

    /// <summary>Seed list of queryable DNS RR types probed individually (in addition to NSEC-discovered types) when scraping a priority domain.</summary>
    public List<string> ScrapeTypes { get; set; } = new()
    {
        "A", "AAAA", "NS", "SOA", "MX", "TXT", "CNAME", "PTR", "SRV", "CAA",
        "HTTPS", "SVCB", "NAPTR", "TLSA", "SSHFP", "URI", "LOC", "HINFO",
        "RP", "AFSDB", "KX", "RT", "DNAME", "SPF", "DS", "DNSKEY",
        "CDS", "CDNSKEY", "SMIMEA", "OPENPGPKEY", "CERT", "NSEC3PARAM", "CSYNC", "ZONEMD"
    };

    /// <summary>
    /// Maximum number of background domain-scrape queries dispatched per upstream endpoint per minute
    /// (<c>0</c> disables scrape rate-limiting). Never throttles normal client queries.
    /// </summary>
    public int MaxScrapeRequestsPerUpstreamPerMinute { get; set; } = 120;

    /// <summary>Consecutive full-scrape failures before a priority domain is deferred by <see cref="ScrapeFailureDeferralDuration"/>.</summary>
    public int MaxConsecutiveScrapeFailures { get; set; } = 10;

    /// <summary>Delay applied before re-queuing a priority domain after <see cref="MaxConsecutiveScrapeFailures"/> consecutive scrape failures (default 10 minutes).</summary>
    public TimeSpan ScrapeFailureDeferralDuration { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>Lifetime request count threshold at or above which a requested domain enters the Priority Domain List (<c>1</c> promotes on first request) and triggers background scraping.</summary>
    public int PriorityDomainRequestThreshold { get; set; } = 10;

    /// <summary>Percentage of a priority record's TTL that must elapse before proactive background refresh triggers (<c>1..99</c>, default <c>75</c>).</summary>
    public int PriorityRefetchTtlPercentElapsed { get; set; } = 75;

    /// <summary>Maximum lead-time window in seconds before expiration triggering priority refresh when TTL meets or exceeds this duration (default <c>600</c>s = 10 minutes).</summary>
    public int PriorityRefetchMaxLeadTimeSeconds { get; set; } = 600;

    /// <summary>Cadence in seconds at which the background cache scrubber evicts expired entries, checks deferred scrapes, and refreshes expiring priority domains.</summary>
    public int ScrubberIntervalSeconds { get; set; } = 10;

    /// <summary>Cadence in seconds at which unconditional cache summary stats are logged (default <c>60</c>s = 1 minute).</summary>
    public int StatsIntervalSeconds { get; set; } = 60;

    /// <summary>Minimum TTL floor in seconds assumed for all cached and returned records, bounded by applicable max TTL ceilings (default <c>300</c>s = 5 minutes).</summary>
    public uint MinRecordTtlSeconds { get; set; } = 300;

    /// <summary>Maximum positive RR TTL accepted into the cache (seconds).</summary>
    public uint MaxPositiveTtlSeconds { get; set; } = 86400;

    /// <summary>Maximum negative (<c>NXDOMAIN</c> / <c>NODATA</c>) TTL accepted into the cache (seconds).</summary>
    public uint MaxNegativeTtlSeconds { get; set; } = 3600;

    /// <summary>
    /// Fallback negative TTL (seconds) applied to non-referral <c>NXDOMAIN</c> or authoritative <c>NODATA</c> responses
    /// that omit an Authority <c>SOA</c> record (<c>0</c> enforces strict RFC 2308 SOA-only negative caching).
    /// </summary>
    public uint FallbackNegativeTtlSeconds { get; set; } = 30;

    /// <summary>Soft capacity bound for positive and NXDOMAIN cache dictionaries before expiration/1,000-entry LRU eviction triggers (<c>&gt;= 5000</c>).</summary>
    public int MaxRecordCacheEntries { get; set; } = 20_000;

    /// <summary>Soft capacity bound for cached zone delegation NS sets (<c>&gt;= 100</c>).</summary>
    public int MaxDelegationCacheEntries { get; set; } = 10_000;
}
