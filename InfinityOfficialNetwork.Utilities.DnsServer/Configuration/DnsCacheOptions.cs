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

    /// <summary>Soft capacity bound for positive and NXDOMAIN cache dictionaries before expiration/LRU eviction triggers (<c>&gt;= 5000</c>).</summary>
    public int MaxRecordCacheEntries { get; set; } = 20_000;

    /// <summary>Soft capacity bound for cached zone delegation NS sets (<c>&gt;= 100</c>).</summary>
    public int MaxDelegationCacheEntries { get; set; } = 10_000;

    /// <summary>Capacity of the background domain scrape queue (<c>0</c> = unbounded; default <c>250000</c> to support thousands of priority domains without drops).</summary>
    public int ScrapeQueueCapacity { get; set; } = 250_000;

    /// <summary>Initial startup delay before background scrape workers begin issuing network requests so live queries at startup run completely uncontended.</summary>
    public TimeSpan StartupScrapeInitialDelay { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>Maximum number of priority domains dispatched for scraping per minute, spread evenly across all 60 seconds (<c>0</c> = unlimited).</summary>
    public int MaxScrapeDomainsPerMinute { get; set; } = 120;

    /// <summary>Maximum simultaneous background priority domain scrapes executing concurrently (default <c>2</c>).</summary>
    public int MaxConcurrentDomainScrapes { get; set; } = 2;

    /// <summary>Maximum concurrent secondary RR-type probe workers running inside a single domain scrape (default <c>2</c>).</summary>
    public int MaxScrapeTypeWorkersPerDomain { get; set; } = 2;

    /// <summary>Consecutive failures during primary type warm-up (<c>A</c>/<c>AAAA</c>/<c>NS</c>) before aborting the domain scrape early (default <c>3</c>).</summary>
    public int MaxPrimaryScrapeTypeFailures { get; set; } = 3;

    /// <summary>Consecutive failures during secondary type enumeration before aborting the domain scrape early (default <c>4</c>).</summary>
    public int MaxSecondaryScrapeTypeFailures { get; set; } = 4;

    /// <summary>Deduplication cooldown window preventing duplicate enqueues for the same domain within short bursts (default <c>60s</c>).</summary>
    public TimeSpan ScrapeDedupWindow { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>Maximum simultaneous background priority pre-expiry refresh operations (default <c>8</c>).</summary>
    public int MaxConcurrentPriorityRefreshes { get; set; } = 8;

    /// <summary>Maximum priority record refreshes dispatched per minute, spread evenly across 60 seconds (<c>0</c> = unlimited).</summary>
    public int MaxPriorityRefreshesPerMinute { get; set; } = 360;

    /// <summary>Maximum refresh targets selected per scheduling cycle (<c>0</c> = unlimited; default <c>300</c> prioritized by earliest expiry).</summary>
    public int MaxPriorityRefreshTargetsPerCycle { get; set; } = 300;

    /// <summary>Early deterministic jitter percentage (<c>0..25</c>) applied to priority refresh thresholds to de-synchronize startup TTL cohorts without ever expiring records.</summary>
    public int PriorityRefreshJitterMaxPercent { get; set; } = 10;

    /// <summary>Minimum retry cooldown between refresh attempts for a missing priority record tuple (default <c>10s</c>).</summary>
    public TimeSpan PriorityRefreshMissingCooldown { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>Retention period for old priority refresh cooldown records after cache eviction (default <c>5m</c>).</summary>
    public TimeSpan PriorityRefreshHistoryRetention { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Interval between atomic disk persistence checks for <see cref="PriorityDomainsFilePath"/> (default <c>60s</c>).</summary>
    public TimeSpan PriorityDomainsPersistInterval { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>File path (relative to working directory or absolute) where promoted Priority Domain List entries are loaded and persisted.</summary>
    public string PriorityDomainsFilePath { get; set; } = "PRIORITY_DOMAINS.txt";

    /// <summary>Maximum distinct observed query signatures tracked per non-priority domain (default <c>24</c>).</summary>
    public int MaxObservedQueryTypesPerDomain { get; set; } = 24;

    /// <summary>Maximum distinct observed query signatures tracked and refreshed per priority domain (default <c>64</c>).</summary>
    public int MaxObservedQueryTypesForPriorityDomain { get; set; } = 64;

    /// <summary>Entry batch size evicted per pass during cache/delegation LRU overflow sweeps (default <c>1000</c>).</summary>
    public int LruEvictionBatchSize { get; set; } = 1000;

    /// <summary>Batch size pruned when non-priority domain request trackers exceed capacity (default <c>2000</c>).</summary>
    public int DomainTrackerPruneBatchSize { get; set; } = 2000;

    /// <summary>Minimum floor for total tracked domain request tickers before pruning non-priority domains (default <c>50000</c>).</summary>
    public int MinTrackedDomainsCapacity { get; set; } = 50_000;

    /// <summary>Entry count threshold above which the scrubber prunes stale non-priority observed-query maps (default <c>5000</c>).</summary>
    public int ObservedQueryPruneThreshold { get; set; } = 5000;

    /// <summary>Age after which observed-query histories on non-priority domains are pruned (default <c>30m</c>).</summary>
    public TimeSpan ObservedQueryStaleDuration { get; set; } = TimeSpan.FromMinutes(30);
}
