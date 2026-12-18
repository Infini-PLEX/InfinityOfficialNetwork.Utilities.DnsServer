#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Configuration options governing DNS record caching, TTL bounds, scrubbing cadence, LRU eviction,
/// priority domain prefetching (<see cref="Priority"/>), and background scraping (<see cref="Scraping"/>)
/// under <c>DnsServer:Cache</c>.
/// </summary>
internal sealed class DnsCacheOptions
{
    /// <summary>Enables asynchronous background zone scraping for priority domains and enriches replies with cached domain records.</summary>
    public bool MaximizeNamespaceResponses { get; set; } = true;

    /// <summary>Cadence in seconds at which the background cache scrubber evicts expired entries and checks deferred scrapes.</summary>
    public int ScrubberIntervalSeconds { get; set; } = 10;

    /// <summary>Cadence in seconds at which unconditional cache summary stats are logged (default <c>60</c>s).</summary>
    public int StatsIntervalSeconds { get; set; } = 60;

    /// <summary>Minimum TTL floor in seconds assumed for cached and returned records, bounded by applicable max TTL ceilings (default <c>300</c>s).</summary>
    public uint MinRecordTtlSeconds { get; set; } = 300;

    /// <summary>Maximum positive RR TTL accepted into the cache (seconds).</summary>
    public uint MaxPositiveTtlSeconds { get; set; } = 86400;

    /// <summary>Maximum negative (<c>NXDOMAIN</c> / <c>NODATA</c>) TTL accepted into the cache (seconds).</summary>
    public uint MaxNegativeTtlSeconds { get; set; } = 3600;

    /// <summary>Fallback negative TTL (seconds) applied when non-referral negative responses omit an Authority <c>SOA</c> (<c>0</c> disables).</summary>
    public uint FallbackNegativeTtlSeconds { get; set; } = 30;

    /// <summary>Soft capacity bound for positive and NXDOMAIN cache dictionaries before LRU eviction triggers (<c>&gt;= 5000</c>).</summary>
    public int MaxRecordEntries { get; set; } = 20_000;

    /// <summary>Soft capacity bound for cached zone delegation NS sets (<c>&gt;= 100</c>).</summary>
    public int MaxDelegationEntries { get; set; } = 10_000;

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

    /// <summary>Priority domain promotion, proactive pre-expiry refresh, and disk persistence options.</summary>
    public DnsCachePriorityOptions Priority { get; set; } = new();

    /// <summary>Background all-RR-type priority domain scraping, pacing, and deferral options.</summary>
    public DnsCacheScrapeOptions Scraping { get; set; } = new();
}

/// <summary>
/// Priority domain promotion, prefetch scheduling, and persistence settings under <c>DnsServer:Cache:Priority</c>.
/// </summary>
internal sealed class DnsCachePriorityOptions
{
    /// <summary>Lifetime request count threshold at which a domain enters the Priority Domain List (<c>1</c> promotes immediately).</summary>
    public int RequestThreshold { get; set; } = 10;

    /// <summary>Percentage of a priority record's TTL elapsed before proactive background refresh triggers (<c>1..99</c>).</summary>
    public int RefetchTtlPercentElapsed { get; set; } = 75;

    /// <summary>Maximum lead-time window in seconds before expiry triggering priority refresh when TTL meets or exceeds it.</summary>
    public int RefetchMaxLeadTimeSeconds { get; set; } = 600;

    /// <summary>Maximum simultaneous background priority pre-expiry refresh operations.</summary>
    public int MaxConcurrentRefreshes { get; set; } = 8;

    /// <summary>Maximum priority record refreshes dispatched per minute, spread evenly across 60 seconds (<c>0</c> = unlimited).</summary>
    public int MaxRefreshesPerMinute { get; set; } = 360;

    /// <summary>Maximum refresh targets selected per scheduling cycle (<c>0</c> = unlimited).</summary>
    public int MaxRefreshTargetsPerCycle { get; set; } = 300;

    /// <summary>Early deterministic jitter percentage (<c>0..25</c>) applied to priority refresh thresholds.</summary>
    public int RefreshJitterMaxPercent { get; set; } = 10;

    /// <summary>Minimum retry cooldown between refresh attempts for a missing priority record tuple.</summary>
    public TimeSpan RefreshMissingCooldown { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>Retention period for old priority refresh cooldown records after cache eviction.</summary>
    public TimeSpan RefreshHistoryRetention { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Interval between atomic disk persistence checks for <see cref="FilePath"/>.</summary>
    public TimeSpan PersistInterval { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>File path (relative or absolute) where promoted Priority Domain List entries are loaded and persisted.</summary>
    public string FilePath { get; set; } = "PRIORITY_DOMAINS.txt";

    /// <summary>Maximum distinct observed query signatures tracked per non-priority domain.</summary>
    public int MaxObservedQueryTypesPerDomain { get; set; } = 24;

    /// <summary>Maximum distinct observed query signatures tracked and refreshed per priority domain.</summary>
    public int MaxObservedQueryTypesForPriorityDomain { get; set; } = 64;
}

/// <summary>
/// Background all-record priority domain scraping options under <c>DnsServer:Cache:Scraping</c>.
/// </summary>
internal sealed class DnsCacheScrapeOptions
{
    /// <summary>Bounded sub-budget applied per background priority domain scrape across enumerated RR types.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(8);

    /// <summary>Seed list of queryable DNS RR types probed individually (in addition to NSEC-discovered types).</summary>
    public List<string> Types { get; set; } = new()
    {
        "A", "AAAA", "NS", "SOA", "MX", "TXT", "CNAME", "PTR", "SRV", "CAA",
        "HTTPS", "SVCB", "NAPTR", "TLSA", "SSHFP", "URI", "LOC", "HINFO",
        "RP", "AFSDB", "KX", "RT", "DNAME", "SPF", "DS", "DNSKEY",
        "CDS", "CDNSKEY", "SMIMEA", "OPENPGPKEY", "CERT", "NSEC3PARAM", "CSYNC", "ZONEMD"
    };

    /// <summary>Maximum background domain-scrape requests dispatched per upstream endpoint per minute (<c>0</c> = uncapped).</summary>
    public int MaxRequestsPerUpstreamPerMinute { get; set; } = 120;

    /// <summary>Consecutive full-scrape failures before deferring a priority domain by <see cref="FailureDeferralDuration"/>.</summary>
    public int MaxConsecutiveFailures { get; set; } = 10;

    /// <summary>Delay applied before re-queuing a priority domain after <see cref="MaxConsecutiveFailures"/> consecutive failures.</summary>
    public TimeSpan FailureDeferralDuration { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>Capacity of the background domain scrape queue (<c>0</c> = unbounded).</summary>
    public int QueueCapacity { get; set; } = 250_000;

    /// <summary>Initial startup delay before background scrape workers begin issuing network requests.</summary>
    public TimeSpan StartupInitialDelay { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>Maximum priority domains dispatched for scraping per minute, spread evenly across 60 seconds (<c>0</c> = unlimited).</summary>
    public int MaxDomainsPerMinute { get; set; } = 120;

    /// <summary>Maximum simultaneous background priority domain scrapes executing concurrently.</summary>
    public int MaxConcurrentDomains { get; set; } = 2;

    /// <summary>Maximum concurrent secondary RR-type probe workers running inside a single domain scrape.</summary>
    public int MaxTypeWorkersPerDomain { get; set; } = 2;

    /// <summary>Consecutive failures during primary type warm-up (<c>A</c>/<c>AAAA</c>/<c>NS</c>) before aborting early.</summary>
    public int MaxPrimaryTypeFailures { get; set; } = 3;

    /// <summary>Consecutive failures during secondary type enumeration before aborting early.</summary>
    public int MaxSecondaryTypeFailures { get; set; } = 4;

    /// <summary>Deduplication cooldown window preventing duplicate scrape enqueues within short bursts.</summary>
    public TimeSpan DedupWindow { get; set; } = TimeSpan.FromMinutes(1);
}
