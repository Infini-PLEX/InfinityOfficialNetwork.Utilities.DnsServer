#nullable enable

using System.Net;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

/// <summary>
/// Categorizes the completion outcome of a non-recursive background domain scrape for failure-streak requeue and deferral logic.
/// </summary>
internal enum DnsScrapeOutcome
{
    /// <summary>At least one uncached RR type resolved cleanly (NOERROR, NODATA, or Validated response).</summary>
    Success = 0,

    /// <summary>The domain returned a domain-wide <c>NXDOMAIN</c> proof, short-circuiting remaining RR types.</summary>
    NxDomain = 1,

    /// <summary>Every attempted RR-type query failed upstream or timed out without usable DNS answers.</summary>
    Failed = 2,

    /// <summary>No uncached eligible RR types remained to scrape (e.g., special-use domain or already fully cached).</summary>
    Skipped = 3,

    /// <summary>Scrape yielded before any uncached RR type completed because a live client query requested the domain.</summary>
    PreemptedByClient = 4
}

/// <summary>
/// Abstraction for resolving DNS queries either locally (<c>RD=0</c> cache/referral or RFC 6761/7686 special-use),
/// recursively (<c>RD=1</c>) via upstream UDP-first with on-demand pooled TCP fallback or TCP-only connections with DNSSEC validation and namespace harvesting,
/// or proactively refreshing expiring priority domain records in the background.
/// </summary>
/// <remarks>
/// <para>
/// <b>Contract:</b> Implementations MUST strictly use pooled upstream TCP via <c>IDnsTcpConnectionPool</c> (and raw upstream UDP sockets when enabled),
/// never invoke system/OS DNS APIs, validate DNSSEC chains when enabled, and enforce <c>totalBudget</c> deadlines.
/// </para>
/// </remarks>
internal interface IDnsRecursiveResolver
{
    /// <summary>
    /// Satisfies a non-recursive (<c>RD=0</c>) query using local special-use rules, live cache entries,
    /// or the closest cached delegation referral without initiating upstream network traffic.
    /// </summary>
    /// <param name="spec">Target DNS question (<c>QNAME</c>, <c>QTYPE</c>, <c>QCLASS</c>).</param>
    /// <param name="dnssecOk">Whether DNSSEC records (<c>DO=1</c>) are requested from cache.</param>
    /// <param name="clientAddress">Optional remote client IP address for statistical traffic tracking.</param>
    /// <returns>A synthetic <see cref="DnsMessage"/> holding cached answers, negative SOA, or NS referral.</returns>
    DnsMessage ResolveNonRecursiveFromCacheOrReferral(DnsQuerySpec spec, bool dnssecOk = false, IPAddress? clientAddress = null);

    /// <summary>
    /// Resolves a client DNS query asynchronously within <paramref name="totalBudget"/>, using cache,
    /// SingleFlight deduplication, simultaneous upstream querying, DNSSEC chain validation, namespace harvesting, and CNAME/DNAME chasing.
    /// </summary>
    /// <param name="spec">Target DNS question specification.</param>
    /// <param name="useEdns">Whether to advertise EDNS0 in upstream queries.</param>
    /// <param name="dnssecOk">Whether the client requested DNSSEC (<c>DO=1</c>) records in responses.</param>
    /// <param name="perExchangeTimeout">Timeout ceiling per individual upstream query exchange.</param>
    /// <param name="totalBudget">Overall end-to-end resolution budget before cleanly returning <c>SERVFAIL</c>.</param>
    /// <param name="cancellationToken">Server shutdown or client disconnect cancellation token.</param>
    /// <param name="checkingDisabled">Whether the client requested Checking Disabled (<c>CD=1</c>) bypassing <c>Bogus</c> failure.</param>
    /// <param name="clientAddress">Optional remote client IP address for statistical anomaly modeling and dampening.</param>
    /// <returns>A <see cref="RecursiveResolutionResult"/> containing the resolved message and attribution metrics.</returns>
    Task<RecursiveResolutionResult> ResolveAsync(
        DnsQuerySpec spec,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        TimeSpan totalBudget,
        CancellationToken cancellationToken,
        bool checkingDisabled = false,
        IPAddress? clientAddress = null);

    /// <summary>
    /// Proactively refreshes a cached or expired priority domain RRSet upstream without incrementing client domain
    /// request tickers, updating both validated DNSSEC state and cache TTLs.
    /// </summary>
    /// <param name="domainName">Priority domain name to refresh.</param>
    /// <param name="qtype">16-bit RR type code to refresh.</param>
    /// <param name="qclass">16-bit DNS class code.</param>
    /// <param name="dnssecOk">Effective DNSSEC partition flag.</param>
    /// <param name="cancellationToken">Background scrubber shutdown cancellation token.</param>
    /// <returns><see langword="true"/> if upstream refresh resolved cleanly; <see langword="false"/> if it failed or timed out.</returns>
    Task<bool> RefreshCachedRecordAsync(
        string domainName,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        CancellationToken cancellationToken);

    /// <summary>
    /// Scrapes all uncached configured queryable RR types for a single exact domain without recursing
    /// into subdomains or chasing alias/nameserver targets, populating the cache with proper TTLs and DNSSEC status.
    /// </summary>
    /// <param name="domainName">Normalized target domain name to scrape.</param>
    /// <param name="qclass">16-bit DNS class code (typically <c>1</c> = IN).</param>
    /// <param name="dnssecOk">Effective DNSSEC partition flag.</param>
    /// <param name="cancellationToken">Scrubber shutdown cancellation token.</param>
    /// <returns>A <see cref="DnsScrapeOutcome"/> classifying whether the scrape succeeded, hit NXDOMAIN, skipped, or completely failed.</returns>
    Task<DnsScrapeOutcome> ScrapeDomainAllTypesAsync(
        string domainName,
        ushort qclass,
        bool dnssecOk,
        CancellationToken cancellationToken);

    /// <summary>
    /// Returns the number of upstream nameserver IP endpoints currently penalized in active unreachable backoff.
    /// </summary>
    /// <returns>Count of active backed-off endpoints after pruning expired backoff entries.</returns>
    int GetActiveBackoffCount();

    /// <summary>
    /// Returns an ordered snapshot of cumulative per-upstream-server success and failure health tickers.
    /// </summary>
    /// <returns>Snapshot list of <see cref="UpstreamEndpointStats"/> sorted by endpoint string.</returns>
    IReadOnlyList<UpstreamEndpointStats> GetUpstreamEndpointStatsSnapshot();

    /// <summary>
    /// Removes expired transient unreachable-zone backoff entries held by the resolver.
    /// </summary>
    /// <returns>Number of expired unreachable-zone entries evicted.</returns>
    int ScrubTransientState();
}
