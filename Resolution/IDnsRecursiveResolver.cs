#nullable enable

using InfinityOfficialNetwork.Utilities.DnsServer.Models;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

/// <summary>
/// Abstraction for resolving DNS queries either locally (<c>RD=0</c> cache/referral or RFC 6761/7686 special-use)
/// or recursively (<c>RD=1</c>) via upstream TCP-only connections.
/// </summary>
/// <remarks>
/// <para>
/// <b>Contract:</b> Implementations MUST strictly use TCP-only upstream transport via <c>IDnsTcpConnectionPool</c>,
/// never invoke system/OS DNS APIs, and enforce <paramref name="totalBudget"/> cancellation deadlines.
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
    /// <returns>A synthetic <see cref="DnsMessage"/> holding cached answers, negative SOA, or NS referral.</returns>
    DnsMessage ResolveNonRecursiveFromCacheOrReferral(DnsQuerySpec spec, bool dnssecOk = false);

    /// <summary>
    /// Resolves a client DNS query asynchronously within <paramref name="totalBudget"/>, using cache,
    /// SingleFlight deduplication, staggered hedging, and CNAME/DNAME chasing as required.
    /// </summary>
    /// <param name="spec">Target DNS question specification.</param>
    /// <param name="useEdns">Whether to advertise EDNS0 in upstream queries.</param>
    /// <param name="dnssecOk">Whether to set the EDNS0 <c>DO=1</c> flag upstream.</param>
    /// <param name="perExchangeTimeout">Timeout ceiling per individual upstream TCP query exchange.</param>
    /// <param name="totalBudget">Overall end-to-end resolution budget before throwing <see cref="TimeoutException"/>.</param>
    /// <param name="cancellationToken">Server shutdown or client disconnect cancellation token.</param>
    /// <returns>A <see cref="RecursiveResolutionResult"/> containing the resolved message and attribution metrics.</returns>
    Task<RecursiveResolutionResult> ResolveAsync(
        DnsQuerySpec spec,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        TimeSpan totalBudget,
        CancellationToken cancellationToken);

    /// <summary>
    /// Returns the number of upstream nameserver IP endpoints currently penalized in active unreachable backoff.
    /// </summary>
    /// <returns>Count of active backed-off endpoints after pruning expired backoff entries.</returns>
    int GetActiveBackoffCount();
}
