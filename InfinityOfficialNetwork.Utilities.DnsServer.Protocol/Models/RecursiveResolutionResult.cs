#nullable enable

using System.Net;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Models;

/// <summary>
/// Captures the final outcome and performance attribution metrics of a recursive or predefined-upstream lookup.
/// </summary>
/// <param name="Message">Resolved DNS message ready to serialize to the requesting client.</param>
/// <param name="FromCache"><see langword="true"/> when answered entirely from local cache or special-use rules with zero upstream network queries.</param>
/// <param name="Coalesced"><see langword="true"/> when the request waited on an active SingleFlight flight initiated by another request.</param>
/// <param name="FinalResponder">Endpoint of the last upstream server contacted directly during this resolution, or <see langword="null"/> if satisfied locally.</param>
/// <param name="NetworkQueries">Count of upstream TCP queries attributed to this request (leader only on SingleFlight flights).</param>
/// <param name="Elapsed">Total wall-clock resolution duration.</param>
/// <param name="TraceSteps">Optional diagnostic trace steps captured during resolution.</param>
/// <remarks>
/// <para><b>Contract:</b> Returned by <c>IDnsRecursiveResolver.ResolveAsync</c>.</para>
/// </remarks>
internal sealed record RecursiveResolutionResult(
    DnsMessage Message,
    bool FromCache,
    bool Coalesced,
    IPEndPoint? FinalResponder,
    int NetworkQueries,
    TimeSpan Elapsed,
    IReadOnlyList<string> TraceSteps);
