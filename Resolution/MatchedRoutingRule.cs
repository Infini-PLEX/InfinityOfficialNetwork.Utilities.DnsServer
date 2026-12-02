#nullable enable

using System.Net;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

/// <summary>
/// Immutable routing target descriptor returned by <see cref="DnsRoutingMatcher.TryMatch"/> when a DNS query matches
/// a configured forward subtree or reverse DNS CIDR rule.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Carries resolved upstream TCP endpoints alongside rule-level DNSSEC bypass and <c>RD</c> flags
/// directly into the lookup pipeline.
/// </para>
/// <para>
/// <b>Contract:</b> All endpoints in <see cref="Endpoints"/> are valid IP literals/ports contacted exclusively over TCP.
/// </para>
/// </remarks>
/// <param name="MatchedZone">Canonical matched domain suffix or IP/CIDR string.</param>
/// <param name="Endpoints">Dedicated upstream TCP endpoints serving this routed zone.</param>
/// <param name="BypassDnssecValidation">When <see langword="true"/>, bypasses public IANA-root DNSSEC chain checks for this route.</param>
/// <param name="RecursionDesired"><c>RD</c> header bit sent to the routed upstream servers.</param>
internal sealed record MatchedRoutingRule(
    string MatchedZone,
    IReadOnlyList<IPEndPoint> Endpoints,
    bool BypassDnssecValidation,
    bool RecursionDesired);
