#nullable enable

using System.Net;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Models;

/// <summary>
/// Represents the result of a single upstream DNS exchange executed over either UDP or persistent pooled TCP.
/// </summary>
/// <param name="RemoteEndPoint">The upstream IP endpoint and port that answered the query.</param>
/// <param name="ReusedConnection"><see langword="true"/> if sent over an already-established pooled TCP connection; <see langword="false"/> on a fresh socket or UDP datagram.</param>
/// <param name="ByteCount">Wire byte length of the upstream DNS response frame payload.</param>
/// <param name="NegotiatedIdleTimeout">Effective local idle timeout tracked for the TCP worker at completion time (<see cref="TimeSpan.Zero"/> for UDP).</param>
/// <param name="Message">Fully parsed <see cref="DnsMessage"/> returned by the upstream server.</param>
/// <remarks>
/// <para><b>Contract:</b> Returned after validating transaction ID matching, response flags, and question consistency.</para>
/// </remarks>
internal sealed record DnsQueryResult(
    IPEndPoint RemoteEndPoint,
    bool ReusedConnection,
    int ByteCount,
    TimeSpan NegotiatedIdleTimeout,
    DnsMessage Message);
