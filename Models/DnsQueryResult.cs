#nullable enable

using System.Net;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Models;

/// <summary>
/// Represents the result of a single DNS-over-TCP upstream exchange executed through the connection pool.
/// </summary>
/// <param name="RemoteEndPoint">The upstream IP endpoint and TCP port that answered the query.</param>
/// <param name="ReusedConnection"><see langword="true"/> if sent over an already-established pooled TCP connection; <see langword="false"/> on a fresh socket.</param>
/// <param name="ByteCount">Wire byte length of the upstream DNS response frame payload.</param>
/// <param name="NegotiatedIdleTimeout">Effective local idle timeout tracked for the worker at completion time.</param>
/// <param name="Message">Fully parsed <see cref="DnsMessage"/> returned by the upstream server.</param>
/// <remarks>
/// <para><b>Contract:</b> Returned by <c>IDnsTcpConnectionPool.QueryEndPointAsync</c> after validating transaction ID matching and question consistency.</para>
/// </remarks>
internal sealed record DnsQueryResult(
    IPEndPoint RemoteEndPoint,
    bool ReusedConnection,
    int ByteCount,
    TimeSpan NegotiatedIdleTimeout,
    DnsMessage Message);
