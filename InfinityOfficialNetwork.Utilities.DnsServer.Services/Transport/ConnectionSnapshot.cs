#nullable enable

using System.Net;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Transport;

/// <summary>
/// Point-in-time diagnostic telemetry snapshot describing a cached upstream TCP connection worker.
/// </summary>
/// <param name="ServerKey">Canonical host/port identifier for the upstream server.</param>
/// <param name="RemoteEndPoint">Concrete remote IP address and TCP port owned by the worker.</param>
/// <param name="IsUsable"><see langword="true"/> if the worker is accepting new queries and has not received an RFC 7828 close signal.</param>
/// <param name="ServerRequestedClose"><see langword="true"/> if the remote upstream sent an RFC 7828 <c>timeout=0</c> close indication.</param>
/// <param name="IdleElapsed">Elapsed time since the last real client DNS query was dispatched.</param>
/// <param name="IdleTimeout">Effective local idle eviction timeout governing worker shutdown.</param>
/// <param name="TimeoutSource">Origin of the active timeout policy (e.g., <c>LocalConfig</c>, <c>RFC7828-Negotiated</c>, <c>RFC8490-DSO</c>).</param>
/// <param name="QueriesCompleted">Cumulative count of client DNS queries completed on this worker (excluding internal keep-alive probes).</param>
/// <param name="InFlightCount">Number of transactions currently awaiting wire responses on this socket.</param>
/// <param name="SocketKeepAliveEnabled"><see langword="true"/> if OS-level TCP keep-alive probes are enabled on this connection.</param>
/// <param name="KeepAliveProbesSent">Cumulative count of application/DSO keep-alive probes sent on this worker.</param>
/// <param name="KeepAliveProbesSucceeded">Cumulative count of keep-alive probes confirmed by the upstream peer.</param>
/// <param name="KeepAliveProbesFailed">Cumulative count of keep-alive probes that failed, timed out, or were rejected.</param>
/// <param name="LastKeepAliveUtc">UTC timestamp of the most recent keep-alive probe attempt, if any.</param>
/// <remarks>
/// <para><b>Contract:</b> Returned by <see cref="IDnsTcpConnectionPool.GetSnapshots"/> for telemetry and diagnostics.</para>
/// </remarks>
internal sealed record ConnectionSnapshot(
    DnsServerKey ServerKey,
    IPEndPoint RemoteEndPoint,
    bool IsUsable,
    bool ServerRequestedClose,
    TimeSpan IdleElapsed,
    TimeSpan IdleTimeout,
    string TimeoutSource,
    long QueriesCompleted,
    int InFlightCount,
    bool SocketKeepAliveEnabled = false,
    long KeepAliveProbesSent = 0,
    long KeepAliveProbesSucceeded = 0,
    long KeepAliveProbesFailed = 0,
    DateTimeOffset? LastKeepAliveUtc = null);
