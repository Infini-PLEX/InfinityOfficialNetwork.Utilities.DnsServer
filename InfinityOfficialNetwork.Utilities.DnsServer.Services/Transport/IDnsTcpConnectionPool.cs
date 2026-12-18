#nullable enable

using System.Net;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Transport;

/// <summary>
/// Upstream persistent TCP connection pool managing strictly one active OS TCP socket
/// and dedicated <see cref="TcpServerWorker"/> per remote <see cref="IPEndPoint"/>.
/// </summary>
/// <remarks>
/// <para>
/// <b>Contract:</b> Provides persistent pooled DNS-over-TCP fallback and RFC 7766 TCP transport with
/// transparent EDNS0 RFC 6891 §6.2.2 fallback, non-throwing <see cref="UpstreamExchangeResult"/> error reporting,
/// reconnect retries on broken idle sockets, and adaptive keep-alive probing coordinated with
/// <see cref="Resolution.UpstreamServerHealthManager"/>.
/// </para>
/// </remarks>
internal interface IDnsTcpConnectionPool : IAsyncDisposable
{
    /// <summary>
    /// Sends a DNS query over a cached or newly opened TCP connection to <paramref name="endPoint"/>
    /// with transparent EDNS0 fallback and single-reconnect retry, returning structured transport errors without throwing.
    /// </summary>
    /// <param name="endPoint">Target upstream nameserver IP address and TCP port.</param>
    /// <param name="spec">Target DNS question (<c>QNAME</c>, <c>QTYPE</c>, <c>QCLASS</c>).</param>
    /// <param name="recursionDesired">Value of the upstream <c>RD</c> query header flag.</param>
    /// <param name="useEdns">Whether to advertise EDNS0 + RFC 7828 empty keepalive in the upstream query.</param>
    /// <param name="dnssecOk">Whether to set the EDNS0 <c>DO=1</c> flag.</param>
    /// <param name="queryTimeout">Total budget across retry attempts for this query exchange.</param>
    /// <param name="cancellationToken">Caller cancellation token (e.g., per-client budget, race cancellation, or shutdown).</param>
    /// <param name="checkingDisabled">Whether to set the DNS header Checking Disabled (<c>CD=1</c>) bit upstream.</param>
    /// <param name="priority">Execution priority tier driving request-level throttling and live worker queue preemption.</param>
    /// <returns>Structured <see cref="UpstreamExchangeResult"/> containing either <see cref="DnsQueryResult"/> or fault details.</returns>
    Task<UpstreamExchangeResult> QueryEndPointAsync(
        IPEndPoint endPoint,
        DnsQuerySpec spec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        TimeSpan queryTimeout,
        CancellationToken cancellationToken,
        bool checkingDisabled = false,
        UpstreamRequestPriority priority = UpstreamRequestPriority.LiveClient);

    /// <summary>
    /// Collects point-in-time diagnostic snapshots for all currently active cached upstream TCP workers.
    /// </summary>
    /// <returns>Read-only list of <see cref="ConnectionSnapshot"/> metrics.</returns>
    IReadOnlyList<ConnectionSnapshot> GetSnapshots();

    /// <summary>
    /// Returns aggregate TCP keep-alive probe and OS keep-alive connection metrics across the pool.
    /// </summary>
    /// <returns>Immutable <see cref="KeepAliveSummary"/> snapshot.</returns>
    KeepAliveSummary GetKeepAliveSummary();
}

/// <summary>
/// Aggregate diagnostic summary of upstream TCP keep-alive activity across the connection pool.
/// </summary>
/// <param name="ProbesSent">Total keep-alive probes transmitted across active and retired workers.</param>
/// <param name="ProbesSucceeded">Total keep-alive probes acknowledged by upstream peers.</param>
/// <param name="ProbesFailed">Total keep-alive probes that failed, timed out, or were rejected.</param>
/// <param name="SocketKeepAliveConnections">Count of currently active workers using OS-level TCP keep-alive.</param>
/// <param name="LastKeepAliveUtc">UTC timestamp of the most recent keep-alive probe attempt across the pool, if any.</param>
internal readonly record struct KeepAliveSummary(
    long ProbesSent,
    long ProbesSucceeded,
    long ProbesFailed,
    int SocketKeepAliveConnections,
    DateTimeOffset? LastKeepAliveUtc);
