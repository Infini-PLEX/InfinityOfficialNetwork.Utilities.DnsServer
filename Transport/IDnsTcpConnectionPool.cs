#nullable enable

using System.Net;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Transport;

/// <summary>
/// TCP-only upstream transport connection pool managing cached persistent TCP connections
/// across predefined, root, TLD, and authoritative nameserver endpoints.
/// </summary>
/// <remarks>
/// <para>
/// <b>Contract:</b> All upstream DNS exchanges strictly use TCP (RFC 1035 §4.2.2 / RFC 7766); UDP is never used upstream.
/// Maintains one active OS TCP socket per remote <see cref="IPEndPoint"/>, supports EDNS0 RFC 6891 §6.2.2 fallback,
/// reconnect retries on broken idle sockets, and keeps connections alive via socket + RFC 8490 DSO / dummy DNS queries.
/// </para>
/// </remarks>
internal interface IDnsTcpConnectionPool : IAsyncDisposable
{
    /// <summary>
    /// Sends a DNS query over a cached or newly opened TCP connection to <paramref name="endPoint"/>
    /// with transparent EDNS0 fallback and single-reconnect retry.
    /// </summary>
    /// <param name="endPoint">Target upstream nameserver IP address and TCP port.</param>
    /// <param name="spec">Target DNS question (<c>QNAME</c>, <c>QTYPE</c>, <c>QCLASS</c>).</param>
    /// <param name="recursionDesired">Value of the upstream <c>RD</c> query header flag.</param>
    /// <param name="useEdns">Whether to advertise EDNS0 + RFC 7828 empty keepalive in the upstream query.</param>
    /// <param name="dnssecOk">Whether to set the EDNS0 <c>DO=1</c> flag.</param>
    /// <param name="queryTimeout">Total budget across retry attempts for this query exchange.</param>
    /// <param name="cancellationToken">Caller cancellation token (e.g., per-client budget, hedge cancellation, or shutdown).</param>
    /// <param name="checkingDisabled">Whether to set the DNS header Checking Disabled (<c>CD=1</c>) bit upstream.</param>
    /// <returns>Parsed <see cref="DnsQueryResult"/> from the upstream server.</returns>
    Task<DnsQueryResult> QueryEndPointAsync(
        IPEndPoint endPoint,
        DnsQuerySpec spec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        TimeSpan queryTimeout,
        CancellationToken cancellationToken,
        bool checkingDisabled = false);

    /// <summary>
    /// Collects point-in-time diagnostic snapshots for all currently active cached upstream TCP workers.
    /// </summary>
    /// <returns>Read-only list of <see cref="ConnectionSnapshot"/> metrics.</returns>
    IReadOnlyList<ConnectionSnapshot> GetSnapshots();
}
