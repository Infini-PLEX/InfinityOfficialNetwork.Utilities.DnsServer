#nullable enable

using System.Net.Sockets;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Transport;

/// <summary>
/// Categorizes the completion outcome of a queued or in-flight upstream DNS exchange
/// (TCP worker pool or UDP client socket).
/// </summary>
internal enum TcpWorkerExchangeStatus
{
    /// <summary>A valid complete DNS wire payload or parsed response was received.</summary>
    Success = 0,

    /// <summary>The remote peer explicitly refused the TCP handshake (<see cref="SocketError.ConnectionRefused"/> / reset).</summary>
    ConnectRefused,

    /// <summary>Opening the outbound TCP connection exceeded <c>TcpConnectTimeout</c>.</summary>
    ConnectTimedOut,

    /// <summary>Opening the outbound TCP connection failed for another socket/network error.</summary>
    ConnectFailed,

    /// <summary>An active or newly opened TCP socket closed cleanly (EOF), reset, or encountered an I/O fault.</summary>
    ConnectionBroken,

    /// <summary>The DNS exchange exceeded its remaining timeout budget waiting for upstream dispatch or response.</summary>
    TimedOut,

    /// <summary>The caller canceled the exchange (e.g., hedging winner canceled sibling attempt or shutdown).</summary>
    Canceled,

    /// <summary>The payload or framing violated wire protocol size or structural rules.</summary>
    ProtocolError,

    /// <summary>A replacement worker failed to accept queue submission cleanly.</summary>
    WorkerUnavailable,

    /// <summary>The connection pool is already disposed or shutting down.</summary>
    PoolDisposed
}
