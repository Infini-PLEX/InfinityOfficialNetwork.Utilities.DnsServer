#nullable enable

using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Networking;

/// <summary>
/// Result of a single non-throwing UDP socket datagram receive operation.
/// </summary>
/// <param name="Error">Socket outcome status (<see cref="SocketError.Success"/> on receipt).</param>
/// <param name="BytesReceived">Number of payload bytes written into the caller buffer.</param>
/// <param name="RemoteEndPoint">Source remote endpoint reported by the OS or mock transport.</param>
internal readonly record struct UdpReceiveResult(
    SocketError Error,
    int BytesReceived,
    EndPoint? RemoteEndPoint);

/// <summary>
/// Result of a single non-throwing asynchronous socket I/O operation (connect, send, or receive).
/// </summary>
/// <param name="Error">Socket outcome status.</param>
/// <param name="BytesTransferred">Number of bytes transferred (0 for connect operations).</param>
/// <param name="AbortReason">Abort reason code (<c>0</c> = none, <c>1</c> = canceled, <c>2</c> = timed out).</param>
internal readonly record struct SocketIoResult(
    SocketError Error,
    int BytesTransferred,
    int AbortReason);

/// <summary>
/// Abstraction over a bound server-side UDP listener socket so <c>DnsServerHost</c> can be unit/integration tested without OS ports.
/// </summary>
internal interface IUdpListenerSocket : IDisposable
{
    /// <summary>Gets the local endpoint bound by this UDP listener.</summary>
    EndPoint? LocalEndPoint { get; }

    /// <summary>Receives the next incoming datagram into <paramref name="buffer"/> without throwing on normal cancellation.</summary>
    ValueTask<UdpReceiveResult> ReceiveFromAsync(Memory<byte> buffer, CancellationToken cancellationToken);

    /// <summary>Sends <paramref name="datagram"/> to <paramref name="remoteEndPoint"/>.</summary>
    ValueTask<SocketError> SendToAsync(ReadOnlyMemory<byte> datagram, EndPoint remoteEndPoint, CancellationToken cancellationToken);
}

/// <summary>
/// Abstraction over a bound server-side TCP listener socket for mockable client connection acceptance.
/// </summary>
internal interface ITcpListenerSocket : IDisposable
{
    /// <summary>Gets the local endpoint bound by this TCP listener.</summary>
    EndPoint? LocalEndPoint { get; }

    /// <summary>Accepts the next inbound TCP client connection.</summary>
    ValueTask<ITcpConnection> AcceptConnectionAsync(CancellationToken cancellationToken);

    /// <summary>Stops accepting new connections immediately.</summary>
    void Stop();
}

/// <summary>
/// Abstraction over an established bidirectional TCP connection (inbound client or outbound upstream)
/// exposing a <see cref="Stream"/> and connection metadata without tying callers directly to <see cref="Socket"/>.
/// </summary>
internal interface ITcpConnection : IDisposable
{
    /// <summary>Gets the connected remote endpoint, if available.</summary>
    EndPoint? RemoteEndPoint { get; }

    /// <summary>Gets the local endpoint bound for this connection, if available.</summary>
    EndPoint? LocalEndPoint { get; }

    /// <summary>Gets the underlying readable/writable byte stream for framed DNS exchanges.</summary>
    Stream Stream { get; }

    /// <summary>Signals the remote peer to abort/close the socket immediately (unblocking pending reads/writes).</summary>
    void CloseImmediate();
}

/// <summary>
/// Abstraction over an outbound connected UDP socket used for upstream DNS queries.
/// </summary>
internal interface IUdpClientSocket : IDisposable
{
    /// <summary>Connects the UDP socket to <paramref name="remoteEndPoint"/> without throwing on normal faults.</summary>
    ValueTask<SocketIoResult> ConnectAsync(IPEndPoint remoteEndPoint, TimeSpan timeout, CancellationToken cancellationToken);

    /// <summary>Sends a DNS query datagram over the connected UDP socket.</summary>
    ValueTask<SocketIoResult> SendAsync(ReadOnlyMemory<byte> buffer, TimeSpan timeout, CancellationToken cancellationToken);

    /// <summary>Receives the next UDP datagram into <paramref name="buffer"/>.</summary>
    ValueTask<SocketIoResult> ReceiveAsync(Memory<byte> buffer, TimeSpan timeout, CancellationToken cancellationToken);
}

/// <summary>
/// Result of a non-throwing outbound TCP connection open attempt.
/// </summary>
/// <param name="Connection">Connected <see cref="ITcpConnection"/> when <paramref name="Error"/> is <see cref="SocketError.Success"/>.</param>
/// <param name="Error">Socket outcome code.</param>
/// <param name="TimedOut"><see langword="true"/> when the connect timeout elapsed.</param>
/// <param name="Canceled"><see langword="true"/> when the caller cancellation token fired.</param>
/// <param name="ErrorMessage">Concise failure detail when <paramref name="Connection"/> is <see langword="null"/>.</param>
internal readonly record struct TcpConnectResult(
    ITcpConnection? Connection,
    SocketError Error,
    bool TimedOut,
    bool Canceled,
    string? ErrorMessage)
{
    /// <summary>Gets whether the connection attempt succeeded.</summary>
    public bool IsSuccess => Connection is not null && Error == SocketError.Success && !TimedOut && !Canceled;
}

/// <summary>
/// Singleton factory creating all server listener and upstream client UDP/TCP network primitives,
/// enabling deterministic mock-based testing across host, transport, and resolver layers.
/// </summary>
internal interface INetworkTransportFactory
{
    /// <summary>Binds a new server-side UDP listener socket.</summary>
    IUdpListenerSocket CreateUdpListener(IPAddress bindIp, int port, bool enableIPv6);

    /// <summary>Binds and starts a new server-side TCP listener socket.</summary>
    ITcpListenerSocket CreateTcpListener(IPAddress bindIp, int port, bool enableIPv6, int backlog = 512);

    /// <summary>Creates a new outbound UDP client socket targeting <paramref name="addressFamily"/>.</summary>
    IUdpClientSocket CreateUdpClient(AddressFamily addressFamily);

    /// <summary>Opens a new outbound TCP connection to <paramref name="remoteEndPoint"/> honoring connect timeout and keep-alive options.</summary>
    ValueTask<TcpConnectResult> ConnectTcpAsync(
        IPEndPoint remoteEndPoint,
        TimeSpan connectTimeout,
        DnsUpstreamKeepAliveOptions keepAliveOptions,
        CancellationToken cancellationToken);
}
