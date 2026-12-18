#nullable enable

using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Networking;

/// <summary>
/// Production <see cref="INetworkTransportFactory"/> backed by OS <see cref="Socket"/> and <see cref="TcpListener"/> primitives,
/// implementing non-throwing <see cref="SocketAsyncEventArgs"/> I/O, Windows UDP ICMP reset suppression, and basic OS TCP keep-alive tuning.
/// </summary>
internal sealed class SocketNetworkTransportFactory : INetworkTransportFactory
{
    private const int SioUdpConnReset = -1744830452;

    private readonly ILogger<SocketNetworkTransportFactory> _logger;

    /// <summary>
    /// Initializes a new <see cref="SocketNetworkTransportFactory"/>.
    /// </summary>
    /// <param name="logger">Structured logger for OS socket option warnings.</param>
    public SocketNetworkTransportFactory(ILogger<SocketNetworkTransportFactory> logger)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <inheritdoc />
    public IUdpListenerSocket CreateUdpListener(IPAddress bindIp, int port, bool enableIPv6)
    {
        var socket = new Socket(bindIp.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            if (enableIPv6 && bindIp.Equals(IPAddress.IPv6Any))
            {
                socket.DualMode = true;
            }

            if (OperatingSystem.IsWindows())
            {
                socket.IOControl((IOControlCode)SioUdpConnReset, new byte[] { 0 }, null);
            }

            socket.Bind(new IPEndPoint(bindIp, port));
            return new SocketUdpListener(socket);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    /// <inheritdoc />
    public ITcpListenerSocket CreateTcpListener(IPAddress bindIp, int port, bool enableIPv6, int backlog = 512)
    {
        var listener = new TcpListener(bindIp, port);
        try
        {
            if (enableIPv6 && bindIp.Equals(IPAddress.IPv6Any))
            {
                listener.Server.DualMode = true;
            }

            listener.Server.NoDelay = true;
            listener.Start(backlog);
            return new SocketTcpListener(listener);
        }
        catch
        {
            listener.Stop();
            listener.Dispose();
            throw;
        }
    }

    /// <inheritdoc />
    public IUdpClientSocket CreateUdpClient(AddressFamily addressFamily) =>
        new SocketUdpClient(new Socket(addressFamily, SocketType.Dgram, ProtocolType.Udp));

    /// <inheritdoc />
    public async ValueTask<TcpConnectResult> ConnectTcpAsync(
        IPEndPoint remoteEndPoint,
        TimeSpan connectTimeout,
        DnsUpstreamKeepAliveOptions keepAliveOptions,
        CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return new TcpConnectResult(null, SocketError.OperationAborted, TimedOut: false, Canceled: true, "TCP connect canceled.");
        }

        var socket = new Socket(remoteEndPoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true
        };

        if (keepAliveOptions.EnableSocketKeepAlive)
        {
            try
            {
                socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
                int kaTime = Math.Max(1, (int)Math.Ceiling(keepAliveOptions.SocketKeepAliveTime.TotalSeconds));
                int kaInterval = Math.Max(1, (int)Math.Ceiling(keepAliveOptions.SocketKeepAliveInterval.TotalSeconds));
                int kaRetry = Math.Clamp(keepAliveOptions.SocketKeepAliveRetryCount, 1, 20);
                socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, kaTime);
                socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, kaInterval);
                socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveRetryCount, kaRetry);
            }
            catch (Exception ex) when (ex is SocketException or PlatformNotSupportedException or NotSupportedException)
            {
                _logger.LogDebug(ex, "OS TCP keepalive parameters unsupported for {EndPoint}.", remoteEndPoint);
            }
        }

        var abortState = new SocketAbortState(socket);
        long timeoutMs = Math.Clamp((long)connectTimeout.TotalMilliseconds, 100L, int.MaxValue);
        using var deadlineTimer = new Timer(
            static s => ((SocketAbortState)s!).Abort(2),
            abortState,
            TimeSpan.FromMilliseconds(timeoutMs),
            Timeout.InfiniteTimeSpan);
        using CancellationTokenRegistration cancelReg = cancellationToken.Register(
            static s => ((SocketAbortState)s!).Abort(1),
            abortState);
        using var saea = new SocketAsyncEventArgs { RemoteEndPoint = remoteEndPoint };

        SocketIoResult result = await SocketAsyncRunner.ExecuteAsync(
            abortState,
            saea,
            cancellationToken,
            static (sock, args) => sock.ConnectAsync(args));

        if (result.Error == SocketError.Success && result.AbortReason == 0)
        {
            abortState.MarkComplete();
            return new TcpConnectResult(new SocketTcpConnection(socket), SocketError.Success, false, false, null);
        }

        abortState.Abort(result.AbortReason == 0 ? 1 : result.AbortReason);
        socket.Dispose();

        if (result.AbortReason == 1 || cancellationToken.IsCancellationRequested)
        {
            return new TcpConnectResult(null, SocketError.OperationAborted, false, true, "TCP connect canceled.");
        }

        if (result.AbortReason == 2 || result.Error == SocketError.TimedOut)
        {
            return new TcpConnectResult(
                null,
                SocketError.TimedOut,
                true,
                false,
                $"TCP connect to {remoteEndPoint} timed out after {connectTimeout.TotalSeconds:0.#}s.");
        }

        return new TcpConnectResult(
            null,
            result.Error,
            false,
            false,
            $"TCP connect to {remoteEndPoint} failed ({result.Error}).");
    }
}

internal sealed class SocketUdpListener : IUdpListenerSocket
{
    private static readonly EndPoint AnyIPv4 = new IPEndPoint(IPAddress.Any, 0);
    private static readonly EndPoint AnyIPv6 = new IPEndPoint(IPAddress.IPv6Any, 0);

    private readonly Socket _socket;
    private readonly EndPoint _blankRemote;

    public SocketUdpListener(Socket socket)
    {
        _socket = socket;
        _blankRemote = socket.AddressFamily == AddressFamily.InterNetworkV6 ? AnyIPv6 : AnyIPv4;
    }

    public EndPoint? LocalEndPoint => _socket.LocalEndPoint;

    public async ValueTask<UdpReceiveResult> ReceiveFromAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return new UdpReceiveResult(SocketError.OperationAborted, 0, null);
        }

        try
        {
            SocketReceiveFromResult recv = await _socket.ReceiveFromAsync(buffer, SocketFlags.None, _blankRemote, cancellationToken);
            return new UdpReceiveResult(SocketError.Success, recv.ReceivedBytes, recv.RemoteEndPoint);
        }
        catch (OperationCanceledException)
        {
            return new UdpReceiveResult(SocketError.OperationAborted, 0, null);
        }
        catch (ObjectDisposedException)
        {
            return new UdpReceiveResult(SocketError.OperationAborted, 0, null);
        }
        catch (SocketException ex)
        {
            return new UdpReceiveResult(ex.SocketErrorCode, 0, null);
        }
    }

    public async ValueTask<SocketError> SendToAsync(ReadOnlyMemory<byte> datagram, EndPoint remoteEndPoint, CancellationToken cancellationToken)
    {
        try
        {
            await _socket.SendToAsync(datagram, SocketFlags.None, remoteEndPoint, cancellationToken);
            return SocketError.Success;
        }
        catch (OperationCanceledException)
        {
            return SocketError.OperationAborted;
        }
        catch (ObjectDisposedException)
        {
            return SocketError.OperationAborted;
        }
        catch (SocketException ex)
        {
            return ex.SocketErrorCode;
        }
    }

    public void Dispose() => _socket.Dispose();
}

internal sealed class SocketTcpListener : ITcpListenerSocket
{
    private readonly TcpListener _listener;

    public SocketTcpListener(TcpListener listener) => _listener = listener;

    public EndPoint? LocalEndPoint => _listener.LocalEndpoint;

    public async ValueTask<ITcpConnection> AcceptConnectionAsync(CancellationToken cancellationToken)
    {
        Socket accepted = await _listener.AcceptSocketAsync(cancellationToken);
        accepted.NoDelay = true;
        return new SocketTcpConnection(accepted);
    }

    public void Stop() => _listener.Stop();

    public void Dispose()
    {
        _listener.Stop();
        _listener.Dispose();
    }
}

internal sealed class SocketTcpConnection : ITcpConnection
{
    private readonly Socket _socket;
    private readonly NetworkStream _stream;
    private int _disposed;

    public SocketTcpConnection(Socket socket)
    {
        _socket = socket;
        _stream = new NetworkStream(socket, ownsSocket: false);
    }

    public EndPoint? RemoteEndPoint
    {
        get
        {
            try { return _socket.RemoteEndPoint; }
            catch (ObjectDisposedException) { return null; }
            catch (SocketException) { return null; }
        }
    }

    public EndPoint? LocalEndPoint
    {
        get
        {
            try { return _socket.LocalEndPoint; }
            catch (ObjectDisposedException) { return null; }
            catch (SocketException) { return null; }
        }
    }

    public Stream Stream => _stream;

    public void CloseImmediate()
    {
        try { _socket.Shutdown(SocketShutdown.Both); } catch { }
        try { _socket.Close(0); } catch { }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            try { _stream.Dispose(); } catch { }
            try { _socket.Dispose(); } catch { }
        }
    }
}

internal sealed class SocketUdpClient : IUdpClientSocket
{
    private readonly Socket _socket;
    private readonly SocketAbortState _abortState;

    public SocketUdpClient(Socket socket)
    {
        _socket = socket;
        _abortState = new SocketAbortState(socket);
    }

    public async ValueTask<SocketIoResult> ConnectAsync(IPEndPoint remoteEndPoint, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var deadlineTimer = CreateDeadlineTimer(timeout);
        using CancellationTokenRegistration cancelReg = cancellationToken.Register(
            static s => ((SocketAbortState)s!).Abort(1),
            _abortState);
        using var saea = new SocketAsyncEventArgs { RemoteEndPoint = remoteEndPoint };
        return await SocketAsyncRunner.ExecuteAsync(_abortState, saea, cancellationToken, static (sock, args) => sock.ConnectAsync(args));
    }

    public async ValueTask<SocketIoResult> SendAsync(ReadOnlyMemory<byte> buffer, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var deadlineTimer = CreateDeadlineTimer(timeout);
        using CancellationTokenRegistration cancelReg = cancellationToken.Register(
            static s => ((SocketAbortState)s!).Abort(1),
            _abortState);
        using var saea = new SocketAsyncEventArgs();
        byte[]? rented = null;
        if (System.Runtime.InteropServices.MemoryMarshal.TryGetArray(buffer, out ArraySegment<byte> segment) && segment.Array is not null)
        {
            saea.SetBuffer(segment.Array, segment.Offset, segment.Count);
        }
        else
        {
            rented = System.Buffers.ArrayPool<byte>.Shared.Rent(buffer.Length);
            buffer.CopyTo(rented);
            saea.SetBuffer(rented, 0, buffer.Length);
        }

        try
        {
            return await SocketAsyncRunner.ExecuteAsync(_abortState, saea, cancellationToken, static (sock, args) => sock.SendAsync(args));
        }
        finally
        {
            if (rented is not null)
            {
                System.Buffers.ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    public async ValueTask<SocketIoResult> ReceiveAsync(Memory<byte> buffer, TimeSpan timeout, CancellationToken cancellationToken)
    {
        using var deadlineTimer = CreateDeadlineTimer(timeout);
        using CancellationTokenRegistration cancelReg = cancellationToken.Register(
            static s => ((SocketAbortState)s!).Abort(1),
            _abortState);
        using var saea = new SocketAsyncEventArgs();
        byte[]? rented = null;
        bool directSegment = System.Runtime.InteropServices.MemoryMarshal.TryGetArray(buffer, out ArraySegment<byte> segment) && segment.Array is not null;
        if (directSegment)
        {
            saea.SetBuffer(segment.Array!, segment.Offset, segment.Count);
        }
        else
        {
            rented = System.Buffers.ArrayPool<byte>.Shared.Rent(buffer.Length);
            saea.SetBuffer(rented, 0, buffer.Length);
        }

        try
        {
            SocketIoResult res = await SocketAsyncRunner.ExecuteAsync(_abortState, saea, cancellationToken, static (sock, args) => sock.ReceiveAsync(args));
            if (rented is not null && res.Error == SocketError.Success && res.BytesTransferred > 0)
            {
                rented.AsSpan(0, res.BytesTransferred).CopyTo(buffer.Span);
            }
            return res;
        }
        finally
        {
            if (rented is not null)
            {
                System.Buffers.ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    private Timer CreateDeadlineTimer(TimeSpan timeout)
    {
        long ms = Math.Clamp((long)timeout.TotalMilliseconds, 1L, int.MaxValue);
        return new Timer(static s => ((SocketAbortState)s!).Abort(2), _abortState, TimeSpan.FromMilliseconds(ms), Timeout.InfiniteTimeSpan);
    }

    public void Dispose()
    {
        _abortState.MarkComplete();
        _socket.Dispose();
    }
}

internal sealed class SocketAbortState
{
    public readonly Socket Socket;
    public readonly object Gate = new();
    public bool Completed;
    public int AbortReason;

    public SocketAbortState(Socket socket) => Socket = socket;

    public void Abort(int reason)
    {
        lock (Gate)
        {
            if (Completed)
            {
                return;
            }

            if (AbortReason == 0)
            {
                AbortReason = reason;
            }

            try
            {
                Socket.Dispose();
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    public void MarkComplete()
    {
        lock (Gate)
        {
            Completed = true;
        }
    }
}

internal static class SocketAsyncRunner
{
    public static async ValueTask<SocketIoResult> ExecuteAsync(
        SocketAbortState abortState,
        SocketAsyncEventArgs saea,
        CancellationToken cancellationToken,
        Func<Socket, SocketAsyncEventArgs, bool> startOp)
    {
        var tcs = new TaskCompletionSource<(SocketError Error, int Bytes)>(TaskCreationOptions.RunContinuationsAsynchronously);

        void OnCompleted(object? _, SocketAsyncEventArgs args) =>
            tcs.TrySetResult((args.SocketError, args.BytesTransferred));

        saea.Completed += OnCompleted;
        try
        {
            lock (abortState.Gate)
            {
                if (abortState.AbortReason != 0)
                {
                    return new SocketIoResult(SocketError.OperationAborted, 0, abortState.AbortReason);
                }

                if (cancellationToken.IsCancellationRequested)
                {
                    abortState.AbortReason = 1;
                    return new SocketIoResult(SocketError.OperationAborted, 0, 1);
                }

                bool pending = startOp(abortState.Socket, saea);
                if (!pending)
                {
                    int syncReason = saea.SocketError == SocketError.Success ? 0 : abortState.AbortReason;
                    return new SocketIoResult(saea.SocketError, saea.BytesTransferred, syncReason);
                }
            }

            (SocketError err, int bytes) = await tcs.Task;
            int reason = err == SocketError.Success ? 0 : Volatile.Read(ref abortState.AbortReason);
            return new SocketIoResult(err, bytes, reason);
        }
        finally
        {
            saea.Completed -= OnCompleted;
        }
    }
}
