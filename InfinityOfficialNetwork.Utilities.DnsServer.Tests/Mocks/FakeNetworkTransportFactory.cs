#nullable enable

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Networking;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;

/// <summary>
/// Deterministic in-memory <see cref="INetworkTransportFactory"/> supporting programmable UDP/TCP DNS responders,
/// fault injection, listener simulation, and exact invocation counters without opening any OS sockets.
/// </summary>
internal sealed class FakeNetworkTransportFactory : INetworkTransportFactory
{
    public int UdpRequestsSent;
    public int TcpConnectionsOpened;
    public int TcpFramesReceived;

    public Func<IPEndPoint, byte[], CancellationToken, Task<byte[]?>>? UdpHandler { get; set; }
    public Func<IPEndPoint, byte[], CancellationToken, Task<byte[]?>>? TcpHandler { get; set; }
    public Func<IPEndPoint, SocketError?>? TcpConnectFaultInjector { get; set; }
    public Func<IPEndPoint, SocketError?>? UdpSendFaultInjector { get; set; }
    public bool CloseTcpAfterEachFrame { get; set; }
    public bool MultiplexTcpFrames { get; set; }
    public bool LastTcpKeepAliveEnabled { get; private set; }
    public ConcurrentQueue<(IPEndPoint EndPoint, byte[] Query)> ObservedUdpQueries { get; } = new();
    public ConcurrentQueue<(IPEndPoint EndPoint, byte[] Query)> ObservedTcpQueries { get; } = new();

    public FakeUdpListenerSocket? LastUdpListener { get; private set; }
    public FakeTcpListenerSocket? LastTcpListener { get; private set; }

    public IUdpListenerSocket CreateUdpListener(IPAddress bindIp, int port, bool enableIPv6)
    {
        var listener = new FakeUdpListenerSocket(new IPEndPoint(bindIp, port));
        LastUdpListener = listener;
        return listener;
    }

    public ITcpListenerSocket CreateTcpListener(IPAddress bindIp, int port, bool enableIPv6, int backlog = 512)
    {
        var listener = new FakeTcpListenerSocket(new IPEndPoint(bindIp, port));
        LastTcpListener = listener;
        return listener;
    }

    public IUdpClientSocket CreateUdpClient(AddressFamily addressFamily) => new FakeUdpClientSocket(this);

    public ValueTask<TcpConnectResult> ConnectTcpAsync(
        IPEndPoint remoteEndPoint,
        TimeSpan connectTimeout,
        DnsUpstreamKeepAliveOptions keepAliveOptions,
        CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return ValueTask.FromResult(new TcpConnectResult(null, SocketError.OperationAborted, false, true, "Canceled"));
        }

        LastTcpKeepAliveEnabled = keepAliveOptions.EnableSocketKeepAlive;
        Interlocked.Increment(ref TcpConnectionsOpened);

        if (TcpConnectFaultInjector?.Invoke(remoteEndPoint) is SocketError err)
        {
            bool timedOut = err == SocketError.TimedOut;
            return ValueTask.FromResult(new TcpConnectResult(null, err, timedOut, false, $"Injected {err}"));
        }

        (InMemoryDuplexStream clientStream, InMemoryDuplexStream serverStream) = InMemoryDuplexStream.CreatePair();
        var conn = new FakeTcpConnection(clientStream, new IPEndPoint(IPAddress.Loopback, 55000), remoteEndPoint);

        // Background responder loop mimicking a remote DNS-over-TCP server over the in-memory duplex stream.
        _ = Task.Run(() => RunFakeTcpServerAsync(remoteEndPoint, serverStream), CancellationToken.None);

        return ValueTask.FromResult(new TcpConnectResult(conn, SocketError.Success, false, false, null));
    }

    private async Task RunFakeTcpServerAsync(IPEndPoint remoteEndPoint, InMemoryDuplexStream serverStream)
    {
        using (serverStream)
        using (var writeLock = new SemaphoreSlim(1, 1))
        {
            byte[] lenBuf = new byte[2];
            var pendingTasks = new List<Task>();
            try
            {
                while (true)
                {
                    if (!await ReadExactAsync(serverStream, lenBuf))
                    {
                        break;
                    }

                    ushort frameLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
                    byte[] query = new byte[frameLen];
                    if (!await ReadExactAsync(serverStream, query))
                    {
                        break;
                    }

                    Interlocked.Increment(ref TcpFramesReceived);
                    ObservedTcpQueries.Enqueue((remoteEndPoint, query));

                    if (!MultiplexTcpFrames)
                    {
                        byte[]? reply = TcpHandler is not null
                            ? await TcpHandler(remoteEndPoint, query, CancellationToken.None)
                            : null;

                        if (reply is null)
                        {
                            // Simulate clean EOF (server closed connection).
                            break;
                        }

                        byte[] framed = new byte[2 + reply.Length];
                        BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)reply.Length);
                        reply.CopyTo(framed.AsSpan(2));
                        await serverStream.WriteAsync(framed);
                        await serverStream.FlushAsync();

                        if (CloseTcpAfterEachFrame)
                        {
                            break;
                        }
                    }
                    else
                    {
                        byte[] capturedQuery = query;
                        pendingTasks.Add(Task.Run(async () =>
                        {
                            try
                            {
                                byte[]? reply = TcpHandler is not null
                                    ? await TcpHandler(remoteEndPoint, capturedQuery, CancellationToken.None)
                                    : null;
                                if (reply is null)
                                {
                                    serverStream.CompleteOutbound();
                                    return;
                                }

                                byte[] framed = new byte[2 + reply.Length];
                                BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)reply.Length);
                                reply.CopyTo(framed.AsSpan(2));
                                await writeLock.WaitAsync();
                                try
                                {
                                    await serverStream.WriteAsync(framed);
                                    await serverStream.FlushAsync();
                                }
                                finally
                                {
                                    writeLock.Release();
                                }
                            }
                            catch
                            {
                                // Connection torn down.
                            }
                        }));
                    }
                }

                if (pendingTasks.Count > 0)
                {
                    await Task.WhenAll(pendingTasks);
                }
            }
            catch (Exception)
            {
                // Expected when client closes/aborts the fake connection during cleanup.
            }
        }
    }

    private static async Task<bool> ReadExactAsync(Stream stream, Memory<byte> buffer)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer[total..]);
            if (n == 0)
            {
                return false;
            }
            total += n;
        }
        return true;
    }
}

internal sealed class FakeUdpListenerSocket : IUdpListenerSocket
{
    private readonly Channel<(byte[] Data, EndPoint Remote)> _inbound = Channel.CreateUnbounded<(byte[], EndPoint)>();
    private readonly Channel<(byte[] Data, EndPoint Remote)> _outbound = Channel.CreateUnbounded<(byte[], EndPoint)>();

    public EndPoint? LocalEndPoint { get; }

    public FakeUdpListenerSocket(EndPoint localEndPoint) => LocalEndPoint = localEndPoint;

    public void InjectDatagram(byte[] packet, IPEndPoint from) => _inbound.Writer.TryWrite((packet, from));

    public async ValueTask<(byte[] Data, EndPoint Remote)> WaitSentAsync(TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        return await _outbound.Reader.ReadAsync(cts.Token);
    }

    public async ValueTask<Networking.UdpReceiveResult> ReceiveFromAsync(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        try
        {
            (byte[] data, EndPoint remote) = await _inbound.Reader.ReadAsync(cancellationToken);
            int copy = Math.Min(buffer.Length, data.Length);
            data.AsSpan(0, copy).CopyTo(buffer.Span);
            return new Networking.UdpReceiveResult(SocketError.Success, copy, remote);
        }
        catch (OperationCanceledException)
        {
            return new Networking.UdpReceiveResult(SocketError.OperationAborted, 0, null);
        }
        catch (ChannelClosedException)
        {
            return new Networking.UdpReceiveResult(SocketError.OperationAborted, 0, null);
        }
    }

    public ValueTask<SocketError> SendToAsync(ReadOnlyMemory<byte> datagram, EndPoint remoteEndPoint, CancellationToken cancellationToken)
    {
        _outbound.Writer.TryWrite((datagram.ToArray(), remoteEndPoint));
        return ValueTask.FromResult(SocketError.Success);
    }

    public void Dispose()
    {
        _inbound.Writer.TryComplete();
        _outbound.Writer.TryComplete();
    }
}

internal sealed class FakeTcpListenerSocket : ITcpListenerSocket
{
    private readonly Channel<ITcpConnection> _pending = Channel.CreateUnbounded<ITcpConnection>();

    public EndPoint? LocalEndPoint { get; }

    public FakeTcpListenerSocket(EndPoint localEndPoint) => LocalEndPoint = localEndPoint;

    public void EnqueueClientConnection(ITcpConnection connection) => _pending.Writer.TryWrite(connection);

    public async ValueTask<ITcpConnection> AcceptConnectionAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await _pending.Reader.ReadAsync(cancellationToken);
        }
        catch (ChannelClosedException)
        {
            throw new OperationCanceledException(cancellationToken);
        }
    }

    public void Stop() => _pending.Writer.TryComplete();
    public void Dispose() => Stop();
}

internal sealed class FakeTcpConnection : ITcpConnection
{
    public EndPoint? RemoteEndPoint { get; }
    public EndPoint? LocalEndPoint { get; }
    public Stream Stream { get; }
    private readonly InMemoryDuplexStream? _duplex;

    public FakeTcpConnection(Stream stream, EndPoint? localEndPoint, EndPoint? remoteEndPoint)
    {
        Stream = stream;
        _duplex = stream as InMemoryDuplexStream;
        LocalEndPoint = localEndPoint;
        RemoteEndPoint = remoteEndPoint;
    }

    public void CloseImmediate()
    {
        _duplex?.CompleteInbound();
        _duplex?.CompleteOutbound();
        Stream.Dispose();
    }

    public void Dispose() => Stream.Dispose();
}

internal sealed class FakeUdpClientSocket : IUdpClientSocket
{
    private readonly FakeNetworkTransportFactory _factory;
    private IPEndPoint? _remote;
    private byte[]? _pendingResponse;
    private SocketError? _pendingError;

    public FakeUdpClientSocket(FakeNetworkTransportFactory factory) => _factory = factory;

    public ValueTask<SocketIoResult> ConnectAsync(IPEndPoint remoteEndPoint, TimeSpan timeout, CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return ValueTask.FromResult(new SocketIoResult(SocketError.OperationAborted, 0, 1));
        }
        _remote = remoteEndPoint;
        return ValueTask.FromResult(new SocketIoResult(SocketError.Success, 0, 0));
    }

    public async ValueTask<SocketIoResult> SendAsync(ReadOnlyMemory<byte> buffer, TimeSpan timeout, CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return new SocketIoResult(SocketError.OperationAborted, 0, 1);
        }
        IPEndPoint ep = _remote ?? new IPEndPoint(IPAddress.Loopback, 53);
        Interlocked.Increment(ref _factory.UdpRequestsSent);
        byte[] copy = buffer.ToArray();
        _factory.ObservedUdpQueries.Enqueue((ep, copy));

        if (_factory.UdpSendFaultInjector?.Invoke(ep) is SocketError err)
        {
            _pendingError = err;
            return new SocketIoResult(err, 0, err == SocketError.TimedOut ? 2 : 0);
        }

        if (_factory.UdpHandler is not null)
        {
            _pendingResponse = await _factory.UdpHandler(ep, copy, cancellationToken);
        }
        else
        {
            _pendingError = SocketError.TimedOut;
        }
        return new SocketIoResult(SocketError.Success, copy.Length, 0);
    }

    public async ValueTask<SocketIoResult> ReceiveAsync(Memory<byte> buffer, TimeSpan timeout, CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return new SocketIoResult(SocketError.OperationAborted, 0, 1);
        }

        if (_pendingError is SocketError err)
        {
            return new SocketIoResult(err, 0, err == SocketError.TimedOut ? 2 : 0);
        }

        if (_pendingResponse is null)
        {
            try
            {
                await Task.Delay(timeout, cancellationToken);
                return new SocketIoResult(SocketError.TimedOut, 0, 2);
            }
            catch (OperationCanceledException)
            {
                return new SocketIoResult(SocketError.OperationAborted, 0, 1);
            }
        }

        int len = Math.Min(buffer.Length, _pendingResponse.Length);
        _pendingResponse.AsSpan(0, len).CopyTo(buffer.Span);
        _pendingResponse = null;
        return new SocketIoResult(SocketError.Success, len, 0);
    }

    public void Dispose() { }
}
