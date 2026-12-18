#nullable enable

using System.Net.Sockets;
using System.Threading.Channels;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;

/// <summary>
/// Thread-safe bidirectional in-memory stream pair for simulating TCP client and upstream connections
/// without opening real OS sockets.
/// </summary>
internal sealed class InMemoryDuplexStream : Stream
{
    private readonly Channel<byte[]> _inbound;
    private readonly Channel<byte[]> _outbound;
    private byte[]? _currentChunk;
    private int _currentOffset;
    private int _disposed;
    private Exception? _faultException;

    private InMemoryDuplexStream(Channel<byte[]> inbound, Channel<byte[]> outbound)
    {
        _inbound = inbound;
        _outbound = outbound;
    }

    /// <summary>Creates a connected pair of streams where writes to one appear as reads on the other.</summary>
    public static (InMemoryDuplexStream ClientSide, InMemoryDuplexStream ServerSide) CreatePair()
    {
        var aToB = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions { SingleReader = false, SingleWriter = false });
        var bToA = Channel.CreateUnbounded<byte[]>(new UnboundedChannelOptions { SingleReader = false, SingleWriter = false });
        return (new InMemoryDuplexStream(bToA, aToB), new InMemoryDuplexStream(aToB, bToA));
    }

    /// <summary>Signals clean EOF to readers of this stream.</summary>
    public void CompleteInbound() => _inbound.Writer.TryComplete();

    /// <summary>Signals clean EOF on the outbound channel (observed by the peer's reader).</summary>
    public void CompleteOutbound() => _outbound.Writer.TryComplete();

    /// <summary>Injects a synthetic socket/IO failure on subsequent reads from this stream.</summary>
    public void FaultInbound(Exception ex)
    {
        Volatile.Write(ref _faultException, ex);
        _inbound.Writer.TryComplete(ex);
    }

    /// <summary>Enqueues raw bytes directly for the reader of this stream to consume.</summary>
    public void EnqueueInboundBytes(ReadOnlySpan<byte> data) =>
        _inbound.Writer.TryWrite(data.ToArray());

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override void Flush() { }
    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        while (true)
        {
            if (_currentChunk is not null && _currentOffset < _currentChunk.Length)
            {
                int copy = Math.Min(buffer.Length, _currentChunk.Length - _currentOffset);
                _currentChunk.AsSpan(_currentOffset, copy).CopyTo(buffer.Span);
                _currentOffset += copy;
                if (_currentOffset >= _currentChunk.Length)
                {
                    _currentChunk = null;
                    _currentOffset = 0;
                }
                return copy;
            }

            if (_inbound.Reader.TryRead(out byte[]? chunk))
            {
                _currentChunk = chunk;
                _currentOffset = 0;
                continue;
            }

            Exception? fault = Volatile.Read(ref _faultException);
            if (fault is not null)
            {
                throw fault;
            }

            try
            {
                if (!await _inbound.Reader.WaitToReadAsync(cancellationToken))
                {
                    fault = Volatile.Read(ref _faultException);
                    if (fault is not null)
                    {
                        throw fault;
                    }
                    return 0;
                }
            }
            catch (ChannelClosedException ex) when (ex.InnerException is not null)
            {
                throw ex.InnerException;
            }
        }
    }

    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer.AsMemory(offset, count), CancellationToken.None).AsTask().GetAwaiter().GetResult();

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return ValueTask.FromException(new ObjectDisposedException(nameof(InMemoryDuplexStream)));
        }
        cancellationToken.ThrowIfCancellationRequested();
        if (!_outbound.Writer.TryWrite(buffer.ToArray()))
        {
            return ValueTask.FromException(new IOException("Remote end closed.", new SocketException((int)SocketError.ConnectionReset)));
        }
        return ValueTask.CompletedTask;
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _outbound.Writer.TryComplete();
            _inbound.Writer.TryComplete();
        }
        base.Dispose(disposing);
    }
}
