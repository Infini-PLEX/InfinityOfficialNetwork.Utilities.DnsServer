#nullable enable

using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Networking;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Transport;

internal sealed partial class TcpServerWorker
{
    /// <summary>
    /// Sweeps expired or timed-out entries from <see cref="_inFlight"/> and increments <see cref="_consecutiveTimeouts"/>
    /// for genuine non-probe timeouts so hung TCP sockets are recycled reliably.
    /// </summary>
    private void SweepExpiredInFlightItems()
    {
        long now = Environment.TickCount64;
        long ageMs = GetCurrentSocketAgeMs();
        foreach (KeyValuePair<ushort, TcpQueryWorkItem> kvp in _inFlight.ToArray())
        {
            TcpQueryWorkItem item = kvp.Value;
            if (!item.IsCancelled && !item.IsTimedOut && now <= item.DeadlineTicks)
            {
                continue;
            }

            if (_inFlight.TryRemove(kvp.Key, out _))
            {
                using IDisposable? itemScope = item.RequestScope is not null
                    ? _logger.BeginScope(item.RequestScope)
                    : null;

                if (!item.IsCancelled && !item.IsInternalProbe && (item.IsTimedOut || now > item.DeadlineTicks))
                {
                    int timeouts = Interlocked.Increment(ref _consecutiveTimeouts);
                    item.Completion.TrySetResult(TcpWorkerExchangeResult.Failed(
                        TcpWorkerExchangeStatus.TimedOut,
                        $"In-flight DNS-over-TCP query TxId=0x{kvp.Key:X4} to {_endPoint} expired.",
                        SocketError.TimedOut,
                        item.WasReusedConnection,
                        ageMs));
                    Log_SweptExpiredInFlight($"0x{kvp.Key:X4}", _endPoint, timeouts);
                }
            }
        }
    }

    /// <summary>
    /// Attempts to open an outbound TCP connection to <see cref="_endPoint"/> using non-throwing <see cref="SocketAsyncEventArgs"/>,
    /// configuring <c>NoDelay</c> and OS-level TCP keepalive timers cleanly into a <see cref="TcpSocketOpenResult"/>.
    /// </summary>
    private async Task<TcpSocketOpenResult> OpenSocketAsync(CancellationToken shutdownToken)
    {
        if (_healthManager.IsTcpDisabled(_endPoint, Environment.TickCount64))
        {
            return new TcpSocketOpenResult(
                false,
                null,
                null,
                TcpWorkerExchangeStatus.ConnectFailed,
                SocketError.TimedOut,
                $"TCP connect to {_endPoint} skipped because TCP is disabled for this endpoint.");
        }

        Log_OpeningSocket(_endPoint, (long)Math.Round(_options.Upstream.TcpConnectTimeout.TotalMilliseconds));

        TcpConnectResult connectResult = await _transportFactory.ConnectTcpAsync(
            _endPoint,
            _options.Upstream.TcpConnectTimeout,
            _options.Upstream.KeepAlive,
            shutdownToken);

        if (connectResult.IsSuccess && connectResult.Connection is { } conn)
        {
            Log_ConnectedSocket(conn.LocalEndPoint, _endPoint);
            return new TcpSocketOpenResult(true, conn, conn.Stream, TcpWorkerExchangeStatus.Success, null, null);
        }

        if (connectResult.Canceled || shutdownToken.IsCancellationRequested)
        {
            return new TcpSocketOpenResult(
                false,
                null,
                null,
                TcpWorkerExchangeStatus.PoolDisposed,
                null,
                connectResult.ErrorMessage ?? $"TCP connect to {_endPoint} canceled during pool shutdown.");
        }

        if (connectResult.TimedOut || connectResult.Error == SocketError.TimedOut)
        {
            return new TcpSocketOpenResult(
                false,
                null,
                null,
                TcpWorkerExchangeStatus.ConnectTimedOut,
                SocketError.TimedOut,
                connectResult.ErrorMessage ?? $"Timed out connecting over TCP to {_endPoint}.");
        }

        TcpWorkerExchangeStatus status = connectResult.Error is SocketError.ConnectionRefused or SocketError.ConnectionReset
            ? TcpWorkerExchangeStatus.ConnectRefused
            : TcpWorkerExchangeStatus.ConnectFailed;
        return new TcpSocketOpenResult(
            false,
            null,
            null,
            status,
            connectResult.Error,
            connectResult.ErrorMessage ?? $"TCP connect to {_endPoint} failed ({connectResult.Error}).");
    }

    /// <summary>
    /// Allocates a unique 16-bit upstream transaction ID, builds the DNS query wire payload, prepends the 2-byte
    /// RFC 1035 TCP length prefix, and writes the complete frame asynchronously to <paramref name="stream"/>.
    /// </summary>
    private async Task<bool> DispatchQueryItemAsync(
        Stream stream,
        TcpQueryWorkItem item,
        CancellationToken shutdownToken)
    {
        if (!TryAllocateTxId(item, out ushort txId))
        {
            item.Completion.TrySetResult(TcpWorkerExchangeResult.Failed(
                TcpWorkerExchangeStatus.WorkerUnavailable,
                $"Too many concurrent in-flight queries on worker {_endPoint}.",
                wasReusedConnection: item.WasReusedConnection));
            return true;
        }
        item.AssignedTxId = txId;

        byte[]? payload = item.BuildPayload(txId);
        if (payload is null)
        {
            _inFlight.TryRemove(txId, out _);
            item.Completion.TrySetResult(TcpWorkerExchangeResult.Failed(
                TcpWorkerExchangeStatus.ProtocolError,
                $"Failed to encode DNS query payload for {_endPoint}.",
                wasReusedConnection: item.WasReusedConnection));
            return true;
        }

        if (payload.Length > ushort.MaxValue)
        {
            _inFlight.TryRemove(txId, out _);
            item.Completion.TrySetResult(TcpWorkerExchangeResult.Failed(
                TcpWorkerExchangeStatus.ProtocolError,
                "DNS query exceeds 65535-byte TCP limit.",
                wasReusedConnection: item.WasReusedConnection));
            return true;
        }

        // Construct 2-byte big-endian length-prefixed TCP DNS frame.
        byte[] framed = new byte[2 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)payload.Length);
        payload.CopyTo(framed.AsSpan(2));

#if DEBUG
        if (_logger.IsEnabled(LogLevel.Trace))
        {
            Log_WritingFrameTrace($"0x{txId:X4}", item.WasReusedConnection, payload.Length, Convert.ToHexString(payload));
        }
#endif

        using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
        writeCts.CancelAfter(item.Timeout);

        try
        {
            await stream.WriteAsync(framed, writeCts.Token);
            await stream.FlushAsync(writeCts.Token);
            return true;
        }
        catch (OperationCanceledException) when (!shutdownToken.IsCancellationRequested)
        {
            _inFlight.TryRemove(txId, out _);
            long ageMs = GetCurrentSocketAgeMs();
            Log_WriteFrameFailed($"0x{txId:X4}", _endPoint, nameof(TcpWorkerExchangeStatus.TimedOut), "TCP write timed out.");
            item.Completion.TrySetResult(TcpWorkerExchangeResult.Failed(
                TcpWorkerExchangeStatus.TimedOut,
                $"TCP write to {_endPoint} timed out.",
                SocketError.TimedOut,
                item.WasReusedConnection,
                ageMs));
            return false;
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException or OperationCanceledException)
        {
            _inFlight.TryRemove(txId, out _);
            SocketError? sockErr = (ex as SocketException)?.SocketErrorCode ?? (ex.InnerException as SocketException)?.SocketErrorCode;
            long ageMs = GetCurrentSocketAgeMs();
            Log_WriteFrameFailed($"0x{txId:X4}", _endPoint, ex.GetType().Name, ex.Message);
            item.Completion.TrySetResult(TcpWorkerExchangeResult.Failed(
                TcpWorkerExchangeStatus.ConnectionBroken,
                $"TCP write to {_endPoint} failed: {ex.Message}",
                sockErr,
                item.WasReusedConnection,
                ageMs));
            return false;
        }
    }


    /// <summary>
    /// Continuously reads length-prefixed upstream DNS-over-TCP response frames and dispatches each payload
    /// to its matching <see cref="TcpQueryWorkItem"/> inside <see cref="_inFlight"/> by 16-bit transaction ID.
    /// </summary>
    private async Task ReadResponseFramesLoopAsync(Stream stream, CancellationTokenSource deadCts)
    {
        using IDisposable? workerScope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", nameof(TcpServerWorker) + ".Reader"),
            ("UpstreamWorker", _endPoint.ToString())));

        byte[] lenBuf = new byte[2];
        TcpWorkerExchangeResult? terminalFailure = null;
        bool peerInitiatedDrop = false;

        try
        {
            while (!deadCts.IsCancellationRequested)
            {
                // Read 2-byte length prefix non-throwingly and handle clean remote FIN/EOF distinctly from mid-frame errors.
                TcpFrameReadResult headerRead = await TcpStreamFraming.ReadExactOrCleanEofAsync(stream, lenBuf, deadCts.Token);
                if (headerRead.Status == TcpFrameReadStatus.CleanEof)
                {
                    long ageMs = GetCurrentSocketAgeMs();
                    Log_UpstreamEof(_endPoint);
                    // Clean remote closes (idle or <= 1 outstanding query) are permitted and never count as transport faults.
                    peerInitiatedDrop = false;
                    terminalFailure = TcpWorkerExchangeResult.Failed(
                        TcpWorkerExchangeStatus.ConnectionBroken,
                        $"Upstream {_endPoint} closed TCP connection cleanly (EOF).",
                        socketAgeMs: ageMs,
                        isCleanPeerClose: true);
                    break;
                }
                if (headerRead.Status == TcpFrameReadStatus.Canceled)
                {
                    terminalFailure = TcpWorkerExchangeResult.Failed(
                        TcpWorkerExchangeStatus.ConnectionBroken,
                        "TCP reader canceled.",
                        socketAgeMs: GetCurrentSocketAgeMs(),
                        isCleanPeerClose: true);
                    break;
                }
                if (headerRead.Status != TcpFrameReadStatus.Success)
                {
                    long ageMs = GetCurrentSocketAgeMs();
                    bool hasRealInFlight = CountActiveRealInFlight() > 0;
                    peerInitiatedDrop = !_closingLocally && !_serverRequestedClose && !_poolShutdownToken.IsCancellationRequested && hasRealInFlight;
                    terminalFailure = TcpWorkerExchangeResult.Failed(
                        TcpWorkerExchangeStatus.ConnectionBroken,
                        headerRead.ErrorMessage ?? $"TCP header read from {_endPoint} failed.",
                        headerRead.SocketErrorCode,
                        socketAgeMs: ageMs,
                        isCleanPeerClose: !hasRealInFlight);
                    break;
                }

                ushort msgLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
                if (msgLen < 12)
                {
                    Log_UpstreamInvalidFrameLength(_endPoint, msgLen);
                    terminalFailure = TcpWorkerExchangeResult.Failed(
                        TcpWorkerExchangeStatus.ProtocolError,
                        $"Invalid DNS TCP response length {msgLen} from {_endPoint}.",
                        socketAgeMs: GetCurrentSocketAgeMs());
                    break;
                }

                byte[] payload = new byte[msgLen];
                TcpFrameReadResult bodyRead = await TcpStreamFraming.ReadExactAsync(stream, payload, deadCts.Token);
                if (bodyRead.Status == TcpFrameReadStatus.Canceled)
                {
                    terminalFailure = TcpWorkerExchangeResult.Failed(
                        TcpWorkerExchangeStatus.ConnectionBroken,
                        "TCP reader canceled.",
                        socketAgeMs: GetCurrentSocketAgeMs(),
                        isCleanPeerClose: true);
                    break;
                }
                if (bodyRead.Status != TcpFrameReadStatus.Success)
                {
                    long ageMs = GetCurrentSocketAgeMs();
                    bool hasRealInFlight = CountActiveRealInFlight() > 0;
                    peerInitiatedDrop = !_closingLocally && !_serverRequestedClose && !_poolShutdownToken.IsCancellationRequested && hasRealInFlight;
                    string reason = bodyRead.ErrorMessage ?? $"TCP payload read from {_endPoint} failed.";
                    if (!hasRealInFlight)
                    {
                        Log_IdleSocketResetByPeer(_endPoint, reason);
                    }
                    else
                    {
                        Log_ReaderLoopFailedWhileInFlight(_endPoint, _inFlight.Count, bodyRead.Status.ToString(), reason);
                    }

                    terminalFailure = TcpWorkerExchangeResult.Failed(
                        TcpWorkerExchangeStatus.ConnectionBroken,
                        reason,
                        bodyRead.SocketErrorCode,
                        socketAgeMs: ageMs,
                        isCleanPeerClose: !hasRealInFlight);
                    break;
                }

                // Reset consecutive timeout strike counter upon any complete valid response frame.
                Volatile.Write(ref _consecutiveTimeouts, 0);

                ushort respId = BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(0, 2));
                ushort flags = BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(2, 2));
                bool isResponse = (flags & 0x8000) != 0;

                if (!isResponse)
                {
                    byte opcode = (byte)((flags >> 11) & 0x0F);
                    Log_IgnoredServerRequest(opcode, $"0x{respId:X4}", _endPoint);
                    continue;
                }

                // Match TxId cleanly to an in-flight query or internal keep-alive probe and restore its log scope.
                if (_inFlight.TryRemove(respId, out TcpQueryWorkItem? item))
                {
                    using IDisposable? itemScope = item.IsInternalProbe
                        ? _logger.BeginScope(new DnsLogScope(
                            ("ScopeType", "Internal"),
                            ("InternalScope", "TcpKeepAliveProbe"),
                            ("ProbeTxId", $"0x{respId:X4}")))
                        : (item.RequestScope is not null ? _logger.BeginScope(item.RequestScope) : null);

                    if (!item.IsInternalProbe)
                    {
                        Interlocked.Increment(ref _queriesCompleted);
                    }

#if DEBUG
                    if (_logger.IsEnabled(LogLevel.Trace))
                    {
                        Log_ReceivedFrameTrace(_endPoint, $"0x{respId:X4}", payload.Length, Convert.ToHexString(payload));
                    }
#endif
                    item.Completion.TrySetResult(TcpWorkerExchangeResult.Succeeded(
                        payload,
                        item.WasReusedConnection,
                        GetCurrentSocketAgeMs()));
                }
                else
                {
                    Log_DroppedUnsolicitedFrame($"0x{respId:X4}", payload.Length, _endPoint);
                }
            }
        }
        finally
        {
            if (peerInitiatedDrop &&
                terminalFailure is { IsCleanPeerClose: false } failInfo &&
                CountActiveRealInFlight() > 0)
            {
                _healthManager.RecordTcpTransportFault(
                    _endPoint,
                    failInfo.Status,
                    failInfo.SocketErrorCode,
                    failInfo.SocketAgeMs);
            }

            try { deadCts.Cancel(); } catch (ObjectDisposedException) { }
            FailAllInFlight(terminalFailure ?? TcpWorkerExchangeResult.Failed(
                TcpWorkerExchangeStatus.ConnectionBroken,
                $"TCP reader for {_endPoint} exited.",
                socketAgeMs: GetCurrentSocketAgeMs(),
                isCleanPeerClose: true));
        }
    }

    private bool TryAllocateTxId(TcpQueryWorkItem item, out ushort txId)
    {
        for (int attempt = 0; attempt < 256; attempt++)
        {
            ushort id = (ushort)RandomNumberGenerator.GetInt32(1, ushort.MaxValue + 1);
            if (_inFlight.TryAdd(id, item))
            {
                txId = id;
                return true;
            }
        }

        txId = 0;
        return false;
    }


    private static async Task CleanupSocketAsync(
        ITcpConnection? connection,
        CancellationTokenSource? readerCts,
        Task? readerTask)
    {
        try { readerCts?.Cancel(); } catch (ObjectDisposedException) { }
        try { connection?.CloseImmediate(); } catch (Exception ex) when (ex is ObjectDisposedException or SocketException or IOException) { }
        try { connection?.Dispose(); } catch (Exception ex) when (ex is ObjectDisposedException or SocketException or IOException) { }
        if (readerTask is not null)
        {
            try { await readerTask; } catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or IOException or SocketException) { }
        }
        try { readerCts?.Dispose(); } catch (ObjectDisposedException) { }
    }

    private readonly record struct TcpSocketOpenResult(
        bool IsSuccess,
        ITcpConnection? Connection,
        Stream? Stream,
        TcpWorkerExchangeStatus FailureStatus,
        SocketError? SocketErrorCode,
        string? ErrorMessage);
}
