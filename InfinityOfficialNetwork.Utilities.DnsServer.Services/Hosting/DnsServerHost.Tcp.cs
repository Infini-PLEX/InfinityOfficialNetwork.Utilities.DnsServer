#nullable enable

using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Networking;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Hosting;

internal sealed partial class DnsServerHost
{
    /// <summary>
    /// Continuously accepts incoming client TCP DNS connections under an <c>Internal</c> scope, enforces source IP
    /// and global TCP connection limits, and spawns per-connection handlers with clean execution contexts.
    /// </summary>
    /// <param name="cancellationToken">Server shutdown cancellation token.</param>
    /// <returns>A task representing the TCP accept loop lifetime.</returns>
    private async Task RunTcpAcceptLoopAsync(CancellationToken cancellationToken)
    {
        using IDisposable? loopScope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", nameof(RunTcpAcceptLoopAsync)),
            ("Transport", "TCP")));

        ITcpListenerSocket listener = _tcpListener!;
        Log_TcpAcceptLoopActive(listener.LocalEndPoint ?? new IPEndPoint(_bindIp, _options.Listener.TcpPort));

        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                ITcpConnection client = await listener.AcceptConnectionAsync(cancellationToken);
                bool acquiredConnPermit = false;
                try
                {
                    EndPoint? remoteEp = client.RemoteEndPoint;

                    if (remoteEp is IPEndPoint ipEp && !IsValidClientSourceEndPoint(ipEp))
                    {
                        if (_runtimeControl.EnableRequestLogging)
                        {
                            Log_RejectedInvalidTcpSource(ipEp);
                        }
                        client.Dispose();
                        continue;
                    }

                    if (!_tcpConnectionLimit.Wait(0))
                    {
                        if (_runtimeControl.EnableRequestLogging)
                        {
                            Log_TcpConnectionLimitReached(
                                _options.Listener.MaxConcurrentTcpConnections,
                                remoteEp?.ToString() ?? "unknown");
                        }
                        client.Dispose();
                        continue;
                    }
                    acquiredConnPermit = true;

                    long connId = Interlocked.Increment(ref _nextTcpConnSeq);

                    // Suppress ExecutionContext flow so child TCP connection handler does not inherit the accept loop's Internal scope.
                    using (ExecutionContext.SuppressFlow())
                    {
                        TrackBackgroundTask(Task.Run(
                            () => HandleTcpClientSafeAsync(client, connId, cancellationToken),
                            CancellationToken.None));
                    }
                }
                catch (Exception ex) when (ex is ObjectDisposedException or SocketException)
                {
                    if (acquiredConnPermit)
                    {
                        _tcpConnectionLimit.Release();
                    }
                    try { client.Dispose(); } catch (Exception disposeEx) when (disposeEx is ObjectDisposedException or SocketException or IOException) { }
                    if (_runtimeControl.EnableRequestLogging && ex is SocketException sockEx)
                    {
                        Log_TcpAcceptError(sockEx, sockEx.SocketErrorCode, sockEx.Message);
                    }
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException) when (cancellationToken.IsCancellationRequested || Volatile.Read(ref _disposeState) != 0)
            {
                break;
            }
            catch (SocketException ex)
            {
                if (_runtimeControl.EnableRequestLogging)
                {
                    Log_TcpAcceptError(ex, ex.SocketErrorCode, ex.Message);
                }
                if (!await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(50), cancellationToken))
                {
                    break;
                }
            }
            catch (Exception ex)
            {
                Log_TcpAcceptLoopUnexpectedError(ex, ex.Message);
                if (!await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(50), cancellationToken))
                {
                    break;
                }
            }
        }

        Log_TcpAcceptLoopExited();
    }


    /// <summary>
    /// Manages a single accepted client TCP DNS connection across pipelined RFC 1035/7766 frames using reference-counted
    /// synchronization primitives so <see cref="SemaphoreSlim"/>, <see cref="NetworkStream"/>, and <see cref="TcpClient"/>
    /// are only disposed once all in-flight frame tasks release them.
    /// </summary>
    /// <param name="client">Accepted client TCP socket connection.</param>
    /// <param name="connId">Monotonic TCP connection identifier.</param>
    /// <param name="serverToken">Server shutdown cancellation token.</param>
    /// <returns>A task representing the entire client TCP session lifetime.</returns>
    private async Task HandleTcpClientSafeAsync(ITcpConnection client, long connId, CancellationToken serverToken)
    {
        EndPoint? remoteEp = null;
        int queriesOnConnection = 0;

        // Track active participants (1 = this reader loop, +1 per spawned frame handler).
        // Resources are disposed strictly when activeParticipants drops to 0 to eliminate ObjectDisposedException on timeout/shutdown.
        int activeParticipants = 1;
        var allReleasedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Stream? stream = null;
        SemaphoreSlim? writeLock = null;
        SemaphoreSlim? perConnPipelineLimit = null;

        void ReleaseParticipantAndMaybeDispose()
        {
            if (Interlocked.Decrement(ref activeParticipants) == 0)
            {
                try { writeLock?.Dispose(); } catch (ObjectDisposedException) { }
                try { perConnPipelineLimit?.Dispose(); } catch (ObjectDisposedException) { }
                try { stream?.Dispose(); } catch (Exception ex) when (ex is ObjectDisposedException or IOException or SocketException) { }
                try { client.Dispose(); } catch (Exception ex) when (ex is ObjectDisposedException or SocketException or IOException) { }
                allReleasedTcs.TrySetResult();
            }
        }

        try
        {
            remoteEp = client.RemoteEndPoint;
            string remoteEpText = remoteEp?.ToString() ?? "unknown";

            using IDisposable? connScope = _logger.BeginScope(new DnsLogScope(
                ("ScopeType", "Request"),
                ("ConnectionId", connId),
                ("Transport", "TCP"),
                ("ClientEndPoint", remoteEpText)));

            Log_AcceptedTcpClient(connId, remoteEp);

            stream = client.Stream;
            writeLock = new SemaphoreSlim(1, 1);
            perConnPipelineLimit = new SemaphoreSlim(_options.Listener.MaxInFlightQueriesPerTcpConnection, _options.Listener.MaxInFlightQueriesPerTcpConnection);

            var inFlightClientTasks = new ConcurrentDictionary<long, Task>();
            byte[] lengthBuf = new byte[2];

            // Read 2-byte length-prefixed DNS frames until idle timeout, clean FIN, malformed length, or server shutdown.
            while (!serverToken.IsCancellationRequested)
            {
                using var idleCts = CancellationTokenSource.CreateLinkedTokenSource(serverToken);
                idleCts.CancelAfter(TimeSpan.FromSeconds(_options.Listener.ClientTcpIdleTimeoutSeconds));

                TcpFrameReadResult headerRead = await TcpStreamFraming.ReadExactOrCleanEofAsync(stream, lengthBuf, idleCts.Token);
                if (headerRead.Status == TcpFrameReadStatus.Canceled)
                {
                    if (!serverToken.IsCancellationRequested)
                    {
                        Log_ClosingIdleTcpClient(_options.Listener.ClientTcpIdleTimeoutSeconds, queriesOnConnection);
                    }
                    break;
                }

                if (headerRead.Status == TcpFrameReadStatus.CleanEof)
                {
                    Log_ClientSentCleanFin(queriesOnConnection);
                    break;
                }

                if (headerRead.Status != TcpFrameReadStatus.Success)
                {
                    Log_TcpClientStreamClosed(connId, remoteEp, headerRead.ErrorMessage ?? headerRead.Status.ToString());
                    break;
                }

                long reqId = Interlocked.Increment(ref _nextRequestSeq);
                ushort frameLength = BinaryPrimitives.ReadUInt16BigEndian(lengthBuf);

                if (frameLength < 12)
                {
                    using IDisposable badFrameScope = DnsRequestContextAccessor.PushWithLoggerDelta(
                        _logger,
                        [("RequestId", reqId)],
                        ("ScopeType", "Request"),
                        ("ConnectionId", connId),
                        ("Transport", "TCP"),
                        ("ClientEndPoint", remoteEpText));

                    Log_ClientInvalidTcpFrameLength(frameLength);
                    break;
                }

                // Read frame payload under a 10-second slowloris protection timeout.
                byte[] queryBuffer = new byte[frameLength];
                using var frameReadCts = CancellationTokenSource.CreateLinkedTokenSource(serverToken);
                frameReadCts.CancelAfter(TimeSpan.FromSeconds(10));

                TcpFrameReadResult payloadRead = await TcpStreamFraming.ReadExactAsync(stream, queryBuffer, frameReadCts.Token);
                if (payloadRead.Status == TcpFrameReadStatus.Canceled)
                {
                    if (!serverToken.IsCancellationRequested)
                    {
                        using IDisposable slowScope = DnsRequestContextAccessor.PushWithLoggerDelta(
                            _logger,
                            [("RequestId", reqId)],
                            ("ScopeType", "Request"),
                            ("ConnectionId", connId),
                            ("Transport", "TCP"),
                            ("ClientEndPoint", remoteEpText));

                        Log_TcpFramePayloadTimeout(frameLength);
                    }
                    break;
                }

                if (payloadRead.Status != TcpFrameReadStatus.Success)
                {
                    Log_TcpClientStreamClosed(connId, remoteEp, payloadRead.ErrorMessage ?? payloadRead.Status.ToString());
                    break;
                }

                queriesOnConnection++;

                // Enforce per-connection pipelined query limit before dispatching handler task.
                if (!await perConnPipelineLimit.WaitAsync(TimeSpan.FromSeconds(2), serverToken))
                {
                    using IDisposable pipeScope = DnsRequestContextAccessor.PushWithLoggerDelta(
                        _logger,
                        [("RequestId", reqId)],
                        ("ScopeType", "Request"),
                        ("ConnectionId", connId),
                        ("Transport", "TCP"),
                        ("ClientEndPoint", remoteEpText));

                    Log_TcpPipelineLimitExceeded(_options.Listener.MaxInFlightQueriesPerTcpConnection);
                    if ((queryBuffer[2] & 0x80) == 0)
                    {
                        byte[] busyResp = DnsWireProtocol.BuildSimpleErrorResponse(queryBuffer, rcode: 2);
                        await WriteTcpFramedResponseAsync(stream, writeLock, busyResp, serverToken);
                    }
                    break;
                }

                // Increment participant reference count before spawning frame handler and register task cleanly by reqId.
                Interlocked.Increment(ref activeParticipants);
                Task frameTask = HandleTcpFrameSafeAsync(
                    stream,
                    writeLock,
                    perConnPipelineLimit,
                    queryBuffer,
                    remoteEp,
                    connId,
                    reqId,
                    inFlightClientTasks,
                    ReleaseParticipantAndMaybeDispose,
                    serverToken);

                inFlightClientTasks[reqId] = frameTask;
                if (frameTask.IsCompleted)
                {
                    inFlightClientTasks.TryRemove(reqId, out _);
                }
            }

            // Wait up to 30s for in-flight pipelined queries on this connection when finishing normally.
            Task[] remaining = inFlightClientTasks.Values.ToArray();
            if (remaining.Length > 0)
            {
                Log_WaitingForPipelinedQueries(remaining.Length);
                Task allTasks = Task.WhenAll(remaining);
                Task delayTask = UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromSeconds(30), serverToken);
                Task winner = await Task.WhenAny(allTasks, delayTask);
                if (winner != allTasks || !allTasks.IsCompletedSuccessfully)
                {
                    if (winner == allTasks)
                    {
                        _ = allTasks.Exception;
                    }
                    Log_WaitingForPipelinedQueriesInterrupted();
                }
            }
        }
        catch (OperationCanceledException) when (serverToken.IsCancellationRequested)
        {
            Log_TcpClientHandlerStopped(connId);
        }
        catch (IOException ex)
        {
            Log_TcpClientStreamClosed(connId, remoteEp, ex.Message);
        }
        catch (Exception ex)
        {
            Log_TcpClientTerminatedWithError(connId, remoteEp, ex.GetType().Name, ex.Message);
        }
        finally
        {
            // Release reader loop's participant count; once remaining frame tasks finish (if any), shared primitives are disposed.
            ReleaseParticipantAndMaybeDispose();

            // Yield briefly so DisposeAsync/StopAsync draining knows whether the socket is already quiescent, while never blocking forever.
            if (!allReleasedTcs.Task.IsCompleted)
            {
                Task timeoutTask = Task.Delay(TimeSpan.FromSeconds(5));
                if (await Task.WhenAny(allReleasedTcs.Task, timeoutTask) != allReleasedTcs.Task)
                {
                    Log_TcpParticipantCleanupTimeout(connId);
                }
            }

            try { _tcpConnectionLimit.Release(); } catch (ObjectDisposedException) { }
            Log_TcpClientReleased(connId, remoteEp);
        }
    }

    /// <summary>
    /// Executes a single pipelined TCP DNS request frame inside a <c>Request</c> delta scope, writing the framed response
    /// and releasing both per-connection pipeline and reference-counted socket ownership on completion.
    /// </summary>
    /// <param name="stream">Client TCP <see cref="NetworkStream"/>.</param>
    /// <param name="writeLock">Semaphore serializing 2-byte length-prefixed frame writes on <paramref name="stream"/>.</param>
    /// <param name="perConnPipelineLimit">Semaphore bounding pipelined concurrent frames on this connection.</param>
    /// <param name="queryBuffer">Received DNS wire frame payload.</param>
    /// <param name="clientEp">Remote client endpoint.</param>
    /// <param name="connId">Enclosing TCP connection identifier.</param>
    /// <param name="reqId">Unique request identifier for this frame.</param>
    /// <param name="inFlightClientTasks">Parent connection dictionary tracking active frame tasks by request ID.</param>
    /// <param name="releaseParticipant">Callback decrementing connection reference count and disposing resources when zero.</param>
    /// <param name="serverToken">Server shutdown cancellation token.</param>
    /// <returns>A task representing completion of this framed TCP query.</returns>
    private async Task HandleTcpFrameSafeAsync(
        Stream stream,
        SemaphoreSlim writeLock,
        SemaphoreSlim perConnPipelineLimit,
        byte[] queryBuffer,
        EndPoint? clientEp,
        long connId,
        long reqId,
        ConcurrentDictionary<long, Task> inFlightClientTasks,
        Action releaseParticipant,
        CancellationToken serverToken)
    {
        bool acquiredGlobalGate = false;
        string clientEpText = clientEp?.ToString() ?? "unknown";

        try
        {
            // Add only RequestId to the ILogger delta scope (ConnectionId/Transport/ClientEndPoint are inherited from connScope),
            // while keeping full properties inside DnsRequestContextAccessor.CurrentScopeObject for downstream workers.
            using IDisposable scope = DnsRequestContextAccessor.PushWithLoggerDelta(
                _logger,
                [("RequestId", reqId)],
                ("ScopeType", "Request"),
                ("ConnectionId", connId),
                ("Transport", "TCP"),
                ("ClientEndPoint", clientEpText));

            try
            {
                // Enforce global concurrency cap across UDP and TCP handlers.
                if (!await _clientConcurrencyLimit.WaitAsync(TimeSpan.FromSeconds(1), serverToken))
                {
                    Log_GlobalConcurrencySaturated(_options.Listener.MaxConcurrentClientHandlers);

                    if (queryBuffer.Length >= 12 && (queryBuffer[2] & 0x80) == 0)
                    {
                        byte[] busyResp = DnsWireProtocol.BuildSimpleErrorResponse(queryBuffer, rcode: 2);
                        await WriteTcpFramedResponseAsync(stream, writeLock, busyResp, serverToken);
                    }
                    return;
                }
                acquiredGlobalGate = true;

                byte[] responseBytes = await ProcessQueryPacketAsync(
                    queryBuffer,
                    isTcp: true,
                    clientEp,
                    serverToken);

                if (responseBytes.Length > 0)
                {
#if DEBUG
                    if (_logger.IsEnabled(LogLevel.Trace))
                    {
                        Log_SendingTcpResponseTrace(responseBytes.Length, clientEp, Convert.ToHexString(responseBytes));
                    }
#endif
                    await WriteTcpFramedResponseAsync(stream, writeLock, responseBytes, serverToken);
                }
            }
            catch (OperationCanceledException) when (serverToken.IsCancellationRequested)
            {
                Log_TcpFrameCanceled();
            }
            catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
            {
                Log_TcpClientDisconnectedEarly(clientEp);
            }
            catch (Exception ex)
            {
                Log_TcpFrameUnexpectedError(ex, clientEp, ex.Message);
            }
        }
        finally
        {
            if (acquiredGlobalGate)
            {
                try { _clientConcurrencyLimit.Release(); } catch (ObjectDisposedException) { }
            }
            perConnPipelineLimit.Release();
            inFlightClientTasks.TryRemove(reqId, out _);
            releaseParticipant();
        }
    }

    /// <summary>
    /// Writes a 2-byte big-endian length-prefixed DNS response frame atomically to a client TCP stream.
    /// </summary>
    /// <param name="stream">Target client TCP network stream.</param>
    /// <param name="writeLock">Connection-level semaphore preventing interleaved frame writes.</param>
    /// <param name="responseBytes">Serialized DNS response wire packet.</param>
    /// <param name="cancellationToken">Cancellation token aborting blocked writes on shutdown.</param>
    /// <returns>A task representing completion of the framed write and flush.</returns>
    private async Task WriteTcpFramedResponseAsync(
        Stream stream,
        SemaphoreSlim writeLock,
        byte[] responseBytes,
        CancellationToken cancellationToken)
    {
        if (responseBytes.Length > ushort.MaxValue)
        {
            Log_TcpResponseTooLarge(responseBytes.Length);
            return;
        }

        int totalLen = 2 + responseBytes.Length;
        byte[] framed = ArrayPool<byte>.Shared.Rent(totalLen);
        try
        {
            BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)responseBytes.Length);
            responseBytes.CopyTo(framed.AsSpan(2));

            await writeLock.WaitAsync(cancellationToken);
            try
            {
                await stream.WriteAsync(framed.AsMemory(0, totalLen), cancellationToken);
                await stream.FlushAsync(cancellationToken);
            }
            finally
            {
                writeLock.Release();
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(framed);
        }
    }
}
