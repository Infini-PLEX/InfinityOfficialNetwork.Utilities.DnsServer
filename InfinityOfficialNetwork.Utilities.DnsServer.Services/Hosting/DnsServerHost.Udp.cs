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
    /// Continuously reads incoming UDP DNS datagrams under an <c>Internal</c> scope and dispatches each valid packet
    /// onto an isolated request task without leaking the loop scope.
    /// </summary>
    /// <param name="cancellationToken">Server shutdown cancellation token.</param>
    /// <returns>A task representing the UDP accept loop lifetime.</returns>
    private async Task RunUdpAcceptLoopAsync(CancellationToken cancellationToken)
    {
        using IDisposable? loopScope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", nameof(RunUdpAcceptLoopAsync)),
            ("Transport", "UDP")));

        IUdpListenerSocket udpListener = _udpListener!;
        byte[] recvBuffer = ArrayPool<byte>.Shared.Rent(65535);

        Log_UdpAcceptLoopActive(udpListener.LocalEndPoint);

        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                try
                {
                    Networking.UdpReceiveResult result = await udpListener.ReceiveFromAsync(recvBuffer.AsMemory(0, 65535), cancellationToken);
                    if (result.Error == SocketError.OperationAborted || cancellationToken.IsCancellationRequested)
                    {
                        break;
                    }

                    if (result.Error != SocketError.Success)
                    {
                        if (_runtimeControl.EnableRequestLogging)
                        {
                            Log_UdpReceiveError(new SocketException((int)result.Error), result.Error, result.Error.ToString());
                        }
                        if (!await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(50), cancellationToken))
                        {
                            break;
                        }
                        continue;
                    }

                    if (result.BytesReceived <= 0 || result.RemoteEndPoint is not IPEndPoint clientEndPoint)
                    {
                        continue;
                    }

                    long reqId = Interlocked.Increment(ref _nextRequestSeq);
                    if (!IsValidClientSourceEndPoint(clientEndPoint))
                    {
                        if (_runtimeControl.EnableRequestLogging)
                        {
                            Log_DroppedInvalidUdpSource(reqId, result.BytesReceived, clientEndPoint);
                        }
                        continue;
                    }

                    // Suppress ExecutionContext flow so child UDP request handler does not inherit the accept loop's Internal scope.
                    byte[] packetCopy = recvBuffer.AsSpan(0, result.BytesReceived).ToArray();
                    using (ExecutionContext.SuppressFlow())
                    {
                        TrackBackgroundTask(Task.Run(
                            () => HandleUdpQuerySafeAsync(udpListener, packetCopy, clientEndPoint, reqId, cancellationToken),
                            CancellationToken.None));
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
                        Log_UdpReceiveError(ex, ex.SocketErrorCode, ex.Message);
                    }
                    if (!await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(50), cancellationToken))
                    {
                        break;
                    }
                }
                catch (Exception ex)
                {
                    Log_UdpAcceptLoopUnexpectedError(ex, ex.Message);
                    if (!await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(50), cancellationToken))
                    {
                        break;
                    }
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(recvBuffer);
        }

        Log_UdpAcceptLoopExited();
    }


    /// <summary>
    /// Processes a single incoming UDP DNS query under an isolated <c>Request</c> scope, applying concurrency gating,
    /// resolution, and UDP response transmission.
    /// </summary>
    /// <param name="udpSocket">Bound server UDP socket used to send the reply.</param>
    /// <param name="requestPacket">Copy of the received client UDP DNS datagram bytes.</param>
    /// <param name="clientEndPoint">Remote client IP and UDP port.</param>
    /// <param name="reqId">Monotonic request sequence identifier.</param>
    /// <param name="serverToken">Server shutdown cancellation token.</param>
    /// <returns>A task representing completion of the UDP request handler.</returns>
    private async Task HandleUdpQuerySafeAsync(
        IUdpListenerSocket udpSocket,
        byte[] requestPacket,
        IPEndPoint clientEndPoint,
        long reqId,
        CancellationToken serverToken)
    {
        bool acquiredGate = false;

        using IDisposable scope = DnsRequestContextAccessor.Push(
            _logger,
            ("ScopeType", "Request"),
            ("RequestId", reqId),
            ("Transport", "UDP"),
            ("ClientEndPoint", clientEndPoint.ToString()));

        try
        {
#if DEBUG
            if (_logger.IsEnabled(LogLevel.Trace))
            {
                Log_UdpDatagramReceivedTrace(clientEndPoint, requestPacket.Length);
            }
#endif

            // Enforce bounded concurrent query handlers; respond SERVFAIL when saturated.
            if (!await _clientConcurrencyLimit.WaitAsync(TimeSpan.FromSeconds(1), serverToken))
            {
                Log_UdpConcurrencySaturated(_options.Listener.MaxConcurrentClientHandlers, requestPacket.Length, clientEndPoint);

                if (requestPacket.Length >= 12 && (requestPacket[2] & 0x80) == 0)
                {
                    byte[] busyResp = DnsWireProtocol.BuildSimpleErrorResponse(requestPacket, rcode: 2);
                    await udpSocket.SendToAsync(busyResp, clientEndPoint, serverToken);
                }
                return;
            }
            acquiredGate = true;

            byte[] responseBytes = await ProcessQueryPacketAsync(
                requestPacket,
                isTcp: false,
                clientEndPoint,
                serverToken);

            if (responseBytes.Length > 0)
            {
#if DEBUG
                if (_logger.IsEnabled(LogLevel.Trace))
                {
                    Log_SendingUdpResponseTrace(responseBytes.Length, clientEndPoint, Convert.ToHexString(responseBytes));
                }
#endif
                await udpSocket.SendToAsync(responseBytes, clientEndPoint, serverToken);
            }
        }
        catch (OperationCanceledException) when (serverToken.IsCancellationRequested)
        {
            Log_UdpHandlerCanceled();
        }
        catch (SocketException ex)
        {
            Log_UdpSendSocketError(clientEndPoint, ex.SocketErrorCode, ex.Message);
        }
        catch (Exception ex)
        {
            Log_UdpHandlerUnexpectedError(ex, clientEndPoint, ex.Message);
        }
        finally
        {
            if (acquiredGate)
            {
                try { _clientConcurrencyLimit.Release(); } catch (ObjectDisposedException) { }
            }
        }
    }
}
