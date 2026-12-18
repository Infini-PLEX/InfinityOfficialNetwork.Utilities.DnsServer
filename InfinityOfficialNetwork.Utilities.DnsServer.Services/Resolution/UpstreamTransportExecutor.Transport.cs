#nullable enable

using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Networking;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

internal sealed partial class UpstreamTransportExecutor
{
    private async Task<EndpointAttemptOutcome> QueryOneEndpointAsync(
        IPEndPoint ep,
        string zoneCutLabel,
        DnsQuerySpec wireSpec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        TimeSpan perExchangeTimeout,
        UpstreamRequestPriority priority,
        bool allowTcpFallbackForRejected,
        bool forceDirectTcp,
        bool allowTcpOnUdpFailure,
        Func<DnsQueryResult, IPEndPoint, bool, (bool Valid, string? Error)> validateResponse,
        Action onSent,
        CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return EndpointAttemptOutcome.Canceled(ep);
        }

        Log_QueryingEndpoint(
            ep,
            zoneCutLabel,
            wireSpec.DomainName,
            DnsTypes.FormatRecordType(wireSpec.QType),
            recursionDesired,
            useEdns,
            dnssecOk,
            checkingDisabled);

        onSent();
        long startTicks = Environment.TickCount64;

        UpstreamExchangeResult exchange = await QuerySingleEndpointTransportAsync(
            ep,
            wireSpec,
            recursionDesired,
            useEdns,
            dnssecOk,
            checkingDisabled,
            perExchangeTimeout,
            priority,
            allowTcpFallbackForRejected,
            forceDirectTcp,
            allowTcpOnUdpFailure,
            cancellationToken);

        double rttMs = Math.Max(1.0, Environment.TickCount64 - startTicks);

        if (!exchange.IsSuccess)
        {
            if (exchange.Status == TcpWorkerExchangeStatus.Canceled || cancellationToken.IsCancellationRequested)
            {
                return EndpointAttemptOutcome.Canceled(ep);
            }

            string failReason = exchange.ErrorMessage ?? exchange.Status.ToString();
            bool isTransportOverload = exchange.Status != TcpWorkerExchangeStatus.ProtocolError;
            _healthManager.RecordEndpointFailure(ep, failReason, priority, isOverload: isTransportOverload);
            bool udpFailed = _options.Upstream.EnableUdp && !forceDirectTcp &&
                             exchange.Status is TcpWorkerExchangeStatus.TimedOut or TcpWorkerExchangeStatus.ConnectFailed or TcpWorkerExchangeStatus.ConnectRefused or TcpWorkerExchangeStatus.ConnectionBroken;
            return EndpointAttemptOutcome.Failed(ep, rttMs, failReason, sawEdnsRejection: false, isTerminalRefusal: false, sawUdpTimeoutOrFailure: udpFailed);
        }

        DnsQueryResult queryResult = exchange.Result!;
        (bool strictValid, string? validationErr) = validateResponse(queryResult, ep, false);
        if (strictValid)
        {
            return EndpointAttemptOutcome.StrictSuccess(ep, queryResult.Message, rttMs);
        }

        (bool softValid, _) = validateResponse(queryResult, ep, true);
        if (softValid)
        {
            return EndpointAttemptOutcome.SoftSuccess(ep, queryResult.Message, rttMs, validationErr);
        }

        uint rcode = queryResult.Message.EffectiveResponseCode;
        bool sawEdnsReject = useEdns && rcode is 1 or 4 or 16;
        bool isTerminalRefusal = rcode is 4 or 5;
        bool isOverloadRejection = rcode is 2 or 5;
        string rejectReason = validationErr ?? "Rejected invalid upstream DNS response";
        _healthManager.RecordEndpointFailure(ep, rejectReason, priority, isOverload: isOverloadRejection);
        Log_UpstreamResponseRejected(ep, zoneCutLabel, wireSpec.DomainName, rejectReason);
        return EndpointAttemptOutcome.Failed(ep, rttMs, rejectReason, sawEdnsReject, isTerminalRefusal, sawUdpTimeoutOrFailure: false);
    }

    private async Task<UpstreamExchangeResult> QuerySingleEndpointTransportAsync(
        IPEndPoint ep,
        DnsQuerySpec wireSpec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        TimeSpan perExchangeTimeout,
        UpstreamRequestPriority priority,
        bool allowTcpFallbackForRejected,
        bool forceDirectTcp,
        bool allowTcpOnUdpFailure,
        CancellationToken cancellationToken)
    {
        long nowTicks = Environment.TickCount64;
        bool tcpDisabled = _healthManager.IsTcpDisabled(ep, nowTicks);

        // Use TCP directly only when UDP is disabled or a live retry explicitly escalated to direct TCP (with usable TCP endpoint).
        if (!_options.Upstream.EnableUdp || (forceDirectTcp && !tcpDisabled))
        {
            if (tcpDisabled)
            {
                return UpstreamExchangeResult.Failed(
                    TcpWorkerExchangeStatus.ConnectFailed,
                    $"TCP transport is disabled for {ep} due to persistent connection establishment failures.");
            }

            return await _pool.QueryEndPointAsync(
                ep,
                wireSpec,
                recursionDesired,
                useEdns,
                dnssecOk,
                perExchangeTimeout,
                cancellationToken,
                checkingDisabled,
                priority);
        }

        // Strict UDP-first: complete the UDP exchange cleanly without speculative parallel TCP timer opens.
        UpstreamExchangeResult udpResult = await QueryEndpointUdpAsync(
            ep,
            wireSpec,
            recursionDesired,
            useEdns,
            dnssecOk,
            checkingDisabled,
            perExchangeTimeout,
            priority,
            cancellationToken);

        if (udpResult.IsSuccess && !udpResult.Result!.Message.Header.Truncated)
        {
            return udpResult;
        }

        if (udpResult.Status == TcpWorkerExchangeStatus.Canceled || cancellationToken.IsCancellationRequested)
        {
            return udpResult;
        }

        bool truncated = udpResult.IsSuccess && udpResult.Result!.Message.Header.Truncated;
        if (!truncated && !allowTcpOnUdpFailure)
        {
            return udpResult;
        }

        nowTicks = Environment.TickCount64;
        string reason = truncated
            ? "TC=1 truncated datagram"
            : (udpResult.ErrorMessage ?? udpResult.Status.ToString());

        if (_healthManager.IsTcpDisabled(ep, nowTicks) ||
            (!truncated &&
             !allowTcpFallbackForRejected &&
             _healthManager.IsTcpRejected(ep, nowTicks)))
        {
            Log_SkippingTcpFallbackForRejectedPeer(ep, wireSpec.DomainName, reason);
            return udpResult;
        }

        Log_UpstreamUdpFallbackTcp(ep, wireSpec.DomainName, reason);
        return await _pool.QueryEndPointAsync(
            ep,
            wireSpec,
            recursionDesired,
            useEdns,
            dnssecOk,
            perExchangeTimeout,
            cancellationToken,
            checkingDisabled,
            priority);
    }

    private async Task<UpstreamExchangeResult> QueryEndpointUdpAsync(
        IPEndPoint ep,
        DnsQuerySpec wireSpec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        TimeSpan perExchangeTimeout,
        UpstreamRequestPriority priority,
        CancellationToken cancellationToken)
    {
        bool attemptEdns = useEdns;
        long clampedTimeoutMs = Math.Max(1L, UpstreamServerHealthManager.ToClampedMilliseconds(perExchangeTimeout));
        long deadlineTicks = 0;
        ushort udpPayloadSize = (ushort)Math.Clamp(_options.Listener.MaxUdpResponseSize, 512, 4096);

        for (int ednsAttempt = 0; ednsAttempt < 2; ednsAttempt++)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return UpstreamExchangeResult.Failed(TcpWorkerExchangeStatus.Canceled, "UDP query canceled.");
            }

            // Acquire a fresh request-level upstream permit before each UDP packet transmission (including EDNS fallback).
            using UpstreamServerHealthManager.UpstreamRequestPermit? permit = await _healthManager.AcquireUpstreamRequestPermitAsync(
                ep,
                priority,
                cancellationToken);
            if (permit is null || cancellationToken.IsCancellationRequested)
            {
                return UpstreamExchangeResult.Failed(
                    TcpWorkerExchangeStatus.Canceled,
                    $"UDP query to {ep} canceled while waiting for upstream request permit.");
            }

            long attemptNowTicks = Environment.TickCount64;
            if (deadlineTicks == 0)
            {
                deadlineTicks = UpstreamServerHealthManager.AddTickDurationClamped(attemptNowTicks, clampedTimeoutMs);
            }

            long remainingMs = deadlineTicks - attemptNowTicks;
            if (remainingMs <= 0)
            {
                return UpstreamExchangeResult.Failed(
                    TcpWorkerExchangeStatus.TimedOut,
                    $"Upstream UDP query to {ep} timed out after {perExchangeTimeout.TotalSeconds:0.#}s.");
            }

            ushort txId = (ushort)RandomNumberGenerator.GetInt32(1, ushort.MaxValue + 1);
            WireParseResult<byte[]> wireQuery = DnsWireProtocol.TryBuildUdpDnsQuery(
                txId,
                wireSpec,
                recursionDesired,
                attemptEdns,
                dnssecOk,
                checkingDisabled,
                udpPayloadSize);

            if (!wireQuery.IsSuccess)
            {
                return UpstreamExchangeResult.Failed(
                    TcpWorkerExchangeStatus.ProtocolError,
                    wireQuery.ErrorMessage ?? "Invalid QNAME for upstream UDP query.");
            }

            using IUdpClientSocket udpClient = _transportFactory.CreateUdpClient(ep.AddressFamily);
            TimeSpan remainingTimeout = TimeSpan.FromMilliseconds(Math.Max(1L, remainingMs));

            SocketIoResult connResult = await udpClient.ConnectAsync(ep, remainingTimeout, cancellationToken);
            if (connResult.Error != SocketError.Success || connResult.AbortReason != 0)
            {
                return MapUdpSocketFailure(ep, perExchangeTimeout, connResult.Error, connResult.AbortReason, cancellationToken);
            }

            remainingMs = deadlineTicks - Environment.TickCount64;
            if (remainingMs <= 0)
            {
                return UpstreamExchangeResult.Failed(
                    TcpWorkerExchangeStatus.TimedOut,
                    $"Upstream UDP query to {ep} timed out after {perExchangeTimeout.TotalSeconds:0.#}s.");
            }

            SocketIoResult sendResult = await udpClient.SendAsync(
                wireQuery.Value!,
                TimeSpan.FromMilliseconds(remainingMs),
                cancellationToken);
            if (sendResult.Error != SocketError.Success || sendResult.AbortReason != 0)
            {
                return MapUdpSocketFailure(ep, perExchangeTimeout, sendResult.Error, sendResult.AbortReason, cancellationToken);
            }

            byte[] recvBuffer = ArrayPool<byte>.Shared.Rent(4096);
            try
            {
                while (true)
                {
                    remainingMs = deadlineTicks - Environment.TickCount64;
                    if (remainingMs <= 0)
                    {
                        return UpstreamExchangeResult.Failed(
                            TcpWorkerExchangeStatus.TimedOut,
                            $"Upstream UDP query to {ep} timed out after {perExchangeTimeout.TotalSeconds:0.#}s.");
                    }

                    SocketIoResult recvResult = await udpClient.ReceiveAsync(
                        recvBuffer.AsMemory(0, 4096),
                        TimeSpan.FromMilliseconds(remainingMs),
                        cancellationToken);

                    if (recvResult.Error != SocketError.Success || recvResult.AbortReason != 0)
                    {
                        return MapUdpSocketFailure(ep, perExchangeTimeout, recvResult.Error, recvResult.AbortReason, cancellationToken);
                    }

                    int received = recvResult.BytesTransferred;
                    if (received < 12)
                    {
                        return UpstreamExchangeResult.Failed(
                            TcpWorkerExchangeStatus.ProtocolError,
                            $"UDP DNS response from {ep} too short ({received} bytes).");
                    }

                    ushort respId = BinaryPrimitives.ReadUInt16BigEndian(recvBuffer.AsSpan(0, 2));
                    if (respId != txId)
                    {
                        continue;
                    }

                    WireParseResult<DnsMessage> parsedResult = DnsWireProtocol.TryParseDnsResponse(
                        recvBuffer.AsSpan(0, received),
                        txId,
                        wireSpec,
                        _logger);

                    if (!parsedResult.IsSuccess)
                    {
                        return UpstreamExchangeResult.Failed(
                            TcpWorkerExchangeStatus.ProtocolError,
                            parsedResult.ErrorMessage ?? $"Malformed UDP DNS response from {ep}.");
                    }

                    DnsMessage parsed = parsedResult.Value!;
                    uint effectiveRcode = parsed.EffectiveResponseCode;
                    if (attemptEdns &&
                        ((parsed.EdnsInfo is null && effectiveRcode is 1 or 4) || effectiveRcode == 16))
                    {
                        attemptEdns = false;
                        break;
                    }

                    return UpstreamExchangeResult.Succeeded(
                        new DnsQueryResult(ep, ReusedConnection: false, received, TimeSpan.Zero, parsed));
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(recvBuffer);
            }
        }

        return UpstreamExchangeResult.Failed(
            TcpWorkerExchangeStatus.ProtocolError,
            $"Upstream UDP query to {ep} failed after EDNS fallback.");
    }

    private static UpstreamExchangeResult MapUdpSocketFailure(
        IPEndPoint ep,
        TimeSpan perExchangeTimeout,
        SocketError socketError,
        int abortReason,
        CancellationToken cancellationToken)
    {
        if (abortReason == 1 || cancellationToken.IsCancellationRequested)
        {
            return UpstreamExchangeResult.Failed(TcpWorkerExchangeStatus.Canceled, "Upstream UDP query canceled.");
        }

        if (abortReason == 2 || socketError == SocketError.TimedOut)
        {
            return UpstreamExchangeResult.Failed(
                TcpWorkerExchangeStatus.TimedOut,
                $"Upstream UDP query to {ep} timed out after {perExchangeTimeout.TotalSeconds:0.#}s.",
                SocketError.TimedOut);
        }

        TcpWorkerExchangeStatus status = socketError switch
        {
            SocketError.ConnectionRefused => TcpWorkerExchangeStatus.ConnectRefused,
            SocketError.TimedOut => TcpWorkerExchangeStatus.TimedOut,
            SocketError.ConnectionReset or SocketError.Shutdown or SocketError.ConnectionAborted => TcpWorkerExchangeStatus.ConnectionBroken,
            _ => TcpWorkerExchangeStatus.ConnectFailed
        };

        return UpstreamExchangeResult.Failed(
            status,
            $"Upstream UDP exchange with {ep} failed ({socketError}).",
            socketError);
    }

    private static void ObserveAndDisposeCts(Task task, CancellationTokenSource cts)
    {
        _ = task.ContinueWith(
            static (t, state) =>
            {
                _ = t.Exception;
                ((CancellationTokenSource)state!).Dispose();
            },
            cts,
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }
}
