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
    /// Computes the effective local idle eviction timeout in milliseconds: allows connections with &lt;= 1 outstanding
    /// query to respect server timeouts and close cleanly, while maintaining active DSO connections when &gt; 1 real
    /// queries are simultaneously in flight.
    /// </summary>
    /// <param name="dsoState">Current DSO capability state for this endpoint.</param>
    /// <returns>Idle timeout threshold in milliseconds.</returns>
    private long GetEffectiveIdleTimeoutMs(DsoSupportState dsoState)
    {
        bool hasActiveMultiQueryKeepAlive =
            _options.Upstream.KeepAlive.EnableDsoProbe &&
            dsoState != DsoSupportState.Unsupported &&
            CountActiveRealInFlight() > 1;

        long serverIdle = Interlocked.Read(ref _serverIdleTimeoutMs);
        if (!hasActiveMultiQueryKeepAlive)
        {
            if (serverIdle > 0)
            {
                return Math.Min(_localIdleTimeoutMs, serverIdle);
            }

            // Avoid holding completely idle sockets longer than MinAdaptiveIdleTimeout when <= 1 query is active.
            long shortIdleCapMs = Math.Max(1000L, (long)_options.Upstream.KeepAlive.MinAdaptiveIdleTimeout.TotalMilliseconds);
            return Math.Min(_localIdleTimeoutMs, shortIdleCapMs);
        }

        return _localIdleTimeoutMs;
    }

    /// <summary>
    /// Enables RFC 8490 DSO KeepAlive probing strictly when enabled, not marked unsupported, and more than
    /// 1 real (non-probe) query is currently outstanding on this socket.
    /// </summary>
    /// <param name="dsoState">Current endpoint DSO state.</param>
    /// <returns>Selected <see cref="KeepAliveProbeMode"/> and interval in milliseconds.</returns>
    private (KeepAliveProbeMode Mode, long IntervalMs) GetKeepAliveProbeModeAndInterval(DsoSupportState dsoState)
    {
        if (!_options.Upstream.KeepAlive.EnableDsoProbe ||
            dsoState == DsoSupportState.Unsupported ||
            CountActiveRealInFlight() <= 1)
        {
            return (KeepAliveProbeMode.None, long.MaxValue);
        }

        long baseInterval = Interlocked.Read(ref _dsoKeepAliveIntervalMs);
        long serverIdle = Interlocked.Read(ref _serverIdleTimeoutMs);
        if (serverIdle > 0)
        {
            long serverSafeCadence = Math.Max(1000L, (serverIdle * 2L) / 3L);
            return (KeepAliveProbeMode.Rfc8490Dso, Math.Min(baseInterval, serverSafeCadence));
        }

        return (KeepAliveProbeMode.Rfc8490Dso, baseInterval);
    }


    /// <summary>
    /// Executes an RFC 8490 DSO KeepAlive probe over the cached TCP socket when multiple real queries are outstanding.
    /// </summary>
    private async Task<(DsoSupportState NextDsoState, bool SocketBroken)> SendKeepAliveProbeAsync(
        Stream stream,
        KeepAliveProbeMode mode,
        DsoSupportState dsoState,
        CancellationToken shutdownToken)
    {
        if (mode == KeepAliveProbeMode.Rfc8490Dso)
        {
            return await SendDsoKeepAliveProbeAsync(stream, dsoState, shutdownToken);
        }

        return (dsoState, false);
    }

    /// <summary>
    /// Sends an RFC 8490 DNS Stateful Operations (DSO, <c>Opcode=6</c>) KeepAlive TLV frame, persisting
    /// DSO-unsupported status into the pool cache if the remote rejects or drops DSO.
    /// </summary>
    private async Task<(DsoSupportState NextDsoState, bool SocketBroken)> SendDsoKeepAliveProbeAsync(
        Stream stream,
        DsoSupportState dsoState,
        CancellationToken shutdownToken)
    {
        if (dsoState == DsoSupportState.Unsupported)
        {
            return (DsoSupportState.Unsupported, false);
        }

        using IDisposable? probeScope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", "TcpKeepAliveProbe"),
            ("ProbeType", "RFC8490-DSO-KeepAlive")));

        ushort probeId = AllocateKeepAliveTxId();
        if (probeId == 0)
        {
            return (dsoState, false);
        }

        long probeTimeoutMs = Math.Clamp((long)_options.Upstream.QueryTimeout.TotalMilliseconds, 1000L, 4000L);
        var probeItem = new TcpQueryWorkItem(
            _ => Array.Empty<byte>(),
            TimeSpan.FromMilliseconds(probeTimeoutMs),
            Environment.TickCount64 + probeTimeoutMs,
            requestScope: null,
            new TaskCompletionSource<TcpWorkerExchangeResult>(TaskCreationOptions.RunContinuationsAsynchronously))
        {
            AssignedTxId = probeId,
            IsInternalProbe = true
        };

        if (!_inFlight.TryAdd(probeId, probeItem))
        {
            return (dsoState, false);
        }

        try
        {
            // Build 24-byte RFC 8490 DSO KeepAlive message (Opcode=6, TLV=0x0001 KeepAlive, length=8).
            byte[] dsoFrame = new byte[2 + 12 + 12];
            {
                Span<byte> s = dsoFrame.AsSpan();
                BinaryPrimitives.WriteUInt16BigEndian(s[0..2], 24);
                BinaryPrimitives.WriteUInt16BigEndian(s[2..4], probeId);
                BinaryPrimitives.WriteUInt16BigEndian(s[4..6], 0x3000); // Opcode=6 (DSO)
                BinaryPrimitives.WriteUInt16BigEndian(s[14..16], 0x0001); // TLV: KeepAlive
                BinaryPrimitives.WriteUInt16BigEndian(s[16..18], 8);
                BinaryPrimitives.WriteUInt32BigEndian(s[18..22], (uint)_localIdleTimeoutMs);
                BinaryPrimitives.WriteUInt32BigEndian(s[22..26], (uint)Interlocked.Read(ref _dsoKeepAliveIntervalMs));
            }

            Interlocked.Increment(ref _keepAliveProbesSent);
            Interlocked.Exchange(ref _lastKeepAliveUtcTicks, DateTimeOffset.UtcNow.UtcTicks);
            _healthManager.RecordKeepAliveProbeSent();
            Log_SendingDsoProbe($"0x{probeId:X4}", _endPoint);

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
            cts.CancelAfter(TimeSpan.FromMilliseconds(probeTimeoutMs));
            await stream.WriteAsync(dsoFrame, cts.Token);
            await stream.FlushAsync(cts.Token);

            (bool timedOutOrCanceled, TcpWorkerExchangeResult? waitedProbeRes) =
                await WaitForProbeCompletionAsync(probeItem.Completion.Task, probeTimeoutMs, shutdownToken);
            if (timedOutOrCanceled || !waitedProbeRes.HasValue)
            {
                if (shutdownToken.IsCancellationRequested)
                {
                    return (dsoState, false);
                }

                Interlocked.Increment(ref _keepAliveProbesFailed);
                _healthManager.RecordKeepAliveProbeFailed();
                Log_DsoProbeTimedOut(_endPoint);
                _markEndpointDsoUnsupported();
                return (DsoSupportState.Unsupported, false);
            }

            TcpWorkerExchangeResult probeRes = waitedProbeRes.Value;
            if (!probeRes.IsSuccess || probeRes.Payload is null)
            {
                bool broken = probeRes.Status == TcpWorkerExchangeStatus.ConnectionBroken;
                if (broken)
                {
                    Log_DsoProbeClosedSocket(_endPoint, probeRes.ErrorMessage ?? "Closed socket");
                }
                else
                {
                    Log_DsoProbeRejected(_endPoint);
                }
                Interlocked.Increment(ref _keepAliveProbesFailed);
                _healthManager.RecordKeepAliveProbeFailed();
                _markEndpointDsoUnsupported();
                return (DsoSupportState.Unsupported, broken);
            }

            byte[] reply = probeRes.Payload;
            if (reply.Length >= 12)
            {
                ushort replyFlags = BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(2, 2));
                byte opcode = (byte)((replyFlags >> 11) & 0x0F);
                byte rcode = (byte)(replyFlags & 0x0F);

                if (opcode == 6 && rcode == 0)
                {
                    if (reply.Length >= 24 &&
                        BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(12, 2)) == 0x0001 &&
                        BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(14, 2)) == 8)
                    {
                        uint serverInactivityMs = BinaryPrimitives.ReadUInt32BigEndian(reply.AsSpan(16, 4));
                        uint serverKeepaliveIntervalMs = BinaryPrimitives.ReadUInt32BigEndian(reply.AsSpan(20, 4));

                        if (serverInactivityMs > 0 && serverInactivityMs != uint.MaxValue)
                        {
                            UpdateServerIdleTimeout(TimeSpan.FromMilliseconds(serverInactivityMs), "RFC8490-DSO");
                        }

                        if (serverKeepaliveIntervalMs > 0 && serverKeepaliveIntervalMs != uint.MaxValue)
                        {
                            long clampedKa = Math.Clamp(serverKeepaliveIntervalMs, 5000, 120_000);
                            Interlocked.Exchange(ref _dsoKeepAliveIntervalMs, clampedKa);
                        }
                    }

                    Interlocked.Increment(ref _keepAliveProbesSucceeded);
                    _healthManager.RecordKeepAliveProbeSucceeded();
                    Log_DsoProbeConfirmed(_endPoint, Interlocked.Read(ref _serverIdleTimeoutMs), Interlocked.Read(ref _dsoKeepAliveIntervalMs));
                    return (DsoSupportState.Supported, false);
                }
            }

            Interlocked.Increment(ref _keepAliveProbesFailed);
            _healthManager.RecordKeepAliveProbeFailed();
            Log_DsoProbeRejected(_endPoint);
            _markEndpointDsoUnsupported();
            return (DsoSupportState.Unsupported, false);
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException or OperationCanceledException)
        {
            if (shutdownToken.IsCancellationRequested)
            {
                return (dsoState, false);
            }

            Interlocked.Increment(ref _keepAliveProbesFailed);
            _healthManager.RecordKeepAliveProbeFailed();
            Log_DsoProbeFailed(ex, _endPoint);
            _markEndpointDsoUnsupported();
            return (DsoSupportState.Unsupported, ex is IOException or SocketException);
        }
        finally
        {
            _inFlight.TryRemove(probeId, out _);
        }
    }


    private ushort AllocateKeepAliveTxId()
    {
        for (int attempt = 0; attempt < 64; attempt++)
        {
            ushort id = (ushort)RandomNumberGenerator.GetInt32(1, ushort.MaxValue + 1);
            if (!_inFlight.ContainsKey(id)) return id;
        }
        return 0;
    }

    private void FailAllInFlight(TcpWorkerExchangeResult failure)
    {
        foreach (ushort id in _inFlight.Keys.ToArray())
        {
            if (_inFlight.TryRemove(id, out TcpQueryWorkItem? item) && !item.IsCancelled && !item.IsTimedOut)
            {
                using IDisposable? itemScope = item.RequestScope is not null
                    ? _logger.BeginScope(item.RequestScope)
                    : null;

                item.Completion.TrySetResult(failure with { WasReusedConnection = item.WasReusedConnection });
            }
        }
    }

    private static async Task<(bool TimedOutOrCanceled, TcpWorkerExchangeResult? Result)> WaitForProbeCompletionAsync(
        Task<TcpWorkerExchangeResult> task,
        long timeoutMs,
        CancellationToken shutdownToken)
    {
        if (task.IsCompleted)
        {
            return (false, await task);
        }

        using var waitCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
        Task delayTask = UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(timeoutMs), waitCts.Token);
        Task winner = await Task.WhenAny(task, delayTask);
        if (winner == task)
        {
            waitCts.Cancel();
            return (false, await task);
        }

        return (true, null);
    }


    private enum DsoSupportState
    {
        Untested,
        Supported,
        Unsupported
    }

    private enum KeepAliveProbeMode
    {
        None,
        Rfc8490Dso
    }
}
