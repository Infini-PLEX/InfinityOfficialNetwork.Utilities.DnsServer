#nullable enable

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Networking;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Transport;

/// <summary>
/// Thread-safe persistent TCP connection pool managing strictly one OS TCP socket and one dedicated
/// <see cref="System.Threading.Channels.Channel{T}"/>-backed <see cref="TcpServerWorker"/> per remote <see cref="IPEndPoint"/>.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Provides RFC 7766 persistent upstream DNS-over-TCP connection reuse across all upstream
/// servers (predefined resolvers, IANA root servers, TLD referrals, and authoritative nameservers) with adaptive
/// health feedback into <see cref="UpstreamServerHealthManager"/>.
/// </para>
/// <para>
/// <b>Contract:</b> Never throws exceptions on normal TCP connection refusals, drops, timeouts, or EDNS fallbacks.
/// Reports structured <see cref="UpstreamExchangeResult"/> statuses cleanly to callers while coordinating adaptive
/// keep-alive shrinking and TCP rejection tracking.
/// </para>
/// </remarks>
internal sealed partial class DnsTcpConnectionPool : IDnsTcpConnectionPool
{
    private readonly DnsServerOptions _options;
    private readonly INetworkTransportFactory _transportFactory;
    private readonly UpstreamServerHealthManager _healthManager;
    private readonly ILogger<DnsTcpConnectionPool> _logger;
    private readonly ILoggerFactory _loggerFactory;

    private readonly ConcurrentDictionary<IPEndPoint, TcpServerWorker> _workers = new();
    private readonly ConcurrentDictionary<IPEndPoint, Task> _drainingWorkers = new();
    private readonly ConcurrentDictionary<IPEndPoint, long> _dsoUnsupportedUntil = new();
    private readonly object _workerReplaceLock = new();
    private readonly CancellationTokenSource _poolCts = new();
    private long _retiredKeepAliveSent;
    private long _retiredKeepAliveSucceeded;
    private long _retiredKeepAliveFailed;
    private long _lastKeepAliveUtcTicks;
    private int _disposeState;

    /// <summary>
    /// Initializes a new <see cref="DnsTcpConnectionPool"/> ready to multiplex upstream DNS-over-TCP exchanges.
    /// </summary>
    /// <param name="options">Configured server options governing upstream timeouts and DSO keep-alive policy.</param>
    /// <param name="transportFactory">Mockable network factory used to open outbound upstream TCP connections.</param>
    /// <param name="healthManager">Shared health manager receiving TCP connect refusal and adaptive keep-alive drop signals.</param>
    /// <param name="logger">Pool-level structured logger.</param>
    /// <param name="loggerFactory">Factory used to create typed loggers for dedicated <see cref="TcpServerWorker"/> instances.</param>
    public DnsTcpConnectionPool(
        IOptions<DnsServerOptions> options,
        INetworkTransportFactory transportFactory,
        UpstreamServerHealthManager healthManager,
        ILogger<DnsTcpConnectionPool> logger,
        ILoggerFactory loggerFactory)
    {
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _transportFactory = transportFactory ?? throw new ArgumentNullException(nameof(transportFactory));
        _healthManager = healthManager ?? throw new ArgumentNullException(nameof(healthManager));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _loggerFactory = loggerFactory ?? throw new ArgumentNullException(nameof(loggerFactory));
    }

    /// <summary>
    /// Executes an upstream DNS-over-TCP query against <paramref name="endPoint"/> with transparent RFC 6891 §6.2.2
    /// plain-DNS fallback if the upstream rejects EDNS0 (<c>BADVERS</c>, or <c>FORMERR</c>/<c>NOTIMP</c> without <c>OPT</c>).
    /// </summary>
    public async Task<UpstreamExchangeResult> QueryEndPointAsync(
        IPEndPoint endPoint,
        DnsQuerySpec spec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        TimeSpan queryTimeout,
        CancellationToken cancellationToken,
        bool checkingDisabled = false,
        UpstreamRequestPriority priority = UpstreamRequestPriority.LiveClient)
    {
        if (Volatile.Read(ref _disposeState) != 0)
        {
            return UpstreamExchangeResult.Failed(
                TcpWorkerExchangeStatus.PoolDisposed,
                "TCP connection pool is disposed.");
        }

        // Attempt with requested EDNS setting first, falling back once to plain DNS if rejected per RFC 6891 §6.2.2.
        bool attemptEdns = useEdns;
        for (int ednsAttempt = 0; ednsAttempt < 2; ednsAttempt++)
        {
            UpstreamExchangeResult exchange = await SendViaWorkerWithRetryAsync(
                endPoint,
                spec,
                recursionDesired,
                attemptEdns,
                dnssecOk,
                checkingDisabled,
                queryTimeout,
                priority,
                cancellationToken);

            if (!exchange.IsSuccess || exchange.Result is not { } result)
            {
                return exchange;
            }

            uint effectiveRcode = result.Message.EffectiveResponseCode;
            if (attemptEdns &&
                ((result.Message.EdnsInfo is null && effectiveRcode is 1 or 4) || effectiveRcode == 16))
            {
                Log_EdnsFallbackToPlainDns(endPoint, DnsTypes.FormatRCode(effectiveRcode), result.Message.EdnsInfo is not null);
                attemptEdns = false;
                continue;
            }

            return exchange;
        }

        return UpstreamExchangeResult.Failed(
            TcpWorkerExchangeStatus.ProtocolError,
            $"Unreachable EDNS retry state for {endPoint}.");
    }

    /// <summary>
    /// Dispatches a query through the cached or replacement <see cref="TcpServerWorker"/> for <paramref name="endPoint"/>,
    /// retrying once on a fresh TCP connection if a reused or transient socket breaks while remaining timeout budget allows.
    /// </summary>
    private async Task<UpstreamExchangeResult> SendViaWorkerWithRetryAsync(
        IPEndPoint endPoint,
        DnsQuerySpec spec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        TimeSpan queryTimeout,
        UpstreamRequestPriority priority,
        CancellationToken cancellationToken)
    {
        DnsLogScope? capturedScope = DnsRequestContextAccessor.CurrentScopeObject;
        long now = Environment.TickCount64;

        if (_healthManager.IsTcpDisabled(endPoint, now))
        {
            return UpstreamExchangeResult.Failed(
                TcpWorkerExchangeStatus.ConnectFailed,
                $"TCP transport is disabled for {endPoint} due to persistent connection establishment failures.");
        }

        CancellationTokenSource? poolLinkedCts = null;
        try
        {
            poolLinkedCts = CancellationTokenSource.CreateLinkedTokenSource(_poolCts.Token, cancellationToken);
        }
        catch (ObjectDisposedException)
        {
            return UpstreamExchangeResult.Failed(
                TcpWorkerExchangeStatus.PoolDisposed,
                "TCP connection pool is disposed.");
        }

        CancellationToken effectiveToken = poolLinkedCts.Token;
        long exchangeDeadlineTicks = 0;
        UpstreamExchangeResult? lastFailure = null;
        bool isLivePriority = priority == UpstreamRequestPriority.LiveClient;

        using (poolLinkedCts)
        {
            // Execute up to 2 attempts under a single shared exchange deadline so reconnect retries cannot double timeouts.
            for (int attempt = 0; attempt < 2; attempt++)
            {
                if (effectiveToken.IsCancellationRequested)
                {
                    bool poolDisposed = Volatile.Read(ref _disposeState) != 0 && !cancellationToken.IsCancellationRequested;
                    return UpstreamExchangeResult.Failed(
                        poolDisposed ? TcpWorkerExchangeStatus.PoolDisposed : TcpWorkerExchangeStatus.Canceled,
                        poolDisposed ? "TCP connection pool is disposed." : $"TCP exchange with {endPoint} canceled by caller.");
                }

                // Enforce request-level concurrency, RPM, adaptive backoff, and quiet-window throttling per TCP send attempt.
                using UpstreamServerHealthManager.UpstreamRequestPermit? permit = await _healthManager.AcquireUpstreamRequestPermitAsync(
                    endPoint,
                    priority,
                    effectiveToken);
                if (permit is null || effectiveToken.IsCancellationRequested)
                {
                    bool poolDisposed = Volatile.Read(ref _disposeState) != 0 && !cancellationToken.IsCancellationRequested;
                    return UpstreamExchangeResult.Failed(
                        poolDisposed ? TcpWorkerExchangeStatus.PoolDisposed : TcpWorkerExchangeStatus.Canceled,
                        poolDisposed ? "TCP connection pool is disposed." : $"TCP exchange with {endPoint} canceled while waiting for upstream request permit.");
                }

                long attemptStartTicks = Environment.TickCount64;
                if (exchangeDeadlineTicks == 0)
                {
                    exchangeDeadlineTicks = UpstreamServerHealthManager.AddTickDurationClamped(
                        attemptStartTicks,
                        Math.Max(1L, UpstreamServerHealthManager.ToClampedMilliseconds(queryTimeout)));
                }

                long remainingMs = exchangeDeadlineTicks - attemptStartTicks;
                if (remainingMs <= 0)
                {
                    string exhaustedMsg = $"Timed out after {queryTimeout.TotalSeconds:0.#}s waiting for TCP exchange with {endPoint}.";
                    Log_ExchangeBudgetExhausted(attempt + 1, endPoint, spec.DomainName, DnsTypes.FormatRecordType(spec.QType), exhaustedMsg);
                    return UpstreamExchangeResult.Failed(
                        TcpWorkerExchangeStatus.TimedOut,
                        exhaustedMsg,
                        SocketError.TimedOut);
                }

                TimeSpan remainingTimeout = TimeSpan.FromMilliseconds(remainingMs);
                var tcs = new TaskCompletionSource<TcpWorkerExchangeResult>(TaskCreationOptions.RunContinuationsAsynchronously);

                var workItem = new TcpQueryWorkItem(
                    txId => DnsWireProtocol.TryBuildTcpDnsQuery(txId, spec, recursionDesired, useEdns, dnssecOk, checkingDisabled).Value,
                    remainingTimeout,
                    exchangeDeadlineTicks,
                    capturedScope,
                    tcs)
                {
                    IsLivePriority = isLivePriority
                };

                if (!TryEnqueueToActiveOrReplacementWorker(endPoint, workItem, out TcpServerWorker? worker, out TcpWorkerExchangeStatus enqueueStatus, out string? enqueueErr))
                {
                    return UpstreamExchangeResult.Failed(
                        enqueueStatus,
                        enqueueErr ?? $"Failed to enqueue TCP query to {endPoint}.");
                }

                using var timerCts = new CancellationTokenSource(remainingTimeout);
                using CancellationTokenRegistration callerReg = effectiveToken.Register(
                    static state => ((TcpQueryWorkItem)state!).MarkCallerCancelled(),
                    workItem);
                using CancellationTokenRegistration timeoutReg = timerCts.Token.Register(
                    static state =>
                    {
                        (TcpQueryWorkItem Item, IPEndPoint Ep, double TimeoutSec) s = ((TcpQueryWorkItem, IPEndPoint, double))state!;
                        s.Item.MarkTimedOut($"Timed out after {s.TimeoutSec:0.#}s waiting for TCP response from {s.Ep}.");
                    },
                    (workItem, endPoint, queryTimeout.TotalSeconds));

                TcpWorkerExchangeResult workerResult = await tcs.Task;

                if (workerResult.Status == TcpWorkerExchangeStatus.Canceled || effectiveToken.IsCancellationRequested)
                {
                    bool poolDisposed = Volatile.Read(ref _disposeState) != 0 && !cancellationToken.IsCancellationRequested;
                    return UpstreamExchangeResult.Failed(
                        poolDisposed ? TcpWorkerExchangeStatus.PoolDisposed : TcpWorkerExchangeStatus.Canceled,
                        workerResult.ErrorMessage ?? (poolDisposed ? "TCP connection pool is disposed." : $"TCP exchange with {endPoint} canceled."));
                }

                if (workerResult.Status == TcpWorkerExchangeStatus.TimedOut)
                {
                    _healthManager.RecordTcpTransportFault(endPoint, workerResult.Status, workerResult.SocketErrorCode, workerResult.SocketAgeMs);
                    Log_UpstreamQueryTimedOut(
                        Math.Round(queryTimeout.TotalSeconds, 2),
                        endPoint,
                        spec.DomainName,
                        DnsTypes.FormatRecordType(spec.QType));
                    return UpstreamExchangeResult.Failed(
                        TcpWorkerExchangeStatus.TimedOut,
                        workerResult.ErrorMessage ?? $"Timed out waiting for TCP response from {endPoint}.",
                        SocketError.TimedOut,
                        workerResult.WasReusedConnection,
                        workerResult.SocketAgeMs);
                }

                if (workerResult.Status == TcpWorkerExchangeStatus.ConnectionBroken && attempt == 0)
                {
                    if (!workerResult.IsCleanPeerClose)
                    {
                        _healthManager.RecordTcpTransportFault(endPoint, workerResult.Status, workerResult.SocketErrorCode, workerResult.SocketAgeMs);
                    }
                    lastFailure = UpstreamExchangeResult.Failed(
                        workerResult.Status,
                        workerResult.ErrorMessage ?? $"TCP connection to {endPoint} broke.",
                        workerResult.SocketErrorCode,
                        workerResult.WasReusedConnection,
                        workerResult.SocketAgeMs);
                    Log_ConnectionBrokenRetrying(endPoint, workerResult.ErrorMessage ?? "Connection broken");
                    continue;
                }

                if (!workerResult.IsSuccess || workerResult.Payload is null)
                {
                    if (!workerResult.IsCleanPeerClose)
                    {
                        _healthManager.RecordTcpTransportFault(endPoint, workerResult.Status, workerResult.SocketErrorCode, workerResult.SocketAgeMs);
                    }
                    return UpstreamExchangeResult.Failed(
                        workerResult.Status,
                        workerResult.ErrorMessage ?? $"TCP exchange with {endPoint} failed ({workerResult.Status}).",
                        workerResult.SocketErrorCode,
                        workerResult.WasReusedConnection,
                        workerResult.SocketAgeMs);
                }

                byte[] responseBytes = workerResult.Payload;
                WireParseResult<DnsMessage> parsedResult = DnsWireProtocol.TryParseDnsResponse(
                    responseBytes,
                    workItem.AssignedTxId,
                    spec,
                    _logger);
                if (!parsedResult.IsSuccess || parsedResult.Value is not { } parsed)
                {
                    return UpstreamExchangeResult.Failed(
                        TcpWorkerExchangeStatus.ProtocolError,
                        parsedResult.ErrorMessage ?? $"Malformed DNS TCP response from {endPoint}.",
                        wasReusedConnection: workerResult.WasReusedConnection,
                        socketAgeMs: workerResult.SocketAgeMs);
                }

                _healthManager.RecordTcpTransportConnectedOrReused(endPoint, workerResult.WasReusedConnection, workerResult.SocketAgeMs);

                // Apply any RFC 7828 server idle timeout or immediate close(0) advertisement.
                if (parsed.EdnsInfo?.KeepaliveTimeoutCs is ushort timeoutUnits)
                {
                    if (timeoutUnits == 0)
                    {
                        Log_UpstreamKeepaliveCloseRequested(endPoint);
                        worker!.NotifyServerRequestedClose();
                    }
                    else
                    {
                        TimeSpan negotiated = TimeSpan.FromMilliseconds(timeoutUnits * 100.0);
                        Log_UpstreamKeepaliveNegotiated(endPoint, (long)Math.Round(negotiated.TotalMilliseconds));
                        worker!.UpdateServerIdleTimeout(negotiated, "RFC7828-Negotiated");
                    }
                }

                return UpstreamExchangeResult.Succeeded(new DnsQueryResult(
                    endPoint,
                    workerResult.WasReusedConnection,
                    responseBytes.Length,
                    worker!.IdleTimeout,
                    parsed));
            }
        }

        return lastFailure ?? UpstreamExchangeResult.Failed(
            TcpWorkerExchangeStatus.ConnectionBroken,
            $"Failed DNS-over-TCP exchange with {endPoint} after reconnect.");
    }

    /// <summary>
    /// Enqueues <paramref name="workItem"/> onto the active healthy <see cref="TcpServerWorker"/> for <paramref name="endPoint"/>,
    /// or atomically creates and starts a replacement worker chained behind any draining predecessor without throwing.
    /// </summary>
    private bool TryEnqueueToActiveOrReplacementWorker(
        IPEndPoint endPoint,
        TcpQueryWorkItem workItem,
        out TcpServerWorker? worker,
        out TcpWorkerExchangeStatus failureStatus,
        out string? errorMessage)
    {
        if (Volatile.Read(ref _disposeState) != 0)
        {
            worker = null;
            failureStatus = TcpWorkerExchangeStatus.PoolDisposed;
            errorMessage = "TCP connection pool is disposed.";
            return false;
        }

        if (_healthManager.IsTcpDisabled(endPoint, Environment.TickCount64))
        {
            worker = null;
            failureStatus = TcpWorkerExchangeStatus.ConnectFailed;
            errorMessage = $"TCP transport is disabled for {endPoint} due to persistent connection establishment failures.";
            return false;
        }

        // Fast lock-free path when an active worker already accepts the work item.
        if (_workers.TryGetValue(endPoint, out TcpServerWorker? fastWorker) &&
            fastWorker.TryEnqueue(workItem))
        {
            worker = fastWorker;
            failureStatus = TcpWorkerExchangeStatus.Success;
            errorMessage = null;
            return true;
        }

        // Serialized worker replacement path guaranteeing strictly one live OS socket per endpoint.
        lock (_workerReplaceLock)
        {
            if (Volatile.Read(ref _disposeState) != 0)
            {
                worker = null;
                failureStatus = TcpWorkerExchangeStatus.PoolDisposed;
                errorMessage = "TCP connection pool is disposed.";
                return false;
            }

            if (_workers.TryGetValue(endPoint, out TcpServerWorker? existing) &&
                existing.TryEnqueue(workItem))
            {
                worker = existing;
                failureStatus = TcpWorkerExchangeStatus.Success;
                errorMessage = null;
                return true;
            }

            Task? predecessorCompletion = existing?.Completion;
            if (predecessorCompletion is null && _drainingWorkers.TryGetValue(endPoint, out Task? draining))
            {
                predecessorCompletion = draining;
            }

            bool initialDsoUnsupported = IsDsoKnownUnsupported(endPoint);

            var replacement = new TcpServerWorker(
                endPoint,
                _workers,
                _drainingWorkers,
                predecessorCompletion,
                initialDsoUnsupported,
                () => MarkDsoUnsupported(endPoint),
                RecordRetiredKeepAliveCounters,
                _transportFactory,
                _healthManager,
                _options,
                _loggerFactory.CreateLogger<TcpServerWorker>(),
                _poolCts.Token);

            if (!replacement.TryEnqueue(workItem))
            {
                worker = null;
                failureStatus = Volatile.Read(ref _disposeState) != 0
                    ? TcpWorkerExchangeStatus.PoolDisposed
                    : TcpWorkerExchangeStatus.WorkerUnavailable;
                errorMessage = $"Failed to enqueue query to initial TCP worker for {endPoint}.";
                return false;
            }

            _workers[endPoint] = replacement;
            _drainingWorkers[endPoint] = replacement.Completion;
            replacement.EnsureStarted();

            Log_CreatedTcpWorker(endPoint, predecessorCompletion is not null, initialDsoUnsupported);

            worker = replacement;
            failureStatus = TcpWorkerExchangeStatus.Success;
            errorMessage = null;
            return true;
        }
    }

    private bool IsDsoKnownUnsupported(IPEndPoint endPoint)
    {
        if (_dsoUnsupportedUntil.TryGetValue(endPoint, out long until))
        {
            if (Environment.TickCount64 < until)
            {
                return true;
            }
            _dsoUnsupportedUntil.TryRemove(endPoint, out _);
        }
        return false;
    }

    private void MarkDsoUnsupported(IPEndPoint endPoint)
    {
        long ttlMs = Math.Max(1_000L, UpstreamServerHealthManager.ToClampedMilliseconds(_options.Upstream.KeepAlive.DsoUnsupportedCacheTtl));
        _dsoUnsupportedUntil[endPoint] = UpstreamServerHealthManager.AddTickDurationClamped(Environment.TickCount64, ttlMs);
    }

    private void RecordRetiredKeepAliveCounters(long sent, long succeeded, long failed, long lastUtcTicks)
    {
        if (sent > 0) Interlocked.Add(ref _retiredKeepAliveSent, sent);
        if (succeeded > 0) Interlocked.Add(ref _retiredKeepAliveSucceeded, succeeded);
        if (failed > 0) Interlocked.Add(ref _retiredKeepAliveFailed, failed);
        if (lastUtcTicks > 0)
        {
            long current;
            do
            {
                current = Interlocked.Read(ref _lastKeepAliveUtcTicks);
                if (lastUtcTicks <= current)
                {
                    break;
                }
            }
            while (Interlocked.CompareExchange(ref _lastKeepAliveUtcTicks, lastUtcTicks, current) != current);
        }
    }

    /// <summary>
    /// Collects current telemetry snapshots from every active pooled upstream TCP worker.
    /// </summary>
    /// <returns>List of <see cref="ConnectionSnapshot"/> records.</returns>
    public IReadOnlyList<ConnectionSnapshot> GetSnapshots() =>
        _workers.Values.Select(w => w.GetSnapshot()).ToList();

    /// <summary>
    /// Returns aggregate TCP keep-alive probe and OS keep-alive connection metrics across active and retired workers.
    /// </summary>
    /// <returns>Immutable <see cref="KeepAliveSummary"/> snapshot.</returns>
    public KeepAliveSummary GetKeepAliveSummary()
    {
        long sent = Interlocked.Read(ref _retiredKeepAliveSent);
        long ok = Interlocked.Read(ref _retiredKeepAliveSucceeded);
        long fail = Interlocked.Read(ref _retiredKeepAliveFailed);
        long lastUtcTicks = Interlocked.Read(ref _lastKeepAliveUtcTicks);
        int socketKaConns = 0;

        foreach (TcpServerWorker worker in _workers.Values)
        {
            ConnectionSnapshot snap = worker.GetSnapshot();
            sent += snap.KeepAliveProbesSent;
            ok += snap.KeepAliveProbesSucceeded;
            fail += snap.KeepAliveProbesFailed;
            if (snap.SocketKeepAliveEnabled)
            {
                socketKaConns++;
            }
            if (snap.LastKeepAliveUtc is { } ts && ts.UtcTicks > lastUtcTicks)
            {
                lastUtcTicks = ts.UtcTicks;
            }
        }

        return new KeepAliveSummary(
            sent,
            ok,
            fail,
            socketKaConns,
            lastUtcTicks > 0 ? new DateTimeOffset(lastUtcTicks, TimeSpan.Zero) : null);
    }

    /// <summary>
    /// Shuts down all cached upstream TCP workers and awaits full socket cleanup under an explicit internal log scope.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposeState, 1) != 0)
        {
            return;
        }

        using IDisposable? scope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", nameof(DnsTcpConnectionPool) + ".Shutdown")));

        Log_DisposingConnectionPool(_workers.Count);
        _poolCts.Cancel();

        TcpServerWorker[] workers;
        Task[] drainingTasks;
        lock (_workerReplaceLock)
        {
            workers = _workers.Values.ToArray();
            _workers.Clear();
            drainingTasks = _drainingWorkers.Values.ToArray();
        }

        foreach (TcpServerWorker w in workers)
        {
            w.BeginShutdown();
        }

        Task[] allWait = workers.Select(w => w.Completion).Concat(drainingTasks).Distinct().ToArray();
        if (allWait.Length > 0)
        {
            try
            {
                await Task.WhenAll(allWait);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                Log_DisposeWorkerWaitException(ex);
            }
        }

        _drainingWorkers.Clear();
        _dsoUnsupportedUntil.Clear();
        _poolCts.Dispose();
    }

    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Upstream {EndPoint} returned {RCode} (EdnsInfo={HasOpt}) with EDNS0; falling back to plain DNS per RFC 6891 §6.2.2.")]
    private partial void Log_EdnsFallbackToPlainDns(IPEndPoint endPoint, string rCode, bool hasOpt);

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Upstream TCP exchange budget exhausted before attempt #{Attempt} to {EndPoint} for {QName} {QType}: {Reason}")]
    private partial void Log_ExchangeBudgetExhausted(int attempt, IPEndPoint endPoint, string qName, string qType, string reason);

    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Upstream {EndPoint} signaled RFC 7828 keepalive timeout=0; draining worker.")]
    private partial void Log_UpstreamKeepaliveCloseRequested(IPEndPoint endPoint);

    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Upstream {EndPoint} negotiated RFC 7828 TCP idle timeout={TimeoutMs}ms.")]
    private partial void Log_UpstreamKeepaliveNegotiated(IPEndPoint endPoint, long timeoutMs);

    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "TCP connection to {EndPoint} broke during attempt #1 ({Reason}); retrying once on fresh connection.")]
    private partial void Log_ConnectionBrokenRetrying(IPEndPoint endPoint, string reason);

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Upstream TCP query timed out after {TimeoutSeconds}s to {EndPoint} for {QName} {QType}.")]
    private partial void Log_UpstreamQueryTimedOut(double timeoutSeconds, IPEndPoint endPoint, string qName, string qType);

    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Created dedicated TCP worker for upstream endpoint {EndPoint} (HadPredecessor={HasPred}, DsoKnownUnsupported={DsoUnsupported}).")]
    private partial void Log_CreatedTcpWorker(IPEndPoint endPoint, bool hasPred, bool dsoUnsupported);

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Disposing DnsTcpConnectionPool and shutting down {Count} active workers...")]
    private partial void Log_DisposingConnectionPool(int count);

    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Exception awaiting worker completions during pool disposal.")]
    private partial void Log_DisposeWorkerWaitException(Exception ex);
}
