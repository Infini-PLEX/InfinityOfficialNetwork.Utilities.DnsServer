#nullable enable

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Threading.Channels;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Networking;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Transport;

/// <summary>
/// Dedicated background worker and priority-preempting dual queue (<c>_liveQueue</c> / <c>_bgQueue</c>)
/// owning strictly one cached TCP socket to a single upstream <see cref="IPEndPoint"/>.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Multiplexes concurrent upstream queries cleanly over a single persistent TCP connection,
/// maintains connection liveness through basic OS TCP keepalive sockets plus optional RFC 8490 DSO probes
/// (only when more than 1 real query is outstanding), tracks keep-alive probe metrics, learns adaptive
/// keep-alive and idle timeouts via
/// <see cref="UpstreamServerHealthManager"/>, honors RFC 7828 idle signaling, and recycles hung connections
/// after consecutive timeouts.
/// </para>
/// <para>
/// <b>Contract:</b> Resolves all queued/in-flight requests cleanly via non-throwing <see cref="TcpWorkerExchangeResult"/>
/// outcomes, re-applies each <see cref="TcpQueryWorkItem"/>'s captured client <see cref="DnsLogScope"/> strictly within
/// its dispatch/read window, and executes all background loops under explicit <c>ScopeType=Internal</c> scopes.
/// </para>
/// </remarks>
internal sealed partial class TcpServerWorker
{
    private readonly IPEndPoint _endPoint;
    private readonly ConcurrentDictionary<IPEndPoint, TcpServerWorker> _registry;
    private readonly ConcurrentDictionary<IPEndPoint, Task> _drainingRegistry;
    private readonly Task? _predecessorCompletion;
    private readonly Action _markEndpointDsoUnsupported;
    private readonly Action<long, long, long, long> _reportRetiredKeepAlive;
    private readonly INetworkTransportFactory _transportFactory;
    private readonly UpstreamServerHealthManager _healthManager;
    private readonly DnsServerOptions _options;
    private readonly ILogger<TcpServerWorker> _logger;
    private readonly CancellationToken _poolShutdownToken;

    private readonly ConcurrentQueue<TcpQueryWorkItem> _liveQueue = new();
    private readonly ConcurrentQueue<TcpQueryWorkItem> _bgQueue = new();
    private readonly Channel<byte> _wakeupChannel = Channel.CreateBounded<byte>(
        new BoundedChannelOptions(1)
        {
            FullMode = BoundedChannelFullMode.DropWrite,
            SingleReader = true,
            SingleWriter = false
        });

    private readonly TaskCompletionSource _exitTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly object _lifecycleLock = new();
    private readonly ConcurrentDictionary<ushort, TcpQueryWorkItem> _inFlight = new();

    private bool _accepting = true;
    private bool _started;

    private readonly long _localIdleTimeoutMs;
    private long _serverIdleTimeoutMs;
    private long _dsoKeepAliveIntervalMs;
    private long _lastRealRequestTicks = Environment.TickCount64;
    private long _lastKeepAliveTicks = Environment.TickCount64;
    private long _socketConnectedTicks;
    private long _queriesCompleted;
    private long _keepAliveProbesSent;
    private long _keepAliveProbesSucceeded;
    private long _keepAliveProbesFailed;
    private long _lastKeepAliveUtcTicks;
    private int _consecutiveTimeouts;
    private DsoSupportState _dsoState;
    private volatile bool _serverRequestedClose;
    private volatile bool _closingLocally;
    private string _timeoutSource = "LocalConfig";

    /// <summary>Gets a task that completes once the worker has drained and disposed its underlying TCP socket.</summary>
    public Task Completion => _exitTcs.Task;

    /// <summary>Gets the current effective local idle eviction timeout governing connection lifetime.</summary>
    public TimeSpan IdleTimeout => TimeSpan.FromMilliseconds(GetEffectiveIdleTimeoutMs(_dsoState));

    /// <summary>
    /// Initializes a new <see cref="TcpServerWorker"/> bound to a single upstream <see cref="IPEndPoint"/>.
    /// </summary>
    /// <param name="endPoint">Remote IP address and TCP port managed by this worker.</param>
    /// <param name="registry">Pool active-worker map used for self-deregistration upon exit.</param>
    /// <param name="drainingRegistry">Pool draining-worker map ensuring sequential socket replacement.</param>
    /// <param name="predecessorCompletion">Optional completion task of a draining predecessor worker for <paramref name="endPoint"/>.</param>
    /// <param name="initialDsoUnsupported"><see langword="true"/> if pool cache already marked <paramref name="endPoint"/> DSO-unsupported.</param>
    /// <param name="markEndpointDsoUnsupported">Callback persisting DSO-unsupported status into the pool endpoint cache.</param>
    /// <param name="reportRetiredKeepAlive">Callback retaining worker keep-alive totals when the worker exits.</param>
    /// <param name="transportFactory">Mockable network factory used to establish outbound upstream TCP connections.</param>
    /// <param name="healthManager">Shared upstream health manager supplying learned adaptive keep-alive timings.</param>
    /// <param name="options">Server configuration options providing timeouts and keep-alive settings.</param>
    /// <param name="logger">Structured logger for this worker.</param>
    /// <param name="poolShutdownToken">Pool-wide shutdown cancellation token.</param>
    public TcpServerWorker(
        IPEndPoint endPoint,
        ConcurrentDictionary<IPEndPoint, TcpServerWorker> registry,
        ConcurrentDictionary<IPEndPoint, Task> drainingRegistry,
        Task? predecessorCompletion,
        bool initialDsoUnsupported,
        Action markEndpointDsoUnsupported,
        Action<long, long, long, long> reportRetiredKeepAlive,
        INetworkTransportFactory transportFactory,
        UpstreamServerHealthManager healthManager,
        DnsServerOptions options,
        ILogger<TcpServerWorker> logger,
        CancellationToken poolShutdownToken)
    {
        _endPoint = endPoint;
        _registry = registry;
        _drainingRegistry = drainingRegistry;
        _predecessorCompletion = predecessorCompletion;
        _markEndpointDsoUnsupported = markEndpointDsoUnsupported;
        _reportRetiredKeepAlive = reportRetiredKeepAlive;
        _transportFactory = transportFactory;
        _healthManager = healthManager;
        _options = options;
        _logger = logger;
        _poolShutdownToken = poolShutdownToken;

        (long adaptiveIdleMs, long adaptiveKaMs) = healthManager.GetAdaptiveTcpTimings(endPoint);
        _localIdleTimeoutMs = adaptiveIdleMs;
        _dsoKeepAliveIntervalMs = adaptiveKaMs;
        if (adaptiveIdleMs < (long)options.Upstream.KeepAlive.IdleTimeout.TotalMilliseconds)
        {
            _timeoutSource = "AdaptiveHealth";
        }

        _dsoState = initialDsoUnsupported ? DsoSupportState.Unsupported : DsoSupportState.Untested;
    }

    /// <summary>
    /// Starts the background <see cref="RunWorkerAsync"/> pump exactly once while suppressing caller <see cref="ExecutionContext"/> flow.
    /// </summary>
    public void EnsureStarted()
    {
        List<TcpQueryWorkItem>? abortedItems = null;

        lock (_lifecycleLock)
        {
            if (_started || !_accepting || _poolShutdownToken.IsCancellationRequested)
            {
                if (!_started)
                {
                    _accepting = false;
                    _wakeupChannel.Writer.TryComplete();
                    while (TryDequeueNext(out TcpQueryWorkItem? aborted))
                    {
                        abortedItems ??= new List<TcpQueryWorkItem>();
                        abortedItems.Add(aborted);
                    }
                    _drainingRegistry.TryRemove(new KeyValuePair<IPEndPoint, Task>(_endPoint, _exitTcs.Task));
                    _exitTcs.TrySetResult();
                }
            }
            else
            {
                // Suppress ExecutionContext so the worker runs strictly under explicit internal/request scopes.
                _started = true;
                using (ExecutionContext.SuppressFlow())
                {
                    _ = Task.Run(RunWorkerAsync);
                }
            }
        }

        if (abortedItems is not null)
        {
            TcpWorkerExchangeResult poolDisposed = TcpWorkerExchangeResult.Failed(
                TcpWorkerExchangeStatus.PoolDisposed,
                $"TCP worker for {_endPoint} shut down before starting.");
            foreach (TcpQueryWorkItem aborted in abortedItems)
            {
                if (!aborted.IsCancelled && !aborted.IsTimedOut)
                {
                    aborted.Completion.TrySetResult(poolDisposed);
                }
            }
        }
    }

    /// <summary>
    /// Attempts to enqueue a client DNS query onto this worker's channel and resets the local idle inactivity timestamp.
    /// </summary>
    /// <param name="item">Query work item to dispatch.</param>
    /// <returns><see langword="true"/> if accepted into the worker queue; <see langword="false"/> if the worker is shutting down.</returns>
    public bool TryEnqueue(TcpQueryWorkItem item)
    {
        lock (_lifecycleLock)
        {
            if (!_accepting)
            {
                return false;
            }

            bool prioritizeLive = item.IsLivePriority && _options.Upstream.Throttle.PrioritizeLiveInTcpPool;
            if (prioritizeLive)
            {
                _liveQueue.Enqueue(item);
            }
            else
            {
                _bgQueue.Enqueue(item);
            }

            _wakeupChannel.Writer.TryWrite(1);
            Interlocked.Exchange(ref _lastRealRequestTicks, Environment.TickCount64);
            return true;
        }
    }

    private bool TryDequeueNext([System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out TcpQueryWorkItem? item)
    {
        if (_liveQueue.TryDequeue(out item))
        {
            return true;
        }

        return _bgQueue.TryDequeue(out item);
    }

    private bool HasPendingWork() => !_liveQueue.IsEmpty || !_bgQueue.IsEmpty;

    /// <summary>
    /// Records an upstream-advertised RFC 7828 or RFC 8490 idle timeout without prematurely breaking local keep-alive
    /// retention when active probes are enabled.
    /// </summary>
    /// <param name="timeout">Server-advertised inactivity timeout duration.</param>
    /// <param name="source">Origin identifier (e.g., <c>"RFC7828-Negotiated"</c> or <c>"RFC8490-DSO"</c>).</param>
    public void UpdateServerIdleTimeout(TimeSpan timeout, string source)
    {
        long clampedMs = Math.Clamp((long)timeout.TotalMilliseconds, 1000L, 600_000L);
        Interlocked.Exchange(ref _serverIdleTimeoutMs, clampedMs);
        _timeoutSource = source;
    }

    /// <summary>
    /// Marks this connection for immediate graceful drain after the remote upstream signals RFC 7828 <c>timeout=0</c>.
    /// </summary>
    public void NotifyServerRequestedClose()
    {
        _serverRequestedClose = true;
        _timeoutSource = "RFC7828-Close(0)";
        BeginShutdown();
    }

    /// <summary>
    /// Stops accepting new queries, completes the channel writer, and deregisters this worker from the active pool map.
    /// </summary>
    public void BeginShutdown()
    {
        lock (_lifecycleLock)
        {
            if (_accepting)
            {
                _accepting = false;
                _wakeupChannel.Writer.TryComplete();
                _registry.TryRemove(new KeyValuePair<IPEndPoint, TcpServerWorker>(_endPoint, this));
            }
        }
    }

    /// <summary>
    /// Captures a thread-safe telemetry snapshot describing this worker's usability, idle state, and throughput.
    /// </summary>
    /// <returns>Immutable <see cref="ConnectionSnapshot"/>.</returns>
    public ConnectionSnapshot GetSnapshot()
    {
        long elapsed = Math.Max(0, Environment.TickCount64 - Interlocked.Read(ref _lastRealRequestTicks));
        bool accepting;
        lock (_lifecycleLock) { accepting = _accepting; }

        long lastKaTicks = Interlocked.Read(ref _lastKeepAliveUtcTicks);
        return new ConnectionSnapshot(
            new DnsServerKey(_endPoint.Address.ToString(), _endPoint.Port),
            _endPoint,
            accepting && !_serverRequestedClose,
            _serverRequestedClose,
            TimeSpan.FromMilliseconds(elapsed),
            IdleTimeout,
            _timeoutSource,
            Interlocked.Read(ref _queriesCompleted),
            _inFlight.Count,
            _options.Upstream.KeepAlive.EnableSocketKeepAlive,
            Interlocked.Read(ref _keepAliveProbesSent),
            Interlocked.Read(ref _keepAliveProbesSucceeded),
            Interlocked.Read(ref _keepAliveProbesFailed),
            lastKaTicks > 0 ? new DateTimeOffset(lastKaTicks, TimeSpan.Zero) : null);
    }

    private long GetCurrentSocketAgeMs()
    {
        long connectedTicks = Volatile.Read(ref _socketConnectedTicks);
        return connectedTicks > 0 ? Math.Max(0, Environment.TickCount64 - connectedTicks) : 0;
    }

    /// <summary>
    /// Main single-reader worker loop managing predecessor draining, lazy TCP socket establishment,
    /// query multiplexing, timeout sweeping, idle eviction, and basic OS + RFC 8490 DSO keep-alive probing.
    /// </summary>
    /// <returns>Task completing after full socket and channel teardown.</returns>
    private async Task RunWorkerAsync()
    {
        using IDisposable? workerScope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", nameof(TcpServerWorker)),
            ("UpstreamWorker", _endPoint.ToString())));

        ITcpConnection? connection = null;
        Stream? stream = null;
        CancellationTokenSource? readerDeadCts = null;
        Task? readerTask = null;
        Task<bool>? pendingReadTask = null;
        bool connectionUsedYet = false;
        bool attemptedConnect = false;

        try
        {
            // Ensure any draining predecessor socket to the same endpoint finishes closing first.
            if (_predecessorCompletion is not null)
            {
                Log_WaitingForPredecessor(_endPoint);
                try
                {
                    await _predecessorCompletion;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    Log_PredecessorWaitException(ex);
                }
            }

            while (!_poolShutdownToken.IsCancellationRequested)
            {
                // Drain all currently queued work items onto the cached TCP stream (live items preempting background items).
                TcpWorkerExchangeResult? batchConnectFailure = null;
                while (TryDequeueNext(out TcpQueryWorkItem? item))
                {
                    using IDisposable? itemScope = item.RequestScope is not null
                        ? _logger.BeginScope(item.RequestScope)
                        : null;

                    if (item.IsCancelled)
                    {
                        Log_SkippingCanceledQuery(_endPoint);
                        continue;
                    }

                    if (Environment.TickCount64 > item.DeadlineTicks)
                    {
                        item.Completion.TrySetResult(TcpWorkerExchangeResult.Failed(
                            TcpWorkerExchangeStatus.TimedOut,
                            $"Queued DNS-over-TCP query for {_endPoint} expired before dispatch.",
                            SocketError.TimedOut));
                        Log_ExpiredQueuedQuery(_endPoint);
                        continue;
                    }

                    Interlocked.Exchange(ref _lastRealRequestTicks, Environment.TickCount64);

                    // Open or reopen the TCP socket lazily when needed.
                    if (connection is null || stream is null || (readerDeadCts?.IsCancellationRequested ?? true))
                    {
                        if (batchConnectFailure is { } fastFail)
                        {
                            item.Completion.TrySetResult(fastFail);
                            continue;
                        }

                        await CleanupCurrentSocketAsync();
                        attemptedConnect = true;

                        if (_healthManager.IsTcpDisabled(_endPoint, Environment.TickCount64))
                        {
                            batchConnectFailure = TcpWorkerExchangeResult.Failed(
                                TcpWorkerExchangeStatus.ConnectFailed,
                                $"TCP connect to {_endPoint} skipped because TCP is disabled for this endpoint.",
                                SocketError.TimedOut);
                            item.Completion.TrySetResult(batchConnectFailure.Value);
                            continue;
                        }

                        TcpSocketOpenResult openResult = await OpenSocketAsync(_poolShutdownToken);
                        if (!openResult.IsSuccess || openResult.Connection is null || openResult.Stream is null)
                        {
                            if (!_healthManager.IsTcpDisabled(_endPoint, Environment.TickCount64))
                            {
                                Log_OpenSocketFailed(_endPoint, openResult.FailureStatus.ToString(), openResult.ErrorMessage ?? "Connect failed");
                            }
                            batchConnectFailure = TcpWorkerExchangeResult.Failed(
                                openResult.FailureStatus,
                                openResult.ErrorMessage ?? $"TCP connect to {_endPoint} failed.",
                                openResult.SocketErrorCode);
                            item.Completion.TrySetResult(batchConnectFailure.Value);
                            continue;
                        }

                        _closingLocally = false;
                        connection = openResult.Connection;
                        stream = openResult.Stream;
                        Volatile.Write(ref _socketConnectedTicks, Environment.TickCount64);
                        readerDeadCts = CancellationTokenSource.CreateLinkedTokenSource(_poolShutdownToken);
                        Stream capturedStream = stream;
                        CancellationTokenSource capturedDeadCts = readerDeadCts;

                        // Suppress itemScope when spawning the persistent frame reader so it never inherits client request context.
                        using (ExecutionContext.SuppressFlow())
                        {
                            readerTask = Task.Run(() => ReadResponseFramesLoopAsync(capturedStream, capturedDeadCts));
                        }

                        connectionUsedYet = false;
                        Volatile.Write(ref _consecutiveTimeouts, 0);
                        Interlocked.Exchange(ref _lastKeepAliveTicks, Environment.TickCount64);
                    }

                    item.WasReusedConnection = connectionUsedYet;
                    connectionUsedYet = true;

                    bool writeOk = await DispatchQueryItemAsync(stream, item, _poolShutdownToken);
                    if (!writeOk)
                    {
                        await CleanupCurrentSocketAsync();
                    }
                    else
                    {
                        Interlocked.Exchange(ref _lastKeepAliveTicks, Environment.TickCount64);
                    }
                }

                // Sweep expired in-flight requests and recycle hung connections after 2 consecutive timeouts.
                SweepExpiredInFlightItems();

                if (connection is not null &&
                    _inFlight.IsEmpty &&
                    Volatile.Read(ref _consecutiveTimeouts) >= 2)
                {
                    Log_ResettingSuspectConnection(_endPoint, Volatile.Read(ref _consecutiveTimeouts));
                    await CleanupCurrentSocketAsync();
                    Volatile.Write(ref _consecutiveTimeouts, 0);
                }

                if (_serverRequestedClose && _inFlight.IsEmpty)
                {
                    BeginShutdown();
                    break;
                }

                if (readerDeadCts is { IsCancellationRequested: true })
                {
                    await CleanupCurrentSocketAsync();
                }

                // Exit immediately if no live socket remains and no work is queued or in flight after having attempted connect.
                if (connection is null && _inFlight.IsEmpty && (connectionUsedYet || attemptedConnect))
                {
                    bool restartLoop = false;
                    lock (_lifecycleLock)
                    {
                        if (HasPendingWork())
                        {
                            restartLoop = true;
                        }
                        else
                        {
                            _accepting = false;
                            _wakeupChannel.Writer.TryComplete();
                            _registry.TryRemove(new KeyValuePair<IPEndPoint, TcpServerWorker>(_endPoint, this));
                        }
                    }

                    if (restartLoop)
                    {
                        continue;
                    }

                    Log_ExitingNoSocket(_endPoint);
                    break;
                }

                // Compute effective idle eviction budget and check whether connection lifetime has elapsed.
                long now = Environment.TickCount64;
                long effectiveIdleTimeoutMs = GetEffectiveIdleTimeoutMs(_dsoState);
                long timeSinceRequestMs = now - Interlocked.Read(ref _lastRealRequestTicks);
                long remainingIdleMs = Math.Max(0, effectiveIdleTimeoutMs - timeSinceRequestMs);

                if (remainingIdleMs == 0 && _inFlight.IsEmpty)
                {
                    bool restartLoop = false;
                    lock (_lifecycleLock)
                    {
                        if (HasPendingWork())
                        {
                            Interlocked.Exchange(ref _lastRealRequestTicks, Environment.TickCount64);
                            restartLoop = true;
                        }
                        else
                        {
                            _accepting = false;
                            _wakeupChannel.Writer.TryComplete();
                            _registry.TryRemove(new KeyValuePair<IPEndPoint, TcpServerWorker>(_endPoint, this));
                        }
                    }

                    if (restartLoop)
                    {
                        continue;
                    }

                    Log_ExitingIdle(_endPoint, effectiveIdleTimeoutMs);
                    break;
                }

                // Only actively probe keep-alive (RFC 8490 DSO) when more than 1 real query is simultaneously outstanding.
                (KeepAliveProbeMode probeMode, long probeIntervalMs) = GetKeepAliveProbeModeAndInterval(_dsoState);
                long keepAliveWaitMs = (connection is not null && probeMode != KeepAliveProbeMode.None)
                    ? Math.Max(0, probeIntervalMs - (now - Interlocked.Read(ref _lastKeepAliveTicks)))
                    : long.MaxValue;

                long nextExpiryMs = long.MaxValue;
                foreach (TcpQueryWorkItem inflightItem in _inFlight.Values)
                {
                    long rem = Math.Max(50, inflightItem.DeadlineTicks - now);
                    if (rem < nextExpiryMs) nextExpiryMs = rem;
                }

                long waitMs = Math.Min(Math.Min(Math.Max(50, remainingIdleMs), Math.Max(50, keepAliveWaitMs)), nextExpiryMs);

                if (pendingReadTask is { IsCompleted: true })
                {
                    _ = await pendingReadTask;
                    pendingReadTask = null;
                }

                bool hasWorkNow = false;
                bool shouldExitDrained = false;
                bool waitOnlyDelay = false;
                lock (_lifecycleLock)
                {
                    if (HasPendingWork())
                    {
                        hasWorkNow = true;
                    }
                    else if (!_accepting)
                    {
                        if (_inFlight.IsEmpty)
                        {
                            shouldExitDrained = true;
                        }
                        else
                        {
                            waitOnlyDelay = true;
                        }
                    }
                    else if (pendingReadTask is null)
                    {
                        while (_wakeupChannel.Reader.TryRead(out _)) { }
                        pendingReadTask = _wakeupChannel.Reader.WaitToReadAsync(CancellationToken.None).AsTask();
                    }
                }

                if (hasWorkNow)
                {
                    continue;
                }

                if (shouldExitDrained)
                {
                    break;
                }

                using var wakeCts = readerDeadCts is not null
                    ? CancellationTokenSource.CreateLinkedTokenSource(_poolShutdownToken, readerDeadCts.Token)
                    : CancellationTokenSource.CreateLinkedTokenSource(_poolShutdownToken);

                Task delayTask = UpstreamServerHealthManager.TryDelayAsync(
                    TimeSpan.FromMilliseconds(Math.Min(waitMs, int.MaxValue)),
                    wakeCts.Token);

                if (waitOnlyDelay || pendingReadTask is null)
                {
                    await delayTask;
                }
                else
                {
                    Task completed = await Task.WhenAny(pendingReadTask, delayTask);
                    if (completed == pendingReadTask)
                    {
                        wakeCts.Cancel();
                        bool hasMore = await pendingReadTask;
                        pendingReadTask = null;
                        if (!hasMore && !HasPendingWork() && _inFlight.IsEmpty)
                        {
                            break;
                        }
                        continue;
                    }

                    if (pendingReadTask.IsCompleted)
                    {
                        bool hasMore = await pendingReadTask;
                        pendingReadTask = null;
                        if (!hasMore && !HasPendingWork() && _inFlight.IsEmpty)
                        {
                            break;
                        }
                    }
                }

                if (_poolShutdownToken.IsCancellationRequested)
                {
                    break;
                }

                // Send due RFC 8490 DSO keep-alive probe only when > 1 real query is simultaneously outstanding.
                if (connection is not null &&
                    stream is not null &&
                    readerDeadCts is { IsCancellationRequested: false } &&
                    CountActiveRealInFlight() > 1)
                {
                    (KeepAliveProbeMode dueMode, long dueIntervalMs) = GetKeepAliveProbeModeAndInterval(_dsoState);
                    if (dueMode != KeepAliveProbeMode.None &&
                        Environment.TickCount64 - Interlocked.Read(ref _lastKeepAliveTicks) >= dueIntervalMs)
                    {
                        (DsoSupportState nextDso, bool socketBroken) = await SendKeepAliveProbeAsync(
                            stream, dueMode, _dsoState, _poolShutdownToken);
                        _dsoState = nextDso;
                        Interlocked.Exchange(ref _lastKeepAliveTicks, Environment.TickCount64);

                        if (socketBroken)
                        {
                            Log_KeepAliveDetectedBrokenSocket(_endPoint);
                            await CleanupCurrentSocketAsync();
                        }
                    }
                }
            }
        }
        finally
        {
            // Drain remaining queued/in-flight callers safely and release all socket resources before signaling completion.
            BeginShutdown();

            if (pendingReadTask is not null)
            {
                if (pendingReadTask.IsCompleted)
                {
                    _ = pendingReadTask.Exception;
                }
                else
                {
                    _ = pendingReadTask.ContinueWith(
                        static t => _ = t.Exception,
                        CancellationToken.None,
                        TaskContinuationOptions.ExecuteSynchronously | TaskContinuationOptions.OnlyOnFaulted,
                        TaskScheduler.Default);
                }
            }

            while (TryDequeueNext(out TcpQueryWorkItem? leftover))
            {
                using IDisposable? leftoverScope = leftover.RequestScope is not null
                    ? _logger.BeginScope(leftover.RequestScope)
                    : null;

                if (!leftover.IsCancelled && !leftover.IsTimedOut)
                {
                    leftover.Completion.TrySetResult(TcpWorkerExchangeResult.Failed(
                        TcpWorkerExchangeStatus.ConnectionBroken,
                        "TCP worker shut down before dispatching request.",
                        wasReusedConnection: leftover.WasReusedConnection,
                        socketAgeMs: GetCurrentSocketAgeMs()));
                }
            }

            FailAllInFlight(TcpWorkerExchangeResult.Failed(
                TcpWorkerExchangeStatus.ConnectionBroken,
                $"TCP worker for {_endPoint} terminated.",
                socketAgeMs: GetCurrentSocketAgeMs()));
            await CleanupCurrentSocketAsync();

            _drainingRegistry.TryRemove(new KeyValuePair<IPEndPoint, Task>(_endPoint, _exitTcs.Task));
            _reportRetiredKeepAlive(
                Interlocked.Read(ref _keepAliveProbesSent),
                Interlocked.Read(ref _keepAliveProbesSucceeded),
                Interlocked.Read(ref _keepAliveProbesFailed),
                Interlocked.Read(ref _lastKeepAliveUtcTicks));
            _exitTcs.TrySetResult();
        }

        async Task CleanupCurrentSocketAsync()
        {
            _closingLocally = true;
            await CleanupSocketAsync(connection, readerDeadCts, readerTask);
            connection = null;
            stream = null;
            readerDeadCts = null;
            readerTask = null;
            Volatile.Write(ref _socketConnectedTicks, 0);
        }
    }

    private int CountActiveRealInFlight()
    {
        int count = 0;
        foreach (TcpQueryWorkItem item in _inFlight.Values)
        {
            if (!item.IsInternalProbe && !item.IsCancelled && !item.IsTimedOut)
            {
                count++;
            }
        }
        return count;
    }


#if DEBUG
    [LoggerMessage(
        Level = LogLevel.Trace,
        Message = "Writing upstream TCP DNS frame (UpstreamTxId={TxId}, Reused={Reused}, Length={Length}): {Hex}")]
    private partial void Log_WritingFrameTrace(string txId, bool reused, int length, string hex);

    [LoggerMessage(
        Level = LogLevel.Trace,
        Message = "Received upstream TCP response frame from {EndPoint} (UpstreamTxId={TxId}, Length={Length}): {Hex}")]
    private partial void Log_ReceivedFrameTrace(IPEndPoint endPoint, string txId, int length, string hex);
#endif

    [LoggerMessage(Level = LogLevel.Debug, Message = "Waiting for predecessor TCP worker on {EndPoint} to close its socket...")]
    private partial void Log_WaitingForPredecessor(IPEndPoint endPoint);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Skipping already canceled queued query item for {EndPoint}.")]
    private partial void Log_SkippingCanceledQuery(IPEndPoint endPoint);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Expired queued query item before TCP dispatch to {EndPoint}.")]
    private partial void Log_ExpiredQueuedQuery(IPEndPoint endPoint);

    [LoggerMessage(Level = LogLevel.Information, Message = "Failed to open upstream TCP socket to {EndPoint} ({Status}): {Message}")]
    private partial void Log_OpenSocketFailed(IPEndPoint endPoint, string status, string message);

    [LoggerMessage(Level = LogLevel.Information, Message = "Resetting suspect upstream TCP connection to {EndPoint} after {Timeouts} consecutive query timeouts.")]
    private partial void Log_ResettingSuspectConnection(IPEndPoint endPoint, int timeouts);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Exiting upstream TCP worker for {EndPoint} (no open socket and no pending work).")]
    private partial void Log_ExitingNoSocket(IPEndPoint endPoint);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Shutting down idle upstream TCP worker for {EndPoint} after {IdleMs}ms inactivity.")]
    private partial void Log_ExitingIdle(IPEndPoint endPoint, long idleMs);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Keep-alive probe detected dead/broken cached TCP socket to {EndPoint}; closing socket.")]
    private partial void Log_KeepAliveDetectedBrokenSocket(IPEndPoint endPoint);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Swept expired in-flight query TxId={TxId} from {EndPoint} (ConsecutiveTimeouts={Timeouts}).")]
    private partial void Log_SweptExpiredInFlight(string txId, IPEndPoint endPoint, int timeouts);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Opening upstream TCP connection to {EndPoint} (ConnectTimeout={TimeoutMs}ms)...")]
    private partial void Log_OpeningSocket(IPEndPoint endPoint, long timeoutMs);

    [LoggerMessage(Level = LogLevel.Debug, Message = "TCP keepalive socket option parameters unsupported on this OS.")]
    private partial void Log_KeepAliveOptionsUnsupported(Exception ex);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Connected upstream TCP socket {LocalEndPoint} -> {RemoteEndPoint}.")]
    private partial void Log_ConnectedSocket(EndPoint? localEndPoint, IPEndPoint remoteEndPoint);

    [LoggerMessage(Level = LogLevel.Information, Message = "Failed writing upstream TCP DNS frame (TxId={TxId}) to {EndPoint} ({ErrorType}): {Message}")]
    private partial void Log_WriteFrameFailed(string txId, IPEndPoint endPoint, string errorType, string message);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Sending RFC 8490 DSO KeepAlive probe (TxId={TxId}) to idle upstream {EndPoint}.")]
    private partial void Log_SendingDsoProbe(string txId, IPEndPoint endPoint);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Upstream {EndPoint} confirmed RFC 8490 DSO KeepAlive (ServerIdleMs={ServerIdleMs}, DsoIntervalMs={IntervalMs}).")]
    private partial void Log_DsoProbeConfirmed(IPEndPoint endPoint, long serverIdleMs, long intervalMs);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Upstream {EndPoint} rejected/does not support RFC 8490 DSO KeepAlive; caching DSO-unsupported status.")]
    private partial void Log_DsoProbeRejected(IPEndPoint endPoint);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Upstream {EndPoint} closed socket during DSO KeepAlive probe ({Reason}); caching DSO-unsupported status.")]
    private partial void Log_DsoProbeClosedSocket(IPEndPoint endPoint, string reason);

    [LoggerMessage(Level = LogLevel.Debug, Message = "DSO KeepAlive probe to {EndPoint} failed/timed out; caching DSO-unsupported status.")]
    private partial void Log_DsoProbeFailed(Exception ex, IPEndPoint endPoint);

    [LoggerMessage(Level = LogLevel.Debug, Message = "DSO KeepAlive probe to {EndPoint} timed out; caching DSO-unsupported status.")]
    private partial void Log_DsoProbeTimedOut(IPEndPoint endPoint);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Upstream {EndPoint} closed TCP connection cleanly (EOF).")]
    private partial void Log_UpstreamEof(IPEndPoint endPoint);

    [LoggerMessage(Level = LogLevel.Information, Message = "Upstream {EndPoint} sent invalid DNS TCP frame length {MsgLen} (< 12 bytes).")]
    private partial void Log_UpstreamInvalidFrameLength(IPEndPoint endPoint, ushort msgLen);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Ignored server-initiated upstream request frame (Opcode={Opcode}, TxId={TxId}) from {EndPoint}.")]
    private partial void Log_IgnoredServerRequest(byte opcode, string txId, IPEndPoint endPoint);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Dropped unsolicited/timed-out upstream TCP response (TxId={TxId}, Length={Length}) from {EndPoint}.")]
    private partial void Log_DroppedUnsolicitedFrame(string txId, int length, IPEndPoint endPoint);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Idle upstream TCP connection to {EndPoint} reset/closed by peer: {Message}")]
    private partial void Log_IdleSocketResetByPeer(IPEndPoint endPoint, string message);

    [LoggerMessage(Level = LogLevel.Information, Message = "Upstream TCP reader loop for {EndPoint} failed while {Count} queries were in flight ({ErrorType}): {Message}")]
    private partial void Log_ReaderLoopFailedWhileInFlight(IPEndPoint endPoint, int count, string errorType, string message);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Predecessor TCP worker completion threw benign exception.")]
    private partial void Log_PredecessorWaitException(Exception ex);
}
