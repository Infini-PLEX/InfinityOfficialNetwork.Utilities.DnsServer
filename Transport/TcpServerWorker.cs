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
/// maintains connection liveness through OS TCP keepalive sockets plus RFC 8490 DSO probes or configurable
/// lightweight dummy DNS-over-TCP queries, learns adaptive keep-alive and idle timeouts via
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
    private readonly long _dummyKeepAliveIntervalMs;
    private long _lastRealRequestTicks = Environment.TickCount64;
    private long _lastKeepAliveTicks = Environment.TickCount64;
    private long _socketConnectedTicks;
    private long _queriesCompleted;
    private int _consecutiveTimeouts;
    private bool _dummyQueryUseEdns = true;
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
    /// <param name="healthManager">Shared upstream health manager supplying learned adaptive keep-alive timings.</param>
    /// <param name="options">Server configuration options providing timeouts and keep-alive/dummy query settings.</param>
    /// <param name="logger">Structured logger for this worker.</param>
    /// <param name="poolShutdownToken">Pool-wide shutdown cancellation token.</param>
    public TcpServerWorker(
        IPEndPoint endPoint,
        ConcurrentDictionary<IPEndPoint, TcpServerWorker> registry,
        ConcurrentDictionary<IPEndPoint, Task> drainingRegistry,
        Task? predecessorCompletion,
        bool initialDsoUnsupported,
        Action markEndpointDsoUnsupported,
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
        _healthManager = healthManager;
        _options = options;
        _logger = logger;
        _poolShutdownToken = poolShutdownToken;

        (long adaptiveIdleMs, long adaptiveKaMs, long adaptiveDummyMs) = healthManager.GetAdaptiveTcpTimings(endPoint);
        _localIdleTimeoutMs = adaptiveIdleMs;
        _dsoKeepAliveIntervalMs = adaptiveKaMs;
        _dummyKeepAliveIntervalMs = adaptiveDummyMs;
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

            bool prioritizeLive = item.IsLivePriority && _options.Upstream.Throttle.PrioritizeLiveRequestsInTcpPool;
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

        return new ConnectionSnapshot(
            new DnsServerKey(_endPoint.Address.ToString(), _endPoint.Port),
            _endPoint,
            accepting && !_serverRequestedClose,
            _serverRequestedClose,
            TimeSpan.FromMilliseconds(elapsed),
            IdleTimeout,
            _timeoutSource,
            Interlocked.Read(ref _queriesCompleted),
            _inFlight.Count);
    }

    private long GetCurrentSocketAgeMs()
    {
        long connectedTicks = Volatile.Read(ref _socketConnectedTicks);
        return connectedTicks > 0 ? Math.Max(0, Environment.TickCount64 - connectedTicks) : 0;
    }

    /// <summary>
    /// Main single-reader worker loop managing predecessor draining, lazy TCP socket establishment,
    /// query multiplexing, timeout sweeping, idle eviction, and keep-alive / dummy query probing.
    /// </summary>
    /// <returns>Task completing after full socket and channel teardown.</returns>
    private async Task RunWorkerAsync()
    {
        using IDisposable? workerScope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", nameof(TcpServerWorker)),
            ("UpstreamWorker", _endPoint.ToString())));

        Socket? socket = null;
        NetworkStream? stream = null;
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
                    if (socket is null || stream is null || (readerDeadCts?.IsCancellationRequested ?? true))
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
                        if (!openResult.IsSuccess || openResult.Socket is null || openResult.Stream is null)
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
                        socket = openResult.Socket;
                        stream = openResult.Stream;
                        Volatile.Write(ref _socketConnectedTicks, Environment.TickCount64);
                        readerDeadCts = CancellationTokenSource.CreateLinkedTokenSource(_poolShutdownToken);
                        NetworkStream capturedStream = stream;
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

                if (socket is not null &&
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
                if (socket is null && _inFlight.IsEmpty && (connectionUsedYet || attemptedConnect))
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

                // Determine active keep-alive probe mode (DSO or Dummy DNS query) and compute next timer wake deadline.
                (KeepAliveProbeMode probeMode, long probeIntervalMs) = GetKeepAliveProbeModeAndInterval(_dsoState);
                long keepAliveWaitMs = (socket is not null && probeMode != KeepAliveProbeMode.None)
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

                // Send due application-layer keep-alive probe (RFC 8490 DSO or configured Dummy DNS Query) while socket stays healthy.
                if (socket is not null &&
                    stream is not null &&
                    readerDeadCts is { IsCancellationRequested: false })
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
            _exitTcs.TrySetResult();
        }

        async Task CleanupCurrentSocketAsync()
        {
            _closingLocally = true;
            await CleanupSocketAsync(socket, stream, readerDeadCts, readerTask);
            socket = null;
            stream = null;
            readerDeadCts = null;
            readerTask = null;
            Volatile.Write(ref _socketConnectedTicks, 0);
        }
    }

    /// <summary>
    /// Computes the effective local idle eviction timeout in milliseconds: keeps cached connections alive
    /// for the learned idle timeout while active probes are running, or caps by server timeout when probing is disabled.
    /// </summary>
    /// <param name="dsoState">Current DSO capability state for this endpoint.</param>
    /// <returns>Idle timeout threshold in milliseconds.</returns>
    private long GetEffectiveIdleTimeoutMs(DsoSupportState dsoState)
    {
        bool hasAppKeepAlive = (_options.Upstream.KeepAlive.EnableDsoProbe && dsoState != DsoSupportState.Unsupported) ||
                               _options.Upstream.KeepAlive.EnableDummyQuery;

        long serverIdle = Interlocked.Read(ref _serverIdleTimeoutMs);
        if (!hasAppKeepAlive && serverIdle > 0)
        {
            return Math.Min(_localIdleTimeoutMs, serverIdle);
        }

        return _localIdleTimeoutMs;
    }

    /// <summary>
    /// Selects the active keep-alive probing strategy (RFC 8490 DSO vs Dummy DNS Query) and computes
    /// the cadence clamped safely below any advertised server idle timeout or shrunk adaptive idle limit.
    /// </summary>
    /// <param name="dsoState">Current endpoint DSO state.</param>
    /// <returns>Selected <see cref="KeepAliveProbeMode"/> and interval in milliseconds.</returns>
    private (KeepAliveProbeMode Mode, long IntervalMs) GetKeepAliveProbeModeAndInterval(DsoSupportState dsoState)
    {
        long baseInterval;
        KeepAliveProbeMode mode;

        if (_options.Upstream.KeepAlive.EnableDsoProbe && dsoState != DsoSupportState.Unsupported)
        {
            mode = KeepAliveProbeMode.Rfc8490Dso;
            baseInterval = Interlocked.Read(ref _dsoKeepAliveIntervalMs);
        }
        else if (_options.Upstream.KeepAlive.EnableDummyQuery)
        {
            mode = KeepAliveProbeMode.DummyDnsQuery;
            baseInterval = _dummyKeepAliveIntervalMs;
        }
        else
        {
            return (KeepAliveProbeMode.None, long.MaxValue);
        }

        // Clamp probe interval below 2/3 of any server-advertised idle timeout so probes precede server eviction.
        long serverIdle = Interlocked.Read(ref _serverIdleTimeoutMs);
        if (serverIdle > 0)
        {
            long serverSafeCadence = Math.Max(1000L, (serverIdle * 2L) / 3L);
            return (mode, Math.Min(baseInterval, serverSafeCadence));
        }

        return (mode, baseInterval);
    }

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

        Log_OpeningSocket(_endPoint, (long)Math.Round(_options.Upstream.ConnectTimeout.TotalMilliseconds));

        var socket = new Socket(_endPoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true
        };

        // Enable OS-level TCP keepalive probes (seconds) to detect silent half-open network drops.
        try
        {
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
            try
            {
                socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, 15);
                socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, 5);
                socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveRetryCount, 3);
            }
            catch (Exception ex) when (ex is SocketException or PlatformNotSupportedException)
            {
                Log_KeepAliveOptionsUnsupported(ex);
            }

            long connectTimeoutMs = Math.Max(100L, (long)_options.Upstream.ConnectTimeout.TotalMilliseconds);
            int abortReason = 0; // 1 = shutdown, 2 = timeout
            bool connectFinished = false;
            object gate = new();

            var tcs = new TaskCompletionSource<SocketError>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var saea = new SocketAsyncEventArgs { RemoteEndPoint = _endPoint };

            void OnCompleted(object? _, SocketAsyncEventArgs args)
            {
                lock (gate)
                {
                    connectFinished = true;
                }
                tcs.TrySetResult(args.SocketError);
            }

            saea.Completed += OnCompleted;
            try
            {
                void AbortConnect(int reason)
                {
                    lock (gate)
                    {
                        if (connectFinished)
                        {
                            return;
                        }
                        if (abortReason == 0)
                        {
                            abortReason = reason;
                        }
                        try { socket.Dispose(); } catch (ObjectDisposedException) { }
                    }
                }

                using var connectTimer = new Timer(
                    static s => ((Action<int>)s!)(2),
                    (Action<int>)AbortConnect,
                    TimeSpan.FromMilliseconds(Math.Min(connectTimeoutMs, int.MaxValue)),
                    Timeout.InfiniteTimeSpan);
                using CancellationTokenRegistration shutdownReg = shutdownToken.Register(
                    static s => ((Action<int>)s!)(1),
                    (Action<int>)AbortConnect);

                bool pending;
                lock (gate)
                {
                    if (abortReason != 0 || shutdownToken.IsCancellationRequested)
                    {
                        socket.Dispose();
                        return shutdownToken.IsCancellationRequested
                            ? new TcpSocketOpenResult(false, null, null, TcpWorkerExchangeStatus.PoolDisposed, null, $"TCP connect to {_endPoint} canceled during pool shutdown.")
                            : new TcpSocketOpenResult(false, null, null, TcpWorkerExchangeStatus.ConnectTimedOut, SocketError.TimedOut, $"Timed out connecting over TCP to {_endPoint}.");
                    }

                    pending = socket.ConnectAsync(saea);
                    if (!pending)
                    {
                        connectFinished = true;
                    }
                }

                SocketError connectErr = pending ? await tcs.Task : saea.SocketError;
                if (connectErr == SocketError.Success)
                {
                    Log_ConnectedSocket(socket.LocalEndPoint, _endPoint);
                    var netStream = new NetworkStream(socket, ownsSocket: true);
                    return new TcpSocketOpenResult(true, socket, netStream, TcpWorkerExchangeStatus.Success, null, null);
                }

                socket.Dispose();

                if (abortReason == 1 || shutdownToken.IsCancellationRequested)
                {
                    return new TcpSocketOpenResult(
                        false,
                        null,
                        null,
                        TcpWorkerExchangeStatus.PoolDisposed,
                        null,
                        $"TCP connect to {_endPoint} canceled during pool shutdown.");
                }

                if (abortReason == 2 || connectErr == SocketError.TimedOut)
                {
                    return new TcpSocketOpenResult(
                        false,
                        null,
                        null,
                        TcpWorkerExchangeStatus.ConnectTimedOut,
                        SocketError.TimedOut,
                        $"Timed out connecting over TCP to {_endPoint}.");
                }

                TcpWorkerExchangeStatus status = connectErr is SocketError.ConnectionRefused or SocketError.ConnectionReset
                    ? TcpWorkerExchangeStatus.ConnectRefused
                    : TcpWorkerExchangeStatus.ConnectFailed;
                return new TcpSocketOpenResult(
                    false,
                    null,
                    null,
                    status,
                    connectErr,
                    $"TCP connect to {_endPoint} failed ({connectErr}).");
            }
            finally
            {
                saea.Completed -= OnCompleted;
            }
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException or PlatformNotSupportedException)
        {
            socket.Dispose();
            return new TcpSocketOpenResult(
                false,
                null,
                null,
                TcpWorkerExchangeStatus.ConnectFailed,
                (ex as SocketException)?.SocketErrorCode,
                $"TCP connect to {_endPoint} failed ({ex.GetType().Name}): {ex.Message}");
        }
    }

    /// <summary>
    /// Allocates a unique 16-bit upstream transaction ID, builds the DNS query wire payload, prepends the 2-byte
    /// RFC 1035 TCP length prefix, and writes the complete frame asynchronously to <paramref name="stream"/>.
    /// </summary>
    private async Task<bool> DispatchQueryItemAsync(
        NetworkStream stream,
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
    /// Executes an idle application-layer keep-alive probe over the cached TCP socket—either an RFC 8490 DSO KeepAlive
    /// TLV frame or a lightweight standard DNS-over-TCP dummy query (<c>RD=0</c>).
    /// </summary>
    private async Task<(DsoSupportState NextDsoState, bool SocketBroken)> SendKeepAliveProbeAsync(
        NetworkStream stream,
        KeepAliveProbeMode mode,
        DsoSupportState dsoState,
        CancellationToken shutdownToken)
    {
        if (mode == KeepAliveProbeMode.Rfc8490Dso)
        {
            return await SendDsoKeepAliveProbeAsync(stream, dsoState, shutdownToken);
        }

        if (mode == KeepAliveProbeMode.DummyDnsQuery)
        {
            bool dummyBroken = await SendDummyQueryKeepAliveAsync(stream, shutdownToken);
            return (dsoState, dummyBroken);
        }

        return (dsoState, false);
    }

    /// <summary>
    /// Sends an RFC 8490 DNS Stateful Operations (DSO, <c>Opcode=6</c>) KeepAlive TLV frame, persisting
    /// DSO-unsupported status into the pool cache if the remote rejects or drops DSO.
    /// </summary>
    private async Task<(DsoSupportState NextDsoState, bool SocketBroken)> SendDsoKeepAliveProbeAsync(
        NetworkStream stream,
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

                    Log_DsoProbeConfirmed(_endPoint, Interlocked.Read(ref _serverIdleTimeoutMs), Interlocked.Read(ref _dsoKeepAliveIntervalMs));
                    return (DsoSupportState.Supported, false);
                }
            }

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

            Log_DsoProbeFailed(ex, _endPoint);
            _markEndpointDsoUnsupported();
            return (DsoSupportState.Unsupported, ex is IOException or SocketException);
        }
        finally
        {
            _inFlight.TryRemove(probeId, out _);
        }
    }

    /// <summary>
    /// Sends a lightweight configured dummy DNS-over-TCP query (<c>RD=0</c>) on an idle cached TCP connection
    /// to reset upstream DNS inactivity timers, negotiate RFC 7828 keepalive parameters, and detect half-open sockets.
    /// </summary>
    private async Task<bool> SendDummyQueryKeepAliveAsync(NetworkStream stream, CancellationToken shutdownToken)
    {
        using IDisposable? probeScope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", "TcpKeepAliveProbe"),
            ("ProbeType", "DummyDnsQuery")));

        ushort probeId = AllocateKeepAliveTxId();
        if (probeId == 0)
        {
            return false;
        }

        ushort qtype = DnsTypes.TryParseRecordType(_options.Upstream.KeepAlive.DummyQueryType, out ushort parsedType)
            ? parsedType
            : (ushort)2;
        string qname = string.IsNullOrWhiteSpace(_options.Upstream.KeepAlive.DummyQueryName) ? "." : _options.Upstream.KeepAlive.DummyQueryName;
        var dummySpec = new DnsQuerySpec(qname, qtype, QClass: 1);

        long probeTimeoutMs = Math.Clamp((long)_options.Upstream.QueryTimeout.TotalMilliseconds, 1000L, 5000L);
        long startTicks = Environment.TickCount64;

        var probeItem = new TcpQueryWorkItem(
            id => DnsWireProtocol.TryBuildTcpDnsQuery(id, dummySpec, recursionDesired: false, includeEdns: _dummyQueryUseEdns, dnssecOk: false).Value,
            TimeSpan.FromMilliseconds(probeTimeoutMs),
            startTicks + probeTimeoutMs,
            requestScope: null,
            new TaskCompletionSource<TcpWorkerExchangeResult>(TaskCreationOptions.RunContinuationsAsynchronously))
        {
            AssignedTxId = probeId,
            IsInternalProbe = true
        };

        if (!_inFlight.TryAdd(probeId, probeItem))
        {
            return false;
        }

        try
        {
            byte[]? payload = probeItem.BuildPayload(probeId);
            if (payload is null)
            {
                return false;
            }

            byte[] framed = new byte[2 + payload.Length];
            BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)payload.Length);
            payload.CopyTo(framed.AsSpan(2));

            Log_SendingDummyProbe(
                $"0x{probeId:X4}",
                dummySpec.DomainName,
                DnsTypes.FormatRecordType(dummySpec.QType),
                _dummyQueryUseEdns,
                _endPoint);

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
            cts.CancelAfter(TimeSpan.FromMilliseconds(probeTimeoutMs));

            await stream.WriteAsync(framed, cts.Token);
            await stream.FlushAsync(cts.Token);

            (bool timedOutOrCanceled, TcpWorkerExchangeResult? waitedProbeRes) =
                await WaitForProbeCompletionAsync(probeItem.Completion.Task, probeTimeoutMs, shutdownToken);
            if (timedOutOrCanceled || !waitedProbeRes.HasValue)
            {
                if (shutdownToken.IsCancellationRequested)
                {
                    return false;
                }

                Log_DummyProbeFailed(_endPoint, $"0x{probeId:X4}", "Dummy keep-alive query timed out.");
                return true;
            }

            TcpWorkerExchangeResult probeRes = waitedProbeRes.Value;
            if (!probeRes.IsSuccess || probeRes.Payload is null)
            {
                Log_DummyProbeFailed(_endPoint, $"0x{probeId:X4}", probeRes.ErrorMessage ?? probeRes.Status.ToString());
                return true;
            }

            byte[] reply = probeRes.Payload;
            WireParseResult<DnsMessage> parseResult = DnsWireProtocol.TryParseDnsResponse(reply, probeId, dummySpec, _logger);
            if (!parseResult.IsSuccess || parseResult.Value is not { } parsed)
            {
                Log_DummyProbeFailed(_endPoint, $"0x{probeId:X4}", parseResult.ErrorMessage ?? "Malformed dummy probe response.");
                return true;
            }

            uint rcode = parsed.EffectiveResponseCode;
            if (_dummyQueryUseEdns && ((parsed.EdnsInfo is null && rcode is 1 or 4) || rcode == 16))
            {
                _dummyQueryUseEdns = false;
                Log_DisablingDummyEdns(_endPoint, DnsTypes.FormatRCode(rcode));
            }

            if (parsed.EdnsInfo?.KeepaliveTimeoutCs is ushort timeoutUnits)
            {
                if (timeoutUnits == 0)
                {
                    Log_DummyRfc7828Close(_endPoint);
                    NotifyServerRequestedClose();
                }
                else
                {
                    TimeSpan negotiated = TimeSpan.FromMilliseconds(timeoutUnits * 100.0);
                    UpdateServerIdleTimeout(negotiated, "RFC7828-Negotiated");
                }
            }

            long elapsedMs = Math.Max(0, Environment.TickCount64 - startTicks);
            Log_DummyProbeReply(
                _endPoint,
                $"0x{probeId:X4}",
                DnsTypes.FormatRCode(rcode),
                reply.Length,
                Interlocked.Read(ref _serverIdleTimeoutMs),
                elapsedMs);

            return false;
        }
        catch (OperationCanceledException) when (shutdownToken.IsCancellationRequested)
        {
            return false;
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException or OperationCanceledException)
        {
            Log_DummyProbeFailed(_endPoint, $"0x{probeId:X4}", ex.Message);
            if (!_closingLocally && !_serverRequestedClose && !_poolShutdownToken.IsCancellationRequested && ex is IOException or SocketException)
            {
                SocketError? sockErr = (ex as SocketException)?.SocketErrorCode ?? (ex.InnerException as SocketException)?.SocketErrorCode;
                _healthManager.RecordTcpTransportFault(
                    _endPoint,
                    TcpWorkerExchangeStatus.ConnectionBroken,
                    sockErr,
                    GetCurrentSocketAgeMs());
            }
            return true;
        }
        finally
        {
            _inFlight.TryRemove(probeId, out _);
        }
    }

    /// <summary>
    /// Continuously reads length-prefixed upstream DNS-over-TCP response frames and dispatches each payload
    /// to its matching <see cref="TcpQueryWorkItem"/> inside <see cref="_inFlight"/> by 16-bit transaction ID.
    /// </summary>
    private async Task ReadResponseFramesLoopAsync(NetworkStream stream, CancellationTokenSource deadCts)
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
                    peerInitiatedDrop = !_closingLocally && !_serverRequestedClose && !_poolShutdownToken.IsCancellationRequested;
                    terminalFailure = TcpWorkerExchangeResult.Failed(
                        TcpWorkerExchangeStatus.ConnectionBroken,
                        $"Upstream {_endPoint} closed TCP connection (EOF).",
                        socketAgeMs: ageMs);
                    break;
                }
                if (headerRead.Status == TcpFrameReadStatus.Canceled)
                {
                    terminalFailure = TcpWorkerExchangeResult.Failed(
                        TcpWorkerExchangeStatus.ConnectionBroken,
                        "TCP reader canceled.",
                        socketAgeMs: GetCurrentSocketAgeMs());
                    break;
                }
                if (headerRead.Status != TcpFrameReadStatus.Success)
                {
                    long ageMs = GetCurrentSocketAgeMs();
                    peerInitiatedDrop = !_closingLocally && !_poolShutdownToken.IsCancellationRequested;
                    terminalFailure = TcpWorkerExchangeResult.Failed(
                        TcpWorkerExchangeStatus.ConnectionBroken,
                        headerRead.ErrorMessage ?? $"TCP header read from {_endPoint} failed.",
                        headerRead.SocketErrorCode,
                        socketAgeMs: ageMs);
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
                        socketAgeMs: GetCurrentSocketAgeMs());
                    break;
                }
                if (bodyRead.Status != TcpFrameReadStatus.Success)
                {
                    long ageMs = GetCurrentSocketAgeMs();
                    peerInitiatedDrop = !_closingLocally && !_poolShutdownToken.IsCancellationRequested;
                    string reason = bodyRead.ErrorMessage ?? $"TCP payload read from {_endPoint} failed.";
                    if (_inFlight.IsEmpty)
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
                        socketAgeMs: ageMs);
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
                terminalFailure is { } failInfo &&
                !_inFlight.Values.Any(static item => !item.IsInternalProbe))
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
                socketAgeMs: GetCurrentSocketAgeMs()));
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

    private static async Task CleanupSocketAsync(
        Socket? socket,
        NetworkStream? stream,
        CancellationTokenSource? readerCts,
        Task? readerTask)
    {
        try { readerCts?.Cancel(); } catch (ObjectDisposedException) { }
        try { stream?.Dispose(); } catch (Exception ex) when (ex is ObjectDisposedException or SocketException or IOException) { }
        try { socket?.Dispose(); } catch (Exception ex) when (ex is ObjectDisposedException or SocketException or IOException) { }
        if (readerTask is not null)
        {
            try { await readerTask; } catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or IOException or SocketException) { }
        }
        try { readerCts?.Dispose(); } catch (ObjectDisposedException) { }
    }

    private readonly record struct TcpSocketOpenResult(
        bool IsSuccess,
        Socket? Socket,
        NetworkStream? Stream,
        TcpWorkerExchangeStatus FailureStatus,
        SocketError? SocketErrorCode,
        string? ErrorMessage);

    private enum DsoSupportState
    {
        Untested,
        Supported,
        Unsupported
    }

    private enum KeepAliveProbeMode
    {
        None,
        Rfc8490Dso,
        DummyDnsQuery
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

    [LoggerMessage(Level = LogLevel.Debug, Message = "Sending dummy keep-alive DNS query (TxId={TxId}, Name={QName}, Type={QType}, RD=false, EDNS={Edns}) to idle upstream {EndPoint}.")]
    private partial void Log_SendingDummyProbe(string txId, string qName, string qType, bool edns, IPEndPoint endPoint);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Disabling EDNS0 on future dummy keep-alive queries for {EndPoint} after RCode={RCode}.")]
    private partial void Log_DisablingDummyEdns(IPEndPoint endPoint, string rCode);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Upstream {EndPoint} signaled RFC 7828 keepalive timeout=0 on dummy keep-alive reply; draining worker.")]
    private partial void Log_DummyRfc7828Close(IPEndPoint endPoint);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Dummy keep-alive DNS reply from {EndPoint} (TxId={TxId}): RCode={RCode}, ResponseBytes={Bytes}, ServerIdleMs={ServerIdleMs}, ElapsedMs={ElapsedMs}.")]
    private partial void Log_DummyProbeReply(IPEndPoint endPoint, string txId, string rCode, int bytes, long serverIdleMs, long elapsedMs);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Dummy keep-alive DNS query failed/timed out on cached TCP socket to {EndPoint} (TxId={TxId}): {Reason}")]
    private partial void Log_DummyProbeFailed(IPEndPoint endPoint, string txId, string reason);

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
