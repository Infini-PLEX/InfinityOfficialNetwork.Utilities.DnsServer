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
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Transport;

/// <summary>
/// Dedicated background worker and unbounded <see cref="Channel{T}"/> owning strictly one cached TCP socket
/// to a single upstream <see cref="IPEndPoint"/>.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Multiplexes concurrent upstream queries cleanly over a single persistent TCP connection,
/// maintains connection liveness through OS TCP keepalive sockets plus RFC 8490 DSO probes or configurable
/// lightweight dummy DNS-over-TCP queries (<c>appsettings.json</c>), honors RFC 7828 idle signaling without
/// breaking local idle retention, and recycles hung connections after 2 consecutive query timeouts.
/// </para>
/// <para>
/// <b>Contract:</b> Re-applies each <see cref="TcpQueryWorkItem"/>'s captured client <see cref="DnsLogScope"/>
/// strictly within its dispatch/read window and executes all background worker/keep-alive loops under explicit
/// <c>ScopeType=Internal</c> scopes so no cross-request log contamination occurs.
/// </para>
/// </remarks>
internal sealed partial class TcpServerWorker
{
    private readonly IPEndPoint _endPoint;
    private readonly ConcurrentDictionary<IPEndPoint, TcpServerWorker> _registry;
    private readonly ConcurrentDictionary<IPEndPoint, Task> _drainingRegistry;
    private readonly Task? _predecessorCompletion;
    private readonly Action _markEndpointDsoUnsupported;
    private readonly DnsServerOptions _options;
    private readonly ILogger<TcpServerWorker> _logger;
    private readonly CancellationToken _poolShutdownToken;

    private readonly Channel<TcpQueryWorkItem> _channel = Channel.CreateUnbounded<TcpQueryWorkItem>(
        new UnboundedChannelOptions { SingleReader = true, SingleWriter = false });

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
    private long _queriesCompleted;
    private int _consecutiveTimeouts;
    private bool _dummyQueryUseEdns = true;
    private DsoSupportState _dsoState;
    private volatile bool _serverRequestedClose;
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
        DnsServerOptions options,
        ILogger<TcpServerWorker> logger,
        CancellationToken poolShutdownToken)
    {
        _endPoint = endPoint;
        _registry = registry;
        _drainingRegistry = drainingRegistry;
        _predecessorCompletion = predecessorCompletion;
        _markEndpointDsoUnsupported = markEndpointDsoUnsupported;
        _options = options;
        _logger = logger;
        _poolShutdownToken = poolShutdownToken;

        _localIdleTimeoutMs = Math.Max(1000L, (long)options.UpstreamTcp.IdleTimeout.TotalMilliseconds);
        _dsoKeepAliveIntervalMs = Math.Max(1000L, (long)options.UpstreamTcp.KeepAliveInterval.TotalMilliseconds);
        _dummyKeepAliveIntervalMs = Math.Max(1000L, (long)options.UpstreamTcp.DummyKeepAliveQueryInterval.TotalMilliseconds);
        _dsoState = initialDsoUnsupported ? DsoSupportState.Unsupported : DsoSupportState.Untested;
    }

    /// <summary>
    /// Starts the background <see cref="RunWorkerAsync"/> pump exactly once while suppressing caller <see cref="ExecutionContext"/> flow.
    /// </summary>
    public void EnsureStarted()
    {
        lock (_lifecycleLock)
        {
            if (_started || !_accepting || _poolShutdownToken.IsCancellationRequested)
            {
                if (!_started)
                {
                    _drainingRegistry.TryRemove(new KeyValuePair<IPEndPoint, Task>(_endPoint, _exitTcs.Task));
                    _exitTcs.TrySetResult();
                }
                return;
            }

            // Suppress ExecutionContext so the worker runs strictly under explicit internal/request scopes.
            _started = true;
            using (ExecutionContext.SuppressFlow())
            {
                _ = Task.Run(RunWorkerAsync);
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

            if (!_channel.Writer.TryWrite(item))
            {
                return false;
            }

            Interlocked.Exchange(ref _lastRealRequestTicks, Environment.TickCount64);
            return true;
        }
    }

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
                _channel.Writer.TryComplete();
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

        TcpClient? tcpClient = null;
        NetworkStream? stream = null;
        CancellationTokenSource? readerDeadCts = null;
        Task? readerTask = null;
        bool connectionUsedYet = false;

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
                // Drain all currently queued work items onto the cached TCP stream.
                while (_channel.Reader.TryRead(out TcpQueryWorkItem? item))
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
                        item.Completion.TrySetException(new TimeoutException(
                            $"Queued DNS-over-TCP query for {_endPoint} expired before dispatch."));
                        Log_ExpiredQueuedQuery(_endPoint);
                        continue;
                    }

                    Interlocked.Exchange(ref _lastRealRequestTicks, Environment.TickCount64);

                    // Open or reopen the TCP socket lazily when needed.
                    if (tcpClient is null || stream is null || (readerDeadCts?.IsCancellationRequested ?? true))
                    {
                        await CleanupSocketAsync(tcpClient, readerDeadCts, readerTask);
                        tcpClient = null;
                        stream = null;
                        readerDeadCts = null;
                        readerTask = null;

                        try
                        {
                            (tcpClient, stream) = await OpenSocketAsync(_poolShutdownToken);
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
                        catch (Exception ex)
                        {
                            Log_OpenSocketFailed(_endPoint, ex.GetType().Name, ex.Message);
                            item.Completion.TrySetException(ex);
                            continue;
                        }
                    }

                    item.WasReusedConnection = connectionUsedYet;
                    connectionUsedYet = true;

                    bool writeOk = await DispatchQueryItemAsync(stream, item, _poolShutdownToken);
                    if (!writeOk)
                    {
                        await CleanupSocketAsync(tcpClient, readerDeadCts, readerTask);
                        tcpClient = null;
                        stream = null;
                        readerDeadCts = null;
                        readerTask = null;
                    }
                    else
                    {
                        Interlocked.Exchange(ref _lastKeepAliveTicks, Environment.TickCount64);
                    }
                }

                // Sweep expired in-flight requests and recycle hung connections after 2 consecutive timeouts.
                SweepExpiredInFlightItems();

                if (tcpClient is not null &&
                    _inFlight.IsEmpty &&
                    Volatile.Read(ref _consecutiveTimeouts) >= 2)
                {
                    Log_ResettingSuspectConnection(_endPoint, Volatile.Read(ref _consecutiveTimeouts));
                    await CleanupSocketAsync(tcpClient, readerDeadCts, readerTask);
                    tcpClient = null;
                    stream = null;
                    readerDeadCts = null;
                    readerTask = null;
                    Volatile.Write(ref _consecutiveTimeouts, 0);
                }

                if (_serverRequestedClose && _inFlight.IsEmpty)
                {
                    BeginShutdown();
                    break;
                }

                if (readerDeadCts is { IsCancellationRequested: true })
                {
                    await CleanupSocketAsync(tcpClient, readerDeadCts, readerTask);
                    tcpClient = null;
                    stream = null;
                    readerDeadCts = null;
                    readerTask = null;
                }

                // Exit immediately if no live socket remains and no work is queued or in flight after having connected.
                if (tcpClient is null && _inFlight.IsEmpty && connectionUsedYet)
                {
                    lock (_lifecycleLock)
                    {
                        if (_channel.Reader.TryPeek(out _))
                        {
                            continue;
                        }

                        _accepting = false;
                        _channel.Writer.TryComplete();
                        _registry.TryRemove(new KeyValuePair<IPEndPoint, TcpServerWorker>(_endPoint, this));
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
                    lock (_lifecycleLock)
                    {
                        if (_channel.Reader.TryPeek(out _))
                        {
                            Interlocked.Exchange(ref _lastRealRequestTicks, Environment.TickCount64);
                            continue;
                        }

                        _accepting = false;
                        _channel.Writer.TryComplete();
                        _registry.TryRemove(new KeyValuePair<IPEndPoint, TcpServerWorker>(_endPoint, this));
                    }

                    Log_ExitingIdle(_endPoint, effectiveIdleTimeoutMs);
                    break;
                }

                // Determine active keep-alive probe mode (DSO or Dummy DNS query) and compute next timer wake deadline.
                (KeepAliveProbeMode probeMode, long probeIntervalMs) = GetKeepAliveProbeModeAndInterval(_dsoState);
                long keepAliveWaitMs = (tcpClient is not null && probeMode != KeepAliveProbeMode.None)
                    ? Math.Max(0, probeIntervalMs - (now - Interlocked.Read(ref _lastKeepAliveTicks)))
                    : long.MaxValue;

                long nextExpiryMs = long.MaxValue;
                foreach (TcpQueryWorkItem inflightItem in _inFlight.Values)
                {
                    long rem = Math.Max(50, inflightItem.DeadlineTicks - now);
                    if (rem < nextExpiryMs) nextExpiryMs = rem;
                }

                long waitMs = Math.Min(Math.Min(Math.Max(50, remainingIdleMs), Math.Max(50, keepAliveWaitMs)), nextExpiryMs);

                using var waitCts = readerDeadCts is not null
                    ? CancellationTokenSource.CreateLinkedTokenSource(_poolShutdownToken, readerDeadCts.Token)
                    : CancellationTokenSource.CreateLinkedTokenSource(_poolShutdownToken);
                waitCts.CancelAfter(TimeSpan.FromMilliseconds(Math.Min(waitMs, int.MaxValue)));

                try
                {
                    bool hasMore = await _channel.Reader.WaitToReadAsync(waitCts.Token);
                    if (!hasMore && _inFlight.IsEmpty)
                    {
                        break;
                    }
                }
                catch (OperationCanceledException)
                {
                    if (_poolShutdownToken.IsCancellationRequested)
                    {
                        break;
                    }

                    // Send due application-layer keep-alive probe (RFC 8490 DSO or configured Dummy DNS Query) while socket stays healthy.
                    if (tcpClient is not null &&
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
                                await CleanupSocketAsync(tcpClient, readerDeadCts, readerTask);
                                tcpClient = null;
                                stream = null;
                                readerDeadCts = null;
                                readerTask = null;
                            }
                        }
                    }
                }
            }
        }
        finally
        {
            // Drain remaining queued/in-flight callers safely and release all socket resources before signaling completion.
            BeginShutdown();

            while (_channel.Reader.TryRead(out TcpQueryWorkItem? leftover))
            {
                using IDisposable? leftoverScope = leftover.RequestScope is not null
                    ? _logger.BeginScope(leftover.RequestScope)
                    : null;

                if (!leftover.IsCancelled && !leftover.IsTimedOut)
                {
                    leftover.Completion.TrySetException(
                        new ConnectionBrokenException("TCP worker shut down before dispatching request."));
                }
            }

            FailAllInFlight(new ConnectionBrokenException("TCP worker terminated."));
            await CleanupSocketAsync(tcpClient, readerDeadCts, readerTask);

            _drainingRegistry.TryRemove(new KeyValuePair<IPEndPoint, Task>(_endPoint, _exitTcs.Task));
            _exitTcs.TrySetResult();
        }
    }

    /// <summary>
    /// Computes the effective local idle eviction timeout in milliseconds: keeps cached connections alive
    /// for <see cref="DnsUpstreamTcpOptions.IdleTimeout"/> while active probes are running, or caps by server
    /// timeout when no application-layer keep-alive is active.
    /// </summary>
    /// <param name="dsoState">Current DSO capability state for this endpoint.</param>
    /// <returns>Idle timeout threshold in milliseconds.</returns>
    private long GetEffectiveIdleTimeoutMs(DsoSupportState dsoState)
    {
        bool hasAppKeepAlive = (_options.UpstreamTcp.EnableDsoKeepAliveProbe && dsoState != DsoSupportState.Unsupported) ||
                               _options.UpstreamTcp.EnableDummyKeepAliveQuery;

        long serverIdle = Interlocked.Read(ref _serverIdleTimeoutMs);
        if (!hasAppKeepAlive && serverIdle > 0)
        {
            return Math.Min(_localIdleTimeoutMs, serverIdle);
        }

        return _localIdleTimeoutMs;
    }

    /// <summary>
    /// Selects the active keep-alive probing strategy (RFC 8490 DSO vs Dummy DNS Query) and computes
    /// the cadence clamped safely below any advertised server idle timeout.
    /// </summary>
    /// <param name="dsoState">Current endpoint DSO state.</param>
    /// <returns>Selected <see cref="KeepAliveProbeMode"/> and interval in milliseconds.</returns>
    private (KeepAliveProbeMode Mode, long IntervalMs) GetKeepAliveProbeModeAndInterval(DsoSupportState dsoState)
    {
        long baseInterval;
        KeepAliveProbeMode mode;

        if (_options.UpstreamTcp.EnableDsoKeepAliveProbe && dsoState != DsoSupportState.Unsupported)
        {
            mode = KeepAliveProbeMode.Rfc8490Dso;
            baseInterval = Interlocked.Read(ref _dsoKeepAliveIntervalMs);
        }
        else if (_options.UpstreamTcp.EnableDummyKeepAliveQuery)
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
                    item.Completion.TrySetException(new TimeoutException(
                        $"In-flight DNS-over-TCP query TxId=0x{kvp.Key:X4} to {_endPoint} expired."));
                    Log_SweptExpiredInFlight($"0x{kvp.Key:X4}", _endPoint, timeouts);
                }
            }
        }
    }

    /// <summary>
    /// Opens an outbound TCP connection to <see cref="_endPoint"/> with <c>NoDelay</c> and OS-level TCP keepalive
    /// timers configured to detect dead peers across NAT/firewall drops.
    /// </summary>
    /// <param name="shutdownToken">Pool cancellation token aborting pending connect attempts.</param>
    /// <returns>Connected <see cref="TcpClient"/> and its underlying <see cref="NetworkStream"/>.</returns>
    private async Task<(TcpClient Client, NetworkStream Stream)> OpenSocketAsync(CancellationToken shutdownToken)
    {
        Log_OpeningSocket(_endPoint, (long)Math.Round(_options.UpstreamTcp.ConnectTimeout.TotalMilliseconds));

        var tcpClient = new TcpClient(_endPoint.AddressFamily) { NoDelay = true };
        try
        {
            // Enable OS-level TCP keepalive probes (seconds) to detect silent half-open network drops.
            tcpClient.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
            try
            {
                tcpClient.Client.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, 15);
                tcpClient.Client.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, 5);
                tcpClient.Client.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveRetryCount, 3);
            }
            catch (Exception ex) when (ex is SocketException or PlatformNotSupportedException)
            {
                Log_KeepAliveOptionsUnsupported(ex);
            }

            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
            connectCts.CancelAfter(_options.UpstreamTcp.ConnectTimeout);

            await tcpClient.ConnectAsync(_endPoint.Address, _endPoint.Port, connectCts.Token);
            Log_ConnectedSocket(tcpClient.Client.LocalEndPoint, _endPoint);

            return (tcpClient, tcpClient.GetStream());
        }
        catch (OperationCanceledException) when (!shutdownToken.IsCancellationRequested)
        {
            tcpClient.Dispose();
            throw new TimeoutException($"Timed out connecting over TCP to {_endPoint}.");
        }
        catch
        {
            tcpClient.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Allocates a unique 16-bit upstream transaction ID, builds the DNS query wire payload, prepends the 2-byte
    /// RFC 1035 TCP length prefix, and writes the complete frame asynchronously to <paramref name="stream"/>.
    /// </summary>
    /// <param name="stream">Connected upstream TCP network stream.</param>
    /// <param name="item">Query work item to dispatch.</param>
    /// <param name="shutdownToken">Pool cancellation token.</param>
    /// <returns><see langword="true"/> if the write completed or item failed pre-write; <see langword="false"/> if the socket broke.</returns>
    private async Task<bool> DispatchQueryItemAsync(
        NetworkStream stream,
        TcpQueryWorkItem item,
        CancellationToken shutdownToken)
    {
        ushort txId = AllocateTxId(item);
        item.AssignedTxId = txId;

        byte[] payload;
        try
        {
            payload = item.BuildPayload(txId);
        }
        catch (Exception ex)
        {
            _inFlight.TryRemove(txId, out _);
            item.Completion.TrySetException(ex);
            return true;
        }

        if (payload.Length > ushort.MaxValue)
        {
            _inFlight.TryRemove(txId, out _);
            item.Completion.TrySetException(new ArgumentException("DNS query exceeds 65535-byte TCP limit."));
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
        catch (Exception ex)
        {
            _inFlight.TryRemove(txId, out _);
            Log_WriteFrameFailed($"0x{txId:X4}", _endPoint, ex.GetType().Name, ex.Message);
            item.Completion.TrySetException(new ConnectionBrokenException($"TCP write to {_endPoint} failed.", ex));
            return false;
        }
    }

    /// <summary>
    /// Executes an idle application-layer keep-alive probe over the cached TCP socket—either an RFC 8490 DSO KeepAlive
    /// TLV frame or a lightweight standard DNS-over-TCP dummy query (<c>RD=0</c>) configured via <c>appsettings.json</c>.
    /// </summary>
    /// <param name="stream">Active upstream TCP network stream.</param>
    /// <param name="mode">Selected probe mechanism (<see cref="KeepAliveProbeMode.Rfc8490Dso"/> or <see cref="KeepAliveProbeMode.DummyDnsQuery"/>).</param>
    /// <param name="dsoState">Current endpoint DSO state prior to sending.</param>
    /// <param name="shutdownToken">Pool cancellation token.</param>
    /// <returns>Updated <see cref="DsoSupportState"/> and a flag indicating whether the TCP socket appears dead/broken.</returns>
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
    /// <param name="stream">Active upstream TCP network stream.</param>
    /// <param name="dsoState">Current endpoint DSO support state.</param>
    /// <param name="shutdownToken">Pool shutdown cancellation token.</param>
    /// <returns>Updated <see cref="DsoSupportState"/> and whether the TCP socket broke during the DSO attempt.</returns>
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

        long probeTimeoutMs = Math.Clamp((long)_options.UpstreamTcp.QueryTimeout.TotalMilliseconds, 1000L, 4000L);
        var probeItem = new TcpQueryWorkItem(
            _ => Array.Empty<byte>(),
            TimeSpan.FromMilliseconds(probeTimeoutMs),
            Environment.TickCount64 + probeTimeoutMs,
            requestScope: null,
            new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously))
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
            // Build 24-byte RFC 8490 DSO KeepAlive message (Opcode=6, TLV=0x0001 KeepAlive, length=8) in a synchronous block.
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

            byte[] reply = await probeItem.Completion.Task.WaitAsync(cts.Token);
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
        catch (ConnectionBrokenException ex)
        {
            Log_DsoProbeClosedSocket(ex, _endPoint);
            _markEndpointDsoUnsupported();
            return (DsoSupportState.Unsupported, true);
        }
        catch (Exception ex) when (ex is IOException or SocketException or TimeoutException or OperationCanceledException)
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
    /// <param name="stream">Active upstream TCP network stream.</param>
    /// <param name="shutdownToken">Pool cancellation token.</param>
    /// <returns><see langword="true"/> if the socket failed or timed out and should be recycled; <see langword="false"/> if healthy.</returns>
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

        ushort qtype = DnsTypes.TryParseRecordType(_options.UpstreamTcp.DummyKeepAliveQueryType, out ushort parsedType)
            ? parsedType
            : (ushort)2;
        string qname = string.IsNullOrWhiteSpace(_options.UpstreamTcp.DummyKeepAliveQueryName) ? "." : _options.UpstreamTcp.DummyKeepAliveQueryName;
        var dummySpec = new DnsQuerySpec(qname, qtype, QClass: 1);

        long probeTimeoutMs = Math.Clamp((long)_options.UpstreamTcp.QueryTimeout.TotalMilliseconds, 1000L, 5000L);
        long startTicks = Environment.TickCount64;

        var probeItem = new TcpQueryWorkItem(
            id => DnsWireProtocol.BuildTcpDnsQuery(id, dummySpec, recursionDesired: false, includeEdns: _dummyQueryUseEdns, dnssecOk: false),
            TimeSpan.FromMilliseconds(probeTimeoutMs),
            startTicks + probeTimeoutMs,
            requestScope: null,
            new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously))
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
            byte[] payload = probeItem.BuildPayload(probeId);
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

            byte[] reply = await probeItem.Completion.Task.WaitAsync(cts.Token);
            DnsMessage parsed = DnsWireProtocol.ParseDnsResponse(reply, probeId, dummySpec, _logger);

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
        catch (Exception ex)
        {
            Log_DummyProbeFailed(ex, _endPoint, $"0x{probeId:X4}", ex.Message);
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
    /// <param name="stream">Connected upstream TCP network stream.</param>
    /// <param name="deadCts">Socket-lifetime cancellation source canceled on EOF, framing corruption, or disposal.</param>
    /// <returns>Task completing when the underlying TCP stream closes or fails.</returns>
    private async Task ReadResponseFramesLoopAsync(NetworkStream stream, CancellationTokenSource deadCts)
    {
        using IDisposable? workerScope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", nameof(TcpServerWorker) + ".Reader"),
            ("UpstreamWorker", _endPoint.ToString())));

        byte[] lenBuf = new byte[2];
        Exception? failure = null;

        try
        {
            while (!deadCts.IsCancellationRequested)
            {
                // Read 2-byte length prefix and handle clean remote FIN/EOF distinctly from mid-frame errors.
                bool gotHeader = await TcpStreamFraming.ReadExactOrCleanEofAsync(stream, lenBuf, deadCts.Token);
                if (!gotHeader)
                {
                    Log_UpstreamEof(_endPoint);
                    failure = new ConnectionBrokenException($"Upstream {_endPoint} closed TCP connection (EOF).");
                    break;
                }

                ushort msgLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
                if (msgLen < 12)
                {
                    Log_UpstreamInvalidFrameLength(_endPoint, msgLen);
                    failure = new InvalidDataException($"Invalid DNS TCP response length {msgLen} from {_endPoint}.");
                    break;
                }

                byte[] payload = new byte[msgLen];
                await TcpStreamFraming.ReadExactAsync(stream, payload, deadCts.Token);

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
                    item.Completion.TrySetResult(payload);
                }
                else
                {
                    Log_DroppedUnsolicitedFrame($"0x{respId:X4}", payload.Length, _endPoint);
                }
            }
        }
        catch (OperationCanceledException)
        {
            failure = new ConnectionBrokenException("TCP reader canceled.");
        }
        catch (Exception ex)
        {
            if (_inFlight.IsEmpty)
            {
                Log_IdleSocketResetByPeer(_endPoint, ex.Message);
            }
            else
            {
                Log_ReaderLoopFailedWhileInFlight(_endPoint, _inFlight.Count, ex.GetType().Name, ex.Message);
            }

            failure = ex is InvalidDataException
                ? ex
                : new ConnectionBrokenException($"TCP read from {_endPoint} failed.", ex);
        }
        finally
        {
            try { deadCts.Cancel(); } catch (ObjectDisposedException) { }
            FailAllInFlight(failure ?? new ConnectionBrokenException($"TCP reader for {_endPoint} exited."));
        }
    }

    /// <summary>
    /// Cryptographically allocates a collision-free 16-bit upstream transaction ID and registers <paramref name="item"/> in <see cref="_inFlight"/>.
    /// </summary>
    /// <param name="item">Query work item being dispatched.</param>
    /// <returns>Registered non-zero 16-bit transaction ID.</returns>
    private ushort AllocateTxId(TcpQueryWorkItem item)
    {
        for (int attempt = 0; attempt < 256; attempt++)
        {
            ushort id = (ushort)RandomNumberGenerator.GetInt32(1, ushort.MaxValue + 1);
            if (_inFlight.TryAdd(id, item))
            {
                return id;
            }
        }

        throw new InvalidOperationException($"Too many concurrent in-flight queries on worker {_endPoint}.");
    }

    /// <summary>
    /// Allocates an unused 16-bit transaction ID for an internal DSO or dummy keep-alive probe.
    /// </summary>
    /// <returns>Unused non-zero 16-bit ID, or <c>0</c> if contention prevents allocation.</returns>
    private ushort AllocateKeepAliveTxId()
    {
        for (int attempt = 0; attempt < 64; attempt++)
        {
            ushort id = (ushort)RandomNumberGenerator.GetInt32(1, ushort.MaxValue + 1);
            if (!_inFlight.ContainsKey(id)) return id;
        }
        return 0;
    }

    /// <summary>
    /// Fails every non-canceled, non-timed-out entry currently registered in <see cref="_inFlight"/> with <paramref name="ex"/>.
    /// </summary>
    /// <param name="ex">Terminal transport exception.</param>
    private void FailAllInFlight(Exception ex)
    {
        foreach (ushort id in _inFlight.Keys.ToArray())
        {
            if (_inFlight.TryRemove(id, out TcpQueryWorkItem? item) && !item.IsCancelled && !item.IsTimedOut)
            {
                using IDisposable? itemScope = item.RequestScope is not null
                    ? _logger.BeginScope(item.RequestScope)
                    : null;

                item.Completion.TrySetException(ex);
            }
        }
    }

    /// <summary>
    /// Cancels the reader loop, disposes the TCP client socket cleanly, and awaits reader task completion.
    /// </summary>
    /// <param name="client">Socket client instance to close, or <see langword="null"/>.</param>
    /// <param name="readerCts">Socket-lifetime cancellation source, or <see langword="null"/>.</param>
    /// <param name="readerTask">Active reader loop task to await, or <see langword="null"/>.</param>
    /// <returns>Completed task once cleanup finishes.</returns>
    private static async Task CleanupSocketAsync(
        TcpClient? client,
        CancellationTokenSource? readerCts,
        Task? readerTask)
    {
        try { readerCts?.Cancel(); } catch (ObjectDisposedException) { }
        try { client?.Dispose(); } catch (Exception ex) when (ex is ObjectDisposedException or SocketException or IOException) { }
        if (readerTask is not null)
        {
            try { await readerTask; } catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or IOException or SocketException) { }
        }
        try { readerCts?.Dispose(); } catch (ObjectDisposedException) { }
    }

    /// <summary>
    /// Tracks whether the remote upstream endpoint has confirmed or rejected RFC 8490 DSO KeepAlive.
    /// </summary>
    private enum DsoSupportState
    {
        Untested,
        Supported,
        Unsupported
    }

    /// <summary>
    /// Selects which application-layer keep-alive probe runs while the cached TCP connection is idle.
    /// </summary>
    private enum KeepAliveProbeMode
    {
        None,
        Rfc8490Dso,
        DummyDnsQuery
    }

#if DEBUG
    /// <summary>Logs outbound upstream TCP frame bytes at trace verbosity.</summary>
    [LoggerMessage(
        Level = LogLevel.Trace,
        Message = "Writing upstream TCP DNS frame (UpstreamTxId={TxId}, Reused={Reused}, Length={Length}): {Hex}")]
    private partial void Log_WritingFrameTrace(string txId, bool reused, int length, string hex);

    /// <summary>Logs inbound upstream TCP response frame bytes at trace verbosity.</summary>
    [LoggerMessage(
        Level = LogLevel.Trace,
        Message = "Received upstream TCP response frame from {EndPoint} (UpstreamTxId={TxId}, Length={Length}): {Hex}")]
    private partial void Log_ReceivedFrameTrace(IPEndPoint endPoint, string txId, int length, string hex);
#endif

    /// <summary>Logs awaiting closure of a draining predecessor worker before opening a replacement socket.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Waiting for predecessor TCP worker on {EndPoint} to close its socket...")]
    private partial void Log_WaitingForPredecessor(IPEndPoint endPoint);

    /// <summary>Logs skipping an already-canceled queued query work item.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Skipping already canceled queued query item for {EndPoint}.")]
    private partial void Log_SkippingCanceledQuery(IPEndPoint endPoint);

    /// <summary>Logs expiration of a queued query item prior to TCP dispatch.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Expired queued query item before TCP dispatch to {EndPoint}.")]
    private partial void Log_ExpiredQueuedQuery(IPEndPoint endPoint);

    /// <summary>Logs an upstream TCP socket connect failure at informational severity without noisy stack traces.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Failed to open upstream TCP socket to {EndPoint} ({ErrorType}): {Message}")]
    private partial void Log_OpenSocketFailed(IPEndPoint endPoint, string errorType, string message);

    /// <summary>Logs recycling a cached TCP connection after consecutive query timeouts.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Resetting suspect upstream TCP connection to {EndPoint} after {Timeouts} consecutive query timeouts.")]
    private partial void Log_ResettingSuspectConnection(IPEndPoint endPoint, int timeouts);

    /// <summary>Logs normal worker exit when no live socket or pending work remains.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Exiting upstream TCP worker for {EndPoint} (no open socket and no pending work).")]
    private partial void Log_ExitingNoSocket(IPEndPoint endPoint);

    /// <summary>Logs idle shutdown of an upstream TCP worker after exceeding configured inactivity timeout.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Shutting down idle upstream TCP worker for {EndPoint} after {IdleMs}ms inactivity.")]
    private partial void Log_ExitingIdle(IPEndPoint endPoint, long idleMs);

    /// <summary>Logs closure of a cached TCP socket detected broken by an application-layer keep-alive probe.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Keep-alive probe detected dead/broken cached TCP socket to {EndPoint}; closing socket.")]
    private partial void Log_KeepAliveDetectedBrokenSocket(IPEndPoint endPoint);

    /// <summary>Logs sweeping of an expired in-flight DNS-over-TCP query.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Swept expired in-flight query TxId={TxId} from {EndPoint} (ConsecutiveTimeouts={Timeouts}).")]
    private partial void Log_SweptExpiredInFlight(string txId, IPEndPoint endPoint, int timeouts);

    /// <summary>Logs initiation of an outbound TCP connect attempt.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Opening upstream TCP connection to {EndPoint} (ConnectTimeout={TimeoutMs}ms)...")]
    private partial void Log_OpeningSocket(IPEndPoint endPoint, long timeoutMs);

    /// <summary>Logs OS lack of support for granular TCP keep-alive socket parameters.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "TCP keepalive socket option parameters unsupported on this OS.")]
    private partial void Log_KeepAliveOptionsUnsupported(Exception ex);

    /// <summary>Logs successful establishment of an outbound upstream TCP connection.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Connected upstream TCP socket {LocalEndPoint} -> {RemoteEndPoint}.")]
    private partial void Log_ConnectedSocket(EndPoint? localEndPoint, IPEndPoint remoteEndPoint);

    /// <summary>Logs failure writing an outbound DNS-over-TCP frame at informational severity.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Failed writing upstream TCP DNS frame (TxId={TxId}) to {EndPoint} ({ErrorType}): {Message}")]
    private partial void Log_WriteFrameFailed(string txId, IPEndPoint endPoint, string errorType, string message);

    /// <summary>Logs dispatch of an RFC 8490 DSO KeepAlive probe.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Sending RFC 8490 DSO KeepAlive probe (TxId={TxId}) to idle upstream {EndPoint}.")]
    private partial void Log_SendingDsoProbe(string txId, IPEndPoint endPoint);

    /// <summary>Logs upstream confirmation of RFC 8490 DSO KeepAlive parameters.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Upstream {EndPoint} confirmed RFC 8490 DSO KeepAlive (ServerIdleMs={ServerIdleMs}, DsoIntervalMs={IntervalMs}).")]
    private partial void Log_DsoProbeConfirmed(IPEndPoint endPoint, long serverIdleMs, long intervalMs);

    /// <summary>Logs upstream rejection or non-support of RFC 8490 DSO KeepAlive.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Upstream {EndPoint} rejected/does not support RFC 8490 DSO KeepAlive; caching DSO-unsupported status.")]
    private partial void Log_DsoProbeRejected(IPEndPoint endPoint);

    /// <summary>Logs remote socket closure during an RFC 8490 DSO probe.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Upstream {EndPoint} closed socket during DSO KeepAlive probe; caching DSO-unsupported status.")]
    private partial void Log_DsoProbeClosedSocket(Exception ex, IPEndPoint endPoint);

    /// <summary>Logs timeout or socket failure during an RFC 8490 DSO probe.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "DSO KeepAlive probe to {EndPoint} failed/timed out; caching DSO-unsupported status.")]
    private partial void Log_DsoProbeFailed(Exception ex, IPEndPoint endPoint);

    /// <summary>Logs dispatch of a configured dummy DNS-over-TCP keep-alive probe.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Sending dummy keep-alive DNS query (TxId={TxId}, Name={QName}, Type={QType}, RD=false, EDNS={Edns}) to idle upstream {EndPoint}.")]
    private partial void Log_SendingDummyProbe(string txId, string qName, string qType, bool edns, IPEndPoint endPoint);

    /// <summary>Logs disabling EDNS0 on future dummy keep-alive probes for an endpoint after FORMERR/NOTIMP/BADVERS.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Disabling EDNS0 on future dummy keep-alive queries for {EndPoint} after RCode={RCode}.")]
    private partial void Log_DisablingDummyEdns(IPEndPoint endPoint, string rCode);

    /// <summary>Logs upstream RFC 7828 zero-timeout close notice received on a dummy keep-alive response.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Upstream {EndPoint} signaled RFC 7828 keepalive timeout=0 on dummy keep-alive reply; draining worker.")]
    private partial void Log_DummyRfc7828Close(IPEndPoint endPoint);

    /// <summary>Logs a healthy response to a dummy DNS-over-TCP keep-alive query.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Dummy keep-alive DNS reply from {EndPoint} (TxId={TxId}): RCode={RCode}, ResponseBytes={Bytes}, ServerIdleMs={ServerIdleMs}, ElapsedMs={ElapsedMs}.")]
    private partial void Log_DummyProbeReply(IPEndPoint endPoint, string txId, string rCode, int bytes, long serverIdleMs, long elapsedMs);

    /// <summary>Logs failure or timeout of a dummy keep-alive query probe.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Dummy keep-alive DNS query failed/timed out on cached TCP socket to {EndPoint} (TxId={TxId}): {Message}")]
    private partial void Log_DummyProbeFailed(Exception ex, IPEndPoint endPoint, string txId, string message);

    /// <summary>Logs clean remote FIN/EOF on an upstream TCP socket.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Upstream {EndPoint} closed TCP connection cleanly (EOF).")]
    private partial void Log_UpstreamEof(IPEndPoint endPoint);

    /// <summary>Logs receipt of a malformed sub-12-byte DNS-over-TCP frame from an upstream peer.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Upstream {EndPoint} sent invalid DNS TCP frame length {MsgLen} (< 12 bytes).")]
    private partial void Log_UpstreamInvalidFrameLength(IPEndPoint endPoint, ushort msgLen);

    /// <summary>Logs ignoring a non-response upstream DNS frame.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Ignored server-initiated upstream request frame (Opcode={Opcode}, TxId={TxId}) from {EndPoint}.")]
    private partial void Log_IgnoredServerRequest(byte opcode, string txId, IPEndPoint endPoint);

    /// <summary>Logs dropping an unsolicited or timed-out upstream response frame.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Dropped unsolicited/timed-out upstream TCP response (TxId={TxId}, Length={Length}) from {EndPoint}.")]
    private partial void Log_DroppedUnsolicitedFrame(string txId, int length, IPEndPoint endPoint);

    /// <summary>Logs idle upstream socket reset when no client queries are in flight.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Idle upstream TCP connection to {EndPoint} reset/closed by peer: {Message}")]
    private partial void Log_IdleSocketResetByPeer(IPEndPoint endPoint, string message);

    /// <summary>Logs upstream reader loop disconnect/error while queries were in flight at informational severity.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Upstream TCP reader loop for {EndPoint} failed while {Count} queries were in flight ({ErrorType}): {Message}")]
    private partial void Log_ReaderLoopFailedWhileInFlight(IPEndPoint endPoint, int count, string errorType, string message);

    /// <summary>Logs benign predecessor completion exceptions observed during worker chaining.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Predecessor TCP worker completion threw benign exception.")]
    private partial void Log_PredecessorWaitException(Exception ex);
}
