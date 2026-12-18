#nullable enable

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Hosting;

/// <summary>
/// Hosted service operating concurrent, non-blocking UDP and TCP DNS client listeners and dispatching
/// validated incoming client queries to <see cref="IDnsRecursiveResolver"/> in parallel.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Accepts client DNS requests over UDP and RFC 1035/7766 framed TCP, enforces client-side
/// protocol conformance (Opcode, EDNS version, RFC 7828 TCP keepalive validation, concurrency limits),
/// and serializes wire-compliant responses. Upstream resolution uses UDP-first transport with persistent TCP fallback via <see cref="IDnsRecursiveResolver"/>.
/// </para>
/// <para>
/// <b>Contract:</b> All lifecycle and accept-loop events execute under an explicit <c>Internal</c> log scope,
/// while every accepted client request receives an isolated <c>Request</c> scope carrying <c>RequestId</c>,
/// <c>Transport</c>, <c>ClientEndPoint</c>, and DNS query attributes without inheriting loop scopes.
/// Per-TCP-connection synchronization primitives (<see cref="SemaphoreSlim"/>, <see cref="NetworkStream"/>,
/// <see cref="TcpClient"/>) are reference-counted across active pipelined frame handlers so shutdown never causes
/// premature <see cref="ObjectDisposedException"/> races.
/// </para>
/// </remarks>
internal sealed partial class DnsServerHost : IHostedService, IAsyncDisposable
{
    private readonly DnsServerOptions _options;
    private readonly IPAddress _bindIp;
    private readonly IDnsRecursiveResolver _resolver;
    private readonly DnsTrafficAnomalyModeler _anomalyModeler;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly DnsServerRuntimeControl _runtimeControl;
    private readonly ILogger<DnsServerHost> _logger;

    private readonly SemaphoreSlim _clientConcurrencyLimit;
    private readonly SemaphoreSlim _tcpConnectionLimit;
    private readonly CancellationTokenSource _serverCts = new();
    private readonly ConcurrentDictionary<Task, byte> _activeTasks = new();

    private Socket? _udpSocket;
    private TcpListener? _tcpListener;
    private Task? _udpAcceptTask;
    private Task? _tcpAcceptTask;
    private Timer? _testTimeoutTimer;
    private long _nextRequestSeq;
    private long _nextTcpConnSeq;
    private int _disposeState;

    /// <summary>
    /// Initializes a new <see cref="DnsServerHost"/> with configured listener options, resolver service, anomaly modeler, lifetime control, and structured logger.
    /// </summary>
    /// <param name="options">Validated DNS server configuration options.</param>
    /// <param name="resolver">Recursive/upstream resolver handling client DNS questions.</param>
    /// <param name="anomalyModeler">Statistical EWMA traffic anomaly modeler gating malformed packet floods.</param>
    /// <param name="lifetime">Host application lifetime used for clean test-timeout and <c>0.0.0.0</c> sentinel shutdowns.</param>
    /// <param name="runtimeControl">Startup runtime control describing test mode, timeout, log file, and request logging toggle.</param>
    /// <param name="logger">Structured logger for listener lifecycle and per-request telemetry.</param>
    /// <exception cref="ArgumentNullException">Thrown when any constructor dependency is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <see cref="DnsListenerOptions.BindHost"/> is not a parseable IP address.</exception>
    public DnsServerHost(
        IOptions<DnsServerOptions> options,
        IDnsRecursiveResolver resolver,
        DnsTrafficAnomalyModeler anomalyModeler,
        IHostApplicationLifetime lifetime,
        DnsServerRuntimeControl runtimeControl,
        ILogger<DnsServerHost> logger)
    {
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _resolver = resolver ?? throw new ArgumentNullException(nameof(resolver));
        _anomalyModeler = anomalyModeler ?? throw new ArgumentNullException(nameof(anomalyModeler));
        _lifetime = lifetime ?? throw new ArgumentNullException(nameof(lifetime));
        _runtimeControl = runtimeControl ?? throw new ArgumentNullException(nameof(runtimeControl));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));

        if (!IPAddress.TryParse(_options.Listener.BindHost, out IPAddress? parsedIp))
        {
            throw new ArgumentException($"Bind host '{_options.Listener.BindHost}' must be a valid IP address.", nameof(options));
        }

        if (parsedIp.IsIPv4MappedToIPv6)
        {
            parsedIp = parsedIp.MapToIPv4();
        }

        if (!_options.EnableIPv6 && parsedIp.Equals(IPAddress.IPv6Any))
        {
            parsedIp = IPAddress.Any;
        }

        _bindIp = parsedIp;
        _clientConcurrencyLimit = new SemaphoreSlim(_options.Listener.MaxConcurrentClientHandlers, _options.Listener.MaxConcurrentClientHandlers);
        _tcpConnectionLimit = new SemaphoreSlim(_options.Listener.MaxConcurrentTcpConnections, _options.Listener.MaxConcurrentTcpConnections);
    }

    /// <summary>
    /// Binds both UDP and TCP DNS server sockets, launches asynchronous accept loops with suppressed execution-context flow,
    /// and arms the test-mode timeout timer when running under <c>--test</c>.
    /// </summary>
    /// <param name="cancellationToken">Host startup cancellation token.</param>
    /// <returns>Completed task once sockets are bound and accept loops have started.</returns>
    /// <exception cref="ObjectDisposedException">Thrown if called after <see cref="StopAsync"/> or <see cref="DisposeAsync"/>.</exception>
    public Task StartAsync(CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _disposeState) != 0)
        {
            throw new ObjectDisposedException(nameof(DnsServerHost));
        }

        using IDisposable? scope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", $"{nameof(DnsServerHost)}.Start"),
            ("Service", nameof(DnsServerHost)),
            ("BindIp", _bindIp.ToString()),
            ("UdpPort", _options.Listener.UdpPort),
            ("TcpPort", _options.Listener.TcpPort)));

        Log_BindingListeners();

        // Bind UDP datagram listener socket with DualMode on IPv6Any and Windows ICMP ConnReset suppression.
        var udpSocket = new Socket(_bindIp.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            if (_options.EnableIPv6 && _bindIp.Equals(IPAddress.IPv6Any))
            {
                udpSocket.DualMode = true;
                Log_UdpDualModeEnabled();
            }

            if (OperatingSystem.IsWindows())
            {
                const int sioUdpConnReset = -1744830452;
                udpSocket.IOControl((IOControlCode)sioUdpConnReset, new byte[] { 0 }, null);
                Log_WindowsUdpConnResetDisabled();
            }

            udpSocket.Bind(new IPEndPoint(_bindIp, _options.Listener.UdpPort));
            _udpSocket = udpSocket;
            Log_UdpListenerBound(udpSocket.LocalEndPoint);
        }
        catch (Exception ex)
        {
            Log_UdpBindFailed(ex, _bindIp, _options.Listener.UdpPort);
            udpSocket.Dispose();
            throw;
        }

        // Bind TCP stream listener socket and clean up UDP if TCP binding fails.
        var tcpListener = new TcpListener(_bindIp, _options.Listener.TcpPort);
        try
        {
            if (_options.EnableIPv6 && _bindIp.Equals(IPAddress.IPv6Any))
            {
                tcpListener.Server.DualMode = true;
                Log_TcpDualModeEnabled();
            }

            tcpListener.Server.NoDelay = true;
            tcpListener.Start(backlog: 512);
            _tcpListener = tcpListener;
            Log_TcpListenerBound(tcpListener.LocalEndpoint);
        }
        catch (Exception ex)
        {
            Log_TcpBindFailed(ex, _bindIp, _options.Listener.TcpPort);
            tcpListener.Stop();
            tcpListener.Dispose();
            _udpSocket.Dispose();
            _udpSocket = null;
            throw;
        }

        // Suppress StartAsync scope inheritance so accept loops start with clean execution contexts.
        using (ExecutionContext.SuppressFlow())
        {
            _udpAcceptTask = Task.Run(() => RunUdpAcceptLoopAsync(_serverCts.Token), CancellationToken.None);
            _tcpAcceptTask = Task.Run(() => RunTcpAcceptLoopAsync(_serverCts.Token), CancellationToken.None);
        }

        Log_AcceptLoopsStarted();

        // Arm automatic clean host shutdown timer when --test / --timeout is active.
        if (_runtimeControl.IsTestMode && _runtimeControl.TestTimeout is TimeSpan testTimeout)
        {
            _testTimeoutTimer = new Timer(
                _ => TriggerTestTimeoutShutdown(testTimeout),
                state: null,
                dueTime: testTimeout,
                period: Timeout.InfiniteTimeSpan);

            Log_TestTimeoutArmed(testTimeout.ToString());
        }

        return Task.CompletedTask;
    }

    /// <summary>
    /// Initiates clean host shutdown when the <c>--test</c> timeout timer expires under an explicit <c>Internal</c> log scope.
    /// </summary>
    /// <param name="testTimeout">Elapsed configured test timeout duration.</param>
    private void TriggerTestTimeoutShutdown(TimeSpan testTimeout)
    {
        if (Volatile.Read(ref _disposeState) != 0)
        {
            return;
        }

        using IDisposable? scope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", "TestTimeout"),
            ("Timeout", testTimeout.ToString())));

        Log_TestTimeoutElapsed(testTimeout.ToString());
        try
        {
            _lifetime.StopApplication();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    /// <summary>
    /// Cancels accept loops, disposes test timers, closes listening sockets, and drains active UDP/TCP client handlers up to 5 seconds.
    /// </summary>
    /// <param name="cancellationToken">Host shutdown deadline token.</param>
    /// <returns>A task that completes when listeners are stopped and active tasks have drained or timed out.</returns>
    public async Task StopAsync(CancellationToken cancellationToken)
    {
        if (Interlocked.Exchange(ref _disposeState, 1) != 0)
        {
            return;
        }

        _testTimeoutTimer?.Dispose();
        _testTimeoutTimer = null;

        using IDisposable? scope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", $"{nameof(DnsServerHost)}.Stop"),
            ("Service", nameof(DnsServerHost)),
            ("Phase", "Shutdown")));

        Log_StoppingListeners(_activeTasks.Count);
        _serverCts.Cancel();

        // Close sockets so pending ReceiveFromAsync / AcceptTcpClientAsync unblock promptly.
        try { _udpSocket?.Dispose(); } catch (Exception ex) { Log_CloseUdpSocketException(ex); }
        try
        {
            _tcpListener?.Stop();
            _tcpListener?.Dispose();
        }
        catch (Exception ex) { Log_CloseTcpListenerException(ex); }

        if (_udpAcceptTask is not null)
        {
            try { await _udpAcceptTask; } catch (Exception ex) { Log_UdpAcceptLoopShutdownException(ex); }
        }
        if (_tcpAcceptTask is not null)
        {
            try { await _tcpAcceptTask; } catch (Exception ex) { Log_TcpAcceptLoopShutdownException(ex); }
        }

        // Wait up to 5s for tracked background request/connection tasks to complete cleanly.
        Task[] remaining = _activeTasks.Keys.ToArray();
        if (remaining.Length > 0)
        {
            Log_WaitingForInFlightHandlers(remaining.Length);
            Task allTasks = Task.WhenAll(remaining);
            Task delayTask = UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromSeconds(5), cancellationToken);
            Task winner = await Task.WhenAny(allTasks, delayTask);
            if (winner == allTasks && allTasks.IsCompletedSuccessfully)
            {
                Log_AllHandlersCompleted();
            }
            else
            {
                if (winner == allTasks)
                {
                    _ = allTasks.Exception;
                }
                Log_TimedOutWaitingHandlers(remaining.Count(static t => !t.IsCompleted));
            }
        }
    }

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

        Socket udpSocket = _udpSocket!;
        byte[] recvBuffer = new byte[65535];
        EndPoint anyRemote = new IPEndPoint(_bindIp.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);

        Log_UdpAcceptLoopActive(udpSocket.LocalEndPoint);

        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                SocketReceiveFromResult result = await udpSocket.ReceiveFromAsync(
                    recvBuffer,
                    SocketFlags.None,
                    anyRemote,
                    cancellationToken);

                if (result.ReceivedBytes <= 0 || result.RemoteEndPoint is not IPEndPoint clientEndPoint)
                {
                    continue;
                }

                long reqId = Interlocked.Increment(ref _nextRequestSeq);
                if (!IsValidClientSourceEndPoint(clientEndPoint))
                {
                    if (_runtimeControl.EnableRequestLogging)
                    {
                        Log_DroppedInvalidUdpSource(reqId, result.ReceivedBytes, clientEndPoint);
                    }
                    continue;
                }

                // Suppress ExecutionContext flow so child UDP request handler does not inherit the accept loop's Internal scope.
                byte[] packetCopy = recvBuffer.AsSpan(0, result.ReceivedBytes).ToArray();
                using (ExecutionContext.SuppressFlow())
                {
                    TrackBackgroundTask(Task.Run(
                        () => HandleUdpQuerySafeAsync(udpSocket, packetCopy, clientEndPoint, reqId, cancellationToken),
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

        Log_UdpAcceptLoopExited();
    }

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

        TcpListener listener = _tcpListener!;
        Log_TcpAcceptLoopActive(listener.LocalEndpoint);

        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                TcpClient client = await listener.AcceptTcpClientAsync(cancellationToken);
                bool acquiredConnPermit = false;
                try
                {
                    EndPoint? remoteEp = client.Client.RemoteEndPoint;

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

                    client.NoDelay = true;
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
        Socket udpSocket,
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
                    await udpSocket.SendToAsync(busyResp, SocketFlags.None, clientEndPoint, serverToken);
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
                await udpSocket.SendToAsync(responseBytes, SocketFlags.None, clientEndPoint, serverToken);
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

    /// <summary>
    /// Manages a single accepted client TCP DNS connection across pipelined RFC 1035/7766 frames using reference-counted
    /// synchronization primitives so <see cref="SemaphoreSlim"/>, <see cref="NetworkStream"/>, and <see cref="TcpClient"/>
    /// are only disposed once all in-flight frame tasks release them.
    /// </summary>
    /// <param name="client">Accepted client TCP socket connection.</param>
    /// <param name="connId">Monotonic TCP connection identifier.</param>
    /// <param name="serverToken">Server shutdown cancellation token.</param>
    /// <returns>A task representing the entire client TCP session lifetime.</returns>
    private async Task HandleTcpClientSafeAsync(TcpClient client, long connId, CancellationToken serverToken)
    {
        EndPoint? remoteEp = null;
        int queriesOnConnection = 0;

        // Track active participants (1 = this reader loop, +1 per spawned frame handler).
        // Resources are disposed strictly when activeParticipants drops to 0 to eliminate ObjectDisposedException on timeout/shutdown.
        int activeParticipants = 1;
        var allReleasedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        NetworkStream? stream = null;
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
            remoteEp = client.Client.RemoteEndPoint;
            string remoteEpText = remoteEp?.ToString() ?? "unknown";

            using IDisposable? connScope = _logger.BeginScope(new DnsLogScope(
                ("ScopeType", "Request"),
                ("ConnectionId", connId),
                ("Transport", "TCP"),
                ("ClientEndPoint", remoteEpText)));

            Log_AcceptedTcpClient(connId, remoteEp);

            stream = client.GetStream();
            writeLock = new SemaphoreSlim(1, 1);
            perConnPipelineLimit = new SemaphoreSlim(_options.Listener.MaxInFlightQueriesPerTcpConnection, _options.Listener.MaxInFlightQueriesPerTcpConnection);

            var inFlightClientTasks = new ConcurrentDictionary<long, Task>();
            byte[] lengthBuf = new byte[2];

            // Read 2-byte length-prefixed DNS frames until idle timeout, clean FIN, malformed length, or server shutdown.
            while (!serverToken.IsCancellationRequested)
            {
                using var idleCts = CancellationTokenSource.CreateLinkedTokenSource(serverToken);
                idleCts.CancelAfter(TimeSpan.FromSeconds(_options.Listener.ServerTcpIdleTimeoutSeconds));

                TcpFrameReadResult headerRead = await TcpStreamFraming.ReadExactOrCleanEofAsync(stream, lengthBuf, idleCts.Token);
                if (headerRead.Status == TcpFrameReadStatus.Canceled)
                {
                    if (!serverToken.IsCancellationRequested)
                    {
                        Log_ClosingIdleTcpClient(_options.Listener.ServerTcpIdleTimeoutSeconds, queriesOnConnection);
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
        NetworkStream stream,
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
        NetworkStream stream,
        SemaphoreSlim writeLock,
        byte[] responseBytes,
        CancellationToken cancellationToken)
    {
        if (responseBytes.Length > ushort.MaxValue)
        {
            Log_TcpResponseTooLarge(responseBytes.Length);
            return;
        }

        byte[] framed = new byte[2 + responseBytes.Length];
        BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)responseBytes.Length);
        responseBytes.CopyTo(framed.AsSpan(2));

        await writeLock.WaitAsync(cancellationToken);
        try
        {
            await stream.WriteAsync(framed, cancellationToken);
            await stream.FlushAsync(cancellationToken);
        }
        finally
        {
            writeLock.Release();
        }
    }

    /// <summary>
    /// Parses a client DNS request packet, validates protocol rules (Opcode, EDNS version, RFC 7828 keepalive, QTYPE/QCLASS),
    /// dispatches to <see cref="IDnsRecursiveResolver"/>, and encodes the wire response packet.
    /// </summary>
    /// <param name="rawQuery">Raw DNS wire packet bytes (without 2-byte TCP framing).</param>
    /// <param name="isTcp"><see langword="true"/> for TCP client queries; <see langword="false"/> for UDP.</param>
    /// <param name="clientEndPoint">Remote client endpoint for diagnostics.</param>
    /// <param name="cancellationToken">Server shutdown cancellation token.</param>
    /// <returns>Encoded DNS wire response bytes, or empty array when a malformed non-query packet should be dropped silently.</returns>
    private async Task<byte[]> ProcessQueryPacketAsync(
        byte[] rawQuery,
        bool isTcp,
        EndPoint? clientEndPoint,
        CancellationToken cancellationToken)
    {
        long startTicks = Environment.TickCount64;
        string transport = isTcp ? "TCP" : "UDP";

#if DEBUG
        if (_logger.IsEnabled(LogLevel.Trace))
        {
            Log_RawIncomingPacketTrace(transport, rawQuery.Length, Convert.ToHexString(rawQuery));
        }
#endif

        IPAddress? clientIp = (clientEndPoint as IPEndPoint)?.Address;

        // Parse incoming client request packet non-throwingly and mute/drop abusive malformed floods early.
        WireParseResult<IncomingDnsQuery> parseResult = DnsWireProtocol.TryParseIncomingQuery(rawQuery, _logger);
        if (!parseResult.IsSuccess)
        {
            if (clientIp is not null &&
                _anomalyModeler.EvaluateMalformedPacket(clientIp).Action == TrafficAdmissionAction.DropMalformedFlood)
            {
                return Array.Empty<byte>();
            }

            string reason = parseResult.ErrorMessage ?? parseResult.Status.ToString();
            if (rawQuery.Length >= 12 && (rawQuery[2] & 0x80) == 0)
            {
                ushort txId = BinaryPrimitives.ReadUInt16BigEndian(rawQuery.AsSpan(0, 2));
                Log_MalformedDnsQuery(transport, $"0x{txId:X4}", rawQuery.Length, clientEndPoint, reason);
                return DnsWireProtocol.BuildSimpleErrorResponse(rawQuery, rcode: 1);
            }

            Log_IgnoredInvalidPacket(transport, rawQuery.Length, clientEndPoint, reason);
            return Array.Empty<byte>();
        }
        IncomingDnsQuery request = parseResult.Value!;

        // Enrich current request scope with parsed DNS header and question attributes.
        using IDisposable queryScope = DnsRequestContextAccessor.Push(
            _logger,
            ("DnsTxId", $"0x{request.Id:X4}"),
            ("Opcode", request.Opcode),
            ("QName", request.Question?.Name ?? "<none>"),
            ("QType", request.Question is { } qq ? DnsTypes.FormatRecordType(qq.QType) : "<none>"),
            ("QClass", request.Question is { } qc ? DnsTypes.FormatClass(qc.QClass) : "<none>"),
            ("RD", request.RecursionDesired),
            ("AD", request.AuthenticData),
            ("CD", request.CheckingDisabled),
            ("DO", request.Edns?.DnssecOk ?? false));

        int maxResponseBytes = isTcp
            ? ushort.MaxValue
            : (request.Edns is not null
                ? Math.Clamp((int)request.Edns.UdpPayloadSize, 512, _options.Listener.MaxResponseUdpSize)
                : 512);

        Log_DnsRequest(
            transport,
            clientEndPoint,
            $"0x{request.Id:X4}",
            request.Opcode,
            request.Question?.Name ?? "<none>",
            request.Question is not null ? DnsTypes.FormatRecordType(request.Question.QType) : "<none>",
            request.Question is not null ? DnsTypes.FormatClass(request.Question.QClass) : "<none>",
            request.RecursionDesired,
            request.AuthenticData,
            request.CheckingDisabled,
            request.Edns is not null,
            request.Edns?.DnssecOk ?? false,
            request.Edns?.UdpPayloadSize ?? 512,
            maxResponseBytes);

        // Enforce RFC protocol gates: Opcode, EDNS version, RFC 7828 keepalive option, Question validity, and QClass.
        if (request.Opcode != 0)
        {
            Log_UnsupportedOpcode(request.Opcode, clientEndPoint);
            return BuildAndLogErrorResponse(request, rcode: 4, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (request.Edns is { Version: > 0 })
        {
            Log_UnsupportedEdnsVersion(request.Edns.Version, clientEndPoint);
            return BuildAndLogErrorResponse(request, rcode: 16, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (isTcp && request.Edns is { KeepaliveTimeoutCs: not null })
        {
            Log_InvalidClientTcpKeepaliveTimeout(request.Edns.KeepaliveTimeoutCs.Value);
            return BuildAndLogErrorResponse(request, rcode: 1, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (request.Question is null)
        {
            Log_MissingQuestionSection();
            return BuildAndLogErrorResponse(request, rcode: 1, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (request.Question.QType is 0 or 41)
        {
            Log_InvalidMetaQType(DnsTypes.FormatRecordType(request.Question.QType), request.Question.Name);
            return BuildAndLogErrorResponse(request, rcode: 1, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (request.Question.QType is 249 or 250 or 251 or 252 or 253 or 254)
        {
            Log_UnsupportedZoneTransferQType(DnsTypes.FormatRecordType(request.Question.QType), request.Question.Name);
            return BuildAndLogErrorResponse(request, rcode: 4, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (request.Question.QClass is not (1 or 255))
        {
            Log_RefusedNonInQClass(DnsTypes.FormatClass(request.Question.QClass), request.Question.Name);
            return BuildAndLogErrorResponse(request, rcode: 5, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        // Treat queries for 0.0.0.0 or 0.0.0.0.in-addr.arpa as a deterministic shutdown sentinel when running in --test mode.
        string normSentinelCandidate = DnsNameUtil.NormalizeFqdn(request.Question.Name);
        if (_runtimeControl.IsTestMode &&
            (string.Equals(normSentinelCandidate, "0.0.0.0", StringComparison.Ordinal) ||
             string.Equals(normSentinelCandidate, "0.0.0.0.in-addr.arpa", StringComparison.Ordinal)))
        {
            using IDisposable? sentinelScope = _logger.BeginScope(new DnsLogScope(
                ("ScopeType", "Internal"),
                ("InternalScope", "TestSentinel"),
                ("SentinelQuery", request.Question.Name),
                ("Transport", transport)));

            Log_TestSentinelShutdownTriggered(
                transport,
                clientEndPoint,
                request.Question.Name,
                DnsTypes.FormatRecordType(request.Question.QType));

            var sentinelAnswers = new List<DnsResourceRecord>();
            if (request.Question.QType is 1 or 255)
            {
                byte[] zeroBytes = IPAddress.Any.GetAddressBytes();
                sentinelAnswers.Add(new DnsResourceRecord(
                    request.Question.Name,
                    Type: 1,
                    RawClass: 1,
                    Ttl: 1,
                    RdLength: (ushort)zeroBytes.Length,
                    RData: "0.0.0.0",
                    RawRData: zeroBytes,
                    ParsedData: new AddressRecordData(IPAddress.Any)));
            }
            else if (request.Question.QType is 12)
            {
                WireParseResult<byte[]> ptrRes = DnsWireProtocol.TryEncodeDomainName("sentinel.shutdown");
                byte[] ptrBytes = ptrRes.IsSuccess ? ptrRes.Value! : Array.Empty<byte>();
                sentinelAnswers.Add(new DnsResourceRecord(
                    request.Question.Name,
                    Type: 12,
                    RawClass: 1,
                    Ttl: 1,
                    RdLength: (ushort)ptrBytes.Length,
                    RData: "sentinel.shutdown.",
                    RawRData: ptrBytes,
                    ParsedData: new DomainTargetRecordData("sentinel.shutdown.")));
            }

            var sentinelHeader = new DnsHeader(
                Id: request.Id,
                RawFlags: 0x8080,
                IsResponse: true,
                Opcode: 0,
                AuthoritativeAnswer: true,
                Truncated: false,
                RecursionDesired: request.RecursionDesired,
                RecursionAvailable: true,
                AuthenticData: false,
                CheckingDisabled: request.CheckingDisabled,
                HeaderResponseCode: 0,
                QuestionCount: 1,
                AnswerCount: (ushort)sentinelAnswers.Count,
                AuthorityCount: 0,
                AdditionalCount: 0);

            var sentinelMessage = new DnsMessage(
                sentinelHeader,
                EffectiveResponseCode: 0,
                EdnsInfo: null,
                new[] { new DnsQuestion(request.Question.Name, request.Question.QType, request.Question.QClass) },
                sentinelAnswers,
                Array.Empty<DnsResourceRecord>(),
                Array.Empty<DnsResourceRecord>());

            WireResponsePacket sentinelWire = DnsWireProtocol.BuildWireResponse(
                request,
                sentinelMessage,
                maxResponseBytes,
                _options.Listener.MaxResponseUdpSize,
                isTcp,
                _options.Listener.ServerTcpIdleTimeoutSeconds,
                _options.Resolution.MinimalResponses,
                _options.EnableIPv6,
                _options.Dnssec.Enabled,
                _logger);

            // Delay host stop briefly so the UDP/TCP client receives the acknowledgment reply before sockets close.
            using (ExecutionContext.SuppressFlow())
            {
                _ = Task.Run(async () =>
                {
                    await Task.Delay(75);
                    try
                    {
                        _lifetime.StopApplication();
                    }
                    catch (ObjectDisposedException)
                    {
                    }
                });
            }

            return sentinelWire.Bytes;
        }

        bool clientDnssecOk = _options.Dnssec.Enabled && (request.Edns?.DnssecOk ?? false);
        DnsQuerySpec spec = new(request.Question.Name, request.Question.QType, request.Question.QClass);

        // Execute non-recursive local lookup or asynchronous TCP-only recursive resolution, then serialize wire packet.
        try
        {
            DnsMessage resolvedMessage;
            bool fromCache;
            bool coalesced = false;
            int networkQueries = 0;
            IPEndPoint? finalResponder = null;

            if (!request.RecursionDesired)
            {
                resolvedMessage = _resolver.ResolveNonRecursiveFromCacheOrReferral(spec, clientDnssecOk, clientIp);
                fromCache = resolvedMessage.Answers.Count > 0 || resolvedMessage.EffectiveResponseCode == 3;
                Log_NonRecursiveResponsePrepared(
                    spec.DomainName,
                    DnsTypes.FormatRecordType(spec.QType),
                    DnsTypes.FormatRCode(resolvedMessage.EffectiveResponseCode),
                    resolvedMessage.DnssecStatus,
                    resolvedMessage.Answers.Count,
                    resolvedMessage.Authorities.Count,
                    resolvedMessage.Additionals.Count);
            }
            else
            {
                RecursiveResolutionResult rec = await _resolver.ResolveAsync(
                    spec,
                    useEdns: true,
                    dnssecOk: clientDnssecOk,
                    perExchangeTimeout: _options.Upstream.QueryTimeout,
                    totalBudget: _options.Resolution.PerClientQueryBudget,
                    cancellationToken,
                    checkingDisabled: request.CheckingDisabled,
                    clientAddress: clientIp);

                resolvedMessage = rec.Message;
                fromCache = rec.FromCache;
                coalesced = rec.Coalesced;
                networkQueries = rec.NetworkQueries;
                finalResponder = rec.FinalResponder;
            }

            WireResponsePacket wirePacket = DnsWireProtocol.BuildWireResponse(
                request,
                resolvedMessage,
                maxResponseBytes,
                _options.Listener.MaxResponseUdpSize,
                isTcp,
                _options.Listener.ServerTcpIdleTimeoutSeconds,
                _options.Resolution.MinimalResponses,
                _options.EnableIPv6,
                _options.Dnssec.Enabled,
                _logger);

            long elapsedMs = Math.Max(0, Environment.TickCount64 - startTicks);
            bool responseAd = _options.Dnssec.Enabled &&
                              resolvedMessage.EffectiveResponseCode != 16 &&
                              resolvedMessage.IsAuthenticData &&
                              (clientDnssecOk || request.AuthenticData);

            Log_DnsResponse(
                transport,
                clientEndPoint,
                $"0x{request.Id:X4}",
                spec.DomainName,
                DnsTypes.FormatRecordType(spec.QType),
                DnsTypes.FormatRCode(resolvedMessage.EffectiveResponseCode),
                responseAd,
                resolvedMessage.DnssecStatus,
                wirePacket.Truncated,
                wirePacket.AnswerCount,
                wirePacket.AuthorityCount,
                wirePacket.AdditionalCount,
                wirePacket.Bytes.Length,
                fromCache,
                coalesced,
                networkQueries,
                finalResponder?.ToString() ?? "local",
                elapsedMs);

            return wirePacket.Bytes;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            Log_DnsResolutionAborted(spec.DomainName, DnsTypes.FormatRecordType(spec.QType));
            throw;
        }
        catch (Exception ex) when (ex is TimeoutException or InvalidDataException or IOException or SocketException)
        {
            long elapsedMs = Math.Max(0, Environment.TickCount64 - startTicks);
            Log_DnsResolutionExpectedFailure(
                transport,
                clientEndPoint,
                $"0x{request.Id:X4}",
                spec.DomainName,
                DnsTypes.FormatRecordType(spec.QType),
                elapsedMs,
                ex.GetType().Name,
                ex.Message);

            return BuildAndLogErrorResponse(request, rcode: 2, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }
        catch (Exception ex)
        {
            long elapsedMs = Math.Max(0, Environment.TickCount64 - startTicks);
            Log_DnsResolutionUnexpectedFailure(
                ex,
                transport,
                clientEndPoint,
                $"0x{request.Id:X4}",
                spec.DomainName,
                DnsTypes.FormatRecordType(spec.QType),
                elapsedMs,
                ex.GetType().Name,
                ex.Message);

            return BuildAndLogErrorResponse(request, rcode: 2, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }
    }

    /// <summary>
    /// Builds an EDNS-aware DNS error packet for <paramref name="rcode"/> and logs the structured error summary.
    /// </summary>
    /// <param name="request">Decoded incoming client request.</param>
    /// <param name="rcode">Extended DNS response code.</param>
    /// <param name="maxResponseBytes">Negotiated response size ceiling.</param>
    /// <param name="isTcp"><see langword="true"/> for TCP client responses.</param>
    /// <param name="clientEndPoint">Remote client IP and port.</param>
    /// <param name="startTicks"><see cref="Environment.TickCount64"/> timestamp when query processing began.</param>
    /// <returns>Serialized DNS error packet bytes.</returns>
    private byte[] BuildAndLogErrorResponse(
        IncomingDnsQuery request,
        uint rcode,
        int maxResponseBytes,
        bool isTcp,
        EndPoint? clientEndPoint,
        long startTicks)
    {
        WireResponsePacket wirePacket = DnsWireProtocol.BuildWireResponse(
            request,
            DnsMessage.CreateError(request.Question, rcode),
            maxResponseBytes,
            _options.Listener.MaxResponseUdpSize,
            isTcp,
            _options.Listener.ServerTcpIdleTimeoutSeconds,
            _options.Resolution.MinimalResponses,
            _options.EnableIPv6,
            _options.Dnssec.Enabled,
            _logger);

        long elapsedMs = Math.Max(0, Environment.TickCount64 - startTicks);
        Log_DnsErrorResponse(
            isTcp ? "TCP" : "UDP",
            clientEndPoint,
            $"0x{request.Id:X4}",
            DnsTypes.FormatRCode(rcode),
            wirePacket.Truncated,
            wirePacket.Bytes.Length,
            elapsedMs);

        return wirePacket.Bytes;
    }

    /// <summary>
    /// Validates that a client source endpoint does not originate from port 0, unspecified, broadcast, or multicast ranges.
    /// </summary>
    /// <param name="ep">Client <see cref="IPEndPoint"/> to inspect.</param>
    /// <returns><see langword="true"/> if the endpoint is an acceptable client unicast source.</returns>
    private static bool IsValidClientSourceEndPoint(IPEndPoint ep)
    {
        if (ep.Port == 0) return false;
        IPAddress addr = ep.Address.IsIPv4MappedToIPv6 ? ep.Address.MapToIPv4() : ep.Address;
        if (addr.Equals(IPAddress.Any) || addr.Equals(IPAddress.IPv6Any) || addr.Equals(IPAddress.Broadcast))
            return false;
        if (addr.AddressFamily == AddressFamily.InterNetwork)
        {
            byte first = addr.GetAddressBytes()[0];
            if (first is 0 or >= 224) return false;
        }
        else if (addr.IsIPv6Multicast)
        {
            return false;
        }
        return true;
    }

    /// <summary>
    /// Registers an active handler task in <see cref="_activeTasks"/> for shutdown draining and removes it upon completion,
    /// handling synchronous completion cleanly so finished tasks never leak in the tracking dictionary.
    /// </summary>
    /// <param name="task">Started background request or connection task.</param>
    private void TrackBackgroundTask(Task task)
    {
        _activeTasks[task] = 0;
        _ = task.ContinueWith(
            t => _activeTasks.TryRemove(t, out _),
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);

        // Clean up immediately if the task finished synchronously before ContinueWith was attached.
        if (task.IsCompleted)
        {
            _activeTasks.TryRemove(task, out _);
        }
    }

    /// <summary>
    /// Stops DNS listeners, drains active tasks, and disposes semaphores and cancellation tokens asynchronously.
    /// </summary>
    /// <returns>A <see cref="ValueTask"/> representing completion of host teardown.</returns>
    public async ValueTask DisposeAsync()
    {
        await StopAsync(CancellationToken.None);
        _clientConcurrencyLimit.Dispose();
        _tcpConnectionLimit.Dispose();
        _serverCts.Dispose();
    }

#if DEBUG
    /// <summary>Logs receipt of a raw UDP datagram at trace verbosity.</summary>
    [LoggerMessage(Level = LogLevel.Trace, Message = "UDP datagram received: Client={ClientEndPoint}, Length={Length}")]
    private partial void Log_UdpDatagramReceivedTrace(IPEndPoint clientEndPoint, int length);

    /// <summary>Logs outbound UDP response hex payload at trace verbosity.</summary>
    [LoggerMessage(Level = LogLevel.Trace, Message = "Sending UDP response ({Length} bytes) to {ClientEndPoint}. Hex={Hex}")]
    private partial void Log_SendingUdpResponseTrace(int length, IPEndPoint clientEndPoint, string hex);

    /// <summary>Logs outbound TCP response hex payload at trace verbosity.</summary>
    [LoggerMessage(Level = LogLevel.Trace, Message = "Sending TCP framed response ({Length} bytes) to {ClientEndPoint}. Hex={Hex}")]
    private partial void Log_SendingTcpResponseTrace(int length, EndPoint? clientEndPoint, string hex);

    /// <summary>Logs raw inbound DNS query packet hex payload at trace verbosity.</summary>
    [LoggerMessage(Level = LogLevel.Trace, Message = "Raw incoming {Transport} DNS packet ({Length} bytes): {Hex}")]
    private partial void Log_RawIncomingPacketTrace(string transport, int length, string hex);
#endif

    /// <summary>Logs startup initiation of local UDP and TCP listener binding.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Binding UDP and TCP DNS server listeners...")]
    private partial void Log_BindingListeners();

    /// <summary>Logs enabling DualMode IPv6/IPv4 support on the UDP socket.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Enabled IPv6 DualMode on UDP socket.")]
    private partial void Log_UdpDualModeEnabled();

    /// <summary>Logs disabling Windows SIO_UDP_CONNRESET ICMP errors on the UDP socket.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Disabled Windows SIO_UDP_CONNRESET on UDP socket.")]
    private partial void Log_WindowsUdpConnResetDisabled();

    /// <summary>Logs successful UDP listener socket binding.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "UDP DNS listener bound successfully on {EndPoint}.")]
    private partial void Log_UdpListenerBound(EndPoint? endPoint);

    /// <summary>Logs fatal UDP socket binding failure.</summary>
    [LoggerMessage(Level = LogLevel.Critical, Message = "Failed to bind UDP DNS socket on {BindIp}:{Port}.")]
    private partial void Log_UdpBindFailed(Exception ex, IPAddress bindIp, int port);

    /// <summary>Logs enabling DualMode IPv6/IPv4 support on the TCP listener.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Enabled IPv6 DualMode on TCP listener.")]
    private partial void Log_TcpDualModeEnabled();

    /// <summary>Logs successful TCP listener binding.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "TCP DNS listener bound successfully on {EndPoint} (backlog=512).")]
    private partial void Log_TcpListenerBound(EndPoint endPoint);

    /// <summary>Logs fatal TCP listener binding failure.</summary>
    [LoggerMessage(Level = LogLevel.Critical, Message = "Failed to bind TCP DNS listener on {BindIp}:{Port}.")]
    private partial void Log_TcpBindFailed(Exception ex, IPAddress bindIp, int port);

    /// <summary>Logs that both UDP and TCP accept loops have started.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "DNS UDP and TCP accept loops started.")]
    private partial void Log_AcceptLoopsStarted();

    /// <summary>Logs arming the test-mode automatic shutdown timer.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Test mode timeout timer armed for {Timeout}.")]
    private partial void Log_TestTimeoutArmed(string timeout);

    /// <summary>Logs expiration of the test-mode timeout timer prior to host shutdown.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Test mode timeout ({Timeout}) elapsed; initiating clean host shutdown.")]
    private partial void Log_TestTimeoutElapsed(string timeout);

    /// <summary>Logs receipt of the 0.0.0.0 sentinel shutdown query in test mode.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Received test-mode sentinel shutdown query '{QName}' ({QType}) via {Transport} from {ClientEndPoint}; initiating clean host shutdown.")]
    private partial void Log_TestSentinelShutdownTriggered(string transport, EndPoint? clientEndPoint, string qName, string qType);

    /// <summary>Logs initiation of graceful shutdown and in-flight task draining.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Stopping DNS server listeners and draining {ActiveTaskCount} active tasks...")]
    private partial void Log_StoppingListeners(int activeTaskCount);

    /// <summary>Logs non-fatal UDP socket closure exception during shutdown.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Exception closing UDP socket during shutdown.")]
    private partial void Log_CloseUdpSocketException(Exception ex);

    /// <summary>Logs non-fatal TCP listener closure exception during shutdown.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Exception closing TCP listener during shutdown.")]
    private partial void Log_CloseTcpListenerException(Exception ex);

    /// <summary>Logs UDP accept loop shutdown termination exception.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "UDP accept loop ended with exception during shutdown.")]
    private partial void Log_UdpAcceptLoopShutdownException(Exception ex);

    /// <summary>Logs TCP accept loop shutdown termination exception.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "TCP accept loop ended with exception during shutdown.")]
    private partial void Log_TcpAcceptLoopShutdownException(Exception ex);

    /// <summary>Logs waiting for active DNS request handlers to finish during shutdown.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Waiting up to 5s for {Count} in-flight DNS handlers to finish...")]
    private partial void Log_WaitingForInFlightHandlers(int count);

    /// <summary>Logs clean completion of all in-flight DNS handlers during shutdown.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "All in-flight DNS handlers completed cleanly.")]
    private partial void Log_AllHandlersCompleted();

    /// <summary>Logs shutdown drain timeout expiration with remaining handler count.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "Timed out or canceled waiting for {Remaining} handlers during shutdown.")]
    private partial void Log_TimedOutWaitingHandlers(int remaining);

    /// <summary>Logs activation of the UDP accept loop.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "UDP accept loop active on {EndPoint}.")]
    private partial void Log_UdpAcceptLoopActive(EndPoint? endPoint);

    /// <summary>Logs dropping a UDP datagram from a reserved, multicast, or port-0 source endpoint.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Dropped UDP packet (RequestId={RequestId}, Length={Length} bytes) from invalid/reserved source endpoint {ClientEndPoint}.")]
    private partial void Log_DroppedInvalidUdpSource(long requestId, int length, IPEndPoint clientEndPoint);

    /// <summary>Logs a socket error in UDP ReceiveFromAsync.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "UDP socket ReceiveFromAsync error ({SocketErrorCode}): {Message}")]
    private partial void Log_UdpReceiveError(Exception ex, SocketError socketErrorCode, string message);

    /// <summary>Logs an unexpected exception in the UDP accept loop.</summary>
    [LoggerMessage(Level = LogLevel.Error, Message = "Unexpected error in UDP accept loop: {Message}")]
    private partial void Log_UdpAcceptLoopUnexpectedError(Exception ex, string message);

    /// <summary>Logs normal exit of the UDP accept loop.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "UDP accept loop exited.")]
    private partial void Log_UdpAcceptLoopExited();

    /// <summary>Logs activation of the TCP accept loop.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "TCP accept loop active on {EndPoint}.")]
    private partial void Log_TcpAcceptLoopActive(EndPoint endPoint);

    /// <summary>Logs rejection of a TCP connection from an invalid or reserved source endpoint.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Rejected TCP client from invalid/reserved source endpoint {ClientEndPoint}.")]
    private partial void Log_RejectedInvalidTcpSource(IPEndPoint clientEndPoint);

    /// <summary>Logs rejection of an incoming client TCP connection due to global connection limit saturation.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "TCP connection limit ({MaxTcp}) reached; rejecting incoming connection from {ClientEndPoint}.")]
    private partial void Log_TcpConnectionLimitReached(int maxTcp, string clientEndPoint);

    /// <summary>Logs a socket error in TCP AcceptTcpClientAsync.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "TCP listener AcceptTcpClientAsync error ({SocketErrorCode}): {Message}")]
    private partial void Log_TcpAcceptError(Exception ex, SocketError socketErrorCode, string message);

    /// <summary>Logs an unexpected exception in the TCP accept loop.</summary>
    [LoggerMessage(Level = LogLevel.Error, Message = "Unexpected error in TCP accept loop: {Message}")]
    private partial void Log_TcpAcceptLoopUnexpectedError(Exception ex, string message);

    /// <summary>Logs normal exit of the TCP accept loop.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "TCP accept loop exited.")]
    private partial void Log_TcpAcceptLoopExited();

    /// <summary>Logs UDP concurrency saturation causing a SERVFAIL response.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "Client handler concurrency saturated ({MaxHandlers}); rejecting UDP request ({Length} bytes) from {ClientEndPoint} with SERVFAIL.")]
    private partial void Log_UdpConcurrencySaturated(int maxHandlers, int length, IPEndPoint clientEndPoint);

    /// <summary>Logs cancellation of an in-flight UDP request handler on shutdown.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "UDP request handler canceled due to server shutdown.")]
    private partial void Log_UdpHandlerCanceled();

    /// <summary>Logs an external socket error sending a UDP response without stack-trace flooding.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Socket error sending UDP response to {ClientEndPoint} ({SocketErrorCode}): {Message}")]
    private partial void Log_UdpSendSocketError(IPEndPoint clientEndPoint, SocketError socketErrorCode, string message);

    /// <summary>Logs an unhandled internal exception inside a UDP request handler.</summary>
    [LoggerMessage(Level = LogLevel.Error, Message = "Unhandled error processing UDP query from {ClientEndPoint}: {Message}")]
    private partial void Log_UdpHandlerUnexpectedError(Exception ex, IPEndPoint clientEndPoint, string message);

    /// <summary>Logs acceptance of a new inbound client TCP connection.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Accepted TCP client connection #{ConnectionId} from {ClientEndPoint}.")]
    private partial void Log_AcceptedTcpClient(long connectionId, EndPoint? clientEndPoint);

    /// <summary>Logs closing an idle inbound client TCP connection after inactivity.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Closing idle client TCP connection after {IdleSeconds}s inactivity (QueriesServed={Count}).")]
    private partial void Log_ClosingIdleTcpClient(int idleSeconds, int count);

    /// <summary>Logs graceful client TCP EOF/FIN closure.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Client sent clean TCP FIN (QueriesServed={Count}).")]
    private partial void Log_ClientSentCleanFin(int count);

    /// <summary>Logs invalid sub-12-byte client TCP frame length at informational severity.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Client sent invalid TCP DNS frame length {FrameLength} (< 12 bytes); closing TCP connection.")]
    private partial void Log_ClientInvalidTcpFrameLength(ushort frameLength);

    /// <summary>Logs slowloris payload read timeout on a client TCP connection.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Timed out reading {FrameLength}-byte TCP DNS frame payload (slowloris guard); closing connection.")]
    private partial void Log_TcpFramePayloadTimeout(ushort frameLength);

    /// <summary>Logs per-connection TCP pipelining limit exhaustion.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "Per-connection TCP pipeline limit ({Limit}) exceeded; replying SERVFAIL and closing connection.")]
    private partial void Log_TcpPipelineLimitExceeded(int limit);

    /// <summary>Logs waiting for active pipelined TCP frames to complete before socket closure.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Waiting for {Remaining} pipelined TCP queries to complete before socket close...")]
    private partial void Log_WaitingForPipelinedQueries(int remaining);

    /// <summary>Logs interruption while awaiting pipelined TCP queries on connection closure.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Waiting for remaining pipelined TCP queries interrupted.")]
    private partial void Log_WaitingForPipelinedQueriesInterrupted();

    /// <summary>Logs stopping a client TCP connection loop due to server shutdown.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "TCP client handler #{ConnectionId} stopped due to server shutdown.")]
    private partial void Log_TcpClientHandlerStopped(long connectionId);

    /// <summary>Logs client TCP stream closure without stack-trace flooding.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "TCP client #{ConnectionId} ({ClientEndPoint}) stream closed: {Message}")]
    private partial void Log_TcpClientStreamClosed(long connectionId, EndPoint? clientEndPoint, string message);

    /// <summary>Logs client TCP session termination caused by external peer error at informational severity.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "TCP client #{ConnectionId} ({ClientEndPoint}) terminated ({ErrorType}): {Message}")]
    private partial void Log_TcpClientTerminatedWithError(long connectionId, EndPoint? clientEndPoint, string errorType, string message);

    /// <summary>Logs timeout waiting for final reference-counted TCP participant cleanup.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Timed out awaiting final TCP frame participant cleanup on connection #{ConnectionId}; async disposal will complete automatically.")]
    private partial void Log_TcpParticipantCleanupTimeout(long connectionId);

    /// <summary>Logs release of a client TCP connection concurrency permit.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "TCP client connection #{ConnectionId} ({ClientEndPoint}) released.")]
    private partial void Log_TcpClientReleased(long connectionId, EndPoint? clientEndPoint);

    /// <summary>Logs global client concurrency saturation causing SERVFAIL on a TCP frame.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "Global concurrency limit ({MaxHandlers}) saturated; replying SERVFAIL to TCP frame.")]
    private partial void Log_GlobalConcurrencySaturated(int maxHandlers);

    /// <summary>Logs cancellation of an in-flight TCP frame handler due to server shutdown.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "TCP frame request canceled due to server shutdown.")]
    private partial void Log_TcpFrameCanceled();

    /// <summary>Logs early client TCP disconnection prior to response write.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "TCP client {ClientEndPoint} disconnected before response could be written.")]
    private partial void Log_TcpClientDisconnectedEarly(EndPoint? clientEndPoint);

    /// <summary>Logs an unhandled internal error while processing a client TCP DNS frame.</summary>
    [LoggerMessage(Level = LogLevel.Error, Message = "Unhandled error processing TCP frame from {ClientEndPoint}: {Message}")]
    private partial void Log_TcpFrameUnexpectedError(Exception ex, EndPoint? clientEndPoint, string message);

    /// <summary>Logs an oversized DNS wire response that exceeds the 65535-byte TCP length prefix.</summary>
    [LoggerMessage(Level = LogLevel.Error, Message = "Cannot send TCP DNS response exceeding 65535 bytes ({Length} bytes).")]
    private partial void Log_TcpResponseTooLarge(int length);

    /// <summary>Logs receipt of a malformed client DNS query triggering FORMERR.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Malformed {Transport} DNS query (TxId={TxId}, Bytes={Bytes}) from {ClientEndPoint}: {Reason}. Replying FORMERR.")]
    private partial void Log_MalformedDnsQuery(string transport, string txId, int bytes, EndPoint? clientEndPoint, string reason);

    /// <summary>Logs ignoring an invalid or non-query packet from a client endpoint.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Ignored invalid/non-query {Transport} packet (Bytes={Bytes}) from {ClientEndPoint}: {Reason}.")]
    private partial void Log_IgnoredInvalidPacket(string transport, int bytes, EndPoint? clientEndPoint, string reason);

    /// <summary>Logs incoming validated client DNS request attributes.</summary>
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "DNS Request: {Transport} {ClientEndPoint} TxId={TxId} Opcode={Opcode} Name={QName} Type={QType} Class={QClass} RD={RD} AD={AD} CD={CD} EDNS={HasEdns} DO={DnssecOk} (ClientUdpMax={UdpMax}, EffectiveMax={EffectiveMax})")]
    private partial void Log_DnsRequest(
        string transport,
        EndPoint? clientEndPoint,
        string txId,
        byte opcode,
        string qName,
        string qType,
        string qClass,
        bool rd,
        bool ad,
        bool cd,
        bool hasEdns,
        bool dnssecOk,
        ushort udpMax,
        int effectiveMax);

    /// <summary>Logs unsupported client DNS Opcode triggering NOTIMP.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Unsupported DNS Opcode {Opcode} from {ClientEndPoint}; returning NOTIMP.")]
    private partial void Log_UnsupportedOpcode(byte opcode, EndPoint? clientEndPoint);

    /// <summary>Logs unsupported client EDNS version triggering BADVERS.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Unsupported EDNS version {Version} from {ClientEndPoint}; returning BADVERS (16).")]
    private partial void Log_UnsupportedEdnsVersion(byte version, EndPoint? clientEndPoint);

    /// <summary>Logs invalid client RFC 7828 keepalive timeout value triggering FORMERR.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Client sent non-empty edns-tcp-keepalive timeout ({Cs}cs) over TCP; returning FORMERR per RFC 7828 §3.3.1.")]
    private partial void Log_InvalidClientTcpKeepaliveTimeout(ushort cs);

    /// <summary>Logs missing Question section in a standard client query.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Standard DNS query missing Question section; returning FORMERR.")]
    private partial void Log_MissingQuestionSection();

    /// <summary>Logs invalid or meta QTYPE in a client query triggering FORMERR.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Invalid/meta QTYPE {QType} in question for '{QName}'; returning FORMERR.")]
    private partial void Log_InvalidMetaQType(string qType, string qName);

    /// <summary>Logs unsupported zone-transfer or meta QTYPE triggering NOTIMP.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Unsupported zone-transfer/meta QTYPE {QType} for '{QName}'; returning NOTIMP.")]
    private partial void Log_UnsupportedZoneTransferQType(string qType, string qName);

    /// <summary>Logs refusal of a non-IN DNS query class.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Refusing non-IN QCLASS {QClass} for '{QName}'.")]
    private partial void Log_RefusedNonInQClass(string qClass, string qName);

    /// <summary>Logs non-recursive (RD=0) response synthesis from cache or delegation referral.</summary>
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Non-recursive (RD=0) response prepared for {QName} {QType}: RCode={RCode}, Dnssec={Dnssec}, Answers={An}, Authorities={Ns}, Additionals={Ar}")]
    private partial void Log_NonRecursiveResponsePrepared(
        string qName,
        string qType,
        string rCode,
        Dnssec.DnssecStatus dnssec,
        int an,
        int ns,
        int ar);

    /// <summary>Logs completion and metrics of a client DNS response.</summary>
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "DNS Response: {Transport} {ClientEndPoint} TxId={TxId} {QName} {QType} => {RCode} (AD={AD}, Dnssec={Dnssec}, TC={Truncated}, AN={An}, NS={Ns}, AR={Ar}, WireBytes={WireBytes}, FromCache={FromCache}, Coalesced={Coalesced}, UpstreamQueries={NetQueries}, FinalServer={FinalServer}, ElapsedMs={ElapsedMs})")]
    private partial void Log_DnsResponse(
        string transport,
        EndPoint? clientEndPoint,
        string txId,
        string qName,
        string qType,
        string rCode,
        bool ad,
        Dnssec.DnssecStatus dnssec,
        bool truncated,
        ushort an,
        ushort ns,
        ushort ar,
        int wireBytes,
        bool fromCache,
        bool coalesced,
        int netQueries,
        string finalServer,
        long elapsedMs);

    /// <summary>Logs aborting an in-flight DNS resolution due to host shutdown.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "DNS resolution for {QName} {QType} aborted due to server shutdown.")]
    private partial void Log_DnsResolutionAborted(string qName, string qType);

    /// <summary>Logs an expected upstream timeout, connection reset, or DNSSEC failure returning SERVFAIL without stack trace.</summary>
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "DNS Resolution Failed -> returning SERVFAIL: {Transport} {ClientEndPoint} TxId={TxId} {QName} {QType} ElapsedMs={ElapsedMs} ErrorType={ErrorType} Message={Message}")]
    private partial void Log_DnsResolutionExpectedFailure(
        string transport,
        EndPoint? clientEndPoint,
        string txId,
        string qName,
        string qType,
        long elapsedMs,
        string errorType,
        string message);

    /// <summary>Logs an unexpected internal exception during DNS resolution returning SERVFAIL.</summary>
    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "DNS Resolution Failed (Internal Error) -> returning SERVFAIL: {Transport} {ClientEndPoint} TxId={TxId} {QName} {QType} ElapsedMs={ElapsedMs} ErrorType={ErrorType} Message={Message}")]
    private partial void Log_DnsResolutionUnexpectedFailure(
        Exception ex,
        string transport,
        EndPoint? clientEndPoint,
        string txId,
        string qName,
        string qType,
        long elapsedMs,
        string errorType,
        string message);

    /// <summary>Logs transmission of a serialized DNS error response packet.</summary>
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "DNS Error Response: {Transport} {ClientEndPoint} TxId={TxId} => {RCode} (TC={Truncated}, WireBytes={WireBytes}, ElapsedMs={ElapsedMs})")]
    private partial void Log_DnsErrorResponse(
        string transport,
        EndPoint? clientEndPoint,
        string txId,
        string rCode,
        bool truncated,
        int wireBytes,
        long elapsedMs);
}
