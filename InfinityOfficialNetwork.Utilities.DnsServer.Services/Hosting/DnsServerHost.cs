#nullable enable

using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Networking;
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
    private readonly INetworkTransportFactory _transportFactory;
    private readonly DnsTrafficAnomalyModeler _anomalyModeler;
    private readonly IHostApplicationLifetime _lifetime;
    private readonly DnsServerRuntimeControl _runtimeControl;
    private readonly ILogger<DnsServerHost> _logger;

    private readonly SemaphoreSlim _clientConcurrencyLimit;
    private readonly SemaphoreSlim _tcpConnectionLimit;
    private readonly CancellationTokenSource _serverCts = new();
    private readonly ConcurrentDictionary<Task, byte> _activeTasks = new();

    private IUdpListenerSocket? _udpListener;
    private ITcpListenerSocket? _tcpListener;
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
    /// <param name="transportFactory">Mockable network factory creating UDP and TCP listener sockets.</param>
    /// <param name="anomalyModeler">Statistical EWMA traffic anomaly modeler gating malformed packet floods.</param>
    /// <param name="lifetime">Host application lifetime used for clean test-timeout and <c>0.0.0.0</c> sentinel shutdowns.</param>
    /// <param name="runtimeControl">Startup runtime control describing test mode, timeout, log file, and request logging toggle.</param>
    /// <param name="logger">Structured logger for listener lifecycle and per-request telemetry.</param>
    /// <exception cref="ArgumentNullException">Thrown when any constructor dependency is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <see cref="DnsListenerOptions.BindHost"/> is not a parseable IP address.</exception>
    public DnsServerHost(
        IOptions<DnsServerOptions> options,
        IDnsRecursiveResolver resolver,
        INetworkTransportFactory transportFactory,
        DnsTrafficAnomalyModeler anomalyModeler,
        IHostApplicationLifetime lifetime,
        DnsServerRuntimeControl runtimeControl,
        ILogger<DnsServerHost> logger)
    {
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _resolver = resolver ?? throw new ArgumentNullException(nameof(resolver));
        _transportFactory = transportFactory ?? throw new ArgumentNullException(nameof(transportFactory));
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

        // Bind UDP datagram listener socket via the mockable INetworkTransportFactory.
        IUdpListenerSocket? udpListener = null;
        try
        {
            udpListener = _transportFactory.CreateUdpListener(_bindIp, _options.Listener.UdpPort, _options.EnableIPv6);
            if (_options.EnableIPv6 && _bindIp.Equals(IPAddress.IPv6Any))
            {
                Log_UdpDualModeEnabled();
            }
            if (OperatingSystem.IsWindows())
            {
                Log_WindowsUdpConnResetDisabled();
            }
            _udpListener = udpListener;
            Log_UdpListenerBound(udpListener.LocalEndPoint);
        }
        catch (Exception ex)
        {
            Log_UdpBindFailed(ex, _bindIp, _options.Listener.UdpPort);
            udpListener?.Dispose();
            throw;
        }

        // Bind TCP stream listener socket and clean up UDP if TCP binding fails.
        ITcpListenerSocket? tcpListener = null;
        try
        {
            tcpListener = _transportFactory.CreateTcpListener(_bindIp, _options.Listener.TcpPort, _options.EnableIPv6, backlog: 512);
            if (_options.EnableIPv6 && _bindIp.Equals(IPAddress.IPv6Any))
            {
                Log_TcpDualModeEnabled();
            }
            _tcpListener = tcpListener;
            Log_TcpListenerBound(tcpListener.LocalEndPoint ?? new IPEndPoint(_bindIp, _options.Listener.TcpPort));
        }
        catch (Exception ex)
        {
            Log_TcpBindFailed(ex, _bindIp, _options.Listener.TcpPort);
            try { tcpListener?.Stop(); } catch (Exception) { }
            tcpListener?.Dispose();
            _udpListener?.Dispose();
            _udpListener = null;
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
        try { _udpListener?.Dispose(); } catch (Exception ex) { Log_CloseUdpSocketException(ex); }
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
