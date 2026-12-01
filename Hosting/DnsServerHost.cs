#nullable enable

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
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
/// and serializes wire-compliant responses. Upstream resolution always uses TCP-only connections via <see cref="IDnsRecursiveResolver"/>.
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
internal sealed class DnsServerHost : IHostedService, IAsyncDisposable
{
    private readonly DnsServerOptions _options;
    private readonly IPAddress _bindIp;
    private readonly IDnsRecursiveResolver _resolver;
    private readonly ILogger<DnsServerHost> _logger;

    private readonly SemaphoreSlim _clientConcurrencyLimit;
    private readonly SemaphoreSlim _tcpConnectionLimit;
    private readonly CancellationTokenSource _serverCts = new();
    private readonly ConcurrentDictionary<Task, byte> _activeTasks = new();

    private Socket? _udpSocket;
    private TcpListener? _tcpListener;
    private Task? _udpAcceptTask;
    private Task? _tcpAcceptTask;
    private long _nextRequestSeq;
    private long _nextTcpConnSeq;
    private int _disposeState;

    /// <summary>
    /// Initializes a new <see cref="DnsServerHost"/> with configured listener options, resolver service, and structured logger.
    /// </summary>
    /// <param name="options">Validated DNS server configuration options.</param>
    /// <param name="resolver">Recursive/upstream resolver handling client DNS questions.</param>
    /// <param name="logger">Structured logger for listener lifecycle and per-request telemetry.</param>
    /// <exception cref="ArgumentNullException">Thrown when any constructor dependency is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown when <see cref="DnsServerOptions.BindHost"/> is not a parseable IP address.</exception>
    public DnsServerHost(
        IOptions<DnsServerOptions> options,
        IDnsRecursiveResolver resolver,
        ILogger<DnsServerHost> logger)
    {
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _resolver = resolver ?? throw new ArgumentNullException(nameof(resolver));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));

        if (!IPAddress.TryParse(_options.BindHost, out IPAddress? parsedIp))
        {
            throw new ArgumentException($"Bind host '{_options.BindHost}' must be a valid IP address.", nameof(options));
        }

        _bindIp = parsedIp;
        _clientConcurrencyLimit = new SemaphoreSlim(_options.MaxConcurrentClientHandlers, _options.MaxConcurrentClientHandlers);
        _tcpConnectionLimit = new SemaphoreSlim(_options.MaxConcurrentTcpConnections, _options.MaxConcurrentTcpConnections);
    }

    /// <summary>
    /// Binds both UDP and TCP DNS server sockets and launches asynchronous accept loops with suppressed execution-context flow.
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
            ("UdpPort", _options.UdpPort),
            ("TcpPort", _options.TcpPort)));

        _logger.LogInformation("Binding UDP and TCP DNS server listeners...");

        // Bind UDP datagram listener socket with DualMode on IPv6Any and Windows ICMP ConnReset suppression.
        var udpSocket = new Socket(_bindIp.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            if (_bindIp.Equals(IPAddress.IPv6Any))
            {
                udpSocket.DualMode = true;
                _logger.LogDebug("Enabled IPv6 DualMode on UDP socket.");
            }

            if (OperatingSystem.IsWindows())
            {
                const int sioUdpConnReset = -1744830452;
                udpSocket.IOControl((IOControlCode)sioUdpConnReset, new byte[] { 0 }, null);
                _logger.LogDebug("Disabled Windows SIO_UDP_CONNRESET on UDP socket.");
            }

            udpSocket.Bind(new IPEndPoint(_bindIp, _options.UdpPort));
            _udpSocket = udpSocket;
            _logger.LogInformation("UDP DNS listener bound successfully on {EndPoint}.", udpSocket.LocalEndPoint);
        }
        catch (Exception ex)
        {
            _logger.LogCritical(ex, "Failed to bind UDP DNS socket on {BindIp}:{Port}.", _bindIp, _options.UdpPort);
            udpSocket.Dispose();
            throw;
        }

        // Bind TCP stream listener socket and clean up UDP if TCP binding fails.
        var tcpListener = new TcpListener(_bindIp, _options.TcpPort);
        try
        {
            if (_bindIp.Equals(IPAddress.IPv6Any))
            {
                tcpListener.Server.DualMode = true;
                _logger.LogDebug("Enabled IPv6 DualMode on TCP listener.");
            }

            tcpListener.Server.NoDelay = true;
            tcpListener.Start(backlog: 512);
            _tcpListener = tcpListener;
            _logger.LogInformation("TCP DNS listener bound successfully on {EndPoint} (backlog=512).", tcpListener.LocalEndpoint);
        }
        catch (Exception ex)
        {
            _logger.LogCritical(ex, "Failed to bind TCP DNS listener on {BindIp}:{Port}.", _bindIp, _options.TcpPort);
            tcpListener.Stop();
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

        _logger.LogInformation("DNS UDP and TCP accept loops started.");

        return Task.CompletedTask;
    }

    /// <summary>
    /// Cancels accept loops, closes listening sockets, and drains active UDP/TCP client handlers up to 5 seconds.
    /// </summary>
    /// <param name="cancellationToken">Host shutdown deadline token.</param>
    /// <returns>A task that completes when listeners are stopped and active tasks have drained or timed out.</returns>
    public async Task StopAsync(CancellationToken cancellationToken)
    {
        if (Interlocked.Exchange(ref _disposeState, 1) != 0)
        {
            return;
        }

        using IDisposable? scope = _logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", $"{nameof(DnsServerHost)}.Stop"),
            ("Service", nameof(DnsServerHost)),
            ("Phase", "Shutdown")));

        _logger.LogInformation("Stopping DNS server listeners and draining {ActiveTaskCount} active tasks...", _activeTasks.Count);
        _serverCts.Cancel();

        // Close sockets so pending ReceiveFromAsync / AcceptTcpClientAsync unblock promptly.
        try { _udpSocket?.Dispose(); } catch (Exception ex) { _logger.LogDebug(ex, "Exception closing UDP socket during shutdown."); }
        try { _tcpListener?.Stop(); } catch (Exception ex) { _logger.LogDebug(ex, "Exception closing TCP listener during shutdown."); }

        if (_udpAcceptTask is not null)
        {
            try { await _udpAcceptTask; } catch (Exception ex) { _logger.LogDebug(ex, "UDP accept loop ended with exception during shutdown."); }
        }
        if (_tcpAcceptTask is not null)
        {
            try { await _tcpAcceptTask; } catch (Exception ex) { _logger.LogDebug(ex, "TCP accept loop ended with exception during shutdown."); }
        }

        // Wait up to 5s for tracked background request/connection tasks to complete cleanly.
        Task[] remaining = _activeTasks.Keys.ToArray();
        if (remaining.Length > 0)
        {
            _logger.LogInformation("Waiting up to 5s for {Count} in-flight DNS handlers to finish...", remaining.Length);
            try
            {
                using var drainCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                drainCts.CancelAfter(TimeSpan.FromSeconds(5));
                await Task.WhenAll(remaining).WaitAsync(drainCts.Token);
                _logger.LogInformation("All in-flight DNS handlers completed cleanly.");
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Timed out or canceled waiting for {Remaining} handlers during shutdown.", remaining.Count(t => !t.IsCompleted));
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

        _logger.LogDebug("UDP accept loop active on {EndPoint}.", udpSocket.LocalEndPoint);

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
                    _logger.LogWarning(
                        "Dropped UDP packet (RequestId={RequestId}, Length={Length} bytes) from invalid/reserved source endpoint {ClientEndPoint}.",
                        reqId,
                        result.ReceivedBytes,
                        clientEndPoint);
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
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException ex)
            {
                _logger.LogWarning(ex, "UDP socket ReceiveFromAsync error ({SocketErrorCode}): {Message}", ex.SocketErrorCode, ex.Message);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Unexpected error in UDP accept loop: {Message}", ex.Message);
            }
        }

        _logger.LogDebug("UDP accept loop exited.");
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
        _logger.LogDebug("TCP accept loop active on {EndPoint}.", listener.LocalEndpoint);

        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                TcpClient client = await listener.AcceptTcpClientAsync(cancellationToken);
                EndPoint? remoteEp = client.Client.RemoteEndPoint;

                if (remoteEp is IPEndPoint ipEp && !IsValidClientSourceEndPoint(ipEp))
                {
                    _logger.LogWarning("Rejected TCP client from invalid/reserved source endpoint {ClientEndPoint}.", ipEp);
                    client.Dispose();
                    continue;
                }

                if (!_tcpConnectionLimit.Wait(0))
                {
                    _logger.LogWarning(
                        "TCP connection limit ({MaxTcp}) reached; rejecting incoming connection from {ClientEndPoint}.",
                        _options.MaxConcurrentTcpConnections,
                        remoteEp?.ToString() ?? "unknown");
                    client.Dispose();
                    continue;
                }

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
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException ex)
            {
                _logger.LogWarning(ex, "TCP listener AcceptTcpClientAsync error ({SocketErrorCode}): {Message}", ex.SocketErrorCode, ex.Message);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Unexpected error in TCP accept loop: {Message}", ex.Message);
            }
        }

        _logger.LogDebug("TCP accept loop exited.");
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
                _logger.LogTrace("UDP datagram received: Client={ClientEndPoint}, Length={Length}", clientEndPoint, requestPacket.Length);
            }
#endif

            // Enforce bounded concurrent query handlers; respond SERVFAIL when saturated.
            if (!await _clientConcurrencyLimit.WaitAsync(TimeSpan.FromSeconds(1), serverToken))
            {
                _logger.LogWarning(
                    "Client handler concurrency saturated ({MaxHandlers}); rejecting UDP request ({Length} bytes) from {ClientEndPoint} with SERVFAIL.",
                    _options.MaxConcurrentClientHandlers,
                    requestPacket.Length,
                    clientEndPoint);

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
                    _logger.LogTrace("Sending UDP response ({Length} bytes) to {ClientEndPoint}. Hex={Hex}",
                        responseBytes.Length, clientEndPoint, Convert.ToHexString(responseBytes));
                }
#endif
                await udpSocket.SendToAsync(responseBytes, SocketFlags.None, clientEndPoint, serverToken);
            }
        }
        catch (OperationCanceledException) when (serverToken.IsCancellationRequested)
        {
            _logger.LogDebug("UDP request handler canceled due to server shutdown.");
        }
        catch (SocketException ex)
        {
            _logger.LogWarning(ex, "Socket error sending UDP response to {ClientEndPoint} ({SocketErrorCode}): {Message}",
                clientEndPoint, ex.SocketErrorCode, ex.Message);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unhandled error processing UDP query from {ClientEndPoint}: {Message}", clientEndPoint, ex.Message);
        }
        finally
        {
            if (acquiredGate)
            {
                _clientConcurrencyLimit.Release();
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
                try { writeLock?.Dispose(); } catch { /* ignore */ }
                try { perConnPipelineLimit?.Dispose(); } catch { /* ignore */ }
                try { stream?.Dispose(); } catch { /* ignore */ }
                try { client.Dispose(); } catch { /* ignore */ }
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

            _logger.LogDebug("Accepted TCP client connection #{ConnectionId} from {ClientEndPoint}.", connId, remoteEp);

            stream = client.GetStream();
            writeLock = new SemaphoreSlim(1, 1);
            perConnPipelineLimit = new SemaphoreSlim(_options.MaxInFlightQueriesPerTcpConnection, _options.MaxInFlightQueriesPerTcpConnection);

            var inFlightClientTasks = new ConcurrentDictionary<long, Task>();
            byte[] lengthBuf = new byte[2];

            // Read 2-byte length-prefixed DNS frames until idle timeout, clean FIN, malformed length, or server shutdown.
            while (!serverToken.IsCancellationRequested)
            {
                using var idleCts = CancellationTokenSource.CreateLinkedTokenSource(serverToken);
                idleCts.CancelAfter(TimeSpan.FromSeconds(_options.ServerTcpIdleTimeoutSeconds));

                bool gotFrameHeader;
                try
                {
                    gotFrameHeader = await TcpStreamFraming.ReadExactOrCleanEofAsync(stream, lengthBuf, idleCts.Token);
                }
                catch (OperationCanceledException) when (!serverToken.IsCancellationRequested)
                {
                    _logger.LogInformation("Closing idle client TCP connection after {IdleSeconds}s inactivity (QueriesServed={Count}).",
                        _options.ServerTcpIdleTimeoutSeconds, queriesOnConnection);
                    break;
                }

                if (!gotFrameHeader)
                {
                    _logger.LogDebug("Client sent clean TCP FIN (QueriesServed={Count}).", queriesOnConnection);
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

                    _logger.LogWarning("Client sent invalid TCP DNS frame length {FrameLength} (< 12 bytes); closing TCP connection.", frameLength);
                    break;
                }

                // Read frame payload under a 10-second slowloris protection timeout.
                byte[] queryBuffer = new byte[frameLength];
                using var frameReadCts = CancellationTokenSource.CreateLinkedTokenSource(serverToken);
                frameReadCts.CancelAfter(TimeSpan.FromSeconds(10));

                try
                {
                    await TcpStreamFraming.ReadExactAsync(stream, queryBuffer, frameReadCts.Token);
                }
                catch (OperationCanceledException) when (!serverToken.IsCancellationRequested)
                {
                    using IDisposable slowScope = DnsRequestContextAccessor.PushWithLoggerDelta(
                        _logger,
                        [("RequestId", reqId)],
                        ("ScopeType", "Request"),
                        ("ConnectionId", connId),
                        ("Transport", "TCP"),
                        ("ClientEndPoint", remoteEpText));

                    _logger.LogWarning("Timed out reading {FrameLength}-byte TCP DNS frame payload (slowloris guard); closing connection.", frameLength);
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

                    _logger.LogWarning(
                        "Per-connection TCP pipeline limit ({Limit}) exceeded; replying SERVFAIL and closing connection.",
                        _options.MaxInFlightQueriesPerTcpConnection);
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
                _logger.LogDebug("Waiting for {Remaining} pipelined TCP queries to complete before socket close...", remaining.Length);
                try
                {
                    await Task.WhenAll(remaining).WaitAsync(TimeSpan.FromSeconds(30), serverToken);
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "Waiting for remaining pipelined TCP queries interrupted.");
                }
            }
        }
        catch (OperationCanceledException) when (serverToken.IsCancellationRequested)
        {
            _logger.LogDebug("TCP client handler #{ConnectionId} stopped due to server shutdown.", connId);
        }
        catch (IOException ex)
        {
            _logger.LogDebug(ex, "TCP client #{ConnectionId} ({ClientEndPoint}) stream closed: {Message}", connId, remoteEp, ex.Message);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "TCP client #{ConnectionId} ({ClientEndPoint}) terminated with error: {Message}", connId, remoteEp, ex.Message);
        }
        finally
        {
            // Release reader loop's participant count; once remaining frame tasks finish (if any), shared primitives are disposed.
            ReleaseParticipantAndMaybeDispose();

            // Yield briefly so DisposeAsync/StopAsync draining knows whether the socket is already quiescent, while never blocking forever.
            if (!allReleasedTcs.Task.IsCompleted)
            {
                try
                {
                    await allReleasedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5), CancellationToken.None);
                }
                catch (TimeoutException)
                {
                    _logger.LogDebug("Timed out awaiting final TCP frame participant cleanup on connection #{ConnectionId}; async disposal will complete automatically.", connId);
                }
            }

            _tcpConnectionLimit.Release();
            _logger.LogDebug("TCP client connection #{ConnectionId} ({ClientEndPoint}) released.", connId, remoteEp);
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
                _logger.LogWarning(
                    "Global concurrency limit ({MaxHandlers}) saturated; replying SERVFAIL to TCP frame.",
                    _options.MaxConcurrentClientHandlers);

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
                    _logger.LogTrace("Sending TCP framed response ({Length} bytes) to {ClientEndPoint}. Hex={Hex}",
                        responseBytes.Length, clientEp, Convert.ToHexString(responseBytes));
                }
#endif
                await WriteTcpFramedResponseAsync(stream, writeLock, responseBytes, serverToken);
            }
        }
        catch (OperationCanceledException) when (serverToken.IsCancellationRequested)
        {
            _logger.LogDebug("TCP frame request canceled due to server shutdown.");
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
        {
            _logger.LogDebug(ex, "TCP client {ClientEndPoint} disconnected before response could be written.", clientEp);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unhandled error processing TCP frame from {ClientEndPoint}: {Message}", clientEp, ex.Message);
        }
        finally
        {
            if (acquiredGlobalGate)
            {
                _clientConcurrencyLimit.Release();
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
            _logger.LogError("Cannot send TCP DNS response exceeding 65535 bytes ({Length} bytes).", responseBytes.Length);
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
            _logger.LogTrace("Raw incoming {Transport} DNS packet ({Length} bytes): {Hex}",
                transport, rawQuery.Length, Convert.ToHexString(rawQuery));
        }
#endif

        // Parse incoming client request packet and return FORMERR on malformed standard queries.
        IncomingDnsQuery request;
        try
        {
            request = DnsWireProtocol.ParseIncomingQuery(rawQuery, _logger);
        }
        catch (InvalidDataException ex)
        {
            if (rawQuery.Length >= 12 && (rawQuery[2] & 0x80) == 0)
            {
                ushort txId = BinaryPrimitives.ReadUInt16BigEndian(rawQuery.AsSpan(0, 2));
                _logger.LogWarning(ex,
                    "Malformed {Transport} DNS query (TxId=0x{TxId:X4}, Bytes={Bytes}) from {ClientEndPoint}: {Reason}. Replying FORMERR.",
                    transport, txId, rawQuery.Length, clientEndPoint, ex.Message);
                return DnsWireProtocol.BuildSimpleErrorResponse(rawQuery, rcode: 1);
            }

            _logger.LogWarning(ex,
                "Ignored invalid/non-query {Transport} packet (Bytes={Bytes}) from {ClientEndPoint}: {Reason}.",
                transport, rawQuery.Length, clientEndPoint, ex.Message);
            return Array.Empty<byte>();
        }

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
                ? Math.Clamp((int)request.Edns.UdpPayloadSize, 512, _options.MaxResponseUdpSize)
                : 512);

        _logger.LogInformation(
            "DNS Request: {Transport} {ClientEndPoint} TxId=0x{TxId:X4} Opcode={Opcode} Name={QName} Type={QType} Class={QClass} RD={RD} AD={AD} CD={CD} EDNS={HasEdns} DO={DnssecOk} (ClientUdpMax={UdpMax}, EffectiveMax={EffectiveMax})",
            transport,
            clientEndPoint,
            request.Id,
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
            _logger.LogWarning("Unsupported DNS Opcode {Opcode} from {ClientEndPoint}; returning NOTIMP.", request.Opcode, clientEndPoint);
            return BuildAndLogErrorResponse(request, rcode: 4, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (request.Edns is { Version: > 0 })
        {
            _logger.LogWarning("Unsupported EDNS version {Version} from {ClientEndPoint}; returning BADVERS (16).", request.Edns.Version, clientEndPoint);
            return BuildAndLogErrorResponse(request, rcode: 16, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (isTcp && request.Edns is { KeepaliveTimeoutCs: not null })
        {
            _logger.LogWarning("Client sent non-empty edns-tcp-keepalive timeout ({Cs}cs) over TCP; returning FORMERR per RFC 7828 §3.3.1.",
                request.Edns.KeepaliveTimeoutCs.Value);
            return BuildAndLogErrorResponse(request, rcode: 1, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (request.Question is null)
        {
            _logger.LogWarning("Standard DNS query missing Question section; returning FORMERR.");
            return BuildAndLogErrorResponse(request, rcode: 1, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (request.Question.QType is 0 or 41)
        {
            _logger.LogWarning("Invalid/meta QTYPE {QType} in question for '{QName}'; returning FORMERR.",
                DnsTypes.FormatRecordType(request.Question.QType), request.Question.Name);
            return BuildAndLogErrorResponse(request, rcode: 1, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (request.Question.QType is 249 or 250 or 251 or 252 or 253 or 254)
        {
            _logger.LogWarning("Unsupported zone-transfer/meta QTYPE {QType} for '{QName}'; returning NOTIMP.",
                DnsTypes.FormatRecordType(request.Question.QType), request.Question.Name);
            return BuildAndLogErrorResponse(request, rcode: 4, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (request.Question.QClass is not (1 or 255))
        {
            _logger.LogWarning("Refusing non-IN QCLASS {QClass} for '{QName}'.",
                DnsTypes.FormatClass(request.Question.QClass), request.Question.Name);
            return BuildAndLogErrorResponse(request, rcode: 5, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        bool clientDnssecOk = request.Edns?.DnssecOk ?? false;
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
                resolvedMessage = _resolver.ResolveNonRecursiveFromCacheOrReferral(spec, clientDnssecOk);
                fromCache = resolvedMessage.Answers.Count > 0 || resolvedMessage.EffectiveResponseCode == 3;
                _logger.LogInformation(
                    "Non-recursive (RD=0) response prepared for {QName} {QType}: RCode={RCode}, Dnssec={Dnssec}, Answers={An}, Authorities={Ns}, Additionals={Ar}",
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
                    perExchangeTimeout: _options.UpstreamQueryTimeout,
                    totalBudget: _options.PerClientQueryBudget,
                    cancellationToken,
                    checkingDisabled: request.CheckingDisabled);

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
                _options.MaxResponseUdpSize,
                isTcp,
                _options.ServerTcpIdleTimeoutSeconds,
                _options.MinimalResponses,
                _logger);

            long elapsedMs = Math.Max(0, Environment.TickCount64 - startTicks);
            bool responseAd = resolvedMessage.EffectiveResponseCode != 16 &&
                              resolvedMessage.IsAuthenticData &&
                              (clientDnssecOk || request.AuthenticData);

            _logger.LogInformation(
                "DNS Response: {Transport} {ClientEndPoint} TxId=0x{TxId:X4} {QName} {QType} => {RCode} " +
                "(AD={AD}, Dnssec={Dnssec}, TC={Truncated}, AN={An}, NS={Ns}, AR={Ar}, WireBytes={WireBytes}, FromCache={FromCache}, Coalesced={Coalesced}, UpstreamTcpQueries={NetQueries}, FinalServer={FinalServer}, ElapsedMs={ElapsedMs})",
                transport,
                clientEndPoint,
                request.Id,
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
            _logger.LogDebug("DNS resolution for {QName} {QType} aborted due to server shutdown.",
                spec.DomainName, DnsTypes.FormatRecordType(spec.QType));
            throw;
        }
        catch (Exception ex)
        {
            long elapsedMs = Math.Max(0, Environment.TickCount64 - startTicks);
            _logger.LogError(
                ex,
                "DNS Resolution Failed -> returning SERVFAIL: {Transport} {ClientEndPoint} TxId=0x{TxId:X4} {QName} {QType} ElapsedMs={ElapsedMs} ErrorType={ErrorType} Message={Message}",
                transport,
                clientEndPoint,
                request.Id,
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
            _options.MaxResponseUdpSize,
            isTcp,
            _options.ServerTcpIdleTimeoutSeconds,
            _options.MinimalResponses,
            _logger);

        long elapsedMs = Math.Max(0, Environment.TickCount64 - startTicks);
        _logger.LogInformation(
            "DNS Error Response: {Transport} {ClientEndPoint} TxId=0x{TxId:X4} => {RCode} (TC={Truncated}, WireBytes={WireBytes}, ElapsedMs={ElapsedMs})",
            isTcp ? "TCP" : "UDP",
            clientEndPoint,
            request.Id,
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
}
