#nullable enable

using System.Collections.Concurrent;
using System.IO;
using System.Net;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Transport;

/// <summary>
/// Thread-safe TCP-only connection pool managing strictly one OS TCP socket and one dedicated
/// <see cref="System.Threading.Channels.Channel{T}"/>-backed <see cref="TcpServerWorker"/> per remote <see cref="IPEndPoint"/>.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Enforces RFC 7766 persistent upstream DNS-over-TCP connection reuse across all upstream
/// servers (predefined resolvers, IANA root servers, TLD referrals, and authoritative nameservers) with zero UDP upstream fallback.
/// </para>
/// <para>
/// <b>Contract:</b> Bounds retries strictly to the remaining query timeout budget, supports RFC 6891 §6.2.2 EDNS0 fallback,
/// remembers endpoints lacking RFC 8490 DSO support so fresh sockets switch directly to configurable dummy DNS keep-alive queries,
/// and serializes successor socket creation behind draining predecessor sockets so only one socket exists per endpoint.
/// </para>
/// </remarks>
internal sealed partial class DnsTcpConnectionPool : IDnsTcpConnectionPool
{
    private const long DsoUnsupportedCacheTtlMs = 30 * 60_000L;

    private readonly DnsServerOptions _options;
    private readonly ILogger<DnsTcpConnectionPool> _logger;
    private readonly ILoggerFactory _loggerFactory;

    private readonly ConcurrentDictionary<IPEndPoint, TcpServerWorker> _workers = new();
    private readonly ConcurrentDictionary<IPEndPoint, Task> _drainingWorkers = new();
    private readonly ConcurrentDictionary<IPEndPoint, long> _dsoUnsupportedUntil = new();
    private readonly object _workerReplaceLock = new();
    private readonly CancellationTokenSource _poolCts = new();
    private int _disposeState;

    /// <summary>
    /// Initializes a new <see cref="DnsTcpConnectionPool"/> ready to multiplex upstream DNS-over-TCP exchanges.
    /// </summary>
    /// <param name="options">Configured server options governing upstream timeouts, keep-alive probes, and dummy query frequency.</param>
    /// <param name="logger">Pool-level structured logger.</param>
    /// <param name="loggerFactory">Factory used to create typed loggers for dedicated <see cref="TcpServerWorker"/> instances.</param>
    public DnsTcpConnectionPool(
        IOptions<DnsServerOptions> options,
        ILogger<DnsTcpConnectionPool> logger,
        ILoggerFactory loggerFactory)
    {
        // Guard injected dependencies cleanly before accepting queries.
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _loggerFactory = loggerFactory ?? throw new ArgumentNullException(nameof(loggerFactory));
    }

    /// <summary>
    /// Executes an upstream DNS-over-TCP query against <paramref name="endPoint"/> with transparent RFC 6891 §6.2.2
    /// plain-DNS fallback if the upstream rejects EDNS0 (<c>BADVERS</c>, or <c>FORMERR</c>/<c>NOTIMP</c> without <c>OPT</c>).
    /// </summary>
    /// <param name="endPoint">Target remote IP address and TCP port.</param>
    /// <param name="spec">Target DNS question (<c>QNAME</c>, <c>QTYPE</c>, <c>QCLASS</c>).</param>
    /// <param name="recursionDesired">Value of the upstream <c>RD</c> query header flag.</param>
    /// <param name="useEdns">Whether to advertise EDNS0 + RFC 7828 empty keepalive on the first attempt.</param>
    /// <param name="dnssecOk">Whether to set <c>DO=1</c> in the outgoing EDNS0 <c>OPT</c> header.</param>
    /// <param name="queryTimeout">Timeout budget shared across reconnect retries for an exchange.</param>
    /// <param name="cancellationToken">Caller cancellation token.</param>
    /// <param name="checkingDisabled">Whether to set <c>CD=1</c> in the upstream query header.</param>
    /// <returns>Decoded <see cref="DnsQueryResult"/> returned by the upstream server.</returns>
    public async Task<DnsQueryResult> QueryEndPointAsync(
        IPEndPoint endPoint,
        DnsQuerySpec spec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        TimeSpan queryTimeout,
        CancellationToken cancellationToken,
        bool checkingDisabled = false)
    {
        if (Volatile.Read(ref _disposeState) != 0)
        {
            throw new ObjectDisposedException(nameof(DnsTcpConnectionPool));
        }

        // Attempt with requested EDNS setting first, falling back once to plain DNS if rejected per RFC 6891 §6.2.2.
        bool attemptEdns = useEdns;
        for (int ednsAttempt = 0; ednsAttempt < 2; ednsAttempt++)
        {
            DnsQueryResult result = await SendViaWorkerWithRetryAsync(
                endPoint,
                spec,
                recursionDesired,
                attemptEdns,
                dnssecOk,
                checkingDisabled,
                queryTimeout,
                cancellationToken);

            uint effectiveRcode = result.Message.EffectiveResponseCode;
            if (attemptEdns &&
                ((result.Message.EdnsInfo is null && effectiveRcode is 1 or 4) || effectiveRcode == 16))
            {
                Log_EdnsFallbackToPlainDns(endPoint, DnsTypes.FormatRCode(effectiveRcode), result.Message.EdnsInfo is not null);
                attemptEdns = false;
                continue;
            }

            return result;
        }

        throw new InvalidOperationException("Unreachable EDNS retry state.");
    }

    /// <summary>
    /// Dispatches a query through the cached or replacement <see cref="TcpServerWorker"/> for <paramref name="endPoint"/>,
    /// retrying once on a fresh TCP connection if <see cref="ConnectionBrokenException"/> occurs while remaining timeout budget allows.
    /// </summary>
    /// <param name="endPoint">Remote upstream endpoint.</param>
    /// <param name="spec">Query question specification.</param>
    /// <param name="recursionDesired"><c>RD</c> header bit.</param>
    /// <param name="useEdns">Whether to include EDNS0 OPT.</param>
    /// <param name="dnssecOk">Whether to set <c>DO=1</c>.</param>
    /// <param name="checkingDisabled">Whether to set <c>CD=1</c>.</param>
    /// <param name="queryTimeout">Total timeout budget bounding both attempt #0 and any reconnect retry.</param>
    /// <param name="cancellationToken">Caller cancellation token.</param>
    /// <returns>Decoded <see cref="DnsQueryResult"/>.</returns>
    private async Task<DnsQueryResult> SendViaWorkerWithRetryAsync(
        IPEndPoint endPoint,
        DnsQuerySpec spec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        TimeSpan queryTimeout,
        CancellationToken cancellationToken)
    {
        DnsLogScope? capturedScope = DnsRequestContextAccessor.CurrentScopeObject;
        long exchangeDeadlineTicks = Environment.TickCount64 + Math.Max(1L, (long)queryTimeout.TotalMilliseconds);

        // Execute up to 2 attempts under a single shared exchange deadline so reconnect retries cannot double timeouts.
        for (int attempt = 0; attempt < 2; attempt++)
        {
            long remainingMs = exchangeDeadlineTicks - Environment.TickCount64;
            if (remainingMs <= 0)
            {
                var exhaustedEx = new TimeoutException(
                    $"Timed out after {queryTimeout.TotalSeconds:0.#}s waiting for TCP exchange with {endPoint}.");
                Log_ExchangeBudgetExhausted(exhaustedEx, attempt + 1, endPoint, spec.DomainName, DnsTypes.FormatRecordType(spec.QType));
                throw exhaustedEx;
            }

            TimeSpan remainingTimeout = TimeSpan.FromMilliseconds(remainingMs);
            var tcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);

            var workItem = new TcpQueryWorkItem(
                txId => DnsWireProtocol.BuildTcpDnsQuery(txId, spec, recursionDesired, useEdns, dnssecOk, checkingDisabled),
                remainingTimeout,
                exchangeDeadlineTicks,
                capturedScope,
                tcs);

            TcpServerWorker worker = EnqueueToActiveOrReplacementWorker(endPoint, workItem);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(remainingTimeout);

            try
            {
                byte[] responseBytes = await tcs.Task.WaitAsync(timeoutCts.Token);
                DnsMessage parsed = DnsWireProtocol.ParseDnsResponse(responseBytes, workItem.AssignedTxId, spec, _logger);

                // Apply any RFC 7828 server idle timeout or immediate close(0) advertisement.
                if (parsed.EdnsInfo?.KeepaliveTimeoutCs is ushort timeoutUnits)
                {
                    if (timeoutUnits == 0)
                    {
                        Log_UpstreamKeepaliveCloseRequested(endPoint);
                        worker.NotifyServerRequestedClose();
                    }
                    else
                    {
                        TimeSpan negotiated = TimeSpan.FromMilliseconds(timeoutUnits * 100.0);
                        Log_UpstreamKeepaliveNegotiated(endPoint, (long)Math.Round(negotiated.TotalMilliseconds));
                        worker.UpdateServerIdleTimeout(negotiated, "RFC7828-Negotiated");
                    }
                }

                return new DnsQueryResult(
                    endPoint,
                    workItem.WasReusedConnection,
                    responseBytes.Length,
                    worker.IdleTimeout,
                    parsed);
            }
            catch (ConnectionBrokenException ex) when (attempt == 0)
            {
                Log_ConnectionBrokenRetrying(ex, endPoint);
                continue;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                workItem.MarkCallerCancelled();
                throw;
            }
            catch (OperationCanceledException)
            {
                var timeoutEx = new TimeoutException(
                    $"Timed out after {queryTimeout.TotalSeconds:0.#}s waiting for TCP response from {endPoint}.");
                workItem.MarkTimedOut(timeoutEx.Message);
                Log_UpstreamQueryTimedOut(
                    timeoutEx,
                    Math.Round(queryTimeout.TotalSeconds, 2),
                    endPoint,
                    spec.DomainName,
                    DnsTypes.FormatRecordType(spec.QType));
                throw timeoutEx;
            }
        }

        throw new IOException($"Failed DNS-over-TCP exchange with {endPoint} after reconnect.");
    }

    /// <summary>
    /// Enqueues <paramref name="workItem"/> onto the active healthy <see cref="TcpServerWorker"/> for <paramref name="endPoint"/>,
    /// or atomically creates and starts a replacement worker chained behind any draining predecessor.
    /// </summary>
    /// <param name="endPoint">Target remote upstream endpoint.</param>
    /// <param name="workItem">Prepared upstream query work item.</param>
    /// <returns>The accepting <see cref="TcpServerWorker"/> instance owning the single cached TCP connection.</returns>
    private TcpServerWorker EnqueueToActiveOrReplacementWorker(IPEndPoint endPoint, TcpQueryWorkItem workItem)
    {
        if (Volatile.Read(ref _disposeState) != 0)
        {
            throw new ObjectDisposedException(nameof(DnsTcpConnectionPool));
        }

        // Fast lock-free path when an active worker already accepts the work item.
        if (_workers.TryGetValue(endPoint, out TcpServerWorker? fastWorker) &&
            fastWorker.TryEnqueue(workItem))
        {
            return fastWorker;
        }

        // Serialized worker replacement path guaranteeing strictly one live OS socket per endpoint.
        lock (_workerReplaceLock)
        {
            if (Volatile.Read(ref _disposeState) != 0)
            {
                throw new ObjectDisposedException(nameof(DnsTcpConnectionPool));
            }

            if (_workers.TryGetValue(endPoint, out TcpServerWorker? existing) &&
                existing.TryEnqueue(workItem))
            {
                return existing;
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
                _options,
                _loggerFactory.CreateLogger<TcpServerWorker>(),
                _poolCts.Token);

            if (!replacement.TryEnqueue(workItem))
            {
                if (Volatile.Read(ref _disposeState) != 0)
                {
                    throw new ObjectDisposedException(nameof(DnsTcpConnectionPool));
                }
                throw new IOException($"Failed to enqueue query to initial TCP worker for {endPoint}.");
            }

            _workers[endPoint] = replacement;
            _drainingWorkers[endPoint] = replacement.Completion;
            replacement.EnsureStarted();

            Log_CreatedTcpWorker(endPoint, predecessorCompletion is not null, initialDsoUnsupported);

            return replacement;
        }
    }

    /// <summary>
    /// Checks whether <paramref name="endPoint"/> recently rejected or dropped an RFC 8490 DSO probe so new sockets
    /// bypass DSO probing and rely directly on dummy keep-alive queries (if enabled).
    /// </summary>
    /// <param name="endPoint">Remote upstream endpoint.</param>
    /// <returns><see langword="true"/> if DSO is cached as unsupported for <paramref name="endPoint"/>.</returns>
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

    /// <summary>
    /// Records that <paramref name="endPoint"/> does not support RFC 8490 DSO KeepAlive for the next 30 minutes
    /// so subsequent workers do not repeatedly trigger upstream disconnects on <c>Opcode=6</c>.
    /// </summary>
    /// <param name="endPoint">Remote upstream endpoint.</param>
    private void MarkDsoUnsupported(IPEndPoint endPoint)
    {
        _dsoUnsupportedUntil[endPoint] = Environment.TickCount64 + DsoUnsupportedCacheTtlMs;
    }

    /// <summary>
    /// Collects current telemetry snapshots from every active pooled upstream TCP worker.
    /// </summary>
    /// <returns>List of <see cref="ConnectionSnapshot"/> records.</returns>
    public IReadOnlyList<ConnectionSnapshot> GetSnapshots() =>
        _workers.Values.Select(w => w.GetSnapshot()).ToList();

    /// <summary>
    /// Shuts down all cached upstream TCP workers and awaits full socket cleanup under an explicit internal log scope.
    /// </summary>
    /// <returns>Completed <see cref="ValueTask"/> once all workers and draining sockets have terminated.</returns>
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

        // Snapshot active and draining workers under lock before initiating concurrent shutdown.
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
            catch (Exception ex)
            {
                Log_DisposeWorkerWaitException(ex);
            }
        }

        _drainingWorkers.Clear();
        _dsoUnsupportedUntil.Clear();
        _poolCts.Dispose();
    }

    /// <summary>Logs RFC 6891 plain-DNS fallback after an upstream rejected EDNS0.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Upstream {EndPoint} returned {RCode} (EdnsInfo={HasOpt}) with EDNS0; falling back to plain DNS per RFC 6891 §6.2.2.")]
    private partial void Log_EdnsFallbackToPlainDns(IPEndPoint endPoint, string rCode, bool hasOpt);

    /// <summary>Logs exhaustion of the upstream TCP exchange budget before an attempt.</summary>
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Upstream TCP exchange budget exhausted before attempt #{Attempt} to {EndPoint} for {QName} {QType}.")]
    private partial void Log_ExchangeBudgetExhausted(Exception ex, int attempt, IPEndPoint endPoint, string qName, string qType);

    /// <summary>Logs an upstream RFC 7828 keepalive timeout=0 immediate drain request.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Upstream {EndPoint} signaled RFC 7828 keepalive timeout=0; draining worker.")]
    private partial void Log_UpstreamKeepaliveCloseRequested(IPEndPoint endPoint);

    /// <summary>Logs a peer-negotiated RFC 7828 idle timeout interval in milliseconds.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Upstream {EndPoint} negotiated RFC 7828 TCP idle timeout={TimeoutMs}ms.")]
    private partial void Log_UpstreamKeepaliveNegotiated(IPEndPoint endPoint, long timeoutMs);

    /// <summary>Logs a broken TCP worker connection that will be retried once on a fresh socket.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "TCP connection to {EndPoint} broke during attempt #1; retrying once on fresh connection.")]
    private partial void Log_ConnectionBrokenRetrying(Exception ex, IPEndPoint endPoint);

    /// <summary>Logs a per-exchange upstream TCP query timeout.</summary>
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Upstream TCP query timed out after {TimeoutSeconds}s to {EndPoint} for {QName} {QType}.")]
    private partial void Log_UpstreamQueryTimedOut(Exception ex, double timeoutSeconds, IPEndPoint endPoint, string qName, string qType);

    /// <summary>Logs allocation of a dedicated upstream <see cref="TcpServerWorker"/>.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Created dedicated TCP worker for upstream endpoint {EndPoint} (HadPredecessor={HasPred}, DsoKnownUnsupported={DsoUnsupported}).")]
    private partial void Log_CreatedTcpWorker(IPEndPoint endPoint, bool hasPred, bool dsoUnsupported);

    /// <summary>Logs connection pool shutdown and active worker count.</summary>
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Disposing DnsTcpConnectionPool and shutting down {Count} active workers...")]
    private partial void Log_DisposingConnectionPool(int count);

    /// <summary>Logs benign worker completion exceptions observed during pool shutdown.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Exception awaiting worker completions during pool disposal.")]
    private partial void Log_DisposeWorkerWaitException(Exception ex);
}
