#nullable enable

using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

/// <summary>
/// Executes multi-server simultaneous DNS races with aggressive multi-round exponential retries,
/// UDP-first transport with configurable fallback delay into persistent pooled TCP (<see cref="IDnsTcpConnectionPool"/>),
/// TCP-rejection skipping for impatient endpoints, and non-throwing fault propagation into <see cref="UpstreamServerHealthManager"/>.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Decouples low-level upstream transport dispatch, UDP/TCP racing, background scrape rate-limiting,
/// and multi-round retry policies cleanly from recursive state machine orchestration in <see cref="DnsRecursiveResolver"/>.
/// </para>
/// <para>
/// <b>Contract:</b> Never throws operational exceptions on upstream timeouts, rejections, EOF drops, truncated datagrams,
/// or server error RCODEs. Preserves ambient <c>ScopeType=Request</c> or <c>ScopeType=Internal</c> contexts across awaited hops
/// and keeps started background pooled TCP opens alive whenever a late UDP response wins first.
/// </para>
/// </remarks>
internal sealed partial class UpstreamTransportExecutor
{
    private readonly IDnsTcpConnectionPool _pool;
    private readonly UpstreamServerHealthManager _healthManager;
    private readonly DnsServerOptions _options;
    private readonly ILogger<UpstreamTransportExecutor> _logger;

    /// <summary>
    /// Initializes a new <see cref="UpstreamTransportExecutor"/>.
    /// </summary>
    /// <param name="pool">Persistent pooled upstream TCP connection manager.</param>
    /// <param name="healthManager">Shared per-endpoint health, backoff, TCP-rejection, and scrape rate-limit coordinator.</param>
    /// <param name="options">Validated server configuration supplying <c>Upstream</c> transport and retry settings.</param>
    /// <param name="logger">Structured logger bound to source-generated <c>[LoggerMessage]</c> methods.</param>
    public UpstreamTransportExecutor(
        IDnsTcpConnectionPool pool,
        UpstreamServerHealthManager healthManager,
        IOptions<DnsServerOptions> options,
        ILogger<UpstreamTransportExecutor> logger)
    {
        _pool = pool ?? throw new ArgumentNullException(nameof(pool));
        _healthManager = healthManager ?? throw new ArgumentNullException(nameof(healthManager));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>
    /// Races all <paramref name="candidates"/> simultaneously across up to <c>1 + Upstream.Retry.MaxRetries</c> rounds
    /// with jittered exponential inter-round backoff, UDP-first with fallback delay to pooled TCP, and per-endpoint
    /// health accounting until a strictly valid (or final soft-fallback) response completes.
    /// </summary>
    /// <param name="candidates">Candidate upstream IP endpoints for the current delegation zone, route, or forwarder pool.</param>
    /// <param name="zoneCutLabel">Diagnostic zone/pool identifier for logs.</param>
    /// <param name="wireSpec">DNS question specification transmitted upstream.</param>
    /// <param name="recursionDesired"><c>RD</c> header flag.</param>
    /// <param name="useEdns">Whether to advertise EDNS0.</param>
    /// <param name="dnssecOk">Whether to set <c>DO=1</c>.</param>
    /// <param name="checkingDisabled">Whether to set <c>CD=1</c>.</param>
    /// <param name="perExchangeTimeout">Timeout ceiling per transport exchange.</param>
    /// <param name="isScrapeRequest"><see langword="true"/> only for background domain scrapes gated by <c>Cache.MaxScrapeRequestsPerUpstreamPerMinute</c>.</param>
    /// <param name="validateResponse">Domain/mode-specific acceptability predicate evaluating strict and last-resort soft validity.</param>
    /// <param name="cancellationToken">Budget or host shutdown cancellation token.</param>
    /// <returns>Accepted <see cref="DnsMessage"/> (or <see langword="null"/> if exhausted/canceled), responder IP, total transmitted upstream attempts, and last error text.</returns>
    public async Task<(DnsMessage? Accepted, IPEndPoint? Responder, int QueriesSent, string? LastError)> ExecuteRaceWithRetriesAsync(
        IReadOnlyList<IPEndPoint> candidates,
        string zoneCutLabel,
        DnsQuerySpec wireSpec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        TimeSpan perExchangeTimeout,
        bool isScrapeRequest,
        Func<DnsQueryResult, IPEndPoint, bool, (bool Valid, string? Error)> validateResponse,
        CancellationToken cancellationToken)
    {
        if (candidates.Count == 0)
        {
            return (null, null, 0, $"No candidate endpoints for '{zoneCutLabel}'.");
        }

        if (cancellationToken.IsCancellationRequested)
        {
            return (null, null, 0, "Canceled before upstream dispatch.");
        }

        UpstreamRequestPriority effectivePriority = isScrapeRequest
            ? UpstreamRequestPriority.BackgroundScrape
            : UpstreamRequestContext.Current;

        int maxRetries = Math.Max(0, _options.Upstream.Retry.MaxRetries);
        int totalQueriesSent = 0;
        string? lastErr = null;
        (DnsMessage Message, IPEndPoint Responder, double RttMs)? bestSoftFallback = null;

        long retryBaseMs = Math.Max(1L, UpstreamServerHealthManager.ToClampedMilliseconds(_options.Upstream.Retry.RetryBaseDelay));
        long retryMaxMs = Math.Max(retryBaseMs, UpstreamServerHealthManager.ToClampedMilliseconds(_options.Upstream.Retry.RetryMaxDelay));

        for (int round = 0; round <= maxRetries; round++)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                break;
            }

            if (round > 0)
            {
                int shift = Math.Min(round - 1, 16);
                double scaled = retryBaseMs * Math.Pow(2.0, shift);
                long deterministicWaitMs = scaled >= retryMaxMs ? retryMaxMs : (long)scaled;
                int maxJitter = (int)Math.Clamp(deterministicWaitMs / 5L, 1L, 250L);
                long backoffWaitMs = Math.Min(retryMaxMs, deterministicWaitMs + Random.Shared.Next(0, maxJitter + 1));

                Log_RetryingCandidateRound(zoneCutLabel, wireSpec.DomainName, DnsTypes.FormatRecordType(wireSpec.QType), round, maxRetries, backoffWaitMs, lastErr ?? "no valid response");

                if (!await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(backoffWaitMs), cancellationToken))
                {
                    break;
                }
            }

            bool isFinalRound = round == maxRetries;
            List<IPEndPoint> ranked = _healthManager.RankCandidates(candidates, preferUdp: _options.Upstream.EnableUdp);

            (DnsMessage? strictWinner, IPEndPoint? strictResponder, (DnsMessage Message, IPEndPoint Responder, double RttMs)? roundSoft, int roundQueries, string? roundErr) =
                await ExecuteSingleRaceRoundAsync(
                    ranked,
                    zoneCutLabel,
                    wireSpec,
                    recursionDesired,
                    useEdns,
                    dnssecOk,
                    checkingDisabled,
                    perExchangeTimeout,
                    effectivePriority,
                    isFinalRound,
                    validateResponse,
                    cancellationToken);

            totalQueriesSent += roundQueries;
            if (!string.IsNullOrWhiteSpace(roundErr))
            {
                lastErr = roundErr;
            }

            if (strictWinner is not null && strictResponder is not null)
            {
                return (strictWinner, strictResponder, totalQueriesSent, null);
            }

            if (roundSoft is { } soft && bestSoftFallback is null)
            {
                bestSoftFallback = soft;
            }

            // If we obtained a valid soft-fallback response (e.g., non-AA SOA negative reply when no NS differs),
            // do one extra retry round at most if multiple candidates existed, otherwise accept it cleanly.
            if (bestSoftFallback is not null && (round >= 1 || ranked.Count == 1))
            {
                break;
            }
        }

        if (bestSoftFallback is { } chosenFallback)
        {
            _healthManager.RecordEndpointSuccess(chosenFallback.Responder, chosenFallback.RttMs, effectivePriority);
            return (chosenFallback.Message, chosenFallback.Responder, totalQueriesSent, null);
        }

        return (null, null, totalQueriesSent, lastErr ?? $"All {candidates.Count} upstream servers failed across {maxRetries + 1} rounds.");
    }

    private async Task<(DnsMessage? StrictWinner, IPEndPoint? Responder, (DnsMessage Message, IPEndPoint Responder, double RttMs)? SoftFallback, int QueriesSent, string? LastError)> ExecuteSingleRaceRoundAsync(
        List<IPEndPoint> rankedCandidates,
        string zoneCutLabel,
        DnsQuerySpec wireSpec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        TimeSpan perExchangeTimeout,
        UpstreamRequestPriority priority,
        bool isFinalRound,
        Func<DnsQueryResult, IPEndPoint, bool, (bool Valid, string? Error)> validateResponse,
        CancellationToken cancellationToken)
    {
        long now = Environment.TickCount64;
        bool hasHealthyTcpPeer = rankedCandidates.Any(ep => !_healthManager.IsTcpRejected(ep, now) && !_healthManager.IsTcpDisabled(ep, now));
        bool allowTcpFallbackForRejected = isFinalRound || rankedCandidates.Count == 1 || !hasHealthyTcpPeer;

        int queriesSent = 0;
        string? lastErr = null;
        (DnsMessage Message, IPEndPoint Responder, double RttMs)? softFallback = null;

        var pending = new List<(Task<EndpointAttemptOutcome> Task, CancellationTokenSource Cts)>(rankedCandidates.Count);
        foreach (IPEndPoint ep in rankedCandidates)
        {
            var attemptCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            Task<EndpointAttemptOutcome> attemptTask = QueryOneEndpointAsync(
                ep,
                zoneCutLabel,
                wireSpec,
                recursionDesired,
                useEdns,
                dnssecOk,
                checkingDisabled,
                perExchangeTimeout,
                priority,
                allowTcpFallbackForRejected,
                validateResponse,
                () => Interlocked.Increment(ref queriesSent),
                attemptCts.Token);

            pending.Add((attemptTask, attemptCts));
        }

        try
        {
            while (pending.Count > 0)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    break;
                }

                Task<EndpointAttemptOutcome> finishedTask = await Task.WhenAny(pending.Select(static p => p.Task));
                int finishedIndex = pending.FindIndex(p => ReferenceEquals(p.Task, finishedTask));
                (Task<EndpointAttemptOutcome> _, CancellationTokenSource finishedCts) = pending[finishedIndex];
                pending.RemoveAt(finishedIndex);

                EndpointAttemptOutcome outcome;
                try
                {
                    outcome = await finishedTask;
                }
                finally
                {
                    finishedCts.Dispose();
                }

                if (outcome.Accepted is not null)
                {
                    _healthManager.RecordEndpointSuccess(outcome.Responder, outcome.RttMs, priority);

                    foreach ((Task<EndpointAttemptOutcome> otherTask, CancellationTokenSource otherCts) in pending)
                    {
                        try { otherCts.Cancel(); } catch (ObjectDisposedException) { }
                        ObserveAndDisposeCts(otherTask, otherCts);
                    }
                    pending.Clear();

                    return (outcome.Accepted, outcome.Responder, null, queriesSent, null);
                }

                if (outcome.SoftAccepted is not null && softFallback is null)
                {
                    softFallback = (outcome.SoftAccepted, outcome.Responder, outcome.RttMs);
                    continue;
                }

                if (!outcome.WasCanceled && !string.IsNullOrWhiteSpace(outcome.ErrorMessage))
                {
                    lastErr = outcome.ErrorMessage;
                }
            }

            return (null, null, softFallback, queriesSent, lastErr);
        }
        finally
        {
            if (pending.Count > 0)
            {
                foreach ((Task<EndpointAttemptOutcome> remainingTask, CancellationTokenSource remainingCts) in pending)
                {
                    try { remainingCts.Cancel(); } catch (ObjectDisposedException) { }
                    ObserveAndDisposeCts(remainingTask, remainingCts);
                }
                pending.Clear();
            }
        }
    }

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
            cancellationToken);

        double rttMs = Math.Max(1.0, Environment.TickCount64 - startTicks);

        if (!exchange.IsSuccess)
        {
            if (exchange.Status == TcpWorkerExchangeStatus.Canceled || cancellationToken.IsCancellationRequested)
            {
                return EndpointAttemptOutcome.Canceled(ep);
            }

            string failReason = exchange.ErrorMessage ?? exchange.Status.ToString();
            _healthManager.RecordEndpointFailure(ep, failReason, priority);
            return EndpointAttemptOutcome.Failed(ep, rttMs, failReason);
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

        string rejectReason = validationErr ?? "Rejected invalid upstream DNS response";
        _healthManager.RecordEndpointFailure(ep, rejectReason, priority);
        Log_UpstreamResponseRejected(ep, zoneCutLabel, wireSpec.DomainName, rejectReason);
        return EndpointAttemptOutcome.Failed(ep, rttMs, rejectReason);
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
        CancellationToken cancellationToken)
    {
        if (!_options.Upstream.EnableUdp)
        {
            if (_healthManager.IsTcpDisabled(ep, Environment.TickCount64))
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

        var udpCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Task<UpstreamExchangeResult> udpTask = QueryEndpointUdpAsync(
            ep,
            wireSpec,
            recursionDesired,
            useEdns,
            dnssecOk,
            checkingDisabled,
            perExchangeTimeout,
            priority,
            udpCts.Token);

        using var delayCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Task<bool> delayTask = UpstreamServerHealthManager.TryDelayAsync(_options.Upstream.UdpFallbackDelay, delayCts.Token);
        Task firstCompleted = await Task.WhenAny(udpTask, delayTask);

        if (firstCompleted == udpTask)
        {
            delayCts.Cancel();
            if (cancellationToken.IsCancellationRequested)
            {
                try { udpCts.Cancel(); } catch (ObjectDisposedException) { }
                ObserveAndDisposeCts(udpTask, udpCts);
                return UpstreamExchangeResult.Failed(TcpWorkerExchangeStatus.Canceled, "Upstream UDP attempt canceled.");
            }

            UpstreamExchangeResult udpResult = await udpTask;
            udpCts.Dispose();

            if (udpResult.IsSuccess && !udpResult.Result!.Message.Header.Truncated)
            {
                return udpResult;
            }

            bool truncated = udpResult.IsSuccess && udpResult.Result!.Message.Header.Truncated;
            string reason = truncated
                ? "TC=1 truncated datagram"
                : (udpResult.ErrorMessage ?? udpResult.Status.ToString());

            if (_healthManager.IsTcpDisabled(ep, Environment.TickCount64) ||
                (!truncated &&
                 !allowTcpFallbackForRejected &&
                 _healthManager.IsTcpRejected(ep, Environment.TickCount64)))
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

        if (cancellationToken.IsCancellationRequested)
        {
            try { udpCts.Cancel(); } catch (ObjectDisposedException) { }
            ObserveAndDisposeCts(udpTask, udpCts);
            return UpstreamExchangeResult.Failed(TcpWorkerExchangeStatus.Canceled, "Upstream exchange canceled while waiting for UDP fallback delay.");
        }

        // If endpoint has TCP disabled or is currently marked TCP-rejected, avoid opening futile TCP sockets
        // and continue awaiting the live UDP exchange until perExchangeTimeout/cancellation.
        long nowTicks = Environment.TickCount64;
        bool tcpDisabled = _healthManager.IsTcpDisabled(ep, nowTicks);
        if (tcpDisabled || (!allowTcpFallbackForRejected && _healthManager.IsTcpRejected(ep, nowTicks)))
        {
            string skipReason = tcpDisabled ? "TCP permanently/long-term disabled" : "TCP-rejection cooldown active";
            Log_SkippingTcpFallbackForRejectedPeer(ep, wireSpec.DomainName, skipReason);
            UpstreamExchangeResult waitedUdp = await udpTask;
            udpCts.Dispose();

            if (waitedUdp.IsSuccess && waitedUdp.Result!.Message.Header.Truncated && !tcpDisabled)
            {
                Log_UpstreamUdpFallbackTcp(ep, wireSpec.DomainName, "TC=1 truncated datagram");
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

            return waitedUdp;
        }

        int fallbackMs = (int)Math.Round(_options.Upstream.UdpFallbackDelay.TotalMilliseconds);
        Log_UpstreamUdpFallbackTcp(ep, wireSpec.DomainName, $"{fallbackMs}ms timeout elapsed; opening TCP in parallel");

        // Launch pooled TCP with CancellationToken.None for live queries so TCP finishes opening in the pool
        // even if UDP wins first; pass cancellationToken for background traffic so aborted scrapes/refreshes drop cleanly.
        Task<UpstreamExchangeResult> tcpTask = _pool.QueryEndPointAsync(
            ep,
            wireSpec,
            recursionDesired,
            useEdns,
            dnssecOk,
            perExchangeTimeout,
            priority == UpstreamRequestPriority.LiveClient ? CancellationToken.None : cancellationToken,
            checkingDisabled,
            priority);

        using var cancelSignal = new CancellationSignal(cancellationToken);
        Task cancelSignalTask = cancelSignal.Task;
        Task parallelWinner = await Task.WhenAny(udpTask, tcpTask, cancelSignalTask);

        if (parallelWinner == cancelSignalTask || cancellationToken.IsCancellationRequested)
        {
            try { udpCts.Cancel(); } catch (ObjectDisposedException) { }
            ObserveAndDisposeCts(udpTask, udpCts);
            ObserveTaskFault(tcpTask);
            return UpstreamExchangeResult.Failed(TcpWorkerExchangeStatus.Canceled, "Upstream UDP/TCP parallel exchange canceled.");
        }

        if (parallelWinner == udpTask)
        {
            UpstreamExchangeResult udpOutcome = await udpTask;
            if (udpOutcome.IsSuccess && !udpOutcome.Result!.Message.Header.Truncated)
            {
                udpCts.Dispose();
                ObserveTaskFault(tcpTask);
                Log_UpstreamUdpWonAfterTcpStarted(ep, wireSpec.DomainName);
                return udpOutcome;
            }

            udpCts.Dispose();
            return await AwaitTaskWithCancellationAsync(tcpTask, cancelSignalTask, cancellationToken, "TCP fallback canceled");
        }

        // tcpTask completed first.
        UpstreamExchangeResult tcpOutcome = await tcpTask;
        if (tcpOutcome.IsSuccess)
        {
            try { udpCts.Cancel(); } catch (ObjectDisposedException) { }
            ObserveAndDisposeCts(udpTask, udpCts);
            return tcpOutcome;
        }

        // TCP failed early: give still-pending UDP datagram a chance before declaring failure.
        if (!udpTask.IsCompleted)
        {
            UpstreamExchangeResult lateUdp = await AwaitTaskWithCancellationAsync(udpTask, cancelSignalTask, cancellationToken, "Late UDP canceled");
            udpCts.Dispose();
            if (lateUdp.IsSuccess && !lateUdp.Result!.Message.Header.Truncated)
            {
                return lateUdp;
            }

            if (lateUdp.IsSuccess &&
                lateUdp.Result!.Message.Header.Truncated &&
                !_healthManager.IsTcpDisabled(ep, Environment.TickCount64))
            {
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
        }
        else
        {
            ObserveAndDisposeCts(udpTask, udpCts);
        }

        return tcpOutcome;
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
        ushort udpPayloadSize = (ushort)Math.Clamp(_options.Listener.MaxResponseUdpSize, 512, 4096);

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

            using var socket = new Socket(ep.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            var abortState = new SocketAbortState(socket);
            using var deadlineTimer = new Timer(
                static s => ((SocketAbortState)s!).Abort(2),
                abortState,
                TimeSpan.FromMilliseconds(Math.Min(remainingMs, int.MaxValue)),
                Timeout.InfiniteTimeSpan);
            using CancellationTokenRegistration cancelReg = cancellationToken.Register(
                static s => ((SocketAbortState)s!).Abort(1),
                abortState);
            using var saea = new SocketAsyncEventArgs();

            byte[] queryBytes = wireQuery.Value!;
            saea.RemoteEndPoint = ep;
            (SocketError connErr, _, int connAbort) = await ExecuteSaeaOperationAsync(
                abortState,
                saea,
                cancellationToken,
                static (sock, args) => sock.ConnectAsync(args));

            if (connErr != SocketError.Success || connAbort != 0)
            {
                abortState.MarkExchangeComplete();
                return MapUdpSocketFailure(ep, perExchangeTimeout, connErr, connAbort, cancellationToken);
            }

            saea.RemoteEndPoint = null;
            saea.SetBuffer(queryBytes, 0, queryBytes.Length);
            (SocketError sendErr, _, int sendAbort) = await ExecuteSaeaOperationAsync(
                abortState,
                saea,
                cancellationToken,
                static (sock, args) => sock.SendAsync(args));

            if (sendErr != SocketError.Success || sendAbort != 0)
            {
                abortState.MarkExchangeComplete();
                return MapUdpSocketFailure(ep, perExchangeTimeout, sendErr, sendAbort, cancellationToken);
            }

            byte[] recvBuffer = new byte[4096];
            while (true)
            {
                saea.RemoteEndPoint = null;
                saea.SetBuffer(recvBuffer, 0, recvBuffer.Length);
                (SocketError recvErr, int received, int recvAbort) = await ExecuteSaeaOperationAsync(
                    abortState,
                    saea,
                    cancellationToken,
                    static (sock, args) => sock.ReceiveAsync(args));

                if (recvErr != SocketError.Success || recvAbort != 0)
                {
                    abortState.MarkExchangeComplete();
                    return MapUdpSocketFailure(ep, perExchangeTimeout, recvErr, recvAbort, cancellationToken);
                }

                if (received < 12)
                {
                    abortState.MarkExchangeComplete();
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
                    abortState.MarkExchangeComplete();
                    return UpstreamExchangeResult.Failed(
                        TcpWorkerExchangeStatus.ProtocolError,
                        parsedResult.ErrorMessage ?? $"Malformed UDP DNS response from {ep}.");
                }

                DnsMessage parsed = parsedResult.Value!;
                uint effectiveRcode = parsed.EffectiveResponseCode;
                if (attemptEdns &&
                    ((parsed.EdnsInfo is null && effectiveRcode is 1 or 4) || effectiveRcode == 16))
                {
                    abortState.MarkExchangeComplete();
                    attemptEdns = false;
                    break;
                }

                abortState.MarkExchangeComplete();
                return UpstreamExchangeResult.Succeeded(
                    new DnsQueryResult(ep, ReusedConnection: false, received, TimeSpan.Zero, parsed));
            }
        }

        return UpstreamExchangeResult.Failed(
            TcpWorkerExchangeStatus.ProtocolError,
            $"Upstream UDP query to {ep} failed after EDNS fallback.");
    }

    private static async Task<(SocketError Error, int BytesTransferred, int AbortReason)> ExecuteSaeaOperationAsync(
        SocketAbortState abortState,
        SocketAsyncEventArgs saea,
        CancellationToken cancellationToken,
        Func<Socket, SocketAsyncEventArgs, bool> startOp)
    {
        var tcs = new TaskCompletionSource<(SocketError Error, int Bytes)>(TaskCreationOptions.RunContinuationsAsynchronously);

        void OnCompleted(object? _, SocketAsyncEventArgs args) =>
            tcs.TrySetResult((args.SocketError, args.BytesTransferred));

        saea.Completed += OnCompleted;
        try
        {
            bool pending;
            lock (abortState.Gate)
            {
                if (abortState.AbortReason != 0)
                {
                    return (SocketError.OperationAborted, 0, abortState.AbortReason);
                }

                if (cancellationToken.IsCancellationRequested)
                {
                    abortState.AbortReason = 1;
                    return (SocketError.OperationAborted, 0, 1);
                }

                pending = startOp(abortState.Socket, saea);
                if (!pending)
                {
                    return (saea.SocketError, saea.BytesTransferred, saea.SocketError == SocketError.Success ? 0 : abortState.AbortReason);
                }
            }

            (SocketError err, int bytes) = await tcs.Task;
            int reason = err == SocketError.Success ? 0 : Volatile.Read(ref abortState.AbortReason);
            return (err, bytes, reason);
        }
        finally
        {
            saea.Completed -= OnCompleted;
        }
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

    private sealed class SocketAbortState
    {
        public readonly Socket Socket;
        public readonly object Gate = new();
        public bool ExchangeDone;
        public int AbortReason;

        public SocketAbortState(Socket socket) => Socket = socket;

        public void Abort(int reason)
        {
            lock (Gate)
            {
                if (ExchangeDone)
                {
                    return;
                }

                if (AbortReason == 0)
                {
                    AbortReason = reason;
                }

                try
                {
                    Socket.Dispose();
                }
                catch (ObjectDisposedException)
                {
                }
            }
        }

        public void MarkExchangeComplete()
        {
            lock (Gate)
            {
                ExchangeDone = true;
            }
        }
    }

    private sealed class CancellationSignal : IDisposable
    {
        private readonly CancellationTokenRegistration _registration;

        public Task Task { get; }

        public CancellationSignal(CancellationToken cancellationToken)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                Task = Task.CompletedTask;
                return;
            }

            if (!cancellationToken.CanBeCanceled)
            {
                Task = System.Threading.Tasks.Task.Delay(Timeout.InfiniteTimeSpan);
                return;
            }

            var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            Task = tcs.Task;
            _registration = cancellationToken.Register(
                static state => ((TaskCompletionSource)state!).TrySetResult(),
                tcs);
        }

        public void Dispose() => _registration.Dispose();
    }

    private static async Task<UpstreamExchangeResult> AwaitTaskWithCancellationAsync(
        Task<UpstreamExchangeResult> task,
        Task cancelSignalTask,
        CancellationToken cancellationToken,
        string cancelMessage)
    {
        Task finished = await Task.WhenAny(task, cancelSignalTask);
        if (finished == task)
        {
            return await task;
        }

        if (cancellationToken.IsCancellationRequested)
        {
            ObserveTaskFault(task);
            return UpstreamExchangeResult.Failed(TcpWorkerExchangeStatus.Canceled, cancelMessage);
        }

        return await task;
    }

    private static void ObserveTaskFault(Task task)
    {
        if (task.IsCompleted)
        {
            _ = task.Exception;
            return;
        }

        _ = task.ContinueWith(
            static t => _ = t.Exception,
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously | TaskContinuationOptions.OnlyOnFaulted,
            TaskScheduler.Default);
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

    private sealed record EndpointAttemptOutcome(
        IPEndPoint Responder,
        DnsMessage? Accepted,
        DnsMessage? SoftAccepted,
        double RttMs,
        bool WasCanceled,
        string? ErrorMessage)
    {
        public static EndpointAttemptOutcome StrictSuccess(IPEndPoint ep, DnsMessage msg, double rttMs) =>
            new(ep, msg, null, rttMs, false, null);

        public static EndpointAttemptOutcome SoftSuccess(IPEndPoint ep, DnsMessage msg, double rttMs, string? note) =>
            new(ep, null, msg, rttMs, false, note);

        public static EndpointAttemptOutcome Failed(IPEndPoint ep, double rttMs, string reason) =>
            new(ep, null, null, rttMs, false, reason);

        public static EndpointAttemptOutcome Canceled(IPEndPoint ep) =>
            new(ep, null, null, 0, true, "Canceled");
    }

    /// <summary>Logs dispatching an upstream query attempt to a specific candidate endpoint.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Querying {UpstreamEndPoint} (Zone='{ZoneCut}') for '{QName}' {QType} (RD={RD}, EDNS={Edns}, DO={DoFlag}, CD={CD}).")]
    private partial void Log_QueryingEndpoint(
        IPEndPoint upstreamEndPoint,
        string zoneCut,
        string qName,
        string qType,
        bool rd,
        bool edns,
        bool doFlag,
        bool cd);

    /// <summary>Logs initiating another simultaneous candidate race round under aggressive retry backoff.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Retrying upstream candidates for '{QName}' {QType} (Zone='{ZoneCut}', Round={Round}/{MaxRetries}, DelayMs={DelayMs}ms, PrevError={PrevError}).")]
    private partial void Log_RetryingCandidateRound(
        string zoneCut,
        string qName,
        string qType,
        int round,
        int maxRetries,
        long delayMs,
        string prevError);

    /// <summary>Logs rejection of an unsuitable or failed upstream response (such as SERVFAIL, REFUSED, or lame answer).</summary>
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Nameserver {UpstreamEndPoint} (Zone='{ZoneCut}') response rejected for '{QName}': {Reason}")]
    private partial void Log_UpstreamResponseRejected(IPEndPoint upstreamEndPoint, string zoneCut, string qName, string reason);

    /// <summary>Logs fallback from upstream UDP to persistent pooled TCP.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Upstream UDP to {UpstreamEndPoint} for '{QName}' falling back to TCP ({Reason}).")]
    private partial void Log_UpstreamUdpFallbackTcp(IPEndPoint upstreamEndPoint, string qName, string reason);

    /// <summary>Logs skipping proactive TCP open because the peer endpoint is currently marked TCP-rejected.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Skipping proactive TCP fallback to {UpstreamEndPoint} for '{QName}' ({Reason}).")]
    private partial void Log_SkippingTcpFallbackForRejectedPeer(IPEndPoint upstreamEndPoint, string qName, string reason);

    /// <summary>Logs a valid UDP response winning after parallel TCP connection opening already started.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Upstream UDP response from {UpstreamEndPoint} for '{QName}' arrived after parallel TCP open started; returning UDP immediately while TCP finishes opening.")]
    private partial void Log_UpstreamUdpWonAfterTcpStarted(IPEndPoint upstreamEndPoint, string qName);
}
