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
/// Executes simultaneous DNS races for live uncached queries and strict single-server sequential queries for
/// background refreshes/scrapes, with multi-round exponential retries, protocol/transport fallback diversity
/// (UDP-first -> on-demand pooled TCP when needed, optional EDNS fallback), and non-throwing health accounting.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Decouples low-level upstream transport dispatch, live-vs-background server scheduling,
/// and multi-round retry policies cleanly from recursive state machine orchestration in <see cref="DnsRecursiveResolver"/>.
/// </para>
/// <para>
/// <b>Contract:</b> Never throws operational exceptions on upstream timeouts, rejections, EOF drops, truncated datagrams,
/// or server error RCODEs. Preserves ambient <c>ScopeType=Request</c> or <c>ScopeType=Internal</c> contexts across awaited hops.
/// When UDP is enabled, queries stay strictly UDP-only unless TCP is required (<c>TC=1</c> truncation or retry fallback after UDP failure).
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
    /// Dispatches upstream DNS resolution across up to <c>1 + Upstream.Retry.MaxRetries</c> rounds:
    /// races <paramref name="candidates"/> in parallel for live uncached client requests, and queries one server
    /// at a time sequentially for background refreshes and priority scrapes, diversifying retries across EDNS and TCP fallback.
    /// </summary>
    /// <param name="candidates">Candidate upstream IP endpoints for the current delegation zone, route, or forwarder pool.</param>
    /// <param name="zoneCutLabel">Diagnostic zone/pool identifier for logs.</param>
    /// <param name="wireSpec">DNS question specification transmitted upstream.</param>
    /// <param name="recursionDesired"><c>RD</c> header flag.</param>
    /// <param name="useEdns">Whether to advertise EDNS0 initially.</param>
    /// <param name="dnssecOk">Whether to set <c>DO=1</c> when EDNS0 is enabled.</param>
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
        bool isLiveClient = effectivePriority == UpstreamRequestPriority.LiveClient;

        int maxRetries = Math.Max(0, _options.Upstream.Retry.MaxRetries);
        if (!isLiveClient)
        {
            // Background refreshes/scrapes traverse every server sequentially inside round 0; keep at most one fallback round.
            maxRetries = Math.Min(maxRetries, 1);
        }

        int totalQueriesSent = 0;
        string? lastErr = null;
        (DnsMessage Message, IPEndPoint Responder, double RttMs)? bestSoftFallback = null;

        long retryBaseMs = Math.Max(1L, UpstreamServerHealthManager.ToClampedMilliseconds(_options.Upstream.Retry.RetryBaseDelay));
        long retryMaxMs = Math.Max(retryBaseMs, UpstreamServerHealthManager.ToClampedMilliseconds(_options.Upstream.Retry.RetryMaxDelay));

        bool roundUseEdns = useEdns;
        bool roundDnssecOk = useEdns && dnssecOk;
        bool forceTcpRetry = false;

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
            List<IPEndPoint> ranked = _healthManager.RankCandidates(candidates, preferUdp: _options.Upstream.EnableUdp, effectivePriority);
            if (isLiveClient && round > 0 && ranked.Count > 1)
            {
                // Rotate starting endpoint across live retry rounds so retries explore fresh paths instead of repeating the same leader.
                int offset = round % ranked.Count;
                if (offset > 0)
                {
                    var rotated = new List<IPEndPoint>(ranked.Count);
                    rotated.AddRange(ranked.Skip(offset));
                    rotated.AddRange(ranked.Take(offset));
                    ranked = rotated;
                }
            }

            bool allowTcpOnUdpFailure = isFinalRound || ranked.Count == 1 || (isLiveClient && round >= 1);

            RoundExecutionResult roundResult = isLiveClient
                ? await ExecuteSingleRaceRoundAsync(
                    ranked,
                    zoneCutLabel,
                    wireSpec,
                    recursionDesired,
                    roundUseEdns,
                    roundDnssecOk,
                    checkingDisabled,
                    perExchangeTimeout,
                    effectivePriority,
                    isFinalRound,
                    forceTcpRetry,
                    allowTcpOnUdpFailure,
                    validateResponse,
                    cancellationToken)
                : await ExecuteSequentialRoundAsync(
                    ranked,
                    zoneCutLabel,
                    wireSpec,
                    recursionDesired,
                    roundUseEdns,
                    roundDnssecOk,
                    checkingDisabled,
                    perExchangeTimeout,
                    effectivePriority,
                    isFinalRound,
                    forceTcpRetry,
                    allowTcpOnUdpFailure,
                    validateResponse,
                    cancellationToken);

            totalQueriesSent += roundResult.QueriesSent;
            if (!string.IsNullOrWhiteSpace(roundResult.LastError))
            {
                lastErr = roundResult.LastError;
            }

            if (roundResult.StrictWinner is not null && roundResult.Responder is not null)
            {
                return (roundResult.StrictWinner, roundResult.Responder, totalQueriesSent, null);
            }

            if (roundResult.SoftFallback is { } soft && bestSoftFallback is null)
            {
                bestSoftFallback = soft;
            }

            // If we obtained a valid soft-fallback response (e.g., non-AA SOA negative reply when no NS differs),
            // do at most one extra retry round for live queries, otherwise accept it cleanly.
            if (bestSoftFallback is not null && (!isLiveClient || round >= 1 || ranked.Count == 1))
            {
                break;
            }

            // Do not waste retry rounds if all candidates explicitly refused/did not implement this query and EDNS wasn't rejected.
            if (roundResult.AllExplicitTerminalRefusal && (!roundUseEdns || !roundResult.SawEdnsRejection))
            {
                break;
            }

            // Diversify transport & protocol strategies on retry rounds.
            if (roundUseEdns && roundResult.SawEdnsRejection && (!roundDnssecOk || !_options.Dnssec.Enabled))
            {
                roundUseEdns = false;
                roundDnssecOk = false;
            }
            else if (isLiveClient && _options.Upstream.EnableUdp && round >= 1 && roundResult.SawUdpTimeoutOrFailure)
            {
                forceTcpRetry = true;
            }
        }

        if (bestSoftFallback is { } chosenFallback)
        {
            _healthManager.RecordEndpointSuccess(chosenFallback.Responder, chosenFallback.RttMs, effectivePriority);
            return (chosenFallback.Message, chosenFallback.Responder, totalQueriesSent, null);
        }

        return (null, null, totalQueriesSent, lastErr ?? $"All {candidates.Count} upstream servers failed across {maxRetries + 1} rounds.");
    }

    /// <summary>
    /// Queries candidate upstream servers strictly one-by-one sequentially for background refreshes and priority scrapes,
    /// stopping immediately on the first strict success and avoiding parallel multi-server fanout.
    /// </summary>
    private async Task<RoundExecutionResult> ExecuteSequentialRoundAsync(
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
        bool forceDirectTcp,
        bool allowTcpOnUdpFailure,
        Func<DnsQueryResult, IPEndPoint, bool, (bool Valid, string? Error)> validateResponse,
        CancellationToken cancellationToken)
    {
        long now = Environment.TickCount64;
        bool hasHealthyTcpPeer = rankedCandidates.Any(ep => !_healthManager.IsTcpRejected(ep, now) && !_healthManager.IsTcpDisabled(ep, now));
        bool allowTcpFallbackForRejected = isFinalRound || rankedCandidates.Count == 1 || !hasHealthyTcpPeer;

        int queriesSent = 0;
        string? lastErr = null;
        (DnsMessage Message, IPEndPoint Responder, double RttMs)? softFallback = null;
        int respondedEndpoints = 0;
        int terminalRefusals = 0;
        bool sawEdnsRejection = false;
        bool sawUdpTimeoutOrFailure = false;

        for (int i = 0; i < rankedCandidates.Count; i++)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                break;
            }

            IPEndPoint ep = rankedCandidates[i];
            if (i < rankedCandidates.Count - 1)
            {
                long checkNow = Environment.TickCount64;
                long currentWaitMs = _healthManager.GetEstimatedBackgroundWaitMs(ep, priority, checkNow);
                if (currentWaitMs > 0L)
                {
                    int bestIdx = i;
                    long bestWaitMs = currentWaitMs;
                    bool bestBlocked = _healthManager.IsBackedOff(ep, checkNow) ||
                                       (!_options.Upstream.EnableUdp && _healthManager.IsTcpRejected(ep, checkNow)) ||
                                       _healthManager.IsTcpDisabled(ep, checkNow);

                    for (int j = i + 1; j < rankedCandidates.Count; j++)
                    {
                        IPEndPoint alt = rankedCandidates[j];
                        bool altBlocked = _healthManager.IsBackedOff(alt, checkNow) ||
                                          (!_options.Upstream.EnableUdp && _healthManager.IsTcpRejected(alt, checkNow)) ||
                                          _healthManager.IsTcpDisabled(alt, checkNow);
                        long altWaitMs = _healthManager.GetEstimatedBackgroundWaitMs(alt, priority, checkNow);

                        bool betterHealth = bestBlocked && !altBlocked;
                        bool sameHealthShorterWait = (bestBlocked == altBlocked) && altWaitMs < bestWaitMs;
                        if (betterHealth || sameHealthShorterWait)
                        {
                            bestIdx = j;
                            bestWaitMs = altWaitMs;
                            bestBlocked = altBlocked;
                            if (!bestBlocked && bestWaitMs == 0L)
                            {
                                break;
                            }
                        }
                    }

                    if (bestIdx != i)
                    {
                        (rankedCandidates[i], rankedCandidates[bestIdx]) = (rankedCandidates[bestIdx], rankedCandidates[i]);
                        ep = rankedCandidates[i];
                        _healthManager.MarkBackgroundCandidateSelected(ep);
                    }
                }
            }

            EndpointAttemptOutcome outcome = await QueryOneEndpointAsync(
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
                forceDirectTcp,
                allowTcpOnUdpFailure: allowTcpOnUdpFailure && (i == rankedCandidates.Count - 1),
                validateResponse,
                () => Interlocked.Increment(ref queriesSent),
                cancellationToken);

            if (outcome.SawEdnsRejection) sawEdnsRejection = true;
            if (outcome.SawUdpTimeoutOrFailure) sawUdpTimeoutOrFailure = true;

            if (outcome.Accepted is not null)
            {
                _healthManager.RecordEndpointSuccess(outcome.Responder, outcome.RttMs, priority);
                return new RoundExecutionResult(
                    outcome.Accepted,
                    outcome.Responder,
                    softFallback,
                    queriesSent,
                    null,
                    AllExplicitTerminalRefusal: false,
                    SawEdnsRejection: sawEdnsRejection,
                    SawUdpTimeoutOrFailure: sawUdpTimeoutOrFailure);
            }

            if (outcome.SoftAccepted is not null)
            {
                if (softFallback is null)
                {
                    softFallback = (outcome.SoftAccepted, outcome.Responder, outcome.RttMs);
                }
                respondedEndpoints++;
                continue;
            }

            if (!outcome.WasCanceled)
            {
                respondedEndpoints++;
                if (outcome.IsTerminalRefusal)
                {
                    terminalRefusals++;
                }

                if (!string.IsNullOrWhiteSpace(outcome.ErrorMessage))
                {
                    lastErr = outcome.ErrorMessage;
                }
            }
        }

        bool allExplicitRefusal = respondedEndpoints > 0 && terminalRefusals == respondedEndpoints;
        return new RoundExecutionResult(
            null,
            null,
            softFallback,
            queriesSent,
            lastErr,
            allExplicitRefusal,
            sawEdnsRejection,
            sawUdpTimeoutOrFailure);
    }

    private async Task<RoundExecutionResult> ExecuteSingleRaceRoundAsync(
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
        bool forceDirectTcp,
        bool allowTcpOnUdpFailure,
        Func<DnsQueryResult, IPEndPoint, bool, (bool Valid, string? Error)> validateResponse,
        CancellationToken cancellationToken)
    {
        long now = Environment.TickCount64;
        bool hasHealthyTcpPeer = rankedCandidates.Any(ep => !_healthManager.IsTcpRejected(ep, now) && !_healthManager.IsTcpDisabled(ep, now));
        bool allowTcpFallbackForRejected = isFinalRound || rankedCandidates.Count == 1 || !hasHealthyTcpPeer;

        int queriesSent = 0;
        string? lastErr = null;
        (DnsMessage Message, IPEndPoint Responder, double RttMs)? softFallback = null;
        int respondedEndpoints = 0;
        int terminalRefusals = 0;
        bool sawEdnsRejection = false;
        bool sawUdpTimeoutOrFailure = false;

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
                forceDirectTcp,
                allowTcpOnUdpFailure,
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

                if (outcome.SawEdnsRejection) sawEdnsRejection = true;
                if (outcome.SawUdpTimeoutOrFailure) sawUdpTimeoutOrFailure = true;

                if (outcome.Accepted is not null)
                {
                    _healthManager.RecordEndpointSuccess(outcome.Responder, outcome.RttMs, priority);

                    foreach ((Task<EndpointAttemptOutcome> otherTask, CancellationTokenSource otherCts) in pending)
                    {
                        try { otherCts.Cancel(); } catch (ObjectDisposedException) { }
                        ObserveAndDisposeCts(otherTask, otherCts);
                    }
                    pending.Clear();

                    return new RoundExecutionResult(
                        outcome.Accepted,
                        outcome.Responder,
                        null,
                        queriesSent,
                        null,
                        AllExplicitTerminalRefusal: false,
                        SawEdnsRejection: sawEdnsRejection,
                        SawUdpTimeoutOrFailure: sawUdpTimeoutOrFailure);
                }

                if (outcome.SoftAccepted is not null)
                {
                    respondedEndpoints++;
                    if (softFallback is null)
                    {
                        softFallback = (outcome.SoftAccepted, outcome.Responder, outcome.RttMs);
                    }
                    continue;
                }

                if (!outcome.WasCanceled)
                {
                    respondedEndpoints++;
                    if (outcome.IsTerminalRefusal)
                    {
                        terminalRefusals++;
                    }
                    if (!string.IsNullOrWhiteSpace(outcome.ErrorMessage))
                    {
                        lastErr = outcome.ErrorMessage;
                    }
                }
            }

            bool allExplicitRefusal = respondedEndpoints > 0 && terminalRefusals == respondedEndpoints;
            return new RoundExecutionResult(
                null,
                null,
                softFallback,
                queriesSent,
                lastErr,
                allExplicitRefusal,
                sawEdnsRejection,
                sawUdpTimeoutOrFailure);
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
        bool forceDirectTcp,
        bool allowTcpOnUdpFailure,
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
            forceDirectTcp,
            allowTcpOnUdpFailure,
            cancellationToken);

        double rttMs = Math.Max(1.0, Environment.TickCount64 - startTicks);

        if (!exchange.IsSuccess)
        {
            if (exchange.Status == TcpWorkerExchangeStatus.Canceled || cancellationToken.IsCancellationRequested)
            {
                return EndpointAttemptOutcome.Canceled(ep);
            }

            string failReason = exchange.ErrorMessage ?? exchange.Status.ToString();
            bool isTransportOverload = exchange.Status != TcpWorkerExchangeStatus.ProtocolError;
            _healthManager.RecordEndpointFailure(ep, failReason, priority, isOverload: isTransportOverload);
            bool udpFailed = _options.Upstream.EnableUdp && !forceDirectTcp &&
                             exchange.Status is TcpWorkerExchangeStatus.TimedOut or TcpWorkerExchangeStatus.ConnectFailed or TcpWorkerExchangeStatus.ConnectRefused or TcpWorkerExchangeStatus.ConnectionBroken;
            return EndpointAttemptOutcome.Failed(ep, rttMs, failReason, sawEdnsRejection: false, isTerminalRefusal: false, sawUdpTimeoutOrFailure: udpFailed);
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

        uint rcode = queryResult.Message.EffectiveResponseCode;
        bool sawEdnsReject = useEdns && rcode is 1 or 4 or 16;
        bool isTerminalRefusal = rcode is 4 or 5;
        bool isOverloadRejection = rcode is 2 or 5;
        string rejectReason = validationErr ?? "Rejected invalid upstream DNS response";
        _healthManager.RecordEndpointFailure(ep, rejectReason, priority, isOverload: isOverloadRejection);
        Log_UpstreamResponseRejected(ep, zoneCutLabel, wireSpec.DomainName, rejectReason);
        return EndpointAttemptOutcome.Failed(ep, rttMs, rejectReason, sawEdnsReject, isTerminalRefusal, sawUdpTimeoutOrFailure: false);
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
        bool forceDirectTcp,
        bool allowTcpOnUdpFailure,
        CancellationToken cancellationToken)
    {
        long nowTicks = Environment.TickCount64;
        bool tcpDisabled = _healthManager.IsTcpDisabled(ep, nowTicks);

        // Use TCP directly only when UDP is disabled or a live retry explicitly escalated to direct TCP (with usable TCP endpoint).
        if (!_options.Upstream.EnableUdp || (forceDirectTcp && !tcpDisabled))
        {
            if (tcpDisabled)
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

        // Strict UDP-first: complete the UDP exchange cleanly without speculative parallel TCP timer opens.
        UpstreamExchangeResult udpResult = await QueryEndpointUdpAsync(
            ep,
            wireSpec,
            recursionDesired,
            useEdns,
            dnssecOk,
            checkingDisabled,
            perExchangeTimeout,
            priority,
            cancellationToken);

        if (udpResult.IsSuccess && !udpResult.Result!.Message.Header.Truncated)
        {
            return udpResult;
        }

        if (udpResult.Status == TcpWorkerExchangeStatus.Canceled || cancellationToken.IsCancellationRequested)
        {
            return udpResult;
        }

        bool truncated = udpResult.IsSuccess && udpResult.Result!.Message.Header.Truncated;
        if (!truncated && !allowTcpOnUdpFailure)
        {
            return udpResult;
        }

        nowTicks = Environment.TickCount64;
        string reason = truncated
            ? "TC=1 truncated datagram"
            : (udpResult.ErrorMessage ?? udpResult.Status.ToString());

        if (_healthManager.IsTcpDisabled(ep, nowTicks) ||
            (!truncated &&
             !allowTcpFallbackForRejected &&
             _healthManager.IsTcpRejected(ep, nowTicks)))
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

    private readonly record struct RoundExecutionResult(
        DnsMessage? StrictWinner,
        IPEndPoint? Responder,
        (DnsMessage Message, IPEndPoint Responder, double RttMs)? SoftFallback,
        int QueriesSent,
        string? LastError,
        bool AllExplicitTerminalRefusal,
        bool SawEdnsRejection,
        bool SawUdpTimeoutOrFailure);

    private sealed record EndpointAttemptOutcome(
        IPEndPoint Responder,
        DnsMessage? Accepted,
        DnsMessage? SoftAccepted,
        double RttMs,
        bool WasCanceled,
        string? ErrorMessage,
        bool SawEdnsRejection,
        bool IsTerminalRefusal,
        bool SawUdpTimeoutOrFailure)
    {
        public static EndpointAttemptOutcome StrictSuccess(IPEndPoint ep, DnsMessage msg, double rttMs) =>
            new(ep, msg, null, rttMs, false, null, false, false, false);

        public static EndpointAttemptOutcome SoftSuccess(IPEndPoint ep, DnsMessage msg, double rttMs, string? note) =>
            new(ep, null, msg, rttMs, false, note, false, false, false);

        public static EndpointAttemptOutcome Failed(
            IPEndPoint ep,
            double rttMs,
            string reason,
            bool sawEdnsRejection,
            bool isTerminalRefusal,
            bool sawUdpTimeoutOrFailure) =>
            new(ep, null, null, rttMs, false, reason, sawEdnsRejection, isTerminalRefusal, sawUdpTimeoutOrFailure);

        public static EndpointAttemptOutcome Canceled(IPEndPoint ep) =>
            new(ep, null, null, 0, true, "Canceled", false, false, false);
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
}
