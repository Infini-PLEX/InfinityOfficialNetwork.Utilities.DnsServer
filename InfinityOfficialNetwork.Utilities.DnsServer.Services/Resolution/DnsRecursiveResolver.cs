#nullable enable

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

/// <summary>
/// Thread-safe DNS resolver orchestrating conditional domain/reverse routing (<see cref="DnsRoutingMatcher"/>),
/// <see cref="DnsResolutionMode.RecursiveFromRoots"/> (iterative from IANA Root Hints), and
/// <see cref="DnsResolutionMode.PredefinedUpstream"/> (forwarding to configured IP endpoints),
/// using simultaneous multi-server races with aggressive multi-round retries (<see cref="UpstreamTransportExecutor"/>),
/// per-endpoint health/backoff management (<see cref="UpstreamServerHealthManager"/>),
/// RFC 2181/9471 bailiwick validation, full IANA-root-anchored DNSSEC validation, priority-only zone scraping,
/// RFC 6672 <c>DNAME</c> synthesis, RFC 6761/7686 special-use local domains (<see cref="DnsSpecialUseHandler"/>),
/// and RFC 2308 negative caching. Never invokes system DNS resolution.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Orchestrates the end-to-end recursive, routed, and forwarding DNS resolution state machines,
/// SingleFlight deduplication, alias chasing, and cache enrichment while delegating transport execution,
/// health telemetry, and special-use synthesis to dedicated collaborators.
/// </para>
/// <para>
/// <b>Contract:</b> Bounds client lookups by <c>totalBudget</c>, enforces global <c>EnableIPv6</c> and
/// <c>Dnssec.Enabled</c> policies, strips out-of-bailiwick answers/SOAs, cryptographically verifies signed DNSSEC
/// chains via <see cref="IDnssecValidator"/> when enabled, and avoids throwing exceptions for upstream failures,
/// alias cycles, or hop limits (returning structured <c>SERVFAIL</c> outcomes cleanly).
/// </para>
/// </remarks>
internal sealed partial class DnsRecursiveResolver : IDnsRecursiveResolver
{
    private readonly UpstreamTransportExecutor _transportExecutor;
    private readonly UpstreamServerHealthManager _healthManager;
    private readonly IDnsRecordCache _cache;
    private readonly IDnssecValidator _dnssecValidator;
    private readonly DnsRoutingMatcher _routingMatcher;
    private readonly DnsTrafficAnomalyModeler _anomalyModeler;
    private readonly DnsServerOptions _options;
    private readonly IPAddress _selfBindIp;
    private readonly IReadOnlyList<IPEndPoint> _predefinedUpstreamEndPoints;
    private readonly ILogger<DnsRecursiveResolver> _logger;

    private readonly ConcurrentDictionary<SingleFlightKey, SingleFlightEntry> _inFlightLookups = new();
    private readonly ConcurrentDictionary<string, long> _unreachableZoneCache = new(StringComparer.OrdinalIgnoreCase);
    private long _nextResolutionSeq;

    /// <summary>
    /// Initializes a new <see cref="DnsRecursiveResolver"/> bound to the transport executor, health manager,
    /// record cache, DNSSEC validator, routing matcher, and statistical traffic anomaly modeler.
    /// </summary>
    /// <param name="transportExecutor">Simultaneous multi-server + aggressive retry upstream executor.</param>
    /// <param name="healthManager">Shared upstream endpoint health, exponential backoff, and stats manager.</param>
    /// <param name="cache">DNS RRSet, negative, delegation, and priority-tracking cache.</param>
    /// <param name="dnssecValidator">Cryptographic DNSSEC validator anchored at IANA Root KSKs.</param>
    /// <param name="routingMatcher">Compiled conditional domain and reverse-DNS routing rule matcher.</param>
    /// <param name="anomalyModeler">Statistical EWMA client/zone/domain anomaly modeler protecting resolution paths.</param>
    /// <param name="options">Configured server options.</param>
    /// <param name="logger">Structured logger for resolution, routing, DNSSEC, scraping, and cache diagnostics.</param>
    public DnsRecursiveResolver(
        UpstreamTransportExecutor transportExecutor,
        UpstreamServerHealthManager healthManager,
        IDnsRecordCache cache,
        IDnssecValidator dnssecValidator,
        DnsRoutingMatcher routingMatcher,
        DnsTrafficAnomalyModeler anomalyModeler,
        IOptions<DnsServerOptions> options,
        ILogger<DnsRecursiveResolver> logger)
    {
        _transportExecutor = transportExecutor ?? throw new ArgumentNullException(nameof(transportExecutor));
        _healthManager = healthManager ?? throw new ArgumentNullException(nameof(healthManager));
        _cache = cache ?? throw new ArgumentNullException(nameof(cache));
        _dnssecValidator = dnssecValidator ?? throw new ArgumentNullException(nameof(dnssecValidator));
        _routingMatcher = routingMatcher ?? throw new ArgumentNullException(nameof(routingMatcher));
        _anomalyModeler = anomalyModeler ?? throw new ArgumentNullException(nameof(anomalyModeler));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _selfBindIp = IPAddress.TryParse(_options.Listener.BindHost, out IPAddress? parsed)
            ? (parsed.IsIPv4MappedToIPv6 ? parsed.MapToIPv4() : parsed)
            : IPAddress.Loopback;

        // Parse validated IP-only predefined upstreams at startup (respecting EnableIPv6); never perform hostname DNS lookups.
        var predefined = new List<IPEndPoint>();
        if (_options.Resolution.UpstreamForwarders is not null)
        {
            foreach (string raw in _options.Resolution.UpstreamForwarders)
            {
                if (DnsServerOptionsValidator.TryParseUpstreamIpEndPoint(raw, out IPEndPoint? ep) && ep is not null)
                {
                    IPAddress ip = ep.Address.IsIPv4MappedToIPv6 ? ep.Address.MapToIPv4() : ep.Address;
                    if (_options.EnableIPv6 || ip.AddressFamily != AddressFamily.InterNetworkV6)
                    {
                        predefined.Add(new IPEndPoint(ip, ep.Port));
                    }
                }
            }
        }
        _predefinedUpstreamEndPoints = predefined.Distinct().ToList();
    }

    /// <summary>
    /// Counts active backed-off upstream endpoint entries tracked by <see cref="UpstreamServerHealthManager"/>.
    /// </summary>
    /// <returns>Number of currently backed-off nameserver endpoints.</returns>
    public int GetActiveBackoffCount() => _healthManager.GetActiveBackoffCount();

    /// <summary>
    /// Returns an ordered snapshot of cumulative per-upstream-server success and failure health tickers.
    /// </summary>
    /// <returns>Snapshot list of <see cref="UpstreamEndpointStats"/>.</returns>
    public IReadOnlyList<UpstreamEndpointStats> GetUpstreamEndpointStatsSnapshot() =>
        _healthManager.GetStatsSnapshot();

    /// <summary>
    /// Removes expired entries from the temporary unreachable-zone negative backoff map
    /// and prunes stale inactive upstream health and traffic-anomaly tracking entries.
    /// </summary>
    /// <returns>Number of transient state entries evicted.</returns>
    public int ScrubTransientState()
    {
        int removed = 0;
        if (!_unreachableZoneCache.IsEmpty)
        {
            long now = Environment.TickCount64;
            foreach (KeyValuePair<string, long> kvp in _unreachableZoneCache)
            {
                if (now >= kvp.Value && _unreachableZoneCache.TryRemove(kvp))
                {
                    removed++;
                }
            }
        }

        int maxEndpointEntries = Math.Max(10_000, _options.Resolution.MaxUnreachableZoneCacheEntries * 2);
        removed += _healthManager.ScrubStaleEntries(maxEntries: maxEndpointEntries);
        removed += _anomalyModeler.ScrubStaleEntries();
        return removed;
    }

    /// <summary>
    /// Handles a non-recursive (<c>RD=0</c>) request purely from local special-use zones, live cache entries
    /// (including cached namespace enrichment), or the closest cached delegation referral, never opening upstream connections.
    /// </summary>
    /// <param name="spec">Normalized DNS question specification.</param>
    /// <param name="dnssecOk">Whether cached DNSSEC records should be exposed in the response (<c>DO=1</c>).</param>
    /// <param name="clientAddress">Optional remote client IP address for statistical traffic tracking.</param>
    /// <returns>Constructed <see cref="DnsMessage"/> response.</returns>
    public DnsMessage ResolveNonRecursiveFromCacheOrReferral(DnsQuerySpec spec, bool dnssecOk = false, IPAddress? clientAddress = null)
    {
        ArgumentNullException.ThrowIfNull(spec);

        string normalized = DnsNameUtil.NormalizeFqdn(spec.DomainName);
        bool effectiveDnssecOk = _options.Dnssec.Enabled;
        bool clientDnssecOk = _options.Dnssec.Enabled && dnssecOk;

        TrafficAdmissionDecision admission = clientAddress is not null
            ? _anomalyModeler.EvaluateQuery(clientAddress, normalized, spec.QType, isCacheHit: true)
            : TrafficAdmissionDecision.Allowed;

        // Track top-level domain request in lifetime ticker for priority promotion unless suppressed by anomaly modeling.
        if (admission.Action != TrafficAdmissionAction.AllowNoPriorityPromotion)
        {
            _cache.RecordDomainRequest(normalized, spec.QType, spec.QClass, effectiveDnssecOk);
        }

        DnsMessage FinishRd0(DnsMessage msg)
        {
            if (clientAddress is not null)
            {
                _anomalyModeler.RecordOutcome(clientAddress, normalized, msg.EffectiveResponseCode, wasCacheHit: true);
            }
            return msg;
        }

        // Serve RFC 6761/7686 special-use local domains first when enabled.
        if (_options.Resolution.EnableSpecialUseLocalDomains &&
            DnsSpecialUseHandler.TryResolveSpecialUseDomain(spec, normalized, _options.EnableIPv6, _options.Dnssec.Enabled, out DnsMessage? specialMsg))
        {
            Log_Rd0SpecialUse(normalized, DnsTypes.FormatRecordType(spec.QType));
            return FinishRd0(specialMsg!);
        }

        // Return immediate NOERROR NODATA for AAAA (28) queries when IPv6 is globally disabled.
        if (!_options.EnableIPv6 && spec.QType == 28)
        {
            return FinishRd0(DnsSpecialUseHandler.BuildSyntheticMessage(
                spec,
                Array.Empty<DnsResourceRecord>(),
                Array.Empty<DnsResourceRecord>(),
                rcode: 0,
                dnssecStatus: _options.Dnssec.Enabled ? DnssecStatus.Insecure : DnssecStatus.Indeterminate));
        }

        // Fast-path ANY queries hitting a cached domain-wide NXDOMAIN.
        if (spec.QType == 255 && _cache.TryGetNxDomain(normalized, spec.QClass, effectiveDnssecOk, out CachedRecordResult? anyNx))
        {
            Log_Rd0NxDomainHit(normalized, anyNx!.DnssecStatus);
            return FinishRd0(FilterMessageToClientDo(
                DnsSpecialUseHandler.BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), anyNx.AuthorityRecords, 3, dnssecStatus: anyNx.DnssecStatus),
                spec.QType,
                clientDnssecOk));
        }

        // Check exact positive or negative cache entries for non-ANY queries.
        if (spec.QType != 255 && _cache.TryGetEntry(normalized, spec.QType, spec.QClass, effectiveDnssecOk, out CachedRecordResult? cached))
        {
            if (cached!.Kind == CachedResultKind.Positive && !cached.IsCnameAlias)
            {
                Log_Rd0PositiveHit(normalized, DnsTypes.FormatRecordType(spec.QType), cached.DnssecStatus);

                DnsMessage baseMsg = FilterMessageToClientDo(
                    DnsSpecialUseHandler.BuildSyntheticMessage(spec, cached.Records, cached.AuthorityRecords, 0, dnssecStatus: cached.DnssecStatus),
                    spec.QType,
                    clientDnssecOk);

                return FinishRd0(_options.Cache.MaximizeNamespaceResponses
                    ? EnrichMessageWithNamespaceRecords(normalized, spec, baseMsg, clientDnssecOk)
                    : baseMsg);
            }

            if (cached.Kind == CachedResultKind.NxDomain)
            {
                Log_Rd0NxDomainHit(normalized, cached.DnssecStatus);
                return FinishRd0(FilterMessageToClientDo(
                    DnsSpecialUseHandler.BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), cached.AuthorityRecords, 3, dnssecStatus: cached.DnssecStatus),
                    spec.QType,
                    clientDnssecOk));
            }

            if (cached.Kind == CachedResultKind.NoData)
            {
                Log_Rd0NoDataHit(normalized, DnsTypes.FormatRecordType(spec.QType), cached.DnssecStatus);
                return FinishRd0(FilterMessageToClientDo(
                    DnsSpecialUseHandler.BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), cached.AuthorityRecords, 0, dnssecStatus: cached.DnssecStatus),
                    spec.QType,
                    clientDnssecOk));
            }
        }

        if (_options.Resolution.Mode == DnsResolutionMode.PredefinedUpstream)
        {
            Log_Rd0PredefinedMiss(normalized);
        }

        // Fall back to the closest cached delegation (starting at parent for DS queries per RFC 4035 §3.1.4.1).
        (string zoneCut, List<NsTarget> targets) = FindClosestDelegation(normalized, spec.QType);
        var authorityNs = new List<DnsResourceRecord>(targets.Count);
        var additionals = new List<DnsResourceRecord>();

        foreach (NsTarget ns in targets)
        {
            WireParseResult<byte[]> nsWire = DnsWireProtocol.TryEncodeDomainName(ns.HostName);
            if (!nsWire.IsSuccess)
            {
                continue;
            }

            byte[] nsRdata = nsWire.Value!;
            authorityNs.Add(new DnsResourceRecord(
                zoneCut,
                Type: 2,
                RawClass: 1,
                ns.Ttl,
                (ushort)nsRdata.Length,
                ns.HostName,
                nsRdata,
                new DomainTargetRecordData(ns.HostName)));

            foreach (IPAddress ip in ns.GlueAddresses)
            {
                if (!IsUsableNameserverIp(ip, 53)) continue;
                ushort addrType = ip.AddressFamily == AddressFamily.InterNetwork ? (ushort)1 : (ushort)28;
                byte[] ipBytes = ip.GetAddressBytes();
                additionals.Add(new DnsResourceRecord(
                    ns.HostName,
                    addrType,
                    RawClass: 1,
                    ns.Ttl,
                    (ushort)ipBytes.Length,
                    ip.ToString(),
                    ipBytes,
                    new AddressRecordData(ip)));
            }
        }

        Log_Rd0Referral(normalized, zoneCut, authorityNs.Count, additionals.Count);

        return FinishRd0(DnsSpecialUseHandler.BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), authorityNs, rcode: 0, additionals));
    }

    /// <summary>
    /// Resolves a client DNS query asynchronously within <paramref name="totalBudget"/>, tracking lifetime domain request
    /// tickers (promoting frequent domains onto the Priority Domain List and scheduling background zone scraping),
    /// applying statistical anomaly dampening, validating DNSSEC chains, chasing CNAME/DNAME aliases, and enriching replies from cached namespace records.
    /// </summary>
    /// <param name="spec">Query question specification.</param>
    /// <param name="useEdns">Whether to advertise EDNS0 upstream.</param>
    /// <param name="dnssecOk">Whether the client requested <c>DO=1</c>.</param>
    /// <param name="perExchangeTimeout">Per-exchange query timeout.</param>
    /// <param name="totalBudget">Overall resolution wall-clock budget.</param>
    /// <param name="cancellationToken">Server/client cancellation token.</param>
    /// <param name="checkingDisabled">Whether client set <c>CD=1</c> disabling <c>Bogus</c> rejection.</param>
    /// <param name="clientAddress">Optional remote client IP address for statistical anomaly modeling and dampening.</param>
    /// <returns>Complete <see cref="RecursiveResolutionResult"/> with attribution metrics.</returns>
    public async Task<RecursiveResolutionResult> ResolveAsync(
        DnsQuerySpec spec,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        TimeSpan totalBudget,
        CancellationToken cancellationToken,
        bool checkingDisabled = false,
        IPAddress? clientAddress = null)
    {
        ArgumentNullException.ThrowIfNull(spec);

        WireParseResult<byte[]> qnameCheck = DnsWireProtocol.TryEncodeDomainName(spec.DomainName);
        if (!qnameCheck.IsSuccess)
        {
            DnsMessage formErr = DnsSpecialUseHandler.BuildSyntheticMessage(
                spec,
                Array.Empty<DnsResourceRecord>(),
                Array.Empty<DnsResourceRecord>(),
                rcode: 1);

            return new RecursiveResolutionResult(
                formErr,
                FromCache: false,
                Coalesced: false,
                FinalResponder: null,
                NetworkQueries: 0,
                TimeSpan.Zero,
                Array.Empty<string>());
        }

        string normalized = DnsNameUtil.NormalizeFqdn(spec.DomainName);
        bool effectiveDnssecOk = _options.Dnssec.Enabled;
        bool effectiveClientDnssecOk = _options.Dnssec.Enabled && dnssecOk;

        // Probe local special-use/cache status quickly before evaluating statistical dampening so valid cached traffic always serves fast.
        bool isFastLocalHit =
            (_options.Resolution.EnableSpecialUseLocalDomains &&
             DnsSpecialUseHandler.TryResolveSpecialUseDomain(spec, normalized, _options.EnableIPv6, _options.Dnssec.Enabled, out _)) ||
            (!_options.EnableIPv6 && spec.QType == 28) ||
            (spec.QType == 255 && _cache.TryGetNxDomain(normalized, spec.QClass, effectiveDnssecOk, out _)) ||
            (spec.QType != 255 && TryLookupCacheWithDname(normalized, spec.QType, spec.QClass, effectiveDnssecOk, out _));

        TrafficAdmissionDecision admission = clientAddress is not null
            ? _anomalyModeler.EvaluateQuery(clientAddress, normalized, spec.QType, isFastLocalHit)
            : TrafficAdmissionDecision.Allowed;

        if (admission.Action == TrafficAdmissionAction.DampenReject)
        {
            return new RecursiveResolutionResult(
                BuildServfailMessage(spec),
                FromCache: false,
                Coalesced: false,
                FinalResponder: null,
                NetworkQueries: 0,
                TimeSpan.Zero,
                Array.Empty<string>());
        }

        long resId = Interlocked.Increment(ref _nextResolutionSeq);
        using IDisposable scope = DnsRequestContextAccessor.Push(
            _logger,
            ("ResolutionId", resId),
            ("ResolutionMode", _options.Resolution.Mode),
            ("ResolveTarget", spec.DomainName),
            ("ResolveType", DnsTypes.FormatRecordType(spec.QType)));

        using var budgetCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budgetCts.CancelAfter(totalBudget);

        var metrics = new ResolutionMetrics();
        long startTicks = Environment.TickCount64;

        // Register active client demand and LiveClient priority so background scrapes/refreshes yield and defer cleanly.
        using IDisposable priorityScope = UpstreamRequestContext.BeginScope(UpstreamRequestPriority.LiveClient);
        using IDisposable clientActivityScope = _healthManager.EnterClientActivityScope(normalized);

        // Track non-suppressed client requests; priority promotion triggers background channel scraping when enabled.
        if (admission.Action == TrafficAdmissionAction.Allow)
        {
            _cache.RecordDomainRequest(normalized, spec.QType, spec.QClass, effectiveDnssecOk);
        }

        try
        {
            // Answer RFC 6761/7686 special-use local domains directly without touching the network.
            if (_options.Resolution.EnableSpecialUseLocalDomains &&
                DnsSpecialUseHandler.TryResolveSpecialUseDomain(spec, normalized, _options.EnableIPv6, _options.Dnssec.Enabled, out DnsMessage? specialMsg))
            {
                Log_SpecialUseResolved(normalized, DnsTypes.FormatRecordType(spec.QType));
                if (clientAddress is not null)
                {
                    _anomalyModeler.RecordOutcome(clientAddress, normalized, specialMsg!.EffectiveResponseCode, wasCacheHit: true);
                }

                return new RecursiveResolutionResult(
                    specialMsg!,
                    FromCache: true,
                    Coalesced: false,
                    FinalResponder: null,
                    NetworkQueries: 0,
                    TimeSpan.FromMilliseconds(Math.Max(0, Environment.TickCount64 - startTicks)),
                    metrics.TraceSteps);
            }

            // Return immediate NOERROR NODATA for AAAA (28) queries when IPv6 is globally disabled.
            if (!_options.EnableIPv6 && spec.QType == 28)
            {
                DnsMessage noIpv6Msg = DnsSpecialUseHandler.BuildSyntheticMessage(
                    spec,
                    Array.Empty<DnsResourceRecord>(),
                    Array.Empty<DnsResourceRecord>(),
                    rcode: 0,
                    dnssecStatus: _options.Dnssec.Enabled ? DnssecStatus.Insecure : DnssecStatus.Indeterminate);

                if (clientAddress is not null)
                {
                    _anomalyModeler.RecordOutcome(clientAddress, normalized, 0, wasCacheHit: true);
                }

                return new RecursiveResolutionResult(
                    noIpv6Msg,
                    FromCache: true,
                    Coalesced: false,
                    FinalResponder: null,
                    NetworkQueries: 0,
                    TimeSpan.FromMilliseconds(Math.Max(0, Environment.TickCount64 - startTicks)),
                    metrics.TraceSteps);
            }

            DnsMessage message = await ResolveWithChasingAsync(
                spec,
                nsDepth: 0,
                useEdns,
                effectiveDnssecOk,
                clientDnssecOk: effectiveClientDnssecOk,
                checkingDisabled,
                perExchangeTimeout,
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                metrics,
                budgetCts.Token);

            if (budgetCts.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                Log_ResolutionTimedOut(Math.Round(totalBudget.TotalSeconds, 1), spec.DomainName, DnsTypes.FormatRecordType(spec.QType));
                if (clientAddress is not null)
                {
                    _anomalyModeler.RecordOutcome(clientAddress, normalized, rcode: 2, wasCacheHit: false);
                }

                return new RecursiveResolutionResult(
                    BuildServfailMessage(spec),
                    FromCache: false,
                    Coalesced: metrics.AnyCoalesced && metrics.NetworkQueries == 0,
                    metrics.LastResponder,
                    metrics.NetworkQueries,
                    TimeSpan.FromMilliseconds(Math.Max(0, Environment.TickCount64 - startTicks)),
                    metrics.TraceSteps);
            }

            // Reject Bogus DNSSEC responses with SERVFAIL unless client explicitly sent CD=1 (RFC 4035 §3.2.2).
            if (_options.Dnssec.Enabled && message.DnssecStatus == DnssecStatus.Bogus)
            {
                if (!checkingDisabled)
                {
                    Log_DnssecBogusServfail(normalized, DnsTypes.FormatRecordType(spec.QType));

                    var question = new DnsQuestion(normalized, spec.QType, spec.QClass);
                    DnsMessage bogusError = DnsMessage.CreateError(question, rcode: 2, DnssecStatus.Bogus);
                    if (clientAddress is not null)
                    {
                        _anomalyModeler.RecordOutcome(clientAddress, normalized, rcode: 2, wasCacheHit: false);
                    }

                    return new RecursiveResolutionResult(
                        bogusError,
                        FromCache: false,
                        Coalesced: metrics.AnyCoalesced && metrics.NetworkQueries == 0,
                        metrics.LastResponder,
                        metrics.NetworkQueries,
                        TimeSpan.FromMilliseconds(Math.Max(0, Environment.TickCount64 - startTicks)),
                        metrics.TraceSteps);
                }

                Log_DnssecBogusAllowedCd(normalized, DnsTypes.FormatRecordType(spec.QType));
            }

            // Enrich response immediately from already-cached records without enqueuing non-priority scrapes.
            if (_options.Cache.MaximizeNamespaceResponses &&
                message.EffectiveResponseCode == 0 &&
                message.DnssecStatus != DnssecStatus.Bogus &&
                spec.QType != 255)
            {
                message = EnrichMessageWithNamespaceRecords(normalized, spec, message, clientDnssecOk: effectiveClientDnssecOk);
            }

            bool fromCache = metrics.NetworkQueries == 0 && metrics.CacheHits > 0 && !metrics.AnyCoalesced;
            if (!fromCache &&
                message.DnssecStatus != DnssecStatus.Bogus &&
                message.EffectiveResponseCode is 0 or 3)
            {
                message = ApplyMinimumRecordTtl(message);
            }

            if (clientAddress is not null)
            {
                _anomalyModeler.RecordOutcome(clientAddress, normalized, message.EffectiveResponseCode, fromCache);
            }

            return new RecursiveResolutionResult(
                message,
                FromCache: fromCache,
                Coalesced: metrics.AnyCoalesced && metrics.NetworkQueries == 0,
                metrics.LastResponder,
                metrics.NetworkQueries,
                TimeSpan.FromMilliseconds(Math.Max(0, Environment.TickCount64 - startTicks)),
                metrics.TraceSteps);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            Log_ResolutionTimedOut(Math.Round(totalBudget.TotalSeconds, 1), spec.DomainName, DnsTypes.FormatRecordType(spec.QType));
            if (clientAddress is not null)
            {
                _anomalyModeler.RecordOutcome(clientAddress, normalized, rcode: 2, wasCacheHit: false);
            }

            return new RecursiveResolutionResult(
                BuildServfailMessage(spec),
                FromCache: false,
                Coalesced: metrics.AnyCoalesced && metrics.NetworkQueries == 0,
                metrics.LastResponder,
                metrics.NetworkQueries,
                TimeSpan.FromMilliseconds(Math.Max(0, Environment.TickCount64 - startTicks)),
                metrics.TraceSteps);
        }
    }


    private SingleFlightResult BuildFailureStepResult(DnsQuerySpec spec, int netQueries, IPEndPoint? responder, string reason) =>
        new(
            BuildServfailMessage(spec),
            netQueries,
            responder,
            AnsweringZoneCut: null,
            IsFailure: true,
            ErrorReason: reason);

    private DnsMessage BuildServfailMessage(DnsQuerySpec spec) =>
        DnsSpecialUseHandler.BuildSyntheticMessage(
            spec,
            Array.Empty<DnsResourceRecord>(),
            Array.Empty<DnsResourceRecord>(),
            rcode: 2,
            dnssecStatus: DnssecStatus.Indeterminate);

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

    private readonly struct RecordDeduplicationKey : IEquatable<RecordDeduplicationKey>
    {
        private readonly string _owner;
        private readonly ushort _type;
        private readonly ushort _rawClass;
        private readonly string _rdataHex;

        private RecordDeduplicationKey(string owner, ushort type, ushort rawClass, string rdataHex)
        {
            _owner = owner;
            _type = type;
            _rawClass = rawClass;
            _rdataHex = rdataHex;
        }

        public static RecordDeduplicationKey From(DnsResourceRecord rr) =>
            new(DnsNameUtil.NormalizeFqdn(rr.Name), rr.Type, rr.RawClass, Convert.ToHexString(rr.RawRData));

        public bool Equals(RecordDeduplicationKey other) =>
            _type == other._type &&
            _rawClass == other._rawClass &&
            string.Equals(_owner, other._owner, StringComparison.Ordinal) &&
            string.Equals(_rdataHex, other._rdataHex, StringComparison.Ordinal);

        public override bool Equals(object? obj) => obj is RecordDeduplicationKey other && Equals(other);

        public override int GetHashCode() => HashCode.Combine(_owner, _type, _rawClass, _rdataHex);
    }

    private sealed record SingleFlightKey(
        string QName,
        ushort QType,
        ushort QClass,
        bool DnssecOk,
        bool CheckingDisabled,
        UpstreamRequestPriority Priority);

    private sealed class SingleFlightEntry
    {
        private int _metricsClaimed;
        private Func<Task<SingleFlightResult>>? _factory;

        public object? InitiatorRequestId { get; }

        public Lazy<Task<SingleFlightResult>> LazyTask { get; }

        public SingleFlightEntry(object? initiatorRequestId)
        {
            InitiatorRequestId = initiatorRequestId;
            LazyTask = new Lazy<Task<SingleFlightResult>>(
                () => _factory!(),
                LazyThreadSafetyMode.ExecutionAndPublication);
        }

        public void SetFactory(Func<Task<SingleFlightResult>> factory) => _factory = factory;

        public bool TryClaimLeaderMetrics() => Interlocked.CompareExchange(ref _metricsClaimed, 1, 0) == 0;
    }

    private sealed record SingleFlightResult(
        DnsMessage Message,
        int NetworkQueries,
        IPEndPoint? LastResponder,
        string? AnsweringZoneCut = null,
        bool IsFailure = false,
        string? ErrorReason = null);

    private sealed class ResolutionMetrics
    {
        public int NetworkQueries;
        public int CacheHits;
        public bool AnyCoalesced;
        public IPEndPoint? LastResponder;
        public List<string> TraceSteps { get; } = new();
    }

    [LoggerMessage(Level = LogLevel.Debug, Message = "RD=0 special-use local response returned for {QName} {QType}.")]
    private partial void Log_Rd0SpecialUse(string qname, string qtype);

    [LoggerMessage(Level = LogLevel.Debug, Message = "RD=0 positive cache hit for {QName} {QType} (Dnssec={Dnssec}).")]
    private partial void Log_Rd0PositiveHit(string qname, string qtype, DnssecStatus dnssec);

    [LoggerMessage(Level = LogLevel.Debug, Message = "RD=0 NXDOMAIN cache hit for {QName} (Dnssec={Dnssec}).")]
    private partial void Log_Rd0NxDomainHit(string qname, DnssecStatus dnssec);

    [LoggerMessage(Level = LogLevel.Debug, Message = "RD=0 NODATA cache hit for {QName} {QType} (Dnssec={Dnssec}).")]
    private partial void Log_Rd0NoDataHit(string qname, string qtype, DnssecStatus dnssec);

    [LoggerMessage(Level = LogLevel.Debug, Message = "RD=0 cache miss in PredefinedUpstream mode for {QName}; returning root referral without querying upstream.")]
    private partial void Log_Rd0PredefinedMiss(string qname);

    [LoggerMessage(Level = LogLevel.Debug, Message = "RD=0 returning referral for {QName} at zone cut '{ZoneCut}' ({NsCount} NS, {GlueCount} Glue).")]
    private partial void Log_Rd0Referral(string qname, string zoneCut, int nsCount, int glueCount);

    [LoggerMessage(Level = LogLevel.Information, Message = "Resolved special-use domain '{QName}' ({QType}) locally per RFC 6761/7686.")]
    private partial void Log_SpecialUseResolved(string qname, string qtype);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Returning SERVFAIL for '{QName}' {QType}: DNSSEC validation failed (Bogus) and CD=0.")]
    private partial void Log_DnssecBogusServfail(string qname, string qtype);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Allowing Bogus DNSSEC data for '{QName}' {QType} with AD=0 because client set CD=1.")]
    private partial void Log_DnssecBogusAllowedCd(string qname, string qtype);

    [LoggerMessage(Level = LogLevel.Information, Message = "DNS resolution timed out after {BudgetSeconds}s for {QName} {QType}.")]
    private partial void Log_ResolutionTimedOut(double budgetSeconds, string qname, string qtype);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Priority background refresh completed for ({QName}, {QType}): RCode={RCode}, Dnssec={Dnssec}, Queries={Queries}, Server={Server}, Failed={Failed}.")]
    private partial void Log_PriorityRefreshCompleted(string qname, string qtype, string rcode, DnssecStatus dnssec, int queries, string server, bool failed);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Priority background refresh timed out for ({QName}, {QType}).")]
    private partial void Log_PriorityRefreshTimedOut(string qname, string qtype);

    [LoggerMessage(Level = LogLevel.Error, Message = "Unexpected internal error during SingleFlight lookup for ({QName}, {QType}): {Message}")]
    private partial void Log_SingleFlightUnexpectedError(Exception ex, string qname, string qtype, string message);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Starting background non-recursive scrape of {Count} uncached RR types for exact domain '{Domain}' (BudgetMs={BudgetMs}ms).")]
    private partial void Log_DomainScrapeStarting(int count, string domain, long budgetMs);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Background domain scrape short-circuited for '{Domain}' after confirming NXDOMAIN.")]
    private partial void Log_DomainScrapeNxDomainStop(string domain);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Completed background domain scrape for '{Domain}': Scraped={Scraped}, Queries={Queries}, ElapsedMs={ElapsedMs}ms.")]
    private partial void Log_DomainScrapeCompleted(string domain, int scraped, int queries, long elapsedMs);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Background scrape query skipped/failed for ({Domain}, {QType}): {ErrorType} - {Message}")]
    private partial void Log_DomainScrapeTypeFailed(string domain, string qtype, string errorType, string message);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Aborting remaining record scrapes for '{Domain}' because authoritative servers are unreachable ({Failures} consecutive failures).")]
    private partial void Log_DomainScrapeAbortedDueToUnreachableServers(string domain, int failures);

    [LoggerMessage(Level = LogLevel.Debug, Message = "NSEC type-bitmap enumeration for '{Domain}' added {AddedCount} extra RR types (TotalScheduled={TotalCount}).")]
    private partial void Log_DomainScrapeDecodedNsecTypes(string domain, int addedCount, int totalCount);

    [LoggerMessage(Level = LogLevel.Warning, Message = "CNAME/DNAME alias loop detected at '{Target}' while resolving '{InitialQName}'.")]
    private partial void Log_AliasLoopDetected(string target, string initialQName);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Confirmed in-bailiwick terminal NXDOMAIN at '{TerminalTarget}' after CNAME chain.")]
    private partial void Log_InlineTerminalNxDomain(string? terminalTarget);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Continuing CNAME chase after out-of-bailiwick NXDOMAIN to '{NextTarget}'.")]
    private partial void Log_ContinuingOutOfBailiwickCname(string nextTarget);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Following CNAME hop #{Hop}: '{Source}' -> '{Target}'.")]
    private partial void Log_FollowingCnameHop(int hop, string source, string target);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Applying RFC 6672 DNAME '{Owner}' -> '{Target}': rewriting '{QName}' -> '{SynthesizedTarget}'.")]
    private partial void Log_ApplyingDnameSynthesis(string owner, string target, string qname, string synthesizedTarget);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Failed RFC 6672 DNAME target synthesis for '{QName}' via '{Owner}' -> '{Target}'.")]
    private partial void Log_DnameSubstitutionFailed(string qname, string owner, string target);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Exceeded maximum CNAME/DNAME hop depth ({MaxDepth}) resolving '{QName}'.")]
    private partial void Log_ExceededCnameDepth(int maxDepth, string qname);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Cache HIT (ANY NXDOMAIN fast-path) for ({QName}, DO={DoFlag}, Dnssec={Dnssec}).")]
    private partial void Log_SingleStepAnyNxDomainHit(string qname, bool doFlag, DnssecStatus dnssec);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Cache HIT for ({QName}, {QType}, {QClass}, DO={DoFlag}, Dnssec={Dnssec}) -> {Kind}.")]
    private partial void Log_CacheHit(string qname, string qtype, string qclass, bool doFlag, DnssecStatus dnssec, string kind);

#if DEBUG
    [LoggerMessage(Level = LogLevel.Trace, Message = "Cache MISS for ({QName}, {QType}, {QClass}, DO={DoFlag}) at nsDepth={NsDepth}.")]
    private partial void Log_CacheMiss(string qname, string qtype, string qclass, bool doFlag, int nsDepth);
#endif

    [LoggerMessage(Level = LogLevel.Debug, Message = "Executing direct upstream lookup (bypassing SingleFlight) for ({QName}, {QType}, nsDepth={NsDepth}).")]
    private partial void Log_DirectLookupBypassSingleFlight(string qname, string qtype, int nsDepth);

    [LoggerMessage(Level = LogLevel.Debug, Message = "SingleFlight FOLLOWER coalesced onto active flight initiated by RequestId={LeaderRequestId} for ({QName}, {QType}, DO={DoFlag}).")]
    private partial void Log_SingleFlightFollower(object? leaderRequestId, string qname, string qtype, bool doFlag);

    [LoggerMessage(Level = LogLevel.Debug, Message = "SingleFlight LEADER initiated for ({QName}, {QType}, DO={DoFlag}).")]
    private partial void Log_SingleFlightLeader(string qname, string qtype, bool doFlag);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Matched conditional routing rule '{RuleName}' for '{QName}' {QType} -> {EndpointCount} endpoint(s) (RD={RD}, BypassDnssec={BypassDnssec}).")]
    private partial void Log_MatchedRoutingRule(string ruleName, string qname, string qtype, int endpointCount, bool rd, bool bypassDnssec);

    [LoggerMessage(Level = LogLevel.Information, Message = "All {Count} endpoints for routing rule '{RuleName}' failed resolving '{QName}': {Reason}")]
    private partial void Log_AllRoutedUpstreamsFailed(string ruleName, int count, string qname, string reason);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Routed upstream [{RuleName}] {Server} answered '{QName}' {QType}: RCode={RCode}, AN={An}, NS={Ns}, AR={Ar}")]
    private partial void Log_RoutedUpstreamAnswered(string ruleName, IPEndPoint server, string qname, string qtype, string rcode, int an, int ns, int ar);

    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC validation returned Bogus for routed rule '{RuleName}' answer ({QName}, {QType}); skipping cache store.")]
    private partial void Log_RoutedDnssecBogus(string ruleName, string qname, string qtype);

    [LoggerMessage(Level = LogLevel.Information, Message = "All {Count} predefined upstream DNS servers failed resolving '{QName}': {Reason}")]
    private partial void Log_AllPredefinedUpstreamsFailed(int count, string qname, string reason);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Predefined upstream {Server} answered '{QName}' {QType}: RCode={RCode}, AN={An}, NS={Ns}, AR={Ar}")]
    private partial void Log_PredefinedUpstreamAnswered(IPEndPoint server, string qname, string qtype, string rcode, int an, int ns, int ar);

    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC validation returned Bogus for predefined upstream answer ({QName}, {QType}); skipping cache store.")]
    private partial void Log_PredefinedDnssecBogus(string qname, string qtype);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Starting iterative resolution for '{QName}' {QType} from closest zone cut '{ZoneCut}' ({NsCount} servers, nsDepth={NsDepth}).")]
    private partial void Log_IterativeStarting(string qname, string qtype, string zoneCut, int nsCount, int nsDepth);

    [LoggerMessage(Level = LogLevel.Information, Message = "No usable/reachable nameserver IPs for zone '{ZoneCut}' while resolving '{QName}'.")]
    private partial void Log_NoReachableZoneIps(string zoneCut, string qname);

    [LoggerMessage(Level = LogLevel.Information, Message = "All {Count} initial endpoints failed for zone '{ZoneCut}'; resolving remaining glueless NS hostnames...")]
    private partial void Log_FallingBackToGluelessNs(int count, string zoneCut);

    [LoggerMessage(Level = LogLevel.Information, Message = "All candidate nameservers for zone '{ZoneCut}' failed resolving '{QName}': {Reason}")]
    private partial void Log_AllZoneServersFailed(string zoneCut, string qname, string reason);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Accepted response from {Server} (Zone='{ZoneCut}'): RCode={RCode}, AA={AA}, AN={An}, NS={Ns}, AR={Ar}")]
    private partial void Log_IterativeResponseAccepted(IPEndPoint server, string zoneCut, string rcode, bool aa, int an, int ns, int ar);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Referral followed: '{OldCut}' -> '{NewCut}' ({NsCount} servers).")]
    private partial void Log_ReferralFollowed(string oldCut, string? newCut, int nsCount);

    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC validation returned Bogus for authoritative response ({QName}, {QType}, Zone='{ZoneCut}'); skipping cache store.")]
    private partial void Log_IterativeDnssecBogus(string qname, string qtype, string zoneCut);

    [LoggerMessage(Level = LogLevel.Information, Message = "Exceeded maximum delegation hops ({MaxHops}) resolving '{QName}'.")]
    private partial void Log_ExceededDelegationHops(int maxHops, string qname);

    [LoggerMessage(Level = LogLevel.Information, Message = "Accepting last-resort non-AA SOA response from {UpstreamEndPoint} for '{QName}'.")]
    private partial void Log_AcceptedLastResortNonAaSoa(IPEndPoint upstreamEndPoint, string qname);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Cached fallback negative entry (NxDomain={IsNxDomain}, FallbackTtl={FallbackSeconds}s) for ({QName}, {QType}) without SOA.")]
    private partial void Log_FallbackNegativeCached(string qname, string qtype, bool isNxDomain, uint fallbackSeconds);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Rejected out-of-bailiwick SOA in negative response for '{QName}' from zone '{ZoneCut}'.")]
    private partial void Log_RejectedOutOfBailiwickSoa(string qname, string zoneCut);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Resolving glueless NS hostnames for zone '{ZoneCut}' (nsDepth={NsDepth}, UncachedCount={Count}, Force={Force}).")]
    private partial void Log_ResolvingGluelessNs(string zoneCut, int nsDepth, int count, bool force);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Skipping cyclic NS resolution for '{NsHost}'.")]
    private partial void Log_SkippingCyclicNs(string nsHost);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Rejected unspecified/broadcast nameserver IP {Ip}.")]
    private partial void Log_RejectedUnspecifiedNsIp(IPAddress ip);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Rejected self-referential nameserver endpoint {Ip}:{Port}.")]
    private partial void Log_RejectedSelfNsEndpoint(IPAddress ip, int port);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Rejected loopback nameserver glue IP {Ip}.")]
    private partial void Log_RejectedLoopbackNsIp(IPAddress ip);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Rejected non-routable/multicast IPv4 nameserver IP {Ip}.")]
    private partial void Log_RejectedNonRoutableIpv4Ns(IPAddress ip);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Rejected private RFC1918/CGNAT IPv4 nameserver IP {Ip}.")]
    private partial void Log_RejectedPrivateIpv4Ns(IPAddress ip);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Excluded IPv6 nameserver IP {Ip} because EnableIPv6 is false.")]
    private partial void Log_RejectedDisabledIpv6Ns(IPAddress ip);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Rejected multicast/link-local IPv6 nameserver IP {Ip}.")]
    private partial void Log_RejectedMulticastLinkLocalIpv6Ns(IPAddress ip);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Rejected IPv6 ULA nameserver IP {Ip}.")]
    private partial void Log_RejectedIpv6UlaNs(IPAddress ip);
}
