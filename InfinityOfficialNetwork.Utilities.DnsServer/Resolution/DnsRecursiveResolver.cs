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
        if (_options.Resolution.PredefinedUpstreamServers is not null)
        {
            foreach (string raw in _options.Resolution.PredefinedUpstreamServers)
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

    /// <summary>
    /// Refreshes an expiring or expired RRSet on a priority-listed domain in the background without incrementing
    /// lifetime domain request tickers or consuming background scrape RPM quota, performing full DNSSEC validation before updating the cache.
    /// </summary>
    /// <param name="domainName">Priority domain name to refresh.</param>
    /// <param name="qtype">16-bit RR type code to refresh.</param>
    /// <param name="qclass">16-bit DNS class code.</param>
    /// <param name="dnssecOk">Effective DNSSEC partition flag.</param>
    /// <param name="cancellationToken">Scrubber shutdown cancellation token.</param>
    /// <returns><see langword="true"/> if upstream resolution succeeded cleanly; <see langword="false"/> on failure or timeout.</returns>
    public async Task<bool> RefreshCachedRecordAsync(
        string domainName,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        CancellationToken cancellationToken)
    {
        if (!_options.EnableIPv6 && qtype == 28)
        {
            return true;
        }

        string normalized = DnsNameUtil.NormalizeFqdn(domainName);
        if (_options.Resolution.EnableSpecialUseLocalDomains &&
            DnsSpecialUseHandler.TryResolveSpecialUseDomain(new DnsQuerySpec(normalized, qtype, qclass), normalized, _options.EnableIPv6, _options.Dnssec.Enabled, out _))
        {
            return true;
        }

        long resId = Interlocked.Increment(ref _nextResolutionSeq);
        using IDisposable scope = DnsRequestContextAccessor.Push(
            _logger,
            ("ResolutionId", resId),
            ("ResolutionMode", _options.Resolution.Mode),
            ("ResolveTarget", normalized),
            ("ResolveType", DnsTypes.FormatRecordType(qtype)));

        using IDisposable priorityScope = UpstreamRequestContext.BeginScope(UpstreamRequestPriority.BackgroundRefresh);
        using var budgetCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budgetCts.CancelAfter(_options.Resolution.PerClientQueryBudget);

        bool effectiveDnssecOk = _options.Dnssec.Enabled && dnssecOk;
        var activeNs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            SingleFlightResult refreshed = await ExecuteModeLookupAsync(
                normalized,
                qtype,
                qclass,
                nsDepth: 0,
                useEdns: true,
                dnssecOk: effectiveDnssecOk,
                _options.Upstream.QueryTimeout,
                activeNs,
                budgetCts.Token,
                checkingDisabled: false,
                skipDnssecValidation: false,
                skipCacheStore: false,
                harvestSupplementary: true,
                isScrapeRequest: false);

            // Chase returned CNAME/DNAME aliases cleanly if the terminal requested RRSet was not included inline.
            if (!refreshed.IsFailure &&
                refreshed.Message.EffectiveResponseCode == 0 &&
                refreshed.Message.DnssecStatus != DnssecStatus.Bogus &&
                qtype is not (5 or 43 or 46 or 47 or 48 or 50 or 255) &&
                !refreshed.Message.Answers.Any(r =>
                    DnsNameUtil.NormalizeFqdn(r.Name) == normalized &&
                    r.Type == qtype))
            {
                string terminalAlias = ResolveTerminalAliasTarget(normalized, refreshed.Message.Answers);
                if (!string.Equals(terminalAlias, normalized, StringComparison.Ordinal))
                {
                    await ResolveWithChasingAsync(
                        new DnsQuerySpec(terminalAlias, qtype, qclass),
                        nsDepth: 0,
                        useEdns: true,
                        effectiveDnssecOk: effectiveDnssecOk,
                        clientDnssecOk: effectiveDnssecOk,
                        checkingDisabled: false,
                        _options.Upstream.QueryTimeout,
                        activeNs,
                        new ResolutionMetrics(),
                        budgetCts.Token);
                }
            }

            Log_PriorityRefreshCompleted(
                normalized,
                DnsTypes.FormatRecordType(qtype),
                DnsTypes.FormatRCode(refreshed.Message.EffectiveResponseCode),
                refreshed.Message.DnssecStatus,
                refreshed.NetworkQueries,
                refreshed.LastResponder?.ToString() ?? "none",
                refreshed.IsFailure);

            return !refreshed.IsFailure && refreshed.Message.DnssecStatus != DnssecStatus.Bogus;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            Log_PriorityRefreshTimedOut(normalized, DnsTypes.FormatRecordType(qtype));
            return false;
        }
    }

    /// <summary>
    /// Enumerates zone RR types for a priority domain (via configured seed list plus NSEC type-bitmap discovery),
    /// queries core delegation-warming types sequentially before querying secondary uncached RR types with bounded concurrency,
    /// yields/preempts cleanly when live client traffic arrives for the domain, and returns an explicit
    /// <see cref="DnsScrapeOutcome"/> for retry/deferral tracking.
    /// </summary>
    /// <param name="domainName">Target priority domain name to enumerate and scrape.</param>
    /// <param name="qclass">16-bit DNS class code.</param>
    /// <param name="dnssecOk">Effective DNSSEC partition flag.</param>
    /// <param name="cancellationToken">Scrubber shutdown cancellation token.</param>
    /// <returns>Outcome classifying success, confirmed NXDOMAIN, skipped, or complete upstream failure.</returns>
    public async Task<DnsScrapeOutcome> ScrapeDomainAllTypesAsync(
        string domainName,
        ushort qclass,
        bool dnssecOk,
        CancellationToken cancellationToken)
    {
        string normalized = DnsNameUtil.NormalizeFqdn(domainName);
        if (normalized == ".")
        {
            return DnsScrapeOutcome.Skipped;
        }

        if (_options.Resolution.EnableSpecialUseLocalDomains &&
            DnsSpecialUseHandler.TryResolveSpecialUseDomain(new DnsQuerySpec(normalized, 1, qclass), normalized, _options.EnableIPv6, _options.Dnssec.Enabled, out _))
        {
            return DnsScrapeOutcome.Skipped;
        }

        if (_healthManager.IsClientQueryingDomain(normalized))
        {
            return DnsScrapeOutcome.PreemptedByClient;
        }

        bool effectiveDnssecOk = _options.Dnssec.Enabled && dnssecOk;

        if (_cache.TryGetNxDomain(normalized, qclass, effectiveDnssecOk, out _))
        {
            Log_DomainScrapeNxDomainStop(normalized);
            return DnsScrapeOutcome.NxDomain;
        }

        // Build candidate zone RR-type list starting from configured seed types and any already-cached NSEC bitmap.
        var scheduledTypes = new List<ushort>();
        var seenTypes = new HashSet<ushort>();

        void TryScheduleType(ushort rrType)
        {
            if (rrType is 0 or 41 or 46 or 47 or 50 or 249 or 250 or 251 or 252 or 253 or 254 or 255)
            {
                return;
            }
            if (!_options.EnableIPv6 && rrType == 28)
            {
                return;
            }
            if (!effectiveDnssecOk && rrType is 43 or 48 or 51 or 59 or 60)
            {
                return;
            }
            if (seenTypes.Add(rrType))
            {
                scheduledTypes.Add(rrType);
            }
        }

        foreach (string typeText in _options.Cache.ScrapeTypes)
        {
            if (DnsTypes.TryParseRecordType(typeText, out ushort rrType))
            {
                TryScheduleType(rrType);
            }
        }

        // Decode any already-cached NSEC TypeBitMaps for this exact owner to enumerate domain-specific RR types.
        if (effectiveDnssecOk &&
            _cache.TryGetEntry(normalized, 47, qclass, dnssecOk: true, out CachedRecordResult? cachedNsec) &&
            cachedNsec!.Kind == CachedResultKind.Positive)
        {
            foreach (DnsResourceRecord rr in cachedNsec.Records)
            {
                if (rr.Type == 47 &&
                    rr.ParsedData is NsecRecordData nsecData &&
                    string.Equals(DnsNameUtil.NormalizeFqdn(rr.Name), normalized, StringComparison.Ordinal))
                {
                    foreach (ushort mappedType in DnssecCanonicalizer.DecodeTypeBitmap(nsecData.TypeBitMaps))
                    {
                        TryScheduleType(mappedType);
                    }
                }
            }
        }

        using IDisposable priorityScope = UpstreamRequestContext.BeginScope(UpstreamRequestPriority.BackgroundScrape);
        long resId = Interlocked.Increment(ref _nextResolutionSeq);
        using IDisposable scope = DnsRequestContextAccessor.Push(
            _logger,
            ("ResolutionId", resId),
            ("ResolutionMode", _options.Resolution.Mode),
            ("ResolveTarget", normalized),
            ("ResolveType", "SCRAPE"));

        long startTicks = Environment.TickCount64;
        long timeoutMs = Math.Clamp(UpstreamServerHealthManager.ToClampedMilliseconds(_options.Cache.ScrapeTimeout), 1000L, int.MaxValue);
        using var scrapeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        scrapeCts.CancelAfter(TimeSpan.FromMilliseconds(timeoutMs));

        int attemptedTypes = 0;
        int succeededTypes = 0;
        int totalQueries = 0;
        int observedNxDomain = 0;
        int preemptedByClient = 0;
        int consecutiveUpstreamFailures = 0;

        // Warm core primary RR types sequentially first (A, optional AAAA, NS) so zone delegations & DNSSEC keys cache cleanly
        // before any NSEC probe or secondary RR fan-out runs.
        var primaryCandidates = new List<ushort>(3);
        if (scheduledTypes.Contains(1)) primaryCandidates.Add(1);
        if (_options.EnableIPv6 && scheduledTypes.Contains(28)) primaryCandidates.Add(28);
        if (scheduledTypes.Contains(2)) primaryCandidates.Add(2);

        foreach (ushort primaryType in primaryCandidates)
        {
            if (_healthManager.IsClientQueryingDomain(normalized))
            {
                return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.PreemptedByClient;
            }
            if (scrapeCts.IsCancellationRequested)
            {
                return Volatile.Read(ref succeededTypes) > 0
                    ? DnsScrapeOutcome.Success
                    : (cancellationToken.IsCancellationRequested || Volatile.Read(ref attemptedTypes) == 0 ? DnsScrapeOutcome.Skipped : DnsScrapeOutcome.Failed);
            }

            if (_cache.TryGetEntry(normalized, primaryType, qclass, effectiveDnssecOk, out CachedRecordResult? cachedPrimary))
            {
                if (cachedPrimary!.Kind == CachedResultKind.NxDomain)
                {
                    Log_DomainScrapeNxDomainStop(normalized);
                    return DnsScrapeOutcome.NxDomain;
                }
                continue;
            }

            if (_healthManager.IsClientTrafficRecentlyActive())
            {
                _ = await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(75), scrapeCts.Token);
                if (_healthManager.IsClientQueryingDomain(normalized))
                {
                    return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.PreemptedByClient;
                }
                if (scrapeCts.IsCancellationRequested)
                {
                    return Volatile.Read(ref succeededTypes) > 0
                        ? DnsScrapeOutcome.Success
                        : (cancellationToken.IsCancellationRequested || Volatile.Read(ref attemptedTypes) == 0 ? DnsScrapeOutcome.Skipped : DnsScrapeOutcome.Failed);
                }
            }

            Interlocked.Increment(ref attemptedTypes);
            SingleFlightResult primaryStep = await ExecuteModeLookupAsync(
                normalized,
                primaryType,
                qclass,
                nsDepth: 0,
                useEdns: true,
                dnssecOk: effectiveDnssecOk,
                _options.Upstream.QueryTimeout,
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                scrapeCts.Token,
                checkingDisabled: false,
                skipDnssecValidation: false,
                skipCacheStore: false,
                harvestSupplementary: false,
                isScrapeRequest: true);

            Interlocked.Add(ref totalQueries, primaryStep.NetworkQueries);

            if (_healthManager.IsClientQueryingDomain(normalized))
            {
                return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.PreemptedByClient;
            }
            if (cancellationToken.IsCancellationRequested)
            {
                return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.Skipped;
            }

            if (scrapeCts.IsCancellationRequested)
            {
                long abortMs = Math.Max(0L, Environment.TickCount64 - startTicks);
                Log_DomainScrapeCompleted(normalized, Volatile.Read(ref succeededTypes), totalQueries, abortMs);
                return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.Failed;
            }

            if (primaryStep.IsFailure)
            {
                Log_DomainScrapeTypeFailed(normalized, DnsTypes.FormatRecordType(primaryType), "UpstreamFailure", primaryStep.ErrorReason ?? "failed");
                int fails = Interlocked.Increment(ref consecutiveUpstreamFailures);
                int maxPrimaryFails = Math.Max(1, _options.Cache.MaxPrimaryScrapeTypeFailures);
                if (fails >= maxPrimaryFails && Volatile.Read(ref succeededTypes) == 0)
                {
                    Log_DomainScrapeAbortedDueToUnreachableServers(normalized, fails);
                    long abortMs = Math.Max(0L, Environment.TickCount64 - startTicks);
                    Log_DomainScrapeCompleted(normalized, 0, totalQueries, abortMs);
                    return DnsScrapeOutcome.Failed;
                }
                continue;
            }

            Interlocked.Increment(ref succeededTypes);
            Interlocked.Exchange(ref consecutiveUpstreamFailures, 0);

            if (primaryStep.Message.EffectiveResponseCode == 3 &&
                primaryStep.Message.Answers.Count == 0 &&
                primaryStep.Message.DnssecStatus != DnssecStatus.Bogus)
            {
                Log_DomainScrapeNxDomainStop(normalized);
                long nxElapsed = Math.Max(0L, Environment.TickCount64 - startTicks);
                Log_DomainScrapeCompleted(normalized, Volatile.Read(ref succeededTypes), totalQueries, nxElapsed);
                return DnsScrapeOutcome.NxDomain;
            }
        }

        // Phase 1: Probe NSEC (47) when DNSSEC-OK is active and uncached to enumerate the domain's authoritative RRset bitmap.
        // Do not advance consecutiveUpstreamFailures if NSEC is rejected (e.g., NSEC3/unsigned authoritative zones).
        if (effectiveDnssecOk &&
            !_cache.TryGetEntry(normalized, 47, qclass, dnssecOk: true, out _) &&
            !scrapeCts.IsCancellationRequested &&
            !_healthManager.IsClientQueryingDomain(normalized))
        {
            if (_healthManager.IsClientTrafficRecentlyActive())
            {
                _ = await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(75), scrapeCts.Token);
            }

            if (!scrapeCts.IsCancellationRequested && _healthManager.IsClientQueryingDomain(normalized))
            {
                return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.PreemptedByClient;
            }
            if (!scrapeCts.IsCancellationRequested && !_healthManager.IsClientQueryingDomain(normalized))
            {
                Interlocked.Increment(ref attemptedTypes);

            SingleFlightResult nsecProbe = await ExecuteModeLookupAsync(
                normalized,
                qtype: 47,
                qclass,
                nsDepth: 0,
                useEdns: true,
                dnssecOk: true,
                _options.Upstream.QueryTimeout,
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                scrapeCts.Token,
                checkingDisabled: false,
                skipDnssecValidation: false,
                skipCacheStore: false,
                harvestSupplementary: false,
                isScrapeRequest: true);

            Interlocked.Add(ref totalQueries, nsecProbe.NetworkQueries);

            if (_healthManager.IsClientQueryingDomain(normalized))
            {
                return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.PreemptedByClient;
            }
            if (cancellationToken.IsCancellationRequested)
            {
                return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.Skipped;
            }

            if (scrapeCts.IsCancellationRequested)
            {
                long abortMs = Math.Max(0L, Environment.TickCount64 - startTicks);
                Log_DomainScrapeCompleted(normalized, Volatile.Read(ref succeededTypes), totalQueries, abortMs);
                return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.Failed;
            }

            if (nsecProbe.IsFailure)
            {
                Log_DomainScrapeTypeFailed(normalized, "NSEC", "UpstreamFailure", nsecProbe.ErrorReason ?? "failed");
            }
            else
            {
                Interlocked.Increment(ref succeededTypes);
                Interlocked.Exchange(ref consecutiveUpstreamFailures, 0);

                if (nsecProbe.Message.EffectiveResponseCode == 3 &&
                    nsecProbe.Message.Answers.Count == 0 &&
                    nsecProbe.Message.DnssecStatus != DnssecStatus.Bogus)
                {
                    Log_DomainScrapeNxDomainStop(normalized);
                    long nxElapsed = Math.Max(0L, Environment.TickCount64 - startTicks);
                    Log_DomainScrapeCompleted(normalized, Volatile.Read(ref succeededTypes), totalQueries, nxElapsed);
                    return DnsScrapeOutcome.NxDomain;
                }

                int addedFromNsec = 0;
                foreach (DnsResourceRecord rr in nsecProbe.Message.Answers.Concat(nsecProbe.Message.Authorities))
                {
                    if (rr.Type == 47 &&
                        rr.ParsedData is NsecRecordData nsecData &&
                        string.Equals(DnsNameUtil.NormalizeFqdn(rr.Name), normalized, StringComparison.Ordinal))
                    {
                        foreach (ushort mappedType in DnssecCanonicalizer.DecodeTypeBitmap(nsecData.TypeBitMaps))
                        {
                            int before = scheduledTypes.Count;
                            TryScheduleType(mappedType);
                            if (scheduledTypes.Count > before)
                            {
                                addedFromNsec++;
                            }
                        }
                    }
                }

                if (addedFromNsec > 0)
                {
                    Log_DomainScrapeDecodedNsecTypes(normalized, addedFromNsec, scheduledTypes.Count);
                }
            }
            }
        }

        // Filter out RR types already present in cache or short-circuit if NXDOMAIN was cached.
        var typesToScrape = new List<ushort>(scheduledTypes.Count);
        foreach (ushort rrType in scheduledTypes)
        {
            if (_cache.TryGetEntry(normalized, rrType, qclass, effectiveDnssecOk, out CachedRecordResult? cached))
            {
                if (cached!.Kind == CachedResultKind.NxDomain)
                {
                    Log_DomainScrapeNxDomainStop(normalized);
                    return DnsScrapeOutcome.NxDomain;
                }
                continue;
            }

            typesToScrape.Add(rrType);
        }

        if (typesToScrape.Count == 0)
        {
            return Volatile.Read(ref succeededTypes) > 0 ? DnsScrapeOutcome.Success : DnsScrapeOutcome.Skipped;
        }

        Log_DomainScrapeStarting(typesToScrape.Count, normalized, timeoutMs);

        // Phase 2: Query remaining uncached RR types via bounded workers while yielding to active client traffic.
        int workerCount = Math.Min(Math.Max(1, _options.Cache.MaxScrapeTypeWorkersPerDomain), typesToScrape.Count);
        int maxSecondaryFails = Math.Max(1, _options.Cache.MaxSecondaryScrapeTypeFailures);
        int nextIndex = -1;
        var workerTasks = new Task[workerCount];

        for (int w = 0; w < workerCount; w++)
        {
            workerTasks[w] = Task.Run(async () =>
            {
                while (!scrapeCts.IsCancellationRequested &&
                       Volatile.Read(ref observedNxDomain) == 0)
                {
                    if (_healthManager.IsClientQueryingDomain(normalized))
                    {
                        Interlocked.Exchange(ref preemptedByClient, 1);
                        break;
                    }

                    int index = Interlocked.Increment(ref nextIndex);
                    if (index >= typesToScrape.Count)
                    {
                        break;
                    }

                    ushort hType = typesToScrape[index];
                    if (_cache.TryGetEntry(normalized, hType, qclass, effectiveDnssecOk, out _))
                    {
                        continue;
                    }

                    if (_healthManager.IsClientTrafficRecentlyActive())
                    {
                        _ = await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(75), scrapeCts.Token);
                        if (_healthManager.IsClientQueryingDomain(normalized))
                        {
                            Interlocked.Exchange(ref preemptedByClient, 1);
                            break;
                        }
                        if (scrapeCts.IsCancellationRequested)
                        {
                            break;
                        }
                    }

                    Interlocked.Increment(ref attemptedTypes);

                    SingleFlightResult step = await ExecuteModeLookupAsync(
                        normalized,
                        hType,
                        qclass,
                        nsDepth: 0,
                        useEdns: true,
                        dnssecOk: effectiveDnssecOk,
                        _options.Upstream.QueryTimeout,
                        new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                        scrapeCts.Token,
                        checkingDisabled: false,
                        skipDnssecValidation: false,
                        skipCacheStore: false,
                        harvestSupplementary: false,
                        isScrapeRequest: true);

                    Interlocked.Add(ref totalQueries, step.NetworkQueries);

                    if (_healthManager.IsClientQueryingDomain(normalized))
                    {
                        Interlocked.Exchange(ref preemptedByClient, 1);
                        break;
                    }
                    if (scrapeCts.IsCancellationRequested)
                    {
                        break;
                    }

                    if (step.IsFailure)
                    {
                        Log_DomainScrapeTypeFailed(normalized, DnsTypes.FormatRecordType(hType), "UpstreamFailure", step.ErrorReason ?? "failed");
                        int fails = Interlocked.Increment(ref consecutiveUpstreamFailures);
                        if (fails >= maxSecondaryFails && Volatile.Read(ref succeededTypes) == 0)
                        {
                            Log_DomainScrapeAbortedDueToUnreachableServers(normalized, fails);
                            try { scrapeCts.Cancel(); } catch (ObjectDisposedException) { }
                        }
                        continue;
                    }

                    Interlocked.Increment(ref succeededTypes);
                    Interlocked.Exchange(ref consecutiveUpstreamFailures, 0);

                    // Short-circuit remaining RR types if domain-wide NXDOMAIN is observed without CNAME/DNAME answers.
                    if (step.Message.EffectiveResponseCode == 3 &&
                        step.Message.Answers.Count == 0 &&
                        step.Message.DnssecStatus != DnssecStatus.Bogus)
                    {
                        if (Interlocked.Exchange(ref observedNxDomain, 1) == 0)
                        {
                            Log_DomainScrapeNxDomainStop(normalized);
                            try { scrapeCts.Cancel(); } catch (ObjectDisposedException) { }
                        }
                        break;
                    }
                }
            }, CancellationToken.None);
        }

        await Task.WhenAll(workerTasks);

        long elapsedMs = Math.Max(0L, Environment.TickCount64 - startTicks);
        int finalSucceeded = Volatile.Read(ref succeededTypes);
        int finalAttempted = Volatile.Read(ref attemptedTypes);
        Log_DomainScrapeCompleted(normalized, finalSucceeded, Volatile.Read(ref totalQueries), elapsedMs);

        if (Volatile.Read(ref observedNxDomain) != 0)
        {
            return DnsScrapeOutcome.NxDomain;
        }

        if (finalSucceeded > 0)
        {
            return DnsScrapeOutcome.Success;
        }

        if (Volatile.Read(ref preemptedByClient) != 0 || _healthManager.IsClientQueryingDomain(normalized))
        {
            return DnsScrapeOutcome.PreemptedByClient;
        }

        return finalAttempted > 0 ? DnsScrapeOutcome.Failed : DnsScrapeOutcome.Skipped;
    }

    private DnsMessage ApplyMinimumRecordTtl(DnsMessage message)
    {
        uint maxPos = _options.Cache.MaxPositiveTtlSeconds;
        uint maxNeg = _options.Cache.MaxNegativeTtlSeconds;
        uint posFloor = maxPos == 0 ? 0u : Math.Min(_options.Cache.MinRecordTtlSeconds, maxPos);
        uint negFloor = maxNeg == 0 ? 0u : Math.Min(_options.Cache.MinRecordTtlSeconds, maxNeg);
        bool isNegativeReply = message.EffectiveResponseCode == 3 || message.Answers.Count == 0;
        uint authFloor = isNegativeReply ? negFloor : posFloor;

        if (posFloor == 0 && authFloor == 0)
        {
            return message;
        }

        static List<DnsResourceRecord> ClampList(IReadOnlyList<DnsResourceRecord> source, uint floor, out bool modified)
        {
            modified = false;
            if (floor == 0 || source.Count == 0)
            {
                return source is List<DnsResourceRecord> list ? list : source.ToList();
            }

            foreach (DnsResourceRecord rr in source)
            {
                if (rr.Type != 41 && rr.Ttl < floor)
                {
                    modified = true;
                    break;
                }
            }

            if (!modified)
            {
                return source is List<DnsResourceRecord> list ? list : source.ToList();
            }

            var updated = new List<DnsResourceRecord>(source.Count);
            foreach (DnsResourceRecord rr in source)
            {
                updated.Add(rr.Type != 41 && rr.Ttl < floor ? rr with { Ttl = floor } : rr);
            }
            return updated;
        }

        List<DnsResourceRecord> answers = ClampList(message.Answers, posFloor, out bool modAn);
        List<DnsResourceRecord> authorities = ClampList(message.Authorities, authFloor, out bool modNs);
        List<DnsResourceRecord> additionals = ClampList(message.Additionals, posFloor, out bool modAr);

        if (!modAn && !modNs && !modAr)
        {
            return message;
        }

        return message with
        {
            Answers = answers,
            Authorities = authorities,
            Additionals = additionals
        };
    }

    private async Task<DnsMessage> ResolveWithChasingAsync(
        DnsQuerySpec initialSpec,
        int nsDepth,
        bool useEdns,
        bool effectiveDnssecOk,
        bool clientDnssecOk,
        bool checkingDisabled,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        ResolutionMetrics metrics,
        CancellationToken cancellationToken)
    {
        string currentQName = DnsNameUtil.NormalizeFqdn(initialSpec.DomainName);
        ushort qType = initialSpec.QType;
        ushort qClass = initialSpec.QClass;

        var accumulatedCnames = new List<DnsResourceRecord>();
        var visitedTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        DnssecStatus aggregateDnssecStatus = _options.Dnssec.Enabled ? DnssecStatus.Secure : DnssecStatus.Indeterminate;

        int maxCnameDepth = Math.Max(1, _options.Resolution.MaxCnameDepth);
        for (int cnameHop = 0; cnameHop <= maxCnameDepth; cnameHop++)
        {
            if (!visitedTargets.Add(currentQName))
            {
                Log_AliasLoopDetected(currentQName, initialSpec.DomainName);
                return BuildServfailMessage(initialSpec);
            }

            SingleFlightResult step = await ResolveSingleStepCoalescedAsync(
                currentQName,
                qType,
                qClass,
                nsDepth,
                useEdns,
                effectiveDnssecOk,
                checkingDisabled,
                perExchangeTimeout,
                activeNsResolutions,
                metrics,
                cancellationToken);

            if (step.IsFailure)
            {
                return FilterMessageToClientDo(step.Message, qType, clientDnssecOk);
            }

            DnsMessage msg = step.Message;
            uint rcode = msg.EffectiveResponseCode;
            string answeringCut = step.AnsweringZoneCut ?? ".";

            aggregateDnssecStatus = CombineDnssecStatuses(aggregateDnssecStatus, msg.DnssecStatus);
            if (_options.Dnssec.Enabled && aggregateDnssecStatus == DnssecStatus.Bogus && !checkingDisabled)
            {
                return msg with { DnssecStatus = DnssecStatus.Bogus };
            }

            // Check inline CNAME even on hop-0 NXDOMAIN before treating RCODE=3 as final, because out-of-bailiwick CNAME targets need chasing.
            if (rcode == 3)
            {
                DnsResourceRecord? inlineCname = qType is not (5 or 43 or 46 or 47 or 48 or 50)
                    ? msg.Answers.FirstOrDefault(r =>
                        r.Type == 5 &&
                        DnsNameUtil.NormalizeFqdn(r.Name) == currentQName &&
                        DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                        r.ParsedData is DomainTargetRecordData)
                    : null;

                if (inlineCname is not null)
                {
                    string inlineNext = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)inlineCname.ParsedData!).TargetDomain);
                    accumulatedCnames.Add(inlineCname);
                    if (clientDnssecOk)
                    {
                        accumulatedCnames.AddRange(msg.Answers.Where(r =>
                            DnsNameUtil.NormalizeFqdn(r.Name) == currentQName && IsMatchingRrsig(r, 5)));
                    }

                    bool isTerminalNx = TryCheckInlineTerminalNxDomain(
                        msg,
                        inlineNext,
                        answeringCut,
                        clientDnssecOk,
                        accumulatedCnames,
                        visitedTargets,
                        out string? nextHopTarget,
                        out bool loopDetected);

                    if (loopDetected)
                    {
                        Log_AliasLoopDetected(nextHopTarget ?? inlineNext, initialSpec.DomainName);
                        return BuildServfailMessage(initialSpec);
                    }

                    if (isTerminalNx)
                    {
                        Log_InlineTerminalNxDomain(nextHopTarget);
                        return FilterMessageToClientDo(
                            DnsSpecialUseHandler.BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 3, dnssecStatus: aggregateDnssecStatus),
                            qType,
                            clientDnssecOk);
                    }

                    currentQName = nextHopTarget!;
                    Log_ContinuingOutOfBailiwickCname(currentQName);
                    continue;
                }

                if (accumulatedCnames.Count == 0)
                {
                    DnsMessage filtered = FilterMessageToBailiwick(msg, answeringCut);
                    return FilterMessageToClientDo(filtered with { DnssecStatus = aggregateDnssecStatus }, qType, clientDnssecOk);
                }

                return FilterMessageToClientDo(
                    DnsSpecialUseHandler.BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 3, dnssecStatus: aggregateDnssecStatus),
                    qType,
                    clientDnssecOk);
            }

            // Check whether in-bailiwick direct target records satisfy the query directly.
            List<DnsResourceRecord> directMatches = msg.Answers
                .Where(r => DnsNameUtil.NormalizeFqdn(r.Name) == currentQName &&
                            DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                            (qType == 255 || r.Type == qType || (clientDnssecOk && IsMatchingRrsig(r, qType))))
                .ToList();

            if (directMatches.Any(r => qType == 255 || r.Type == qType))
            {
                if (accumulatedCnames.Count == 0)
                {
                    DnsMessage filtered = FilterMessageToBailiwick(msg, answeringCut);
                    DnsMessage cleaned = qType == 255 ? filtered : filtered with { Answers = directMatches };
                    return FilterMessageToClientDo(cleaned with { DnssecStatus = aggregateDnssecStatus }, qType, clientDnssecOk);
                }

                accumulatedCnames.AddRange(directMatches);
                return FilterMessageToClientDo(
                    DnsSpecialUseHandler.BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 0, dnssecStatus: aggregateDnssecStatus),
                    qType,
                    clientDnssecOk);
            }

            // Follow CNAME indirection when the requested type itself is not CNAME/DNSSEC-zone metadata.
            DnsResourceRecord? cnameRec = qType is not (5 or 43 or 46 or 47 or 48 or 50)
                ? msg.Answers.FirstOrDefault(r =>
                    r.Type == 5 &&
                    DnsNameUtil.NormalizeFqdn(r.Name) == currentQName &&
                    DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                    r.ParsedData is DomainTargetRecordData)
                : null;

            if (cnameRec is not null)
            {
                string nextTarget = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)cnameRec.ParsedData!).TargetDomain);
                Log_FollowingCnameHop(cnameHop + 1, currentQName, nextTarget);
                accumulatedCnames.Add(cnameRec);

                if (clientDnssecOk)
                {
                    accumulatedCnames.AddRange(msg.Answers.Where(r =>
                        DnsNameUtil.NormalizeFqdn(r.Name) == currentQName && IsMatchingRrsig(r, 5)));
                }

                bool resolvedLocally = TryResolveChainLocally(
                    msg.Answers,
                    answeringCut,
                    nextTarget,
                    qType,
                    effectiveDnssecOk,
                    clientDnssecOk,
                    accumulatedCnames,
                    visitedTargets,
                    out List<DnsResourceRecord>? cacheFinalMatches,
                    out string? remainingTarget,
                    out bool inlineLoop);

                if (inlineLoop)
                {
                    Log_AliasLoopDetected(remainingTarget ?? nextTarget, initialSpec.DomainName);
                    return BuildServfailMessage(initialSpec);
                }

                if (resolvedLocally)
                {
                    if (qType != 255 && cacheFinalMatches is not null &&
                        aggregateDnssecStatus != DnssecStatus.Bogus &&
                        DnsNameUtil.IsSubdomainOrEqual(remainingTarget!, answeringCut))
                    {
                        _cache.StorePositive(
                            remainingTarget!,
                            qType,
                            qClass,
                            effectiveDnssecOk,
                            isCnameAlias: false,
                            cacheFinalMatches,
                            msg.Authorities,
                            CredibilityRank.Authoritative,
                            aggregateDnssecStatus);
                    }

                    return FilterMessageToClientDo(
                        DnsSpecialUseHandler.BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 0, dnssecStatus: aggregateDnssecStatus),
                        qType,
                        clientDnssecOk);
                }

                currentQName = remainingTarget ?? nextTarget;
                continue;
            }

            // Follow RFC 6672 DNAME synthesis when an ancestor zone returned a DNAME record.
            DnsResourceRecord? dnameRec = msg.Answers.FirstOrDefault(r =>
                r.Type == 39 &&
                r.ParsedData is DomainTargetRecordData &&
                DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                DnsNameUtil.IsStrictSubdomain(currentQName, DnsNameUtil.NormalizeFqdn(r.Name)));

            if (dnameRec is not null)
            {
                string owner = DnsNameUtil.NormalizeFqdn(dnameRec.Name);
                string target = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)dnameRec.ParsedData!).TargetDomain);
                if (!DnsNameUtil.TrySubstituteDname(currentQName, owner, target, out string synthesizedTarget, out _))
                {
                    Log_DnameSubstitutionFailed(currentQName, owner, target);
                    return BuildServfailMessage(initialSpec);
                }

                WireParseResult<byte[]> cnameWire = DnsWireProtocol.TryEncodeDomainName(synthesizedTarget);
                if (!cnameWire.IsSuccess)
                {
                    return BuildServfailMessage(initialSpec);
                }

                Log_ApplyingDnameSynthesis(owner, target, currentQName, synthesizedTarget);

                accumulatedCnames.Add(dnameRec);
                if (clientDnssecOk)
                {
                    accumulatedCnames.AddRange(msg.Answers.Where(r =>
                        DnsNameUtil.NormalizeFqdn(r.Name) == owner && IsMatchingRrsig(r, 39)));
                }

                byte[] cnameRdata = cnameWire.Value!;
                accumulatedCnames.Add(new DnsResourceRecord(
                    currentQName,
                    Type: 5,
                    RawClass: qClass,
                    dnameRec.Ttl,
                    (ushort)cnameRdata.Length,
                    synthesizedTarget,
                    cnameRdata,
                    new DomainTargetRecordData(synthesizedTarget)));

                currentQName = synthesizedTarget;
                continue;
            }

            if (accumulatedCnames.Count == 0)
            {
                DnsMessage filtered = FilterMessageToBailiwick(msg, answeringCut);
                return FilterMessageToClientDo(filtered with { DnssecStatus = aggregateDnssecStatus }, qType, clientDnssecOk);
            }

            return FilterMessageToClientDo(
                DnsSpecialUseHandler.BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 0, dnssecStatus: aggregateDnssecStatus),
                qType,
                clientDnssecOk);
        }

        Log_ExceededCnameDepth(maxCnameDepth, initialSpec.DomainName);
        return BuildServfailMessage(initialSpec);
    }

    private static DnssecStatus CombineDnssecStatuses(DnssecStatus accumulated, DnssecStatus hopStatus)
    {
        if (accumulated == DnssecStatus.Bogus || hopStatus == DnssecStatus.Bogus) return DnssecStatus.Bogus;
        if (accumulated == DnssecStatus.Indeterminate || hopStatus == DnssecStatus.Indeterminate) return DnssecStatus.Indeterminate;
        if (accumulated == DnssecStatus.Insecure || hopStatus == DnssecStatus.Insecure) return DnssecStatus.Insecure;
        return DnssecStatus.Secure;
    }

    private DnsMessage EnrichMessageWithNamespaceRecords(
        string rootDomain,
        DnsQuerySpec initialSpec,
        DnsMessage msg,
        bool clientDnssecOk)
    {
        bool includeDnssec = _options.Dnssec.Enabled && clientDnssecOk;
        List<DnsResourceRecord> namespaceRecords = _cache.GetNamespaceRecords(rootDomain, initialSpec.QClass, includeDnssec);
        if (namespaceRecords.Count == 0)
        {
            return msg;
        }

        var existingKeys = new HashSet<RecordDeduplicationKey>();
        foreach (DnsResourceRecord r in msg.Answers) existingKeys.Add(RecordDeduplicationKey.From(r));
        foreach (DnsResourceRecord r in msg.Authorities) existingKeys.Add(RecordDeduplicationKey.From(r));

        List<DnsResourceRecord> updatedAuthorities = msg.Authorities.ToList();
        if (!_options.Resolution.MinimalResponses && updatedAuthorities.Count == 0 && msg.EffectiveResponseCode == 0)
        {
            foreach (DnsResourceRecord nsOrSig in namespaceRecords.Where(r =>
                DnsNameUtil.NormalizeFqdn(r.Name) == rootDomain &&
                (r.Type == 2 || (includeDnssec && IsMatchingRrsig(r, 2)))))
            {
                var dk = RecordDeduplicationKey.From(nsOrSig);
                if (existingKeys.Add(dk))
                {
                    updatedAuthorities.Add(nsOrSig);
                }
            }
        }

        var updatedAdditionals = new List<DnsResourceRecord>();
        foreach (DnsResourceRecord nsRec in namespaceRecords)
        {
            if (!_options.EnableIPv6 && nsRec.Type == 28) continue;
            if (!_options.Dnssec.Enabled && nsRec.Type is 43 or 46 or 47 or 48 or 50 or 51 or 59 or 60) continue;

            var dk = RecordDeduplicationKey.From(nsRec);
            if (existingKeys.Add(dk))
            {
                updatedAdditionals.Add(nsRec);
            }
        }

        foreach (DnsResourceRecord existingAdd in msg.Additionals)
        {
            if (existingAdd.Type == 41) continue;
            if (!_options.EnableIPv6 && existingAdd.Type == 28) continue;
            if (!_options.Dnssec.Enabled && existingAdd.Type is 43 or 46 or 47 or 48 or 50 or 51 or 59 or 60) continue;

            var dk = RecordDeduplicationKey.From(existingAdd);
            if (existingKeys.Add(dk))
            {
                updatedAdditionals.Add(existingAdd);
            }
        }

        return msg with
        {
            Authorities = updatedAuthorities,
            Additionals = updatedAdditionals
        };
    }

    private DnsMessage FilterMessageToClientDo(DnsMessage msg, ushort requestedQType, bool clientDnssecOk)
    {
        bool stripIpv6 = !_options.EnableIPv6;
        bool dnssecDisabled = !_options.Dnssec.Enabled;
        bool stripUnrequestedDnssec = !dnssecDisabled &&
                                      !clientDnssecOk &&
                                      requestedQType is not (43 or 46 or 47 or 48 or 50 or 51 or 255);

        if (!stripIpv6 && !dnssecDisabled && !stripUnrequestedDnssec)
        {
            return msg;
        }

        bool KeepRecord(DnsResourceRecord r)
        {
            if (stripIpv6 && r.Type == 28) return false;
            if (dnssecDisabled && r.Type is 43 or 46 or 47 or 48 or 50 or 51 or 59 or 60) return false;
            if (stripUnrequestedDnssec && r.Type != requestedQType && r.Type is 43 or 46 or 47 or 48 or 50 or 51) return false;
            return true;
        }

        List<DnsResourceRecord> answers = msg.Answers.Where(KeepRecord).ToList();
        List<DnsResourceRecord> auth = msg.Authorities.Where(KeepRecord).ToList();
        List<DnsResourceRecord> add = msg.Additionals.Where(KeepRecord).ToList();

        DnsMessage filtered = msg with { Answers = answers, Authorities = auth, Additionals = add };
        if (dnssecDisabled)
        {
            filtered = filtered with
            {
                Header = filtered.Header with { AuthenticData = false },
                DnssecStatus = DnssecStatus.Indeterminate
            };
        }

        return filtered;
    }

    private static DnsMessage FilterMessageToBailiwick(DnsMessage msg, string answeringCut)
    {
        if (answeringCut == "." || msg.Answers.Count == 0)
        {
            return msg;
        }

        if (msg.Answers.All(r => DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut)))
        {
            return msg;
        }

        List<DnsResourceRecord> filteredAnswers = msg.Answers
            .Where(r => DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut))
            .ToList();

        return msg with { Answers = filteredAnswers };
    }

    private async Task<SingleFlightResult> ResolveSingleStepCoalescedAsync(
        string qname,
        ushort qtype,
        ushort qclass,
        int nsDepth,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        ResolutionMetrics metrics,
        CancellationToken callerToken)
    {
        if (qtype == 255 && _cache.TryGetNxDomain(qname, qclass, dnssecOk, out CachedRecordResult? anyNx))
        {
            metrics.CacheHits++;
            Log_SingleStepAnyNxDomainHit(qname, dnssecOk, anyNx!.DnssecStatus);
            DnsMessage nxMsg = DnsSpecialUseHandler.BuildSyntheticMessage(
                new DnsQuerySpec(qname, qtype, qclass),
                Array.Empty<DnsResourceRecord>(),
                anyNx.AuthorityRecords,
                3,
                dnssecStatus: anyNx.DnssecStatus);
            return new SingleFlightResult(nxMsg, NetworkQueries: 0, LastResponder: null, AnsweringZoneCut: qname);
        }

        if (qtype != 255 && TryLookupCacheWithDname(qname, qtype, qclass, dnssecOk, out SingleFlightResult? cachedStep))
        {
            metrics.CacheHits++;
            Log_CacheHit(
                qname,
                DnsTypes.FormatRecordType(qtype),
                DnsTypes.FormatClass(qclass),
                dnssecOk,
                cachedStep!.Message.DnssecStatus,
                cachedStep.Message.EffectiveResponseCode == 3 ? "NXDOMAIN" :
                cachedStep.Message.Answers.Count > 0 ? "POSITIVE" : "NODATA");
            return cachedStep;
        }

#if DEBUG
        Log_CacheMiss(qname, DnsTypes.FormatRecordType(qtype), DnsTypes.FormatClass(qclass), dnssecOk, nsDepth);
#endif

        // Bypass SingleFlight for ANY queries or nested NS lookups to avoid self-deadlock on cyclic NS dependencies.
        if (qtype == 255 || nsDepth > 0)
        {
            Log_DirectLookupBypassSingleFlight(qname, DnsTypes.FormatRecordType(qtype), nsDepth);

            SingleFlightResult directResult = await ExecuteModeLookupAsync(
                qname, qtype, qclass, nsDepth, useEdns, dnssecOk, perExchangeTimeout, activeNsResolutions, callerToken,
                checkingDisabled: checkingDisabled, skipDnssecValidation: nsDepth > 0, skipCacheStore: false, harvestSupplementary: true,
                isScrapeRequest: UpstreamRequestContext.Current == UpstreamRequestPriority.BackgroundScrape);

            metrics.NetworkQueries += directResult.NetworkQueries;
            if (directResult.LastResponder is not null) metrics.LastResponder = directResult.LastResponder;
            return directResult;
        }

        UpstreamRequestPriority currentPriority = UpstreamRequestContext.Current;
        var sfKey = new SingleFlightKey(qname, qtype, qclass, dnssecOk, checkingDisabled, currentPriority);
        object? currentReqId = DnsRequestContextAccessor.GetValue("RequestId");
        bool createdNew = false;

        SingleFlightEntry entry = _inFlightLookups.GetOrAdd(
            sfKey,
            key =>
            {
                createdNew = true;
                var newEntry = new SingleFlightEntry(currentReqId);
                newEntry.SetFactory(() => RunCoalescedLookupAndCleanupAsync(key, newEntry, useEdns, perExchangeTimeout));
                return newEntry;
            });

        if (!createdNew)
        {
            metrics.AnyCoalesced = true;
            Log_SingleFlightFollower(entry.InitiatorRequestId, qname, DnsTypes.FormatRecordType(qtype), dnssecOk);
        }
        else
        {
            Log_SingleFlightLeader(qname, DnsTypes.FormatRecordType(qtype), dnssecOk);
        }

        Task<SingleFlightResult> sfTask = entry.LazyTask.Value;
        SingleFlightResult sharedResult;
        if (sfTask.IsCompleted)
        {
            sharedResult = await sfTask;
        }
        else
        {
            using var cancelSignal = new CancellationSignal(callerToken);
            Task finished = await Task.WhenAny(sfTask, cancelSignal.Task);
            if (finished != sfTask)
            {
                ObserveTaskFault(sfTask);
                return BuildFailureStepResult(
                    new DnsQuerySpec(qname, qtype, qclass),
                    0,
                    null,
                    callerToken.IsCancellationRequested ? "Resolution canceled waiting for SingleFlight." : "SingleFlight wait aborted.");
            }

            sharedResult = await sfTask;
        }

        if (entry.TryClaimLeaderMetrics())
        {
            metrics.NetworkQueries += sharedResult.NetworkQueries;
            if (sharedResult.LastResponder is not null) metrics.LastResponder = sharedResult.LastResponder;
        }

        return sharedResult;
    }

    private bool TryLookupCacheWithDname(string qname, ushort qtype, ushort qclass, bool dnssecOk, out SingleFlightResult? result)
    {
        if (_cache.TryGetEntry(qname, qtype, qclass, dnssecOk, out CachedRecordResult? cached))
        {
            DnsMessage cachedMsg = cached!.Kind switch
            {
                CachedResultKind.Positive => DnsSpecialUseHandler.BuildSyntheticMessage(new DnsQuerySpec(qname, qtype, qclass), cached.Records, cached.AuthorityRecords, 0, dnssecStatus: cached.DnssecStatus),
                CachedResultKind.NxDomain => DnsSpecialUseHandler.BuildSyntheticMessage(new DnsQuerySpec(qname, qtype, qclass), Array.Empty<DnsResourceRecord>(), cached.AuthorityRecords, 3, dnssecStatus: cached.DnssecStatus),
                _ => DnsSpecialUseHandler.BuildSyntheticMessage(new DnsQuerySpec(qname, qtype, qclass), Array.Empty<DnsResourceRecord>(), cached.AuthorityRecords, 0, dnssecStatus: cached.DnssecStatus)
            };

            string answeringCut = cached.Records.Count > 0 ? DnsNameUtil.NormalizeFqdn(cached.Records[0].Name) : qname;
            result = new SingleFlightResult(cachedMsg, NetworkQueries: 0, LastResponder: null, AnsweringZoneCut: answeringCut);
            return true;
        }

        // Walk strict ancestors for cached RFC 6672 DNAME rewrites unless specifically querying DS at apex.
        if (qtype != 43)
        {
            string? ancestor = DnsNameUtil.GetParentDomain(qname);
            while (ancestor is not null)
            {
                if (_cache.TryGetEntry(ancestor, 39, qclass, dnssecOk, out CachedRecordResult? dnameCached) &&
                    dnameCached!.Kind == CachedResultKind.Positive &&
                    dnameCached.Records.Count > 0)
                {
                    DnsMessage dnameMsg = DnsSpecialUseHandler.BuildSyntheticMessage(
                        new DnsQuerySpec(qname, qtype, qclass),
                        dnameCached.Records,
                        dnameCached.AuthorityRecords,
                        0,
                        dnssecStatus: dnameCached.DnssecStatus);
                    result = new SingleFlightResult(dnameMsg, NetworkQueries: 0, LastResponder: null, AnsweringZoneCut: ancestor);
                    return true;
                }

                ancestor = DnsNameUtil.GetParentDomain(ancestor);
            }
        }

        result = null;
        return false;
    }

    private async Task<SingleFlightResult> RunCoalescedLookupAndCleanupAsync(
        SingleFlightKey sfKey,
        SingleFlightEntry entry,
        bool useEdns,
        TimeSpan perExchangeTimeout)
    {
        try
        {
            if (TryLookupCacheWithDname(sfKey.QName, sfKey.QType, sfKey.QClass, sfKey.DnssecOk, out SingleFlightResult? cachedStep))
            {
                return cachedStep!;
            }

            using IDisposable priorityScope = UpstreamRequestContext.BeginScope(sfKey.Priority);
            using var sharedBudgetCts = new CancellationTokenSource(_options.Resolution.PerClientQueryBudget);
            var isolatedActiveNs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            return await ExecuteModeLookupAsync(
                sfKey.QName,
                sfKey.QType,
                sfKey.QClass,
                nsDepth: 0,
                useEdns,
                sfKey.DnssecOk,
                perExchangeTimeout,
                isolatedActiveNs,
                sharedBudgetCts.Token,
                checkingDisabled: sfKey.CheckingDisabled,
                skipDnssecValidation: false,
                skipCacheStore: false,
                harvestSupplementary: true,
                isScrapeRequest: sfKey.Priority == UpstreamRequestPriority.BackgroundScrape);
        }
        catch (OperationCanceledException)
        {
            return BuildFailureStepResult(
                new DnsQuerySpec(sfKey.QName, sfKey.QType, sfKey.QClass),
                0,
                null,
                "SingleFlight shared lookup timed out.");
        }
        catch (Exception ex)
        {
            Log_SingleFlightUnexpectedError(ex, sfKey.QName, DnsTypes.FormatRecordType(sfKey.QType), ex.Message);
            return BuildFailureStepResult(
                new DnsQuerySpec(sfKey.QName, sfKey.QType, sfKey.QClass),
                0,
                null,
                $"Internal error during resolution: {ex.GetType().Name}");
        }
        finally
        {
            _inFlightLookups.TryRemove(new KeyValuePair<SingleFlightKey, SingleFlightEntry>(sfKey, entry));
        }
    }

    private async Task<DnsMessage> FetchDnssecChainRecordAsync(
        string qname,
        ushort qtype,
        ushort qclass,
        CancellationToken cancellationToken)
    {
        var activeNs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        SingleFlightResult res = await ExecuteModeLookupAsync(
            qname,
            qtype,
            qclass,
            nsDepth: 0,
            useEdns: true,
            dnssecOk: true,
            _options.Upstream.QueryTimeout,
            activeNs,
            cancellationToken,
            checkingDisabled: true,
            skipDnssecValidation: true,
            skipCacheStore: true,
            harvestSupplementary: false,
            isScrapeRequest: UpstreamRequestContext.Current == UpstreamRequestPriority.BackgroundScrape);

        return res.Message;
    }

    private Task<SingleFlightResult> ExecuteModeLookupAsync(
        string qname,
        ushort qtype,
        ushort qclass,
        int nsDepth,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        CancellationToken cancellationToken,
        bool checkingDisabled,
        bool skipDnssecValidation,
        bool skipCacheStore,
        bool harvestSupplementary = true,
        bool isScrapeRequest = false)
    {
        if (_routingMatcher.TryMatch(qname, out MatchedRoutingRule? matchedRoute) && matchedRoute is not null)
        {
            Log_MatchedRoutingRule(
                matchedRoute.MatchedZone,
                qname,
                DnsTypes.FormatRecordType(qtype),
                matchedRoute.Endpoints.Count,
                matchedRoute.RecursionDesired,
                matchedRoute.BypassDnssecValidation);

            return ExecuteRoutedUpstreamLookupAsync(
                matchedRoute,
                qname,
                qtype,
                qclass,
                useEdns,
                dnssecOk,
                checkingDisabled,
                skipDnssecValidation,
                skipCacheStore,
                harvestSupplementary,
                isScrapeRequest,
                perExchangeTimeout,
                cancellationToken);
        }

        return _options.Resolution.Mode switch
        {
            DnsResolutionMode.PredefinedUpstream => ExecutePredefinedUpstreamLookupAsync(
                qname, qtype, qclass, useEdns, dnssecOk, checkingDisabled, skipDnssecValidation, skipCacheStore, harvestSupplementary, isScrapeRequest, perExchangeTimeout, cancellationToken),

            DnsResolutionMode.RecursiveFromRoots => ExecuteIterativeLookupAsync(
                qname, qtype, qclass, nsDepth, useEdns, dnssecOk, checkingDisabled, skipDnssecValidation, skipCacheStore, harvestSupplementary, isScrapeRequest, perExchangeTimeout, activeNsResolutions, cancellationToken),

            _ => Task.FromResult(BuildFailureStepResult(
                new DnsQuerySpec(qname, qtype, qclass),
                0,
                null,
                $"Unsupported resolution mode '{_options.Resolution.Mode}'."))
        };
    }

    private async Task<SingleFlightResult> ExecuteRoutedUpstreamLookupAsync(
        MatchedRoutingRule route,
        string qname,
        ushort qtype,
        ushort qclass,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        bool skipDnssecValidation,
        bool skipCacheStore,
        bool harvestSupplementary,
        bool isScrapeRequest,
        TimeSpan perExchangeTimeout,
        CancellationToken cancellationToken)
    {
        var wireSpec = new DnsQuerySpec(qname, qtype, qclass);
        List<IPEndPoint> usableUpstreams = route.Endpoints
            .Where(IsUsableRoutedEndPoint)
            .ToList();

        if (usableUpstreams.Count == 0)
        {
            string err = $"No usable endpoints available for routing rule '{route.MatchedZone}' resolving '{qname}'.";
            Log_AllRoutedUpstreamsFailed(route.MatchedZone, 0, qname, err);
            return BuildFailureStepResult(wireSpec, 0, null, err);
        }

        (DnsMessage? acceptedResponse, IPEndPoint? respondingServer, int networkQueries, string? lastErr) =
            await _transportExecutor.ExecuteRaceWithRetriesAsync(
                usableUpstreams,
                zoneCutLabel: $"route:{route.MatchedZone}",
                wireSpec,
                recursionDesired: route.RecursionDesired,
                useEdns,
                dnssecOk,
                checkingDisabled,
                perExchangeTimeout,
                isScrapeRequest,
                validateResponse: (qr, ep, isLast) =>
                {
                    if (qr.Message.Header.Truncated)
                    {
                        return (false, $"Routed upstream {ep} returned TC=1.");
                    }

                    uint rcode = qr.Message.EffectiveResponseCode;
                    if (rcode is 1 or 2 or 4 or 5)
                    {
                        return (false, $"Routed upstream {ep} returned {DnsTypes.FormatRCode(rcode)}.");
                    }

                    if (route.RecursionDesired)
                    {
                        if (!qr.Message.Header.RecursionAvailable &&
                            qr.Message.Answers.Count == 0 &&
                            !qr.Message.Authorities.Any(a => a.Type == 6) &&
                            !isLast)
                        {
                            return (false, $"Routed upstream {ep} returned RA=0 without recursive answer/SOA.");
                        }
                    }
                    else
                    {
                        bool hasSoa = qr.Message.Authorities.Any(a => a.Type == 6);
                        if (rcode == 0 &&
                            !qr.Message.Header.AuthoritativeAnswer &&
                            qr.Message.Answers.Count == 0 &&
                            !hasSoa &&
                            qtype != 43 &&
                            !isLast)
                        {
                            return (false, $"Non-authoritative empty response from routed upstream {ep} without SOA.");
                        }
                    }

                    return (true, null);
                },
                cancellationToken);

        if (acceptedResponse is null || respondingServer is null)
        {
            string reason = lastErr ?? "no valid response";
            Log_AllRoutedUpstreamsFailed(route.MatchedZone, usableUpstreams.Count, qname, reason);
            return BuildFailureStepResult(wireSpec, networkQueries, null, reason);
        }

        uint finalRcode = acceptedResponse.EffectiveResponseCode;
        Log_RoutedUpstreamAnswered(
            route.MatchedZone,
            respondingServer,
            qname,
            DnsTypes.FormatRecordType(qtype),
            DnsTypes.FormatRCode(finalRcode),
            acceptedResponse.Answers.Count,
            acceptedResponse.Authorities.Count,
            acceptedResponse.Additionals.Count);

        DnssecStatus dnssecStatus = DnssecStatus.Indeterminate;
        if (!skipDnssecValidation && _options.Dnssec.Enabled && !route.BypassDnssecValidation)
        {
            dnssecStatus = await _dnssecValidator.ValidateMessageAsync(
                wireSpec,
                acceptedResponse,
                FetchDnssecChainRecordAsync,
                cancellationToken);

            acceptedResponse = acceptedResponse with { DnssecStatus = dnssecStatus };

            if (cancellationToken.IsCancellationRequested || dnssecStatus == DnssecStatus.Indeterminate)
            {
                return BuildFailureStepResult(
                    wireSpec,
                    networkQueries,
                    respondingServer,
                    cancellationToken.IsCancellationRequested ? "Resolution canceled during DNSSEC validation." : "DNSSEC validation indeterminate.");
            }

            if (dnssecStatus == DnssecStatus.Bogus)
            {
                Log_RoutedDnssecBogus(route.MatchedZone, qname, DnsTypes.FormatRecordType(qtype));
                return new SingleFlightResult(acceptedResponse, networkQueries, respondingServer, ".");
            }
        }

        if (!skipCacheStore)
        {
            CacheResolvedResponse(
                acceptedResponse,
                qname,
                qtype,
                qclass,
                dnssecOk,
                dnssecStatus,
                zoneCut: ".",
                enforceBailiwick: false,
                harvestSupplementary);
        }

        return new SingleFlightResult(acceptedResponse, networkQueries, respondingServer, ".");
    }

    private async Task<SingleFlightResult> ExecutePredefinedUpstreamLookupAsync(
        string qname,
        ushort qtype,
        ushort qclass,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        bool skipDnssecValidation,
        bool skipCacheStore,
        bool harvestSupplementary,
        bool isScrapeRequest,
        TimeSpan perExchangeTimeout,
        CancellationToken cancellationToken)
    {
        var wireSpec = new DnsQuerySpec(qname, qtype, qclass);
        if (_predefinedUpstreamEndPoints.Count == 0)
        {
            const string err = "No valid PredefinedUpstreamServers are configured.";
            Log_AllPredefinedUpstreamsFailed(0, qname, err);
            return BuildFailureStepResult(wireSpec, 0, null, err);
        }

        (DnsMessage? acceptedResponse, IPEndPoint? respondingServer, int networkQueries, string? lastErr) =
            await _transportExecutor.ExecuteRaceWithRetriesAsync(
                _predefinedUpstreamEndPoints,
                zoneCutLabel: "<predefined>",
                wireSpec,
                recursionDesired: true,
                useEdns,
                dnssecOk,
                checkingDisabled,
                perExchangeTimeout,
                isScrapeRequest,
                validateResponse: (qr, ep, isLast) =>
                {
                    if (qr.Message.Header.Truncated)
                    {
                        return (false, $"Upstream {ep} returned TC=1.");
                    }

                    uint rcode = qr.Message.EffectiveResponseCode;
                    if (rcode is 1 or 2 or 4 or 5)
                    {
                        return (false, $"Upstream {ep} returned {DnsTypes.FormatRCode(rcode)}.");
                    }

                    if (!qr.Message.Header.RecursionAvailable &&
                        qr.Message.Answers.Count == 0 &&
                        !qr.Message.Authorities.Any(a => a.Type == 6) &&
                        !isLast)
                    {
                        return (false, $"Predefined upstream {ep} returned RA=0 without recursive answer/SOA.");
                    }

                    return (true, null);
                },
                cancellationToken);

        if (acceptedResponse is null || respondingServer is null)
        {
            string reason = lastErr ?? "no valid response";
            Log_AllPredefinedUpstreamsFailed(_predefinedUpstreamEndPoints.Count, qname, reason);
            return BuildFailureStepResult(wireSpec, networkQueries, null, reason);
        }

        uint finalRcode = acceptedResponse.EffectiveResponseCode;
        Log_PredefinedUpstreamAnswered(
            respondingServer,
            qname,
            DnsTypes.FormatRecordType(qtype),
            DnsTypes.FormatRCode(finalRcode),
            acceptedResponse.Answers.Count,
            acceptedResponse.Authorities.Count,
            acceptedResponse.Additionals.Count);

        DnssecStatus dnssecStatus = DnssecStatus.Indeterminate;
        if (!skipDnssecValidation && _options.Dnssec.Enabled)
        {
            dnssecStatus = await _dnssecValidator.ValidateMessageAsync(
                wireSpec,
                acceptedResponse,
                FetchDnssecChainRecordAsync,
                cancellationToken);

            acceptedResponse = acceptedResponse with { DnssecStatus = dnssecStatus };

            if (cancellationToken.IsCancellationRequested || dnssecStatus == DnssecStatus.Indeterminate)
            {
                return BuildFailureStepResult(
                    wireSpec,
                    networkQueries,
                    respondingServer,
                    cancellationToken.IsCancellationRequested ? "Resolution canceled during DNSSEC validation." : "DNSSEC validation indeterminate.");
            }

            if (dnssecStatus == DnssecStatus.Bogus)
            {
                Log_PredefinedDnssecBogus(qname, DnsTypes.FormatRecordType(qtype));
                return new SingleFlightResult(acceptedResponse, networkQueries, respondingServer, ".");
            }
        }

        if (!skipCacheStore)
        {
            CacheResolvedResponse(
                acceptedResponse,
                qname,
                qtype,
                qclass,
                dnssecOk,
                dnssecStatus,
                zoneCut: ".",
                enforceBailiwick: false,
                harvestSupplementary);
        }

        return new SingleFlightResult(acceptedResponse, networkQueries, respondingServer, ".");
    }

    private async Task<SingleFlightResult> ExecuteIterativeLookupAsync(
        string qname,
        ushort qtype,
        ushort qclass,
        int nsDepth,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        bool skipDnssecValidation,
        bool skipCacheStore,
        bool harvestSupplementary,
        bool isScrapeRequest,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        CancellationToken cancellationToken)
    {
        int totalNetworkQueries = 0;
        var wireSpec = new DnsQuerySpec(qname, qtype, qclass);

        // RFC 4035 §3.1.4.1: DS records reside in the parent zone, so start from parent cut when qtype == 43.
        (string zoneCut, List<NsTarget> zoneServers) = FindClosestDelegation(qname, qtype);
        Log_IterativeStarting(qname, DnsTypes.FormatRecordType(qtype), zoneCut, zoneServers.Count, nsDepth);

        bool isBackgroundWork = isScrapeRequest || UpstreamRequestContext.Current != UpstreamRequestPriority.LiveClient;
        bool startedFromCachedDelegation = !string.Equals(zoneCut, ".", StringComparison.Ordinal);
        bool retriedFromRoot = false;

        int maxDelegationHops = Math.Max(1, _options.Resolution.MaxDelegationHops);
        int maxNsResolutionDepth = Math.Max(0, _options.Resolution.MaxNsResolutionDepth);
        int maxUnreachableZoneEntries = Math.Max(100, _options.Resolution.MaxUnreachableZoneCacheEntries);
        long unreachableZoneTtlMs = Math.Max(0L, UpstreamServerHealthManager.ToClampedMilliseconds(_options.Resolution.UnreachableZoneCacheTtl));

        for (int hop = 0; hop < maxDelegationHops; hop++)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return BuildFailureStepResult(wireSpec, totalNetworkQueries, null, "Iterative lookup canceled.");
            }

            if (isBackgroundWork &&
                unreachableZoneTtlMs > 0 &&
                _unreachableZoneCache.TryGetValue(zoneCut, out long unreachableUntil) &&
                Environment.TickCount64 < unreachableUntil)
            {
                return BuildFailureStepResult(wireSpec, totalNetworkQueries, null, $"All nameservers for zone '{zoneCut}' recently failed (cached unreachable for background queries).");
            }

            (List<IPEndPoint> candidateEndPoints, bool hasUncachedNsNames) = await ResolveZoneEndPointsAsync(
                zoneCut,
                zoneServers,
                nsDepth,
                useEdns,
                perExchangeTimeout,
                activeNsResolutions,
                forceResolveUncached: false,
                cancellationToken);

            if (candidateEndPoints.Count == 0)
            {
                if (!isBackgroundWork &&
                    startedFromCachedDelegation &&
                    !retriedFromRoot &&
                    !cancellationToken.IsCancellationRequested)
                {
                    _cache.RemoveDelegation(zoneCut);
                    zoneCut = ".";
                    zoneServers = RootHints.GetRootServers(_options.EnableIPv6);
                    startedFromCachedDelegation = false;
                    retriedFromRoot = true;
                    continue;
                }

                Log_NoReachableZoneIps(zoneCut, qname);
                return BuildFailureStepResult(wireSpec, totalNetworkQueries, null, $"No reachable nameserver IPs for zone '{zoneCut}'.");
            }

            (DnsMessage? acceptedResponse, IPEndPoint? respondingServer, int hopQueries, string? lastErr) =
                await QueryZoneCandidatesAsync(
                    candidateEndPoints,
                    zoneCut,
                    wireSpec,
                    useEdns,
                    dnssecOk,
                    checkingDisabled,
                    perExchangeTimeout,
                    isScrapeRequest,
                    cancellationToken);

            totalNetworkQueries += hopQueries;

            // Fall back to resolving previously skipped glueless NS hostnames if all initial IPs failed.
            if (acceptedResponse is null && hasUncachedNsNames && nsDepth < maxNsResolutionDepth && !cancellationToken.IsCancellationRequested)
            {
                Log_FallingBackToGluelessNs(candidateEndPoints.Count, zoneCut);

                (List<IPEndPoint> fallbackEndPoints, _) = await ResolveZoneEndPointsAsync(
                    zoneCut,
                    zoneServers,
                    nsDepth,
                    useEdns,
                    perExchangeTimeout,
                    activeNsResolutions,
                    forceResolveUncached: true,
                    cancellationToken);

                var untriedEndPoints = fallbackEndPoints.Except(candidateEndPoints).ToList();
                if (untriedEndPoints.Count > 0)
                {
                    (acceptedResponse, respondingServer, int fallbackQueries, string? fallbackErr) =
                        await QueryZoneCandidatesAsync(
                            untriedEndPoints,
                            zoneCut,
                            wireSpec,
                            useEdns,
                            dnssecOk,
                            checkingDisabled,
                            perExchangeTimeout,
                            isScrapeRequest,
                            cancellationToken);

                    totalNetworkQueries += fallbackQueries;
                    lastErr = fallbackErr ?? lastErr;
                }
            }

            if (acceptedResponse is null || respondingServer is null)
            {
                if (!isBackgroundWork &&
                    startedFromCachedDelegation &&
                    !retriedFromRoot &&
                    !cancellationToken.IsCancellationRequested)
                {
                    _cache.RemoveDelegation(zoneCut);
                    zoneCut = ".";
                    zoneServers = RootHints.GetRootServers(_options.EnableIPv6);
                    startedFromCachedDelegation = false;
                    retriedFromRoot = true;
                    continue;
                }

                string reason = lastErr ?? "no valid response";
                Log_AllZoneServersFailed(zoneCut, qname, reason);
                if (isBackgroundWork &&
                    unreachableZoneTtlMs > 0 &&
                    !cancellationToken.IsCancellationRequested &&
                    !string.Equals(zoneCut, ".", StringComparison.Ordinal))
                {
                    if (_unreachableZoneCache.Count >= maxUnreachableZoneEntries)
                    {
                        ScrubTransientState();
                    }

                    if (_unreachableZoneCache.Count < maxUnreachableZoneEntries)
                    {
                        _unreachableZoneCache[zoneCut] = UpstreamServerHealthManager.AddTickDurationClamped(Environment.TickCount64, unreachableZoneTtlMs);
                    }
                }
                return BuildFailureStepResult(wireSpec, totalNetworkQueries, null, reason);
            }

            _unreachableZoneCache.TryRemove(zoneCut, out _);

            uint finalRcode = acceptedResponse.EffectiveResponseCode;
            Log_IterativeResponseAccepted(
                respondingServer,
                zoneCut,
                DnsTypes.FormatRCode(finalRcode),
                acceptedResponse.Header.AuthoritativeAnswer,
                acceptedResponse.Answers.Count,
                acceptedResponse.Authorities.Count,
                acceptedResponse.Additionals.Count);

            // Determine whether this hop is an intermediate NS referral that should descend rather than terminate.
            bool hasAuthoritativeSoa = acceptedResponse.Header.AuthoritativeAnswer &&
                                       acceptedResponse.Authorities.Any(a => a.Type == 6);

            if (finalRcode != 3 &&
                acceptedResponse.Answers.Count == 0 &&
                !hasAuthoritativeSoa &&
                TryExtractReferral(acceptedResponse, zoneCut, qname, qtype, out string? nextZoneCut, out List<NsTarget>? nextServers))
            {
                Log_ReferralFollowed(zoneCut, nextZoneCut, nextServers!.Count);

                _cache.StoreDelegation(nextZoneCut!, nextServers);
                zoneCut = nextZoneCut!;
                zoneServers = nextServers;
                continue;
            }

            // Terminal answer, NXDOMAIN, or authoritative NODATA reached: validate DNSSEC if enabled.
            DnssecStatus dnssecStatus = DnssecStatus.Indeterminate;
            if (!skipDnssecValidation && _options.Dnssec.Enabled)
            {
                dnssecStatus = await _dnssecValidator.ValidateMessageAsync(
                    wireSpec,
                    acceptedResponse,
                    FetchDnssecChainRecordAsync,
                    cancellationToken);

                acceptedResponse = acceptedResponse with { DnssecStatus = dnssecStatus };

                if (cancellationToken.IsCancellationRequested || dnssecStatus == DnssecStatus.Indeterminate)
                {
                    return BuildFailureStepResult(
                        wireSpec,
                        totalNetworkQueries,
                        respondingServer,
                        cancellationToken.IsCancellationRequested ? "Resolution canceled during DNSSEC validation." : "DNSSEC validation indeterminate.");
                }

                if (dnssecStatus == DnssecStatus.Bogus)
                {
                    Log_IterativeDnssecBogus(qname, DnsTypes.FormatRecordType(qtype), zoneCut);
                    return new SingleFlightResult(acceptedResponse, totalNetworkQueries, respondingServer, zoneCut);
                }
            }

            if (!skipCacheStore)
            {
                CacheResolvedResponse(
                    acceptedResponse,
                    qname,
                    qtype,
                    qclass,
                    dnssecOk,
                    dnssecStatus,
                    zoneCut,
                    enforceBailiwick: true,
                    harvestSupplementary);
            }

            return new SingleFlightResult(acceptedResponse, totalNetworkQueries, respondingServer, zoneCut);
        }

        Log_ExceededDelegationHops(maxDelegationHops, qname);
        return BuildFailureStepResult(wireSpec, totalNetworkQueries, null, $"Exceeded maximum delegation hops ({maxDelegationHops}) resolving '{qname}'.");
    }

    private Task<(DnsMessage? Accepted, IPEndPoint? Responder, int QueriesSent, string? LastError)> QueryZoneCandidatesAsync(
        IReadOnlyList<IPEndPoint> candidateEndPoints,
        string zoneCut,
        DnsQuerySpec wireSpec,
        bool useEdns,
        bool dnssecOk,
        bool checkingDisabled,
        TimeSpan perExchangeTimeout,
        bool isScrapeRequest,
        CancellationToken cancellationToken)
    {
        return _transportExecutor.ExecuteRaceWithRetriesAsync(
            candidateEndPoints,
            zoneCut,
            wireSpec,
            recursionDesired: false,
            useEdns,
            dnssecOk,
            checkingDisabled,
            perExchangeTimeout,
            isScrapeRequest,
            validateResponse: (qr, ep, isLast) =>
            {
                if (qr.Message.Header.Truncated)
                {
                    return (false, $"Nameserver {ep} returned truncated response.");
                }

                uint rcode = qr.Message.EffectiveResponseCode;
                if (rcode is 1 or 2 or 4 or 5)
                {
                    return (false, $"Nameserver {ep} returned {DnsTypes.FormatRCode(rcode)}.");
                }

                bool hasReferral = TryExtractReferral(qr.Message, zoneCut, wireSpec.DomainName, wireSpec.QType, out _, out _);
                bool hasSoa = qr.Message.Authorities.Any(a => a.Type == 6);

                if (rcode == 3 && !qr.Message.Header.AuthoritativeAnswer && !hasSoa)
                {
                    return (false, $"Non-authoritative NXDOMAIN without SOA from {ep}.");
                }

                if (rcode == 0 &&
                    !qr.Message.Header.AuthoritativeAnswer &&
                    qr.Message.Answers.Count == 0 &&
                    !hasReferral)
                {
                    bool hasDsAuthorityProof = wireSpec.QType == 43 &&
                                               qr.Message.Authorities.Any(a => a.Type is 43 or 47 or 50 or 2);
                    if (hasDsAuthorityProof)
                    {
                        return (true, null);
                    }

                    if (hasSoa && isLast)
                    {
                        Log_AcceptedLastResortNonAaSoa(ep, wireSpec.DomainName);
                        return (true, null);
                    }

                    return (false, $"Lame response from {ep} for zone '{zoneCut}'.");
                }

                return (true, null);
            },
            cancellationToken);
    }

    private void CacheResolvedResponse(
        DnsMessage acceptedResponse,
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        DnssecStatus dnssecStatus,
        string zoneCut,
        bool enforceBailiwick,
        bool harvestSupplementary)
    {
        if (dnssecStatus == DnssecStatus.Bogus)
        {
            return;
        }

        uint finalRcode = acceptedResponse.EffectiveResponseCode;
        bool isReferralLike = acceptedResponse.Authorities.Any(a => a.Type == 2) &&
                              !acceptedResponse.Header.AuthoritativeAnswer;
        bool allowFallbackWithoutSoa = !isReferralLike &&
                                       (acceptedResponse.Header.AuthoritativeAnswer ||
                                        acceptedResponse.Header.RecursionAvailable ||
                                        !enforceBailiwick);

        if (finalRcode == 3)
        {
            if (acceptedResponse.Answers.Count == 0)
            {
                CacheValidNegativeSoa(
                    qname, qtype, qclass, dnssecOk, isNxDomain: true, zoneCut,
                    acceptedResponse.Authorities, dnssecStatus, allowFallbackWithoutSoa: true);
            }
            else
            {
                if (enforceBailiwick)
                {
                    CacheInBailiwickCnameAndDname(acceptedResponse, zoneCut, qclass, dnssecOk, dnssecStatus);
                }
                else
                {
                    CacheReachableChainCnamesAndDnames(acceptedResponse, qname, qclass, dnssecOk, dnssecStatus);
                }

                string terminalTarget = ResolveTerminalAliasTarget(qname, acceptedResponse.Answers);
                if (!string.Equals(terminalTarget, qname, StringComparison.Ordinal) &&
                    (!enforceBailiwick || DnsNameUtil.IsSubdomainOrEqual(terminalTarget, zoneCut)))
                {
                    CacheValidNegativeSoa(
                        terminalTarget, qtype, qclass, dnssecOk, isNxDomain: true, zoneCut,
                        acceptedResponse.Authorities, dnssecStatus, allowFallbackWithoutSoa: true);
                }
            }

            return;
        }

        if (acceptedResponse.Answers.Count > 0)
        {
            if (qtype != 255)
            {
                List<DnsResourceRecord> direct = acceptedResponse.Answers
                    .Where(r => DnsNameUtil.NormalizeFqdn(r.Name) == qname &&
                                (!enforceBailiwick || DnsNameUtil.IsSubdomainOrEqual(r.Name, zoneCut)) &&
                                (r.Type == qtype || (dnssecOk && IsMatchingRrsig(r, qtype))))
                    .ToList();

                if (direct.Any(r => r.Type == qtype))
                {
                    _cache.StorePositive(
                        qname, qtype, qclass, dnssecOk, isCnameAlias: false,
                        direct, acceptedResponse.Authorities, CredibilityRank.Authoritative, dnssecStatus);
                }
                else
                {
                    bool storedAlias = enforceBailiwick
                        ? CacheInBailiwickCnameAndDname(acceptedResponse, zoneCut, qclass, dnssecOk, dnssecStatus)
                        : CacheReachableChainCnamesAndDnames(acceptedResponse, qname, qclass, dnssecOk, dnssecStatus);

                    if (!storedAlias)
                    {
                        CacheValidNegativeSoa(
                            qname, qtype, qclass, dnssecOk, isNxDomain: false, zoneCut,
                            acceptedResponse.Authorities, dnssecStatus, allowFallbackWithoutSoa);
                    }
                }
            }

            if (harvestSupplementary)
            {
                HarvestResponseRecordsToCache(acceptedResponse, zoneCut, qname, qtype, qclass, dnssecOk, dnssecStatus);
            }

            return;
        }

        CacheValidNegativeSoa(
            qname, qtype, qclass, dnssecOk, isNxDomain: false, zoneCut,
            acceptedResponse.Authorities, dnssecStatus, allowFallbackWithoutSoa);

        if (harvestSupplementary)
        {
            HarvestResponseRecordsToCache(acceptedResponse, zoneCut, qname, qtype, qclass, dnssecOk, dnssecStatus);
        }
    }

    private string ResolveTerminalAliasTarget(string startQName, IReadOnlyList<DnsResourceRecord> answers)
    {
        string cursor = startQName;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int maxCnameDepth = Math.Max(1, _options.Resolution.MaxCnameDepth);

        for (int i = 0; i < maxCnameDepth && seen.Add(cursor); i++)
        {
            DnsResourceRecord? cname = answers.FirstOrDefault(r =>
                r.Type == 5 &&
                DnsNameUtil.NormalizeFqdn(r.Name) == cursor &&
                r.ParsedData is DomainTargetRecordData);

            if (cname is not null)
            {
                cursor = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)cname.ParsedData!).TargetDomain);
                continue;
            }

            DnsResourceRecord? dname = answers.FirstOrDefault(r =>
                r.Type == 39 &&
                r.ParsedData is DomainTargetRecordData &&
                DnsNameUtil.IsStrictSubdomain(cursor, DnsNameUtil.NormalizeFqdn(r.Name)));

            if (dname is not null)
            {
                string owner = DnsNameUtil.NormalizeFqdn(dname.Name);
                string target = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)dname.ParsedData!).TargetDomain);
                if (!DnsNameUtil.TrySubstituteDname(cursor, owner, target, out string nextCursor, out _))
                {
                    break;
                }
                cursor = nextCursor;
                continue;
            }

            break;
        }

        return cursor;
    }

    private bool CacheReachableChainCnamesAndDnames(
        DnsMessage msg,
        string startQName,
        ushort qclass,
        bool dnssecOk,
        DnssecStatus dnssecStatus)
    {
        if (dnssecStatus == DnssecStatus.Bogus) return false;

        bool storedAny = false;
        string cursor = startQName;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int maxCnameDepth = Math.Max(1, _options.Resolution.MaxCnameDepth);

        for (int i = 0; i < maxCnameDepth && seen.Add(cursor); i++)
        {
            DnsResourceRecord? cname = msg.Answers.FirstOrDefault(r =>
                r.Type == 5 &&
                DnsNameUtil.NormalizeFqdn(r.Name) == cursor &&
                r.ParsedData is DomainTargetRecordData);

            if (cname is not null)
            {
                var toStore = new List<DnsResourceRecord> { cname };
                if (dnssecOk)
                {
                    toStore.AddRange(msg.Answers.Where(r =>
                        DnsNameUtil.NormalizeFqdn(r.Name) == cursor && IsMatchingRrsig(r, 5)));
                }
                _cache.StorePositive(cursor, 5, qclass, dnssecOk, isCnameAlias: true, toStore, Array.Empty<DnsResourceRecord>(), CredibilityRank.Authoritative, dnssecStatus);
                storedAny = true;
                cursor = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)cname.ParsedData!).TargetDomain);
                continue;
            }

            DnsResourceRecord? dname = msg.Answers.FirstOrDefault(r =>
                r.Type == 39 &&
                r.ParsedData is DomainTargetRecordData &&
                DnsNameUtil.IsStrictSubdomain(cursor, DnsNameUtil.NormalizeFqdn(r.Name)));

            if (dname is not null)
            {
                string owner = DnsNameUtil.NormalizeFqdn(dname.Name);
                var toStore = new List<DnsResourceRecord> { dname };
                if (dnssecOk)
                {
                    toStore.AddRange(msg.Answers.Where(r =>
                        DnsNameUtil.NormalizeFqdn(r.Name) == owner && IsMatchingRrsig(r, 39)));
                }
                _cache.StorePositive(owner, 39, qclass, dnssecOk, isCnameAlias: false, toStore, Array.Empty<DnsResourceRecord>(), CredibilityRank.Authoritative, dnssecStatus);
                storedAny = true;

                string target = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)dname.ParsedData!).TargetDomain);
                if (!DnsNameUtil.TrySubstituteDname(cursor, owner, target, out string nextCursor, out _))
                {
                    break;
                }
                cursor = nextCursor;
                continue;
            }

            break;
        }

        return storedAny;
    }

    private bool CacheInBailiwickCnameAndDname(
        DnsMessage msg,
        string zoneCut,
        ushort qclass,
        bool dnssecOk,
        DnssecStatus dnssecStatus)
    {
        if (dnssecStatus == DnssecStatus.Bogus) return false;

        bool storedAny = false;

        foreach (DnsResourceRecord cname in msg.Answers.Where(r =>
            r.Type == 5 &&
            DnsNameUtil.IsSubdomainOrEqual(r.Name, zoneCut)))
        {
            string owner = DnsNameUtil.NormalizeFqdn(cname.Name);
            var toStore = new List<DnsResourceRecord> { cname };
            if (dnssecOk)
            {
                toStore.AddRange(msg.Answers.Where(r =>
                    DnsNameUtil.NormalizeFqdn(r.Name) == owner && IsMatchingRrsig(r, 5)));
            }
            _cache.StorePositive(owner, 5, qclass, dnssecOk, isCnameAlias: true, toStore, Array.Empty<DnsResourceRecord>(), CredibilityRank.Authoritative, dnssecStatus);
            storedAny = true;
        }

        foreach (DnsResourceRecord dname in msg.Answers.Where(r =>
            r.Type == 39 &&
            DnsNameUtil.IsSubdomainOrEqual(r.Name, zoneCut)))
        {
            string owner = DnsNameUtil.NormalizeFqdn(dname.Name);
            var toStore = new List<DnsResourceRecord> { dname };
            if (dnssecOk)
            {
                toStore.AddRange(msg.Answers.Where(r =>
                    DnsNameUtil.NormalizeFqdn(r.Name) == owner && IsMatchingRrsig(r, 39)));
            }
            _cache.StorePositive(owner, 39, qclass, dnssecOk, isCnameAlias: false, toStore, Array.Empty<DnsResourceRecord>(), CredibilityRank.Authoritative, dnssecStatus);
            storedAny = true;
        }

        return storedAny;
    }

    private void HarvestResponseRecordsToCache(
        DnsMessage msg,
        string zoneCut,
        string primaryQName,
        ushort primaryQType,
        ushort qclass,
        bool dnssecOk,
        DnssecStatus verifiedAnswerStatus)
    {
        if (verifiedAnswerStatus == DnssecStatus.Bogus) return;

        foreach (var group in msg.Answers
            .Where(r => r.Type != 46 &&
                        r.Type != 41 &&
                        (_options.EnableIPv6 || r.Type != 28) &&
                        (_options.Dnssec.Enabled || r.Type is not (43 or 47 or 48 or 50 or 51 or 59 or 60)) &&
                        DnsNameUtil.IsSubdomainOrEqual(r.Name, zoneCut))
            .GroupBy(r => (Owner: DnsNameUtil.NormalizeFqdn(r.Name), r.Type, r.RawClass)))
        {
            if (group.Key.Owner == primaryQName && group.Key.Type == primaryQType) continue;

            var list = group.ToList();
            if (dnssecOk)
            {
                list.AddRange(msg.Answers.Where(r =>
                    DnsNameUtil.NormalizeFqdn(r.Name) == group.Key.Owner && IsMatchingRrsig(r, group.Key.Type)));
            }

            _cache.StorePositive(
                group.Key.Owner,
                group.Key.Type,
                group.Key.RawClass,
                dnssecOk,
                isCnameAlias: group.Key.Type == 5,
                list,
                Array.Empty<DnsResourceRecord>(),
                CredibilityRank.Authoritative,
                verifiedAnswerStatus);
        }

        foreach (var glueGroup in msg.Additionals
            .Where(r => (r.Type == 1 || (_options.EnableIPv6 && r.Type == 28)) &&
                        r.RawClass == qclass &&
                        r.ParsedData is AddressRecordData &&
                        DnsNameUtil.IsSubdomainOrEqual(r.Name, zoneCut))
            .GroupBy(r => (Owner: DnsNameUtil.NormalizeFqdn(r.Name), r.Type)))
        {
            _cache.StorePositive(
                glueGroup.Key.Owner,
                glueGroup.Key.Type,
                qclass,
                dnssecOk: false,
                isCnameAlias: false,
                glueGroup.ToList(),
                Array.Empty<DnsResourceRecord>(),
                CredibilityRank.AdditionalGlue,
                DnssecStatus.Indeterminate);
        }
    }

    private void CacheValidNegativeSoa(
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        bool isNxDomain,
        string answeringZoneCut,
        IReadOnlyList<DnsResourceRecord> authorities,
        DnssecStatus dnssecStatus,
        bool allowFallbackWithoutSoa = false)
    {
        if (dnssecStatus == DnssecStatus.Bogus) return;

        DnsResourceRecord? validSoa = authorities.FirstOrDefault(a =>
            a.Type == 6 &&
            a.ParsedData is SoaRecordData &&
            DnsNameUtil.IsSubdomainOrEqual(qname, a.Name) &&
            DnsNameUtil.IsSubdomainOrEqual(a.Name, answeringZoneCut));

        if (validSoa is null)
        {
            if (authorities.Any(a => a.Type == 6))
            {
                Log_RejectedOutOfBailiwickSoa(qname, answeringZoneCut);
                return;
            }

            if (allowFallbackWithoutSoa && _options.Cache.FallbackNegativeTtlSeconds > 0)
            {
                IReadOnlyList<DnsResourceRecord> fallbackAuth = dnssecOk ? authorities : Array.Empty<DnsResourceRecord>();
                _cache.StoreNegative(
                    qname, qtype, qclass, dnssecOk, isNxDomain, fallbackAuth, dnssecStatus, allowFallbackWithoutSoa: true);

                Log_FallbackNegativeCached(
                    qname,
                    DnsTypes.FormatRecordType(qtype),
                    isNxDomain,
                    _options.Cache.FallbackNegativeTtlSeconds);
            }

            return;
        }

        IReadOnlyList<DnsResourceRecord> toStoreAuth = dnssecOk ? authorities : new[] { validSoa };
        _cache.StoreNegative(
            qname, qtype, qclass, dnssecOk, isNxDomain, toStoreAuth, dnssecStatus, allowFallbackWithoutSoa: false);
    }

    private static bool IsMatchingRrsig(DnsResourceRecord rr, ushort coveredType) =>
        rr.Type == 46 &&
        rr.ParsedData is RrsigRecordData sig &&
        BinaryPrimitives.ReadUInt16BigEndian(sig.Header18.AsSpan(0, 2)) == coveredType;

    private bool TryCheckInlineTerminalNxDomain(
        DnsMessage msg,
        string startTarget,
        string answeringCut,
        bool clientDnssecOk,
        List<DnsResourceRecord> accumulated,
        HashSet<string> visitedTargets,
        out string? nextHopTarget,
        out bool loopDetected)
    {
        loopDetected = false;
        string cursor = startTarget;
        int maxCnameDepth = Math.Max(1, _options.Resolution.MaxCnameDepth);
        for (int i = 0; i < maxCnameDepth; i++)
        {
            DnsResourceRecord? nextCname = msg.Answers.FirstOrDefault(r =>
                r.Type == 5 &&
                DnsNameUtil.NormalizeFqdn(r.Name) == cursor &&
                DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                r.ParsedData is DomainTargetRecordData);

            if (nextCname is null)
            {
                nextHopTarget = cursor;
                return DnsNameUtil.IsSubdomainOrEqual(cursor, answeringCut) &&
                       msg.Authorities.Any(a => a.Type == 6 &&
                                                DnsNameUtil.IsSubdomainOrEqual(cursor, a.Name) &&
                                                DnsNameUtil.IsSubdomainOrEqual(a.Name, answeringCut));
            }

            if (!visitedTargets.Add(cursor))
            {
                loopDetected = true;
                nextHopTarget = cursor;
                return false;
            }

            accumulated.Add(nextCname);
            if (clientDnssecOk)
            {
                accumulated.AddRange(msg.Answers.Where(r =>
                    DnsNameUtil.NormalizeFqdn(r.Name) == cursor && IsMatchingRrsig(r, 5)));
            }
            cursor = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)nextCname.ParsedData!).TargetDomain);
        }

        nextHopTarget = cursor;
        return false;
    }

    private bool TryResolveChainLocally(
        IReadOnlyList<DnsResourceRecord> answers,
        string answeringCut,
        string startTarget,
        ushort qType,
        bool effectiveDnssecOk,
        bool clientDnssecOk,
        List<DnsResourceRecord> accumulated,
        HashSet<string> visitedTargets,
        out List<DnsResourceRecord>? cacheFinalMatches,
        out string? remainingTarget,
        out bool loopDetected)
    {
        loopDetected = false;
        string cursor = startTarget;
        int maxCnameDepth = Math.Max(1, _options.Resolution.MaxCnameDepth);
        for (int i = 0; i < maxCnameDepth; i++)
        {
            List<DnsResourceRecord> clientDirect = answers
                .Where(r => DnsNameUtil.NormalizeFqdn(r.Name) == cursor &&
                            DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                            (qType == 255 || r.Type == qType || (clientDnssecOk && IsMatchingRrsig(r, qType))))
                .ToList();

            if (clientDirect.Any(r => qType == 255 || r.Type == qType))
            {
                accumulated.AddRange(clientDirect);
                cacheFinalMatches = effectiveDnssecOk
                    ? answers.Where(r => DnsNameUtil.NormalizeFqdn(r.Name) == cursor &&
                                         DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                                         (qType == 255 || r.Type == qType || IsMatchingRrsig(r, qType))).ToList()
                    : clientDirect;
                remainingTarget = cursor;
                return true;
            }

            DnsResourceRecord? nextCname = answers.FirstOrDefault(r =>
                r.Type == 5 &&
                DnsNameUtil.NormalizeFqdn(r.Name) == cursor &&
                DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                r.ParsedData is DomainTargetRecordData);

            if (nextCname is null)
            {
                cacheFinalMatches = null;
                remainingTarget = cursor;
                return false;
            }

            if (!visitedTargets.Add(cursor))
            {
                loopDetected = true;
                cacheFinalMatches = null;
                remainingTarget = cursor;
                return false;
            }

            accumulated.Add(nextCname);
            if (clientDnssecOk)
            {
                accumulated.AddRange(answers.Where(r =>
                    DnsNameUtil.NormalizeFqdn(r.Name) == cursor && IsMatchingRrsig(r, 5)));
            }
            cursor = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)nextCname.ParsedData!).TargetDomain);
        }

        cacheFinalMatches = null;
        remainingTarget = cursor;
        return false;
    }

    private (string ZoneCut, List<NsTarget> Servers) FindClosestDelegation(string qname, ushort qtype = 0)
    {
        string normalized = DnsNameUtil.NormalizeFqdn(qname);
        string? cursor = (qtype == 43 && normalized != ".")
            ? DnsNameUtil.GetParentDomain(normalized)
            : normalized;

        while (cursor is not null)
        {
            if (_cache.TryGetDelegation(cursor, out List<NsTarget>? cachedServers) && cachedServers!.Count > 0)
            {
                return (cursor, cachedServers);
            }
            cursor = DnsNameUtil.GetParentDomain(cursor);
        }

        return (".", RootHints.GetRootServers(_options.EnableIPv6));
    }

    private async Task<(List<IPEndPoint> EndPoints, bool HasUncachedNsNames)> ResolveZoneEndPointsAsync(
        string zoneCut,
        IReadOnlyList<NsTarget> targets,
        int nsDepth,
        bool useEdns,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        bool forceResolveUncached,
        CancellationToken cancellationToken)
    {
        var allIps = new List<IPAddress>();
        var uncachedNsNames = new List<string>();
        bool primaryPartition = _options.Dnssec.Enabled;
        int resolvedTargetCount = 0;

        // Gather usable glue and cached A/AAAA records (checking both DO=Enabled and DO=false partitions).
        foreach (NsTarget ns in targets)
        {
            bool foundFromGlueOrCache = false;
            if (ns.GlueAddresses.Count > 0)
            {
                foreach (IPAddress ip in ns.GlueAddresses)
                {
                    if (IsUsableNameserverIp(ip, 53))
                    {
                        allIps.Add(ip);
                        foundFromGlueOrCache = true;
                    }
                }
            }

            if (!foundFromGlueOrCache)
            {
                if (TryExtractCachedAddresses(ns.HostName, 1, primaryPartition, allIps))
                {
                    foundFromGlueOrCache = true;
                }
                else if (primaryPartition && TryExtractCachedAddresses(ns.HostName, 1, false, allIps))
                {
                    foundFromGlueOrCache = true;
                }

                if (_options.EnableIPv6)
                {
                    if (TryExtractCachedAddresses(ns.HostName, 28, primaryPartition, allIps))
                    {
                        foundFromGlueOrCache = true;
                    }
                    else if (primaryPartition && TryExtractCachedAddresses(ns.HostName, 28, false, allIps))
                    {
                        foundFromGlueOrCache = true;
                    }
                }
            }

            if (foundFromGlueOrCache)
            {
                resolvedTargetCount++;
            }
            else
            {
                uncachedNsNames.Add(ns.HostName);
            }
        }

        long now = Environment.TickCount64;
        UpstreamRequestPriority currentPriority = UpstreamRequestContext.Current;
        bool isBackgroundRootLookup = currentPriority != UpstreamRequestPriority.LiveClient && nsDepth == 0;
        int desiredBackgroundDiversity = Math.Min(4, targets.Count);

        bool needMoreAddresses = forceResolveUncached ||
                                 allIps.Count == 0 ||
                                 allIps.All(ip => _healthManager.IsBackedOff(new IPEndPoint(ip, 53), now)) ||
                                 (isBackgroundRootLookup && resolvedTargetCount < desiredBackgroundDiversity);

        int maxNsResolutionDepth = Math.Max(0, _options.Resolution.MaxNsResolutionDepth);
        if (needMoreAddresses && uncachedNsNames.Count > 0 && nsDepth < maxNsResolutionDepth)
        {
            Log_ResolvingGluelessNs(zoneCut, nsDepth, uncachedNsNames.Count, forceResolveUncached);

            int hostAttempts = 0;
            foreach (string nsHost in uncachedNsNames.Take(6))
            {
                if (isBackgroundRootLookup &&
                    resolvedTargetCount >= desiredBackgroundDiversity)
                {
                    break;
                }

                // Once at least one NS IP exists, cap extra background glueless probing to bounded attempts.
                if (isBackgroundRootLookup && allIps.Count > 0 && hostAttempts >= desiredBackgroundDiversity)
                {
                    break;
                }

                if (!activeNsResolutions.Add(nsHost))
                {
                    Log_SkippingCyclicNs(nsHost);
                    continue;
                }

                hostAttempts++;
                bool addedForHost = false;
                try
                {
                    DnsMessage nsResp = await ResolveWithChasingAsync(
                        new DnsQuerySpec(nsHost, QType: 1, QClass: 1),
                        nsDepth + 1,
                        useEdns,
                        effectiveDnssecOk: false,
                        clientDnssecOk: false,
                        checkingDisabled: false,
                        perExchangeTimeout,
                        activeNsResolutions,
                        new ResolutionMetrics(),
                        cancellationToken);

                    if (nsResp.EffectiveResponseCode == 0)
                    {
                        foreach (DnsResourceRecord rr in nsResp.Answers)
                        {
                            if (rr.Type == 1 && rr.ParsedData is AddressRecordData addr && IsUsableNameserverIp(addr.Address, 53))
                            {
                                allIps.Add(addr.Address);
                                addedForHost = true;
                            }
                        }
                    }

                    if (!addedForHost && _options.EnableIPv6)
                    {
                        DnsMessage nsAaaaResp = await ResolveWithChasingAsync(
                            new DnsQuerySpec(nsHost, QType: 28, QClass: 1),
                            nsDepth + 1,
                            useEdns,
                            effectiveDnssecOk: false,
                            clientDnssecOk: false,
                            checkingDisabled: false,
                            perExchangeTimeout,
                            activeNsResolutions,
                            new ResolutionMetrics(),
                            cancellationToken);

                        if (nsAaaaResp.EffectiveResponseCode == 0)
                        {
                            foreach (DnsResourceRecord rr in nsAaaaResp.Answers)
                            {
                                if (rr.Type == 28 && rr.ParsedData is AddressRecordData addr && IsUsableNameserverIp(addr.Address, 53))
                                {
                                    allIps.Add(addr.Address);
                                    addedForHost = true;
                                }
                            }
                        }
                    }

                    if (addedForHost)
                    {
                        resolvedTargetCount++;
                        if (!isBackgroundRootLookup || resolvedTargetCount >= desiredBackgroundDiversity)
                        {
                            break;
                        }
                    }
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    break;
                }
                finally
                {
                    activeNsResolutions.Remove(nsHost);
                }
            }
        }

        List<IPEndPoint> distinct = allIps
            .Distinct()
            .Select(ip => new IPEndPoint(ip, 53))
            .ToList();

        List<IPEndPoint> sorted = _healthManager.RankCandidates(
            distinct,
            preferUdp: _options.Upstream.EnableUdp,
            currentPriority,
            advanceDispatchSeq: false);
        return (sorted, uncachedNsNames.Count > 0);
    }

    private bool TryExtractCachedAddresses(string hostName, ushort qtype, bool dnssecOk, List<IPAddress> targetList)
    {
        if (_cache.TryGetEntry(hostName, qtype, 1, dnssecOk, out CachedRecordResult? cached) &&
            cached!.Kind == CachedResultKind.Positive)
        {
            bool addedAny = false;
            foreach (DnsResourceRecord rr in cached.Records)
            {
                if (rr.ParsedData is AddressRecordData addr && IsUsableNameserverIp(addr.Address, 53))
                {
                    targetList.Add(addr.Address);
                    addedAny = true;
                }
            }
            return addedAny;
        }
        return false;
    }

    private bool IsUsableRoutedEndPoint(IPEndPoint ep)
    {
        if (ep.Port is < 1 or > 65535)
        {
            return false;
        }

        IPAddress ip = ep.Address.IsIPv4MappedToIPv6 ? ep.Address.MapToIPv4() : ep.Address;
        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ||
            ip.Equals(IPAddress.Broadcast) || ip.Equals(IPAddress.IPv6None))
        {
            Log_RejectedUnspecifiedNsIp(ep.Address);
            return false;
        }

        if ((ep.Port == _options.Listener.TcpPort || ep.Port == _options.Listener.UdpPort) &&
            (ip.Equals(_selfBindIp) ||
             ((_selfBindIp.Equals(IPAddress.Any) || _selfBindIp.Equals(IPAddress.IPv6Any)) && IPAddress.IsLoopback(ip))))
        {
            Log_RejectedSelfNsEndpoint(ep.Address, ep.Port);
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            if (b[0] == 0 || b[0] >= 224)
            {
                Log_RejectedNonRoutableIpv4Ns(ep.Address);
                return false;
            }
        }
        else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (!_options.EnableIPv6)
            {
                Log_RejectedDisabledIpv6Ns(ep.Address);
                return false;
            }

            if (ip.IsIPv6Multicast)
            {
                Log_RejectedMulticastLinkLocalIpv6Ns(ep.Address);
                return false;
            }
        }

        return true;
    }

    private bool IsUsableNameserverIp(IPAddress rawIp, int port)
    {
        IPAddress ip = rawIp.IsIPv4MappedToIPv6 ? rawIp.MapToIPv4() : rawIp;

        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ||
            ip.Equals(IPAddress.Broadcast) || ip.Equals(IPAddress.IPv6None))
        {
            Log_RejectedUnspecifiedNsIp(rawIp);
            return false;
        }

        if ((port == _options.Listener.TcpPort || port == _options.Listener.UdpPort) &&
            (ip.Equals(_selfBindIp) ||
             ((_selfBindIp.Equals(IPAddress.Any) || _selfBindIp.Equals(IPAddress.IPv6Any)) && IPAddress.IsLoopback(ip))))
        {
            Log_RejectedSelfNsEndpoint(rawIp, port);
            return false;
        }

        if (IPAddress.IsLoopback(ip) && !_options.Security.AllowLoopbackNameserverIps)
        {
            Log_RejectedLoopbackNsIp(rawIp);
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            if (b[0] == 0 || (b[0] == 169 && b[1] == 254) || b[0] >= 224)
            {
                Log_RejectedNonRoutableIpv4Ns(rawIp);
                return false;
            }

            if (!_options.Security.AllowPrivateNameserverIps)
            {
                bool isPrivate = b[0] == 10 ||
                                 (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                                 (b[0] == 192 && b[1] == 168) ||
                                 (b[0] == 100 && b[1] >= 64 && b[1] <= 127);
                if (isPrivate)
                {
                    Log_RejectedPrivateIpv4Ns(rawIp);
                    return false;
                }
            }
        }
        else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (!_options.EnableIPv6)
            {
                Log_RejectedDisabledIpv6Ns(rawIp);
                return false;
            }

            if (ip.IsIPv6Multicast || ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal)
            {
                Log_RejectedMulticastLinkLocalIpv6Ns(rawIp);
                return false;
            }

            if (!_options.Security.AllowPrivateNameserverIps)
            {
                byte first = ip.GetAddressBytes()[0];
                if ((first & 0xFE) == 0xFC)
                {
                    Log_RejectedIpv6UlaNs(rawIp);
                    return false;
                }
            }
        }

        return true;
    }

    private bool TryExtractReferral(
        DnsMessage msg,
        string currentZoneCut,
        string currentQName,
        ushort qtype,
        out string? delegatedZone,
        out List<NsTarget>? servers)
    {
        List<DnsResourceRecord> nsRecords = msg.Authorities
            .Where(r => r.Type == 2 &&
                        r.ParsedData is DomainTargetRecordData &&
                        DnsNameUtil.IsStrictSubdomain(r.Name, currentZoneCut) &&
                        DnsNameUtil.IsSubdomainOrEqual(currentQName, r.Name))
            .ToList();

        if (nsRecords.Count == 0)
        {
            delegatedZone = null;
            servers = null;
            return false;
        }

        string chosenCut = nsRecords
            .Select(r => DnsNameUtil.NormalizeFqdn(r.Name))
            .OrderByDescending(z => z.Length)
            .First();

        // RFC 4035 §3.1.4.1: DS belongs in the parent zone; never follow an NS referral down into the child QNAME itself.
        if (qtype == 43 && string.Equals(chosenCut, DnsNameUtil.NormalizeFqdn(currentQName), StringComparison.Ordinal))
        {
            delegatedZone = null;
            servers = null;
            return false;
        }

        var nsList = new List<NsTarget>();
        var seenHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (DnsResourceRecord ns in nsRecords.Where(r => DnsNameUtil.NormalizeFqdn(r.Name) == chosenCut))
        {
            string nsHost = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)ns.ParsedData!).TargetDomain);
            if (nsHost == "." || !seenHosts.Add(nsHost)) continue;

            var glueIps = new List<IPAddress>();
            if (DnsNameUtil.IsSubdomainOrEqual(nsHost, currentZoneCut))
            {
                foreach (DnsResourceRecord add in msg.Additionals)
                {
                    if ((add.Type == 1 || add.Type == 28) &&
                        DnsNameUtil.NormalizeFqdn(add.Name) == nsHost &&
                        add.ParsedData is AddressRecordData addrData &&
                        IsUsableNameserverIp(addrData.Address, 53))
                    {
                        glueIps.Add(addrData.Address);
                    }
                }
            }

            nsList.Add(new NsTarget(nsHost, ns.Ttl, glueIps));
        }

        delegatedZone = chosenCut;
        servers = nsList;
        return nsList.Count > 0;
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
