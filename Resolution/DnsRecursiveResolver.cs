#nullable enable

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

/// <summary>
/// Thread-safe DNS resolver supporting both <see cref="DnsResolutionMode.RecursiveFromRoots"/> (iterative
/// from IANA Root Hints) and <see cref="DnsResolutionMode.PredefinedUpstream"/> (TCP-only forwarding to configured IP endpoints),
/// with single-flight coalescing, staggered upstream hedging, EWMA SRTT server ranking, RFC 9156 ancestor delegation
/// discovery, RFC 2181/9471 bailiwick validation, RFC 4035 <c>DS</c> parent-zone lookup, RFC 6672 <c>DNAME</c> synthesis,
/// RFC 6761/7686 special-use local domains, and RFC 2308 negative caching. Never invokes system DNS resolution.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Implements the complete recursive and forwarding DNS resolution state machine purely over
/// TCP-only pooled connections in <see cref="IDnsTcpConnectionPool"/>.
/// </para>
/// <para>
/// <b>Contract:</b> Bounds every client lookup by <c>totalBudget</c>, enforces loop guards across CNAME/DNAME
/// chasing and glueless NS dependencies, strips out-of-bailiwick injected answers/SOAs, and shares live work
/// via <see cref="SingleFlightEntry"/> coalescing without corrupting per-request log scopes.
/// </para>
/// </remarks>
internal sealed class DnsRecursiveResolver : IDnsRecursiveResolver
{
    private const int MaxCnameDepth = 16;
    private const int MaxDelegationHops = 24;
    private const int MaxNsResolutionDepth = 6;

    private readonly IDnsTcpConnectionPool _pool;
    private readonly IDnsRecordCache _cache;
    private readonly DnsServerOptions _options;
    private readonly IPAddress _selfBindIp;
    private readonly IReadOnlyList<IPEndPoint> _predefinedUpstreamEndPoints;
    private readonly ILogger<DnsRecursiveResolver> _logger;

    private readonly ConcurrentDictionary<IPEndPoint, long> _unreachableBackoffUntil = new();
    private readonly ConcurrentDictionary<IPEndPoint, double> _endpointRttMs = new();
    private readonly ConcurrentDictionary<SingleFlightKey, SingleFlightEntry> _inFlightLookups = new();
    private long _nextResolutionSeq;

    /// <summary>
    /// Initializes a new <see cref="DnsRecursiveResolver"/> bound to the TCP-only upstream connection pool and cache.
    /// </summary>
    /// <param name="pool">Upstream TCP connection pool.</param>
    /// <param name="cache">DNS RRSet, negative, and delegation cache.</param>
    /// <param name="options">Configured server options.</param>
    /// <param name="logger">Structured logger for resolution and hedging diagnostics.</param>
    public DnsRecursiveResolver(
        IDnsTcpConnectionPool pool,
        IDnsRecordCache cache,
        IOptions<DnsServerOptions> options,
        ILogger<DnsRecursiveResolver> logger)
    {
        _pool = pool ?? throw new ArgumentNullException(nameof(pool));
        _cache = cache ?? throw new ArgumentNullException(nameof(cache));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _selfBindIp = IPAddress.TryParse(_options.BindHost, out IPAddress? parsed)
            ? (parsed.IsIPv4MappedToIPv6 ? parsed.MapToIPv4() : parsed)
            : IPAddress.Loopback;

        // Parse validated IP-only predefined upstreams at startup; never perform hostname DNS lookups.
        var predefined = new List<IPEndPoint>();
        if (_options.PredefinedUpstreamServers is not null)
        {
            foreach (string raw in _options.PredefinedUpstreamServers)
            {
                if (DnsServerOptionsValidator.TryParseUpstreamIpEndPoint(raw, out IPEndPoint? ep) && ep is not null)
                {
                    predefined.Add(ep);
                }
            }
        }
        _predefinedUpstreamEndPoints = predefined.Distinct().ToList();
    }

    /// <summary>
    /// Counts active unreachable-endpoint backoff entries while pruning any expired backoffs.
    /// </summary>
    /// <returns>Number of currently backed-off nameserver endpoints.</returns>
    public int GetActiveBackoffCount()
    {
        long now = Environment.TickCount64;
        int count = 0;
        foreach (KeyValuePair<IPEndPoint, long> kvp in _unreachableBackoffUntil)
        {
            if (now < kvp.Value) count++;
            else _unreachableBackoffUntil.TryRemove(kvp.Key, out _);
        }
        return count;
    }

    /// <summary>
    /// Handles a non-recursive (<c>RD=0</c>) request purely from local special-use zones, live cache entries,
    /// or the closest cached delegation referral (with glue), never opening upstream connections.
    /// </summary>
    /// <param name="spec">Normalized DNS question specification.</param>
    /// <param name="dnssecOk">Whether cached DNSSEC records should be queried.</param>
    /// <returns>Constructed <see cref="DnsMessage"/> response.</returns>
    public DnsMessage ResolveNonRecursiveFromCacheOrReferral(DnsQuerySpec spec, bool dnssecOk = false)
    {
        string normalized = DnsNameUtil.NormalizeFqdn(spec.DomainName);

        // Serve RFC 6761/7686 special-use local domains first when enabled.
        if (_options.EnableSpecialUseLocalDomains &&
            TryResolveSpecialUseDomain(spec, normalized, out DnsMessage? specialMsg))
        {
            _logger.LogDebug("RD=0 special-use local response returned for {QName} {QType}.", normalized, DnsTypes.FormatRecordType(spec.QType));
            return specialMsg!;
        }

        // Check exact positive or negative cache entries for non-ANY queries.
        if (spec.QType != 255 && _cache.TryGetEntry(normalized, spec.QType, spec.QClass, dnssecOk, out CachedRecordResult? cached))
        {
            if (cached!.Kind == CachedResultKind.Positive && !cached.IsCnameAlias)
            {
                _logger.LogDebug("RD=0 positive cache hit for {QName} {QType}.", normalized, DnsTypes.FormatRecordType(spec.QType));
                return BuildSyntheticMessage(spec, cached.Records, cached.AuthorityRecords, 0);
            }

            if (cached.Kind == CachedResultKind.NxDomain)
            {
                _logger.LogDebug("RD=0 NXDOMAIN cache hit for {QName}.", normalized);
                return BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), cached.AuthorityRecords, 3);
            }

            if (cached.Kind == CachedResultKind.NoData)
            {
                _logger.LogDebug("RD=0 NODATA cache hit for {QName} {QType}.", normalized, DnsTypes.FormatRecordType(spec.QType));
                return BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), cached.AuthorityRecords, 0);
            }
        }

        if (_options.ResolutionMode == DnsResolutionMode.PredefinedUpstream)
        {
            _logger.LogDebug("RD=0 cache miss in PredefinedUpstream mode for {QName}; returning root referral without querying upstream.", normalized);
        }

        // Fall back to the closest cached delegation (starting at parent for DS queries per RFC 4035 §3.1.4.1).
        (string zoneCut, List<NsTarget> targets) = FindClosestDelegation(normalized, spec.QType);
        var authorityNs = new List<DnsResourceRecord>(targets.Count);
        var additionals = new List<DnsResourceRecord>();

        foreach (NsTarget ns in targets)
        {
            byte[] nsRdata = DnsWireProtocol.EncodeDomainName(ns.HostName);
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

        _logger.LogDebug("RD=0 returning referral for {QName} at zone cut '{ZoneCut}' ({NsCount} NS, {GlueCount} Glue).",
            normalized, zoneCut, authorityNs.Count, additionals.Count);

        return BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), authorityNs, rcode: 0, additionals);
    }

    /// <summary>
    /// Resolves a client DNS query asynchronously within <paramref name="totalBudget"/>, pushing resolution scope context,
    /// handling local special-use domains, and chasing CNAME/DNAME chains iteratively or via predefined upstream servers.
    /// </summary>
    /// <param name="spec">Query question specification.</param>
    /// <param name="useEdns">Whether to advertise EDNS0 upstream.</param>
    /// <param name="dnssecOk">Whether to set <c>DO=1</c> upstream.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP query timeout.</param>
    /// <param name="totalBudget">Overall resolution wall-clock budget.</param>
    /// <param name="cancellationToken">Server/client cancellation token.</param>
    /// <returns>Complete <see cref="RecursiveResolutionResult"/> with attribution metrics.</returns>
    public async Task<RecursiveResolutionResult> ResolveAsync(
        DnsQuerySpec spec,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        TimeSpan totalBudget,
        CancellationToken cancellationToken)
    {
        // Pre-validate QNAME wire encoding cleanly before allocating upstream flights.
        _ = DnsWireProtocol.EncodeDomainName(spec.DomainName);

        long resId = Interlocked.Increment(ref _nextResolutionSeq);
        using IDisposable scope = DnsRequestContextAccessor.Push(
            _logger,
            ("ResolutionId", resId),
            ("ResolutionMode", _options.ResolutionMode),
            ("ResolveTarget", spec.DomainName),
            ("ResolveType", DnsTypes.FormatRecordType(spec.QType)));

        using var budgetCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budgetCts.CancelAfter(totalBudget);

        var metrics = new ResolutionMetrics();
        long startTicks = Environment.TickCount64;

        try
        {
            string normalized = DnsNameUtil.NormalizeFqdn(spec.DomainName);

            // Answer RFC 6761/7686 special-use local domains directly without touching the network.
            if (_options.EnableSpecialUseLocalDomains &&
                TryResolveSpecialUseDomain(spec, normalized, out DnsMessage? specialMsg))
            {
                _logger.LogInformation("Resolved special-use domain '{QName}' ({QType}) locally per RFC 6761/7686.",
                    normalized, DnsTypes.FormatRecordType(spec.QType));

                return new RecursiveResolutionResult(
                    specialMsg!,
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
                dnssecOk,
                perExchangeTimeout,
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                metrics,
                budgetCts.Token);

            return new RecursiveResolutionResult(
                message,
                FromCache: metrics.NetworkQueries == 0 && metrics.CacheHits > 0 && !metrics.AnyCoalesced,
                Coalesced: metrics.AnyCoalesced && metrics.NetworkQueries == 0,
                metrics.LastResponder,
                metrics.NetworkQueries,
                TimeSpan.FromMilliseconds(Math.Max(0, Environment.TickCount64 - startTicks)),
                metrics.TraceSteps);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            var timeoutEx = new TimeoutException(
                $"Resolution for {spec.DomainName} ({DnsTypes.FormatRecordType(spec.QType)}) exceeded {totalBudget.TotalSeconds:0.#}s budget.");
            _logger.LogError(timeoutEx, "DNS resolution timed out after {BudgetSeconds}s for {QName} {QType}.",
                totalBudget.TotalSeconds, spec.DomainName, DnsTypes.FormatRecordType(spec.QType));
            throw timeoutEx;
        }
    }

    /// <summary>
    /// Answers RFC 6761/7686 special-use names (<c>invalid</c>, <c>onion</c>, <c>localhost</c>) locally.
    /// </summary>
    /// <param name="spec">Original query question.</param>
    /// <param name="normalizedQName">Normalized lowercase FQDN.</param>
    /// <param name="message">Receives synthesized authoritative local <see cref="DnsMessage"/> on match.</param>
    /// <returns><see langword="true"/> if matched and handled locally; otherwise <see langword="false"/>.</returns>
    private bool TryResolveSpecialUseDomain(DnsQuerySpec spec, string normalizedQName, out DnsMessage? message)
    {
        // RFC 6761 §6.4 (.invalid) and RFC 7686 (.onion) always resolve locally to NXDOMAIN.
        if (DnsNameUtil.IsSubdomainOrEqual(normalizedQName, "invalid") ||
            DnsNameUtil.IsSubdomainOrEqual(normalizedQName, "onion"))
        {
            string zone = DnsNameUtil.IsSubdomainOrEqual(normalizedQName, "invalid") ? "invalid" : "onion";
            DnsResourceRecord soa = BuildSyntheticSoa(zone, "localhost", "hostmaster.localhost", 3600);
            message = BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), new[] { soa }, rcode: 3);
            return true;
        }

        // RFC 6761 §6.3 (.localhost) resolves A to 127.0.0.1 and AAAA to ::1 (or NODATA with SOA for other types).
        if (DnsNameUtil.IsSubdomainOrEqual(normalizedQName, "localhost"))
        {
            var answers = new List<DnsResourceRecord>();
            if (spec.QType is 1 or 255)
            {
                byte[] v4 = IPAddress.Loopback.GetAddressBytes();
                answers.Add(new DnsResourceRecord(
                    normalizedQName, 1, 1, 3600, (ushort)v4.Length, "127.0.0.1", v4, new AddressRecordData(IPAddress.Loopback)));
            }
            if (spec.QType is 28 or 255)
            {
                byte[] v6 = IPAddress.IPv6Loopback.GetAddressBytes();
                answers.Add(new DnsResourceRecord(
                    normalizedQName, 28, 1, 3600, (ushort)v6.Length, "::1", v6, new AddressRecordData(IPAddress.IPv6Loopback)));
            }

            IReadOnlyList<DnsResourceRecord> auth = answers.Count == 0
                ? new[] { BuildSyntheticSoa("localhost", "localhost", "hostmaster.localhost", 3600) }
                : Array.Empty<DnsResourceRecord>();

            message = BuildSyntheticMessage(spec, answers, auth, rcode: 0);
            return true;
        }

        message = null;
        return false;
    }

    /// <summary>
    /// Iteratively follows <c>CNAME</c> and RFC 6672 <c>DNAME</c> alias chains up to <see cref="MaxCnameDepth"/>,
    /// handling inline hop-0 NXDOMAIN+CNAME referrals and filtering out-of-bailiwick answers.
    /// </summary>
    /// <param name="initialSpec">Initial question asked by the client.</param>
    /// <param name="nsDepth">Current recursion depth for glueless nameserver resolution.</param>
    /// <param name="useEdns">Whether to advertise EDNS0 upstream.</param>
    /// <param name="dnssecOk">Whether to set <c>DO=1</c> upstream.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP timeout.</param>
    /// <param name="activeNsResolutions">Cycle-guard set tracking active glueless NS hostname lookups.</param>
    /// <param name="metrics">Accumulator updated with cache hits, coalescing, and query counts.</param>
    /// <param name="cancellationToken">Budget/shutdown cancellation token.</param>
    /// <returns>Complete final <see cref="DnsMessage"/> combining accumulated alias chain and terminal data.</returns>
    private async Task<DnsMessage> ResolveWithChasingAsync(
        DnsQuerySpec initialSpec,
        int nsDepth,
        bool useEdns,
        bool dnssecOk,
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

        for (int cnameHop = 0; cnameHop <= MaxCnameDepth; cnameHop++)
        {
            if (!visitedTargets.Add(currentQName))
            {
                _logger.LogWarning("CNAME/DNAME alias loop detected at '{Target}' while resolving '{InitialQName}'.",
                    currentQName, initialSpec.DomainName);
                throw new InvalidDataException($"CNAME/DNAME loop detected at '{currentQName}'.");
            }

            SingleFlightResult step = await ResolveSingleStepCoalescedAsync(
                currentQName,
                qType,
                qClass,
                nsDepth,
                useEdns,
                dnssecOk,
                perExchangeTimeout,
                activeNsResolutions,
                metrics,
                cancellationToken);

            DnsMessage msg = step.Message;
            uint rcode = msg.EffectiveResponseCode;
            string answeringCut = step.AnsweringZoneCut ?? ".";

            // Check inline CNAME even on hop-0 NXDOMAIN before treating RCODE=3 as final, because out-of-bailiwick CNAME targets need chasing.
            if (rcode == 3)
            {
                DnsResourceRecord? inlineCname = qType is not (5 or 43 or 46 or 47 or 48)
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
                    if (dnssecOk)
                    {
                        accumulatedCnames.AddRange(msg.Answers.Where(r =>
                            DnsNameUtil.NormalizeFqdn(r.Name) == currentQName && IsMatchingRrsig(r, 5)));
                    }

                    if (TryCheckInlineTerminalNxDomain(msg, inlineNext, answeringCut, accumulatedCnames, visitedTargets, out string? nextHopTarget))
                    {
                        _logger.LogDebug("Confirmed in-bailiwick terminal NXDOMAIN at '{TerminalTarget}' after CNAME chain.", nextHopTarget);
                        return BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 3);
                    }

                    currentQName = nextHopTarget!;
                    _logger.LogDebug("Continuing CNAME chase after out-of-bailiwick NXDOMAIN to '{NextTarget}'.", currentQName);
                    continue;
                }

                if (accumulatedCnames.Count == 0)
                {
                    return FilterMessageToBailiwick(msg, answeringCut);
                }

                return BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 3);
            }

            // Check whether in-bailiwick direct target records satisfy the query directly.
            List<DnsResourceRecord> directMatches = msg.Answers
                .Where(r => DnsNameUtil.NormalizeFqdn(r.Name) == currentQName &&
                            DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                            (qType == 255 || r.Type == qType || (dnssecOk && IsMatchingRrsig(r, qType))))
                .ToList();

            if (directMatches.Any(r => qType == 255 || r.Type == qType))
            {
                if (accumulatedCnames.Count == 0)
                {
                    return FilterMessageToBailiwick(msg, answeringCut);
                }

                accumulatedCnames.AddRange(directMatches);
                return BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 0);
            }

            // Follow CNAME indirection when the requested type itself is not CNAME/DNSSEC-zone metadata.
            DnsResourceRecord? cnameRec = qType is not (5 or 43 or 46 or 47 or 48)
                ? msg.Answers.FirstOrDefault(r =>
                    r.Type == 5 &&
                    DnsNameUtil.NormalizeFqdn(r.Name) == currentQName &&
                    DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                    r.ParsedData is DomainTargetRecordData)
                : null;

            if (cnameRec is not null)
            {
                string nextTarget = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)cnameRec.ParsedData!).TargetDomain);
                _logger.LogDebug("Following CNAME hop #{Hop}: '{Source}' -> '{Target}'.", cnameHop + 1, currentQName, nextTarget);
                accumulatedCnames.Add(cnameRec);

                if (dnssecOk)
                {
                    accumulatedCnames.AddRange(msg.Answers.Where(r =>
                        DnsNameUtil.NormalizeFqdn(r.Name) == currentQName && IsMatchingRrsig(r, 5)));
                }

                if (TryResolveChainLocally(
                    msg.Answers,
                    answeringCut,
                    nextTarget,
                    qType,
                    dnssecOk,
                    accumulatedCnames,
                    visitedTargets,
                    out List<DnsResourceRecord>? finalMatches,
                    out string? remainingTarget))
                {
                    if (qType != 255 && finalMatches is not null &&
                        DnsNameUtil.IsSubdomainOrEqual(remainingTarget!, answeringCut))
                    {
                        _cache.StorePositive(remainingTarget!, qType, qClass, dnssecOk, isCnameAlias: false, finalMatches, msg.Authorities, CredibilityRank.Authoritative);
                    }
                    return BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 0);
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
                string synthesizedTarget = DnsNameUtil.SubstituteDname(currentQName, owner, target);

                _logger.LogDebug("Applying RFC 6672 DNAME '{Owner}' -> '{Target}': rewriting '{QName}' -> '{SynthesizedTarget}'.",
                    owner, target, currentQName, synthesizedTarget);

                accumulatedCnames.Add(dnameRec);
                if (dnssecOk)
                {
                    accumulatedCnames.AddRange(msg.Answers.Where(r =>
                        DnsNameUtil.NormalizeFqdn(r.Name) == owner && IsMatchingRrsig(r, 39)));
                }

                byte[] cnameRdata = DnsWireProtocol.EncodeDomainName(synthesizedTarget);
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
                return FilterMessageToBailiwick(msg, answeringCut);
            }

            return BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 0);
        }

        _logger.LogWarning("Exceeded maximum CNAME/DNAME hop depth ({MaxDepth}) resolving '{QName}'.", MaxCnameDepth, initialSpec.DomainName);
        throw new InvalidDataException($"Exceeded maximum CNAME/DNAME depth ({MaxCnameDepth}) resolving '{initialSpec.DomainName}'.");
    }

    /// <summary>
    /// Strips out-of-bailiwick records from direct upstream responses when resolving iteratively under a sub-root zone cut.
    /// </summary>
    /// <param name="msg">Raw accepted upstream response message.</param>
    /// <param name="answeringCut">Authoritative zone cut that answered the query (<c>"."</c> disables bailiwick stripping).</param>
    /// <returns>Original message if already clean/root, or copy with out-of-bailiwick Answers removed.</returns>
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

    /// <summary>
    /// Resolves a single (QName, QType, QClass, DO) step via cache first, bypassing SingleFlight for <c>ANY</c> or
    /// nested glueless NS resolution (<c>nsDepth &gt; 0</c>), and coalescing duplicate concurrent flights on SingleFlight.
    /// </summary>
    /// <param name="qname">Normalized target domain name.</param>
    /// <param name="qtype">16-bit RR type code.</param>
    /// <param name="qclass">16-bit DNS class code.</param>
    /// <param name="nsDepth">Recursion depth of glueless NS lookup.</param>
    /// <param name="useEdns">Whether EDNS0 is enabled.</param>
    /// <param name="dnssecOk">DNSSEC-OK bit.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP timeout.</param>
    /// <param name="activeNsResolutions">Cyclic NS lookup guard set.</param>
    /// <param name="metrics">Resolution metrics accumulator.</param>
    /// <param name="callerToken">Caller budget/cancellation token.</param>
    /// <returns>Step <see cref="SingleFlightResult"/> containing resolved message and answering zone cut.</returns>
    private async Task<SingleFlightResult> ResolveSingleStepCoalescedAsync(
        string qname,
        ushort qtype,
        ushort qclass,
        int nsDepth,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        ResolutionMetrics metrics,
        CancellationToken callerToken)
    {
        // Fast path: check exact cache and ancestor DNAME cache before launching network work.
        if (qtype != 255 && TryLookupCacheWithDname(qname, qtype, qclass, dnssecOk, out SingleFlightResult? cachedStep))
        {
            metrics.CacheHits++;
            _logger.LogDebug("Cache HIT for ({QName}, {QType}, {QClass}, DO={DO}) -> {Kind}.",
                qname, DnsTypes.FormatRecordType(qtype), DnsTypes.FormatClass(qclass), dnssecOk,
                cachedStep!.Message.EffectiveResponseCode == 3 ? "NXDOMAIN" :
                cachedStep.Message.Answers.Count > 0 ? "POSITIVE" : "NODATA");
            return cachedStep;
        }

#if DEBUG
        _logger.LogTrace("Cache MISS for ({QName}, {QType}, {QClass}, DO={DO}) at nsDepth={NsDepth}.",
            qname, DnsTypes.FormatRecordType(qtype), DnsTypes.FormatClass(qclass), dnssecOk, nsDepth);
#endif

        // Bypass SingleFlight for ANY queries or nested NS lookups to avoid self-deadlock on cyclic NS dependencies.
        if (qtype == 255 || nsDepth > 0)
        {
            _logger.LogDebug("Executing direct upstream lookup (bypassing SingleFlight) for ({QName}, {QType}, nsDepth={NsDepth}).",
                qname, DnsTypes.FormatRecordType(qtype), nsDepth);

            SingleFlightResult directResult = await ExecuteModeLookupAsync(
                qname, qtype, qclass, nsDepth, useEdns, dnssecOk, perExchangeTimeout, activeNsResolutions, callerToken);

            metrics.NetworkQueries += directResult.NetworkQueries;
            if (directResult.LastResponder is not null) metrics.LastResponder = directResult.LastResponder;
            return directResult;
        }

        // SingleFlight leader/follower deduplication across concurrent identical cache misses.
        var sfKey = new SingleFlightKey(qname, qtype, qclass, dnssecOk);
        object? currentReqId = DnsRequestContextAccessor.GetValue("RequestId");
        bool createdNew = false;

        SingleFlightEntry entry = _inFlightLookups.GetOrAdd(
            sfKey,
            key =>
            {
                createdNew = true;
                return new SingleFlightEntry(
                    currentReqId,
                    () => RunCoalescedLookupAndCleanupAsync(key, useEdns, perExchangeTimeout));
            });

        if (!createdNew)
        {
            metrics.AnyCoalesced = true;
            _logger.LogDebug("SingleFlight FOLLOWER coalesced onto active flight initiated by RequestId={LeaderRequestId} for ({QName}, {QType}, DO={DO}).",
                entry.InitiatorRequestId, qname, DnsTypes.FormatRecordType(qtype), dnssecOk);
        }
        else
        {
            _logger.LogDebug("SingleFlight LEADER initiated for ({QName}, {QType}, DO={DO}).",
                qname, DnsTypes.FormatRecordType(qtype), dnssecOk);
        }

        SingleFlightResult sharedResult = await entry.LazyTask.Value.WaitAsync(callerToken);

        if (entry.TryClaimLeaderMetrics())
        {
            metrics.NetworkQueries += sharedResult.NetworkQueries;
            if (sharedResult.LastResponder is not null) metrics.LastResponder = sharedResult.LastResponder;
        }

        return sharedResult;
    }

    /// <summary>
    /// Queries <see cref="_cache"/> for direct hits, negative hits, or cached ancestor RFC 6672 <c>DNAME</c> records.
    /// </summary>
    /// <param name="qname">Target normalized domain name.</param>
    /// <param name="qtype">16-bit RR type.</param>
    /// <param name="qclass">16-bit DNS class.</param>
    /// <param name="dnssecOk">DNSSEC-OK partition flag.</param>
    /// <param name="result">Receives synthetic cache-hit <see cref="SingleFlightResult"/> on match.</param>
    /// <returns><see langword="true"/> on cache hit; otherwise <see langword="false"/>.</returns>
    private bool TryLookupCacheWithDname(string qname, ushort qtype, ushort qclass, bool dnssecOk, out SingleFlightResult? result)
    {
        if (_cache.TryGetEntry(qname, qtype, qclass, dnssecOk, out CachedRecordResult? cached))
        {
            DnsMessage cachedMsg = cached!.Kind switch
            {
                CachedResultKind.Positive => BuildSyntheticMessage(new DnsQuerySpec(qname, qtype, qclass), cached.Records, cached.AuthorityRecords, 0),
                CachedResultKind.NxDomain => BuildSyntheticMessage(new DnsQuerySpec(qname, qtype, qclass), Array.Empty<DnsResourceRecord>(), cached.AuthorityRecords, 3),
                _ => BuildSyntheticMessage(new DnsQuerySpec(qname, qtype, qclass), Array.Empty<DnsResourceRecord>(), cached.AuthorityRecords, 0)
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
                    DnsMessage dnameMsg = BuildSyntheticMessage(
                        new DnsQuerySpec(qname, qtype, qclass),
                        dnameCached.Records,
                        dnameCached.AuthorityRecords,
                        0);
                    result = new SingleFlightResult(dnameMsg, NetworkQueries: 0, LastResponder: null, AnsweringZoneCut: ancestor);
                    return true;
                }

                ancestor = DnsNameUtil.GetParentDomain(ancestor);
            }
        }

        result = null;
        return false;
    }

    /// <summary>
    /// Executes the shared SingleFlight lookup under an isolated budget and removes the flight entry on completion.
    /// </summary>
    /// <param name="sfKey">SingleFlight deduplication key.</param>
    /// <param name="useEdns">Whether EDNS0 is enabled.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP timeout.</param>
    /// <returns>Resolved <see cref="SingleFlightResult"/> shared with leader and coalesced followers.</returns>
    private async Task<SingleFlightResult> RunCoalescedLookupAndCleanupAsync(
        SingleFlightKey sfKey,
        bool useEdns,
        TimeSpan perExchangeTimeout)
    {
        try
        {
            if (TryLookupCacheWithDname(sfKey.QName, sfKey.QType, sfKey.QClass, sfKey.DnssecOk, out SingleFlightResult? cachedStep))
            {
                return cachedStep!;
            }

            using var sharedBudgetCts = new CancellationTokenSource(_options.PerClientQueryBudget);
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
                sharedBudgetCts.Token);
        }
        finally
        {
            _inFlightLookups.TryRemove(sfKey, out _);
        }
    }

    /// <summary>
    /// Dispatches a resolution step to either <see cref="ExecutePredefinedUpstreamLookupAsync"/> or <see cref="ExecuteIterativeLookupAsync"/>
    /// according to <see cref="DnsServerOptions.ResolutionMode"/>.
    /// </summary>
    /// <param name="qname">Normalized target FQDN.</param>
    /// <param name="qtype">16-bit RR type.</param>
    /// <param name="qclass">16-bit DNS class.</param>
    /// <param name="nsDepth">Glueless NS resolution recursion depth.</param>
    /// <param name="useEdns">Whether to advertise EDNS0.</param>
    /// <param name="dnssecOk">DNSSEC-OK bit.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP timeout.</param>
    /// <param name="activeNsResolutions">Cyclic NS lookup guard set.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Step resolution result.</returns>
    private Task<SingleFlightResult> ExecuteModeLookupAsync(
        string qname,
        ushort qtype,
        ushort qclass,
        int nsDepth,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        CancellationToken cancellationToken)
    {
        return _options.ResolutionMode switch
        {
            DnsResolutionMode.PredefinedUpstream => ExecutePredefinedUpstreamLookupAsync(
                qname, qtype, qclass, useEdns, dnssecOk, perExchangeTimeout, cancellationToken),

            DnsResolutionMode.RecursiveFromRoots => ExecuteIterativeLookupAsync(
                qname, qtype, qclass, nsDepth, useEdns, dnssecOk, perExchangeTimeout, activeNsResolutions, cancellationToken),

            _ => throw new InvalidOperationException($"Unsupported resolution mode '{_options.ResolutionMode}'.")
        };
    }

    /// <summary>
    /// Resolves a lookup step by forwarding over TCP-only (<c>RD=1</c>) to configured <see cref="DnsServerOptions.PredefinedUpstreamServers"/>
    /// ranked by backoff status and EWMA RTT, caching positive/negative outcomes.
    /// </summary>
    /// <param name="qname">Normalized target FQDN.</param>
    /// <param name="qtype">16-bit RR type.</param>
    /// <param name="qclass">16-bit DNS class.</param>
    /// <param name="useEdns">Whether to include EDNS0.</param>
    /// <param name="dnssecOk">Whether to set <c>DO=1</c>.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP timeout.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Step result from the winning predefined upstream.</returns>
    private async Task<SingleFlightResult> ExecutePredefinedUpstreamLookupAsync(
        string qname,
        ushort qtype,
        ushort qclass,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        CancellationToken cancellationToken)
    {
        if (_predefinedUpstreamEndPoints.Count == 0)
        {
            throw new InvalidOperationException("No valid PredefinedUpstreamServers are configured.");
        }

        // Order predefined upstream endpoints by health (not backed off first) and jittered EWMA RTT.
        long now = Environment.TickCount64;
        List<IPEndPoint> orderedUpstreams = _predefinedUpstreamEndPoints
            .OrderBy(ep => IsBackedOff(ep, now) ? 1 : 0)
            .ThenBy(ep => GetEstimatedRttScore(ep))
            .ToList();

        var wireSpec = new DnsQuerySpec(qname, qtype, qclass);

        (DnsMessage? acceptedResponse, IPEndPoint? respondingServer, int networkQueries, Exception? lastErr) =
            await QueryCandidatesWithHedgingAsync(
                orderedUpstreams,
                zoneCutLabel: "<predefined>",
                wireSpec,
                recursionDesired: true,
                useEdns,
                dnssecOk,
                perExchangeTimeout,
                validateResponse: (qr, ep, isLast) =>
                {
                    if (qr.Message.Header.Truncated)
                    {
                        return (false, new IOException($"Upstream {ep} returned TC=1 over TCP."));
                    }

                    uint rcode = qr.Message.EffectiveResponseCode;
                    if (rcode is 1 or 2 or 4 or 5)
                    {
                        return (false, new IOException($"Upstream {ep} returned {DnsTypes.FormatRCode(rcode)}."));
                    }

                    if (!qr.Message.Header.RecursionAvailable &&
                        qr.Message.Answers.Count == 0 &&
                        !qr.Message.Authorities.Any(a => a.Type == 6) &&
                        !isLast)
                    {
                        return (false, new IOException($"Predefined upstream {ep} returned RA=0 without recursive answer/SOA."));
                    }

                    return (true, null);
                },
                cancellationToken);

        if (acceptedResponse is null || respondingServer is null)
        {
            _logger.LogError(lastErr, "All {Count} predefined upstream DNS servers failed resolving '{QName}'.",
                orderedUpstreams.Count, qname);
            throw lastErr ?? new IOException($"All predefined upstream DNS servers failed resolving '{qname}'.");
        }

        uint finalRcode = acceptedResponse.EffectiveResponseCode;
        _logger.LogDebug("Predefined upstream {Server} answered '{QName}' {QType}: RCode={RCode}, AN={An}, NS={Ns}, AR={Ar}",
            respondingServer, qname, DnsTypes.FormatRecordType(qtype), DnsTypes.FormatRCode(finalRcode),
            acceptedResponse.Answers.Count, acceptedResponse.Authorities.Count, acceptedResponse.Additionals.Count);

        // Store negative NXDOMAIN, direct answers, reachable alias chains, or NODATA cleanly.
        if (finalRcode == 3)
        {
            if (acceptedResponse.Answers.Count == 0)
            {
                CacheValidNegativeSoa(qname, qtype, qclass, dnssecOk, isNxDomain: true, ".", acceptedResponse.Authorities);
            }
            else
            {
                CacheReachableChainCnamesAndDnames(acceptedResponse, qname, qclass, dnssecOk);
            }
            return new SingleFlightResult(acceptedResponse, networkQueries, respondingServer, ".");
        }

        if (acceptedResponse.Answers.Count > 0)
        {
            if (qtype != 255)
            {
                List<DnsResourceRecord> direct = acceptedResponse.Answers
                    .Where(r => DnsNameUtil.NormalizeFqdn(r.Name) == qname &&
                                (r.Type == qtype || (dnssecOk && IsMatchingRrsig(r, qtype))))
                    .ToList();

                if (direct.Any(r => r.Type == qtype))
                {
                    _cache.StorePositive(qname, qtype, qclass, dnssecOk, isCnameAlias: false, direct, acceptedResponse.Authorities, CredibilityRank.Authoritative);
                }
                else
                {
                    CacheReachableChainCnamesAndDnames(acceptedResponse, qname, qclass, dnssecOk);
                }
            }

            return new SingleFlightResult(acceptedResponse, networkQueries, respondingServer, ".");
        }

        CacheValidNegativeSoa(qname, qtype, qclass, dnssecOk, isNxDomain: false, ".", acceptedResponse.Authorities);
        return new SingleFlightResult(acceptedResponse, networkQueries, respondingServer, ".");
    }

    /// <summary>
    /// Walks only the contiguous CNAME/DNAME chain starting at <paramref name="startQName"/> inside a forwarding response
    /// and caches those reachable aliases safely.
    /// </summary>
    /// <param name="msg">Upstream response message.</param>
    /// <param name="startQName">Normalized starting QNAME for the lookup step.</param>
    /// <param name="qclass">DNS class.</param>
    /// <param name="dnssecOk">Whether RRSIGs are bundled.</param>
    private void CacheReachableChainCnamesAndDnames(DnsMessage msg, string startQName, ushort qclass, bool dnssecOk)
    {
        string cursor = startQName;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < MaxCnameDepth && seen.Add(cursor); i++)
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
                _cache.StorePositive(cursor, 5, qclass, dnssecOk, isCnameAlias: true, toStore, Array.Empty<DnsResourceRecord>(), CredibilityRank.Authoritative);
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
                _cache.StorePositive(owner, 39, qclass, dnssecOk, isCnameAlias: false, toStore, Array.Empty<DnsResourceRecord>(), CredibilityRank.Authoritative);
                cursor = DnsNameUtil.SubstituteDname(cursor, owner, DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)dname.ParsedData!).TargetDomain));
                continue;
            }

            break;
        }
    }

    /// <summary>
    /// Performs full iterative resolution (<c>RD=0</c>) over TCP-only from the closest cached delegation
    /// (parent cut for <c>DS</c> Type 43) or IANA Root Hints, following NS referrals and resolving glueless NS targets on demand.
    /// </summary>
    /// <param name="qname">Normalized target FQDN.</param>
    /// <param name="qtype">16-bit RR type code.</param>
    /// <param name="qclass">16-bit DNS class code.</param>
    /// <param name="nsDepth">Current recursion nesting depth for glueless NS resolution.</param>
    /// <param name="useEdns">Whether to advertise EDNS0.</param>
    /// <param name="dnssecOk">Whether to set <c>DO=1</c>.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP timeout.</param>
    /// <param name="activeNsResolutions">Cyclic NS lookup guard set.</param>
    /// <param name="cancellationToken">Budget/shutdown cancellation token.</param>
    /// <returns>Step result pairing the accepted upstream message with its answering zone cut.</returns>
    private async Task<SingleFlightResult> ExecuteIterativeLookupAsync(
        string qname,
        ushort qtype,
        ushort qclass,
        int nsDepth,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        CancellationToken cancellationToken)
    {
        int totalNetworkQueries = 0;

        // Prewarm shared ancestor NS delegations conservatively (up to 3 top ancestors) per RFC 9156.
        if (qname != "." && nsDepth == 0)
        {
            totalNetworkQueries += await PrewarmSharedAncestorDelegationsAsync(
                qname,
                nsDepth,
                useEdns,
                perExchangeTimeout,
                activeNsResolutions,
                cancellationToken);
        }

        // RFC 4035 §3.1.4.1: DS records reside in the parent zone, so start from parent cut when qtype == 43.
        (string zoneCut, List<NsTarget> zoneServers) = FindClosestDelegation(qname, qtype);
        _logger.LogDebug("Starting iterative resolution for '{QName}' {QType} from closest zone cut '{ZoneCut}' ({NsCount} servers, nsDepth={NsDepth}).",
            qname, DnsTypes.FormatRecordType(qtype), zoneCut, zoneServers.Count, nsDepth);

        for (int hop = 0; hop < MaxDelegationHops; hop++)
        {
            cancellationToken.ThrowIfCancellationRequested();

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
                _logger.LogError("No usable/reachable nameserver IPs for zone '{ZoneCut}' while resolving '{QName}'.", zoneCut, qname);
                throw new IOException($"No reachable nameserver IPs for zone '{zoneCut}' while resolving '{qname}'.");
            }

            var wireSpec = new DnsQuerySpec(qname, qtype, qclass);

            (DnsMessage? acceptedResponse, IPEndPoint? respondingServer, int hopQueries, Exception? lastErr) =
                await QueryZoneCandidatesAsync(
                    candidateEndPoints,
                    zoneCut,
                    wireSpec,
                    useEdns,
                    dnssecOk,
                    perExchangeTimeout,
                    cancellationToken);

            totalNetworkQueries += hopQueries;

            // Fall back to resolving previously skipped glueless NS hostnames if all initial IPs failed.
            if (acceptedResponse is null && hasUncachedNsNames && nsDepth < MaxNsResolutionDepth)
            {
                _logger.LogWarning("All {Count} initial endpoints failed for zone '{ZoneCut}'; resolving remaining glueless NS hostnames...",
                    candidateEndPoints.Count, zoneCut);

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
                    (acceptedResponse, respondingServer, int fallbackQueries, Exception? fallbackErr) =
                        await QueryZoneCandidatesAsync(
                            untriedEndPoints,
                            zoneCut,
                            wireSpec,
                            useEdns,
                            dnssecOk,
                            perExchangeTimeout,
                            cancellationToken);

                    totalNetworkQueries += fallbackQueries;
                    lastErr = fallbackErr ?? lastErr;
                }
            }

            if (acceptedResponse is null || respondingServer is null)
            {
                _logger.LogError(lastErr, "All candidate nameservers for zone '{ZoneCut}' failed resolving '{QName}'.",
                    zoneCut, qname);
                throw lastErr ?? new IOException($"All nameservers for zone '{zoneCut}' failed resolving '{qname}'.");
            }

            uint finalRcode = acceptedResponse.EffectiveResponseCode;

            _logger.LogDebug(
                "Accepted response from {Server} (Zone='{ZoneCut}'): RCode={RCode}, AA={AA}, AN={An}, NS={Ns}, AR={Ar}",
                respondingServer, zoneCut, DnsTypes.FormatRCode(finalRcode),
                acceptedResponse.Header.AuthoritativeAnswer,
                acceptedResponse.Answers.Count,
                acceptedResponse.Authorities.Count,
                acceptedResponse.Additionals.Count);

            if (finalRcode == 3)
            {
                if (acceptedResponse.Answers.Count == 0)
                {
                    CacheValidNegativeSoa(qname, qtype, qclass, dnssecOk, isNxDomain: true, zoneCut, acceptedResponse.Authorities);
                }
                else
                {
                    CacheInBailiwickCnameAndDname(acceptedResponse, zoneCut, qclass, dnssecOk);
                }
                return new SingleFlightResult(acceptedResponse, totalNetworkQueries, respondingServer, zoneCut);
            }

            if (acceptedResponse.Answers.Count > 0)
            {
                if (qtype != 255)
                {
                    List<DnsResourceRecord> direct = acceptedResponse.Answers
                        .Where(r => DnsNameUtil.NormalizeFqdn(r.Name) == qname &&
                                    DnsNameUtil.IsSubdomainOrEqual(r.Name, zoneCut) &&
                                    (r.Type == qtype || (dnssecOk && IsMatchingRrsig(r, qtype))))
                        .ToList();

                    if (direct.Any(r => r.Type == qtype))
                    {
                        _cache.StorePositive(qname, qtype, qclass, dnssecOk, isCnameAlias: false, direct, acceptedResponse.Authorities, CredibilityRank.Authoritative);
                    }
                    else
                    {
                        CacheInBailiwickCnameAndDname(acceptedResponse, zoneCut, qclass, dnssecOk);
                    }
                }

                return new SingleFlightResult(acceptedResponse, totalNetworkQueries, respondingServer, zoneCut);
            }

            bool hasAuthoritativeSoa = acceptedResponse.Header.AuthoritativeAnswer &&
                                       acceptedResponse.Authorities.Any(a => a.Type == 6);

            // Follow deeper zone delegation referrals unless the server returned an authoritative SOA or DS parent rule applies.
            if (!hasAuthoritativeSoa &&
                TryExtractReferral(acceptedResponse, zoneCut, qname, qtype, out string? nextZoneCut, out List<NsTarget>? nextServers))
            {
                _logger.LogDebug("Referral followed: '{OldCut}' -> '{NewCut}' ({NsCount} servers).",
                    zoneCut, nextZoneCut, nextServers!.Count);

                _cache.StoreDelegation(nextZoneCut!, nextServers);
                zoneCut = nextZoneCut!;
                zoneServers = nextServers;
                continue;
            }

            CacheValidNegativeSoa(qname, qtype, qclass, dnssecOk, isNxDomain: false, zoneCut, acceptedResponse.Authorities);
            return new SingleFlightResult(acceptedResponse, totalNetworkQueries, respondingServer, zoneCut);
        }

        _logger.LogError("Exceeded maximum delegation hops ({MaxHops}) resolving '{QName}'.", MaxDelegationHops, qname);
        throw new InvalidDataException($"Exceeded maximum delegation hops ({MaxDelegationHops}) resolving '{qname}'.");
    }

    /// <summary>
    /// Queries a zone cut's sorted candidate nameservers using staggered hedging and validates authoritative/referral quality.
    /// </summary>
    /// <param name="candidateEndPoints">Sorted upstream endpoints for <paramref name="zoneCut"/>.</param>
    /// <param name="zoneCut">Zone cut domain name.</param>
    /// <param name="wireSpec">Query question specification.</param>
    /// <param name="useEdns">Whether to enable EDNS0.</param>
    /// <param name="dnssecOk">Whether to set <c>DO=1</c>.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP timeout.</param>
    /// <param name="cancellationToken">Budget/shutdown cancellation token.</param>
    /// <returns>Accepted message, responding server endpoint, total queries transmitted, and last error if failed.</returns>
    private Task<(DnsMessage? Accepted, IPEndPoint? Responder, int QueriesSent, Exception? LastError)> QueryZoneCandidatesAsync(
        IReadOnlyList<IPEndPoint> candidateEndPoints,
        string zoneCut,
        DnsQuerySpec wireSpec,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        CancellationToken cancellationToken)
    {
        return QueryCandidatesWithHedgingAsync(
            candidateEndPoints,
            zoneCut,
            wireSpec,
            recursionDesired: false,
            useEdns,
            dnssecOk,
            perExchangeTimeout,
            validateResponse: (qr, ep, isLast) =>
            {
                if (qr.Message.Header.Truncated)
                {
                    return (false, new IOException($"Nameserver {ep} returned truncated TCP response."));
                }

                uint rcode = qr.Message.EffectiveResponseCode;
                if (rcode is 1 or 2 or 4 or 5)
                {
                    return (false, new IOException($"Nameserver {ep} returned {DnsTypes.FormatRCode(rcode)}."));
                }

                bool hasReferral = TryExtractReferral(qr.Message, zoneCut, wireSpec.DomainName, wireSpec.QType, out _, out _);
                bool hasSoa = qr.Message.Authorities.Any(a => a.Type == 6);

                if (rcode == 3 && !qr.Message.Header.AuthoritativeAnswer && !hasSoa)
                {
                    return (false, new IOException($"Non-authoritative NXDOMAIN without SOA from {ep}."));
                }

                if (rcode == 0 &&
                    !qr.Message.Header.AuthoritativeAnswer &&
                    qr.Message.Answers.Count == 0 &&
                    !hasReferral)
                {
                    if (hasSoa && isLast)
                    {
                        _logger.LogWarning("Accepting last-resort non-AA SOA response from {UpstreamEndPoint} for '{QName}'.", ep, wireSpec.DomainName);
                        return (true, null);
                    }

                    return (false, new IOException($"Lame response from {ep} for zone '{zoneCut}'."));
                }

                return (true, null);
            },
            cancellationToken);
    }

    /// <summary>
    /// Iterates through candidate upstream endpoints using optional staggered speculative hedging, guaranteeing
    /// safe <see cref="CancellationTokenSource"/> lifetime management so canceled runner-up attempts never hit disposed CTS instances.
    /// </summary>
    /// <param name="candidates">Ordered list of upstream IP endpoints.</param>
    /// <param name="zoneCutLabel">Diagnostic zone cut label for logging.</param>
    /// <param name="wireSpec">DNS question to transmit.</param>
    /// <param name="recursionDesired"><c>RD</c> header flag.</param>
    /// <param name="useEdns">Whether to advertise EDNS0.</param>
    /// <param name="dnssecOk">Whether to set <c>DO=1</c>.</param>
    /// <param name="perExchangeTimeout">Per-exchange timeout.</param>
    /// <param name="validateResponse">Domain-specific response acceptability predicate.</param>
    /// <param name="cancellationToken">Budget/shutdown cancellation token.</param>
    /// <returns>Accepted <see cref="DnsMessage"/>, responder endpoint, queries transmitted, and last observed exception.</returns>
    private async Task<(DnsMessage? Accepted, IPEndPoint? Responder, int QueriesSent, Exception? LastError)> QueryCandidatesWithHedgingAsync(
        IReadOnlyList<IPEndPoint> candidates,
        string zoneCutLabel,
        DnsQuerySpec wireSpec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        Func<DnsQueryResult, IPEndPoint, bool, (bool Valid, Exception? Error)> validateResponse,
        CancellationToken cancellationToken)
    {
        int queriesSent = 0;
        Exception? lastErr = null;
        int idx = 0;

        while (idx < candidates.Count)
        {
            cancellationToken.ThrowIfCancellationRequested();

            IPEndPoint primaryEp = candidates[idx];
            bool primaryIsLast = idx == candidates.Count - 1;

            if (!_options.EnableUpstreamHedging || primaryIsLast)
            {
                EndpointAttemptResult single = await QueryOneEndpointAsync(
                    primaryEp, zoneCutLabel, wireSpec, recursionDesired, useEdns, dnssecOk,
                    perExchangeTimeout, primaryIsLast, validateResponse, () => Interlocked.Increment(ref queriesSent), cancellationToken);

                if (single.Accepted is not null)
                {
                    return (single.Accepted, single.Responder, queriesSent, null);
                }

                lastErr = single.Error ?? lastErr;
                idx++;
                continue;
            }

            // Launch primary attempt first and arm staggered hedging timer to secondary endpoint.
            IPEndPoint hedgeEp = candidates[idx + 1];
            bool hedgeIsLast = (idx + 1) == candidates.Count - 1;

            var primaryCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            var hedgeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

            Task<EndpointAttemptResult> primaryTask = QueryOneEndpointAsync(
                primaryEp, zoneCutLabel, wireSpec, recursionDesired, useEdns, dnssecOk,
                perExchangeTimeout, primaryIsLast, validateResponse, () => Interlocked.Increment(ref queriesSent), primaryCts.Token);

            Task delayTask = Task.Delay(_options.UpstreamHedgingDelay, cancellationToken);
            Task firstFinished = await Task.WhenAny(primaryTask, delayTask);

            if (firstFinished == primaryTask)
            {
                // Primary finished before delay elapsed; await completion before disposing both CTS instances cleanly.
                hedgeCts.Dispose();
                EndpointAttemptResult primaryRes;
                try
                {
                    primaryRes = await primaryTask;
                }
                finally
                {
                    primaryCts.Dispose();
                }

                if (primaryRes.Accepted is not null)
                {
                    return (primaryRes.Accepted, primaryRes.Responder, queriesSent, null);
                }

                lastErr = primaryRes.Error ?? lastErr;
                idx++;
                continue;
            }

            // If delayTask woke due to caller cancellation, cancel/observe primaryTask safely without launching hedgeTask.
            if (cancellationToken.IsCancellationRequested)
            {
                hedgeCts.Dispose();
                ObserveAndDisposeCts(primaryTask, primaryCts);
                cancellationToken.ThrowIfCancellationRequested();
            }

            _logger.LogDebug("Upstream {PrimaryEp} exceeded {HedgeDelayMs}ms for '{QName}' (Zone='{ZoneCut}'); hedging to {HedgeEp}.",
                primaryEp, (int)_options.UpstreamHedgingDelay.TotalMilliseconds, wireSpec.DomainName, zoneCutLabel, hedgeEp);

            Task<EndpointAttemptResult> hedgeTask = QueryOneEndpointAsync(
                hedgeEp, zoneCutLabel, wireSpec, recursionDesired, useEdns, dnssecOk,
                perExchangeTimeout, hedgeIsLast, validateResponse, () => Interlocked.Increment(ref queriesSent), hedgeCts.Token);

            Task<EndpointAttemptResult> winnerTask = await Task.WhenAny(primaryTask, hedgeTask);
            Task<EndpointAttemptResult> runnerUpTask = winnerTask == primaryTask ? hedgeTask : primaryTask;
            CancellationTokenSource winnerCts = winnerTask == primaryTask ? primaryCts : hedgeCts;
            CancellationTokenSource runnerUpCts = winnerTask == primaryTask ? hedgeCts : primaryCts;

            EndpointAttemptResult winnerRes;
            try
            {
                winnerRes = await winnerTask;
            }
            catch
            {
                winnerCts.Dispose();
                ObserveAndDisposeCts(runnerUpTask, runnerUpCts);
                throw;
            }
            winnerCts.Dispose();

            if (winnerRes.Accepted is not null)
            {
                // Winner succeeded: cancel runner-up and defer CTS disposal until runnerUpTask settles completely.
                runnerUpCts.Cancel();
                ObserveAndDisposeCts(runnerUpTask, runnerUpCts);
                return (winnerRes.Accepted, winnerRes.Responder, queriesSent, null);
            }

            lastErr = winnerRes.Error ?? lastErr;

            // Winner failed; await the runner-up attempt and dispose its CTS once finished.
            EndpointAttemptResult runnerUpRes;
            try
            {
                runnerUpRes = await runnerUpTask;
            }
            finally
            {
                runnerUpCts.Dispose();
            }

            if (runnerUpRes.Accepted is not null)
            {
                return (runnerUpRes.Accepted, runnerUpRes.Responder, queriesSent, null);
            }

            lastErr = runnerUpRes.Error ?? lastErr;
            idx += 2;
        }

        return (null, null, queriesSent, lastErr);
    }

    /// <summary>
    /// Queries a single upstream <see cref="IPEndPoint"/> via <see cref="IDnsTcpConnectionPool"/>,
    /// validates the parsed response, updates EWMA RTT on success, and marks unreachable backoff on transport errors.
    /// </summary>
    /// <param name="ep">Target upstream endpoint.</param>
    /// <param name="zoneCutLabel">Zone cut string for structured logging.</param>
    /// <param name="wireSpec">DNS question specification.</param>
    /// <param name="recursionDesired"><c>RD</c> header flag.</param>
    /// <param name="useEdns">Whether EDNS0 is requested.</param>
    /// <param name="dnssecOk">Whether <c>DO=1</c> is requested.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP timeout.</param>
    /// <param name="isLastCandidate">Indicates whether this is the final fallback endpoint in the candidate list.</param>
    /// <param name="validateResponse">Validator callback evaluating semantic response acceptability.</param>
    /// <param name="onSent">Callback incrementing sent-query counter once dispatch begins.</param>
    /// <param name="cancellationToken">Attempt-scoped cancellation token.</param>
    /// <returns>Structured <see cref="EndpointAttemptResult"/>.</returns>
    private async Task<EndpointAttemptResult> QueryOneEndpointAsync(
        IPEndPoint ep,
        string zoneCutLabel,
        DnsQuerySpec wireSpec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        bool isLastCandidate,
        Func<DnsQueryResult, IPEndPoint, bool, (bool Valid, Exception? Error)> validateResponse,
        Action onSent,
        CancellationToken cancellationToken)
    {
        // Guard against already-canceled tokens before attributing network query metrics.
        if (cancellationToken.IsCancellationRequested)
        {
            return new EndpointAttemptResult(null, ep, new OperationCanceledException("Query canceled before dispatch."));
        }

        long startTicks = Environment.TickCount64;
        try
        {
            _logger.LogDebug("Querying {UpstreamEndPoint} (Zone='{ZoneCut}') for '{QName}' {QType} (RD={RD}, EDNS={Edns}, DO={DO}).",
                ep, zoneCutLabel, wireSpec.DomainName, DnsTypes.FormatRecordType(wireSpec.QType), recursionDesired, useEdns, dnssecOk);

            onSent();

            DnsQueryResult queryResult = await _pool.QueryEndPointAsync(
                ep,
                wireSpec,
                recursionDesired,
                useEdns,
                dnssecOk,
                perExchangeTimeout,
                cancellationToken);

            (bool valid, Exception? validationErr) = validateResponse(queryResult, ep, isLastCandidate);
            if (!valid)
            {
                _logger.LogWarning("Nameserver {UpstreamEndPoint} (Zone='{ZoneCut}') response rejected for '{QName}': {Reason}",
                    ep, zoneCutLabel, wireSpec.DomainName, validationErr?.Message ?? "invalid");
                return new EndpointAttemptResult(null, ep, validationErr);
            }

            double rttMs = Math.Max(1.0, Environment.TickCount64 - startTicks);
            RecordEndpointSuccessRtt(ep, rttMs);
            return new EndpointAttemptResult(queryResult.Message, ep, null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return new EndpointAttemptResult(null, ep, new OperationCanceledException("Query canceled or superseded by hedge."));
        }
        catch (Exception ex) when (ex is TimeoutException or SocketException or IOException or InvalidDataException)
        {
            MarkEndpointUnreachable(ep, ex);
            return new EndpointAttemptResult(null, ep, ex);
        }
    }

    /// <summary>
    /// Attaches a continuation observing any fault exception on a canceled background hedge attempt
    /// and disposing its linked <see cref="CancellationTokenSource"/> safely only after completion.
    /// </summary>
    /// <param name="task">Detached background attempt task.</param>
    /// <param name="cts">Linked <see cref="CancellationTokenSource"/> dedicated to <paramref name="task"/>.</param>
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

    /// <summary>
    /// Updates the exponentially weighted moving average (EWMA) smoothed RTT estimate for <paramref name="ep"/>.
    /// </summary>
    /// <param name="ep">Upstream server endpoint.</param>
    /// <param name="rttMs">Observed exchange round-trip latency in milliseconds.</param>
    private void RecordEndpointSuccessRtt(IPEndPoint ep, double rttMs)
    {
        _endpointRttMs.AddOrUpdate(
            ep,
            rttMs,
            (_, existing) => (existing * 0.7) + (rttMs * 0.3));
    }

    /// <summary>
    /// Computes candidate sort score combining smoothed EWMA RTT (default 75ms) plus small cryptographic jitter.
    /// </summary>
    /// <param name="ep">Candidate upstream endpoint.</param>
    /// <returns>Composite latency score in milliseconds.</returns>
    private double GetEstimatedRttScore(IPEndPoint ep)
    {
        double baseRtt = _endpointRttMs.TryGetValue(ep, out double rtt) ? rtt : 75.0;
        return baseRtt + RandomNumberGenerator.GetInt32(0, 20);
    }

    /// <summary>
    /// Stores only in-bailiwick <c>CNAME</c> and <c>DNAME</c> records found in an iterative Answer section.
    /// </summary>
    /// <param name="msg">Upstream response message.</param>
    /// <param name="zoneCut">Authoritative zone cut bounding bailiwick.</param>
    /// <param name="qclass">DNS class.</param>
    /// <param name="dnssecOk">Whether accompanying RRSIG records are included.</param>
    private void CacheInBailiwickCnameAndDname(DnsMessage msg, string zoneCut, ushort qclass, bool dnssecOk)
    {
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
            _cache.StorePositive(owner, 5, qclass, dnssecOk, isCnameAlias: true, toStore, Array.Empty<DnsResourceRecord>(), CredibilityRank.Authoritative);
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
            _cache.StorePositive(owner, 39, qclass, dnssecOk, isCnameAlias: false, toStore, Array.Empty<DnsResourceRecord>(), CredibilityRank.Authoritative);
        }
    }

    /// <summary>
    /// Validates SOA owner bailiwick before storing an RFC 2308 NXDOMAIN or NODATA negative cache entry.
    /// </summary>
    /// <param name="qname">Queried domain name.</param>
    /// <param name="qtype">Queried RR type.</param>
    /// <param name="qclass">Queried class.</param>
    /// <param name="dnssecOk">DNSSEC-OK partition flag.</param>
    /// <param name="isNxDomain"><see langword="true"/> for NXDOMAIN; <see langword="false"/> for NODATA.</param>
    /// <param name="answeringZoneCut">Answering zone cut.</param>
    /// <param name="authorities">Authority section records.</param>
    private void CacheValidNegativeSoa(
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        bool isNxDomain,
        string answeringZoneCut,
        IReadOnlyList<DnsResourceRecord> authorities)
    {
        DnsResourceRecord? validSoa = authorities.FirstOrDefault(a =>
            a.Type == 6 &&
            a.ParsedData is SoaRecordData &&
            DnsNameUtil.IsSubdomainOrEqual(qname, a.Name) &&
            DnsNameUtil.IsSubdomainOrEqual(a.Name, answeringZoneCut));

        if (validSoa is null)
        {
            if (authorities.Any(a => a.Type == 6))
            {
                _logger.LogWarning("Rejected out-of-bailiwick SOA in negative response for '{QName}' from zone '{ZoneCut}'.",
                    qname, answeringZoneCut);
            }
            return;
        }

        IReadOnlyList<DnsResourceRecord> toStoreAuth = dnssecOk ? authorities : new[] { validSoa };
        _cache.StoreNegative(qname, qtype, qclass, dnssecOk, isNxDomain, toStoreAuth);
    }

    /// <summary>
    /// Performs conservative RFC 9156 QNAME-minimized prewarming of up to 3 top ancestor zone delegations
    /// coalesced via SingleFlight, reducing cold-cache leakage to root/TLD servers.
    /// </summary>
    /// <param name="qname">Target normalized domain name.</param>
    /// <param name="nsDepth">Recursion depth.</param>
    /// <param name="useEdns">Whether EDNS0 is enabled.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP timeout.</param>
    /// <param name="activeNsResolutions">Cycle guard set.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Count of upstream TCP queries transmitted during ancestor prewarm.</returns>
    private async Task<int> PrewarmSharedAncestorDelegationsAsync(
        string qname,
        int nsDepth,
        bool useEdns,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        CancellationToken cancellationToken)
    {
        int totalPrewarmQueries = 0;
        var ancestors = new List<string>();
        string? cursor = DnsNameUtil.GetParentDomain(qname);
        while (cursor is not null && cursor != ".")
        {
            ancestors.Add(cursor);
            cursor = DnsNameUtil.GetParentDomain(cursor);
        }

        ancestors.Reverse();
        int maxSteps = Math.Min(ancestors.Count, 3);
        object? currentReqId = DnsRequestContextAccessor.GetValue("RequestId");

        for (int i = 0; i < maxSteps; i++)
        {
            string ancestor = ancestors[i];
            if (_cache.TryGetDelegation(ancestor, out _))
            {
                continue;
            }

            if (_cache.TryGetEntry(ancestor, 2, 1, dnssecOk: false, out CachedRecordResult? neg) &&
                neg!.Kind != CachedResultKind.Positive)
            {
                break;
            }

            string guardKey = $"__ns:{ancestor}";
            if (!activeNsResolutions.Add(guardKey))
            {
                continue;
            }

            try
            {
                var sfKey = new SingleFlightKey(ancestor, QType: 2, QClass: 1, DnssecOk: false);
                SingleFlightEntry entry = _inFlightLookups.GetOrAdd(
                    sfKey,
                    key => new SingleFlightEntry(
                        currentReqId,
                        () => RunPrewarmDelegationStepAsync(key, nsDepth, useEdns, perExchangeTimeout)));

                SingleFlightResult res = await entry.LazyTask.Value.WaitAsync(cancellationToken);
                if (entry.TryClaimLeaderMetrics())
                {
                    totalPrewarmQueries += res.NetworkQueries;
                }

                if (res.Message.EffectiveResponseCode == 3)
                {
                    _logger.LogDebug("RFC 9156 prewarm stopped at '{Ancestor}' due to NXDOMAIN.", ancestor);
                    break;
                }

                if (res.Message.EffectiveResponseCode == 0 &&
                    res.Message.Header.AuthoritativeAnswer &&
                    res.Message.Answers.Count == 0 &&
                    res.Message.Authorities.Any(a => a.Type == 6))
                {
                    _logger.LogDebug("RFC 9156 prewarm reached authoritative zone boundary at '{Ancestor}' (NODATA).", ancestor);
                    break;
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Non-fatal ancestor prewarm failure for '{Ancestor}'; continuing full QNAME resolution.", ancestor);
                break;
            }
            finally
            {
                activeNsResolutions.Remove(guardKey);
            }
        }

        return totalPrewarmQueries;
    }

    /// <summary>
    /// Resolves a single ancestor <c>NS</c> delegation cut iteratively and caches any discovered NS set and glue.
    /// </summary>
    /// <param name="sfKey">Prewarm SingleFlight key for the ancestor <c>NS</c> lookup.</param>
    /// <param name="nsDepth">Current recursion depth.</param>
    /// <param name="useEdns">Whether EDNS0 is enabled.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP timeout.</param>
    /// <returns>SingleFlight step result describing discovered delegation or authoritative boundary.</returns>
    private async Task<SingleFlightResult> RunPrewarmDelegationStepAsync(
        SingleFlightKey sfKey,
        int nsDepth,
        bool useEdns,
        TimeSpan perExchangeTimeout)
    {
        int prewarmQueries = 0;
        try
        {
            if (_cache.TryGetDelegation(sfKey.QName, out _))
            {
                return new SingleFlightResult(
                    BuildSyntheticMessage(new DnsQuerySpec(sfKey.QName, 2, 1), Array.Empty<DnsResourceRecord>(), Array.Empty<DnsResourceRecord>(), 0),
                    0, null, sfKey.QName);
            }

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            (string zoneCut, List<NsTarget> zoneServers) = FindClosestDelegation(sfKey.QName);
            var activeNs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int hop = 0; hop < MaxDelegationHops; hop++)
            {
                (List<IPEndPoint> eps, _) = await ResolveZoneEndPointsAsync(
                    zoneCut, zoneServers, nsDepth + 1, useEdns, perExchangeTimeout, activeNs, forceResolveUncached: false, cts.Token);

                if (eps.Count == 0) break;

                (DnsMessage? resp, IPEndPoint? responder, int sent, Exception? _) = await QueryCandidatesWithHedgingAsync(
                    eps,
                    zoneCut,
                    new DnsQuerySpec(sfKey.QName, 2, 1),
                    recursionDesired: false,
                    useEdns,
                    dnssecOk: false,
                    perExchangeTimeout,
                    validateResponse: (qr, ep, _) =>
                    {
                        if (qr.Message.Header.Truncated) return (false, new IOException("Truncated TCP response."));
                        uint rcode = qr.Message.EffectiveResponseCode;
                        if (rcode is 1 or 2 or 4 or 5) return (false, new IOException($"RCode {rcode}"));
                        bool hasRef = TryExtractReferral(qr.Message, zoneCut, sfKey.QName, qtype: 2, out string? _, out List<NsTarget>? _);
                        if (rcode == 0 && !qr.Message.Header.AuthoritativeAnswer && qr.Message.Answers.Count == 0 && !hasRef)
                        {
                            return (false, new IOException("Lame response"));
                        }
                        return (true, null);
                    },
                    cts.Token);

                prewarmQueries += sent;
                if (resp is null || responder is null) break;

                if (resp.EffectiveResponseCode == 3)
                {
                    return new SingleFlightResult(resp, prewarmQueries, responder, zoneCut);
                }

                if (resp.Answers.Count > 0)
                {
                    List<DnsResourceRecord> nsAnswers = resp.Answers
                        .Where(r => r.Type == 2 &&
                                    DnsNameUtil.NormalizeFqdn(r.Name) == sfKey.QName &&
                                    DnsNameUtil.IsSubdomainOrEqual(r.Name, zoneCut) &&
                                    r.ParsedData is DomainTargetRecordData)
                        .ToList();

                    if (nsAnswers.Count > 0)
                    {
                        var targets = new List<NsTarget>();
                        foreach (DnsResourceRecord ns in nsAnswers)
                        {
                            string host = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)ns.ParsedData!).TargetDomain);
                            if (host == ".") continue;

                            var glue = new List<IPAddress>();
                            if (DnsNameUtil.IsSubdomainOrEqual(host, zoneCut))
                            {
                                foreach (DnsResourceRecord add in resp.Additionals)
                                {
                                    if ((add.Type == 1 || add.Type == 28) &&
                                        DnsNameUtil.NormalizeFqdn(add.Name) == host &&
                                        add.ParsedData is AddressRecordData ad &&
                                        IsUsableNameserverIp(ad.Address, 53))
                                    {
                                        glue.Add(ad.Address);
                                    }
                                }
                            }
                            targets.Add(new NsTarget(host, ns.Ttl, glue));
                        }

                        if (targets.Count > 0)
                        {
                            _cache.StoreDelegation(sfKey.QName, targets);
                            _cache.StorePositive(sfKey.QName, 2, 1, dnssecOk: false, isCnameAlias: false, nsAnswers, resp.Authorities, CredibilityRank.Authoritative);
                        }
                    }

                    return new SingleFlightResult(resp, prewarmQueries, responder, zoneCut);
                }

                if (TryExtractReferral(resp, zoneCut, sfKey.QName, qtype: 2, out string? nextCut, out List<NsTarget>? nextServers))
                {
                    _cache.StoreDelegation(nextCut!, nextServers!);
                    if (string.Equals(nextCut, sfKey.QName, StringComparison.OrdinalIgnoreCase))
                    {
                        return new SingleFlightResult(resp, prewarmQueries, responder, zoneCut);
                    }

                    zoneCut = nextCut!;
                    zoneServers = nextServers!;
                    continue;
                }

                CacheValidNegativeSoa(sfKey.QName, 2, 1, dnssecOk: false, isNxDomain: false, zoneCut, resp.Authorities);
                return new SingleFlightResult(resp, prewarmQueries, responder, zoneCut);
            }

            return new SingleFlightResult(
                BuildSyntheticMessage(new DnsQuerySpec(sfKey.QName, 2, 1), Array.Empty<DnsResourceRecord>(), Array.Empty<DnsResourceRecord>(), 0),
                prewarmQueries, null, ".");
        }
        finally
        {
            _inFlightLookups.TryRemove(sfKey, out _);
        }
    }

    /// <summary>
    /// Determines whether <paramref name="rr"/> is an <c>RRSIG</c> (46) record whose Type Covered field matches <paramref name="coveredType"/>.
    /// </summary>
    /// <param name="rr">Candidate DNS resource record.</param>
    /// <param name="coveredType">Expected covered RR type code.</param>
    /// <returns><see langword="true"/> if matching RRSIG.</returns>
    private static bool IsMatchingRrsig(DnsResourceRecord rr, ushort coveredType) =>
        rr.Type == 46 &&
        rr.ParsedData is RrsigRecordData sig &&
        BinaryPrimitives.ReadUInt16BigEndian(sig.Header18.AsSpan(0, 2)) == coveredType;

    /// <summary>
    /// Walks inline <c>CNAME</c> records in an <c>NXDOMAIN</c> packet to determine whether the chain ends
    /// at an in-bailiwick authoritative <c>SOA</c> (terminal NXDOMAIN) or exits bailiwick for further chasing.
    /// </summary>
    /// <param name="msg">Upstream NXDOMAIN response message.</param>
    /// <param name="startTarget">Initial CNAME target domain.</param>
    /// <param name="answeringCut">Zone cut that answered this response.</param>
    /// <param name="accumulated">Accumulated client response answers extended with traversed inline CNAMEs.</param>
    /// <param name="visitedTargets">Alias loop-detection set.</param>
    /// <param name="nextHopTarget">Receives the terminal alias target domain.</param>
    /// <returns><see langword="true"/> if proven terminal NXDOMAIN inside <paramref name="answeringCut"/>; <see langword="false"/> to continue chasing.</returns>
    private static bool TryCheckInlineTerminalNxDomain(
        DnsMessage msg,
        string startTarget,
        string answeringCut,
        List<DnsResourceRecord> accumulated,
        HashSet<string> visitedTargets,
        out string? nextHopTarget)
    {
        string cursor = startTarget;
        for (int i = 0; i < MaxCnameDepth; i++)
        {
            DnsResourceRecord? nextCname = msg.Answers.FirstOrDefault(r =>
                r.Type == 5 &&
                DnsNameUtil.NormalizeFqdn(r.Name) == cursor &&
                DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                r.ParsedData is DomainTargetRecordData);

            if (nextCname is null)
            {
                nextHopTarget = cursor;
                bool terminalInBailiwick = DnsNameUtil.IsSubdomainOrEqual(cursor, answeringCut) &&
                                          msg.Authorities.Any(a => a.Type == 6 &&
                                                                   DnsNameUtil.IsSubdomainOrEqual(cursor, a.Name) &&
                                                                   DnsNameUtil.IsSubdomainOrEqual(a.Name, answeringCut));
                return terminalInBailiwick;
            }

            if (!visitedTargets.Add(cursor))
            {
                throw new InvalidDataException($"CNAME loop detected inside response at '{cursor}'.");
            }

            accumulated.Add(nextCname);
            cursor = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)nextCname.ParsedData!).TargetDomain);
        }

        nextHopTarget = cursor;
        return false;
    }

    /// <summary>
    /// Attempts to finish resolving a CNAME chain directly from additional in-bailiwick records already supplied
    /// inside the same <paramref name="answers"/> list without issuing redundant upstream network queries.
    /// </summary>
    /// <param name="answers">Answer section records from the upstream packet.</param>
    /// <param name="answeringCut">Zone cut bounding bailiwick.</param>
    /// <param name="startTarget">Next CNAME target domain.</param>
    /// <param name="qType">Requested terminal RR type.</param>
    /// <param name="dnssecOk">Whether RRSIG records should be retained.</param>
    /// <param name="accumulated">Accumulated client response answers extended locally.</param>
    /// <param name="visitedTargets">Alias loop guard set.</param>
    /// <param name="finalMatches">Receives terminal direct matches when resolved completely inline.</param>
    /// <param name="remainingTarget">Receives the furthest target name reached inline.</param>
    /// <returns><see langword="true"/> if target data was found inline; <see langword="false"/> if chasing must continue remotely.</returns>
    private static bool TryResolveChainLocally(
        IReadOnlyList<DnsResourceRecord> answers,
        string answeringCut,
        string startTarget,
        ushort qType,
        bool dnssecOk,
        List<DnsResourceRecord> accumulated,
        HashSet<string> visitedTargets,
        out List<DnsResourceRecord>? finalMatches,
        out string? remainingTarget)
    {
        string cursor = startTarget;
        for (int i = 0; i < MaxCnameDepth; i++)
        {
            List<DnsResourceRecord> direct = answers
                .Where(r => DnsNameUtil.NormalizeFqdn(r.Name) == cursor &&
                            DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                            (qType == 255 || r.Type == qType || (dnssecOk && IsMatchingRrsig(r, qType))))
                .ToList();

            if (direct.Any(r => qType == 255 || r.Type == qType))
            {
                accumulated.AddRange(direct);
                finalMatches = direct;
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
                finalMatches = null;
                remainingTarget = cursor;
                return false;
            }

            if (!visitedTargets.Add(cursor))
            {
                throw new InvalidDataException($"CNAME loop detected inside response at '{cursor}'.");
            }

            accumulated.Add(nextCname);
            if (dnssecOk)
            {
                accumulated.AddRange(answers.Where(r =>
                    DnsNameUtil.NormalizeFqdn(r.Name) == cursor && IsMatchingRrsig(r, 5)));
            }
            cursor = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)nextCname.ParsedData!).TargetDomain);
        }

        finalMatches = null;
        remainingTarget = cursor;
        return false;
    }

    /// <summary>
    /// Walks ancestor labels upward from <paramref name="qname"/> (or its immediate parent when <paramref name="qtype"/> is <c>DS</c>/43)
    /// to locate the closest live cached delegation, falling back to randomized IANA Root Hints.
    /// </summary>
    /// <param name="qname">Normalized target domain name.</param>
    /// <param name="qtype">Optional 16-bit RR type (<c>43</c> starts search at parent zone per RFC 4035 §3.1.4.1).</param>
    /// <returns>Closest zone cut and its candidate nameserver targets.</returns>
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

        return (".", RootHints.GetRootServers());
    }

    /// <summary>
    /// Resolves usable, non-self, security-filtered IPv4/IPv6 nameserver endpoints for a zone delegation,
    /// drawing from glue, record cache, or recursive NS resolution when glueless targets are required.
    /// </summary>
    /// <param name="zoneCut">Zone cut domain name.</param>
    /// <param name="targets">Delegated <see cref="NsTarget"/> hostnames and glue IPs.</param>
    /// <param name="nsDepth">Current glueless resolution nesting depth.</param>
    /// <param name="useEdns">Whether EDNS0 is enabled.</param>
    /// <param name="perExchangeTimeout">Per-exchange TCP timeout.</param>
    /// <param name="activeNsResolutions">Cyclic NS resolution guard set.</param>
    /// <param name="forceResolveUncached">Forces resolution of uncached NS names even when glued IPs exist.</param>
    /// <param name="cancellationToken">Budget/shutdown cancellation token.</param>
    /// <returns>Sorted candidate <see cref="IPEndPoint"/> list and flag indicating whether glueless NS names exist.</returns>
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

        // Gather usable glue and cached A/AAAA records for each delegated NS host.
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
                if (_cache.TryGetEntry(ns.HostName, 1, 1, dnssecOk: false, out CachedRecordResult? cachedA) &&
                    cachedA!.Kind == CachedResultKind.Positive)
                {
                    foreach (DnsResourceRecord rr in cachedA.Records)
                    {
                        if (rr.ParsedData is AddressRecordData addr && IsUsableNameserverIp(addr.Address, 53))
                        {
                            allIps.Add(addr.Address);
                            foundFromGlueOrCache = true;
                        }
                    }
                }

                if (_cache.TryGetEntry(ns.HostName, 28, 1, dnssecOk: false, out CachedRecordResult? cachedAaaa) &&
                    cachedAaaa!.Kind == CachedResultKind.Positive)
                {
                    foreach (DnsResourceRecord rr in cachedAaaa.Records)
                    {
                        if (rr.ParsedData is AddressRecordData addr && IsUsableNameserverIp(addr.Address, 53))
                        {
                            allIps.Add(addr.Address);
                            foundFromGlueOrCache = true;
                        }
                    }
                }
            }

            if (!foundFromGlueOrCache)
            {
                uncachedNsNames.Add(ns.HostName);
            }
        }

        // Resolve uncached glueless NS hostnames lazily if no healthy cached/glued IPs are ready or fallback is forced.
        long now = Environment.TickCount64;
        bool needMoreAddresses = forceResolveUncached ||
                                 allIps.Count == 0 ||
                                 allIps.All(ip => IsBackedOff(new IPEndPoint(ip, 53), now));

        if (needMoreAddresses && uncachedNsNames.Count > 0 && nsDepth < MaxNsResolutionDepth)
        {
            _logger.LogDebug("Resolving glueless NS hostnames for zone '{ZoneCut}' (nsDepth={NsDepth}, UncachedCount={Count}, Force={Force}).",
                zoneCut, nsDepth, uncachedNsNames.Count, forceResolveUncached);

            int newlyAddedIps = 0;
            foreach (string nsHost in uncachedNsNames.Take(6))
            {
                if (!activeNsResolutions.Add(nsHost))
                {
                    _logger.LogDebug("Skipping cyclic NS resolution for '{NsHost}'.", nsHost);
                    continue;
                }

                try
                {
                    DnsMessage nsResp = await ResolveWithChasingAsync(
                        new DnsQuerySpec(nsHost, QType: 1, QClass: 1),
                        nsDepth + 1,
                        useEdns,
                        dnssecOk: false,
                        perExchangeTimeout,
                        activeNsResolutions,
                        new ResolutionMetrics(),
                        cancellationToken);

                    foreach (DnsResourceRecord rr in nsResp.Answers)
                    {
                        if (rr.Type == 1 && rr.ParsedData is AddressRecordData addr && IsUsableNameserverIp(addr.Address, 53))
                        {
                            allIps.Add(addr.Address);
                            newlyAddedIps++;
                        }
                    }

                    if (newlyAddedIps > 0) break;

                    DnsMessage nsAaaaResp = await ResolveWithChasingAsync(
                        new DnsQuerySpec(nsHost, QType: 28, QClass: 1),
                        nsDepth + 1,
                        useEdns,
                        dnssecOk: false,
                        perExchangeTimeout,
                        activeNsResolutions,
                        new ResolutionMetrics(),
                        cancellationToken);

                    foreach (DnsResourceRecord rr in nsAaaaResp.Answers)
                    {
                        if (rr.Type == 28 && rr.ParsedData is AddressRecordData addr && IsUsableNameserverIp(addr.Address, 53))
                        {
                            allIps.Add(addr.Address);
                            newlyAddedIps++;
                        }
                    }

                    if (newlyAddedIps > 0) break;
                }
                catch (Exception ex) when (ex is TimeoutException or IOException or SocketException or InvalidDataException)
                {
                    _logger.LogWarning(ex, "Failed resolving glueless nameserver '{NsHost}' for zone '{ZoneCut}': {Message}",
                        nsHost, zoneCut, ex.Message);
                }
                finally
                {
                    activeNsResolutions.Remove(nsHost);
                }
            }
        }

        // Rank endpoints by availability, IPv4 preference (to minimize IPv6 unreachable delays where needed), and jittered RTT.
        now = Environment.TickCount64;
        List<IPEndPoint> sorted = allIps
            .Distinct()
            .Select(ip => new IPEndPoint(ip, 53))
            .OrderBy(ep => IsBackedOff(ep, now) ? 1 : 0)
            .ThenBy(ep => ep.AddressFamily == AddressFamily.InterNetwork ? 0 : 1)
            .ThenBy(ep => GetEstimatedRttScore(ep))
            .ToList();

        return (sorted, uncachedNsNames.Count > 0);
    }

    /// <summary>
    /// Validates whether a remote nameserver IP address is safe and permitted per anti-SSRF, self-loop,
    /// loopback, link-local, multicast, and private network policies.
    /// </summary>
    /// <param name="rawIp">Candidate IPv4/IPv6 address.</param>
    /// <param name="port">Target upstream TCP port.</param>
    /// <returns><see langword="true"/> if permissible to query; <see langword="false"/> if rejected.</returns>
    private bool IsUsableNameserverIp(IPAddress rawIp, int port)
    {
        IPAddress ip = rawIp.IsIPv4MappedToIPv6 ? rawIp.MapToIPv4() : rawIp;

        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ||
            ip.Equals(IPAddress.Broadcast) || ip.Equals(IPAddress.IPv6None))
        {
            _logger.LogWarning("Rejected unspecified/broadcast nameserver IP {Ip}.", rawIp);
            return false;
        }

        if (port == _options.TcpPort &&
            (ip.Equals(_selfBindIp) ||
             ((_selfBindIp.Equals(IPAddress.Any) || _selfBindIp.Equals(IPAddress.IPv6Any)) && IPAddress.IsLoopback(ip))))
        {
            _logger.LogWarning("Rejected self-referential nameserver endpoint {Ip}:{Port}.", rawIp, port);
            return false;
        }

        if (IPAddress.IsLoopback(ip) && !_options.AllowLoopbackNameserverIps)
        {
            _logger.LogWarning("Rejected loopback nameserver glue IP {Ip}.", rawIp);
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            if (b[0] == 0 || (b[0] == 169 && b[1] == 254) || b[0] >= 224)
            {
                _logger.LogWarning("Rejected non-routable/multicast IPv4 nameserver IP {Ip}.", rawIp);
                return false;
            }

            if (!_options.AllowPrivateNameserverIps)
            {
                bool isPrivate = b[0] == 10 ||
                                 (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                                 (b[0] == 192 && b[1] == 168) ||
                                 (b[0] == 100 && b[1] >= 64 && b[1] <= 127);
                if (isPrivate)
                {
                    _logger.LogWarning("Rejected private RFC1918/CGNAT nameserver IP {Ip}.", rawIp);
                    return false;
                }
            }
        }
        else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6Multicast || ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal)
            {
                _logger.LogWarning("Rejected multicast/link-local IPv6 nameserver IP {Ip}.", rawIp);
                return false;
            }

            if (!_options.AllowPrivateNameserverIps)
            {
                byte first = ip.GetAddressBytes()[0];
                if ((first & 0xFE) == 0xFC)
                {
                    _logger.LogWarning("Rejected IPv6 ULA nameserver IP {Ip}.", rawIp);
                    return false;
                }
            }
        }

        return true;
    }

    /// <summary>
    /// Places <paramref name="ep"/> in unreachable backoff for <see cref="DnsServerOptions.EndpointBackoffDuration"/>
    /// and penalizes its estimated RTT to <c>5000ms</c>.
    /// </summary>
    /// <param name="ep">Failing upstream endpoint.</param>
    /// <param name="ex">Triggering transport/timeout exception.</param>
    private void MarkEndpointUnreachable(IPEndPoint ep, Exception ex)
    {
        _unreachableBackoffUntil[ep] = Environment.TickCount64 + (long)_options.EndpointBackoffDuration.TotalMilliseconds;
        _endpointRttMs[ep] = 5000.0;
        _logger.LogWarning(ex, "Marking nameserver {EndPoint} unreachable for {BackoffSeconds}s due to {ErrorType}: {Message}",
            ep, _options.EndpointBackoffDuration.TotalSeconds, ex.GetType().Name, ex.Message);
    }

    /// <summary>
    /// Checks whether <paramref name="ep"/> is currently within an active unreachable backoff window.
    /// </summary>
    /// <param name="ep">Candidate endpoint.</param>
    /// <param name="nowTicks">Current monotonic millisecond tick count.</param>
    /// <returns><see langword="true"/> if still backed off.</returns>
    private bool IsBackedOff(IPEndPoint ep, long nowTicks)
    {
        if (_unreachableBackoffUntil.TryGetValue(ep, out long until))
        {
            if (nowTicks < until) return true;
            _unreachableBackoffUntil.TryRemove(ep, out _);
        }
        return false;
    }

    /// <summary>
    /// Extracts a strictly deeper, in-bailiwick <c>NS</c> referral delegation and usable glue IPs from an upstream response.
    /// Enforces RFC 4035 §3.1.4.1 by refusing to descend into <c>chosenCut == currentQName</c> when resolving <c>DS</c> (43).
    /// </summary>
    /// <param name="msg">Upstream response message.</param>
    /// <param name="currentZoneCut">Zone cut queried during this hop.</param>
    /// <param name="currentQName">Current queried QNAME.</param>
    /// <param name="qtype">Current query QTYPE.</param>
    /// <param name="delegatedZone">Receives the chosen child delegation cut name.</param>
    /// <param name="servers">Receives extracted <see cref="NsTarget"/> list with filtered glue IPs.</param>
    /// <returns><see langword="true"/> if a valid deeper delegation referral exists.</returns>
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

    /// <summary>
    /// Constructs a synthetic <c>SOA</c> resource record for locally served RFC 6761/7686 negative or NODATA responses.
    /// </summary>
    /// <param name="zone">Zone owner domain name.</param>
    /// <param name="mname">Primary master name.</param>
    /// <param name="rname">Responsible mailbox domain name.</param>
    /// <param name="ttl">Record and SOA MINIMUM TTL in seconds.</param>
    /// <returns>Synthesized SOA <see cref="DnsResourceRecord"/>.</returns>
    private static DnsResourceRecord BuildSyntheticSoa(string zone, string mname, string rname, uint ttl)
    {
        byte[] mnameWire = DnsWireProtocol.EncodeDomainName(mname);
        byte[] rnameWire = DnsWireProtocol.EncodeDomainName(rname);
        byte[] rdata = new byte[mnameWire.Length + rnameWire.Length + 20];
        mnameWire.CopyTo(rdata, 0);
        rnameWire.CopyTo(rdata, mnameWire.Length);
        int pos = mnameWire.Length + rnameWire.Length;
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos, 4), 1);
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos + 4, 4), 3600);
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos + 8, 4), 900);
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos + 12, 4), 604800);
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos + 16, 4), ttl);

        return new DnsResourceRecord(
            zone,
            Type: 6,
            RawClass: 1,
            ttl,
            (ushort)rdata.Length,
            $"{mname} {rname} 1 3600 900 604800 {ttl}",
            rdata,
            new SoaRecordData(mname, rname, 1, 3600, 900, 604800, ttl));
    }

    /// <summary>
    /// Builds a synthetic <see cref="DnsMessage"/> wrapper from cached, local, or stitched CNAME-chain section collections.
    /// </summary>
    /// <param name="initialSpec">Client question specification.</param>
    /// <param name="answers">Answer section resource records.</param>
    /// <param name="authorities">Authority section resource records.</param>
    /// <param name="rcode">4-bit response code (<c>0</c>=NOERROR, <c>3</c>=NXDOMAIN).</param>
    /// <param name="additionals">Optional Additional glue records.</param>
    /// <returns>Assembled <see cref="DnsMessage"/>.</returns>
    private static DnsMessage BuildSyntheticMessage(
        DnsQuerySpec initialSpec,
        IReadOnlyList<DnsResourceRecord> answers,
        IReadOnlyList<DnsResourceRecord> authorities,
        byte rcode,
        IReadOnlyList<DnsResourceRecord>? additionals = null)
    {
        IReadOnlyList<DnsResourceRecord> addList = additionals ?? Array.Empty<DnsResourceRecord>();
        ushort rawFlags = (ushort)(0x8080 | (rcode & 0x0F));
        var header = new DnsHeader(
            Id: 0,
            RawFlags: rawFlags,
            IsResponse: true,
            Opcode: 0,
            AuthoritativeAnswer: false,
            Truncated: false,
            RecursionDesired: false,
            RecursionAvailable: true,
            AuthenticData: false,
            CheckingDisabled: false,
            HeaderResponseCode: rcode,
            QuestionCount: 1,
            AnswerCount: (ushort)Math.Min(answers.Count, ushort.MaxValue),
            AuthorityCount: (ushort)Math.Min(authorities.Count, ushort.MaxValue),
            AdditionalCount: (ushort)Math.Min(addList.Count, ushort.MaxValue));

        var questions = new[]
        {
            new DnsQuestion(DnsNameUtil.NormalizeFqdn(initialSpec.DomainName), initialSpec.QType, initialSpec.QClass)
        };

        return new DnsMessage(
            header,
            rcode,
            EdnsInfo: null,
            questions,
            answers.ToList(),
            authorities.ToList(),
            addList.ToList());
    }

    /// <summary>Result returned by an individual upstream endpoint attempt during sequential or hedged resolution.</summary>
    private sealed record EndpointAttemptResult(DnsMessage? Accepted, IPEndPoint Responder, Exception? Error);

    /// <summary>Deduplication key identifying an active SingleFlight resolution step.</summary>
    private sealed record SingleFlightKey(string QName, ushort QType, ushort QClass, bool DnssecOk);

    /// <summary>Thread-safe lazy SingleFlight flight coordinator attributing network counts strictly once to the first claimer.</summary>
    private sealed class SingleFlightEntry
    {
        private int _metricsClaimed;

        /// <summary>RequestId that initiated this flight (used for follower coalescing log correlation).</summary>
        public object? InitiatorRequestId { get; }

        /// <summary>Shared lazy execution task shared by leader and all coalesced followers.</summary>
        public Lazy<Task<SingleFlightResult>> LazyTask { get; }

        /// <summary>
        /// Initializes a <see cref="SingleFlightEntry"/> with leader attribution and execution factory.
        /// </summary>
        /// <param name="initiatorRequestId">RequestId of the leader request.</param>
        /// <param name="factory">Asynchronous lookup task factory executed once via <see cref="LazyThreadSafetyMode.ExecutionAndPublication"/>.</param>
        public SingleFlightEntry(object? initiatorRequestId, Func<Task<SingleFlightResult>> factory)
        {
            InitiatorRequestId = initiatorRequestId;
            LazyTask = new Lazy<Task<SingleFlightResult>>(factory, LazyThreadSafetyMode.ExecutionAndPublication);
        }

        /// <summary>Atomically claims leader metric attribution exactly once across leader and followers.</summary>
        /// <returns><see langword="true"/> for the first caller claiming metrics; otherwise <see langword="false"/>.</returns>
        public bool TryClaimLeaderMetrics() => Interlocked.CompareExchange(ref _metricsClaimed, 1, 0) == 0;
    }

    /// <summary>Outcome of a single lookup step containing the message, query count, responder, and zone cut.</summary>
    private sealed record SingleFlightResult(
        DnsMessage Message,
        int NetworkQueries,
        IPEndPoint? LastResponder,
        string? AnsweringZoneCut = null);

    /// <summary>Mutable accumulator tracking total network queries, cache hits, coalescing, and trace steps for a request.</summary>
    private sealed class ResolutionMetrics
    {
        /// <summary>Cumulative upstream TCP queries triggered for this resolution.</summary>
        public int NetworkQueries;

        /// <summary>Count of cache hits consumed across chase hops.</summary>
        public int CacheHits;

        /// <summary>Indicates whether at least one hop coalesced onto an existing SingleFlight leader.</summary>
        public bool AnyCoalesced;

        /// <summary>Most recent upstream endpoint that answered a step.</summary>
        public IPEndPoint? LastResponder;

        /// <summary>Optional diagnostic step trace list.</summary>
        public List<string> TraceSteps { get; } = new();
    }
}
