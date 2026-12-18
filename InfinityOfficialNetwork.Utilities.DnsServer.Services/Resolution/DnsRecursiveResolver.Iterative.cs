#nullable enable

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;
using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

internal sealed partial class DnsRecursiveResolver
{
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
            using var sharedBudgetCts = new CancellationTokenSource(_options.Resolution.QueryBudget);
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
            const string err = "No valid UpstreamForwarders are configured.";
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
}
