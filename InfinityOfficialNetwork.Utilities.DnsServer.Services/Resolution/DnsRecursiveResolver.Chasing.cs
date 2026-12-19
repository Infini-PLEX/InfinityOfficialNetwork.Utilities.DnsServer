#nullable enable

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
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
                        acceptedResponse.Authorities, dnssecStatus, allowFallbackWithoutSoa: false);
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
}
