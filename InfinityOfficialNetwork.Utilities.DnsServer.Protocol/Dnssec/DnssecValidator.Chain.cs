#nullable enable

using System.Buffers.Binary;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;

internal sealed partial class DnssecValidator
{
    /// <summary>
    /// Verifies an RRSet against candidate <c>RRSIG</c> records by resolving each signer's chain of trust
    /// from the IANA root trust anchors down to the signer zone.
    /// </summary>
    /// <param name="rrSet">Covered RRSet sharing normalized owner, type, and class.</param>
    /// <param name="matchingSigs">Candidate <c>RRSIG</c> records covering <paramref name="rrSet"/>.</param>
    /// <param name="nowUnix">Current UTC epoch timestamp in seconds.</param>
    /// <param name="fetchRecordAsync">Chain record fetcher callback.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Tuple of status, supported-algorithm flag, verified signer zone apex, and verified RRSIG payload.</returns>
    private async Task<(DnssecStatus Status, bool ValidatedWithSupportedAlg, string? VerifiedSignerZone, RrsigRecordData? VerifiedSig)> VerifyRrSetWithSigsAsync(
        IReadOnlyList<DnsResourceRecord> rrSet,
        IReadOnlyList<DnsResourceRecord> matchingSigs,
        long nowUnix,
        DnssecRecordFetchAsync fetchRecordAsync,
        CancellationToken cancellationToken)
    {
        string owner = DnsNameUtil.NormalizeFqdn(rrSet[0].Name);
        bool sawAnySupportedSig = false;
        bool sawBogusSignerChain = false;
        bool sawIndeterminateSignerChain = false;
        bool sawUnsupportedAlg = false;

        foreach (DnsResourceRecord sigRr in matchingSigs)
        {
            if (sigRr.ParsedData is not RrsigRecordData sigData) continue;

            // RFC 4035 §5.3.1: RRSIG Signer must be equal to or an ancestor of the RRSet owner.
            string signerZone = DnsNameUtil.NormalizeFqdn(sigData.Signer);
            if (!DnsNameUtil.IsSubdomainOrEqual(owner, signerZone))
            {
                LogNonAncestorSigner(owner, signerZone);
                continue;
            }

            ZoneTrustEntry signerTrust = await EstablishChainTrustForZoneCutAsync(signerZone, fetchRecordAsync, cancellationToken);
            if (signerTrust.Status == DnssecStatus.Indeterminate)
            {
                sawIndeterminateSignerChain = true;
                continue;
            }
            if (signerTrust.Status == DnssecStatus.Insecure)
            {
                return (DnssecStatus.Insecure, false, signerZone, null);
            }
            if (signerTrust.Status != DnssecStatus.Secure ||
                !string.Equals(signerTrust.ZoneName, signerZone, StringComparison.Ordinal))
            {
                sawBogusSignerChain = true;
                continue;
            }

            byte alg = sigData.Header18[2];
            if (!DnssecCryptoVerifier.IsSupportedSigningAlgorithm(alg))
            {
                sawUnsupportedAlg = true;
                continue;
            }
            sawAnySupportedSig = true;

            if (VerifySingleRrsig(rrSet, sigData, signerTrust.Dnskeys, nowUnix))
            {
                return (DnssecStatus.Secure, true, signerTrust.ZoneName, sigData);
            }
        }

        if (sawIndeterminateSignerChain && !sawBogusSignerChain && !sawAnySupportedSig)
        {
            return (DnssecStatus.Indeterminate, false, null, null);
        }

        if (sawUnsupportedAlg && !sawAnySupportedSig && !sawBogusSignerChain && matchingSigs.Count > 0)
        {
            // Treat as Insecure only when signer chains were valid and all candidate algorithms were genuinely unsupported per RFC 6840 §5.11.
            return (DnssecStatus.Insecure, false, null, null);
        }

        LogNoValidRrsig(owner, DnsTypes.FormatRecordType(rrSet[0].Type));
        return (DnssecStatus.Bogus, true, null, null);
    }

    /// <summary>
    /// Walks down the DNS hierarchy from root (<c>"."</c>) toward <paramref name="domainName"/> to find either
    /// an <c>Insecure</c> unsigned delegation boundary or the deepest signed zone trust anchor keys.
    /// </summary>
    /// <param name="domainName">Target owner or zone name.</param>
    /// <param name="fetchRecordAsync">Non-validating chain fetcher.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Deepest active <see cref="ZoneTrustEntry"/> governing <paramref name="domainName"/>.</returns>
    private async Task<ZoneTrustEntry> EstablishChainTrustForNameAsync(
        string domainName,
        DnssecRecordFetchAsync fetchRecordAsync,
        CancellationToken cancellationToken)
    {
        List<string> chain = BuildTopDownHierarchy(DnsNameUtil.NormalizeFqdn(domainName));
        ZoneTrustEntry current = await GetOrValidateRootTrustAsync(fetchRecordAsync, cancellationToken);
        if (current.Status != DnssecStatus.Secure)
        {
            return current;
        }

        // Walk each child label downward (e.g., "." -> "com" -> "example.com" -> "sub.example.com").
        for (int i = 1; i < chain.Count; i++)
        {
            string childName = chain[i];

            if (_zoneTrustCache.TryGetValue(childName, out ZoneTrustEntry? cached) &&
                Environment.TickCount64 < cached.ExpiresAtTicks)
            {
                if (cached.Status == DnssecStatus.Insecure)
                {
                    return cached;
                }
                if (cached.Status == DnssecStatus.Secure)
                {
                    if (cached.Dnskeys.Count > 0)
                    {
                        current = cached;
                    }
                    continue;
                }
                return cached;
            }

            ZoneTrustEntry step = await ValidateChildStepAsync(childName, current, fetchRecordAsync, cancellationToken);
            if (step.Status is DnssecStatus.Insecure or DnssecStatus.Bogus or DnssecStatus.Indeterminate)
            {
                return step;
            }

            // If step returned zone keys (cut keys or inherited parent keys), maintain current signed zone anchor.
            if (step.Status == DnssecStatus.Secure && step.Dnskeys.Count > 0)
            {
                current = step;
            }
        }

        return current;
    }

    /// <summary>
    /// Validates and caches trust specifically for a known zone cut (typically an <c>RRSIG.Signer</c> zone).
    /// </summary>
    /// <param name="zoneCut">Normalized zone apex name.</param>
    /// <param name="fetchRecordAsync">Chain fetcher delegate.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns><see cref="ZoneTrustEntry"/> for <paramref name="zoneCut"/>.</returns>
    private Task<ZoneTrustEntry> EstablishChainTrustForZoneCutAsync(
        string zoneCut,
        DnssecRecordFetchAsync fetchRecordAsync,
        CancellationToken cancellationToken)
    {
        string normalized = DnsNameUtil.NormalizeFqdn(zoneCut);
        if (_zoneTrustCache.TryGetValue(normalized, out ZoneTrustEntry? cached) &&
            Environment.TickCount64 < cached.ExpiresAtTicks &&
            (cached.Status != DnssecStatus.Secure ||
             (cached.Dnskeys.Count > 0 && string.Equals(cached.ZoneName, normalized, StringComparison.Ordinal))))
        {
            return Task.FromResult(cached);
        }

        return EstablishChainTrustForNameAsync(normalized, fetchRecordAsync, cancellationToken);
    }

    /// <summary>
    /// Bootstraps and caches root zone (<c>"."</c>) <c>DNSKEY</c> trust against <see cref="DnssecTrustAnchors.RootDsAnchors"/>.
    /// </summary>
    /// <param name="fetchRecordAsync">Non-validating DNSKEY fetcher.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Root <see cref="ZoneTrustEntry"/> (<see cref="DnssecStatus.Secure"/> or <see cref="DnssecStatus.Bogus"/>).</returns>
    private Task<ZoneTrustEntry> GetOrValidateRootTrustAsync(
        DnssecRecordFetchAsync fetchRecordAsync,
        CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return Task.FromResult(new ZoneTrustEntry(".", DnssecStatus.Indeterminate, Array.Empty<DnskeyWithRaw>(), 0));
        }

        long now = Environment.TickCount64;
        if (_zoneTrustCache.TryGetValue(".", out ZoneTrustEntry? cached) && now < cached.ExpiresAtTicks)
        {
            return Task.FromResult(cached);
        }

        return RunSingleFlightZoneCheckAsync(".", () => ComputeAndCacheRootTrustAsync(fetchRecordAsync), cancellationToken);
    }

    /// <summary>
    /// Fetches root <c>DNSKEY</c> records, validates against hardcoded IANA root <c>DS</c> trust anchors,
    /// verifies the root <c>DNSKEY</c> RRSet <c>RRSIG</c>, and caches the validated keys.
    /// </summary>
    /// <param name="fetchRecordAsync">Non-validating record fetcher.</param>
    /// <returns>Validated root <see cref="ZoneTrustEntry"/>.</returns>
    private async Task<ZoneTrustEntry> ComputeAndCacheRootTrustAsync(
        DnssecRecordFetchAsync fetchRecordAsync)
    {
        TimeSpan chainTimeout = _options.ChainFetchTimeout > TimeSpan.Zero
            ? _options.ChainFetchTimeout
            : TimeSpan.FromSeconds(15);
        using var internalCts = new CancellationTokenSource(chainTimeout);
        CancellationToken ct = internalCts.Token;
        try
        {
            DnsMessage keyMsg = await fetchRecordAsync(".", 48, 1, ct);
            if (ct.IsCancellationRequested || keyMsg.EffectiveResponseCode == 2)
            {
                return new ZoneTrustEntry(".", DnssecStatus.Indeterminate, Array.Empty<DnskeyWithRaw>(), 0);
            }

            List<DnsResourceRecord> keys = keyMsg.Answers
                .Where(r => r.Type == 48 && r.RawClass == 1 && DnsNameUtil.NormalizeFqdn(r.Name) == "." && r.ParsedData is DnskeyRecordData)
                .ToList();

            List<DnsResourceRecord> keySigs = keyMsg.Answers
                .Where(r => r.RawClass == 1 &&
                            TryGetRrsigTypeCovered(r, out ushort coveredType) &&
                            coveredType == 48 &&
                            DnsNameUtil.NormalizeFqdn(r.Name) == ".")
                .ToList();

            if (keys.Count == 0 || keySigs.Count == 0)
            {
                LogRootBootstrapEmpty(keys.Count, keySigs.Count);
                return new ZoneTrustEntry(".", DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), AddTickDurationClamped(Environment.TickCount64, 10_000));
            }

            // Match at least one root DNSKEY against hardcoded IANA root DS anchors.
            var anchorMatchedKeys = new List<DnskeyWithRaw>();
            foreach (DnsResourceRecord keyRr in keys)
            {
                var keyData = (DnskeyRecordData)keyRr.ParsedData!;
                foreach (DsRecordData anchor in DnssecTrustAnchors.RootDsAnchors)
                {
                    if (DnssecCryptoVerifier.VerifyDsMatchesDnskey(".", keyData, keyRr.RawRData, anchor))
                    {
                        anchorMatchedKeys.Add(new DnskeyWithRaw(keyData, keyRr.RawRData));
                        break;
                    }
                }
            }

            if (anchorMatchedKeys.Count == 0)
            {
                LogRootAnchorMismatch();
                return new ZoneTrustEntry(".", DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), AddTickDurationClamped(Environment.TickCount64, 10_000));
            }

            // Self-validate the complete root DNSKEY RRSet using the trust-anchor matched KSK(s).
            long nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            if (!VerifyRrSetWithTrustedKeys(keys, keySigs, ".", anchorMatchedKeys, nowUnix))
            {
                LogRootDnskeyRrsigFailed();
                return new ZoneTrustEntry(".", DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), AddTickDurationClamped(Environment.TickCount64, 10_000));
            }

            uint minTtl = ClampTrustTtlSeconds(keys.Min(k => k.Ttl), _options.MaxPositiveTtlSeconds);
            List<DnskeyWithRaw> allRootKeys = keys.Select(k => new DnskeyWithRaw((DnskeyRecordData)k.ParsedData!, k.RawRData)).ToList();
            long rootExp = minTtl > 0 ? AddTickDurationClamped(Environment.TickCount64, minTtl * 1000L) : 0;
            var entry = new ZoneTrustEntry(".", DnssecStatus.Secure, allRootKeys, rootExp);
            if (minTtl > 0)
            {
                StoreZoneTrustEntry(".", entry);
            }

            LogRootTrustValidated(allRootKeys.Count, minTtl);
            return entry;
        }
        catch (OperationCanceledException)
        {
            return new ZoneTrustEntry(".", DnssecStatus.Indeterminate, Array.Empty<DnskeyWithRaw>(), 0);
        }
        catch (Exception ex)
        {
            LogChainValidationUnexpectedError(ex, ".");
            return new ZoneTrustEntry(".", DnssecStatus.Indeterminate, Array.Empty<DnskeyWithRaw>(), 0);
        }
    }

    /// <summary>
    /// Validates a single child transition (<c>parentTrust -&gt; childName</c>) via <c>DS</c> lookup and optional <c>DNSKEY</c> verification.
    /// SingleFlight-coalesced per <paramref name="childName"/>.
    /// </summary>
    /// <param name="childName">Normalized child domain or zone cut name.</param>
    /// <param name="parentTrust">Validated <see cref="ZoneTrustEntry"/> of the enclosing signed parent zone.</param>
    /// <param name="fetchRecordAsync">Non-validating chain fetcher delegate.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Trust state of <paramref name="childName"/>.</returns>
    private Task<ZoneTrustEntry> ValidateChildStepAsync(
        string childName,
        ZoneTrustEntry parentTrust,
        DnssecRecordFetchAsync fetchRecordAsync,
        CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return Task.FromResult(new ZoneTrustEntry(childName, DnssecStatus.Indeterminate, Array.Empty<DnskeyWithRaw>(), 0));
        }

        return RunSingleFlightZoneCheckAsync(
            childName,
            () => ComputeAndCacheChildStepAsync(childName, parentTrust, fetchRecordAsync),
            cancellationToken);
    }

    private Task<ZoneTrustEntry> RunSingleFlightZoneCheckAsync(
        string zoneKey,
        Func<Task<ZoneTrustEntry>> factory,
        CancellationToken cancellationToken)
    {
        Lazy<Task<ZoneTrustEntry>>? created = null;
        created = new Lazy<Task<ZoneTrustEntry>>(
            async () =>
            {
                try
                {
                    return await factory().ConfigureAwait(false);
                }
                finally
                {
                    if (created is not null)
                    {
                        _inFlightZoneChecks.TryRemove(new KeyValuePair<string, Lazy<Task<ZoneTrustEntry>>>(zoneKey, created));
                    }
                }
            },
            LazyThreadSafetyMode.ExecutionAndPublication);

        Lazy<Task<ZoneTrustEntry>> active = _inFlightZoneChecks.GetOrAdd(zoneKey, created);
        return AwaitZoneTrustWithCancellationAsync(zoneKey, active.Value, cancellationToken);
    }

    private static async Task<ZoneTrustEntry> AwaitZoneTrustWithCancellationAsync(
        string zoneName,
        Task<ZoneTrustEntry> trustTask,
        CancellationToken cancellationToken)
    {
        if (trustTask.IsCompleted)
        {
            return await trustTask;
        }

        if (cancellationToken.IsCancellationRequested)
        {
            return new ZoneTrustEntry(zoneName, DnssecStatus.Indeterminate, Array.Empty<DnskeyWithRaw>(), 0);
        }

        var cancelTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using CancellationTokenRegistration reg = cancellationToken.Register(
            static state => ((TaskCompletionSource)state!).TrySetResult(),
            cancelTcs);

        Task finished = await Task.WhenAny(trustTask, cancelTcs.Task);
        if (finished != trustTask)
        {
            _ = trustTask.ContinueWith(
                static t => _ = t.Exception,
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously | TaskContinuationOptions.OnlyOnFaulted,
                TaskScheduler.Default);

            return new ZoneTrustEntry(zoneName, DnssecStatus.Indeterminate, Array.Empty<DnskeyWithRaw>(), 0);
        }

        return await trustTask;
    }

    /// <summary>
    /// Queries <c>DS</c> (43) for <paramref name="childName"/> under <paramref name="parentTrust"/>; validates positive
    /// <c>DS -&gt; DNSKEY</c> chain continuation, signed parent <c>CNAME</c>/<c>DNAME</c> aliasing, or signed
    /// <c>NSEC</c>/<c>NSEC3</c> denial directly under <paramref name="parentTrust"/> without self-deadlock.
    /// </summary>
    /// <param name="childName">Normalized child domain name.</param>
    /// <param name="parentTrust">Validated enclosing parent zone trust entry.</param>
    /// <param name="fetchRecordAsync">Non-validating chain fetcher delegate.</param>
    /// <returns>Resolved <see cref="ZoneTrustEntry"/>.</returns>
    private async Task<ZoneTrustEntry> ComputeAndCacheChildStepAsync(
        string childName,
        ZoneTrustEntry parentTrust,
        DnssecRecordFetchAsync fetchRecordAsync)
    {
        TimeSpan chainTimeout = _options.ChainFetchTimeout > TimeSpan.Zero
            ? _options.ChainFetchTimeout
            : TimeSpan.FromSeconds(15);
        using var internalCts = new CancellationTokenSource(chainTimeout);
        CancellationToken ct = internalCts.Token;
        try
        {
            long now = Environment.TickCount64;
            if (_zoneTrustCache.TryGetValue(childName, out ZoneTrustEntry? cached) && now < cached.ExpiresAtTicks)
            {
                return cached;
            }

            long nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            DnsMessage dsMsg = await fetchRecordAsync(childName, 43, 1, ct);
            if (ct.IsCancellationRequested || dsMsg.EffectiveResponseCode == 2)
            {
                return new ZoneTrustEntry(childName, DnssecStatus.Indeterminate, Array.Empty<DnskeyWithRaw>(), 0);
            }

            List<DnsResourceRecord> dsRecords = dsMsg.Answers
                .Where(r => r.Type == 43 && r.RawClass == 1 && DnsNameUtil.NormalizeFqdn(r.Name) == childName && r.ParsedData is DsRecordData)
                .ToList();

            // Subcase A: Parent returned DS records — verify DS RRSIG under parent keys, then fetch & verify child DNSKEY.
            if (dsRecords.Count > 0)
            {
                List<DnsResourceRecord> dsSigs = dsMsg.Answers
                    .Where(r => r.RawClass == 1 &&
                                TryGetRrsigTypeCovered(r, out ushort coveredType) &&
                                coveredType == 43 &&
                                DnsNameUtil.NormalizeFqdn(r.Name) == childName)
                    .ToList();

                if (!VerifyRrSetWithTrustedKeys(dsRecords, dsSigs, parentTrust.ZoneName, parentTrust.Dnskeys, nowUnix))
                {
                    LogChildDsSigFailed(childName, parentTrust.ZoneName);
                    return new ZoneTrustEntry(childName, DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), AddTickDurationClamped(now, 10_000));
                }

                // Check RFC 6840 §5.11: if ALL DS entries use unsupported digest/signing algorithms, child treats as Insecure.
                List<DsRecordData> supportedDs = dsRecords
                    .Select(d => (DsRecordData)d.ParsedData!)
                    .Where(d => DnssecCryptoVerifier.IsSupportedDigestType(d.DigestType) &&
                                DnssecCryptoVerifier.IsSupportedSigningAlgorithm(d.Algorithm))
                    .ToList();

                if (supportedDs.Count == 0)
                {
                    uint insTtl = ClampTrustTtlSeconds(dsRecords.Min(d => d.Ttl), _options.MaxPositiveTtlSeconds);
                    long insExp = insTtl > 0 ? AddTickDurationClamped(Environment.TickCount64, insTtl * 1000L) : 0;
                    var insEntry = new ZoneTrustEntry(childName, DnssecStatus.Insecure, Array.Empty<DnskeyWithRaw>(), insExp);
                    if (insTtl > 0)
                    {
                        StoreZoneTrustEntry(childName, insEntry);
                    }
                    return insEntry;
                }

                // Fetch child DNSKEY (48) and verify at least one child ZSK/KSK matches a trusted DS + signs the DNSKEY RRSet.
                DnsMessage keyMsg = await fetchRecordAsync(childName, 48, 1, ct);
                if (ct.IsCancellationRequested || keyMsg.EffectiveResponseCode == 2)
                {
                    return new ZoneTrustEntry(childName, DnssecStatus.Indeterminate, Array.Empty<DnskeyWithRaw>(), 0);
                }

                List<DnsResourceRecord> childKeys = keyMsg.Answers
                    .Where(r => r.Type == 48 && r.RawClass == 1 && DnsNameUtil.NormalizeFqdn(r.Name) == childName && r.ParsedData is DnskeyRecordData)
                    .ToList();

                List<DnsResourceRecord> childKeySigs = keyMsg.Answers
                    .Where(r => r.RawClass == 1 &&
                                TryGetRrsigTypeCovered(r, out ushort coveredType) &&
                                coveredType == 48 &&
                                DnsNameUtil.NormalizeFqdn(r.Name) == childName)
                    .ToList();

                if (childKeys.Count == 0 || childKeySigs.Count == 0)
                {
                    LogChildMissingDnskey(childName);
                    return new ZoneTrustEntry(childName, DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), AddTickDurationClamped(Environment.TickCount64, 10_000));
                }

                var matchedSepKeys = new List<DnskeyWithRaw>();
                foreach (DnsResourceRecord keyRr in childKeys)
                {
                    var keyData = (DnskeyRecordData)keyRr.ParsedData!;
                    foreach (DsRecordData ds in supportedDs)
                    {
                        if (DnssecCryptoVerifier.VerifyDsMatchesDnskey(childName, keyData, keyRr.RawRData, ds))
                        {
                            matchedSepKeys.Add(new DnskeyWithRaw(keyData, keyRr.RawRData));
                            break;
                        }
                    }
                }

                if (matchedSepKeys.Count == 0)
                {
                    LogChildDsDigestMismatch(childName, childKeys.Count, supportedDs.Count);
                    return new ZoneTrustEntry(childName, DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), AddTickDurationClamped(Environment.TickCount64, 10_000));
                }

                if (!VerifyRrSetWithTrustedKeys(childKeys, childKeySigs, childName, matchedSepKeys, nowUnix))
                {
                    LogChildDnskeySigFailed(childName);
                    return new ZoneTrustEntry(childName, DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), AddTickDurationClamped(Environment.TickCount64, 10_000));
                }

                uint ttl = ClampTrustTtlSeconds(Math.Min(dsRecords.Min(d => d.Ttl), childKeys.Min(k => k.Ttl)), _options.MaxPositiveTtlSeconds);
                List<DnskeyWithRaw> allChildKeys = childKeys.Select(k => new DnskeyWithRaw((DnskeyRecordData)k.ParsedData!, k.RawRData)).ToList();
                long secExp = ttl > 0 ? AddTickDurationClamped(Environment.TickCount64, ttl * 1000L) : 0;
                var secureEntry = new ZoneTrustEntry(childName, DnssecStatus.Secure, allChildKeys, secExp);
                if (ttl > 0)
                {
                    StoreZoneTrustEntry(childName, secureEntry);
                }

                LogChildTrustVerified(childName, allChildKeys.Count, ttl);
                return secureEntry;
            }

            // Subcase B1: Parent returned a signed intra-zone CNAME/DNAME alias on DS query (node lives in parent zone).
            if (TryVerifyIntraZoneAliasOnDsResponse(childName, dsMsg.Answers, parentTrust, nowUnix, out uint aliasTtl))
            {
                uint clampedAliasTtl = ClampTrustTtlSeconds(aliasTtl, _options.MaxPositiveTtlSeconds);
                long aliasExp = clampedAliasTtl > 0
                    ? Math.Min(parentTrust.ExpiresAtTicks, AddTickDurationClamped(Environment.TickCount64, clampedAliasTtl * 1000L))
                    : 0;
                var intraAliasEntry = new ZoneTrustEntry(parentTrust.ZoneName, DnssecStatus.Secure, parentTrust.Dnskeys, aliasExp);
                if (aliasExp > Environment.TickCount64)
                {
                    StoreZoneTrustEntry(childName, intraAliasEntry);
                }
                LogIntraZoneAliasVerified(childName, parentTrust.ZoneName);
                return intraAliasEntry;
            }

            // Subcase B2: No DS records at childName. Verify signed NSEC/NSEC3 proof directly under parentTrust (deadlock-free).
            DnssecStatus dsDenialStatus = ValidateNegativeProofWithZoneTrust(
                childName,
                43,
                isNxDomain: dsMsg.EffectiveResponseCode == 3,
                dsMsg.Authorities,
                parentTrust,
                nowUnix,
                out bool isOptOutInsecure);

            if (dsDenialStatus is DnssecStatus.Secure or DnssecStatus.Insecure)
            {
                uint negTtl = ClampTrustTtlSeconds(ExtractSoaOrDefaultTtl(dsMsg.Authorities, _options.MaxNegativeTtlSeconds), _options.MaxNegativeTtlSeconds);
                long negExpiry = negTtl > 0
                    ? AddTickDurationClamped(Environment.TickCount64, negTtl * 1000L)
                    : 0;

                // Unsigned delegation cut (signed NS without DS, or NSEC3 Opt-Out NODATA covering childName; never on NXDOMAIN).
                if (isOptOutInsecure || IsUnsignedDelegationProof(childName, parentTrust.ZoneName, dsMsg.EffectiveResponseCode == 3, dsMsg.Authorities))
                {
                    var insecureEntry = new ZoneTrustEntry(childName, DnssecStatus.Insecure, Array.Empty<DnskeyWithRaw>(), negExpiry);
                    if (negTtl > 0)
                    {
                        StoreZoneTrustEntry(childName, insecureEntry);
                    }
                    LogUnsignedDelegationVerified(childName, parentTrust.ZoneName);
                    return insecureEntry;
                }

                // Intra-zone non-cut node (e.g. "www.signedzone.org"): cache inherited parent zone keys to avoid repeat DS probes.
                long intraExp = Math.Min(parentTrust.ExpiresAtTicks, negExpiry);
                var intraZoneEntry = new ZoneTrustEntry(parentTrust.ZoneName, DnssecStatus.Secure, parentTrust.Dnskeys, intraExp);
                if (intraExp > Environment.TickCount64)
                {
                    StoreZoneTrustEntry(childName, intraZoneEntry);
                }
                return intraZoneEntry;
            }

            LogChildDsDenialFailed(childName, parentTrust.ZoneName);
            return new ZoneTrustEntry(childName, DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), AddTickDurationClamped(Environment.TickCount64, 10_000));
        }
        catch (OperationCanceledException)
        {
            return new ZoneTrustEntry(childName, DnssecStatus.Indeterminate, Array.Empty<DnskeyWithRaw>(), 0);
        }
        catch (Exception ex)
        {
            LogChainValidationUnexpectedError(ex, childName);
            return new ZoneTrustEntry(childName, DnssecStatus.Indeterminate, Array.Empty<DnskeyWithRaw>(), 0);
        }
    }

    /// <summary>
    /// Verifies whether a <c>DS</c> lookup response returned a valid <c>parentTrust</c>-signed <c>CNAME</c> or <c>DNAME</c>
    /// alias inside the parent zone, proving <paramref name="childName"/> is an intra-zone alias rather than a delegation cut.
    /// </summary>
    /// <param name="childName">Child name queried for <c>DS</c>.</param>
    /// <param name="answers">Answer section records from the <c>DS</c> response.</param>
    /// <param name="parentTrust">Validated parent zone trust entry.</param>
    /// <param name="nowUnix">Current UTC Unix timestamp in seconds.</param>
    /// <param name="ttl">Receives the alias RRSet TTL on verified match.</param>
    /// <returns><see langword="true"/> if an in-zone <c>CNAME</c> or covering <c>DNAME</c> verified under <paramref name="parentTrust"/>.</returns>
    private bool TryVerifyIntraZoneAliasOnDsResponse(
        string childName,
        IReadOnlyList<DnsResourceRecord> answers,
        ZoneTrustEntry parentTrust,
        long nowUnix,
        out uint ttl)
    {
        ttl = 0;
        if (answers.Count == 0 || parentTrust.Dnskeys.Count == 0)
        {
            return false;
        }

        // Check verified CNAME at childName signed by parentTrust.
        List<DnsResourceRecord> cnames = answers
            .Where(r => r.Type == 5 && r.RawClass == 1 && DnsNameUtil.NormalizeFqdn(r.Name) == childName && r.ParsedData is DomainTargetRecordData)
            .ToList();
        if (cnames.Count > 0)
        {
            List<DnsResourceRecord> cnameSigs = answers
                .Where(r => r.RawClass == 1 &&
                            TryGetRrsigTypeCovered(r, out ushort coveredType) &&
                            coveredType == 5 &&
                            DnsNameUtil.NormalizeFqdn(r.Name) == childName)
                .ToList();

            if (VerifyRrSetWithTrustedKeys(cnames, cnameSigs, parentTrust.ZoneName, parentTrust.Dnskeys, nowUnix))
            {
                ttl = cnames.Min(c => c.Ttl);
                return true;
            }
        }

        // Check verified DNAME at an ancestor inside parentTrust.ZoneName covering childName.
        foreach (var dnameGroup in answers
            .Where(r => r.Type == 39 &&
                        r.RawClass == 1 &&
                        r.ParsedData is DomainTargetRecordData &&
                        DnsNameUtil.IsSubdomainOrEqual(r.Name, parentTrust.ZoneName) &&
                        DnsNameUtil.IsStrictSubdomain(childName, DnsNameUtil.NormalizeFqdn(r.Name)))
            .GroupBy(r => DnsNameUtil.NormalizeFqdn(r.Name)))
        {
            List<DnsResourceRecord> dnames = dnameGroup.ToList();
            List<DnsResourceRecord> dnameSigs = answers
                .Where(r => r.RawClass == 1 &&
                            TryGetRrsigTypeCovered(r, out ushort coveredType) &&
                            coveredType == 39 &&
                            DnsNameUtil.NormalizeFqdn(r.Name) == dnameGroup.Key)
                .ToList();

            if (VerifyRrSetWithTrustedKeys(dnames, dnameSigs, parentTrust.ZoneName, parentTrust.Dnskeys, nowUnix))
            {
                ttl = dnames.Min(d => d.Ttl);
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Verifies that an RRSet has at least one valid <c>RRSIG</c> signed by <paramref name="expectedSignerZone"/>
    /// using <paramref name="trustedKeys"/> within its validity timestamp window.
    /// </summary>
    /// <param name="rrSet">Target resource record set.</param>
    /// <param name="sigs">Candidate covering <c>RRSIG</c> records.</param>
    /// <param name="expectedSignerZone">Normalized trusted signer zone name.</param>
    /// <param name="trustedKeys">Validated DNSKEY public keys belonging to <paramref name="expectedSignerZone"/>.</param>
    /// <param name="nowUnix">Current UTC Unix timestamp in seconds.</param>
    /// <returns><see langword="true"/> if at least one RRSIG verifies cryptographically; otherwise <see langword="false"/>.</returns>
    private bool VerifyRrSetWithTrustedKeys(
        IReadOnlyList<DnsResourceRecord> rrSet,
        IReadOnlyList<DnsResourceRecord> sigs,
        string expectedSignerZone,
        IReadOnlyList<DnskeyWithRaw> trustedKeys,
        long nowUnix)
    {
        if (rrSet.Count == 0 || sigs.Count == 0 || trustedKeys.Count == 0)
        {
            return false;
        }

        foreach (DnsResourceRecord sigRr in sigs)
        {
            if (sigRr.ParsedData is not RrsigRecordData sigData) continue;
            string signer = DnsNameUtil.NormalizeFqdn(sigData.Signer);
            if (!string.Equals(signer, expectedSignerZone, StringComparison.Ordinal))
            {
                continue;
            }

            if (VerifySingleRrsig(rrSet, sigData, trustedKeys, nowUnix))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Checks timestamp bounds, canonicalizes the RRSet, and attempts signature verification against matching key tags.
    /// </summary>
    /// <param name="rrSet">Covered resource record set.</param>
    /// <param name="sigData">Covering parsed RRSIG payload.</param>
    /// <param name="trustedKeys">Zone DNSKEY candidates.</param>
    /// <param name="nowUnix">Current UTC Unix timestamp in seconds.</param>
    /// <returns><see langword="true"/> if signature and timestamp verify cleanly.</returns>
    private bool VerifySingleRrsig(
        IReadOnlyList<DnsResourceRecord> rrSet,
        RrsigRecordData sigData,
        IReadOnlyList<DnskeyWithRaw> trustedKeys,
        long nowUnix)
    {
        if (!DnssecCanonicalizer.IsWithinValidityWindow(sigData, nowUnix, _options.ClockSkewSeconds))
        {
            LogRrsigTimestampInvalid(BinaryPrimitives.ReadUInt16BigEndian(sigData.Header18.AsSpan(16, 2)), sigData.Signer);
            return false;
        }

        if (!DnssecCanonicalizer.TryBuildSignedData(rrSet, sigData, out byte[] signedData))
        {
            return false;
        }

        byte alg = sigData.Header18[2];
        ushort keyTag = BinaryPrimitives.ReadUInt16BigEndian(sigData.Header18.AsSpan(16, 2));

        foreach (DnskeyWithRaw key in trustedKeys)
        {
            if (key.Data.Algorithm == alg && key.Data.ComputedKeyTag == keyTag &&
                DnssecCryptoVerifier.VerifyRrsigSignature(key.Data, alg, signedData, sigData.Signature))
            {
                return true;
            }
        }

        return false;
    }


    /// <summary>Builds ordered ancestor domain list from root <c>"."</c> down to <paramref name="domainName"/>.</summary>
    /// <param name="domainName">Target normalized domain name.</param>
    /// <returns>List starting at <c>"."</c> ending at <paramref name="domainName"/>.</returns>
    private static List<string> BuildTopDownHierarchy(string domainName)
    {
        var list = new List<string>();
        string? cursor = domainName;
        while (cursor is not null)
        {
            list.Add(cursor);
            cursor = DnsNameUtil.GetParentDomain(cursor);
        }
        list.Reverse();
        return list;
    }

    /// <summary>Extracts effective negative TTL from the first SOA in <paramref name="authorities"/> or falls back to <paramref name="fallback"/>.</summary>
    /// <param name="authorities">Authority section records.</param>
    /// <param name="fallback">Default fallback TTL in seconds.</param>
    /// <returns>Clamped TTL in seconds.</returns>
    private static uint ExtractSoaOrDefaultTtl(IReadOnlyList<DnsResourceRecord> authorities, uint fallback)
    {
        DnsResourceRecord? soa = authorities.FirstOrDefault(a => a.Type == 6 && a.ParsedData is SoaRecordData);
        if (soa?.ParsedData is SoaRecordData soaData)
        {
            return Math.Min(Math.Min(soa.Ttl, soaData.Minimum), fallback);
        }
        return fallback;
    }

    private static bool TryGetRrsigTypeCovered(DnsResourceRecord rr, out ushort typeCovered)
    {
        if (rr.Type == 46 && rr.ParsedData is RrsigRecordData sig && sig.Header18.Length == 18)
        {
            typeCovered = BinaryPrimitives.ReadUInt16BigEndian(sig.Header18.AsSpan(0, 2));
            return true;
        }

        typeCovered = 0;
        return false;
    }


    /// <summary>Adds a millisecond duration to a tick counter without risking signed 64-bit overflow.</summary>
    private static long AddTickDurationClamped(long baseTicks, long durationMs)
    {
        if (durationMs <= 0)
        {
            return baseTicks;
        }
        return long.MaxValue - baseTicks <= durationMs ? long.MaxValue : baseTicks + durationMs;
    }

    private uint ClampTrustTtlSeconds(uint ttl, uint maxSeconds)
    {
        if (maxSeconds == 0)
        {
            return 0;
        }

        uint floor = Math.Min(_options.MinRecordTtlSeconds, maxSeconds);
        return Math.Clamp(ttl, floor, maxSeconds);
    }

    private void StoreZoneTrustEntry(string zoneName, ZoneTrustEntry entry)
    {
        int maxZoneTrustEntries = Math.Max(100, _options.MaxZoneTrustCacheEntries);
        if (_zoneTrustCache.Count >= maxZoneTrustEntries && !_zoneTrustCache.ContainsKey(zoneName))
        {
            long now = Environment.TickCount64;
            foreach (KeyValuePair<string, ZoneTrustEntry> kvp in _zoneTrustCache)
            {
                if (kvp.Key != "." && now >= kvp.Value.ExpiresAtTicks)
                {
                    _zoneTrustCache.TryRemove(kvp);
                }
            }

            if (_zoneTrustCache.Count >= maxZoneTrustEntries)
            {
                int targetRemove = Math.Min(2000, _zoneTrustCache.Count / 10);
                int removed = 0;
                foreach (KeyValuePair<string, ZoneTrustEntry> kvp in _zoneTrustCache)
                {
                    if (removed >= targetRemove)
                    {
                        break;
                    }

                    if (kvp.Key != "." && _zoneTrustCache.TryRemove(kvp))
                    {
                        removed++;
                    }
                }
            }
        }

        _zoneTrustCache[zoneName] = entry;
    }

    /// <summary>Pairs parsed <see cref="DnskeyRecordData"/> with its raw wire RDATA bytes for DS hashing.</summary>
    private sealed record DnskeyWithRaw(DnskeyRecordData Data, byte[] RawRData);

    /// <summary>Cached cryptographic trust anchor state for an evaluated zone cut.</summary>
    private sealed record ZoneTrustEntry(
        string ZoneName,
        DnssecStatus Status,
        IReadOnlyList<DnskeyWithRaw> Dnskeys,
        long ExpiresAtTicks);
}
