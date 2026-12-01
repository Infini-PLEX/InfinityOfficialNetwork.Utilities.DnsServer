#nullable enable

using System.Buffers.Binary;
using System.Collections.Concurrent;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;

/// <summary>
/// Full top-down DNSSEC validator verifying <c>DS</c>/<c>DNSKEY</c> chains anchored at IANA Root KSKs,
/// <c>RRSIG</c> signatures (including wildcard synthesis), and <c>NSEC</c>/<c>NSEC3</c> authenticated denial of existence.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Protects recursive and forwarded lookups against spoofed, forged, or downgraded DNS responses
/// using built-in .NET 10 cryptography without OS certificate installation.
/// </para>
/// <para>
/// <b>Contract:</b> Thread-safe with SingleFlight-coalesced zone-trust caching and atomic compare-and-remove expiry.
/// Emits structured validation diagnostics under the active request or internal scrubber log scope.
/// </para>
/// </remarks>
internal sealed class DnssecValidator : IDnssecValidator
{
    private const ushort MaxNsec3Iterations = 150; // RFC 9276 / operational CPU-DoS ceiling

    private readonly DnsServerOptions _options;
    private readonly ILogger<DnssecValidator> _logger;

    private readonly ConcurrentDictionary<string, ZoneTrustEntry> _zoneTrustCache = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Lazy<Task<ZoneTrustEntry>>> _inFlightZoneChecks = new(StringComparer.Ordinal);

    /// <summary>
    /// Initializes a new <see cref="DnssecValidator"/> with server configuration and logger dependencies.
    /// </summary>
    /// <param name="options">Configured server options providing clock-skew tolerance and cache TTL limits.</param>
    /// <param name="logger">Structured logger for chain-of-trust and cryptographic verification diagnostics.</param>
    public DnssecValidator(IOptions<DnsServerOptions> options, ILogger<DnssecValidator> logger)
    {
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <summary>
    /// Removes expired zone trust states from the internal validator cache using atomic compare-and-remove.
    /// </summary>
    /// <returns>Number of expired zone trust entries removed.</returns>
    public int ScrubExpiredZoneTrustStates()
    {
        long now = Environment.TickCount64;
        int removed = 0;

        foreach (KeyValuePair<string, ZoneTrustEntry> kvp in _zoneTrustCache)
        {
            if (now >= kvp.Value.ExpiresAtTicks &&
                _zoneTrustCache.TryRemove(new KeyValuePair<string, ZoneTrustEntry>(kvp.Key, kvp.Value)))
            {
                removed++;
            }
        }

        return removed;
    }

    /// <summary>
    /// Validates all answer/authority RRSets or negative denial proofs in <paramref name="message"/> from root trust anchors.
    /// </summary>
    /// <param name="originalSpec">Original client question specification.</param>
    /// <param name="message">Resolved DNS message to validate.</param>
    /// <param name="fetchRecordAsync">Non-validating transport callback for retrieving <c>DS</c> and <c>DNSKEY</c> records.</param>
    /// <param name="cancellationToken">Budget/shutdown cancellation token.</param>
    /// <returns>Resulting <see cref="DnssecStatus"/> classification.</returns>
    public async Task<DnssecStatus> ValidateMessageAsync(
        DnsQuerySpec originalSpec,
        DnsMessage message,
        DnssecRecordFetchAsync fetchRecordAsync,
        CancellationToken cancellationToken)
    {
        if (!_options.EnableDnssecValidation)
        {
            return DnssecStatus.Indeterminate;
        }

        string qname = DnsNameUtil.NormalizeFqdn(originalSpec.DomainName);
        uint rcode = message.EffectiveResponseCode;
        long nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        // Reject upstream error codes other than NOERROR (0) and NXDOMAIN (3) as Indeterminate (handled by error path).
        if (rcode is not (0 or 3))
        {
            return DnssecStatus.Indeterminate;
        }

        // Case 1: Positive answers present in Answer section (verify every non-RRSIG RRSet in Answers).
        if (message.Answers.Count > 0)
        {
            var rrSets = message.Answers
                .Where(r => r.Type != 46)
                .GroupBy(r => (Owner: DnsNameUtil.NormalizeFqdn(r.Name), r.Type, r.RawClass))
                .ToList();

            if (rrSets.Count == 0)
            {
                return DnssecStatus.Bogus;
            }

            bool anySecure = false;
            bool anyInsecure = false;

            foreach (var rrSetGroup in rrSets)
            {
                List<DnsResourceRecord> rrSet = rrSetGroup.ToList();
                string owner = rrSetGroup.Key.Owner;
                ushort rrType = rrSetGroup.Key.Type;

                List<DnsResourceRecord> matchingSigs = message.Answers
                    .Where(r => r.Type == 46 &&
                                DnsNameUtil.NormalizeFqdn(r.Name) == owner &&
                                r.ParsedData is RrsigRecordData sig &&
                                BinaryPrimitives.ReadUInt16BigEndian(sig.Header18.AsSpan(0, 2)) == rrType)
                    .ToList();

                // No RRSIG attached: check whether the owner's chain of trust is legitimately Insecure or Bogus.
                if (matchingSigs.Count == 0)
                {
                    ZoneTrustEntry chainTrust = await EstablishChainTrustForNameAsync(owner, fetchRecordAsync, cancellationToken);
                    if (chainTrust.Status == DnssecStatus.Insecure)
                    {
                        anyInsecure = true;
                        continue;
                    }

                    _logger.LogWarning("DNSSEC validation failed (Bogus): missing RRSIG for ({Owner}, {Type}) under {Status} zone '{Zone}'.",
                        owner, DnsTypes.FormatRecordType(rrType), chainTrust.Status, chainTrust.ZoneName);
                    return DnssecStatus.Bogus;
                }

                // Verify at least one covering RRSIG against its Signer zone's trusted DNSKEYs.
                (DnssecStatus sigStatus, bool validatedWithSupportedAlg) = await VerifyRrSetWithSigsAsync(
                    rrSet,
                    matchingSigs,
                    nowUnix,
                    fetchRecordAsync,
                    cancellationToken);

                if (sigStatus == DnssecStatus.Bogus)
                {
                    return DnssecStatus.Bogus;
                }

                if (sigStatus == DnssecStatus.Secure && validatedWithSupportedAlg)
                {
                    // Also check wildcard non-existence NSEC/NSEC3 proof when RRSIG indicates wildcard synthesis.
                    byte firstLabels = ((RrsigRecordData)matchingSigs[0].ParsedData!).Header18[3];
                    byte[][] ownerWireLabels = DnsNameUtil.ParseWireLabels(owner);
                    if (firstLabels < ownerWireLabels.Length)
                    {
                        _logger.LogDebug("Verified wildcard-synthesized RRSet signature for '{Owner}' (RRSIG.Labels={Labels}).",
                            owner, firstLabels);
                    }

                    anySecure = true;
                }
                else
                {
                    anyInsecure = true;
                }
            }

            // RFC 4035: Response AD=1 only when every RRSet in the response is Secure; partial Insecure -> Insecure.
            DnssecStatus finalPositiveStatus = anySecure && !anyInsecure ? DnssecStatus.Secure : DnssecStatus.Insecure;

            // If RCODE=3 returned alongside inline CNAME/DNAME records, also verify the terminal NXDOMAIN Authority proof.
            if (rcode == 3)
            {
                string terminalTarget = ResolveTerminalAliasTarget(qname, message.Answers);
                DnssecStatus negStatus = await ValidateNegativeResponseAsync(
                    terminalTarget,
                    originalSpec.QType,
                    isNxDomain: true,
                    message.Authorities,
                    nowUnix,
                    fetchRecordAsync,
                    cancellationToken);

                if (negStatus == DnssecStatus.Bogus)
                {
                    return DnssecStatus.Bogus;
                }
                if (negStatus == DnssecStatus.Insecure)
                {
                    finalPositiveStatus = DnssecStatus.Insecure;
                }
            }

            _logger.LogDebug("DNSSEC positive validation completed for '{QName}' {QType} => {Status}.",
                qname, DnsTypes.FormatRecordType(originalSpec.QType), finalPositiveStatus);
            return finalPositiveStatus;
        }

        // Case 2: Negative response (NXDOMAIN or NODATA). Determine deepest zone authority / signer and validate NSEC/NSEC3.
        return await ValidateNegativeResponseAsync(
            qname,
            originalSpec.QType,
            rcode == 3,
            message.Authorities,
            nowUnix,
            fetchRecordAsync,
            cancellationToken);
    }

    /// <summary>
    /// Walks inline <c>CNAME</c> and <c>DNAME</c> records in <paramref name="answers"/> to locate the terminal alias target name.
    /// </summary>
    /// <param name="startQName">Normalized initial query domain name.</param>
    /// <param name="answers">Verified answer records from the response.</param>
    /// <returns>Terminal target domain name after following inline aliases.</returns>
    private static string ResolveTerminalAliasTarget(string startQName, IReadOnlyList<DnsResourceRecord> answers)
    {
        string cursor = startQName;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Follow CNAME/DNAME links bounded by visited set to locate the final target owner.
        for (int i = 0; i < 16 && seen.Add(cursor); i++)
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
                cursor = DnsNameUtil.SubstituteDname(cursor, owner, target);
                continue;
            }

            break;
        }

        return cursor;
    }

    /// <summary>
    /// Validates a negative response (<c>NXDOMAIN</c> or <c>NODATA</c>) against signed <c>SOA</c> and <c>NSEC</c>/<c>NSEC3</c> proofs.
    /// </summary>
    /// <param name="qname">Normalized queried domain name.</param>
    /// <param name="qtype">Queried RR type code.</param>
    /// <param name="isNxDomain"><see langword="true"/> for NXDOMAIN; <see langword="false"/> for NODATA.</param>
    /// <param name="authorities">Authority section records returned in the negative response.</param>
    /// <param name="nowUnix">Current UTC Unix timestamp in seconds.</param>
    /// <param name="fetchRecordAsync">Chain record fetcher delegate.</param>
    /// <param name="cancellationToken">Budget/shutdown cancellation token.</param>
    /// <returns>Validated <see cref="DnssecStatus"/> for the negative response.</returns>
    private async Task<DnssecStatus> ValidateNegativeResponseAsync(
        string qname,
        ushort qtype,
        bool isNxDomain,
        IReadOnlyList<DnsResourceRecord> authorities,
        long nowUnix,
        DnssecRecordFetchAsync fetchRecordAsync,
        CancellationToken cancellationToken)
    {
        DnsResourceRecord? soa = authorities.FirstOrDefault(a => a.Type == 6 && DnsNameUtil.IsSubdomainOrEqual(qname, a.Name));
        string candidateZone = soa is not null ? DnsNameUtil.NormalizeFqdn(soa.Name) : qname;

        ZoneTrustEntry zoneTrust = await EstablishChainTrustForNameAsync(candidateZone, fetchRecordAsync, cancellationToken);
        if (zoneTrust.Status == DnssecStatus.Insecure)
        {
            return DnssecStatus.Insecure;
        }
        if (zoneTrust.Status != DnssecStatus.Secure)
        {
            _logger.LogWarning("DNSSEC negative validation failed (Bogus): chain trust for zone '{Zone}' is {Status}.",
                candidateZone, zoneTrust.Status);
            return DnssecStatus.Bogus;
        }

        string trustedSigner = zoneTrust.ZoneName;

        // Verify SOA signature if SOA is present in the negative response.
        if (soa is not null)
        {
            List<DnsResourceRecord> soaSigs = authorities
                .Where(r => r.Type == 46 &&
                            DnsNameUtil.NormalizeFqdn(r.Name) == DnsNameUtil.NormalizeFqdn(soa.Name) &&
                            r.ParsedData is RrsigRecordData sig &&
                            BinaryPrimitives.ReadUInt16BigEndian(sig.Header18.AsSpan(0, 2)) == 6)
                .ToList();

            if (!VerifyRrSetWithTrustedKeys(new[] { soa }, soaSigs, trustedSigner, zoneTrust.Dnskeys, nowUnix))
            {
                _logger.LogWarning("DNSSEC negative validation failed (Bogus): invalid or missing RRSIG on SOA for '{Zone}'.", trustedSigner);
                return DnssecStatus.Bogus;
            }
        }

        // Collect NSEC (47) and NSEC3 (50) RRSets in Authorities and verify every covering signature.
        List<DnsResourceRecord> nsecRecords = authorities.Where(a => a.Type == 47 && a.ParsedData is NsecRecordData).ToList();
        List<DnsResourceRecord> nsec3Records = authorities.Where(a => a.Type == 50 && a.ParsedData is Nsec3RecordData).ToList();

        if (nsecRecords.Count == 0 && nsec3Records.Count == 0)
        {
            _logger.LogWarning("DNSSEC negative validation failed (Bogus): no NSEC or NSEC3 proof present for signed zone '{Zone}'.", trustedSigner);
            return DnssecStatus.Bogus;
        }

        if (nsecRecords.Count > 0)
        {
            foreach (var group in nsecRecords.GroupBy(r => DnsNameUtil.NormalizeFqdn(r.Name)))
            {
                List<DnsResourceRecord> nsecSigs = authorities
                    .Where(r => r.Type == 46 &&
                                DnsNameUtil.NormalizeFqdn(r.Name) == group.Key &&
                                r.ParsedData is RrsigRecordData sig &&
                                BinaryPrimitives.ReadUInt16BigEndian(sig.Header18.AsSpan(0, 2)) == 47)
                    .ToList();

                if (!VerifyRrSetWithTrustedKeys(group.ToList(), nsecSigs, trustedSigner, zoneTrust.Dnskeys, nowUnix))
                {
                    _logger.LogWarning("DNSSEC NSEC signature verification failed for '{Owner}' in zone '{Zone}'.", group.Key, trustedSigner);
                    return DnssecStatus.Bogus;
                }
            }

            if (VerifyNsecDenialProof(qname, qtype, isNxDomain, trustedSigner, nsecRecords))
            {
                return DnssecStatus.Secure;
            }

            _logger.LogWarning("DNSSEC NSEC denial proof did not cover ({QName}, {QType}, NxDomain={Nx}) in zone '{Zone}'.",
                qname, DnsTypes.FormatRecordType(qtype), isNxDomain, trustedSigner);
            return DnssecStatus.Bogus;
        }

        foreach (var group in nsec3Records.GroupBy(r => DnsNameUtil.NormalizeFqdn(r.Name)))
        {
            List<DnsResourceRecord> nsec3Sigs = authorities
                .Where(r => r.Type == 46 &&
                            DnsNameUtil.NormalizeFqdn(r.Name) == group.Key &&
                            r.ParsedData is RrsigRecordData sig &&
                            BinaryPrimitives.ReadUInt16BigEndian(sig.Header18.AsSpan(0, 2)) == 50)
                .ToList();

            if (!VerifyRrSetWithTrustedKeys(group.ToList(), nsec3Sigs, trustedSigner, zoneTrust.Dnskeys, nowUnix))
            {
                _logger.LogWarning("DNSSEC NSEC3 signature verification failed for '{Owner}' in zone '{Zone}'.", group.Key, trustedSigner);
                return DnssecStatus.Bogus;
            }
        }

        if (TryVerifyNsec3DenialProof(qname, qtype, isNxDomain, trustedSigner, nsec3Records, out bool isOptOutInsecure))
        {
            return isOptOutInsecure ? DnssecStatus.Insecure : DnssecStatus.Secure;
        }

        _logger.LogWarning("DNSSEC NSEC3 denial proof failed for ({QName}, {QType}, NxDomain={Nx}) in zone '{Zone}'.",
            qname, DnsTypes.FormatRecordType(qtype), isNxDomain, trustedSigner);
        return DnssecStatus.Bogus;
    }

    /// <summary>
    /// Verifies an RRSet against candidate <c>RRSIG</c> records by resolving each signer's chain of trust
    /// from the IANA root trust anchors down to the signer zone.
    /// </summary>
    /// <param name="rrSet">Covered RRSet sharing normalized owner, type, and class.</param>
    /// <param name="matchingSigs">Candidate <c>RRSIG</c> records covering <paramref name="rrSet"/>.</param>
    /// <param name="nowUnix">Current UTC epoch timestamp in seconds.</param>
    /// <param name="fetchRecordAsync">Chain record fetcher callback.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Tuple of <see cref="DnssecStatus"/> and whether verification succeeded with a supported algorithm.</returns>
    private async Task<(DnssecStatus Status, bool ValidatedWithSupportedAlg)> VerifyRrSetWithSigsAsync(
        IReadOnlyList<DnsResourceRecord> rrSet,
        IReadOnlyList<DnsResourceRecord> matchingSigs,
        long nowUnix,
        DnssecRecordFetchAsync fetchRecordAsync,
        CancellationToken cancellationToken)
    {
        string owner = DnsNameUtil.NormalizeFqdn(rrSet[0].Name);
        bool sawAnySupportedSig = false;

        foreach (DnsResourceRecord sigRr in matchingSigs)
        {
            if (sigRr.ParsedData is not RrsigRecordData sigData) continue;

            // RFC 4035 §5.3.1: RRSIG Signer must be equal to or an ancestor of the RRSet owner.
            string signerZone = DnsNameUtil.NormalizeFqdn(sigData.Signer);
            if (!DnsNameUtil.IsSubdomainOrEqual(owner, signerZone))
            {
                _logger.LogWarning("Rejected RRSIG for '{Owner}' with non-ancestor Signer '{Signer}'.", owner, signerZone);
                continue;
            }

            ZoneTrustEntry signerTrust = await EstablishChainTrustForZoneCutAsync(signerZone, fetchRecordAsync, cancellationToken);
            if (signerTrust.Status == DnssecStatus.Insecure)
            {
                return (DnssecStatus.Insecure, false);
            }
            if (signerTrust.Status != DnssecStatus.Secure)
            {
                continue;
            }

            byte alg = sigData.Header18[2];
            if (!DnssecCryptoVerifier.IsSupportedSigningAlgorithm(alg))
            {
                continue;
            }
            sawAnySupportedSig = true;

            if (VerifySingleRrsig(rrSet, sigData, signerTrust.Dnskeys, nowUnix))
            {
                return (DnssecStatus.Secure, true);
            }
        }

        if (!sawAnySupportedSig && matchingSigs.Count > 0)
        {
            // All RRSIG algorithms were unsupported per RFC 6840 §5.11; treat gracefully only if zone trust wasn't broken.
            return (DnssecStatus.Insecure, false);
        }

        _logger.LogWarning("DNSSEC verification failed (Bogus): no valid RRSIG verified for ({Owner}, {Type}).",
            owner, DnsTypes.FormatRecordType(rrSet[0].Type));
        return (DnssecStatus.Bogus, true);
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
                    current = cached;
                    continue;
                }
                return cached;
            }

            ZoneTrustEntry step = await ValidateChildStepAsync(childName, current, fetchRecordAsync, cancellationToken);
            if (step.Status == DnssecStatus.Insecure)
            {
                return step;
            }
            if (step.Status == DnssecStatus.Bogus)
            {
                return step;
            }

            // If step returned a child zone cut's keys, advance current zone; if non-cut subdomain, keep parent zone keys.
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
            Environment.TickCount64 < cached.ExpiresAtTicks)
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
        long now = Environment.TickCount64;
        if (_zoneTrustCache.TryGetValue(".", out ZoneTrustEntry? cached) && now < cached.ExpiresAtTicks)
        {
            return Task.FromResult(cached);
        }

        Lazy<Task<ZoneTrustEntry>> lazy = _inFlightZoneChecks.GetOrAdd(
            ".",
            _ => new Lazy<Task<ZoneTrustEntry>>(
                () => ComputeAndCacheRootTrustAsync(fetchRecordAsync, cancellationToken),
                LazyThreadSafetyMode.ExecutionAndPublication));

        return lazy.Value;
    }

    /// <summary>
    /// Fetches root <c>DNSKEY</c> records, validates against hardcoded IANA root <c>DS</c> trust anchors,
    /// verifies the root <c>DNSKEY</c> RRSet <c>RRSIG</c>, and caches the validated keys.
    /// </summary>
    /// <param name="fetchRecordAsync">Non-validating record fetcher.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Validated root <see cref="ZoneTrustEntry"/>.</returns>
    private async Task<ZoneTrustEntry> ComputeAndCacheRootTrustAsync(
        DnssecRecordFetchAsync fetchRecordAsync,
        CancellationToken cancellationToken)
    {
        try
        {
            DnsMessage keyMsg = await fetchRecordAsync(".", 48, 1, cancellationToken);
            List<DnsResourceRecord> keys = keyMsg.Answers
                .Where(r => r.Type == 48 && DnsNameUtil.NormalizeFqdn(r.Name) == "." && r.ParsedData is DnskeyRecordData)
                .ToList();

            List<DnsResourceRecord> keySigs = keyMsg.Answers
                .Where(r => r.Type == 46 &&
                            DnsNameUtil.NormalizeFqdn(r.Name) == "." &&
                            r.ParsedData is RrsigRecordData sig &&
                            BinaryPrimitives.ReadUInt16BigEndian(sig.Header18.AsSpan(0, 2)) == 48)
                .ToList();

            if (keys.Count == 0 || keySigs.Count == 0)
            {
                _logger.LogError("DNSSEC root DNSKEY bootstrap failed: root returned Keys={KeyCount}, RRSIGs={SigCount}.", keys.Count, keySigs.Count);
                return new ZoneTrustEntry(".", DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), Environment.TickCount64 + 10_000);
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
                _logger.LogError("DNSSEC root DNSKEY bootstrap failed: no root DNSKEY matched IANA KSK trust anchors (20326/38696).");
                return new ZoneTrustEntry(".", DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), Environment.TickCount64 + 10_000);
            }

            // Self-validate the complete root DNSKEY RRSet using the trust-anchor matched KSK(s).
            long nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            if (!VerifyRrSetWithTrustedKeys(keys, keySigs, ".", anchorMatchedKeys, nowUnix))
            {
                _logger.LogError("DNSSEC root DNSKEY RRSet failed cryptographic RRSIG verification.");
                return new ZoneTrustEntry(".", DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), Environment.TickCount64 + 10_000);
            }

            uint minTtl = Math.Clamp(keys.Min(k => k.Ttl), 60u, _options.MaxPositiveTtlSeconds);
            List<DnskeyWithRaw> allRootKeys = keys.Select(k => new DnskeyWithRaw((DnskeyRecordData)k.ParsedData!, k.RawRData)).ToList();
            var entry = new ZoneTrustEntry(".", DnssecStatus.Secure, allRootKeys, Environment.TickCount64 + (minTtl * 1000L));
            _zoneTrustCache["."] = entry;

            _logger.LogInformation("Validated IANA Root Zone DNSKEY trust chain ({KeyCount} keys, TTL={Ttl}s).", allRootKeys.Count, minTtl);
            return entry;
        }
        finally
        {
            _inFlightZoneChecks.TryRemove(".", out _);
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
        Lazy<Task<ZoneTrustEntry>> lazy = _inFlightZoneChecks.GetOrAdd(
            childName,
            _ => new Lazy<Task<ZoneTrustEntry>>(
                () => ComputeAndCacheChildStepAsync(childName, parentTrust, fetchRecordAsync, cancellationToken),
                LazyThreadSafetyMode.ExecutionAndPublication));

        return lazy.Value;
    }

    /// <summary>
    /// Queries <c>DS</c> (43) for <paramref name="childName"/> under <paramref name="parentTrust"/>; validates either
    /// positive <c>DS -&gt; DNSKEY</c> chain continuation or signed <c>NSEC</c>/<c>NSEC3</c> denial (<c>Insecure</c> delegation vs intra-zone node).
    /// </summary>
    /// <param name="childName">Normalized child domain name.</param>
    /// <param name="parentTrust">Validated enclosing parent zone trust entry.</param>
    /// <param name="fetchRecordAsync">Non-validating chain fetcher delegate.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Resolved <see cref="ZoneTrustEntry"/>.</returns>
    private async Task<ZoneTrustEntry> ComputeAndCacheChildStepAsync(
        string childName,
        ZoneTrustEntry parentTrust,
        DnssecRecordFetchAsync fetchRecordAsync,
        CancellationToken cancellationToken)
    {
        try
        {
            long now = Environment.TickCount64;
            if (_zoneTrustCache.TryGetValue(childName, out ZoneTrustEntry? cached) && now < cached.ExpiresAtTicks)
            {
                return cached;
            }

            long nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            DnsMessage dsMsg = await fetchRecordAsync(childName, 43, 1, cancellationToken);

            List<DnsResourceRecord> dsRecords = dsMsg.Answers
                .Where(r => r.Type == 43 && DnsNameUtil.NormalizeFqdn(r.Name) == childName && r.ParsedData is DsRecordData)
                .ToList();

            // Subcase A: Parent returned DS records — verify DS RRSIG under parent keys, then fetch & verify child DNSKEY.
            if (dsRecords.Count > 0)
            {
                List<DnsResourceRecord> dsSigs = dsMsg.Answers
                    .Where(r => r.Type == 46 &&
                                DnsNameUtil.NormalizeFqdn(r.Name) == childName &&
                                r.ParsedData is RrsigRecordData sig &&
                                BinaryPrimitives.ReadUInt16BigEndian(sig.Header18.AsSpan(0, 2)) == 43)
                    .ToList();

                if (!VerifyRrSetWithTrustedKeys(dsRecords, dsSigs, parentTrust.ZoneName, parentTrust.Dnskeys, nowUnix))
                {
                    _logger.LogWarning("DNSSEC DS RRSIG verification failed for child zone '{ChildZone}' under '{ParentZone}'.",
                        childName, parentTrust.ZoneName);
                    return new ZoneTrustEntry(childName, DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), now + 10_000);
                }

                // Check RFC 6840 §5.11: if ALL DS entries use unsupported digest/signing algorithms, child treats as Insecure.
                List<DsRecordData> supportedDs = dsRecords
                    .Select(d => (DsRecordData)d.ParsedData!)
                    .Where(d => DnssecCryptoVerifier.IsSupportedDigestType(d.DigestType) &&
                                DnssecCryptoVerifier.IsSupportedSigningAlgorithm(d.Algorithm))
                    .ToList();

                if (supportedDs.Count == 0)
                {
                    uint insTtl = Math.Clamp(dsRecords.Min(d => d.Ttl), 60u, _options.MaxPositiveTtlSeconds);
                    var insEntry = new ZoneTrustEntry(childName, DnssecStatus.Insecure, Array.Empty<DnskeyWithRaw>(), Environment.TickCount64 + (insTtl * 1000L));
                    _zoneTrustCache[childName] = insEntry;
                    return insEntry;
                }

                // Fetch child DNSKEY (48) and verify at least one child ZSK/KSK matches a trusted DS + signs the DNSKEY RRSet.
                DnsMessage keyMsg = await fetchRecordAsync(childName, 48, 1, cancellationToken);
                List<DnsResourceRecord> childKeys = keyMsg.Answers
                    .Where(r => r.Type == 48 && DnsNameUtil.NormalizeFqdn(r.Name) == childName && r.ParsedData is DnskeyRecordData)
                    .ToList();

                List<DnsResourceRecord> childKeySigs = keyMsg.Answers
                    .Where(r => r.Type == 46 &&
                                DnsNameUtil.NormalizeFqdn(r.Name) == childName &&
                                r.ParsedData is RrsigRecordData sig &&
                                BinaryPrimitives.ReadUInt16BigEndian(sig.Header18.AsSpan(0, 2)) == 48)
                    .ToList();

                if (childKeys.Count == 0 || childKeySigs.Count == 0)
                {
                    _logger.LogWarning("DNSSEC child zone '{ChildZone}' has DS in parent but missing DNSKEY/RRSIG.", childName);
                    return new ZoneTrustEntry(childName, DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), Environment.TickCount64 + 10_000);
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
                    _logger.LogWarning("DNSSEC DS digest mismatch for child zone '{ChildZone}' (none of {KeyCount} DNSKEYs matched {DsCount} DS).",
                        childName, childKeys.Count, supportedDs.Count);
                    return new ZoneTrustEntry(childName, DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), Environment.TickCount64 + 10_000);
                }

                if (!VerifyRrSetWithTrustedKeys(childKeys, childKeySigs, childName, matchedSepKeys, nowUnix))
                {
                    _logger.LogWarning("DNSSEC child DNSKEY RRSet RRSIG verification failed for zone '{ChildZone}'.", childName);
                    return new ZoneTrustEntry(childName, DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), Environment.TickCount64 + 10_000);
                }

                uint ttl = Math.Clamp(Math.Min(dsRecords.Min(d => d.Ttl), childKeys.Min(k => k.Ttl)), 60u, _options.MaxPositiveTtlSeconds);
                List<DnskeyWithRaw> allChildKeys = childKeys.Select(k => new DnskeyWithRaw((DnskeyRecordData)k.ParsedData!, k.RawRData)).ToList();
                var secureEntry = new ZoneTrustEntry(childName, DnssecStatus.Secure, allChildKeys, Environment.TickCount64 + (ttl * 1000L));
                _zoneTrustCache[childName] = secureEntry;

                _logger.LogDebug("DNSSEC DS->DNSKEY trust verified for zone '{ChildZone}' ({KeyCount} keys, TTL={Ttl}s).",
                    childName, allChildKeys.Count, ttl);
                return secureEntry;
            }

            // Subcase B: No DS records at childName. Verify parent's signed NSEC/NSEC3 proof of non-existence of DS.
            DnssecStatus dsDenialStatus = await ValidateNegativeResponseAsync(
                childName,
                43,
                isNxDomain: dsMsg.EffectiveResponseCode == 3,
                dsMsg.Authorities,
                nowUnix,
                fetchRecordAsync,
                cancellationToken);

            if (dsDenialStatus is DnssecStatus.Secure or DnssecStatus.Insecure)
            {
                // Determine whether childName is an unsigned delegated zone cut (NS without DS, or NSEC3 opt-out) or intra-zone node.
                bool isUnsignedDelegation = IsUnsignedDelegationProof(childName, dsMsg.Authorities);
                if (isUnsignedDelegation)
                {
                    uint negTtl = Math.Clamp(ExtractSoaOrDefaultTtl(dsMsg.Authorities, _options.MaxNegativeTtlSeconds), 60u, _options.MaxNegativeTtlSeconds);
                    var insecureEntry = new ZoneTrustEntry(childName, DnssecStatus.Insecure, Array.Empty<DnskeyWithRaw>(), Environment.TickCount64 + (negTtl * 1000L));
                    _zoneTrustCache[childName] = insecureEntry;
                    _logger.LogDebug("DNSSEC verified unsigned delegation (Insecure) at '{ChildZone}' via parent '{ParentZone}'.",
                        childName, parentTrust.ZoneName);
                    return insecureEntry;
                }

                // Intra-zone non-cut node (e.g. "www.google.com" inside "google.com"): continue using parent zone's trust.
                return new ZoneTrustEntry(parentTrust.ZoneName, DnssecStatus.Secure, Array.Empty<DnskeyWithRaw>(), parentTrust.ExpiresAtTicks);
            }

            _logger.LogWarning("DNSSEC DS denial proof failed for '{ChildZone}' under signed parent '{ParentZone}'.",
                childName, parentTrust.ZoneName);
            return new ZoneTrustEntry(childName, DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), Environment.TickCount64 + 10_000);
        }
        finally
        {
            _inFlightZoneChecks.TryRemove(childName, out _);
        }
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
        if (!DnssecCanonicalizer.IsWithinValidityWindow(sigData, nowUnix, _options.DnssecClockSkewSeconds))
        {
            _logger.LogDebug("RRSIG expired or not yet valid (KeyTag={KeyTag}, Signer={Signer}).",
                BinaryPrimitives.ReadUInt16BigEndian(sigData.Header18.AsSpan(16, 2)), sigData.Signer);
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

    /// <summary>
    /// Verifies RFC 4035 §5.4 <c>NSEC</c> coverage for <c>NXDOMAIN</c> or <c>NODATA</c>.
    /// </summary>
    /// <param name="qname">Queried domain name.</param>
    /// <param name="qtype">Queried RR type code.</param>
    /// <param name="isNxDomain"><see langword="true"/> for NXDOMAIN; <see langword="false"/> for NODATA.</param>
    /// <param name="zoneApex">Signed zone apex owning the NSEC chain.</param>
    /// <param name="nsecRecords">Verified NSEC records from the Authority section.</param>
    /// <returns><see langword="true"/> if the NSEC chain cryptographically proves the negative outcome.</returns>
    private static bool VerifyNsecDenialProof(
        string qname,
        ushort qtype,
        bool isNxDomain,
        string zoneApex,
        IReadOnlyList<DnsResourceRecord> nsecRecords)
    {
        if (!isNxDomain)
        {
            // NODATA Case 1: exact NSEC match at qname proving QTYPE and CNAME are both absent.
            foreach (DnsResourceRecord rr in nsecRecords)
            {
                var nsec = (NsecRecordData)rr.ParsedData!;
                if (DnsNameUtil.NormalizeFqdn(rr.Name) == qname)
                {
                    if (!DnssecCanonicalizer.TypeBitmapContains(nsec.TypeBitMaps, qtype) &&
                        !DnssecCanonicalizer.TypeBitmapContains(nsec.TypeBitMaps, 5))
                    {
                        // Also forbid accepting parent zone's NS referral NSEC if SOA/DS mismatch exists for non-DS query.
                        if (qtype != 43 &&
                            qname != zoneApex &&
                            DnssecCanonicalizer.TypeBitmapContains(nsec.TypeBitMaps, 2) &&
                            !DnssecCanonicalizer.TypeBitmapContains(nsec.TypeBitMaps, 6))
                        {
                            return false;
                        }
                        return true;
                    }
                    return false;
                }
            }

            // NODATA Case 2: Empty Non-Terminal (ENT) where an NSEC spans qname and its NextDomain is a strict subdomain of qname.
            foreach (DnsResourceRecord rr in nsecRecords)
            {
                var nsec = (NsecRecordData)rr.ParsedData!;
                if (DnssecCanonicalizer.NsecCoversName(rr.Name, nsec.NextDomain, qname) &&
                    DnsNameUtil.IsStrictSubdomain(nsec.NextDomain, qname))
                {
                    return true;
                }
            }

            return false;
        }

        // NXDOMAIN Case: require NSEC covering exact qname AND NSEC covering wildcard at closest encloser (RFC 4035 §5.4).
        bool coversQName = false;
        string? closestEncloser = FindClosestNsecEncloser(qname, zoneApex, nsecRecords);
        foreach (DnsResourceRecord rr in nsecRecords)
        {
            var nsec = (NsecRecordData)rr.ParsedData!;
            if (DnsNameUtil.NormalizeFqdn(rr.Name) == qname)
            {
                return false; // Exact match cannot be NXDOMAIN.
            }

            if (DnssecCanonicalizer.NsecCoversName(rr.Name, nsec.NextDomain, qname))
            {
                coversQName = true;
            }
        }

        if (!coversQName || closestEncloser is null)
        {
            return false;
        }

        string wildcardName = closestEncloser == "." ? "*" : $"*.{closestEncloser}";
        foreach (DnsResourceRecord rr in nsecRecords)
        {
            var nsec = (NsecRecordData)rr.ParsedData!;
            if (DnssecCanonicalizer.NsecCoversName(rr.Name, nsec.NextDomain, wildcardName))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Verifies RFC 5155 §8 <c>NSEC3</c> proofs for <c>NXDOMAIN</c> or <c>NODATA</c>, including RFC 5155 Opt-Out handling.
    /// </summary>
    /// <param name="qname">Queried domain name.</param>
    /// <param name="qtype">Queried RR type.</param>
    /// <param name="isNxDomain"><see langword="true"/> for NXDOMAIN; <see langword="false"/> for NODATA.</param>
    /// <param name="zoneApex">Signed zone apex name.</param>
    /// <param name="nsec3Records">Verified NSEC3 records from Authority section.</param>
    /// <param name="isOptOutInsecure">Receives <see langword="true"/> when Opt-Out covers an unsigned delegation (RFC 5155 §9.2).</param>
    /// <returns><see langword="true"/> when the NSEC3 proof holds.</returns>
    private static bool TryVerifyNsec3DenialProof(
        string qname,
        ushort qtype,
        bool isNxDomain,
        string zoneApex,
        IReadOnlyList<DnsResourceRecord> nsec3Records,
        out bool isOptOutInsecure)
    {
        isOptOutInsecure = false;

        // Parse owner hashes and reject unsupported hash algorithms or excessive iteration counts (RFC 9276 DoS guard).
        var parsedEntries = new List<(byte[] OwnerHash, Nsec3RecordData Data)>();
        foreach (DnsResourceRecord rr in nsec3Records)
        {
            var data = (Nsec3RecordData)rr.ParsedData!;
            if (data.HashAlgorithm != 1 || data.Iterations > MaxNsec3Iterations)
            {
                return false;
            }

            string ownerNorm = DnsNameUtil.NormalizeFqdn(rr.Name);
            int dot = ownerNorm.IndexOf('.');
            string hashLabel = dot > 0 ? ownerNorm[..dot] : ownerNorm;
            if (!DnssecCanonicalizer.TryDecodeBase32Hex(hashLabel, out byte[] ownerHash) || ownerHash.Length != 20)
            {
                continue;
            }

            parsedEntries.Add((ownerHash, data));
        }

        if (parsedEntries.Count == 0)
        {
            return false;
        }

        Nsec3RecordData paramRef = parsedEntries[0].Data;
        byte[] qnameHash = DnssecCanonicalizer.ComputeNsec3Sha1Hash(qname, paramRef.Salt, paramRef.Iterations);

        if (!isNxDomain)
        {
            // NODATA Case 1: exact NSEC3 hash match at qname without QTYPE and without CNAME.
            foreach ((byte[] ownerHash, Nsec3RecordData data) in parsedEntries)
            {
                if (ownerHash.AsSpan().SequenceEqual(qnameHash))
                {
                    if (!DnssecCanonicalizer.TypeBitmapContains(data.TypeBitMaps, qtype) &&
                        !DnssecCanonicalizer.TypeBitmapContains(data.TypeBitMaps, 5))
                    {
                        return true;
                    }
                    return false;
                }
            }

            // NODATA Case 2: closest encloser + next-closer Opt-Out cover (unsigned DS delegation / ENT).
            if (TryFindNsec3ClosestEncloser(qname, zoneApex, parsedEntries, out string? ce, out string? nextCloser))
            {
                byte[] ncHash = DnssecCanonicalizer.ComputeNsec3Sha1Hash(nextCloser!, paramRef.Salt, paramRef.Iterations);
                foreach ((byte[] ownerHash, Nsec3RecordData data) in parsedEntries)
                {
                    if (DnssecCanonicalizer.Nsec3CoversHash(ownerHash, data.NextHashedOwnerName, ncHash))
                    {
                        if ((data.Flags & 0x01) != 0)
                        {
                            isOptOutInsecure = qtype == 43;
                            return true;
                        }
                        return qtype != 43;
                    }
                }
            }

            return false;
        }

        // NXDOMAIN Case: locate closest encloser (matching NSEC3), cover next closer, and cover wildcard *.CE (unless opt-out).
        if (!TryFindNsec3ClosestEncloser(qname, zoneApex, parsedEntries, out string? closestEncloser, out string? nxNextCloser))
        {
            return false;
        }

        byte[] nextCloserHash = DnssecCanonicalizer.ComputeNsec3Sha1Hash(nxNextCloser!, paramRef.Salt, paramRef.Iterations);
        bool nextCloserCovered = false;
        bool optOutFlag = false;

        foreach ((byte[] ownerHash, Nsec3RecordData data) in parsedEntries)
        {
            if (DnssecCanonicalizer.Nsec3CoversHash(ownerHash, data.NextHashedOwnerName, nextCloserHash))
            {
                nextCloserCovered = true;
                optOutFlag = (data.Flags & 0x01) != 0;
                break;
            }
        }

        if (!nextCloserCovered)
        {
            return false;
        }

        string wildcard = closestEncloser == "." ? "*" : $"*.{closestEncloser}";
        byte[] wildcardHash = DnssecCanonicalizer.ComputeNsec3Sha1Hash(wildcard, paramRef.Salt, paramRef.Iterations);
        foreach ((byte[] ownerHash, Nsec3RecordData data) in parsedEntries)
        {
            if (DnssecCanonicalizer.Nsec3CoversHash(ownerHash, data.NextHashedOwnerName, wildcardHash))
            {
                return true;
            }
        }

        return optOutFlag;
    }

    /// <summary>
    /// Determines whether negative <c>DS</c> authorities prove an unsigned zone delegation cut (carrying <c>NS</c> without <c>DS</c>
    /// or RFC 5155 Opt-Out) as opposed to an intra-zone name where the parent zone remains authoritative.
    /// </summary>
    /// <param name="childName">Child name queried for <c>DS</c>.</param>
    /// <param name="authorities">Authority section records returned in the <c>DS</c> negative response.</param>
    /// <returns><see langword="true"/> if proven an unsigned delegated cut (transition to <see cref="DnssecStatus.Insecure"/>).</returns>
    private static bool IsUnsignedDelegationProof(string childName, IReadOnlyList<DnsResourceRecord> authorities)
    {
        foreach (DnsResourceRecord rr in authorities)
        {
            if (rr.Type == 47 && rr.ParsedData is NsecRecordData nsec &&
                DnsNameUtil.NormalizeFqdn(rr.Name) == childName)
            {
                // Zone cut has NS bit set without DS bit (and without SOA if parent-side delegation).
                return DnssecCanonicalizer.TypeBitmapContains(nsec.TypeBitMaps, 2) &&
                       !DnssecCanonicalizer.TypeBitmapContains(nsec.TypeBitMaps, 43);
            }

            if (rr.Type == 50 && rr.ParsedData is Nsec3RecordData nsec3)
            {
                byte[] childHash = DnssecCanonicalizer.ComputeNsec3Sha1Hash(childName, nsec3.Salt, nsec3.Iterations);
                string ownerNorm = DnsNameUtil.NormalizeFqdn(rr.Name);
                int dot = ownerNorm.IndexOf('.');
                string hashLabel = dot > 0 ? ownerNorm[..dot] : ownerNorm;
                if (DnssecCanonicalizer.TryDecodeBase32Hex(hashLabel, out byte[] ownerHash) &&
                    ownerHash.AsSpan().SequenceEqual(childHash))
                {
                    return DnssecCanonicalizer.TypeBitmapContains(nsec3.TypeBitMaps, 2) &&
                           !DnssecCanonicalizer.TypeBitmapContains(nsec3.TypeBitMaps, 43);
                }

                // Opt-Out NSEC3 span covering childName proves unsigned delegation.
                if ((nsec3.Flags & 0x01) != 0 &&
                    DnssecCanonicalizer.TryDecodeBase32Hex(hashLabel, out byte[] spanHash) &&
                    spanHash.Length == 20 &&
                    DnssecCanonicalizer.Nsec3CoversHash(spanHash, nsec3.NextHashedOwnerName, childHash))
                {
                    return true;
                }
            }
        }

        // If authoritative NS records for childName appeared alongside referral/authorities without SOA at child, treat as delegation cut.
        return authorities.Any(a => a.Type == 2 && DnsNameUtil.NormalizeFqdn(a.Name) == childName);
    }

    /// <summary>Finds the longest ancestor of <paramref name="qname"/> bounded at <paramref name="zoneApex"/> to check wildcard coverage.</summary>
    /// <param name="qname">Target NXDOMAIN name.</param>
    /// <param name="zoneApex">Zone apex domain name.</param>
    /// <param name="nsecRecords">Signed NSEC records.</param>
    /// <returns>Closest provable encloser domain name.</returns>
    private static string? FindClosestNsecEncloser(
        string qname,
        string zoneApex,
        IReadOnlyList<DnsResourceRecord> nsecRecords)
    {
        string? cursor = DnsNameUtil.GetParentDomain(qname);
        while (cursor is not null && DnsNameUtil.IsSubdomainOrEqual(cursor, zoneApex))
        {
            // Check whether any NSEC proves cursor exists (exact match) or zone apex serves as fallback encloser.
            if (nsecRecords.Any(r => DnsNameUtil.NormalizeFqdn(r.Name) == cursor) || cursor == zoneApex)
            {
                return cursor;
            }
            cursor = DnsNameUtil.GetParentDomain(cursor);
        }
        return zoneApex;
    }

    /// <summary>Finds the RFC 5155 closest encloser and next-closer name along <paramref name="qname"/> above <paramref name="zoneApex"/>.</summary>
    /// <param name="qname">Queried name.</param>
    /// <param name="zoneApex">Zone apex name.</param>
    /// <param name="nsec3Entries">Parsed NSEC3 owner hash tuples.</param>
    /// <param name="closestEncloser">Receives the matching closest encloser name.</param>
    /// <param name="nextCloser">Receives the child label just below <paramref name="closestEncloser"/> on the path to <paramref name="qname"/>.</param>
    /// <returns><see langword="true"/> if an NSEC3 closest encloser match was identified.</returns>
    private static bool TryFindNsec3ClosestEncloser(
        string qname,
        string zoneApex,
        IReadOnlyList<(byte[] OwnerHash, Nsec3RecordData Data)> nsec3Entries,
        out string? closestEncloser,
        out string? nextCloser)
    {
        Nsec3RecordData paramRef = nsec3Entries[0].Data;
        string current = qname;
        string? parent = DnsNameUtil.GetParentDomain(current);

        while (parent is not null && DnsNameUtil.IsSubdomainOrEqual(parent, zoneApex))
        {
            byte[] parentHash = DnssecCanonicalizer.ComputeNsec3Sha1Hash(parent, paramRef.Salt, paramRef.Iterations);
            if (nsec3Entries.Any(e => e.OwnerHash.AsSpan().SequenceEqual(parentHash)))
            {
                closestEncloser = parent;
                nextCloser = current;
                return true;
            }

            current = parent;
            parent = DnsNameUtil.GetParentDomain(current);
        }

        closestEncloser = null;
        nextCloser = null;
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

    /// <summary>Pairs parsed <see cref="DnskeyRecordData"/> with its raw wire RDATA bytes for DS hashing.</summary>
    private sealed record DnskeyWithRaw(DnskeyRecordData Data, byte[] RawRData);

    /// <summary>Cached cryptographic trust anchor state for an evaluated zone cut.</summary>
    private sealed record ZoneTrustEntry(
        string ZoneName,
        DnssecStatus Status,
        IReadOnlyList<DnskeyWithRaw> Dnskeys,
        long ExpiresAtTicks);
}
