#nullable enable

using System.Buffers.Binary;
using System.Collections.Concurrent;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;

/// <summary>
/// Full top-down DNSSEC validator verifying <c>DS</c>/<c>DNSKEY</c> chains anchored at IANA Root KSKs,
/// <c>RRSIG</c> signatures (including wildcard synthesis and RFC 4035 wildcard non-existence proofs),
/// and <c>NSEC</c>/<c>NSEC3</c> authenticated denial of existence.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Protects recursive and forwarded lookups against spoofed, forged, or downgraded DNS responses
/// using built-in .NET 10 cryptography without OS certificate installation.
/// </para>
/// <para>
/// <b>Contract:</b> Thread-safe with SingleFlight-coalesced zone-trust caching, deadlock-free <c>DS</c> denial
/// validation against parent zone keys, and atomic compare-and-remove expiry. Emits compile-time source-generated
/// structured diagnostics via <see cref="LoggerMessageAttribute"/> under the active request or internal scope.
/// </para>
/// </remarks>
internal sealed partial class DnssecValidator : IDnssecValidator
{
    private readonly DnssecValidationOptions _options;
    private readonly ILogger<DnssecValidator> _logger;
    private readonly IReadOnlyList<DsRecordData> _rootTrustAnchors;

    private readonly ConcurrentDictionary<string, ZoneTrustEntry> _zoneTrustCache = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Lazy<Task<ZoneTrustEntry>>> _inFlightZoneChecks = new(StringComparer.Ordinal);

    /// <summary>
    /// Initializes a new <see cref="DnssecValidator"/> with protocol-layer validation options and logger dependencies.
    /// </summary>
    /// <param name="options">Validation options providing clock-skew tolerance, iteration limits, and cache TTL bounds.</param>
    /// <param name="logger">Structured logger for chain-of-trust and cryptographic verification diagnostics.</param>
    public DnssecValidator(DnssecValidationOptions options, ILogger<DnssecValidator> logger)
        : this(options, logger, DnssecTrustAnchors.RootDsAnchors)
    {
    }

    /// <summary>
    /// Initializes a new <see cref="DnssecValidator"/> with custom root zone <c>DS</c> trust anchors.
    /// </summary>
    /// <param name="options">Validation options providing clock-skew tolerance, iteration limits, and cache TTL bounds.</param>
    /// <param name="logger">Structured logger for chain-of-trust and cryptographic verification diagnostics.</param>
    /// <param name="rootTrustAnchors">Root <c>DS</c> trust anchors; defaults to <see cref="DnssecTrustAnchors.RootDsAnchors"/> when empty or <see langword="null"/>.</param>
    internal DnssecValidator(DnssecValidationOptions options, ILogger<DnssecValidator> logger, IReadOnlyList<DsRecordData>? rootTrustAnchors)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _rootTrustAnchors = (rootTrustAnchors is { Count: > 0 }) ? rootTrustAnchors : DnssecTrustAnchors.RootDsAnchors;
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
    /// Validates all answer/authority RRSets (including wildcard non-existence proofs) or negative denial proofs
    /// in <paramref name="message"/> starting from IANA Root Zone trust anchors.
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
        ArgumentNullException.ThrowIfNull(originalSpec);
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(fetchRecordAsync);

        if (!_options.Enabled)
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
                return originalSpec.QType == 46 ? DnssecStatus.Indeterminate : DnssecStatus.Bogus;
            }

            bool anySecure = false;
            bool anyInsecure = false;

            foreach (var rrSetGroup in rrSets)
            {
                List<DnsResourceRecord> rrSet = rrSetGroup.ToList();
                string owner = rrSetGroup.Key.Owner;
                ushort rrType = rrSetGroup.Key.Type;
                ushort rrClass = rrSetGroup.Key.RawClass;

                List<DnsResourceRecord> matchingSigs = message.Answers
                    .Where(r => r.RawClass == rrClass &&
                                TryGetRrsigTypeCovered(r, out ushort coveredType) &&
                                coveredType == rrType &&
                                DnsNameUtil.NormalizeFqdn(r.Name) == owner)
                    .ToList();

                // No RRSIG attached: check whether the owner's chain of trust is legitimately Insecure or Bogus.
                if (matchingSigs.Count == 0)
                {
                    ZoneTrustEntry chainTrust = await EstablishChainTrustForNameAsync(owner, fetchRecordAsync, cancellationToken);
                    if (chainTrust.Status == DnssecStatus.Indeterminate)
                    {
                        return DnssecStatus.Indeterminate;
                    }
                    if (chainTrust.Status == DnssecStatus.Insecure)
                    {
                        anyInsecure = true;
                        continue;
                    }

                    LogMissingRrsig(owner, DnsTypes.FormatRecordType(rrType), chainTrust.Status, chainTrust.ZoneName);
                    return DnssecStatus.Bogus;
                }

                // Verify at least one covering RRSIG against its Signer zone's trusted DNSKEYs.
                (DnssecStatus sigStatus, bool validatedWithSupportedAlg, string? verifiedSigner, RrsigRecordData? verifiedSig) =
                    await VerifyRrSetWithSigsAsync(
                        rrSet,
                        matchingSigs,
                        nowUnix,
                        fetchRecordAsync,
                        cancellationToken);

                if (sigStatus == DnssecStatus.Indeterminate)
                {
                    return DnssecStatus.Indeterminate;
                }
                if (sigStatus == DnssecStatus.Bogus)
                {
                    return DnssecStatus.Bogus;
                }

                if (sigStatus == DnssecStatus.Secure && validatedWithSupportedAlg && verifiedSig is not null && verifiedSigner is not null)
                {
                    // When RRSIG.Labels < owner wire label count, verify wildcard non-existence proof per RFC 4035 §5.3.4 / §5.4.
                    byte sigLabels = verifiedSig.Header18[3];
                    if (!DnsNameUtil.TryParseWireLabels(owner, out byte[][] ownerWireLabels, out _))
                    {
                        return DnssecStatus.Bogus;
                    }
                    if (sigLabels < ownerWireLabels.Length)
                    {
                        DnssecStatus wcStatus = await VerifyWildcardNonExistenceProofAsync(
                            owner,
                            verifiedSigner,
                            sigLabels,
                            ownerWireLabels.Length,
                            message.Authorities,
                            nowUnix,
                            fetchRecordAsync,
                            cancellationToken);

                        if (wcStatus == DnssecStatus.Indeterminate)
                        {
                            return DnssecStatus.Indeterminate;
                        }
                        if (wcStatus == DnssecStatus.Bogus)
                        {
                            return DnssecStatus.Bogus;
                        }
                        if (wcStatus == DnssecStatus.Insecure)
                        {
                            anyInsecure = true;
                            continue;
                        }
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

                if (negStatus == DnssecStatus.Indeterminate)
                {
                    return DnssecStatus.Indeterminate;
                }
                if (negStatus == DnssecStatus.Bogus)
                {
                    return DnssecStatus.Bogus;
                }
                if (negStatus == DnssecStatus.Insecure)
                {
                    finalPositiveStatus = DnssecStatus.Insecure;
                }
            }

            LogPositiveValidationCompleted(qname, DnsTypes.FormatRecordType(originalSpec.QType), finalPositiveStatus);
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
    /// Verifies that a wildcard-synthesized RRSet (<c>RRSIG.Labels &lt; ownerLabels</c>) is backed by valid signed
    /// <c>NSEC</c> or <c>NSEC3</c> records proving that neither <paramref name="owner"/> nor any closer match than
    /// the wildcard source exists (RFC 4035 §5.3.4, RFC 5155 §7.2.6).
    /// </summary>
    /// <param name="owner">Expanded owner FQDN of the signed RRSet.</param>
    /// <param name="signerZone">Trusted signer zone apex.</param>
    /// <param name="sigLabels">Label count recorded in <c>RRSIG.Header18[3]</c>.</param>
    /// <param name="ownerLabelCount">Wire label count of <paramref name="owner"/>.</param>
    /// <param name="authorities">Authority section containing NSEC/NSEC3 records.</param>
    /// <param name="nowUnix">Current UTC Unix timestamp in seconds.</param>
    /// <param name="fetchRecordAsync">Non-validating zone-trust fetcher.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns><see cref="DnssecStatus.Secure"/> if verified; <see cref="DnssecStatus.Insecure"/> if signer is insecure; <see cref="DnssecStatus.Bogus"/> otherwise.</returns>
    private async Task<DnssecStatus> VerifyWildcardNonExistenceProofAsync(
        string owner,
        string signerZone,
        byte sigLabels,
        int ownerLabelCount,
        IReadOnlyList<DnsResourceRecord> authorities,
        long nowUnix,
        DnssecRecordFetchAsync fetchRecordAsync,
        CancellationToken cancellationToken)
    {
        // Reconstruct the wildcard parent by walking (ownerLabelCount - sigLabels) labels upward.
        string? wildcardParent = owner;
        int steps = ownerLabelCount - sigLabels;
        for (int i = 0; i < steps && wildcardParent is not null; i++)
        {
            wildcardParent = DnsNameUtil.GetParentDomain(wildcardParent);
        }

        wildcardParent ??= ".";
        string wildcardSource = wildcardParent == "." ? "*" : $"*.{wildcardParent}";

        // If the query literally targeted the wildcard domain name itself (e.g. "*.example.com"), no expansion occurred.
        if (string.Equals(owner, wildcardSource, StringComparison.Ordinal))
        {
            return DnssecStatus.Secure;
        }

        ZoneTrustEntry signerTrust = await EstablishChainTrustForZoneCutAsync(signerZone, fetchRecordAsync, cancellationToken);
        if (signerTrust.Status == DnssecStatus.Indeterminate)
        {
            return DnssecStatus.Indeterminate;
        }
        if (signerTrust.Status == DnssecStatus.Insecure)
        {
            return DnssecStatus.Insecure;
        }
        if (signerTrust.Status != DnssecStatus.Secure ||
            !string.Equals(signerTrust.ZoneName, DnsNameUtil.NormalizeFqdn(signerZone), StringComparison.Ordinal))
        {
            LogWildcardProofFailed(owner, signerZone);
            return DnssecStatus.Bogus;
        }

        List<DnsResourceRecord> nsecRecords = authorities.Where(a => a.Type == 47 && a.ParsedData is NsecRecordData).ToList();
        List<DnsResourceRecord> nsec3Records = authorities.Where(a => a.Type == 50 && a.ParsedData is Nsec3RecordData).ToList();

        if (nsecRecords.Count > 0)
        {
            foreach (var group in nsecRecords.GroupBy(r => (Owner: DnsNameUtil.NormalizeFqdn(r.Name), r.RawClass)))
            {
                List<DnsResourceRecord> nsecSigs = authorities
                    .Where(r => r.RawClass == group.Key.RawClass &&
                                TryGetRrsigTypeCovered(r, out ushort coveredType) &&
                                coveredType == 47 &&
                                DnsNameUtil.NormalizeFqdn(r.Name) == group.Key.Owner)
                    .ToList();

                if (!VerifyRrSetWithTrustedKeys(group.ToList(), nsecSigs, signerTrust.ZoneName, signerTrust.Dnskeys, nowUnix))
                {
                    LogNsecSigFailed(group.Key.Owner, signerTrust.ZoneName);
                    return DnssecStatus.Bogus;
                }
            }

            // Prove owner itself does not exist and no closer ENT exists strictly below wildcardParent.
            bool ownerCovered = false;
            foreach (DnsResourceRecord rr in nsecRecords)
            {
                if (DnsNameUtil.NormalizeFqdn(rr.Name) == owner)
                {
                    LogWildcardProofFailed(owner, signerTrust.ZoneName);
                    return DnssecStatus.Bogus;
                }

                var nsec = (NsecRecordData)rr.ParsedData!;
                if (DnssecCanonicalizer.NsecCoversName(rr.Name, nsec.NextDomain, owner))
                {
                    ownerCovered = true;
                }

                // Ensure no NSEC record proves an intermediate empty-non-terminal strictly between owner and wildcardParent.
                string? intermediate = DnsNameUtil.GetParentDomain(owner);
                while (intermediate is not null && DnsNameUtil.IsStrictSubdomain(intermediate, wildcardParent))
                {
                    if (DnsNameUtil.NormalizeFqdn(rr.Name) == intermediate ||
                        (DnssecCanonicalizer.NsecCoversName(rr.Name, nsec.NextDomain, intermediate) &&
                         DnsNameUtil.IsStrictSubdomain(nsec.NextDomain, intermediate)))
                    {
                        LogWildcardProofFailed(owner, signerTrust.ZoneName);
                        return DnssecStatus.Bogus;
                    }

                    intermediate = DnsNameUtil.GetParentDomain(intermediate);
                }
            }

            if (ownerCovered)
            {
                LogWildcardSignatureVerified(owner, sigLabels, wildcardSource);
                return DnssecStatus.Secure;
            }
        }
        else if (nsec3Records.Count > 0)
        {
            foreach (var group in nsec3Records.GroupBy(r => (Owner: DnsNameUtil.NormalizeFqdn(r.Name), r.RawClass)))
            {
                List<DnsResourceRecord> nsec3Sigs = authorities
                    .Where(r => r.RawClass == group.Key.RawClass &&
                                TryGetRrsigTypeCovered(r, out ushort coveredType) &&
                                coveredType == 50 &&
                                DnsNameUtil.NormalizeFqdn(r.Name) == group.Key.Owner)
                    .ToList();

                if (!VerifyRrSetWithTrustedKeys(group.ToList(), nsec3Sigs, signerTrust.ZoneName, signerTrust.Dnskeys, nowUnix))
                {
                    LogNsec3SigFailed(group.Key.Owner, signerTrust.ZoneName);
                    return DnssecStatus.Bogus;
                }
            }

            // Compute next-closer name immediately below wildcardParent along the path to owner (RFC 5155 §7.2.6).
            string nextCloser = owner;
            while (DnsNameUtil.GetParentDomain(nextCloser) is string p &&
                   !string.Equals(p, wildcardParent, StringComparison.Ordinal))
            {
                nextCloser = p;
            }

            foreach (var paramGroup in ParseConsistentNsec3Groups(signerTrust.ZoneName, nsec3Records))
            {
                Nsec3RecordData paramRef = paramGroup[0].Data;
                byte[] ownerHash = DnssecCanonicalizer.ComputeNsec3Sha1Hash(owner, paramRef.Salt, paramRef.Iterations);
                byte[] ncHash = DnssecCanonicalizer.ComputeNsec3Sha1Hash(nextCloser, paramRef.Salt, paramRef.Iterations);

                bool exactConflict = paramGroup.Any(e =>
                    e.OwnerHash.AsSpan().SequenceEqual(ownerHash) ||
                    e.OwnerHash.AsSpan().SequenceEqual(ncHash));
                if (exactConflict)
                {
                    continue;
                }

                (byte[] OwnerHash, Nsec3RecordData Data) coveringNc = paramGroup.FirstOrDefault(e =>
                    DnssecCanonicalizer.Nsec3CoversHash(e.OwnerHash, e.Data.NextHashedOwnerName, ncHash));

                if (coveringNc.Data is not null)
                {
                    // RFC 5155 §7.2.6: an Opt-Out covering span means an unsigned delegation may shadow the wildcard -> Insecure.
                    if ((coveringNc.Data.Flags & 0x01) != 0)
                    {
                        return DnssecStatus.Insecure;
                    }

                    LogWildcardSignatureVerified(owner, sigLabels, wildcardSource);
                    return DnssecStatus.Secure;
                }
            }
        }

        LogWildcardProofFailed(owner, signerTrust.ZoneName);
        return DnssecStatus.Bogus;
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
                if (!DnsNameUtil.TrySubstituteDname(cursor, owner, target, out string substituted, out _))
                {
                    break;
                }
                cursor = substituted;
                continue;
            }

            break;
        }

        return cursor;
    }
}
