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

    /// <summary>Logs DNSSEC validation failure caused by a missing RRSIG in a signed zone.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC validation failed (Bogus): missing RRSIG for ({Owner}, {RecordType}) under {Status} zone '{Zone}'.")]
    private partial void LogMissingRrsig(string owner, string recordType, DnssecStatus status, string zone);

    /// <summary>Logs successful verification of a wildcard-synthesized RRSet signature and its non-existence proof.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Verified wildcard-synthesized RRSet signature for '{Owner}' (RRSIG.Labels={Labels}, WildcardSource='{WildcardSource}').")]
    private partial void LogWildcardSignatureVerified(string owner, byte labels, string wildcardSource);

    /// <summary>Logs DNSSEC failure when a wildcard-synthesized answer lacks a valid NSEC/NSEC3 non-existence proof.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC validation failed (Bogus): wildcard synthesis NSEC/NSEC3 proof missing or invalid for '{Owner}' under zone '{Zone}'.")]
    private partial void LogWildcardProofFailed(string owner, string zone);

    /// <summary>Logs completion of DNSSEC validation for a positive response.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "DNSSEC positive validation completed for '{QName}' {QType} => {Status}.")]
    private partial void LogPositiveValidationCompleted(string qname, string qtype, DnssecStatus status);

    /// <summary>Logs negative validation failure when zone chain trust failed.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC negative validation failed (Bogus): chain trust for zone '{Zone}' is {Status}.")]
    private partial void LogNegativeChainTrustFailed(string zone, DnssecStatus status);

    /// <summary>Logs negative validation failure when SOA RRSIG verification failed.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC negative validation failed (Bogus): invalid or missing RRSIG on SOA for '{Zone}'.")]
    private partial void LogNegativeSoaSigFailed(string zone);

    /// <summary>Logs negative validation failure when neither NSEC nor NSEC3 records were provided in a signed zone.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC negative validation failed (Bogus): no NSEC or NSEC3 proof present for signed zone '{Zone}'.")]
    private partial void LogNegativeNoProofPresent(string zone);

    /// <summary>Logs RRSIG verification failure on an Authority NSEC RRSet.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC NSEC signature verification failed for '{Owner}' in zone '{Zone}'.")]
    private partial void LogNsecSigFailed(string owner, string zone);

    /// <summary>Logs failure when signed NSEC records fail to prove NXDOMAIN or NODATA.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC NSEC denial proof did not cover ({QName}, {QType}, NxDomain={IsNxDomain}) in zone '{Zone}'.")]
    private partial void LogNsecCoverageFailed(string qname, string qtype, bool isNxDomain, string zone);

    /// <summary>Logs RRSIG verification failure on an Authority NSEC3 RRSet.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC NSEC3 signature verification failed for '{Owner}' in zone '{Zone}'.")]
    private partial void LogNsec3SigFailed(string owner, string zone);

    /// <summary>Logs failure when signed NSEC3 records fail to prove NXDOMAIN or NODATA.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC NSEC3 denial proof failed for ({QName}, {QType}, NxDomain={IsNxDomain}) in zone '{Zone}'.")]
    private partial void LogNsec3CoverageFailed(string qname, string qtype, bool isNxDomain, string zone);

    /// <summary>Logs rejection of an RRSIG whose Signer field is not an ancestor of the RRSet owner.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "Rejected RRSIG for '{Owner}' with non-ancestor Signer '{Signer}'.")]
    private partial void LogNonAncestorSigner(string owner, string signer);

    /// <summary>Logs failure when no candidate RRSIG cryptographically verifies an RRSet.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC verification failed (Bogus): no valid RRSIG verified for ({Owner}, {RecordType}).")]
    private partial void LogNoValidRrsig(string owner, string recordType);

    /// <summary>Logs root trust anchor bootstrap failure when root DNSKEYs or RRSIGs are missing.</summary>
    [LoggerMessage(Level = LogLevel.Error, Message = "DNSSEC root DNSKEY bootstrap failed: root returned Keys={KeyCount}, RRSIGs={SigCount}.")]
    private partial void LogRootBootstrapEmpty(int keyCount, int sigCount);

    /// <summary>Logs root trust anchor bootstrap failure when no root DNSKEY matches hardcoded IANA KSK DS hashes.</summary>
    [LoggerMessage(Level = LogLevel.Error, Message = "DNSSEC root DNSKEY bootstrap failed: no root DNSKEY matched IANA KSK trust anchors (20326/38696).")]
    private partial void LogRootAnchorMismatch();

    /// <summary>Logs root trust anchor bootstrap failure when self-signing root DNSKEY RRSIG verification fails.</summary>
    [LoggerMessage(Level = LogLevel.Error, Message = "DNSSEC root DNSKEY RRSet failed cryptographic RRSIG verification.")]
    private partial void LogRootDnskeyRrsigFailed();

    /// <summary>Logs successful root zone DNSKEY validation and caching against hardcoded IANA trust anchors.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Validated IANA Root Zone DNSKEY trust chain ({KeyCount} keys, TTL={Ttl}s).")]
    private partial void LogRootTrustValidated(int keyCount, uint ttl);

    /// <summary>Logs RRSIG verification failure on a child zone DS RRSet.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC DS RRSIG verification failed for child zone '{ChildZone}' under '{ParentZone}'.")]
    private partial void LogChildDsSigFailed(string childZone, string parentZone);

    /// <summary>Logs missing child DNSKEY/RRSIG when parent publishes DS records.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC child zone '{ChildZone}' has DS in parent but missing DNSKEY/RRSIG.")]
    private partial void LogChildMissingDnskey(string childZone);

    /// <summary>Logs failure when no child DNSKEY digest matches any parent DS record.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC DS digest mismatch for child zone '{ChildZone}' (none of {KeyCount} DNSKEYs matched {DsCount} DS).")]
    private partial void LogChildDsDigestMismatch(string childZone, int keyCount, int dsCount);

    /// <summary>Logs failure when child DNSKEY RRSet RRSIG verification fails against SEP keys.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC child DNSKEY RRSet RRSIG verification failed for zone '{ChildZone}'.")]
    private partial void LogChildDnskeySigFailed(string childZone);

    /// <summary>Logs successful child DS-to-DNSKEY chain verification.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "DNSSEC DS->DNSKEY trust verified for zone '{ChildZone}' ({KeyCount} keys, TTL={Ttl}s).")]
    private partial void LogChildTrustVerified(string childZone, int keyCount, uint ttl);

    /// <summary>Logs verified transition to Insecure at an unsigned delegation boundary.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "DNSSEC verified unsigned delegation (Insecure) at '{ChildZone}' via parent '{ParentZone}'.")]
    private partial void LogUnsignedDelegationVerified(string childZone, string parentZone);

    /// <summary>Logs verified intra-zone CNAME/DNAME alias on a DS check inside a signed parent zone.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "DNSSEC verified intra-zone CNAME/DNAME alias at '{ChildName}' under signed parent '{ParentZone}'.")]
    private partial void LogIntraZoneAliasVerified(string childName, string parentZone);

    /// <summary>Logs failure when neither DS, intra-zone alias, nor valid denial-of-existence verified for a child zone.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC DS denial proof failed for '{ChildZone}' under signed parent '{ParentZone}'.")]
    private partial void LogChildDsDenialFailed(string childZone, string parentZone);

    /// <summary>Logs rejection of an RRSIG outside its inception/expiration validity window.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "RRSIG expired or not yet valid (KeyTag={KeyTag}, Signer={Signer}).")]
    private partial void LogRrsigTimestampInvalid(ushort keyTag, string signer);

    /// <summary>Logs an unexpected exception during DNSSEC chain-of-trust resolution.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC chain validation encountered unexpected error for zone '{Zone}'.")]
    private partial void LogChainValidationUnexpectedError(Exception ex, string zone);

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

        if (!_options.Dnssec.Enabled)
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

    /// <summary>
    /// Validates a negative response (<c>NXDOMAIN</c> or <c>NODATA</c>) by establishing trust for the signer zone
    /// and validating signed <c>SOA</c> and <c>NSEC</c>/<c>NSEC3</c> proofs via <see cref="ValidateNegativeProofWithZoneTrust"/>.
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
        string candidateZone;
        if (soa is not null)
        {
            candidateZone = DnsNameUtil.NormalizeFqdn(soa.Name);
        }
        else
        {
            string? sigSigner = authorities
                .Where(a => a.Type == 46 && a.ParsedData is RrsigRecordData)
                .Select(a => DnsNameUtil.NormalizeFqdn(((RrsigRecordData)a.ParsedData!).Signer))
                .FirstOrDefault(s => DnsNameUtil.IsSubdomainOrEqual(qname, s));

            candidateZone = sigSigner ?? (qtype == 43 && qname != "."
                ? (DnsNameUtil.GetParentDomain(qname) ?? ".")
                : qname);
        }

        ZoneTrustEntry zoneTrust = await EstablishChainTrustForNameAsync(candidateZone, fetchRecordAsync, cancellationToken);
        if (zoneTrust.Status == DnssecStatus.Indeterminate)
        {
            return DnssecStatus.Indeterminate;
        }
        if (zoneTrust.Status == DnssecStatus.Insecure)
        {
            return DnssecStatus.Insecure;
        }
        if (zoneTrust.Status != DnssecStatus.Secure)
        {
            LogNegativeChainTrustFailed(candidateZone, zoneTrust.Status);
            return DnssecStatus.Bogus;
        }

        return ValidateNegativeProofWithZoneTrust(
            qname,
            qtype,
            isNxDomain,
            authorities,
            zoneTrust,
            nowUnix,
            out _);
    }

    /// <summary>
    /// Validates signed <c>SOA</c> and <c>NSEC</c>/<c>NSEC3</c> denial-of-existence proofs directly against an
    /// already-validated <see cref="ZoneTrustEntry"/> without re-entering <see cref="EstablishChainTrustForNameAsync"/>,
    /// eliminating self-deadlock on <c>DS</c> denial checks in <see cref="ComputeAndCacheChildStepAsync"/>.
    /// </summary>
    /// <param name="qname">Normalized queried domain name.</param>
    /// <param name="qtype">Queried RR type code.</param>
    /// <param name="isNxDomain"><see langword="true"/> for NXDOMAIN; <see langword="false"/> for NODATA.</param>
    /// <param name="authorities">Authority section records.</param>
    /// <param name="zoneTrust">Already-validated zone trust entry holding the authoritative zone apex and keys.</param>
    /// <param name="nowUnix">Current UTC Unix timestamp in seconds.</param>
    /// <param name="isOptOutInsecure">Receives <see langword="true"/> when an NSEC3 Opt-Out proof confirms an unsigned delegation.</param>
    /// <returns><see cref="DnssecStatus.Secure"/>, <see cref="DnssecStatus.Insecure"/> (Opt-Out), or <see cref="DnssecStatus.Bogus"/>.</returns>
    private DnssecStatus ValidateNegativeProofWithZoneTrust(
        string qname,
        ushort qtype,
        bool isNxDomain,
        IReadOnlyList<DnsResourceRecord> authorities,
        ZoneTrustEntry zoneTrust,
        long nowUnix,
        out bool isOptOutInsecure)
    {
        isOptOutInsecure = false;
        string trustedSigner = zoneTrust.ZoneName;

        // Verify SOA signature if SOA is present in the negative response.
        DnsResourceRecord? soa = authorities.FirstOrDefault(a => a.Type == 6 && DnsNameUtil.IsSubdomainOrEqual(qname, a.Name));
        if (soa is not null)
        {
            string soaOwner = DnsNameUtil.NormalizeFqdn(soa.Name);
            List<DnsResourceRecord> soaSigs = authorities
                .Where(r => r.RawClass == soa.RawClass &&
                            TryGetRrsigTypeCovered(r, out ushort coveredType) &&
                            coveredType == 6 &&
                            DnsNameUtil.NormalizeFqdn(r.Name) == soaOwner)
                .ToList();

            if (!VerifyRrSetWithTrustedKeys(new[] { soa }, soaSigs, trustedSigner, zoneTrust.Dnskeys, nowUnix))
            {
                LogNegativeSoaSigFailed(trustedSigner);
                return DnssecStatus.Bogus;
            }
        }

        // Collect NSEC (47) and NSEC3 (50) RRSets in Authorities and verify every covering signature.
        List<DnsResourceRecord> nsecRecords = authorities.Where(a => a.Type == 47 && a.ParsedData is NsecRecordData).ToList();
        List<DnsResourceRecord> nsec3Records = authorities.Where(a => a.Type == 50 && a.ParsedData is Nsec3RecordData).ToList();

        if (nsecRecords.Count == 0 && nsec3Records.Count == 0)
        {
            LogNegativeNoProofPresent(trustedSigner);
            return DnssecStatus.Bogus;
        }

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

                if (!VerifyRrSetWithTrustedKeys(group.ToList(), nsecSigs, trustedSigner, zoneTrust.Dnskeys, nowUnix))
                {
                    LogNsecSigFailed(group.Key.Owner, trustedSigner);
                    return DnssecStatus.Bogus;
                }
            }

            if (VerifyNsecDenialProof(qname, qtype, isNxDomain, trustedSigner, nsecRecords))
            {
                return DnssecStatus.Secure;
            }

            LogNsecCoverageFailed(qname, DnsTypes.FormatRecordType(qtype), isNxDomain, trustedSigner);
            return DnssecStatus.Bogus;
        }

        foreach (var group in nsec3Records.GroupBy(r => (Owner: DnsNameUtil.NormalizeFqdn(r.Name), r.RawClass)))
        {
            List<DnsResourceRecord> nsec3Sigs = authorities
                .Where(r => r.RawClass == group.Key.RawClass &&
                            TryGetRrsigTypeCovered(r, out ushort coveredType) &&
                            coveredType == 50 &&
                            DnsNameUtil.NormalizeFqdn(r.Name) == group.Key.Owner)
                .ToList();

            if (!VerifyRrSetWithTrustedKeys(group.ToList(), nsec3Sigs, trustedSigner, zoneTrust.Dnskeys, nowUnix))
            {
                LogNsec3SigFailed(group.Key.Owner, trustedSigner);
                return DnssecStatus.Bogus;
            }
        }

        if (TryVerifyNsec3DenialProof(qname, qtype, isNxDomain, trustedSigner, nsec3Records, out isOptOutInsecure))
        {
            return isOptOutInsecure ? DnssecStatus.Insecure : DnssecStatus.Secure;
        }

        LogNsec3CoverageFailed(qname, DnsTypes.FormatRecordType(qtype), isNxDomain, trustedSigner);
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
        TimeSpan chainTimeout = _options.Dnssec.ChainFetchTimeout > TimeSpan.Zero
            ? _options.Dnssec.ChainFetchTimeout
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
                return new ZoneTrustEntry(".", DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), UpstreamServerHealthManager.AddTickDurationClamped(Environment.TickCount64, 10_000));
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
                return new ZoneTrustEntry(".", DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), UpstreamServerHealthManager.AddTickDurationClamped(Environment.TickCount64, 10_000));
            }

            // Self-validate the complete root DNSKEY RRSet using the trust-anchor matched KSK(s).
            long nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            if (!VerifyRrSetWithTrustedKeys(keys, keySigs, ".", anchorMatchedKeys, nowUnix))
            {
                LogRootDnskeyRrsigFailed();
                return new ZoneTrustEntry(".", DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), UpstreamServerHealthManager.AddTickDurationClamped(Environment.TickCount64, 10_000));
            }

            uint minTtl = ClampTrustTtlSeconds(keys.Min(k => k.Ttl), _options.Cache.MaxPositiveTtlSeconds);
            List<DnskeyWithRaw> allRootKeys = keys.Select(k => new DnskeyWithRaw((DnskeyRecordData)k.ParsedData!, k.RawRData)).ToList();
            long rootExp = minTtl > 0 ? UpstreamServerHealthManager.AddTickDurationClamped(Environment.TickCount64, minTtl * 1000L) : 0;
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
        TimeSpan chainTimeout = _options.Dnssec.ChainFetchTimeout > TimeSpan.Zero
            ? _options.Dnssec.ChainFetchTimeout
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
                    return new ZoneTrustEntry(childName, DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), UpstreamServerHealthManager.AddTickDurationClamped(now, 10_000));
                }

                // Check RFC 6840 §5.11: if ALL DS entries use unsupported digest/signing algorithms, child treats as Insecure.
                List<DsRecordData> supportedDs = dsRecords
                    .Select(d => (DsRecordData)d.ParsedData!)
                    .Where(d => DnssecCryptoVerifier.IsSupportedDigestType(d.DigestType) &&
                                DnssecCryptoVerifier.IsSupportedSigningAlgorithm(d.Algorithm))
                    .ToList();

                if (supportedDs.Count == 0)
                {
                    uint insTtl = ClampTrustTtlSeconds(dsRecords.Min(d => d.Ttl), _options.Cache.MaxPositiveTtlSeconds);
                    long insExp = insTtl > 0 ? UpstreamServerHealthManager.AddTickDurationClamped(Environment.TickCount64, insTtl * 1000L) : 0;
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
                    return new ZoneTrustEntry(childName, DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), UpstreamServerHealthManager.AddTickDurationClamped(Environment.TickCount64, 10_000));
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
                    return new ZoneTrustEntry(childName, DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), UpstreamServerHealthManager.AddTickDurationClamped(Environment.TickCount64, 10_000));
                }

                if (!VerifyRrSetWithTrustedKeys(childKeys, childKeySigs, childName, matchedSepKeys, nowUnix))
                {
                    LogChildDnskeySigFailed(childName);
                    return new ZoneTrustEntry(childName, DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), UpstreamServerHealthManager.AddTickDurationClamped(Environment.TickCount64, 10_000));
                }

                uint ttl = ClampTrustTtlSeconds(Math.Min(dsRecords.Min(d => d.Ttl), childKeys.Min(k => k.Ttl)), _options.Cache.MaxPositiveTtlSeconds);
                List<DnskeyWithRaw> allChildKeys = childKeys.Select(k => new DnskeyWithRaw((DnskeyRecordData)k.ParsedData!, k.RawRData)).ToList();
                long secExp = ttl > 0 ? UpstreamServerHealthManager.AddTickDurationClamped(Environment.TickCount64, ttl * 1000L) : 0;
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
                uint clampedAliasTtl = ClampTrustTtlSeconds(aliasTtl, _options.Cache.MaxPositiveTtlSeconds);
                long aliasExp = clampedAliasTtl > 0
                    ? Math.Min(parentTrust.ExpiresAtTicks, UpstreamServerHealthManager.AddTickDurationClamped(Environment.TickCount64, clampedAliasTtl * 1000L))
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
                uint negTtl = ClampTrustTtlSeconds(ExtractSoaOrDefaultTtl(dsMsg.Authorities, _options.Cache.MaxNegativeTtlSeconds), _options.Cache.MaxNegativeTtlSeconds);
                long negExpiry = negTtl > 0
                    ? UpstreamServerHealthManager.AddTickDurationClamped(Environment.TickCount64, negTtl * 1000L)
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
            return new ZoneTrustEntry(childName, DnssecStatus.Bogus, Array.Empty<DnskeyWithRaw>(), UpstreamServerHealthManager.AddTickDurationClamped(Environment.TickCount64, 10_000));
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
        if (!DnssecCanonicalizer.IsWithinValidityWindow(sigData, nowUnix, _options.Dnssec.ClockSkewSeconds))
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

    /// <summary>
    /// Verifies RFC 4035 §5.4 <c>NSEC</c> coverage for <c>NXDOMAIN</c> or <c>NODATA</c>, including parent-zone
    /// <c>CNAME</c> vs delegation cut disambiguation when <paramref name="qtype"/> is <c>DS</c> (43).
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
            // NODATA Case 1: exact NSEC match at qname proving QTYPE and CNAME are both absent (or DS at intra-zone CNAME without NS).
            foreach (DnsResourceRecord rr in nsecRecords)
            {
                var nsec = (NsecRecordData)rr.ParsedData!;
                if (DnsNameUtil.NormalizeFqdn(rr.Name) == qname)
                {
                    bool allowCnameOnDs = qtype == 43 && !DnssecCanonicalizer.TypeBitmapContains(nsec.TypeBitMaps, 2);
                    if (!DnssecCanonicalizer.TypeBitmapContains(nsec.TypeBitMaps, qtype) &&
                        (allowCnameOnDs || !DnssecCanonicalizer.TypeBitmapContains(nsec.TypeBitMaps, 5)))
                    {
                        // Also forbid accepting parent zone's NS referral NSEC when SOA/DS mismatch exists for non-DS query.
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
            bool coversQNameForNodata = false;
            foreach (DnsResourceRecord rr in nsecRecords)
            {
                var nsec = (NsecRecordData)rr.ParsedData!;
                if (DnssecCanonicalizer.NsecCoversName(rr.Name, nsec.NextDomain, qname))
                {
                    coversQNameForNodata = true;
                    if (DnsNameUtil.IsStrictSubdomain(nsec.NextDomain, qname))
                    {
                        return true;
                    }
                }
            }

            // NODATA Case 3: Wildcard NODATA (RFC 4035 §5.4 / RFC 4592) — NSEC covers qname AND *.closestEncloser omits QTYPE and CNAME.
            if (coversQNameForNodata)
            {
                string? nodataCe = FindClosestNsecEncloser(qname, zoneApex, nsecRecords);
                if (nodataCe is not null)
                {
                    string wcNodataName = nodataCe == "." ? "*" : $"*.{nodataCe}";
                    foreach (DnsResourceRecord rr in nsecRecords)
                    {
                        var nsec = (NsecRecordData)rr.ParsedData!;
                        if (DnsNameUtil.NormalizeFqdn(rr.Name) == wcNodataName)
                        {
                            bool allowCnameOnDs = qtype == 43 && !DnssecCanonicalizer.TypeBitmapContains(nsec.TypeBitMaps, 2);
                            if (!DnssecCanonicalizer.TypeBitmapContains(nsec.TypeBitMaps, qtype) &&
                                (allowCnameOnDs || !DnssecCanonicalizer.TypeBitmapContains(nsec.TypeBitMaps, 5)))
                            {
                                return true;
                            }
                            return false;
                        }
                    }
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
    /// Verifies RFC 5155 §8 <c>NSEC3</c> proofs for <c>NXDOMAIN</c> or <c>NODATA</c>, enforcing strict
    /// zone-suffix scoping, parameter-consistent chain grouping, parent-delegation exclusion, wildcard NODATA,
    /// and RFC 5155 Opt-Out handling.
    /// </summary>
    /// <param name="qname">Queried domain name.</param>
    /// <param name="qtype">Queried RR type.</param>
    /// <param name="isNxDomain"><see langword="true"/> for NXDOMAIN; <see langword="false"/> for NODATA.</param>
    /// <param name="zoneApex">Signed zone apex name.</param>
    /// <param name="nsec3Records">Verified NSEC3 records from Authority section.</param>
    /// <param name="isOptOutInsecure">Receives <see langword="true"/> when Opt-Out covers an unsigned delegation (RFC 5155 §9.2).</param>
    /// <returns><see langword="true"/> when at least one parameter-consistent NSEC3 chain proves the negative outcome.</returns>
    private bool TryVerifyNsec3DenialProof(
        string qname,
        ushort qtype,
        bool isNxDomain,
        string zoneApex,
        IReadOnlyList<DnsResourceRecord> nsec3Records,
        out bool isOptOutInsecure)
    {
        isOptOutInsecure = false;

        foreach (List<(byte[] OwnerHash, Nsec3RecordData Data)> parsedEntries in ParseConsistentNsec3Groups(zoneApex, nsec3Records))
        {
            Nsec3RecordData paramRef = parsedEntries[0].Data;
            byte[] qnameHash = DnssecCanonicalizer.ComputeNsec3Sha1Hash(qname, paramRef.Salt, paramRef.Iterations);

            if (!isNxDomain)
            {
                // NODATA Case 1: exact NSEC3 hash match at qname without QTYPE and without CNAME (allowing CNAME on DS when !NS).
                foreach ((byte[] ownerHash, Nsec3RecordData data) in parsedEntries)
                {
                    if (ownerHash.AsSpan().SequenceEqual(qnameHash))
                    {
                        bool allowCnameOnDs = qtype == 43 && !DnssecCanonicalizer.TypeBitmapContains(data.TypeBitMaps, 2);
                        if (!DnssecCanonicalizer.TypeBitmapContains(data.TypeBitMaps, qtype) &&
                            (allowCnameOnDs || !DnssecCanonicalizer.TypeBitmapContains(data.TypeBitMaps, 5)))
                        {
                            // Reject parent-side NS referral NSEC3 when querying a non-DS record inside a child delegation.
                            if (qtype != 43 &&
                                qname != zoneApex &&
                                DnssecCanonicalizer.TypeBitmapContains(data.TypeBitMaps, 2) &&
                                !DnssecCanonicalizer.TypeBitmapContains(data.TypeBitMaps, 6))
                            {
                                return false;
                            }
                            return true;
                        }
                        return false;
                    }
                }

                // NODATA Case 2: closest encloser + next-closer proof (ENT, wildcard NODATA per RFC 5155 §7.2.4, or Opt-Out DS).
                if (TryFindNsec3ClosestEncloser(qname, zoneApex, parsedEntries, out string? ce, out string? nextCloser))
                {
                    byte[] ncHash = DnssecCanonicalizer.ComputeNsec3Sha1Hash(nextCloser!, paramRef.Salt, paramRef.Iterations);
                    foreach ((byte[] ownerHash, Nsec3RecordData data) in parsedEntries)
                    {
                        if (!DnssecCanonicalizer.Nsec3CoversHash(ownerHash, data.NextHashedOwnerName, ncHash))
                        {
                            continue;
                        }

                        // Check wildcard NODATA (RFC 5155 §7.2.4) first: exact match at *.closestEncloser proving type absence.
                        string wcName = ce == "." ? "*" : $"*.{ce}";
                        byte[] wcHash = DnssecCanonicalizer.ComputeNsec3Sha1Hash(wcName, paramRef.Salt, paramRef.Iterations);
                        foreach ((byte[] wcOwner, Nsec3RecordData wcData) in parsedEntries)
                        {
                            if (wcOwner.AsSpan().SequenceEqual(wcHash))
                            {
                                bool allowCnameOnDs = qtype == 43 && !DnssecCanonicalizer.TypeBitmapContains(wcData.TypeBitMaps, 2);
                                if (!DnssecCanonicalizer.TypeBitmapContains(wcData.TypeBitMaps, qtype) &&
                                    (allowCnameOnDs || !DnssecCanonicalizer.TypeBitmapContains(wcData.TypeBitMaps, 5)))
                                {
                                    isOptOutInsecure = (data.Flags & 0x01) != 0;
                                    return true;
                                }
                                return false;
                            }
                        }

                        // RFC 5155 §7.2.4 / §9.2: Unsigned DS delegation requires Opt-Out; any Opt-Out span forces Insecure (AD=0).
                        if (qtype == 43)
                        {
                            if ((data.Flags & 0x01) != 0)
                            {
                                isOptOutInsecure = true;
                                return true;
                            }
                            return false;
                        }

                        isOptOutInsecure = (data.Flags & 0x01) != 0;
                        return true;
                    }
                }

                continue;
            }

            // NXDOMAIN Case: no exact NSEC3 at qname, closest encloser exists, next-closer covered, and wildcard *.CE covered.
            if (parsedEntries.Any(e => e.OwnerHash.AsSpan().SequenceEqual(qnameHash)))
            {
                return false;
            }

            if (!TryFindNsec3ClosestEncloser(qname, zoneApex, parsedEntries, out string? closestEncloser, out string? nxNextCloser))
            {
                continue;
            }

            byte[] nextCloserHash = DnssecCanonicalizer.ComputeNsec3Sha1Hash(nxNextCloser!, paramRef.Salt, paramRef.Iterations);
            bool nextCloserCovered = false;
            bool nextCloserOptOut = false;

            foreach ((byte[] ownerHash, Nsec3RecordData data) in parsedEntries)
            {
                if (DnssecCanonicalizer.Nsec3CoversHash(ownerHash, data.NextHashedOwnerName, nextCloserHash))
                {
                    nextCloserCovered = true;
                    nextCloserOptOut = (data.Flags & 0x01) != 0;
                    break;
                }
            }

            if (!nextCloserCovered)
            {
                continue;
            }

            string wildcard = closestEncloser == "." ? "*" : $"*.{closestEncloser}";
            byte[] wildcardHash = DnssecCanonicalizer.ComputeNsec3Sha1Hash(wildcard, paramRef.Salt, paramRef.Iterations);

            // Reject NXDOMAIN if an NSEC3 record literally exists at *.closestEncloser.
            if (parsedEntries.Any(e => e.OwnerHash.AsSpan().SequenceEqual(wildcardHash)))
            {
                continue;
            }

            // RFC 5155 §7.2.2 & §9.2: require an NSEC3 covering *.closestEncloser; mark Insecure when Opt-Out is present.
            foreach ((byte[] ownerHash, Nsec3RecordData data) in parsedEntries)
            {
                if (DnssecCanonicalizer.Nsec3CoversHash(ownerHash, data.NextHashedOwnerName, wildcardHash))
                {
                    isOptOutInsecure = nextCloserOptOut || ((data.Flags & 0x01) != 0);
                    return true;
                }
            }
        }

        return false;
    }

    /// <summary>
    /// Filters and groups valid <c>NSEC3</c> records owned directly beneath <paramref name="zoneApex"/>
    /// by consistent <c>(HashAlgorithm, Iterations, Salt)</c> parameters per RFC 5155 / RFC 9276.
    /// </summary>
    /// <param name="zoneApex">Expected NSEC3 signer zone apex.</param>
    /// <param name="nsec3Records">Candidate verified NSEC3 records.</param>
    /// <returns>Parameter-consistent groups of decoded owner-hash + NSEC3 RDATA pairs.</returns>
    private List<List<(byte[] OwnerHash, Nsec3RecordData Data)>> ParseConsistentNsec3Groups(
        string zoneApex,
        IReadOnlyList<DnsResourceRecord> nsec3Records)
    {
        var groups = new Dictionary<(byte Alg, ushort Iterations, string SaltHex), List<(byte[] OwnerHash, Nsec3RecordData Data)>>();
        int maxNsec3Iterations = Math.Max(0, _options.Dnssec.MaxNsec3Iterations);

        foreach (DnsResourceRecord rr in nsec3Records)
        {
            var data = (Nsec3RecordData)rr.ParsedData!;
            if (data.HashAlgorithm != 1 || data.Iterations > maxNsec3Iterations)
            {
                continue;
            }

            // Enforce NSEC3 owner format: "<base32hex>.<zoneApex>" (RFC 5155 §3.1.2).
            string ownerNorm = DnsNameUtil.NormalizeFqdn(rr.Name);
            string? ownerParent = DnsNameUtil.GetParentDomain(ownerNorm);
            if (!string.Equals(ownerParent, zoneApex, StringComparison.Ordinal))
            {
                continue;
            }

            int dot = ownerNorm.IndexOf('.');
            string hashLabel = dot > 0 ? ownerNorm[..dot] : ownerNorm;
            if (!DnssecCanonicalizer.TryDecodeBase32Hex(hashLabel, out byte[] ownerHash) || ownerHash.Length != 20)
            {
                continue;
            }

            var key = (data.HashAlgorithm, data.Iterations, Convert.ToHexString(data.Salt));
            if (!groups.TryGetValue(key, out List<(byte[] OwnerHash, Nsec3RecordData Data)>? list))
            {
                list = new List<(byte[], Nsec3RecordData)>();
                groups[key] = list;
            }
            list.Add((ownerHash, data));
        }

        return groups.Values.ToList();
    }

    /// <summary>
    /// Determines whether cryptographically verified <c>NSEC</c>/<c>NSEC3</c> proofs in <paramref name="authorities"/>
    /// prove an unsigned zone delegation cut (carrying <c>NS</c> without <c>DS</c> or RFC 5155 Opt-Out on <c>NODATA</c>) rather than an
    /// intra-zone name where the parent zone remains authoritative.
    /// </summary>
    /// <param name="childName">Child name queried for <c>DS</c>.</param>
    /// <param name="parentZoneApex">Signed parent zone apex domain name.</param>
    /// <param name="isNxDomain"><see langword="true"/> if the <c>DS</c> query returned <c>NXDOMAIN</c> (which proves an intra-zone non-existent node, never a delegation).</param>
    /// <param name="authorities">Authority section records returned in the <c>DS</c> negative response.</param>
    /// <returns><see langword="true"/> if proven an unsigned delegated cut (transition to <see cref="DnssecStatus.Insecure"/>).</returns>
    private bool IsUnsignedDelegationProof(string childName, string parentZoneApex, bool isNxDomain, IReadOnlyList<DnsResourceRecord> authorities)
    {
        if (isNxDomain)
        {
            return false;
        }

        int maxNsec3Iterations = Math.Max(0, _options.Dnssec.MaxNsec3Iterations);
        foreach (DnsResourceRecord rr in authorities)
        {
            if (rr.Type == 47 && rr.ParsedData is NsecRecordData nsec &&
                DnsNameUtil.NormalizeFqdn(rr.Name) == childName)
            {
                // Signed zone cut has NS bit set without DS bit.
                return DnssecCanonicalizer.TypeBitmapContains(nsec.TypeBitMaps, 2) &&
                       !DnssecCanonicalizer.TypeBitmapContains(nsec.TypeBitMaps, 43);
            }

            if (rr.Type == 50 && rr.ParsedData is Nsec3RecordData nsec3 &&
                nsec3.HashAlgorithm == 1 && nsec3.Iterations <= maxNsec3Iterations)
            {
                string ownerNorm = DnsNameUtil.NormalizeFqdn(rr.Name);
                if (!string.Equals(DnsNameUtil.GetParentDomain(ownerNorm), parentZoneApex, StringComparison.Ordinal))
                {
                    continue;
                }

                byte[] childHash = DnssecCanonicalizer.ComputeNsec3Sha1Hash(childName, nsec3.Salt, nsec3.Iterations);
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

        return false;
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

    private uint ClampTrustTtlSeconds(uint ttl, uint maxSeconds)
    {
        if (maxSeconds == 0)
        {
            return 0;
        }

        uint floor = Math.Min(_options.Cache.MinRecordTtlSeconds, maxSeconds);
        return Math.Clamp(ttl, floor, maxSeconds);
    }

    private void StoreZoneTrustEntry(string zoneName, ZoneTrustEntry entry)
    {
        int maxZoneTrustEntries = Math.Max(100, _options.Dnssec.MaxZoneTrustCacheEntries);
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
