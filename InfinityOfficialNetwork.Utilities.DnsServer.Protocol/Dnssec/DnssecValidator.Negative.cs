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
        int maxNsec3Iterations = Math.Max(0, _options.MaxNsec3Iterations);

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

        int maxNsec3Iterations = Math.Max(0, _options.MaxNsec3Iterations);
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
}
