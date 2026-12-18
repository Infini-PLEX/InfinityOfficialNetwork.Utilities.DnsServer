#nullable enable

using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;

/// <summary>
/// Implements RFC 4034 / RFC 5155 canonical DNSSEC wire encoding, wildcard owner synthesis,
/// lexicographical RR sorting, canonical name ordering, TypeBitMaps membership checks, NSEC3 SHA-1 hashing,
/// and RFC 1982 timestamp window checks.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Produces exact, uncompressed, lowercase wire octets for <c>RRSIG</c> verification and <c>DS</c> digest hashing,
/// eliminating compression pointer and cache-TTL drift failures.
/// </para>
/// <para>
/// <b>Contract:</b> All methods are pure, deterministic, and thread-safe.
/// </para>
/// </remarks>
internal static class DnssecCanonicalizer
{
    private const string Base32HexAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUV";

    /// <summary>
    /// Encodes a domain name into canonical uncompressed lowercase wire format ending with <c>0x00</c> per RFC 4034 §6.2.
    /// </summary>
    /// <param name="domainName">Input domain name in presentation or wire-escaped form.</param>
    /// <returns>Uncompressed canonical lowercase wire bytes.</returns>
    public static byte[] EncodeCanonicalDomainName(string domainName)
    {
        if (!DnsNameUtil.TryParseWireLabels(domainName, out byte[][] labels, out _) || labels.Length == 0)
        {
            return new byte[] { 0x00 };
        }

        int totalLen = 1 + labels.Sum(l => 1 + l.Length);
        byte[] result = new byte[totalLen];
        int pos = 0;

        // Emit each length octet and ASCII-lowercased label octets per RFC 4034 §6.2.
        foreach (byte[] label in labels)
        {
            result[pos++] = (byte)label.Length;
            foreach (byte b in label)
            {
                result[pos++] = b is >= (byte)'A' and <= (byte)'Z' ? (byte)(b + 32) : b;
            }
        }

        result[pos] = 0x00;
        return result;
    }

    /// <summary>
    /// Computes the canonical owner wire name covered by an <c>RRSIG</c>, synthesizing <c>*</c> wildcard prefixes
    /// when <paramref name="sigLabels"/> is strictly less than the owner name's wire label count per RFC 4034 §3.1.3.
    /// </summary>
    /// <param name="ownerName">Observed resource record owner domain name.</param>
    /// <param name="sigLabels">Label count byte carried at offset 3 of <c>RRSIG.Header18</c>.</param>
    /// <param name="canonicalOwnerWire">Receives canonical uncompressed lowercase wire bytes if valid.</param>
    /// <returns><see langword="true"/> if <paramref name="sigLabels"/> is consistent with <paramref name="ownerName"/>; otherwise <see langword="false"/>.</returns>
    public static bool TryBuildSignedOwnerWire(string ownerName, byte sigLabels, out byte[] canonicalOwnerWire)
    {
        if (!DnsNameUtil.TryParseWireLabels(ownerName, out byte[][] labels, out _))
        {
            canonicalOwnerWire = Array.Empty<byte>();
            return false;
        }

        // Reject RRSIG claiming more labels than the owner domain name actually possesses (RFC 4035 §5.3.1).
        if (sigLabels > labels.Length)
        {
            canonicalOwnerWire = Array.Empty<byte>();
            return false;
        }

        // Exact non-wildcard owner match when label counts match.
        if (sigLabels == labels.Length)
        {
            canonicalOwnerWire = EncodeCanonicalDomainName(ownerName);
            return true;
        }

        // Wildcard synthesis per RFC 4034 §3.1.3: prepend '*' label (0x01, 0x2A) before the rightmost sigLabels labels.
        int start = labels.Length - sigLabels;
        int totalLen = 2 + 1; // '*' label + trailing root 0x00
        for (int i = start; i < labels.Length; i++)
        {
            totalLen += 1 + labels[i].Length;
        }

        byte[] result = new byte[totalLen];
        result[0] = 0x01;
        result[1] = (byte)'*';
        int pos = 2;

        for (int i = start; i < labels.Length; i++)
        {
            byte[] label = labels[i];
            result[pos++] = (byte)label.Length;
            foreach (byte b in label)
            {
                result[pos++] = b is >= (byte)'A' and <= (byte)'Z' ? (byte)(b + 32) : b;
            }
        }

        result[pos] = 0x00;
        canonicalOwnerWire = result;
        return true;
    }

    /// <summary>
    /// Reconstructs canonical uncompressed RDATA bytes for <paramref name="rr"/> according to RFC 4034 §6.2,
    /// lowercasing embedded domain names in compressible/legacy DNS RR types while preserving raw bytes for modern types.
    /// </summary>
    /// <param name="rr">Resource record to canonicalize.</param>
    /// <returns>Canonical wire RDATA byte array.</returns>
    public static byte[] BuildCanonicalRData(DnsResourceRecord rr)
    {
        // Re-encode RFC 4034 §6.2 types containing domain names without compression and in lowercase.
        switch (rr.ParsedData)
        {
            case DomainTargetRecordData d when rr.Type is 2 or 3 or 4 or 5 or 7 or 8 or 9 or 12 or 39:
                return EncodeCanonicalDomainName(d.TargetDomain);

            case TwoDomainRecordData td when rr.Type is 14 or 17:
                {
                    byte[] first = EncodeCanonicalDomainName(td.First);
                    byte[] second = EncodeCanonicalDomainName(td.Second);
                    byte[] combined = new byte[first.Length + second.Length];
                    first.CopyTo(combined, 0);
                    second.CopyTo(combined, first.Length);
                    return combined;
                }

            case PrefDomainRecordData pd when rr.Type is 15 or 18 or 21 or 36:
                {
                    byte[] target = EncodeCanonicalDomainName(pd.TargetDomain);
                    byte[] combined = new byte[2 + target.Length];
                    BinaryPrimitives.WriteUInt16BigEndian(combined.AsSpan(0, 2), pd.Preference);
                    target.CopyTo(combined, 2);
                    return combined;
                }

            case SoaRecordData soa:
                {
                    byte[] mname = EncodeCanonicalDomainName(soa.MName);
                    byte[] rname = EncodeCanonicalDomainName(soa.RName);
                    byte[] combined = new byte[mname.Length + rname.Length + 20];
                    mname.CopyTo(combined, 0);
                    rname.CopyTo(combined, mname.Length);
                    int p = mname.Length + rname.Length;
                    BinaryPrimitives.WriteUInt32BigEndian(combined.AsSpan(p, 4), soa.Serial);
                    BinaryPrimitives.WriteUInt32BigEndian(combined.AsSpan(p + 4, 4), soa.Refresh);
                    BinaryPrimitives.WriteUInt32BigEndian(combined.AsSpan(p + 8, 4), soa.Retry);
                    BinaryPrimitives.WriteUInt32BigEndian(combined.AsSpan(p + 12, 4), soa.Expire);
                    BinaryPrimitives.WriteUInt32BigEndian(combined.AsSpan(p + 16, 4), soa.Minimum);
                    return combined;
                }

            case SrvRecordData srv:
                {
                    byte[] target = EncodeCanonicalDomainName(srv.Target);
                    byte[] combined = new byte[6 + target.Length];
                    BinaryPrimitives.WriteUInt16BigEndian(combined.AsSpan(0, 2), srv.Priority);
                    BinaryPrimitives.WriteUInt16BigEndian(combined.AsSpan(2, 2), srv.Weight);
                    BinaryPrimitives.WriteUInt16BigEndian(combined.AsSpan(4, 2), srv.Port);
                    target.CopyTo(combined, 6);
                    return combined;
                }

            case NaptrRecordData naptr when naptr.Flags.Length <= 255 && naptr.Services.Length <= 255 && naptr.Regexp.Length <= 255:
                {
                    byte[] rep = EncodeCanonicalDomainName(naptr.Replacement);
                    int total = 4 + 1 + naptr.Flags.Length + 1 + naptr.Services.Length + 1 + naptr.Regexp.Length + rep.Length;
                    byte[] combined = new byte[total];
                    BinaryPrimitives.WriteUInt16BigEndian(combined.AsSpan(0, 2), naptr.Order);
                    BinaryPrimitives.WriteUInt16BigEndian(combined.AsSpan(2, 2), naptr.Preference);
                    int p = 4;
                    combined[p++] = (byte)naptr.Flags.Length;
                    naptr.Flags.CopyTo(combined, p);
                    p += naptr.Flags.Length;
                    combined[p++] = (byte)naptr.Services.Length;
                    naptr.Services.CopyTo(combined, p);
                    p += naptr.Services.Length;
                    combined[p++] = (byte)naptr.Regexp.Length;
                    naptr.Regexp.CopyTo(combined, p);
                    p += naptr.Regexp.Length;
                    rep.CopyTo(combined, p);
                    return combined;
                }

            case RrsigRecordData sig when sig.Header18.Length == 18:
                {
                    byte[] signer = EncodeCanonicalDomainName(sig.Signer);
                    byte[] combined = new byte[18 + signer.Length + sig.Signature.Length];
                    sig.Header18.CopyTo(combined, 0);
                    signer.CopyTo(combined, 18);
                    sig.Signature.CopyTo(combined, 18 + signer.Length);
                    return combined;
                }

            default:
                // RFC 4034 §6.2 / RFC 6840 §5.1: NSEC, NSEC3, DNSKEY, DS, SVCB/HTTPS, A/AAAA/TXT/CAA use exact wire octets.
                return rr.RawRData;
        }
    }

    /// <summary>
    /// Builds the complete RFC 4034 §3.1.8 To-Be-Signed (TBS) byte buffer for verifying an <c>RRSIG</c>
    /// covering an RRSet, using <c>RRSIG.OriginalTtl</c>, canonical owner synthesis, and sorted canonical RDATA.
    /// </summary>
    /// <param name="rrset">Non-empty covered RRSet sharing identical normalized owner, type, and class.</param>
    /// <param name="rrsig">Covering parsed <see cref="RrsigRecordData"/>.</param>
    /// <param name="signedData">Receives the assembled TBS buffer when valid.</param>
    /// <returns><see langword="true"/> if canonicalization succeeded; otherwise <see langword="false"/>.</returns>
    public static bool TryBuildSignedData(
        IReadOnlyList<DnsResourceRecord> rrset,
        RrsigRecordData rrsig,
        out byte[] signedData)
    {
        if (rrset.Count == 0 || rrsig.Header18.Length != 18)
        {
            signedData = Array.Empty<byte>();
            return false;
        }

        DnsResourceRecord first = rrset[0];
        byte sigLabels = rrsig.Header18[3];
        if (!TryBuildSignedOwnerWire(first.Name, sigLabels, out byte[] ownerWire))
        {
            signedData = Array.Empty<byte>();
            return false;
        }

        // Canonicalize every RDATA element and sort lexicographically per RFC 4034 §6.3, deduplicating identical RDATA.
        List<byte[]> canonicalRDatas = rrset
            .Select(BuildCanonicalRData)
            .OrderBy(static b => b, CanonicalByteComparer.Instance)
            .ToList();

        // Deduplicate identical canonical RDATA entries per RFC 4034 §6.3.
        for (int i = canonicalRDatas.Count - 1; i > 0; i--)
        {
            if (canonicalRDatas[i].AsSpan().SequenceEqual(canonicalRDatas[i - 1]))
            {
                canonicalRDatas.RemoveAt(i);
            }
        }

        byte[] signerWire = EncodeCanonicalDomainName(rrsig.Signer);
        uint originalTtl = BinaryPrimitives.ReadUInt32BigEndian(rrsig.Header18.AsSpan(4, 4));

        // Assemble TBS stream: RRSIG_RDATA(0..18 + Signer) || RR(0) || RR(1) ...
        using var ms = new MemoryStream();
        ms.Write(rrsig.Header18, 0, 18);
        ms.Write(signerWire, 0, signerWire.Length);

        Span<byte> fixedPrefix = stackalloc byte[10];
        BinaryPrimitives.WriteUInt16BigEndian(fixedPrefix[0..2], first.Type);
        BinaryPrimitives.WriteUInt16BigEndian(fixedPrefix[2..4], first.RawClass);
        BinaryPrimitives.WriteUInt32BigEndian(fixedPrefix[4..8], originalTtl);

        foreach (byte[] rdata in canonicalRDatas)
        {
            if (rdata.Length > ushort.MaxValue)
            {
                signedData = Array.Empty<byte>();
                return false;
            }

            ms.Write(ownerWire, 0, ownerWire.Length);
            BinaryPrimitives.WriteUInt16BigEndian(fixedPrefix[8..10], (ushort)rdata.Length);
            ms.Write(fixedPrefix);
            ms.Write(rdata, 0, rdata.Length);
        }

        signedData = ms.ToArray();
        return true;
    }

    /// <summary>
    /// Validates whether current UTC Unix time falls inside the <c>[Inception, Expiration]</c> window
    /// with optional clock-skew tolerance using RFC 1982 32-bit serial arithmetic.
    /// </summary>
    /// <param name="rrsig">Parsed <see cref="RrsigRecordData"/> containing big-endian timestamps at offsets 8..15.</param>
    /// <param name="utcNowSeconds">Current Unix epoch timestamp in seconds.</param>
    /// <param name="clockSkewSeconds">Allowable clock skew tolerance in seconds.</param>
    /// <returns><see langword="true"/> when currently valid; otherwise <see langword="false"/>.</returns>
    public static bool IsWithinValidityWindow(RrsigRecordData rrsig, long utcNowSeconds, int clockSkewSeconds)
    {
        if (rrsig.Header18.Length != 18)
        {
            return false;
        }

        uint expiration = BinaryPrimitives.ReadUInt32BigEndian(rrsig.Header18.AsSpan(8, 4));
        uint inception = BinaryPrimitives.ReadUInt32BigEndian(rrsig.Header18.AsSpan(12, 4));

        // Verify inception <= expiration in serial space and apply skew-adjusted bounds.
        if (unchecked((int)(expiration - inception)) < 0)
        {
            return false;
        }

        uint nowMinusSkew = unchecked((uint)(utcNowSeconds - clockSkewSeconds));
        uint nowPlusSkew = unchecked((uint)(utcNowSeconds + clockSkewSeconds));

        bool notExpired = unchecked((int)(expiration - nowMinusSkew)) >= 0;
        bool started = unchecked((int)(nowPlusSkew - inception)) >= 0;
        return notExpired && started;
    }

    /// <summary>
    /// Compares two domain names in RFC 4034 §6.1 canonical DNS label order (rightmost label first,
    /// unsigned octet-by-octet lowercase comparison per label).
    /// </summary>
    /// <param name="domainA">First domain name.</param>
    /// <param name="domainB">Second domain name.</param>
    /// <returns>Negative if <paramref name="domainA"/> precedes <paramref name="domainB"/>, zero if equal, positive otherwise.</returns>
    public static int CompareCanonicalDnsNames(string domainA, string domainB)
    {
        if (!DnsNameUtil.TryParseWireLabels(domainA, out byte[][] labelsA, out _) ||
            !DnsNameUtil.TryParseWireLabels(domainB, out byte[][] labelsB, out _))
        {
            return string.CompareOrdinal(DnsNameUtil.NormalizeFqdn(domainA), DnsNameUtil.NormalizeFqdn(domainB));
        }

        int idxA = labelsA.Length - 1;
        int idxB = labelsB.Length - 1;

        while (idxA >= 0 && idxB >= 0)
        {
            byte[] a = labelsA[idxA];
            byte[] b = labelsB[idxB];
            int minLen = Math.Min(a.Length, b.Length);

            for (int i = 0; i < minLen; i++)
            {
                byte ca = a[i] is >= (byte)'A' and <= (byte)'Z' ? (byte)(a[i] + 32) : a[i];
                byte cb = b[i] is >= (byte)'A' and <= (byte)'Z' ? (byte)(b[i] + 32) : b[i];
                if (ca != cb)
                {
                    return ca.CompareTo(cb);
                }
            }

            if (a.Length != b.Length)
            {
                return a.Length.CompareTo(b.Length);
            }

            idxA--;
            idxB--;
        }

        // Fewer total labels sorts earlier when all trailing labels matched (e.g., example.com < a.example.com).
        return labelsA.Length.CompareTo(labelsB.Length);
    }

    /// <summary>
    /// Checks whether an <c>NSEC</c> interval <c>[owner, nextDomain)</c> covers <paramref name="targetName"/>
    /// in RFC 4034 §6.1 circular canonical DNS order.
    /// </summary>
    /// <param name="owner">NSEC record owner name.</param>
    /// <param name="nextDomain">NSEC record <c>NextDomain</c> RDATA name.</param>
    /// <param name="targetName">Target domain name being proven non-existent.</param>
    /// <returns><see langword="true"/> if <paramref name="targetName"/> falls strictly inside the wrapped or linear span.</returns>
    public static bool NsecCoversName(string owner, string nextDomain, string targetName)
    {
        int cmpOwnerNext = CompareCanonicalDnsNames(owner, nextDomain);
        int cmpOwnerTarget = CompareCanonicalDnsNames(owner, targetName);
        int cmpTargetNext = CompareCanonicalDnsNames(targetName, nextDomain);

        // Single-record zone (owner == next): covers everything except owner itself.
        if (cmpOwnerNext == 0)
        {
            return cmpOwnerTarget != 0;
        }

        // Normal non-wrapping range: owner < target < next.
        if (cmpOwnerNext < 0)
        {
            return cmpOwnerTarget < 0 && cmpTargetNext < 0;
        }

        // Wrapping range at end of zone (next < owner): target > owner OR target < next.
        return cmpOwnerTarget < 0 || cmpTargetNext < 0;
    }

    /// <summary>
    /// Checks whether a specific RR type code bit is set inside RFC 4034/5155 encoded <paramref name="typeBitMaps"/>.
    /// </summary>
    /// <param name="typeBitMaps">Encoded bitmap window bytes.</param>
    /// <param name="rrType">16-bit RR type code to check.</param>
    /// <returns><see langword="true"/> if the bit is present; otherwise <see langword="false"/>.</returns>
    public static bool TypeBitmapContains(ReadOnlySpan<byte> typeBitMaps, ushort rrType)
    {
        byte targetWindow = (byte)(rrType >> 8);
        byte targetByte = (byte)((rrType & 0xFF) >> 3);
        int targetBitMask = 0x80 >> (rrType & 0x07);

        int pos = 0;
        while (pos + 2 <= typeBitMaps.Length)
        {
            byte window = typeBitMaps[pos];
            byte mapLen = typeBitMaps[pos + 1];
            pos += 2;

            if (pos + mapLen > typeBitMaps.Length)
            {
                return false;
            }

            if (window == targetWindow)
            {
                return targetByte < mapLen && (typeBitMaps[pos + targetByte] & targetBitMask) != 0;
            }

            if (window > targetWindow)
            {
                return false;
            }

            pos += mapLen;
        }

        return false;
    }

    /// <summary>
    /// Decodes all set RR type codes inside an RFC 4034 §4.1.2 / RFC 5155 §3.2 <c>TypeBitMaps</c> block
    /// into a sorted list of 16-bit RR type identifiers.
    /// </summary>
    /// <param name="typeBitMaps">Encoded type bitmap window octets from an <c>NSEC</c> or <c>NSEC3</c> record.</param>
    /// <returns>Ordered list of encoded 16-bit RR type codes.</returns>
    public static IReadOnlyList<ushort> DecodeTypeBitmap(ReadOnlySpan<byte> typeBitMaps)
    {
        if (typeBitMaps.IsEmpty)
        {
            return Array.Empty<ushort>();
        }

        var result = new List<ushort>();
        int pos = 0;

        // Walk each (Window Block #, Bitmap Length, Bitmap Octets) tuple sequentially.
        while (pos + 2 <= typeBitMaps.Length)
        {
            byte window = typeBitMaps[pos];
            byte mapLen = typeBitMaps[pos + 1];
            pos += 2;

            if (mapLen == 0 || mapLen > 32 || pos + mapLen > typeBitMaps.Length)
            {
                break;
            }

            for (int byteIndex = 0; byteIndex < mapLen; byteIndex++)
            {
                byte octet = typeBitMaps[pos + byteIndex];
                if (octet == 0)
                {
                    continue;
                }

                for (int bitIndex = 0; bitIndex < 8; bitIndex++)
                {
                    if ((octet & (0x80 >> bitIndex)) != 0)
                    {
                        ushort rrType = (ushort)((window << 8) | (byteIndex << 3) | bitIndex);
                        result.Add(rrType);
                    }
                }
            }

            pos += mapLen;
        }

        return result;
    }

    /// <summary>
    /// Computes an RFC 5155 §5 iterated SHA-1 NSEC3 hash digest over canonical wire <paramref name="domainName"/>.
    /// </summary>
    /// <param name="domainName">Domain name to hash.</param>
    /// <param name="salt">Zone NSEC3 salt octets.</param>
    /// <param name="iterations">Additional iteration count above the initial hash.</param>
    /// <returns>Raw 20-byte SHA-1 hash digest.</returns>
    public static byte[] ComputeNsec3Sha1Hash(string domainName, ReadOnlySpan<byte> salt, ushort iterations)
    {
        byte[] wireName = EncodeCanonicalDomainName(domainName);
        byte[] buf = new byte[wireName.Length + salt.Length];
        wireName.CopyTo(buf, 0);
        salt.CopyTo(buf.AsSpan(wireName.Length));

        // Iteration 0: H(canonical_wire_name || salt).
        byte[] digest = SHA1.HashData(buf);
        if (iterations == 0)
        {
            return digest;
        }

        // Subsequent iterations 1..iterations: H(digest || salt).
        byte[] iterBuf = new byte[digest.Length + salt.Length];
        salt.CopyTo(iterBuf.AsSpan(digest.Length));
        for (int i = 0; i < iterations; i++)
        {
            digest.CopyTo(iterBuf, 0);
            digest = SHA1.HashData(iterBuf);
        }

        return digest;
    }

    /// <summary>
    /// Decodes an RFC 4648 §7 Base32Hex label (as used for NSEC3 owner leftmost labels) into raw digest octets.
    /// </summary>
    /// <param name="base32Hex">Case-insensitive Base32Hex string without padding.</param>
    /// <param name="bytes">Receives decoded octets when valid.</param>
    /// <returns><see langword="true"/> if decoding succeeded; otherwise <see langword="false"/>.</returns>
    public static bool TryDecodeBase32Hex(string base32Hex, out byte[] bytes)
    {
        if (string.IsNullOrEmpty(base32Hex))
        {
            bytes = Array.Empty<byte>();
            return false;
        }

        var output = new List<byte>((base32Hex.Length * 5) / 8);
        int buffer = 0;
        int bitsLeft = 0;

        foreach (char ch in base32Hex)
        {
            char upper = char.ToUpperInvariant(ch);
            int val = Base32HexAlphabet.IndexOf(upper);
            if (val < 0)
            {
                bytes = Array.Empty<byte>();
                return false;
            }

            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8)
            {
                output.Add((byte)((buffer >> (bitsLeft - 8)) & 0xFF));
                bitsLeft -= 8;
            }
        }

        // Reject non-canonical excess bits (>= 5 trailing pad bits) or non-zero unused trailing bits per RFC 4648 §3.5.
        if (bitsLeft >= 5 || (bitsLeft > 0 && (buffer & ((1 << bitsLeft) - 1)) != 0))
        {
            bytes = Array.Empty<byte>();
            return false;
        }

        bytes = output.ToArray();
        return true;
    }

    /// <summary>
    /// Encodes raw NSEC3 hash bytes as lowercase Base32Hex string for direct label comparison.
    /// </summary>
    /// <param name="data">Raw digest octets.</param>
    /// <returns>Uppercase Base32Hex string.</returns>
    public static string ToBase32Hex(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return string.Empty;
        var sb = new StringBuilder(((data.Length * 8) + 4) / 5);
        int buffer = 0;
        int bitsLeft = 0;
        foreach (byte b in data)
        {
            buffer = (buffer << 8) | b;
            bitsLeft += 8;
            while (bitsLeft >= 5)
            {
                sb.Append(Base32HexAlphabet[(buffer >> (bitsLeft - 5)) & 0x1F]);
                bitsLeft -= 5;
            }
        }
        if (bitsLeft > 0)
        {
            sb.Append(Base32HexAlphabet[(buffer << (5 - bitsLeft)) & 0x1F]);
        }
        return sb.ToString();
    }

    /// <summary>
    /// Checks whether an <c>NSEC3</c> record interval covers a target 20-byte hash in circular Base32Hex order.
    /// </summary>
    /// <param name="ownerHash">20-byte hash extracted from NSEC3 owner leftmost label.</param>
    /// <param name="nextHash">20-byte <c>NextHashedOwnerName</c> from NSEC3 RDATA.</param>
    /// <param name="targetHash">20-byte hash being checked for coverage.</param>
    /// <returns><see langword="true"/> if strictly covered inside <c>(ownerHash, nextHash)</c>.</returns>
    public static bool Nsec3CoversHash(ReadOnlySpan<byte> ownerHash, ReadOnlySpan<byte> nextHash, ReadOnlySpan<byte> targetHash)
    {
        int cmpOwnerNext = ownerHash.SequenceCompareTo(nextHash);
        int cmpOwnerTarget = ownerHash.SequenceCompareTo(targetHash);
        int cmpTargetNext = targetHash.SequenceCompareTo(nextHash);

        if (cmpOwnerNext == 0)
        {
            return cmpOwnerTarget != 0;
        }

        if (cmpOwnerNext < 0)
        {
            return cmpOwnerTarget < 0 && cmpTargetNext < 0;
        }

        return cmpOwnerTarget < 0 || cmpTargetNext < 0;
    }

    /// <summary>
    /// Lexicographical unsigned byte-array comparer enforcing RFC 4034 §6.3 canonical RR ordering.
    /// </summary>
    private sealed class CanonicalByteComparer : IComparer<byte[]>
    {
        /// <summary>Singleton comparer instance.</summary>
        public static readonly CanonicalByteComparer Instance = new();

        /// <summary>Compares two byte arrays lexicographically as unsigned octet sequences.</summary>
        /// <param name="x">Left RDATA byte array.</param>
        /// <param name="y">Right RDATA byte array.</param>
        /// <returns>Comparison result (<c>&lt;0</c>, <c>0</c>, or <c>&gt;0</c>).</returns>
        public int Compare(byte[]? x, byte[]? y)
        {
            if (ReferenceEquals(x, y)) return 0;
            if (x is null) return -1;
            if (y is null) return 1;
            return x.AsSpan().SequenceCompareTo(y);
        }
    }
}
