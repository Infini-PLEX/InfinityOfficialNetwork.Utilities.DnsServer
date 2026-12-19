#nullable enable

using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;

/// <summary>
/// Real cryptographic DNSSEC zone helper using ECDSA P-256 (Algorithm 13) and SHA-256 DS digests (DigestType 2)
/// to build genuine signed DNSKEY, DS, RRSet, wildcard, NSEC, and NSEC3 test messages.
/// </summary>
internal sealed class FakeDnssecZone : IDisposable
{
    private readonly ECDsa _ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public string ZoneApex { get; }
    public ushort KeyTag { get; }
    public byte[] PublicKeyBytes { get; }
    public byte[] DnskeyRData { get; }
    public DnskeyRecordData DnskeyDetails { get; }
    public DsRecordData DsDetails { get; }
    public byte[] DsRData { get; }

    public FakeDnssecZone(string zoneApex, ushort flags = 257)
    {
        ZoneApex = zoneApex;
        ECParameters ec = _ecdsa.ExportParameters(includePrivateParameters: false);
        PublicKeyBytes = new byte[64];
        ec.Q.X!.CopyTo(PublicKeyBytes.AsSpan(0, 32));
        ec.Q.Y!.CopyTo(PublicKeyBytes.AsSpan(32, 32));

        DnskeyRData = FakeDnsPacketBuilder.DnskeyRData(flags, 3, 13, PublicKeyBytes);
        KeyTag = DnssecCryptoVerifier.ComputeKeyTag(DnskeyRData);
        DnskeyDetails = new DnskeyRecordData(flags, 3, 13, PublicKeyBytes, KeyTag);

        byte[] ownerWire = DnssecCanonicalizer.EncodeCanonicalDomainName(zoneApex);
        byte[] digestInput = FakeDnsPacketBuilder.Concat(ownerWire, DnskeyRData);
        byte[] digest = SHA256.HashData(digestInput);
        DsDetails = new DsRecordData(KeyTag, 13, 2, digest);
        DsRData = FakeDnsPacketBuilder.DsRData(KeyTag, 13, 2, digest);
    }

    public DnsResourceRecord BuildDnskeyRecord(uint ttl = 3600) =>
        new(ZoneApex, 48, 1, ttl, (ushort)DnskeyRData.Length, $"257 3 13", DnskeyRData, DnskeyDetails);

    public DnsResourceRecord BuildDsRecord(uint ttl = 3600) =>
        new(ZoneApex, 43, 1, ttl, (ushort)DsRData.Length, $"{KeyTag} 13 2", DsRData, DsDetails);

    public DnsResourceRecord SignRrSet(
        IReadOnlyList<DnsResourceRecord> rrSet,
        long? inceptionUnix = null,
        long? expirationUnix = null,
        byte? labelCountOverride = null,
        string? signerOverride = null,
        bool corruptSignature = false)
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        uint inc = (uint)(inceptionUnix ?? (now - 3600));
        uint exp = (uint)(expirationUnix ?? (now + 3600));
        string owner = rrSet[0].Name;
        ushort covered = rrSet[0].Type;
        uint origTtl = rrSet[0].Ttl;
        string signer = signerOverride ?? ZoneApex;

        byte labels = labelCountOverride ?? CountLabels(owner);
        byte[] header18 = new byte[18];
        BinaryPrimitives.WriteUInt16BigEndian(header18.AsSpan(0, 2), covered);
        header18[2] = 13; // ECDSAP256SHA256
        header18[3] = labels;
        BinaryPrimitives.WriteUInt32BigEndian(header18.AsSpan(4, 4), origTtl);
        BinaryPrimitives.WriteUInt32BigEndian(header18.AsSpan(8, 4), exp);
        BinaryPrimitives.WriteUInt32BigEndian(header18.AsSpan(12, 4), inc);
        BinaryPrimitives.WriteUInt16BigEndian(header18.AsSpan(16, 2), KeyTag);

        var tempSig = new RrsigRecordData(header18, signer, Array.Empty<byte>());
        if (!DnssecCanonicalizer.TryBuildSignedData(rrSet, tempSig, out byte[] tbs))
        {
            throw new InvalidOperationException("Failed to build canonical TBS signed data.");
        }

        byte[] sigBytes = _ecdsa.SignData(tbs, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        if (corruptSignature) sigBytes[0] ^= 0xFF;

        byte[] rdata = FakeDnsPacketBuilder.Concat(header18, FakeDnsPacketBuilder.EncodeName(signer), sigBytes);
        var details = new RrsigRecordData(header18, signer, sigBytes);
        return new DnsResourceRecord(owner, 46, rrSet[0].RawClass, origTtl, (ushort)rdata.Length, $"RRSIG {DnsTypes.FormatRecordType(covered)}", rdata, details);
    }

    public DnsMessage BuildSelfSignedDnskeyMessage()
    {
        DnsResourceRecord dnskey = BuildDnskeyRecord();
        DnsResourceRecord sig = SignRrSet([dnskey]);
        return BuildMessage(".", 48, 0, [dnskey, sig], []);
    }

    public DnsMessage BuildSignedDsMessage(FakeDnssecZone child, uint ttl = 3600)
    {
        DnsResourceRecord ds = child.BuildDsRecord(ttl);
        DnsResourceRecord sig = SignRrSet([ds]);
        return BuildMessage(child.ZoneApex, 43, 0, [ds, sig], []);
    }

    public DnsMessage BuildSignedDnskeyMessage(uint ttl = 3600)
    {
        DnsResourceRecord dnskey = BuildDnskeyRecord(ttl);
        DnsResourceRecord sig = SignRrSet([dnskey]);
        return BuildMessage(ZoneApex, 48, 0, [dnskey, sig], []);
    }

    public static DnsResourceRecord BuildARecord(string name, string ipv4, uint ttl = 300)
    {
        IPAddress ip = IPAddress.Parse(ipv4);
        byte[] raw = ip.GetAddressBytes();
        return new DnsResourceRecord(name, 1, 1, ttl, (ushort)raw.Length, ipv4, raw, new AddressRecordData(ip));
    }

    public static DnsResourceRecord BuildSoaRecord(string zone, uint ttl = 300)
    {
        string suffix = zone == "." ? string.Empty : zone.TrimEnd('.') + ".";
        string mname = $"ns1.{suffix}";
        string rname = $"hostmaster.{suffix}";
        byte[] raw = FakeDnsPacketBuilder.SoaRData(mname, rname, 1, 3600, 600, 86400, ttl);
        return new DnsResourceRecord(zone, 6, 1, ttl, (ushort)raw.Length, "SOA", raw,
            new SoaRecordData(mname, rname, 1, 3600, 600, 86400, ttl));
    }

    public static DnsResourceRecord BuildNsecRecord(string owner, string nextDomain, ushort[] types, uint ttl = 300)
    {
        byte[] bitmap = FakeDnsPacketBuilder.BuildTypeBitmap(types);
        byte[] raw = FakeDnsPacketBuilder.NsecRData(nextDomain, bitmap);
        return new DnsResourceRecord(owner, 47, 1, ttl, (ushort)raw.Length, $"NSEC {nextDomain}", raw, new NsecRecordData(nextDomain, bitmap));
    }

    public static DnsResourceRecord BuildNsec3Record(
        string zoneApex,
        string hashedName,
        byte[] nextHash,
        ushort[] types,
        byte flags = 0,
        byte[]? salt = null,
        ushort iterations = 0,
        uint ttl = 300)
    {
        byte[] s = salt ?? Array.Empty<byte>();
        byte[] hash = DnssecCanonicalizer.ComputeNsec3Sha1Hash(hashedName, s, iterations);
        string b32 = DnssecCanonicalizer.ToBase32Hex(hash);
        string owner = zoneApex == "." ? $"{b32}." : $"{b32}.{zoneApex}";
        byte[] bitmap = FakeDnsPacketBuilder.BuildTypeBitmap(types);
        byte[] raw = FakeDnsPacketBuilder.Nsec3RData(1, flags, iterations, s, nextHash, bitmap);
        return new DnsResourceRecord(owner, 50, 1, ttl, (ushort)raw.Length, "NSEC3", raw,
            new Nsec3RecordData(1, flags, iterations, s, nextHash, bitmap));
    }

    public static DnsMessage BuildMessage(
        string qname,
        ushort qtype,
        uint rcode,
        IReadOnlyList<DnsResourceRecord> answers,
        IReadOnlyList<DnsResourceRecord> authorities,
        IReadOnlyList<DnsResourceRecord>? additionals = null)
    {
        IReadOnlyList<DnsResourceRecord> add = additionals ?? Array.Empty<DnsResourceRecord>();
        var hdr = new DnsHeader(
            Id: 0x1000,
            RawFlags: (ushort)(0x8580 | (rcode & 0x0F)),
            IsResponse: true,
            Opcode: 0,
            AuthoritativeAnswer: true,
            Truncated: false,
            RecursionDesired: true,
            RecursionAvailable: true,
            AuthenticData: false,
            CheckingDisabled: false,
            HeaderResponseCode: (byte)(rcode & 0x0F),
            QuestionCount: 1,
            AnswerCount: (ushort)answers.Count,
            AuthorityCount: (ushort)authorities.Count,
            AdditionalCount: (ushort)add.Count);
        return new DnsMessage(hdr, rcode, null, [new DnsQuestion(qname, qtype, 1)], answers, authorities, add);
    }

    private static byte CountLabels(string name)
    {
        string trimmed = name.Trim().TrimEnd('.');
        if (trimmed.Length == 0 || trimmed == ".") return 0;
        string[] parts = trimmed.Split('.');
        int count = parts.Length;
        if (parts[0] == "*") count--;
        return (byte)count;
    }

    public void Dispose() => _ecdsa.Dispose();
}
