#nullable enable

using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using Microsoft.Extensions.Logging.Abstractions;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Unit;

[TestClass]
public sealed class ProtocolAndDnssecDeepCoverageTests
{
    [TestMethod]
    public void WireProtocol_IncomingQuery_OpcodeEdnsErrorsAndCompressionBoundaries()
    {
        // Non-zero Opcode without question section (valid empty query)
        byte[] nonZeroOpcode = new FakeDnsPacketBuilder()
            .WithHeader(id: 0x2001, isResponse: false, opcode: 5, rd: false)
            .Build();
        WireParseResult<IncomingDnsQuery> opRes = DnsWireProtocol.TryParseIncomingQuery(nonZeroOpcode, NullLogger.Instance);
        Assert.IsTrue(opRes.IsSuccess);
        Assert.AreEqual(5, opRes.Value!.Opcode);
        Assert.IsNull(opRes.Value.Question);

        // Trailing garbage bytes after incoming query
        byte[] trailingPkt = new FakeDnsPacketBuilder()
            .WithHeader(id: 0x2002, isResponse: false, opcode: 0)
            .AddQuestion("trailing.example", 1, 1)
            .WithTrailingBytes([0xDE, 0xAD])
            .Build();
        Assert.IsFalse(DnsWireProtocol.TryParseIncomingQuery(trailingPkt, NullLogger.Instance).IsSuccess);

        // Duplicate OPT record rejected
        byte[] dupOpt = new FakeDnsPacketBuilder()
            .WithHeader(id: 0x2003, isResponse: false)
            .AddQuestion("dupopt.example", 1, 1)
            .AddOpt(udpSize: 1232)
            .AddOpt(udpSize: 1232)
            .Build();
        Assert.IsFalse(DnsWireProtocol.TryParseIncomingQuery(dupOpt, NullLogger.Instance).IsSuccess);

        // Non-root owner on OPT rejected
        byte[] badOptOwner = new FakeDnsPacketBuilder()
            .WithHeader(id: 0x2004, isResponse: false)
            .AddQuestion("badowner.example", 1, 1)
            .AddOpt(udpSize: 1232, ownerName: "notroot.example")
            .Build();
        Assert.IsFalse(DnsWireProtocol.TryParseIncomingQuery(badOptOwner, NullLogger.Instance).IsSuccess);

        // Bad COOKIE length (option code 10, length 4 instead of 8 or 16..40)
        byte[] badCookieOpt = FakeDnsPacketBuilder.EdnsOption(10, [1, 2, 3, 4]);
        byte[] badCookiePkt = new FakeDnsPacketBuilder()
            .WithHeader(id: 0x2005, isResponse: false)
            .AddQuestion("cookie.example", 1, 1)
            .AddOpt(optionsRdata: badCookieOpt)
            .Build();
        Assert.IsFalse(DnsWireProtocol.TryParseIncomingQuery(badCookiePkt, NullLogger.Instance).IsSuccess);

        // Valid 16-byte COOKIE + valid EDE (15, 2 bytes) + KeepAlive (code 11, 0 bytes)
        byte[] validCookieOpt = FakeDnsPacketBuilder.EdnsOption(10, new byte[16]);
        byte[] validKeepAlive = FakeDnsPacketBuilder.EdnsOption(11, []);
        byte[] ednsComboPkt = new FakeDnsPacketBuilder()
            .WithHeader(id: 0x2006, isResponse: false)
            .AddQuestion("combo.example", 1, 1)
            .AddOpt(optionsRdata: FakeDnsPacketBuilder.Concat(validCookieOpt, validKeepAlive))
            .Build();
        WireParseResult<IncomingDnsQuery> comboRes = DnsWireProtocol.TryParseIncomingQuery(ednsComboPkt, NullLogger.Instance);
        Assert.IsTrue(comboRes.IsSuccess);
        Assert.IsTrue(comboRes.Value!.Edns!.KeepaliveRequested);
        Assert.IsTrue(comboRes.Value.Edns.OptionsSummary.Any(s => s.Contains("COOKIE", StringComparison.OrdinalIgnoreCase)));

        // Bad EDE length (< 2 bytes for code 15): strict client query rejects, lenient upstream response formats raw hex summary
        byte[] badEde = FakeDnsPacketBuilder.EdnsOption(15, [0x01]);
        byte[] badEdeQuery = new FakeDnsPacketBuilder()
            .WithHeader(id: 0x2007, isResponse: false)
            .AddQuestion("ede.example", 1, 1)
            .AddOpt(optionsRdata: badEde)
            .Build();
        Assert.IsFalse(DnsWireProtocol.TryParseIncomingQuery(badEdeQuery, NullLogger.Instance).IsSuccess);
        byte[] badEdeResp = new FakeDnsPacketBuilder()
            .WithHeader(id: 0x2007, isResponse: true)
            .AddQuestion("ede.example", 1, 1)
            .AddOpt(optionsRdata: badEde)
            .Build();
        WireParseResult<DnsMessage> edeRespParsed = DnsWireProtocol.TryParseDnsResponse(badEdeResp, 0x2007, new DnsQuerySpec("ede.example", 1, 1), NullLogger.Instance);
        Assert.IsTrue(edeRespParsed.IsSuccess);
        Assert.IsTrue(edeRespParsed.Value!.EdnsInfo!.OptionsSummary.Any(s => s.Contains("EDE=(0x01)", StringComparison.Ordinal)));

        // Response with truncated EDNS option header (<4 bytes left) rejected
        byte[] truncOptPkt = new FakeDnsPacketBuilder()
            .WithHeader(id: 0x2008, isResponse: true)
            .AddQuestion("truncopt.example", 1, 1)
            .AddOpt(optionsRdata: [0x00, 0x0A, 0x00])
            .Build();
        Assert.IsFalse(DnsWireProtocol.TryParseDnsResponse(truncOptPkt, 0x2008, new DnsQuerySpec("truncopt.example", 1, 1), NullLogger.Instance).IsSuccess);

        // Response with pointer out of bounds (> packet length)
        byte[] outOfBoundsPtr = new byte[18];
        BinaryPrimitives.WriteUInt16BigEndian(outOfBoundsPtr.AsSpan(0, 2), 0x2009);
        BinaryPrimitives.WriteUInt16BigEndian(outOfBoundsPtr.AsSpan(2, 2), 0x8180);
        BinaryPrimitives.WriteUInt16BigEndian(outOfBoundsPtr.AsSpan(4, 2), 1);
        outOfBoundsPtr[12] = 0xC0;
        outOfBoundsPtr[13] = 0xFF;
        Assert.IsFalse(DnsWireProtocol.TryParseDnsResponse(outOfBoundsPtr, 0x2009, new DnsQuerySpec("oob.example", 1, 1), NullLogger.Instance).IsSuccess);
    }

    [TestMethod]
    public void WireProtocol_Writer_LegacyRDataTypesOverflowAndInvalidRollback()
    {
        byte[] reqPkt = FakeDnsFixtures.BuildQuery(0x3001, "writer.example", 255, includeEdns: true, dnssecOk: true);
        IncomingDnsQuery req = DnsWireProtocol.TryParseIncomingQuery(reqPkt).Value!;

        // Round-trip MINFO(14), RP(17), MG(8), MR(9), AAAA(28), opaque (13 HINFO), NAPTR, SVCB, NSEC, RRSIG, SOA, SRV, MX
        var minfoRaw = FakeDnsPacketBuilder.TwoNameRData("rmail.writer.example", "email.writer.example");
        var rpRaw = FakeDnsPacketBuilder.TwoNameRData("mbox.writer.example", "txt.writer.example");
        var mgRaw = FakeDnsPacketBuilder.EncodeName("grp.writer.example");
        var mrRaw = FakeDnsPacketBuilder.EncodeName("rename.writer.example");
        var mxRaw = FakeDnsPacketBuilder.MxRData(10, "mail.writer.example");
        var soaRaw = FakeDnsPacketBuilder.SoaRData("ns1.writer.example", "host.writer.example");
        var srvRaw = FakeDnsPacketBuilder.SrvRData(10, 20, 443, "svc.writer.example");
        var naptrRaw = FakeDnsPacketBuilder.NaptrRData(10, 20, "U", "E2U+sip", "!^.*$!sip:x@y!", "next.writer.example");
        var svcbRaw = FakeDnsPacketBuilder.SvcbRData(1, "svc.writer.example", (1, [0x02, (byte)'h', (byte)'2']));
        var nsecRaw = FakeDnsPacketBuilder.NsecRData("z.writer.example", FakeDnsPacketBuilder.BuildTypeBitmap(1, 14, 17));
        var hinfoRaw = FakeDnsPacketBuilder.HinfoRData("X64", "LINUX");

        var answers = new List<DnsResourceRecord>
        {
            new("writer.example.", 14, 1, 300, (ushort)minfoRaw.Length, "MINFO", minfoRaw, new TwoDomainRecordData("rmail.writer.example.", "email.writer.example.")),
            new("writer.example.", 17, 1, 300, (ushort)rpRaw.Length, "RP", rpRaw, new TwoDomainRecordData("mbox.writer.example.", "txt.writer.example.")),
            new("writer.example.", 8, 1, 300, (ushort)mgRaw.Length, "MG", mgRaw, new DomainTargetRecordData("grp.writer.example.")),
            new("writer.example.", 9, 1, 300, (ushort)mrRaw.Length, "MR", mrRaw, new DomainTargetRecordData("rename.writer.example.")),
            new("writer.example.", 15, 1, 300, (ushort)mxRaw.Length, "MX", mxRaw, new PrefDomainRecordData(10, "mail.writer.example.")),
            new("writer.example.", 6, 1, 300, (ushort)soaRaw.Length, "SOA", soaRaw, new SoaRecordData("ns1.writer.example.", "host.writer.example.", 1, 3600, 600, 86400, 300)),
            new("writer.example.", 33, 1, 300, (ushort)srvRaw.Length, "SRV", srvRaw, new SrvRecordData(10, 20, 443, "svc.writer.example.")),
            new("writer.example.", 35, 1, 300, (ushort)naptrRaw.Length, "NAPTR", naptrRaw, new NaptrRecordData(10, 20, "U"u8.ToArray(), "E2U+sip"u8.ToArray(), "!^.*$!sip:x@y!"u8.ToArray(), "next.writer.example.")),
            new("writer.example.", 64, 1, 300, (ushort)svcbRaw.Length, "SVCB", svcbRaw, new SvcbRecordData(1, "svc.writer.example.", [0x00, 0x01, 0x00, 0x03, 0x02, (byte)'h', (byte)'2'])),
            new("writer.example.", 47, 1, 300, (ushort)nsecRaw.Length, "NSEC", nsecRaw, new NsecRecordData("z.writer.example.", FakeDnsPacketBuilder.BuildTypeBitmap(1, 14, 17))),
            new("writer.example.", 13, 1, 300, (ushort)hinfoRaw.Length, "HINFO", hinfoRaw, null)
        };

        var msg = new DnsMessage(
            new DnsHeader(0x3001, 0x8580, true, 0, true, false, true, true, false, false, 0, 1, (ushort)answers.Count, 0, 0),
            0, null, [new DnsQuestion("writer.example.", 255, 1)], answers, [], []);

        // Large TCP packet fits all 11 records
        WireResponsePacket tcpWire = DnsWireProtocol.BuildWireResponse(req, msg, 65535, 1232, isTcp: true, tcpKeepaliveSeconds: 120, minimalResponses: false, enableIPv6: true, dnssecEnabled: true, NullLogger.Instance);
        Assert.IsFalse(tcpWire.Truncated);
        Assert.AreEqual(11, tcpWire.AnswerCount);
        WireParseResult<DnsMessage> parsed = DnsWireProtocol.TryParseDnsResponse(tcpWire.Bytes, 0x3001, new DnsQuerySpec("writer.example", 255, 1), NullLogger.Instance);
        Assert.IsTrue(parsed.IsSuccess);
        Assert.AreEqual(11, parsed.Value!.Answers.Count);

        // Tight 128-byte UDP packet hits Overflow rollback and sets Truncated=true (TC=1)
        WireResponsePacket udpTrunc = DnsWireProtocol.BuildWireResponse(req, msg, 128, 512, isTcp: false, tcpKeepaliveSeconds: 120, minimalResponses: false, enableIPv6: true, dnssecEnabled: true, NullLogger.Instance);
        Assert.IsTrue(udpTrunc.Truncated);

        // Invalid NAPTR > 255 flag bytes & invalid owner domain rollback cleanly without crashing
        string tooLongLabel = new string('x', 65) + ".invalid";
        var badRecords = new List<DnsResourceRecord>
        {
            new("ok.writer.example.", 35, 1, 60, 0, "NAPTR", [], new NaptrRecordData(1, 1, new byte[256], [], [], "x.example.")),
            new(tooLongLabel, 1, 1, 60, 4, "1.2.3.4", [1, 2, 3, 4], new AddressRecordData(IPAddress.Parse("1.2.3.4")))
        };
        var invalidMsg = msg with { Answers = badRecords };
        WireResponsePacket invalidFiltered = DnsWireProtocol.BuildWireResponse(req, invalidMsg, 65535, 1232, isTcp: true, tcpKeepaliveSeconds: 120, minimalResponses: true, enableIPv6: true, dnssecEnabled: true, NullLogger.Instance);
        Assert.AreEqual(0, invalidFiltered.AnswerCount);
    }

    [TestMethod]
    public void NameUtil_And_DnssecCanonicalizer_ExhaustiveEdgeCases()
    {
        // Escape sequences, trailing backslash, overlong labels/names
        Assert.IsTrue(DnsNameUtil.TryParseWireLabels(@"sub\.label.example.com.", out byte[][] escapedLabels, out _));
        Assert.AreEqual(3, escapedLabels.Length);
        Assert.IsFalse(DnsNameUtil.TryParseWireLabels(@"trailing\", out _, out _));
        Assert.IsFalse(DnsNameUtil.TryParseWireLabels(new string('a', 64) + ".com", out _, out _));
        string longName = string.Join('.', Enumerable.Repeat(new string('a', 50), 6));
        Assert.IsFalse(DnsNameUtil.TryParseWireLabels(longName, out _, out _));

        // DNAME substitution success & overlong synthesis (>255 octets)
        Assert.IsTrue(DnsNameUtil.TrySubstituteDname("a.b.old.example.", "old.example.", "new.example.", out string subOk, out _));
        Assert.AreEqual("a.b.new.example", subOk);
        string bigTarget = string.Join('.', Enumerable.Repeat(new string('z', 50), 4)) + ".";
        Assert.IsFalse(DnsNameUtil.TrySubstituteDname(new string('x', 60) + ".old.example.", "old.example.", bigTarget, out _, out _));

        // Canonicalizer: invalid signer/owner names & sigLabels > labelCount
        Assert.IsFalse(DnssecCanonicalizer.TryBuildSignedOwnerWire("a.example.com.", 10, out _));
        Assert.IsFalse(DnssecCanonicalizer.TryBuildSignedOwnerWire(new string('a', 64), 1, out _));
        Assert.IsFalse(DnssecCanonicalizer.TryBuildSignedData([], new RrsigRecordData(new byte[18], ".", []), out _));
        var badSig = new RrsigRecordData(new byte[17], ".", []);
        Assert.IsFalse(DnssecCanonicalizer.TryBuildSignedData([FakeDnssecZone.BuildARecord("a.example.", "1.2.3.4")], badSig, out _));
        Assert.IsFalse(DnssecCanonicalizer.IsWithinValidityWindow(badSig, 1000, 300));

        // Canonicalizer: BuildCanonicalRData for MINO(14), MX(15), SRV(33), NAPTR(35), SOA(6), RRSIG(46)
        DnsResourceRecord soaRr = FakeDnssecZone.BuildSoaRecord("EX.COM.");
        Assert.IsTrue(DnssecCanonicalizer.BuildCanonicalRData(soaRr).Length > 20);
        var srvRr = new DnsResourceRecord("EX.COM.", 33, 1, 60, 0, "", [], new SrvRecordData(1, 2, 443, "TARGET.EX.COM."));
        Assert.IsTrue(DnssecCanonicalizer.BuildCanonicalRData(srvRr).Length > 6);
        var naptrRr = new DnsResourceRecord("EX.COM.", 35, 1, 60, 0, "", [], new NaptrRecordData(1, 2, "S"u8.ToArray(), "sip"u8.ToArray(), ""u8.ToArray(), "REP.EX.COM."));
        Assert.IsTrue(DnssecCanonicalizer.BuildCanonicalRData(naptrRr).Length > 8);
        var rrsigRr = new DnsResourceRecord("EX.COM.", 46, 1, 60, 0, "", [], new RrsigRecordData(new byte[18], "SIGNER.EX.COM.", [1, 2, 3]));
        Assert.IsTrue(DnssecCanonicalizer.BuildCanonicalRData(rrsigRr).Length > 21);
        var mxRr = new DnsResourceRecord("EX.COM.", 15, 1, 60, 0, "", [], new PrefDomainRecordData(10, "MAIL.EX.COM."));
        Assert.IsTrue(DnssecCanonicalizer.BuildCanonicalRData(mxRr).Length > 4);
        var minfoRr = new DnsResourceRecord("EX.COM.", 14, 1, 60, 0, "", [], new TwoDomainRecordData("A.EX.COM.", "B.EX.COM."));
        Assert.IsTrue(DnssecCanonicalizer.BuildCanonicalRData(minfoRr).Length > 4);

        // Multi-window TypeBitmap (window 0 + window 1 type 257 CAA + window 128 type 32769 DLV)
        byte[] multiBitmap = FakeDnsPacketBuilder.BuildTypeBitmap(1, 28, 257, 32769);
        IReadOnlyList<ushort> decoded = DnssecCanonicalizer.DecodeTypeBitmap(multiBitmap);
        CollectionAssert.AreEqual(new ushort[] { 1, 28, 257, 32769 }, decoded.ToArray());
        Assert.IsTrue(DnssecCanonicalizer.TypeBitmapContains(multiBitmap, 257));
        Assert.IsFalse(DnssecCanonicalizer.TypeBitmapContains(multiBitmap, 2));
        Assert.IsFalse(DnssecCanonicalizer.TypeBitmapContains(multiBitmap, 999));

        // Corrupt TypeBitmap handling
        Assert.AreEqual(0, DnssecCanonicalizer.DecodeTypeBitmap([0, 0]).Count);
        Assert.AreEqual(0, DnssecCanonicalizer.DecodeTypeBitmap([0, 33, 1]).Count);
        Assert.IsFalse(DnssecCanonicalizer.TypeBitmapContains([0, 5, 1], 1));

        // Base32Hex edge cases (empty, invalid char, excess trailing bits, non-zero trailing pad)
        Assert.IsFalse(DnssecCanonicalizer.TryDecodeBase32Hex("", out _));
        Assert.IsFalse(DnssecCanonicalizer.TryDecodeBase32Hex("ZZZZ!", out _));
        Assert.IsFalse(DnssecCanonicalizer.TryDecodeBase32Hex("001", out _)); // non-zero unused bits / bad pad
        Assert.AreEqual(string.Empty, DnssecCanonicalizer.ToBase32Hex(ReadOnlySpan<byte>.Empty));
    }

    [TestMethod]
    public void DnssecCryptoVerifier_RsaAlgorithmsAndKeyTagBranches()
    {
        // Legacy Algorithm 1 KeyTag rule
        byte[] alg1Key = [0x01, 0x01, 0x03, 0x01, 0xAA, 0xBB, 0xCC, 0xDD];
        Assert.AreEqual((ushort)0xBBCC, DnssecCryptoVerifier.ComputeKeyTag(alg1Key));
        Assert.AreEqual((ushort)0, DnssecCryptoVerifier.ComputeKeyTag([1, 2, 3]));

        // Real RSA-2048 signing across DNSSEC Alg 5 (SHA1), Alg 7 (SHA1), Alg 8 (SHA256), Alg 10 (SHA512)
        // including 3-octet exponent length format [0x00, hi, lo, exponent...]
        using RSA rsa = RSA.Create(2048);
        RSAParameters pub = rsa.ExportParameters(false);
        byte[] tbs = Encoding.ASCII.GetBytes("test-canonical-rrset-data");

        byte[] rfc3110Std = FakeDnsPacketBuilder.Concat([(byte)pub.Exponent!.Length], pub.Exponent, pub.Modulus!);
        byte[] rfc3110ThreeByteExpLen = FakeDnsPacketBuilder.Concat([0x00], FakeDnsPacketBuilder.U16((ushort)pub.Exponent.Length), pub.Exponent, pub.Modulus!);

        var testCases = new (byte Alg, HashAlgorithmName Hash, byte DigestType, Func<byte[], byte[]> Hasher, byte[] KeyBlob)[]
        {
            (5, HashAlgorithmName.SHA1, 1, SHA1.HashData, rfc3110Std),
            (7, HashAlgorithmName.SHA1, 1, SHA1.HashData, rfc3110ThreeByteExpLen),
            (8, HashAlgorithmName.SHA256, 2, SHA256.HashData, rfc3110Std),
            (10, HashAlgorithmName.SHA512, 4, SHA384.HashData, rfc3110ThreeByteExpLen),
        };

        foreach ((byte alg, HashAlgorithmName hashAlg, byte digestType, Func<byte[], byte[]> hasher, byte[] keyBlob) in testCases)
        {
            byte[] rawDnskey = FakeDnsPacketBuilder.DnskeyRData(257, 3, alg, keyBlob);
            ushort keyTag = DnssecCryptoVerifier.ComputeKeyTag(rawDnskey);
            var keyData = new DnskeyRecordData(257, 3, alg, keyBlob, keyTag);

            byte[] sig = rsa.SignData(tbs, hashAlg, RSASignaturePadding.Pkcs1);
            Assert.IsTrue(DnssecCryptoVerifier.VerifyRrsigSignature(keyData, alg, tbs, sig), $"Alg {alg} verify failed");

            sig[0] ^= 0x55;
            Assert.IsFalse(DnssecCryptoVerifier.VerifyRrsigSignature(keyData, alg, tbs, sig), $"Alg {alg} should reject tampered sig");

            // DS verification (SHA1=1, SHA256=2, SHA384=4)
            byte[] ownerWire = DnssecCanonicalizer.EncodeCanonicalDomainName("rsa.example.");
            byte[] dsDigest = hasher(FakeDnsPacketBuilder.Concat(ownerWire, rawDnskey));
            var ds = new DsRecordData(keyTag, alg, digestType, dsDigest);
            Assert.IsTrue(DnssecCryptoVerifier.VerifyDsMatchesDnskey("rsa.example.", keyData, rawDnskey, ds));

            // Revoked bit (0x0080) or missing ZoneKey bit (0x0100) rejected
            var revoked = keyData with { Flags = 257 | 0x0080 };
            Assert.IsFalse(DnssecCryptoVerifier.VerifyDsMatchesDnskey("rsa.example.", revoked, rawDnskey, ds));
            Assert.IsFalse(DnssecCryptoVerifier.VerifyRrsigSignature(revoked, alg, tbs, sig));
        }

        // Malformed RSA & ECDSA blobs safely return false
        var shortKey = new DnskeyRecordData(257, 3, 8, [0x00, 0x00, 0x01, 0x01], 1);
        Assert.IsFalse(DnssecCryptoVerifier.VerifyRrsigSignature(shortKey, 8, tbs, new byte[256]));
        var badEcdsa = new DnskeyRecordData(257, 3, 13, new byte[64], 1);
        Assert.IsFalse(DnssecCryptoVerifier.VerifyRrsigSignature(badEcdsa, 13, tbs, new byte[64]));
        Assert.IsFalse(DnssecCryptoVerifier.VerifyRrsigSignature(badEcdsa, 250, tbs, new byte[64]));
    }

    [TestMethod]
    public async Task DnssecValidator_WildcardEntUnsupportedAlgsCapacityAndChainFailures()
    {
        using var root = new FakeDnssecZone(".");
        using var com = new FakeDnssecZone("com.");
        using var secure = new FakeDnssecZone("secure.com.");
        using var wildcardZone = new FakeDnssecZone("wc.com.");

        var opts = new DnssecValidationOptions
        {
            Enabled = true,
            ClockSkewSeconds = 300,
            MaxNsec3Iterations = 10,
            MaxZoneTrustCacheEntries = 100, // trigger capacity eviction path (>100 entries)
            MinRecordTtlSeconds = 60,
            MaxPositiveTtlSeconds = 3600,
            MaxNegativeTtlSeconds = 600,
            ChainFetchTimeout = TimeSpan.FromSeconds(5)
        };

        var validator = new DnssecValidator(opts, NullLogger<DnssecValidator>.Instance, [root.DsDetails]);

        // 1. Wildcard NSEC non-existence proof (a.b.wc.com expanded from *.wc.com with labelCount=2)
        DnsResourceRecord wcExpandedA = FakeDnssecZone.BuildARecord("sub.wc.com.", "192.0.2.88");
        DnsResourceRecord wcSig = wildcardZone.SignRrSet([wcExpandedA], labelCountOverride: 2);
        DnsResourceRecord wcNsec = FakeDnssecZone.BuildNsecRecord("*.wc.com.", "zzz.wc.com.", [1, 46]);
        DnsResourceRecord wcNsecSig = wildcardZone.SignRrSet([wcNsec]);
        DnsMessage wcMsg = FakeDnssecZone.BuildMessage("sub.wc.com.", 1, 0, [wcExpandedA, wcSig], [wcNsec, wcNsecSig]);

        DnssecRecordFetchAsync fetchValidChain = (qname, qtype, qclass, ct) =>
        {
            string norm = DnsNameUtil.NormalizeFqdn(qname);
            if (norm == "." && qtype == 48) return Task.FromResult(root.BuildSelfSignedDnskeyMessage());
            if (norm == "com" && qtype == 43) return Task.FromResult(root.BuildSignedDsMessage(com));
            if (norm == "com" && qtype == 48) return Task.FromResult(com.BuildSignedDnskeyMessage());
            if (norm == "wc.com" && qtype == 43) return Task.FromResult(com.BuildSignedDsMessage(wildcardZone));
            if (norm == "wc.com" && qtype == 48) return Task.FromResult(wildcardZone.BuildSignedDnskeyMessage());
            if (norm == "secure.com" && qtype == 43) return Task.FromResult(com.BuildSignedDsMessage(secure));
            if (norm == "secure.com" && qtype == 48) return Task.FromResult(secure.BuildSignedDnskeyMessage());
            return Task.FromResult(FakeDnssecZone.BuildMessage(norm, qtype, 3, [], []));
        };

        DnssecStatus wcStatus = await validator.ValidateMessageAsync(
            new DnsQuerySpec("sub.wc.com", 1, 1), wcMsg, fetchValidChain, CancellationToken.None);
        Assert.AreEqual(DnssecStatus.Secure, wcStatus);

        // 2. Wildcard NSEC3 Opt-Out proof -> RFC 5155 §7.2.6 yields Insecure (nextCloser covered with Opt-Out flag=1)
        byte[] s = [];
        byte[] ncHashOpt = DnssecCanonicalizer.ComputeNsec3Sha1Hash("opt.wc.com.", s, 0);
        byte[] spanOwner = (byte[])ncHashOpt.Clone(); spanOwner[0] = (byte)(spanOwner[0] - 1);
        byte[] spanNext = (byte[])ncHashOpt.Clone(); spanNext[0] = (byte)(spanNext[0] + 1);
        string spanB32 = DnssecCanonicalizer.ToBase32Hex(spanOwner);
        byte[] optBitmap = FakeDnsPacketBuilder.BuildTypeBitmap(1);
        byte[] optRaw = FakeDnsPacketBuilder.Nsec3RData(1, flags: 0x01, 0, s, spanNext, optBitmap);
        var optNsec3 = new DnsResourceRecord($"{spanB32}.wc.com.", 50, 1, 300, (ushort)optRaw.Length, "NSEC3", optRaw,
            new Nsec3RecordData(1, 0x01, 0, s, spanNext, optBitmap));
        DnsResourceRecord optNsec3Sig = wildcardZone.SignRrSet([optNsec3]);
        DnsResourceRecord wcOptA = FakeDnssecZone.BuildARecord("deep.opt.wc.com.", "192.0.2.89");
        DnsResourceRecord wcOptSig = wildcardZone.SignRrSet([wcOptA], labelCountOverride: 2);
        DnsMessage wcOptMsg = FakeDnssecZone.BuildMessage("deep.opt.wc.com.", 1, 0, [wcOptA, wcOptSig], [optNsec3, optNsec3Sig]);
        Assert.AreEqual(DnssecStatus.Insecure, await validator.ValidateMessageAsync(
            new DnsQuerySpec("deep.opt.wc.com", 1, 1), wcOptMsg, fetchValidChain, CancellationToken.None));

        // 3. Inline CNAME + NXDOMAIN (RCODE=3) terminal proof verified
        byte[] cnameRaw = FakeDnsPacketBuilder.EncodeName("ghost.secure.com.");
        var cnameRr = new DnsResourceRecord("alias.secure.com.", 5, 1, 300, (ushort)cnameRaw.Length, "CNAME", cnameRaw, new DomainTargetRecordData("ghost.secure.com."));
        DnsResourceRecord cnameSig = secure.SignRrSet([cnameRr]);
        DnsResourceRecord apexNsec = FakeDnssecZone.BuildNsecRecord("secure.com.", "z.secure.com.", [6, 46, 47]);
        DnsResourceRecord apexNsecSig = secure.SignRrSet([apexNsec]);
        DnsResourceRecord soa = FakeDnssecZone.BuildSoaRecord("secure.com.");
        DnsResourceRecord soaSig = secure.SignRrSet([soa]);
        DnsMessage inlineNx = FakeDnssecZone.BuildMessage("alias.secure.com.", 1, 3, [cnameRr, cnameSig], [soa, soaSig, apexNsec, apexNsecSig]);
        Assert.AreEqual(DnssecStatus.Secure, await validator.ValidateMessageAsync(
            new DnsQuerySpec("alias.secure.com", 1, 1), inlineNx, fetchValidChain, CancellationToken.None));

        // 4. Empty Non-Terminal (ENT) NSEC NODATA proof (NSEC covers ent.secure.com and NextDomain is leaf.ent.secure.com)
        DnsResourceRecord entNsec = FakeDnssecZone.BuildNsecRecord("secure.com.", "leaf.ent.secure.com.", [6, 46, 47]);
        DnsResourceRecord entNsecSig = secure.SignRrSet([entNsec]);
        DnsMessage entNodata = FakeDnssecZone.BuildMessage("ent.secure.com.", 1, 0, [], [soa, soaSig, entNsec, entNsecSig]);
        Assert.AreEqual(DnssecStatus.Secure, await validator.ValidateMessageAsync(
            new DnsQuerySpec("ent.secure.com", 1, 1), entNodata, fetchValidChain, CancellationToken.None));

        // 5. Reject non-DS NODATA backed only by parent-side NS referral NSEC (NS present, SOA absent)
        DnsResourceRecord nsNsec = FakeDnssecZone.BuildNsecRecord("sub.secure.com.", "z.secure.com.", [2, 46, 47]);
        DnsResourceRecord nsNsecSig = secure.SignRrSet([nsNsec]);
        DnsMessage lameParentNodata = FakeDnssecZone.BuildMessage("sub.secure.com.", 1, 0, [], [soa, soaSig, nsNsec, nsNsecSig]);
        Assert.AreEqual(DnssecStatus.Bogus, await validator.ValidateMessageAsync(
            new DnsQuerySpec("sub.secure.com", 1, 1), lameParentNodata, fetchValidChain, CancellationToken.None));

        // 6. NSEC3 Wildcard NODATA & unsigned delegation Opt-Out (DS query)
        byte[] ceHash = DnssecCanonicalizer.ComputeNsec3Sha1Hash("secure.com.", s, 0);
        byte[] ceNext = (byte[])ceHash.Clone(); ceNext[19] ^= 0x01;
        DnsResourceRecord ceNsec3 = FakeDnssecZone.BuildNsec3Record("secure.com.", "secure.com.", ceNext, [6, 46, 50]);
        byte[] starNext = (byte[])ncHashOpt.Clone();
        byte[] secureNcHash = DnssecCanonicalizer.ComputeNsec3Sha1Hash("wcnodata.secure.com.", s, 0);
        byte[] ncLo = (byte[])secureNcHash.Clone(); ncLo[0] = (byte)(ncLo[0] - 1);
        byte[] ncHi = (byte[])secureNcHash.Clone(); ncHi[0] = (byte)(ncHi[0] + 1);
        var spanNc = new DnsResourceRecord($"{DnssecCanonicalizer.ToBase32Hex(ncLo)}.secure.com.", 50, 1, 300, 30, "NSEC3",
            FakeDnsPacketBuilder.Nsec3RData(1, 0, 0, s, ncHi, FakeDnsPacketBuilder.BuildTypeBitmap(1)),
            new Nsec3RecordData(1, 0, 0, s, ncHi, FakeDnsPacketBuilder.BuildTypeBitmap(1)));
        DnsResourceRecord starNsec3 = FakeDnssecZone.BuildNsec3Record("secure.com.", "*.secure.com.", starNext, [28]); // has AAAA, not A
        DnsResourceRecord ceSig = secure.SignRrSet([ceNsec3]);
        DnsResourceRecord spanNcSig = secure.SignRrSet([spanNc]);
        DnsResourceRecord starSig = secure.SignRrSet([starNsec3]);
        DnsMessage wcNsec3Nodata = FakeDnssecZone.BuildMessage("wcnodata.secure.com.", 1, 0, [], [soa, soaSig, ceNsec3, ceSig, spanNc, spanNcSig, starNsec3, starSig]);
        Assert.AreEqual(DnssecStatus.Secure, await validator.ValidateMessageAsync(
            new DnsQuerySpec("wcnodata.secure.com", 1, 1), wcNsec3Nodata, fetchValidChain, CancellationToken.None));

        // 7. Unsupported DS algorithm downgrade -> RFC 6840 §5.11 treats child as Insecure; also test intra-zone CNAME on DS query + capacity eviction
        var unsupportedDsData = new DsRecordData(1234, Algorithm: 253, DigestType: 99, Digest: [1, 2, 3, 4]);
        byte[] unsupDsRaw = FakeDnsPacketBuilder.DsRData(1234, 253, 99, [1, 2, 3, 4]);
        DnsResourceRecord unsupDsRr = new("unsup.com.", 43, 1, 300, (ushort)unsupDsRaw.Length, "DS", unsupDsRaw, unsupportedDsData);
        DnsResourceRecord unsupDsSig = com.SignRrSet([unsupDsRr]);

        DnssecRecordFetchAsync fetchEdge = (qname, qtype, qclass, ct) =>
        {
            string norm = DnsNameUtil.NormalizeFqdn(qname);
            if (norm == "unsup.com" && qtype == 43)
                return Task.FromResult(FakeDnssecZone.BuildMessage("unsup.com.", 43, 0, [unsupDsRr, unsupDsSig], []));
            if (norm.EndsWith(".com", StringComparison.Ordinal) && qtype == 43 && norm is not ("com" or "wc.com" or "secure.com"))
            {
                // Return intra-zone CNAME for DS queries (populates zone trust cache > 100 entries for eviction test)
                byte[] cRaw = FakeDnsPacketBuilder.EncodeName("target.com.");
                var cRr = new DnsResourceRecord(norm + ".", 5, 1, 300, (ushort)cRaw.Length, "CNAME", cRaw, new DomainTargetRecordData("target.com."));
                var cSig = com.SignRrSet([cRr]);
                return Task.FromResult(FakeDnssecZone.BuildMessage(norm + ".", 43, 0, [cRr, cSig], []));
            }
            return fetchValidChain(qname, qtype, qclass, ct);
        };

        DnsResourceRecord unsignedHost = FakeDnssecZone.BuildARecord("h.unsup.com.", "192.0.2.5");
        Assert.AreEqual(DnssecStatus.Insecure, await validator.ValidateMessageAsync(
            new DnsQuerySpec("h.unsup.com", 1, 1),
            FakeDnssecZone.BuildMessage("h.unsup.com.", 1, 0, [unsignedHost], []),
            fetchEdge,
            CancellationToken.None));

        // Drive >105 intra-zone CNAME DS checks concurrently/sequentially to trigger MaxZoneTrustCacheEntries=100 eviction
        for (int i = 0; i < 105; i++)
        {
            string n = $"c{i}.com.";
            DnsResourceRecord rr = FakeDnssecZone.BuildARecord(n, "192.0.2.10");
            DnsResourceRecord sig = com.SignRrSet([rr]);
            Assert.AreEqual(DnssecStatus.Secure, await validator.ValidateMessageAsync(
                new DnsQuerySpec(n, 1, 1), FakeDnssecZone.BuildMessage(n, 1, 0, [rr, sig], []), fetchEdge, CancellationToken.None));
        }

        // Scrub expired (none expired yet -> 0) and non-NOERROR/NXDOMAIN RCODE -> Indeterminate
        Assert.AreEqual(0, validator.ScrubExpiredZoneTrustStates());
        Assert.AreEqual(DnssecStatus.Indeterminate, await validator.ValidateMessageAsync(
            new DnsQuerySpec("err.com", 1, 1), FakeDnssecZone.BuildMessage("err.com.", 1, 5, [], []), fetchEdge, CancellationToken.None));

        // Root trust bootstrap failures: empty DNSKEY / mismatched root anchor -> Bogus
        var bogusValidator = new DnssecValidator(opts, NullLogger<DnssecValidator>.Instance, [root.DsDetails]);
        Assert.AreEqual(DnssecStatus.Bogus, await bogusValidator.ValidateMessageAsync(
            new DnsQuerySpec("a.com", 1, 1),
            FakeDnssecZone.BuildMessage("a.com.", 1, 0, [FakeDnssecZone.BuildARecord("a.com.", "1.2.3.4")], []),
            (_, q, _, _) => Task.FromResult(FakeDnssecZone.BuildMessage(".", q, 0, [], [])),
            CancellationToken.None));
    }
}
