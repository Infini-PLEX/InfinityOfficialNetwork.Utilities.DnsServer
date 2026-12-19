#nullable enable

using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using Microsoft.Extensions.Logging.Abstractions;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Unit;

[TestClass]
public sealed class ProtocolFuzzAndEdgeCaseTests
{
    [TestMethod]
    public void WireProtocol_CorruptAndTruncatedRData_AllRrTypesRejectedCleanly()
    {
        // Pairs of (rrType, badRData) that must trigger CorruptRData without throwing.
        (ushort Type, byte[] BadData)[] badCases =
        [
            (1, [1, 2, 3]),                                     // A != 4
            (28, [1, 2, 3, 4]),                                 // AAAA != 16
            (2, [1, (byte)'a', 0, 99]),                         // NS trailing byte
            (5, [0xC0, 0x00]),                                  // CNAME pointer into DNS header (< 12)
            (12, [64]),                                         // PTR invalid label len
            (39, [3, (byte)'a']),                               // DNAME truncated name
            (14, [1, (byte)'a', 0]),                            // MINFO missing 2nd name
            (17, [0, 1, (byte)'a', 0, 0xFF]),                   // RP trailing byte
            (15, [0]),                                          // MX too short
            (15, [0, 10, 1, (byte)'a', 0, 0xEE]),               // MX trailing byte
            (6, [1, (byte)'a', 0, 1, (byte)'b', 0, 1, 2]),      // SOA truncated timers
            (6, [1, (byte)'a', 0]),                             // SOA missing rname
            (33, [0, 1, 0, 2]),                                 // SRV too short
            (33, [0, 1, 0, 2, 0, 80, 1, (byte)'a', 0, 1]),      // SRV trailing byte
            (35, [0, 1, 0, 2, 5, (byte)'a']),                   // NAPTR truncated flags
            (16, [5, (byte)'a', (byte)'b']),                    // TXT truncated char-string
            (43, [0, 1, 13]),                                   // DS too short
            (48, [1, 0, 3]),                                    // DNSKEY too short
            (46, new byte[10]),                                 // RRSIG < 18 bytes
            (46, FakeDnsPacketBuilder.Concat(new byte[18], [0xC0, 0x00])), // RRSIG bad signer pointer
            (47, [0xC0, 0x00]),                                 // NSEC bad nextDomain pointer
            (47, [0, 0, 32]),                                   // NSEC invalid TypeBitMaps
            (50, [1, 0, 0, 0, 10]),                             // NSEC3 truncated salt
            (64, [0]),                                          // SVCB too short
            (65, [0, 1]),                                       // HTTPS too short
            (257, [0, 5, (byte)'a']),                           // CAA truncated tag
        ];

        foreach ((ushort rrType, byte[] badData) in badCases)
        {
            byte[] pkt = new FakeDnsPacketBuilder()
                .WithHeader(id: 0x1234, isResponse: true, aa: true)
                .AddQuestion("bad.example", rrType, 1)
                .AddAnswer("bad.example", rrType, 1, 300, badData)
                .Build();

            WireParseResult<DnsMessage> parsed = DnsWireProtocol.TryParseDnsResponse(pkt, 0x1234, new DnsQuerySpec("bad.example", rrType, 1));
            Assert.IsFalse(parsed.IsSuccess, $"Expected CorruptRData for RR type {rrType}");
        }

        // RFC 3597 opaque fallback types parse cleanly without throwing on arbitrary octets.
        foreach (ushort opaqueType in new ushort[] { 13, 29, 37, 44, 51, 52, 62, 63, 256 })
        {
            byte[] pkt = new FakeDnsPacketBuilder()
                .WithHeader(id: 0x1235, isResponse: true, aa: true)
                .AddQuestion("opaque.example", opaqueType, 1)
                .AddAnswer("opaque.example", opaqueType, 1, 300, [0x01, 0x02])
                .Build();
            WireParseResult<DnsMessage> parsed = DnsWireProtocol.TryParseDnsResponse(pkt, 0x1235, new DnsQuerySpec("opaque.example", opaqueType, 1));
            Assert.IsTrue(parsed.IsSuccess, parsed.ErrorMessage);
            Assert.AreEqual("\\# 2 0102", parsed.Value!.Answers[0].RData);
        }
    }

    [TestMethod]
    public void WireProtocol_NonInClassSpecificTypes_TreatedAsOpaqueHex()
    {
        // RFC 3597 §5: class-specific types (A, AAAA, SRV, SVCB, HTTPS) in CH class parse opaquely.
        byte[] pkt = new FakeDnsPacketBuilder()
            .WithHeader(id: 0x2222, isResponse: true, aa: true)
            .AddQuestion("ver.bind", 1, 3)
            .AddAnswer("ver.bind", 1, 3, 60, [0xDE, 0xAD])
            .AddAnswer("empty.bind", 28, 3, 60, [])
            .Build();

        WireParseResult<DnsMessage> parsed = DnsWireProtocol.TryParseDnsResponse(pkt, 0x2222, new DnsQuerySpec("ver.bind", 1, 3));
        Assert.IsTrue(parsed.IsSuccess, parsed.ErrorMessage);
        Assert.AreEqual("\\# 2 DEAD", parsed.Value!.Answers[0].RData);
        Assert.AreEqual("\\# 0", parsed.Value.Answers[1].RData);
    }

    [TestMethod]
    public void WireProtocol_HeaderSectionAndOptEdgeCases_HandledCleanly()
    {
        var fallbackSpec = new DnsQuerySpec("a.example", 1, 1);

        // Too short header (< 12 bytes).
        Assert.IsFalse(DnsWireProtocol.TryParseDnsResponse(new byte[11], 0, fallbackSpec).IsSuccess);
        Assert.IsFalse(DnsWireProtocol.TryParseIncomingQuery(new byte[11]).IsSuccess);

        // Truncated question section.
        byte[] truncQ = new byte[14];
        BinaryPrimitives.WriteUInt16BigEndian(truncQ.AsSpan(2, 2), 0x8180);
        BinaryPrimitives.WriteUInt16BigEndian(truncQ.AsSpan(4, 2), 1);
        Assert.IsFalse(DnsWireProtocol.TryParseDnsResponse(truncQ, 0, fallbackSpec).IsSuccess);
        Assert.IsFalse(DnsWireProtocol.TryParseIncomingQuery(truncQ).IsSuccess);

        // Truncated answer RR fixed header.
        byte[] truncA = new byte[16];
        BinaryPrimitives.WriteUInt16BigEndian(truncA.AsSpan(2, 2), 0x8180);
        BinaryPrimitives.WriteUInt16BigEndian(truncA.AsSpan(6, 2), 1);
        Assert.IsFalse(DnsWireProtocol.TryParseDnsResponse(truncA, 0, fallbackSpec).IsSuccess);

        // Answer with rdLength extending past packet end.
        byte[] badRdLen = new byte[23];
        BinaryPrimitives.WriteUInt16BigEndian(badRdLen.AsSpan(2, 2), 0x8180);
        BinaryPrimitives.WriteUInt16BigEndian(badRdLen.AsSpan(6, 2), 1);
        badRdLen[12] = 0; // root name
        BinaryPrimitives.WriteUInt16BigEndian(badRdLen.AsSpan(21, 2), 100);
        Assert.IsFalse(DnsWireProtocol.TryParseDnsResponse(badRdLen, 0, fallbackSpec).IsSuccess);

        // Oversized label (> 63 bytes) & compression loop & forward pointer in query.
        byte[] longLabel = new byte[80];
        BinaryPrimitives.WriteUInt16BigEndian(longLabel.AsSpan(4, 2), 1);
        longLabel[12] = 64;
        Assert.IsFalse(DnsWireProtocol.TryParseIncomingQuery(longLabel).IsSuccess);
        Assert.IsFalse(DnsWireProtocol.TryParseDnsResponse(FakeDnsPacketBuilder.BuildCompressionLoopPacket(), 0x3333, fallbackSpec).IsSuccess);
        Assert.IsFalse(DnsWireProtocol.TryParseIncomingQuery(FakeDnsPacketBuilder.BuildForwardPointerQueryPacket()).IsSuccess);

        // OPT in Authority section (invalid location) rejected with InvalidOpt without crashing.
        byte[] optAuth = new FakeDnsPacketBuilder()
            .WithHeader(id: 0x3333, isResponse: true)
            .AddQuestion("opt.example", 1)
            .AddOpt(udpSize: 1232, inAuthority: true)
            .Build();
        WireParseResult<DnsMessage> optAuthParsed = DnsWireProtocol.TryParseDnsResponse(optAuth, 0x3333, new DnsQuerySpec("opt.example", 1, 1));
        Assert.IsFalse(optAuthParsed.IsSuccess);
        Assert.AreEqual(WireParseStatus.InvalidOpt, optAuthParsed.Status);

        // Multiple EDNS options (keepalive=11, cookie=10, ECS=8, unknown=65001) + extended RCODE.
        byte[] optsData = FakeDnsPacketBuilder.Concat(
            FakeDnsPacketBuilder.EdnsOption(11, [0x01, 0x2C]),
            FakeDnsPacketBuilder.EdnsOption(10, [1, 2, 3, 4, 5, 6, 7, 8]),
            FakeDnsPacketBuilder.EdnsOption(8, [0, 1, 24, 0, 192, 0, 2]),
            FakeDnsPacketBuilder.EdnsOption(65001, [0xAA, 0xBB]));
        byte[] richOpt = new FakeDnsPacketBuilder()
            .WithHeader(id: 0x4444, isResponse: true, rcode: 0)
            .AddQuestion("rich.example", 1)
            .AddOpt(udpSize: 1400, extRcodeUpper: 1, version: 0, dnssecOk: true, optionsRdata: optsData)
            .Build();
        WireParseResult<DnsMessage> richParsed = DnsWireProtocol.TryParseDnsResponse(richOpt, 0x4444, new DnsQuerySpec("rich.example", 1, 1));
        Assert.IsTrue(richParsed.IsSuccess, richParsed.ErrorMessage);
        Assert.AreEqual(16u, richParsed.Value!.EffectiveResponseCode);
        Assert.IsTrue(richParsed.Value.EdnsInfo!.DnssecOk);
        Assert.AreEqual((ushort)300, richParsed.Value.EdnsInfo.KeepaliveTimeoutCs);

        // Valid response with trailing garbage handled cleanly.
        byte[] withTrailing = new FakeDnsPacketBuilder()
            .WithHeader(id: 0x5555, isResponse: true)
            .AddQuestion("trail.example", 1)
            .WithTrailingBytes([0x99, 0x88])
            .Build();
        Assert.IsTrue(DnsWireProtocol.TryParseDnsResponse(withTrailing, 0x5555, new DnsQuerySpec("trail.example", 1, 1)).IsSuccess);

        // Encode domain name error cases (empty label, >63 label, >255 total).
        Assert.IsFalse(DnsWireProtocol.TryEncodeDomainName("a..b.example").IsSuccess);
        Assert.IsFalse(DnsWireProtocol.TryEncodeDomainName(new string('a', 64) + ".example").IsSuccess);
        string tooLong = string.Join(".", Enumerable.Repeat(new string('a', 50), 6));
        Assert.IsFalse(DnsWireProtocol.TryEncodeDomainName(tooLong).IsSuccess);

        // TryBuildUdpDnsQuery / TryBuildTcpDnsQuery error and roundtrip.
        byte[] udpQ = DnsWireProtocol.TryBuildUdpDnsQuery(0x7777, new DnsQuerySpec("q.example", 1, 1), true, true, true, false, 1232).Value!;
        Assert.IsTrue(DnsWireProtocol.TryParseIncomingQuery(udpQ).IsSuccess);
        byte[] tcpQ = DnsWireProtocol.TryBuildTcpDnsQuery(0x7778, new DnsQuerySpec("q.example", 1, 1), true, true, true, true).Value!;
        Assert.IsTrue(DnsWireProtocol.TryParseIncomingQuery(tcpQ).IsSuccess);
        Assert.IsFalse(DnsWireProtocol.TryBuildUdpDnsQuery(1, new DnsQuerySpec(tooLong, 1, 1), false, false, false, false, 512).IsSuccess);
        Assert.IsFalse(DnsWireProtocol.TryBuildTcpDnsQuery(1, new DnsQuerySpec(tooLong, 1, 1), false, false, false, false).IsSuccess);
    }

    [TestMethod]
    public void WireProtocol_AllValidExtendedRrTypes_ParseAndCanonicalize()
    {
        byte[] cert = FakeDnsPacketBuilder.CertRData(1, 1234, 8, [1, 2, 3, 4]);
        byte[] uri = FakeDnsPacketBuilder.UriRData(10, 1, "https://example.com");
        byte[] loc = FakeDnsPacketBuilder.LocRData();
        byte[] csync = FakeDnsPacketBuilder.CsyncRData(20260101, 3, FakeDnsPacketBuilder.BuildTypeBitmap(1, 28));
        byte[] zonemd = FakeDnsPacketBuilder.ZonemdRData(20260101, 1, 1, new byte[48]);
        byte[] nsec3param = FakeDnsPacketBuilder.Nsec3ParamRData(1, 0, 5, [0xAA, 0xBB]);
        byte[] svcb = FakeDnsPacketBuilder.SvcbRData(1, "svc.example.com", (1, [2, (byte)'h', (byte)'2']), (4, [192, 0, 2, 1]));

        byte[] pkt = new FakeDnsPacketBuilder()
            .WithHeader(id: 0x6666, isResponse: true, aa: true)
            .AddQuestion("ext.example", 1)
            .AddAnswer("ext.example", 37, 1, 300, cert)
            .AddAnswer("ext.example", 256, 1, 300, uri)
            .AddAnswer("ext.example", 29, 1, 300, loc)
            .AddAnswer("ext.example", 62, 1, 300, csync)
            .AddAnswer("ext.example", 63, 1, 300, zonemd)
            .AddAnswer("ext.example", 51, 1, 300, nsec3param)
            .AddAnswer("ext.example", 64, 1, 300, svcb)
            .AddAnswer("ext.example", 65280, 1, 300, [0x01, 0x02, 0x03])
            .AddAnswer("ext.example", 14, 1, 300, FakeDnsPacketBuilder.TwoNameRData("a.example", "b.example"))
            .AddAnswer("ext.example", 17, 1, 300, FakeDnsPacketBuilder.TwoNameRData("m.example", "t.example"))
            .AddAnswer("ext.example", 13, 1, 300, FakeDnsPacketBuilder.HinfoRData("x86", "Linux"))
            .AddAnswer("ext.example", 44, 1, 300, FakeDnsPacketBuilder.SshfpRData(1, 2, new byte[32]))
            .AddAnswer("ext.example", 52, 1, 300, FakeDnsPacketBuilder.TlsaRData(3, 1, 1, new byte[32]))
            .AddAnswer("ext.example", 257, 1, 300, FakeDnsPacketBuilder.CaaRData(0, "issue", "letsencrypt.org"))
            .AddAnswer("ext.example", 35, 1, 300, FakeDnsPacketBuilder.NaptrRData(10, 20, "u", "E2U+sip", "!^.*$!sip:info@example.com!", "."))
            .Build();

        WireParseResult<DnsMessage> parsed = DnsWireProtocol.TryParseDnsResponse(pkt, 0x6666, new DnsQuerySpec("ext.example", 1, 1));
        Assert.IsTrue(parsed.IsSuccess, parsed.ErrorMessage);
        Assert.AreEqual(15, parsed.Value!.Answers.Count);

        // Re-serialize back through BuildWireResponse (covers Writer & RData re-encoding).
        var incomingReq = new IncomingDnsQuery(
            0x6666,
            Opcode: 0,
            RecursionDesired: true,
            CheckingDisabled: false,
            Question: parsed.Value.Questions[0],
            Edns: new EdnsInfo(0, 0, 4096, true, null, KeepaliveRequested: true, []),
            AuthenticData: true);

        WireResponsePacket rebuilt = DnsWireProtocol.BuildWireResponse(
            request: incomingReq,
            resolved: parsed.Value,
            maxBytes: 4096,
            advertisedUdpPayloadSize: 1232,
            isTcp: true,
            tcpKeepaliveSeconds: 120,
            minimalResponses: false,
            enableIPv6: true,
            dnssecEnabled: true);
        Assert.IsTrue(DnsWireProtocol.TryParseDnsResponse(rebuilt.Bytes, 0x6666, new DnsQuerySpec("ext.example", 1, 1)).IsSuccess);
    }

    [TestMethod]
    public void DnsNameUtil_EscapesIdnAndBoundaryCases()
    {
        Assert.AreEqual(".", DnsNameUtil.NormalizeFqdn(""));
        Assert.AreEqual(".", DnsNameUtil.NormalizeFqdn("   "));
        Assert.AreEqual(".", DnsNameUtil.NormalizeFqdn("."));
        Assert.IsNull(DnsNameUtil.GetParentDomain("."));
        Assert.AreEqual(".", DnsNameUtil.GetParentDomain("com"));
        Assert.AreEqual("com", DnsNameUtil.GetParentDomain("example.com"));
        Assert.IsTrue(DnsNameUtil.IsSubdomainOrEqual("sub.example.com", "example.com"));
        Assert.IsTrue(DnsNameUtil.IsSubdomainOrEqual("example.com", "."));
        Assert.IsFalse(DnsNameUtil.IsSubdomainOrEqual("notexample.com", "example.com"));
        Assert.AreEqual("xn--mnchen-3ya.de", DnsNameUtil.NormalizeFqdn("münchen.de."));

        // Escaped label text & IDN punycode handling.
        string escaped = DnsNameUtil.BuildCanonicalSuffixKey([[(byte)'a', (byte)'.', (byte)'b', (byte)'\\', 0x01, 0xFF]], 0);
        Assert.IsTrue(escaped.Contains("\\."));
        Assert.IsTrue(escaped.Contains("\\\\"));
        Assert.IsTrue(escaped.Contains("\\001"));
        Assert.IsTrue(escaped.Contains("\\255"));

        // Invalid escape syntax error cases.
        Assert.IsFalse(DnsNameUtil.TryParseWireLabels("abc\\", out _, out _));
        Assert.IsFalse(DnsNameUtil.TryParseWireLabels("a\\999.test", out _, out _));

        // DNAME substitution edge cases.
        Assert.IsTrue(DnsNameUtil.TrySubstituteDname("a.old.example", "old.example", "new.example", out string sub, out _));
        Assert.AreEqual("a.new.example", sub);
        Assert.IsFalse(DnsNameUtil.TrySubstituteDname("old.example", "old.example", "new.example", out _, out _));
        Assert.IsFalse(DnsNameUtil.TrySubstituteDname("other.example", "old.example", "new.example", out _, out _));
    }

    [TestMethod]
    public async Task DnssecValidator_NegativeNsec3OptOutWildcardAndFailureBranches()
    {
        using var root = new FakeDnssecZone(".");
        using var tld = new FakeDnssecZone("test");
        using var example = new FakeDnssecZone("example.test");

        var validator = new DnssecValidator(
            new DnssecValidationOptions { Enabled = true, ClockSkewSeconds = 300, MinRecordTtlSeconds = 60, MaxPositiveTtlSeconds = 3600, MaxNegativeTtlSeconds = 600 },
            NullLogger<DnssecValidator>.Instance,
            [root.DsDetails]);

        Task<DnsMessage> FetchAsync(string qname, ushort qtype, ushort qclass, CancellationToken ct)
        {
            string norm = DnsNameUtil.NormalizeFqdn(qname);
            if (norm == "." && qtype == 48) return Task.FromResult(root.BuildSelfSignedDnskeyMessage());
            if (norm == "test" && qtype == 43) return Task.FromResult(root.BuildSignedDsMessage(tld));
            if (norm == "test" && qtype == 48) return Task.FromResult(tld.BuildSignedDnskeyMessage());
            if (norm == "example.test" && qtype == 43) return Task.FromResult(tld.BuildSignedDsMessage(example));
            if (norm == "example.test" && qtype == 48) return Task.FromResult(example.BuildSignedDnskeyMessage());
            return Task.FromResult(FakeDnssecZone.BuildMessage(qname, qtype, 3, [], []));
        }

        // Disabled validator returns Indeterminate immediately.
        var disabled = new DnssecValidator(new DnssecValidationOptions { Enabled = false }, NullLogger<DnssecValidator>.Instance, [root.DsDetails]);
        Assert.AreEqual(DnssecStatus.Indeterminate, await disabled.ValidateMessageAsync(
            new DnsQuerySpec("www.example.test", 1, 1),
            FakeDnssecZone.BuildMessage("www.example.test", 1, 0, [], []),
            FetchAsync,
            CancellationToken.None));

        // Canonicalizer edge cases: empty rrset, bad header18, duplicate RDATA dedup, malformed bitmap.
        Assert.IsFalse(DnssecCanonicalizer.TryBuildSignedData([], new RrsigRecordData(new byte[18], "example.test", []), out _));
        Assert.IsFalse(DnssecCanonicalizer.TryBuildSignedData([FakeDnssecZone.BuildARecord("a.test", "192.0.2.1")], new RrsigRecordData(new byte[10], "test", []), out _));
        DnsResourceRecord dupA = FakeDnssecZone.BuildARecord("a.example.test", "192.0.2.1");
        Assert.IsTrue(DnssecCanonicalizer.TryBuildSignedData([dupA, dupA], new RrsigRecordData(new byte[18] { 0, 1, 13, 3, 0, 0, 1, 44, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 }, "example.test", []), out _));
        Assert.IsFalse(DnssecCanonicalizer.TypeBitmapContains([0, 32, 0xFF], 1)); // truncated bitmap window
        Assert.AreEqual(0, DnssecCanonicalizer.DecodeTypeBitmap([]).Count);
        Assert.AreEqual(0, DnssecCanonicalizer.DecodeTypeBitmap([0, 0]).Count);
        Assert.IsFalse(DnssecCanonicalizer.TryDecodeBase32Hex("A", out _));
        Assert.IsFalse(DnssecCanonicalizer.Nsec3CoversHash(new byte[19], new byte[20], new byte[20]));

        // NSEC3 NXDOMAIN with closest encloser, next closer, and wildcard NSEC3.
        DnsResourceRecord soa = FakeDnssecZone.BuildSoaRecord("example.test");
        DnsResourceRecord soaSig = example.SignRrSet([soa]);
        byte[] allWrap = Enumerable.Repeat((byte)0xFF, 20).ToArray();
        byte[] zeroHash = new byte[20];
        // Closest encloser matches exact hash of "example.test".
        DnsResourceRecord ce = FakeDnssecZone.BuildNsec3Record("example.test", "example.test", allWrap, [2, 6, 46, 48, 50]);
        byte[] ceHash = DnssecCanonicalizer.ComputeNsec3Sha1Hash("example.test", [], 0);
        // Covering NSEC3 whose hash==nextHash wraps around and covers every other hash (next closer & wildcard).
        DnsResourceRecord coverAll = FakeDnssecZone.BuildNsec3Record("example.test", "cover.example.test", DnssecCanonicalizer.ComputeNsec3Sha1Hash("cover.example.test", [], 0), [1, 46]);
        DnsResourceRecord ceSig = example.SignRrSet([ce]);
        DnsResourceRecord coverSig = example.SignRrSet([coverAll]);
        DnsMessage nsec3Nx = FakeDnssecZone.BuildMessage("nope.example.test", 1, 3, [], [soa, soaSig, ce, ceSig, coverAll, coverSig]);
        DnssecStatus nx3Status = await validator.ValidateMessageAsync(new DnsQuerySpec("nope.example.test", 1, 1), nsec3Nx, FetchAsync, CancellationToken.None);
        Assert.AreEqual(DnssecStatus.Secure, nx3Status);

        // NSEC3 NODATA with DS opt-out flag=1 on unsigned child zone.
        byte[] ceTightNext = (byte[])ceHash.Clone();
        for (int idx = 19; idx >= 0; idx--)
        {
            if (++ceTightNext[idx] != 0) break;
        }
        DnsResourceRecord ceTight = FakeDnssecZone.BuildNsec3Record("example.test", "example.test", ceTightNext, [2, 6, 46, 48, 50]);
        DnsResourceRecord ceTightSig = example.SignRrSet([ceTight]);
        DnsResourceRecord dsOptOut = FakeDnssecZone.BuildNsec3Record("example.test", "optout.example.test",
            DnssecCanonicalizer.ComputeNsec3Sha1Hash("optout.example.test", [], 0), [2, 46], flags: 1);
        DnsResourceRecord dsOptOutSig = example.SignRrSet([dsOptOut]);
        DnsMessage optOutMsg = FakeDnssecZone.BuildMessage("sub.example.test", 43, 0, [], [soa, soaSig, ceTight, ceTightSig, dsOptOut, dsOptOutSig]);
        DnssecStatus optOutStatus = await validator.ValidateMessageAsync(new DnsQuerySpec("sub.example.test", 43, 1), optOutMsg, FetchAsync, CancellationToken.None);
        Assert.AreEqual(DnssecStatus.Insecure, optOutStatus);

        // Unsigned delegation where DS lookup returns NSEC NODATA proving no DS exists -> Insecure!
        DnsResourceRecord unsignedNsec = FakeDnssecZone.BuildNsecRecord("unsigned.example.test", "z.example.test", [2, 46, 47]);
        DnsResourceRecord unsignedNsecSig = example.SignRrSet([unsignedNsec]);
        Task<DnsMessage> FetchUnsignedAsync(string qname, ushort qtype, ushort qclass, CancellationToken ct)
        {
            string norm = DnsNameUtil.NormalizeFqdn(qname);
            if (norm == "unsigned.example.test" && qtype == 43)
            {
                return Task.FromResult(FakeDnssecZone.BuildMessage(qname, 43, 0, [], [soa, soaSig, unsignedNsec, unsignedNsecSig]));
            }
            return FetchAsync(qname, qtype, qclass, ct);
        }
        DnsResourceRecord plainA = FakeDnssecZone.BuildARecord("www.unsigned.example.test", "192.0.2.99");
        DnsMessage unsignedAnswer = FakeDnssecZone.BuildMessage("www.unsigned.example.test", 1, 0, [plainA], []);
        Assert.AreEqual(DnssecStatus.Insecure, await validator.ValidateMessageAsync(new DnsQuerySpec("www.unsigned.example.test", 1, 1), unsignedAnswer, FetchUnsignedAsync, CancellationToken.None));

        // Negative response without SOA and without RRSIGs on signed zone -> Bogus.
        DnsMessage emptyNeg = FakeDnssecZone.BuildMessage("empty.example.test", 1, 3, [], []);
        Assert.AreEqual(DnssecStatus.Bogus, await validator.ValidateMessageAsync(new DnsQuerySpec("empty.example.test", 1, 1), emptyNeg, FetchAsync, CancellationToken.None));

        // Wildcard answer missing NSEC proof -> Bogus.
        DnsResourceRecord wcA = FakeDnssecZone.BuildARecord("wc.example.test", "192.0.2.55");
        DnsResourceRecord wcSig = example.SignRrSet([wcA], labelCountOverride: 2);
        DnsMessage wcMissingNsec = FakeDnssecZone.BuildMessage("wc.example.test", 1, 0, [wcA, wcSig], []);
        Assert.AreEqual(DnssecStatus.Bogus, await validator.ValidateMessageAsync(new DnsQuerySpec("wc.example.test", 1, 1), wcMissingNsec, FetchAsync, CancellationToken.None));

        // Future-dated RRSIG inception -> Bogus.
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        DnsResourceRecord futureSig = example.SignRrSet([plainA], inceptionUnix: now + 3600, expirationUnix: now + 7200);
        DnsMessage futureMsg = FakeDnssecZone.BuildMessage("www.unsigned.example.test", 1, 0, [plainA, futureSig], []);
        Assert.AreEqual(DnssecStatus.Bogus, await validator.ValidateMessageAsync(new DnsQuerySpec("www.unsigned.example.test", 1, 1), futureMsg, FetchAsync, CancellationToken.None));

        // Signed response with DS returning SERVFAIL -> Indeterminate.
        Task<DnsMessage> FetchServFailAsync(string qname, ushort qtype, ushort qclass, CancellationToken ct)
        {
            string norm = DnsNameUtil.NormalizeFqdn(qname);
            if (norm == "broken.test" && qtype == 43) return Task.FromResult(FakeDnssecZone.BuildMessage(qname, 43, 2, [], []));
            return FetchAsync(qname, qtype, qclass, ct);
        }
        DnsResourceRecord brokenA = FakeDnssecZone.BuildARecord("www.broken.test", "192.0.2.66");
        Assert.AreEqual(DnssecStatus.Indeterminate, await validator.ValidateMessageAsync(
            new DnsQuerySpec("www.broken.test", 1, 1),
            FakeDnssecZone.BuildMessage("www.broken.test", 1, 0, [brokenA], []),
            FetchServFailAsync,
            CancellationToken.None));

        // Crypto verifier bad inputs.
        Assert.IsFalse(DnssecCryptoVerifier.VerifyRrsigSignature(new DnskeyRecordData(257, 3, 13, new byte[10], 1), 13, [1, 2], new byte[64]));
        Assert.IsFalse(DnssecCryptoVerifier.VerifyRrsigSignature(new DnskeyRecordData(257, 3, 14, new byte[10], 1), 14, [1, 2], new byte[96]));
        Assert.IsFalse(DnssecCryptoVerifier.VerifyRrsigSignature(new DnskeyRecordData(257, 3, 8, new byte[10], 1), 8, [1, 2], new byte[64]));
        Assert.IsFalse(DnssecCryptoVerifier.VerifyRrsigSignature(new DnskeyRecordData(257, 3, 15, new byte[32], 1), 15, [1, 2], new byte[64]));
        Assert.IsFalse(DnssecCryptoVerifier.VerifyRrsigSignature(new DnskeyRecordData(257, 3, 99, new byte[32], 1), 99, [1, 2], new byte[64]));
        Assert.AreEqual((ushort)0, DnssecCryptoVerifier.ComputeKeyTag([]));
        _ = ceHash;
        _ = zeroHash;
    }
}
