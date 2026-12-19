#nullable enable

using System.Buffers.Binary;
using System.Net;
using System.Text;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Unit;

[TestClass]
public sealed class ProtocolComprehensiveTests
{
    [TestMethod]
    public void DnsTypes_AllFormattersAndParsers_HandleKnownUnknownAndInvalid()
    {
        Assert.AreEqual("TYPE65280", DnsTypes.FormatRecordType(65280));
        Assert.AreEqual("CH", DnsTypes.FormatClass(3));
        Assert.AreEqual("HS", DnsTypes.FormatClass(4));
        Assert.AreEqual("NONE", DnsTypes.FormatClass(254));
        Assert.AreEqual("ANY", DnsTypes.FormatClass(255));
        Assert.AreEqual("CLASS99", DnsTypes.FormatClass(99));
        Assert.AreEqual("NOTIMP", DnsTypes.FormatRCode(4));
        Assert.AreEqual("BADVERS", DnsTypes.FormatRCode(16));
        Assert.AreEqual("RCODE(23)", DnsTypes.FormatRCode(23));
        Assert.AreEqual("RCODE(999)", DnsTypes.FormatRCode(999));

        Assert.IsTrue(DnsTypes.TryParseRecordType("a", out ushort aType) && aType == 1);
        Assert.IsTrue(DnsTypes.TryParseRecordType("HTTPS", out ushort httpsType) && httpsType == 65);
        Assert.IsTrue(DnsTypes.TryParseRecordType("TYPE65280", out ushort custom) && custom == 65280);
        Assert.IsFalse(DnsTypes.TryParseRecordType("", out _));
        Assert.IsFalse(DnsTypes.TryParseRecordType("   ", out _));
        Assert.IsFalse(DnsTypes.TryParseRecordType("TYPE0", out _));
        Assert.IsFalse(DnsTypes.TryParseRecordType("TYPE65536", out _));
        Assert.IsFalse(DnsTypes.TryParseRecordType("NONEXISTENT_RR", out _));
    }

    [TestMethod]
    public void DnsNameUtil_HandlesIdnEscapesDnameSubstitutionAndBounds()
    {
        // Unicode IDN normalization.
        string idn = DnsNameUtil.NormalizeFqdn("bücher.example.");
        Assert.AreEqual("xn--bcher-kva.example", idn);

        // Escaped dot and \DDD decimal escapes.
        string escaped = DnsNameUtil.NormalizeFqdn(@"foo\.bar.example.");
        Assert.IsTrue(escaped.Contains(@"foo\.bar", StringComparison.Ordinal));
        Assert.IsFalse(DnsNameUtil.IsSubdomainOrEqual(@"foo\.example", "example"));
        string spaceEsc = DnsNameUtil.NormalizeFqdn(@"a\032b.example.");
        Assert.IsTrue(spaceEsc.Contains(@"\032", StringComparison.Ordinal));

        // Strict subdomain.
        Assert.IsTrue(DnsNameUtil.IsStrictSubdomain("a.b.example", "example"));
        Assert.IsFalse(DnsNameUtil.IsStrictSubdomain("example", "example"));
        Assert.IsFalse(DnsNameUtil.IsStrictSubdomain(".", "example"));
        Assert.IsTrue(DnsNameUtil.IsSubdomainOrEqual("example", "."));

        // DNAME substitution.
        Assert.IsTrue(DnsNameUtil.TrySubstituteDname("www.old.example", "old.example", "new.example", out string sub1, out _));
        Assert.AreEqual("www.new.example", sub1);
        Assert.IsTrue(DnsNameUtil.TrySubstituteDname("a.b.example", ".", "root.target", out string sub2, out _));
        Assert.AreEqual("a.b.example.root.target", sub2);
        Assert.IsTrue(DnsNameUtil.TrySubstituteDname("a.old.example", "old.example", ".", out string sub3, out _));
        Assert.AreEqual("a", sub3);
        Assert.IsFalse(DnsNameUtil.TrySubstituteDname("other.org", "old.example", "new.example", out _, out string? err));
        Assert.IsNotNull(err);
        Assert.IsFalse(DnsNameUtil.TrySubstituteDname("a.old.example", "old.example", string.Join(".", Enumerable.Repeat("abcdefghij", 26)), out _, out _));

        // Wire label bounds.
        Assert.IsFalse(DnsNameUtil.TryParseWireLabels(new string('x', 64) + ".com", out _, out _));
        Assert.IsFalse(DnsNameUtil.TryParseWireLabels(string.Join(".", Enumerable.Repeat("abcdefghij", 26)), out _, out _));
        Assert.IsTrue(DnsNameUtil.TryParseWireLabels(".", out byte[][] rootLabels, out _));
        Assert.AreEqual(0, rootLabels.Length);
        Assert.IsTrue(DnsNameUtil.TryParseWireLabels(@"a\\b.com", out byte[][] escLabels, out _));
        Assert.AreEqual(2, escLabels.Length);
    }

    [TestMethod]
    public void DnsWireProtocol_ParsesAndReserializesAllSupportedRrTypes()
    {
        byte[] bitmap = FakeDnsPacketBuilder.BuildTypeBitmap(1, 2, 5, 6, 15, 16, 28, 43, 46, 47, 48);
        byte[] pkt = new FakeDnsPacketBuilder()
            .WithHeader(0x5555, isResponse: true, aa: true, ad: true)
            .AddQuestion("all.example.com", 1, 1)
            .AddAnswer("all.example.com", 1, 1, 300, IPAddress.Parse("192.0.2.1").GetAddressBytes())
            .AddAnswer("all.example.com", 28, 1, 300, IPAddress.Parse("2001:db8::1").GetAddressBytes())
            .AddAnswer("all.example.com", 2, 1, 300, FakeDnsPacketBuilder.EncodeName("ns1.example.com"))
            .AddAnswer("all.example.com", 5, 1, 300, FakeDnsPacketBuilder.EncodeName("cname.example.com"))
            .AddAnswer("all.example.com", 12, 1, 300, FakeDnsPacketBuilder.EncodeName("ptr.example.com"))
            .AddAnswer("all.example.com", 39, 1, 300, FakeDnsPacketBuilder.EncodeName("dname.example.com"))
            .AddAnswer("all.example.com", 6, 1, 300, FakeDnsPacketBuilder.SoaRData("ns1.example.com", "hostmaster.example.com", 42, 3600, 600, 86400, 300))
            .AddAnswer("all.example.com", 15, 1, 300, FakeDnsPacketBuilder.MxRData(10, "mail.example.com"))
            .AddAnswer("all.example.com", 16, 1, 300, FakeDnsPacketBuilder.TxtRData("hello", "world"))
            .AddAnswer("all.example.com", 99, 1, 300, FakeDnsPacketBuilder.TxtRData("v=spf1 -all"))
            .AddAnswer("all.example.com", 33, 1, 300, FakeDnsPacketBuilder.SrvRData(10, 20, 443, "svc.example.com"))
            .AddAnswer("all.example.com", 257, 1, 300, FakeDnsPacketBuilder.CaaRData(0, "issue", "letsencrypt.org"))
            .AddAnswer("all.example.com", 13, 1, 300, FakeDnsPacketBuilder.HinfoRData("x86_64", "Linux"))
            .AddAnswer("all.example.com", 14, 1, 300, FakeDnsPacketBuilder.TwoNameRData("rmail.example.com", "email.example.com"))
            .AddAnswer("all.example.com", 17, 1, 300, FakeDnsPacketBuilder.TwoNameRData("mbox.example.com", "txt.example.com"))
            .AddAnswer("all.example.com", 18, 1, 300, FakeDnsPacketBuilder.MxRData(1, "afs.example.com"))
            .AddAnswer("all.example.com", 21, 1, 300, FakeDnsPacketBuilder.MxRData(2, "rt.example.com"))
            .AddAnswer("all.example.com", 36, 1, 300, FakeDnsPacketBuilder.MxRData(5, "kx.example.com"))
            .AddAnswer("all.example.com", 35, 1, 300, FakeDnsPacketBuilder.NaptrRData(100, 10, "u", "E2U+sip", "!^.*$!sip:a@example.com!", "."))
            .AddAnswer("all.example.com", 43, 1, 300, FakeDnsPacketBuilder.DsRData(12345, 13, 2, new byte[32]))
            .AddAnswer("all.example.com", 48, 1, 300, FakeDnsPacketBuilder.DnskeyRData(257, 3, 13, new byte[64]))
            .AddAnswer("all.example.com", 46, 1, 300, FakeDnsPacketBuilder.RrsigRData(1, 13, 3, 300, 2000000000, 1700000000, 12345, "example.com", new byte[64]))
            .AddAnswer("all.example.com", 47, 1, 300, FakeDnsPacketBuilder.NsecRData("b.example.com", bitmap))
            .AddAnswer("all.example.com", 50, 1, 300, FakeDnsPacketBuilder.Nsec3RData(1, 1, 10, [0xAA, 0xBB], new byte[20], bitmap))
            .AddAnswer("all.example.com", 51, 1, 300, FakeDnsPacketBuilder.Nsec3ParamRData(1, 0, 5, [0x01, 0x02]))
            .AddAnswer("all.example.com", 64, 1, 300, FakeDnsPacketBuilder.SvcbRData(1, "svc.example.com", (1, Encoding.ASCII.GetBytes("\x02h2"))))
            .AddAnswer("all.example.com", 65, 1, 300, FakeDnsPacketBuilder.SvcbRData(0, "alias.example.com"))
            .AddAnswer("all.example.com", 52, 1, 300, FakeDnsPacketBuilder.TlsaRData(3, 1, 1, new byte[32]))
            .AddAnswer("all.example.com", 44, 1, 300, FakeDnsPacketBuilder.SshfpRData(1, 2, new byte[32]))
            .AddAnswer("all.example.com", 256, 1, 300, FakeDnsPacketBuilder.UriRData(10, 1, "https://example.com"))
            .AddAnswer("all.example.com", 37, 1, 300, FakeDnsPacketBuilder.CertRData(1, 10, 8, new byte[16]))
            .AddAnswer("all.example.com", 29, 1, 300, FakeDnsPacketBuilder.LocRData())
            .AddAnswer("all.example.com", 62, 1, 300, FakeDnsPacketBuilder.CsyncRData(1, 1, bitmap))
            .AddAnswer("all.example.com", 63, 1, 300, FakeDnsPacketBuilder.ZonemdRData(1, 1, 1, new byte[48]))
            .AddAnswer("all.example.com", 53, 1, 300, FakeDnsPacketBuilder.TlsaRData(3, 1, 1, new byte[32]))
            .AddAnswer("all.example.com", 61, 1, 300, new byte[32])
            .AddAnswer("all.example.com", 65280, 1, 300, [0xDE, 0xAD, 0xBE, 0xEF])
            .AddAnswer("all.example.com", 1, 3, 300, [0x01, 0x02, 0x03, 0x04]) // non-IN class opaque
            .AddAnswer("all.example.com", 1, 1, 0x8000012C, IPAddress.Parse("192.0.2.2").GetAddressBytes()) // MSB TTL clamped
            .AddOpt(1232, 0, 0, dnssecOk: true, FakeDnsPacketBuilder.Concat(
                FakeDnsPacketBuilder.EdnsOption(11, FakeDnsPacketBuilder.U16(1200)), // keepalive 120s
                FakeDnsPacketBuilder.EdnsOption(10, new byte[8]), // valid cookie
                FakeDnsPacketBuilder.EdnsOption(10, new byte[3]), // non-standard cookie length
                FakeDnsPacketBuilder.EdnsOption(12, new byte[4]))) // padding
            .Build();

        WireParseResult<DnsMessage> parsed = DnsWireProtocol.TryParseDnsResponse(pkt, 0x5555, new DnsQuerySpec("all.example.com", 1, 1), NullLogger.Instance);
        Assert.IsTrue(parsed.IsSuccess, parsed.ErrorMessage);
        Assert.IsTrue(parsed.Value!.Answers.Count >= 35);
        Assert.IsNotNull(parsed.Value.EdnsInfo);
        Assert.IsTrue(parsed.Value.EdnsInfo.DnssecOk);
        Assert.AreEqual((ushort)1200, parsed.Value.EdnsInfo.KeepaliveTimeoutCs);
        Assert.IsTrue(parsed.Value.Answers.Any(r => r.ParsedData is SoaRecordData));
        Assert.IsTrue(parsed.Value.Answers.Any(r => r.ParsedData is SrvRecordData));
        Assert.IsTrue(parsed.Value.Answers.Any(r => r.ParsedData is NaptrRecordData));
        Assert.IsTrue(parsed.Value.Answers.Any(r => r.ParsedData is SvcbRecordData));
        Assert.IsTrue(parsed.Value.Answers.Any(r => r.ParsedData is Nsec3RecordData));

        // Re-serialize over TCP with keepalive, DNSSEC enabled, IPv6 enabled, and AD flag.
        byte[] q = FakeDnsFixtures.BuildQuery(0x5555, "all.example.com", 1, includeEdns: true, dnssecOk: true);
        IncomingDnsQuery req = DnsWireProtocol.TryParseIncomingQuery(q, NullLogger.Instance).Value!;
        var secureMsg = parsed.Value with { DnssecStatus = Dnssec.DnssecStatus.Secure };
        Assert.IsTrue(secureMsg.IsAuthenticData);

        WireResponsePacket wireTcp = DnsWireProtocol.BuildWireResponse(req, secureMsg, maxBytes: 65535, advertisedUdpPayloadSize: 1232, isTcp: true, tcpKeepaliveSeconds: 60, minimalResponses: false, enableIPv6: true, dnssecEnabled: true, NullLogger.Instance);
        Assert.IsFalse(wireTcp.Truncated);
        Assert.IsTrue(wireTcp.AnswerCount >= 35);
        // AD bit (0x0020) must be stamped because DO=1 and Secure.
        Assert.AreNotEqual(0, BinaryPrimitives.ReadUInt16BigEndian(wireTcp.Bytes.AsSpan(2, 2)) & 0x0020);

        // Re-serialize with IPv6 disabled and DNSSEC disabled: strips AAAA and DNSSEC RRs.
        byte[] qNoDo = FakeDnsFixtures.BuildQuery(0x5555, "all.example.com", 1, includeEdns: false);
        IncomingDnsQuery reqNoDo = DnsWireProtocol.TryParseIncomingQuery(qNoDo).Value!;
        WireResponsePacket filtered = DnsWireProtocol.BuildWireResponse(reqNoDo, secureMsg, maxBytes: 4096, advertisedUdpPayloadSize: 1232, isTcp: false, tcpKeepaliveSeconds: 0, minimalResponses: true, enableIPv6: false, dnssecEnabled: false, NullLogger.Instance);
        Assert.IsTrue(filtered.AnswerCount < wireTcp.AnswerCount);
        Assert.AreEqual(0, BinaryPrimitives.ReadUInt16BigEndian(filtered.Bytes.AsSpan(2, 2)) & 0x0020);
    }

    [TestMethod]
    public void DnsWireProtocol_RejectsAllMalformedQueryAndResponseVariants()
    {
        // Truncated & bad header flags.
        Assert.AreEqual(WireParseStatus.TruncatedHeader, DnsWireProtocol.TryParseIncomingQuery(new byte[11]).Status);
        byte[] qrSet = new FakeDnsPacketBuilder().WithHeader(1, isResponse: true).AddQuestion("a.com").Build();
        Assert.AreEqual(WireParseStatus.InvalidHeaderFlags, DnsWireProtocol.TryParseIncomingQuery(qrSet).Status);
        byte[] tcSet = new FakeDnsPacketBuilder().WithHeader(1, isResponse: false, tc: true).AddQuestion("a.com").Build();
        Assert.AreEqual(WireParseStatus.InvalidHeaderFlags, DnsWireProtocol.TryParseIncomingQuery(tcSet).Status);

        // Bad section counts.
        byte[] noQ = new FakeDnsPacketBuilder().WithHeader(1, isResponse: false).Build();
        Assert.AreEqual(WireParseStatus.InvalidSectionCount, DnsWireProtocol.TryParseIncomingQuery(noQ).Status);
        byte[] twoQ = new FakeDnsPacketBuilder().WithHeader(1, isResponse: false).AddQuestion("a.com").AddQuestion("b.com").Build();
        Assert.AreEqual(WireParseStatus.InvalidSectionCount, DnsWireProtocol.TryParseIncomingQuery(twoQ).Status);
        byte[] ansInQ = new FakeDnsPacketBuilder().WithHeader(1, isResponse: false).AddQuestion("a.com").AddAnswer("a.com", 1, 1, 60, [1, 2, 3, 4]).Build();
        Assert.AreEqual(WireParseStatus.InvalidSectionCount, DnsWireProtocol.TryParseIncomingQuery(ansInQ).Status);

        // Misplaced/non-root/duplicate OPT.
        byte[] optInAuth = new FakeDnsPacketBuilder().WithHeader(1, isResponse: false).AddQuestion("a.com").AddOpt(inAuthority: true).Build();
        Assert.IsFalse(DnsWireProtocol.TryParseIncomingQuery(optInAuth).IsSuccess);
        byte[] nonRootOpt = new FakeDnsPacketBuilder().WithHeader(1, isResponse: false).AddQuestion("a.com").AddOpt(ownerName: "bad.com").Build();
        Assert.AreEqual(WireParseStatus.InvalidOpt, DnsWireProtocol.TryParseIncomingQuery(nonRootOpt).Status);
        byte[] dupOpt = new FakeDnsPacketBuilder().WithHeader(1, isResponse: false).AddQuestion("a.com").AddOpt().AddOpt().Build();
        Assert.AreEqual(WireParseStatus.InvalidOpt, DnsWireProtocol.TryParseIncomingQuery(dupOpt).Status);

        // Trailing bytes & compression exploits.
        byte[] trailing = new FakeDnsPacketBuilder().WithHeader(1, isResponse: false).AddQuestion("a.com").WithTrailingBytes([0xFF]).Build();
        Assert.AreEqual(WireParseStatus.TrailingBytes, DnsWireProtocol.TryParseIncomingQuery(trailing).Status);
        Assert.AreEqual(WireParseStatus.CompressionError, DnsWireProtocol.TryParseIncomingQuery(FakeDnsPacketBuilder.BuildForwardPointerQueryPacket()).Status);
        Assert.AreEqual(WireParseStatus.CompressionError, DnsWireProtocol.TryParseDnsResponse(FakeDnsPacketBuilder.BuildCompressionLoopPacket(), 0x3333, new DnsQuerySpec("a.com", 1, 1)).Status);

        // Response mismatches.
        byte[] txMismatch = new FakeDnsPacketBuilder().WithHeader(0x9999).AddQuestion("a.com").Build();
        Assert.AreEqual(WireParseStatus.TransactionIdMismatch, DnsWireProtocol.TryParseDnsResponse(txMismatch, 0x1111, new DnsQuerySpec("a.com", 1, 1)).Status);
        Assert.AreEqual(WireParseStatus.QuestionMismatch, DnsWireProtocol.TryParseDnsResponse(txMismatch, 0x9999, new DnsQuerySpec("b.com", 1, 1)).Status);

        // Corrupt RDATA lengths.
        byte[] badA = new FakeDnsPacketBuilder().WithHeader(0x10).AddQuestion("a.com").AddAnswer("a.com", 1, 1, 60, [1, 2, 3]).Build();
        Assert.AreEqual(WireParseStatus.CorruptRData, DnsWireProtocol.TryParseDnsResponse(badA, 0x10, new DnsQuerySpec("a.com", 1, 1)).Status);
        byte[] badAaaa = new FakeDnsPacketBuilder().WithHeader(0x10).AddQuestion("a.com").AddAnswer("a.com", 28, 1, 60, [1, 2, 3, 4]).Build();
        Assert.AreEqual(WireParseStatus.CorruptRData, DnsWireProtocol.TryParseDnsResponse(badAaaa, 0x10, new DnsQuerySpec("a.com", 1, 1)).Status);
        byte[] badSoa = new FakeDnsPacketBuilder().WithHeader(0x10).AddQuestion("a.com").AddAnswer("a.com", 6, 1, 60, FakeDnsPacketBuilder.Concat(FakeDnsPacketBuilder.EncodeName("ns.a.com"), FakeDnsPacketBuilder.EncodeName("hm.a.com"), new byte[5])).Build();
        Assert.AreEqual(WireParseStatus.CorruptRData, DnsWireProtocol.TryParseDnsResponse(badSoa, 0x10, new DnsQuerySpec("a.com", 1, 1)).Status);
        byte[] badDs = new FakeDnsPacketBuilder().WithHeader(0x10).AddQuestion("a.com").AddAnswer("a.com", 43, 1, 60, [1, 2]).Build();
        Assert.AreEqual(WireParseStatus.CorruptRData, DnsWireProtocol.TryParseDnsResponse(badDs, 0x10, new DnsQuerySpec("a.com", 1, 1)).Status);
        byte[] badDnskey = new FakeDnsPacketBuilder().WithHeader(0x10).AddQuestion("a.com").AddAnswer("a.com", 48, 1, 60, [1, 2]).Build();
        Assert.AreEqual(WireParseStatus.CorruptRData, DnsWireProtocol.TryParseDnsResponse(badDnskey, 0x10, new DnsQuerySpec("a.com", 1, 1)).Status);
        byte[] badRrsig = new FakeDnsPacketBuilder().WithHeader(0x10).AddQuestion("a.com").AddAnswer("a.com", 46, 1, 60, new byte[10]).Build();
        Assert.AreEqual(WireParseStatus.CorruptRData, DnsWireProtocol.TryParseDnsResponse(badRrsig, 0x10, new DnsQuerySpec("a.com", 1, 1)).Status);
        byte[] badNsec3 = new FakeDnsPacketBuilder().WithHeader(0x10).AddQuestion("a.com").AddAnswer("a.com", 50, 1, 60, [1, 0, 0]).Build();
        Assert.AreEqual(WireParseStatus.CorruptRData, DnsWireProtocol.TryParseDnsResponse(badNsec3, 0x10, new DnsQuerySpec("a.com", 1, 1)).Status);
        byte[] badMx = new FakeDnsPacketBuilder().WithHeader(0x10).AddQuestion("a.com").AddAnswer("a.com", 15, 1, 60, [1]).Build();
        Assert.AreEqual(WireParseStatus.CorruptRData, DnsWireProtocol.TryParseDnsResponse(badMx, 0x10, new DnsQuerySpec("a.com", 1, 1)).Status);
        byte[] badSrv = new FakeDnsPacketBuilder().WithHeader(0x10).AddQuestion("a.com").AddAnswer("a.com", 33, 1, 60, [1, 2, 3]).Build();
        Assert.AreEqual(WireParseStatus.CorruptRData, DnsWireProtocol.TryParseDnsResponse(badSrv, 0x10, new DnsQuerySpec("a.com", 1, 1)).Status);
    }

    [TestMethod]
    public void DnsWireProtocol_BuildWireResponse_CoversBadVersAuthorityAndAdditionalTruncation()
    {
        byte[] q = FakeDnsFixtures.BuildQuery(0x7777, "trunc.example.com", 1, includeEdns: true, dnssecOk: true);
        IncomingDnsQuery req = DnsWireProtocol.TryParseIncomingQuery(q).Value!;

        var auths = new List<DnsResourceRecord>();
        var adds = new List<DnsResourceRecord>();
        for (int i = 0; i < 30; i++)
        {
            var ip = IPAddress.Parse($"198.51.100.{i + 1}");
            byte[] raw = ip.GetAddressBytes();
            auths.Add(new DnsResourceRecord($"ns{i}.very-long-zone-name-for-truncation-test.example.com", 2, 1, 300, (ushort)FakeDnsPacketBuilder.EncodeName($"ns{i}.example.com").Length, $"ns{i}.example.com", FakeDnsPacketBuilder.EncodeName($"ns{i}.example.com"), new DomainTargetRecordData($"ns{i}.example.com")));
            adds.Add(new DnsResourceRecord($"ns{i}.very-long-zone-name-for-truncation-test.example.com", 1, 1, 300, (ushort)raw.Length, ip.ToString(), raw, new AddressRecordData(ip)));
        }

        var hdr = new DnsHeader(0x7777, 0x8180, true, 0, true, false, true, true, false, false, 0, 1, 0, (ushort)auths.Count, (ushort)adds.Count);
        var msg = new DnsMessage(hdr, 0, null, [req.Question!], [], auths, adds, Dnssec.DnssecStatus.Secure);

        WireResponsePacket truncatedAuth = DnsWireProtocol.BuildWireResponse(req, msg, maxBytes: 512, advertisedUdpPayloadSize: 1232, isTcp: false, tcpKeepaliveSeconds: 0, minimalResponses: false, enableIPv6: true, dnssecEnabled: true, NullLogger.Instance);
        Assert.IsTrue(truncatedAuth.Truncated);

        // BADVERS (RCODE 16) sets extended RCODE upper byte and clears AD.
        var badVers = DnsMessage.CreateError(req.Question, 16, Dnssec.DnssecStatus.Secure);
        WireResponsePacket bvWire = DnsWireProtocol.BuildWireResponse(req, badVers, maxBytes: 1232, advertisedUdpPayloadSize: 1232, isTcp: false, tcpKeepaliveSeconds: 0, minimalResponses: false);
        Assert.AreEqual(0, BinaryPrimitives.ReadUInt16BigEndian(bvWire.Bytes.AsSpan(2, 2)) & 0x0020);
        Assert.IsTrue(bvWire.AdditionalCount >= 1);
    }

    [TestMethod]
    public void ProtocolModels_EqualityAndFormattingHelpers_WorkCorrectly()
    {
        var k4 = new DnsServerKey("1.1.1.1", 53);
        var k6 = new DnsServerKey("2001:DB8::1", 5353);
        Assert.AreEqual("1.1.1.1:53", k4.ToString());
        Assert.AreEqual("[2001:db8::1]:5353", k6.ToString());
        Assert.AreEqual(k4, new DnsServerKey(" 1.1.1.1 ", 53));

        var stats = new UpstreamEndpointStats(new IPEndPoint(IPAddress.Parse("1.1.1.1"), 53));
        Assert.AreEqual(100.0, stats.SuccessRate);
        stats.IncrementSuccess();
        stats.IncrementFailure();
        Assert.AreEqual(2L, stats.TotalRequests);
        Assert.AreEqual(50.0, stats.SuccessRate, 0.001);

        var errMsg = DnsMessage.CreateError(null, 2);
        Assert.AreEqual(2u, errMsg.EffectiveResponseCode);
        Assert.IsFalse(errMsg.IsAuthenticData);

        var okEx = UpstreamExchangeResult.Succeeded(new DnsQueryResult(new IPEndPoint(IPAddress.Loopback, 53), true, 42, TimeSpan.FromSeconds(10), errMsg));
        Assert.IsTrue(okEx.IsSuccess);
        var failEx = UpstreamExchangeResult.Failed(TcpWorkerExchangeStatus.ConnectRefused, "refused", System.Net.Sockets.SocketError.ConnectionRefused, false, 5);
        Assert.IsFalse(failEx.IsSuccess);
        Assert.AreEqual(TcpWorkerExchangeStatus.ConnectRefused, failEx.Status);

        byte[] emptyErr = DnsWireProtocol.BuildSimpleErrorResponse(new byte[4], 1);
        Assert.AreEqual(12, emptyErr.Length);
    }
}
