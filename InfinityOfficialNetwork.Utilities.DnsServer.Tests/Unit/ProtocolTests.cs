#nullable enable

using System.Buffers.Binary;
using System.Net;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Unit;

[TestClass]
public sealed class ProtocolTests
{
    [TestMethod]
    public void DnsTypes_FormattersAndChecks_MatchRfcConstants()
    {
        Assert.AreEqual("A", DnsTypes.FormatRecordType(1));
        Assert.AreEqual("NS", DnsTypes.FormatRecordType(2));
        Assert.AreEqual("CNAME", DnsTypes.FormatRecordType(5));
        Assert.AreEqual("SOA", DnsTypes.FormatRecordType(6));
        Assert.AreEqual("MX", DnsTypes.FormatRecordType(15));
        Assert.AreEqual("TXT", DnsTypes.FormatRecordType(16));
        Assert.AreEqual("AAAA", DnsTypes.FormatRecordType(28));
        Assert.AreEqual("DS", DnsTypes.FormatRecordType(43));
        Assert.AreEqual("RRSIG", DnsTypes.FormatRecordType(46));
        Assert.AreEqual("DNSKEY", DnsTypes.FormatRecordType(48));
        Assert.AreEqual("HTTPS", DnsTypes.FormatRecordType(65));
        Assert.AreEqual("IN", DnsTypes.FormatClass(1));
        Assert.AreEqual("NOERROR", DnsTypes.FormatRCode(0));
        Assert.AreEqual("FORMERR", DnsTypes.FormatRCode(1));
        Assert.AreEqual("SERVFAIL", DnsTypes.FormatRCode(2));
        Assert.AreEqual("NXDOMAIN", DnsTypes.FormatRCode(3));
        Assert.AreEqual("REFUSED", DnsTypes.FormatRCode(5));
        Assert.AreEqual("BADVERS", DnsTypes.FormatRCode(16));
    }

    [TestMethod]
    public void DnsNameUtil_NormalizationAndHierarchy_WorkCorrectly()
    {
        Assert.AreEqual("example.com", DnsNameUtil.NormalizeFqdn("EXAMPLE.COM"));
        Assert.AreEqual("example.com", DnsNameUtil.NormalizeFqdn("example.com."));
        Assert.AreEqual(".", DnsNameUtil.NormalizeFqdn(""));
        Assert.AreEqual(".", DnsNameUtil.NormalizeFqdn("."));
        Assert.IsTrue(DnsNameUtil.IsSubdomainOrEqual("sub.example.com.", "example.com."));
        Assert.IsTrue(DnsNameUtil.IsSubdomainOrEqual("example.com.", "example.com."));
        Assert.IsFalse(DnsNameUtil.IsSubdomainOrEqual("badexample.com.", "example.com."));
        Assert.AreEqual("example.com", DnsNameUtil.GetParentDomain("www.example.com."));
        Assert.AreEqual("com", DnsNameUtil.GetParentDomain("example.com."));
        Assert.AreEqual(".", DnsNameUtil.GetParentDomain("com."));
        Assert.IsNull(DnsNameUtil.GetParentDomain("."));
    }

    [TestMethod]
    public void DnsWireProtocol_RoundTripIncomingQueryAndResponse()
    {
        byte[] query = FakeDnsFixtures.BuildQuery(0x1234, "www.example.com", 1, recursionDesired: true, includeEdns: true, dnssecOk: true);
        WireParseResult<IncomingDnsQuery> parsedReq = DnsWireProtocol.TryParseIncomingQuery(query);

        Assert.IsTrue(parsedReq.IsSuccess, parsedReq.ErrorMessage);
        Assert.AreEqual((ushort)0x1234, parsedReq.Value!.Id);
        Assert.IsNotNull(parsedReq.Value.Question);
        Assert.AreEqual("www.example.com", DnsNameUtil.NormalizeFqdn(parsedReq.Value.Question.Name));
        Assert.AreEqual((ushort)1, parsedReq.Value.Question.QType);
        Assert.IsNotNull(parsedReq.Value.Edns);
        Assert.IsTrue(parsedReq.Value.Edns.DnssecOk);

        byte[] resp = FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("93.184.216.34"), ttl: 600, authoritative: true, addOpt: true);
        WireParseResult<DnsMessage> parsedResp = DnsWireProtocol.TryParseDnsResponse(resp, 0x1234, new DnsQuerySpec("www.example.com.", 1, 1));

        Assert.IsTrue(parsedResp.IsSuccess, parsedResp.ErrorMessage);
        Assert.AreEqual(1, parsedResp.Value!.Answers.Count);
        Assert.AreEqual((uint)600, parsedResp.Value.Answers[0].Ttl);
        Assert.IsInstanceOfType<AddressRecordData>(parsedResp.Value.Answers[0].ParsedData);
        Assert.AreEqual("93.184.216.34", ((AddressRecordData)parsedResp.Value.Answers[0].ParsedData!).Address.ToString());
    }

    [TestMethod]
    public void DnsWireProtocol_TryBuildTcpDnsQuery_EncodesIdAndFlags()
    {
        WireParseResult<byte[]> tcpQuery = DnsWireProtocol.TryBuildTcpDnsQuery(
            0xABCD,
            new DnsQuerySpec("example.org.", 28, 1),
            recursionDesired: false,
            includeEdns: true,
            dnssecOk: false,
            checkingDisabled: true);

        Assert.IsTrue(tcpQuery.IsSuccess, tcpQuery.ErrorMessage);
        Assert.AreEqual((ushort)0xABCD, BinaryPrimitives.ReadUInt16BigEndian(tcpQuery.Value!.AsSpan(0, 2)));
        // CD bit (0x0010) set, RD bit (0x0100) clear
        ushort flags = BinaryPrimitives.ReadUInt16BigEndian(tcpQuery.Value.AsSpan(2, 2));
        Assert.AreEqual(0x0010, flags & 0x0110);
    }

    [TestMethod]
    public void DnsWireProtocol_RejectsMalformedAndOversizedNames()
    {
        Assert.IsFalse(DnsWireProtocol.TryParseIncomingQuery(new byte[5]).IsSuccess);
        Assert.IsFalse(DnsWireProtocol.TryEncodeDomainName(new string('a', 64) + ".com").IsSuccess);

        byte[] query = FakeDnsFixtures.BuildQuery(0x0042, "bad.test.");
        byte[] err = DnsWireProtocol.BuildSimpleErrorResponse(query, rcode: 2);
        Assert.AreEqual((ushort)0x0042, BinaryPrimitives.ReadUInt16BigEndian(err.AsSpan(0, 2)));
        Assert.AreEqual(2, err[3] & 0x0F);
    }

    [TestMethod]
    public void DnsWireProtocol_BuildWireResponse_TruncatesOverUdpBudget()
    {
        byte[] query = FakeDnsFixtures.BuildQuery(0x0099, "many.example.com.", 1, includeEdns: false);
        IncomingDnsQuery req = DnsWireProtocol.TryParseIncomingQuery(query).Value!;
        var answers = new List<DnsResourceRecord>();
        for (int i = 0; i < 40; i++)
        {
            var ip = IPAddress.Parse($"203.0.113.{i + 1}");
            byte[] raw = ip.GetAddressBytes();
            answers.Add(new DnsResourceRecord("many.example.com.", 1, 1, 300, (ushort)raw.Length, ip.ToString(), raw, new AddressRecordData(ip)));
        }

        var header = new DnsHeader(0x0099, 0x8180, IsResponse: true, Opcode: 0, AuthoritativeAnswer: true, Truncated: false, RecursionDesired: true, RecursionAvailable: true, AuthenticData: false, CheckingDisabled: false, HeaderResponseCode: 0, QuestionCount: 1, AnswerCount: (ushort)answers.Count, AuthorityCount: 0, AdditionalCount: 0);
        var msg = new DnsMessage(header, 0, null, [req.Question!], answers, [], []);
        WireResponsePacket wire = DnsWireProtocol.BuildWireResponse(req, msg, maxBytes: 512, advertisedUdpPayloadSize: 1232, isTcp: false, tcpKeepaliveSeconds: 0, minimalResponses: false, enableIPv6: true, dnssecEnabled: false);

        Assert.IsTrue(wire.Truncated);
        Assert.IsTrue(wire.Bytes.Length <= 512, $"Expected <= 512 bytes, got {wire.Bytes.Length}");
    }
}
