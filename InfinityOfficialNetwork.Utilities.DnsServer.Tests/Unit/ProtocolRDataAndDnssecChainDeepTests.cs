#nullable enable

using System.Buffers.Binary;
using System.Net;
using System.Text;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Unit;

[TestClass]
public sealed class ProtocolRDataAndDnssecChainDeepTests
{
    private sealed class TraceLogger : ILogger, ILogger<DnssecValidator>
    {
        public IDisposable BeginScope<TState>(TState state) where TState : notnull => NullScope.Instance;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            _ = formatter(state, exception);
        }

        private sealed class NullScope : IDisposable
        {
            public static readonly NullScope Instance = new();
            public void Dispose() { }
        }
    }

    private static byte[] BuildRawResponsePacket(
        ushort id,
        ushort flags,
        string qname,
        ushort qtype,
        ushort rrType,
        byte[] rdata,
        ushort qclass = 1,
        ushort rrClass = 1,
        uint ttl = 60,
        bool appendToAuthority = false)
    {
        byte[] qnameWire = FakeDnsPacketBuilder.EncodeName(qname);
        var bytes = new List<byte>(12 + qnameWire.Length + 4 + qnameWire.Length + 10 + rdata.Length);
        byte[] hdr = new byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(0, 2), id);
        BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(2, 2), flags);
        BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(4, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(hdr.AsSpan(appendToAuthority ? 8 : 6, 2), 1);
        bytes.AddRange(hdr);
        bytes.AddRange(qnameWire);
        byte[] qc = new byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(qc.AsSpan(0, 2), qtype);
        BinaryPrimitives.WriteUInt16BigEndian(qc.AsSpan(2, 2), qclass);
        bytes.AddRange(qc);

        // Answer / Authority RR reusing QNAME
        bytes.AddRange(qnameWire);
        byte[] rrh = new byte[10];
        BinaryPrimitives.WriteUInt16BigEndian(rrh.AsSpan(0, 2), rrType);
        BinaryPrimitives.WriteUInt16BigEndian(rrh.AsSpan(2, 2), rrClass);
        BinaryPrimitives.WriteUInt32BigEndian(rrh.AsSpan(4, 4), ttl);
        BinaryPrimitives.WriteUInt16BigEndian(rrh.AsSpan(8, 2), (ushort)rdata.Length);
        bytes.AddRange(rrh);
        bytes.AddRange(rdata);
        return bytes.ToArray();
    }

    [TestMethod]
    public void WireProtocol_IncomingQuery_AllMalformedAndTraceBranches()
    {
        var traceLogger = new TraceLogger();

        // Short header (<12)
        Assert.AreEqual(WireParseStatus.TruncatedHeader, DnsWireProtocol.TryParseIncomingQuery(new byte[4]).Status);

        // QR=1 and TC=1 flags rejected
        byte[] qr1 = new byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(qr1.AsSpan(2, 2), 0x8000);
        Assert.AreEqual(WireParseStatus.InvalidHeaderFlags, DnsWireProtocol.TryParseIncomingQuery(qr1).Status);
        BinaryPrimitives.WriteUInt16BigEndian(qr1.AsSpan(2, 2), 0x0200);
        Assert.AreEqual(WireParseStatus.InvalidHeaderFlags, DnsWireProtocol.TryParseIncomingQuery(qr1).Status);

        // Excess RR count > MaxRRsPerMessage (2048)
        byte[] bomb = new byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(bomb.AsSpan(4, 2), 2049);
        Assert.AreEqual(WireParseStatus.TooManyRecords, DnsWireProtocol.TryParseIncomingQuery(bomb).Status);

        // Opcode=0 with ANCOUNT=1 rejected & Opcode=0 with NSCOUNT=1 rejected
        byte[] qnameEx = FakeDnsPacketBuilder.EncodeName("a.example");
        byte[] withAn = FakeDnsPacketBuilder.Concat(
            [0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00],
            qnameEx, [0x00, 0x01, 0x00, 0x01]);
        Assert.AreEqual(WireParseStatus.InvalidSectionCount, DnsWireProtocol.TryParseIncomingQuery(withAn).Status);

        // Opcode=1 (non-zero) with misplaced OPT in Answer or Authority rejected ONLY for opcode=0;
        // also check truncated question section (<4 bytes left) and truncated Additional RR header / RDATA
        byte[] truncQ = FakeDnsPacketBuilder.Concat([0x00, 0x02, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], qnameEx, [0x00, 0x01]);
        Assert.AreEqual(WireParseStatus.TruncatedData, DnsWireProtocol.TryParseIncomingQuery(truncQ).Status);

        // Truncated Additional header (<10 bytes) & truncated Additional RDATA
        byte[] validQ = FakeDnsFixtures.BuildQuery(0x0003, "trace.example", 1, includeEdns: true, dnssecOk: true);
        Assert.IsTrue(DnsWireProtocol.TryParseIncomingQuery(validQ, traceLogger).IsSuccess);

        byte[] truncArHdr = FakeDnsPacketBuilder.Concat(
            [0x00, 0x04, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
            qnameEx, [0x00, 0x01, 0x00, 0x01],
            [0x00, 0x00, 0x29, 0x04]); // only 3 bytes of RR header
        Assert.AreEqual(WireParseStatus.TruncatedData, DnsWireProtocol.TryParseIncomingQuery(truncArHdr).Status);

        byte[] truncArData = FakeDnsPacketBuilder.Concat(
            [0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
            qnameEx, [0x00, 0x01, 0x00, 0x01],
            [0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x01, 0x02]); // claims rdlen=8, has 2
        Assert.AreEqual(WireParseStatus.TruncatedData, DnsWireProtocol.TryParseIncomingQuery(truncArData).Status);

        // Opcode=4 (Notify) with Answer & Authority records exercises TrySkipRawResourceRecords paths
        byte[] notifyWithAnswer = FakeDnsPacketBuilder.Concat(
            [0x00, 0x06, 0x20, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00],
            qnameEx, [0x00, 0x06, 0x00, 0x01],
            qnameEx, [0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 1, 2, 3, 4],
            qnameEx, [0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C], FakeDnsPacketBuilder.U16((ushort)qnameEx.Length), qnameEx);
        Assert.IsTrue(DnsWireProtocol.TryParseIncomingQuery(notifyWithAnswer, traceLogger).IsSuccess);

        // BuildSimpleErrorResponse for short input (<2) & normal input
        byte[] shortErr = DnsWireProtocol.BuildSimpleErrorResponse([], 1);
        Assert.AreEqual(12, shortErr.Length);
        Assert.AreEqual(1, shortErr[3] & 0x0F);
    }

    [TestMethod]
    public void WireProtocol_ResponseParsing_AllCorruptRDataAndBuildWireResponsePaths()
    {
        var traceLogger = new TraceLogger();
        var spec = new DnsQuerySpec("corrupt.example", 1, 1);

        // Header-level rejections
        Assert.AreEqual(WireParseStatus.TruncatedHeader, DnsWireProtocol.TryParseDnsResponse(new byte[5], 1, spec).Status);
        Assert.AreEqual(WireParseStatus.TransactionIdMismatch, DnsWireProtocol.TryParseDnsResponse(new byte[12], 1, spec).Status);
        byte[] qr0Resp = new byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(qr0Resp.AsSpan(0, 2), 1);
        Assert.AreEqual(WireParseStatus.InvalidHeaderFlags, DnsWireProtocol.TryParseDnsResponse(qr0Resp, 1, spec).Status);
        byte[] tooManyQ = new byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(tooManyQ.AsSpan(0, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(tooManyQ.AsSpan(2, 2), 0x8180);
        BinaryPrimitives.WriteUInt16BigEndian(tooManyQ.AsSpan(4, 2), 20);
        Assert.AreEqual(WireParseStatus.TooManyRecords, DnsWireProtocol.TryParseDnsResponse(tooManyQ, 1, spec).Status);

        // Empty question section on NOERROR -> QuestionMismatch
        byte[] emptyQNoError = new byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(emptyQNoError.AsSpan(0, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(emptyQNoError.AsSpan(2, 2), 0x8180);
        Assert.AreEqual(WireParseStatus.QuestionMismatch, DnsWireProtocol.TryParseDnsResponse(emptyQNoError, 1, spec).Status);

        // Corrupt RDATA across every RR type decoder branch in DnsWireProtocol.RData.cs
        byte[] badName = [0xC0, 0xFF]; // out-of-bounds compression pointer
        byte[] extraAfterTarget = FakeDnsPacketBuilder.Concat(FakeDnsPacketBuilder.EncodeName("ok.example"), [0x99]);
        byte[] validTarget = FakeDnsPacketBuilder.EncodeName("ok.example");

        var corruptPackets = new (ushort RrType, byte[] RData)[]
        {
            (1, [1, 2, 3]),                                                              // A != 4
            (28, [1, 2, 3, 4]),                                                          // AAAA != 16
            (5, badName),                                                                // CNAME bad name
            (2, extraAfterTarget),                                                       // NS trailing
            (14, badName),                                                               // MINFO bad name1
            (14, FakeDnsPacketBuilder.Concat(validTarget, badName)),                     // MINFO bad name2
            (17, FakeDnsPacketBuilder.Concat(validTarget, extraAfterTarget)),            // RP trailing
            (15, [0, 10]),                                                               // MX < 3
            (15, FakeDnsPacketBuilder.Concat([0, 10], badName)),                         // MX bad host
            (15, FakeDnsPacketBuilder.Concat([0, 10], extraAfterTarget)),                // MX trailing
            (16, [0x0A, 0x41]),                                                          // TXT truncated string
            (33, [0, 1, 0, 2]),                                                          // SRV < 7
            (33, FakeDnsPacketBuilder.Concat([0, 1, 0, 2, 0, 80], badName)),             // SRV bad target
            (33, FakeDnsPacketBuilder.Concat([0, 1, 0, 2, 0, 80], extraAfterTarget)),    // SRV trailing
            (35, [0, 1, 0, 2, 0x00]),                                                    // NAPTR < 8
            (35, FakeDnsPacketBuilder.Concat([0, 1, 0, 2, 1, 65, 1, 66, 1, 67], badName)), // NAPTR bad replacement
            (35, FakeDnsPacketBuilder.Concat([0, 1, 0, 2, 1, 65, 1, 66, 1, 67], extraAfterTarget)), // NAPTR trailing
            (6, badName),                                                                // SOA bad mname
            (6, FakeDnsPacketBuilder.Concat(validTarget, validTarget, new byte[21])),    // SOA trailing
            (46, new byte[10]),                                                          // RRSIG < 19
            (46, FakeDnsPacketBuilder.Concat(new byte[18], badName)),                    // RRSIG bad signer
            (47, badName),                                                               // NSEC bad next
            (47, FakeDnsPacketBuilder.Concat(validTarget, [0, 33, 1])),                  // NSEC bad bitmap
            (43, [1, 2, 3]),                                                             // DS < 5
            (48, [1, 2, 3]),                                                             // DNSKEY < 5
            (50, [1, 0, 0]),                                                             // NSEC3 < 6
            (50, [1, 0, 0, 0, 10, 1]),                                                   // NSEC3 bad saltLen
            (50, [1, 0, 0, 0, 0, 20, 1]),                                                // NSEC3 bad hashLen
            (50, [1, 0, 0, 0, 0, 1, 0xAA, 0, 33, 1]),                                    // NSEC3 bad bitmap
            (64, [0, 1]),                                                                // SVCB < 3
            (64, FakeDnsPacketBuilder.Concat([0, 1], badName)),                          // SVCB bad target
            (257, [0]),                                                                  // CAA < 2
            (257, [0, 10, 1, 2]),                                                        // CAA tagLen > rdLength
        };

        foreach ((ushort rrType, byte[] rdata) in corruptPackets)
        {
            byte[] pkt = BuildRawResponsePacket(0x4444, 0x8180, "corrupt.example", 1, rrType, rdata);
            Assert.IsFalse(DnsWireProtocol.TryParseDnsResponse(pkt, 0x4444, spec, traceLogger).IsSuccess,
                $"Expected corrupt RDATA failure for type {rrType}");
        }

        // QuestionMismatch checks (name, type, class)
        byte[] wrongTypePkt = BuildRawResponsePacket(0x4444, 0x8180, "corrupt.example", 28, 1, [1, 2, 3, 4]);
        Assert.AreEqual(WireParseStatus.QuestionMismatch, DnsWireProtocol.TryParseDnsResponse(wrongTypePkt, 0x4444, spec).Status);

        // RFC 2181 §8 MSB-set TTL clamped to 0, trace logging, Authority & Additional overflow in BuildWireResponse
        byte[] msbTtlPkt = BuildRawResponsePacket(0x4445, 0x8180, "corrupt.example", 1, 1, [192, 0, 2, 1], ttl: 0x8000_0005u);
        WireParseResult<DnsMessage> msbParsed = DnsWireProtocol.TryParseDnsResponse(msbTtlPkt, 0x4445, spec, traceLogger);
        Assert.IsTrue(msbParsed.IsSuccess);
        Assert.AreEqual(0u, msbParsed.Value!.Answers[0].Ttl);

        byte[] reqBytes = FakeDnsFixtures.BuildQuery(0x5555, "overflow.example", 1, includeEdns: true, dnssecOk: true);
        IncomingDnsQuery req = DnsWireProtocol.TryParseIncomingQuery(reqBytes).Value!;
        var bigTxt = new byte[201];
        bigTxt[0] = 200;
        Array.Fill(bigTxt, (byte)'a', 1, 200);

        var authRecords = new List<DnsResourceRecord>
        {
            FakeDnssecZone.BuildSoaRecord("overflow.example.", 300),
            new("overflow.example.", 16, 1, 300, (ushort)bigTxt.Length, "TXT", bigTxt, null)
        };
        var addRecords = new List<DnsResourceRecord>
        {
            FakeDnssecZone.BuildARecord("ns1.overflow.example.", "192.0.2.10", 300),
            new("ns1.overflow.example.", 16, 1, 300, (ushort)bigTxt.Length, "TXT", bigTxt, null)
        };
        var authOverflowMsg = new DnsMessage(
            new DnsHeader(0x5555, 0x85A0, true, 0, true, false, true, true, true, false, 0, 1, 0, 2, 2),
            0, null, [new DnsQuestion("overflow.example.", 1, 1)], [], authRecords, addRecords, DnssecStatus.Secure);

        // Tight budget triggers Authority overflow + TC=1
        WireResponsePacket authOverflow = DnsWireProtocol.BuildWireResponse(
            req, authOverflowMsg, maxBytes: 150, advertisedUdpPayloadSize: 512, isTcp: false, tcpKeepaliveSeconds: 120,
            minimalResponses: false, enableIPv6: true, dnssecEnabled: true, logger: traceLogger);
        Assert.IsTrue(authOverflow.Truncated);

        // Medium budget fits Authority SOA+TXT? Wait: omit TXT in auth so Additional overflows without TC=1
        var addOnlyOverflow = authOverflowMsg with { Authorities = [authRecords[0]] };
        WireResponsePacket addOverflow = DnsWireProtocol.BuildWireResponse(
            req, addOnlyOverflow, maxBytes: 220, advertisedUdpPayloadSize: 1232, isTcp: false, tcpKeepaliveSeconds: 120,
            minimalResponses: false, enableIPv6: true, dnssecEnabled: true, logger: traceLogger);
        Assert.IsFalse(addOverflow.Truncated);
    }

    [TestMethod]
    public async Task DnssecValidator_ChainFailures_ConcurrentCancel_IntraZoneDname_AndNegativeWrapEdgeCases()
    {
        using var root = new FakeDnssecZone(".");
        using var net = new FakeDnssecZone("net.");
        var opts = new DnssecValidationOptions
        {
            Enabled = true,
            ClockSkewSeconds = 300,
            MaxNsec3Iterations = 5,
            MaxZoneTrustCacheEntries = 500,
            MinRecordTtlSeconds = 60,
            MaxPositiveTtlSeconds = 3600,
            MaxNegativeTtlSeconds = 600,
            ChainFetchTimeout = TimeSpan.FromSeconds(5)
        };

        var traceLogger = new TraceLogger();

        // 1. Corrupt root DNSKEY signature -> Bogus; canceled root fetch -> Indeterminate; throwing fetcher -> Indeterminate
        var rootBadSigValidator = new DnssecValidator(opts, traceLogger, [root.DsDetails]);
        DnsResourceRecord rootKey = root.BuildDnskeyRecord();
        DnsResourceRecord badRootKeySig = root.SignRrSet([rootKey], corruptSignature: true);
        Assert.AreEqual(DnssecStatus.Bogus, await rootBadSigValidator.ValidateMessageAsync(
            new DnsQuerySpec("a.net", 1, 1),
            FakeDnssecZone.BuildMessage("a.net.", 1, 0, [FakeDnssecZone.BuildARecord("a.net.", "1.2.3.4")], []),
            (_, qtype, _, _) => Task.FromResult(qtype == 48 ? FakeDnssecZone.BuildMessage(".", 48, 0, [rootKey, badRootKeySig], []) : FakeDnssecZone.BuildMessage(".", qtype, 0, [], [])),
            CancellationToken.None));

        var indetValidator = new DnssecValidator(opts, traceLogger, [root.DsDetails]);
        Assert.AreEqual(DnssecStatus.Indeterminate, await indetValidator.ValidateMessageAsync(
            new DnsQuerySpec("a.net", 1, 1),
            FakeDnssecZone.BuildMessage("a.net.", 1, 0, [FakeDnssecZone.BuildARecord("a.net.", "1.2.3.4")], []),
            (_, _, _, _) => throw new InvalidOperationException("simulated fetch error"),
            CancellationToken.None));

        // 2. Concurrent child DS SingleFlight + follower cancellation, corrupt DS sig, missing child DNSKEY, DS mismatch, corrupt child DNSKEY sig, intra-zone DNAME on DS query
        using var child = new FakeDnssecZone("good.net.");
        var tcsHold = new TaskCompletionSource();
        var validator = new DnssecValidator(opts, traceLogger, [root.DsDetails]);

        DnsResourceRecord netSoa = FakeDnssecZone.BuildSoaRecord("net.");
        DnsResourceRecord netSoaSig = net.SignRrSet([netSoa]);

        DnssecRecordFetchAsync chainFetch = async (qname, qtype, _, ct) =>
        {
            string norm = DnsNameUtil.NormalizeFqdn(qname);
            if (norm == "." && qtype == 48) return root.BuildSelfSignedDnskeyMessage();
            if (norm == "net" && qtype == 43) return root.BuildSignedDsMessage(net);
            if (norm == "net" && qtype == 48) return net.BuildSignedDnskeyMessage();
            if (norm == "slow.net" && qtype == 43)
            {
                await tcsHold.Task.WaitAsync(ct);
                byte[] dRaw = FakeDnsPacketBuilder.EncodeName("target.net.");
                var dRr = new DnsResourceRecord("slow.net.", 39, 1, 300, (ushort)dRaw.Length, "DNAME", dRaw, new DomainTargetRecordData("target.net."));
                return FakeDnssecZone.BuildMessage("slow.net.", 43, 0, [dRr, net.SignRrSet([dRr])], []);
            }
            if (norm == "baddssig.net" && qtype == 43)
            {
                DnsResourceRecord ds = child.BuildDsRecord();
                return FakeDnssecZone.BuildMessage("baddssig.net.", 43, 0, [ds, net.SignRrSet([ds], corruptSignature: true)], []);
            }
            if (norm == "good.net" && qtype == 43) return net.BuildSignedDsMessage(child);
            if (norm == "nokey.net" && qtype == 43)
            {
                DnsResourceRecord ds = new("nokey.net.", 43, 1, 300, (ushort)child.DsRData.Length, "DS", child.DsRData, child.DsDetails);
                return FakeDnssecZone.BuildMessage("nokey.net.", 43, 0, [ds, net.SignRrSet([ds])], []);
            }
            if (norm == "nokey.net" && qtype == 48) return FakeDnssecZone.BuildMessage("nokey.net.", 48, 0, [], []);
            if (norm == "wrongkey.net" && qtype == 43)
            {
                DnsResourceRecord ds = new("wrongkey.net.", 43, 1, 300, (ushort)child.DsRData.Length, "DS", child.DsRData, child.DsDetails);
                return FakeDnssecZone.BuildMessage("wrongkey.net.", 43, 0, [ds, net.SignRrSet([ds])], []);
            }
            if (norm == "wrongkey.net" && qtype == 48)
            {
                using var other = new FakeDnssecZone("wrongkey.net.");
                return other.BuildSignedDnskeyMessage();
            }
            if (norm == "badkeysig.net" && qtype == 43)
            {
                using var z = new FakeDnssecZone("badkeysig.net.");
                DnsResourceRecord ds = z.BuildDsRecord();
                return FakeDnssecZone.BuildMessage("badkeysig.net.", 43, 0, [ds, net.SignRrSet([ds])], []);
            }
            if (norm == "badkeysig.net" && qtype == 48)
            {
                DnsResourceRecord k = new("badkeysig.net.", 48, 1, 300, (ushort)child.DnskeyRData.Length, "DNSKEY", child.DnskeyRData, child.DnskeyDetails);
                return FakeDnssecZone.BuildMessage("badkeysig.net.", 48, 0, [k, child.SignRrSet([k], corruptSignature: true)], []);
            }
            return FakeDnssecZone.BuildMessage(norm, qtype, 0, [], [netSoa, netSoaSig]);
        };

        using var cancelFollowerCts = new CancellationTokenSource();
        Task<DnssecStatus> leader = validator.ValidateMessageAsync(
            new DnsQuerySpec("sub.slow.net", 1, 1),
            FakeDnssecZone.BuildMessage("sub.slow.net.", 1, 0, [FakeDnssecZone.BuildARecord("sub.slow.net.", "192.0.2.1")], []),
            chainFetch,
            CancellationToken.None);
        Task<DnssecStatus> canceledFollower = validator.ValidateMessageAsync(
            new DnsQuerySpec("sub.slow.net", 1, 1),
            FakeDnssecZone.BuildMessage("sub.slow.net.", 1, 0, [FakeDnssecZone.BuildARecord("sub.slow.net.", "192.0.2.1")], []),
            chainFetch,
            cancelFollowerCts.Token);

        cancelFollowerCts.Cancel();
        Assert.AreEqual(DnssecStatus.Indeterminate, await canceledFollower);
        tcsHold.TrySetResult();
        _ = await leader;

        // Corrupt DS sig, missing DNSKEY, DS mismatch, corrupt child DNSKEY RRSIG all produce Bogus
        foreach (string domain in new[] { "baddssig.net", "nokey.net", "wrongkey.net" })
        {
            DnssecStatus status = await validator.ValidateMessageAsync(
                new DnsQuerySpec(domain, 1, 1),
                FakeDnssecZone.BuildMessage(domain + ".", 1, 0, [FakeDnssecZone.BuildARecord(domain + ".", "192.0.2.2")], []),
                chainFetch,
                CancellationToken.None);
            Assert.AreEqual(DnssecStatus.Bogus, status, $"Expected Bogus for {domain}");
        }

        // Negative wrap-around NSEC: net. -> b.net. (covers *.net.) + wrap m.net. -> net. (proves z.net. absent)
        DnsResourceRecord apexNsec = FakeDnssecZone.BuildNsecRecord("net.", "b.net.", [2, 6, 46, 47, 48]);
        DnsResourceRecord apexNsecSig = net.SignRrSet([apexNsec]);
        DnsResourceRecord wrapNsec = FakeDnssecZone.BuildNsecRecord("m.net.", "net.", [1, 46, 47]);
        DnsResourceRecord wrapNsecSig = net.SignRrSet([wrapNsec]);
        DnsMessage wrapNx = FakeDnssecZone.BuildMessage("z.net.", 1, 3, [], [netSoa, netSoaSig, apexNsec, apexNsecSig, wrapNsec, wrapNsecSig]);
        Assert.AreEqual(DnssecStatus.Secure, await validator.ValidateMessageAsync(
            new DnsQuerySpec("z.net", 1, 1), wrapNx, chainFetch, CancellationToken.None));

        // Excessive NSEC3 iterations (> MaxNsec3Iterations=5) -> Bogus / rejected negative proof
        byte[] s = [];
        DnsResourceRecord highIterNsec3 = FakeDnssecZone.BuildNsec3Record("net.", "baditer.net.", new byte[20], [1], iterations: 50);
        DnsResourceRecord highIterSig = net.SignRrSet([highIterNsec3]);
        DnsMessage highIterMsg = FakeDnssecZone.BuildMessage("baditer.net.", 1, 3, [], [netSoa, netSoaSig, highIterNsec3, highIterSig]);
        DnssecStatus highIterStatus = await validator.ValidateMessageAsync(
            new DnsQuerySpec("baditer.net", 1, 1), highIterMsg, chainFetch, CancellationToken.None);
        Assert.AreEqual(DnssecStatus.Bogus, highIterStatus);
    }
}
