#nullable enable

using System.Buffers.Binary;
using System.Net;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

/// <summary>
/// Resolves RFC 6761 (<c>.localhost</c>, <c>.invalid</c>) and RFC 7686 (<c>.onion</c>) special-use domain names locally
/// without dispatching upstream network queries, and provides synthetic DNS message/SOA builders shared across local and iterative paths.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Extracts pure local synthetic record/message construction out of <see cref="DnsRecursiveResolver"/>
/// for clean separation of concerns.
/// </para>
/// <para>
/// <b>Contract:</b> All methods are pure, thread-safe, and non-throwing.
/// </para>
/// </remarks>
internal static class DnsSpecialUseHandler
{
    /// <summary>
    /// Attempts to answer RFC 6761/7686 special-use names (<c>.invalid</c>, <c>.onion</c>, <c>.localhost</c>) locally.
    /// </summary>
    /// <param name="spec">Original client question specification.</param>
    /// <param name="normalizedQName">Normalized lowercase FQDN.</param>
    /// <param name="enableIPv6">Whether <c>AAAA</c> (<c>::1</c>) responses are permitted.</param>
    /// <param name="dnssecEnabled">Whether DNSSEC mode is globally active (controls <c>Insecure</c> vs. <c>Indeterminate</c> marking).</param>
    /// <param name="message">Receives synthesized authoritative local <see cref="DnsMessage"/> on match.</param>
    /// <returns><see langword="true"/> if matched and handled locally; otherwise <see langword="false"/>.</returns>
    public static bool TryResolveSpecialUseDomain(
        DnsQuerySpec spec,
        string normalizedQName,
        bool enableIPv6,
        bool dnssecEnabled,
        out DnsMessage? message)
    {
        ArgumentNullException.ThrowIfNull(spec);
        DnssecStatus localStatus = dnssecEnabled ? DnssecStatus.Insecure : DnssecStatus.Indeterminate;

        // RFC 6761 §6.4 (.invalid) and RFC 7686 (.onion) always resolve locally to NXDOMAIN.
        if (DnsNameUtil.IsSubdomainOrEqual(normalizedQName, "invalid") ||
            DnsNameUtil.IsSubdomainOrEqual(normalizedQName, "onion"))
        {
            string zone = DnsNameUtil.IsSubdomainOrEqual(normalizedQName, "invalid") ? "invalid" : "onion";
            DnsResourceRecord soa = BuildSyntheticSoa(zone, "localhost", "hostmaster.localhost", 3600);
            message = BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), new[] { soa }, rcode: 3, dnssecStatus: localStatus);
            return true;
        }

        // RFC 6761 §6.3 (.localhost) resolves A to 127.0.0.1 and (when enableIPv6 is true) AAAA to ::1 (or NODATA with SOA for other types).
        if (DnsNameUtil.IsSubdomainOrEqual(normalizedQName, "localhost"))
        {
            var answers = new List<DnsResourceRecord>();
            if (spec.QType is 1 or 255)
            {
                byte[] v4 = IPAddress.Loopback.GetAddressBytes();
                answers.Add(new DnsResourceRecord(
                    normalizedQName, 1, 1, 3600, (ushort)v4.Length, "127.0.0.1", v4, new AddressRecordData(IPAddress.Loopback)));
            }

            if (enableIPv6 && spec.QType is 28 or 255)
            {
                byte[] v6 = IPAddress.IPv6Loopback.GetAddressBytes();
                answers.Add(new DnsResourceRecord(
                    normalizedQName, 28, 1, 3600, (ushort)v6.Length, "::1", v6, new AddressRecordData(IPAddress.IPv6Loopback)));
            }

            IReadOnlyList<DnsResourceRecord> auth = answers.Count == 0
                ? new[] { BuildSyntheticSoa("localhost", "localhost", "hostmaster.localhost", 3600) }
                : Array.Empty<DnsResourceRecord>();

            message = BuildSyntheticMessage(spec, answers, auth, rcode: 0, dnssecStatus: localStatus);
            return true;
        }

        message = null;
        return false;
    }

    /// <summary>
    /// Constructs a synthetic <c>SOA</c> resource record for locally served RFC 6761/7686 negative or NODATA responses.
    /// </summary>
    /// <param name="zone">Zone owner domain name.</param>
    /// <param name="mname">Primary master name.</param>
    /// <param name="rname">Responsible mailbox domain name.</param>
    /// <param name="ttl">Record and SOA MINIMUM TTL in seconds.</param>
    /// <returns>Synthesized SOA <see cref="DnsResourceRecord"/>.</returns>
    public static DnsResourceRecord BuildSyntheticSoa(string zone, string mname, string rname, uint ttl)
    {
        WireParseResult<byte[]> mnameRes = DnsWireProtocol.TryEncodeDomainName(mname);
        WireParseResult<byte[]> rnameRes = DnsWireProtocol.TryEncodeDomainName(rname);
        byte[] mnameWire = mnameRes.IsSuccess ? mnameRes.Value! : new byte[] { 0x00 };
        byte[] rnameWire = rnameRes.IsSuccess ? rnameRes.Value! : new byte[] { 0x00 };

        byte[] rdata = new byte[mnameWire.Length + rnameWire.Length + 20];
        mnameWire.CopyTo(rdata, 0);
        rnameWire.CopyTo(rdata, mnameWire.Length);
        int pos = mnameWire.Length + rnameWire.Length;
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos, 4), 1);
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos + 4, 4), 3600);
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos + 8, 4), 900);
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos + 12, 4), 604800);
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos + 16, 4), ttl);

        return new DnsResourceRecord(
            zone,
            Type: 6,
            RawClass: 1,
            ttl,
            (ushort)rdata.Length,
            $"{mname} {rname} 1 3600 900 604800 {ttl}",
            rdata,
            new SoaRecordData(mname, rname, 1, 3600, 900, 604800, ttl));
    }

    /// <summary>
    /// Builds a synthetic <see cref="DnsMessage"/> wrapper from cached, local, error, or stitched CNAME-chain section collections.
    /// </summary>
    /// <param name="initialSpec">Client question specification.</param>
    /// <param name="answers">Answer section resource records.</param>
    /// <param name="authorities">Authority section resource records.</param>
    /// <param name="rcode">4-bit response code (<c>0</c>=NOERROR, <c>2</c>=SERVFAIL, <c>3</c>=NXDOMAIN).</param>
    /// <param name="additionals">Optional Additional glue/namespace records.</param>
    /// <param name="dnssecStatus">DNSSEC trust classification carried into the built message.</param>
    /// <returns>Assembled <see cref="DnsMessage"/>.</returns>
    public static DnsMessage BuildSyntheticMessage(
        DnsQuerySpec initialSpec,
        IReadOnlyList<DnsResourceRecord> answers,
        IReadOnlyList<DnsResourceRecord> authorities,
        byte rcode,
        IReadOnlyList<DnsResourceRecord>? additionals = null,
        DnssecStatus dnssecStatus = DnssecStatus.Indeterminate)
    {
        IReadOnlyList<DnsResourceRecord> addList = additionals ?? Array.Empty<DnsResourceRecord>();
        ushort rawFlags = (ushort)(0x8080 | (rcode & 0x0F));
        var header = new DnsHeader(
            Id: 0,
            RawFlags: rawFlags,
            IsResponse: true,
            Opcode: 0,
            AuthoritativeAnswer: false,
            Truncated: false,
            RecursionDesired: false,
            RecursionAvailable: true,
            AuthenticData: dnssecStatus == DnssecStatus.Secure,
            CheckingDisabled: false,
            HeaderResponseCode: rcode,
            QuestionCount: 1,
            AnswerCount: (ushort)Math.Min(answers.Count, ushort.MaxValue),
            AuthorityCount: (ushort)Math.Min(authorities.Count, ushort.MaxValue),
            AdditionalCount: (ushort)Math.Min(addList.Count, ushort.MaxValue));

        var questions = new[]
        {
            new DnsQuestion(DnsNameUtil.NormalizeFqdn(initialSpec.DomainName), initialSpec.QType, initialSpec.QClass)
        };

        return new DnsMessage(
            header,
            rcode,
            EdnsInfo: null,
            questions,
            answers.ToList(),
            authorities.ToList(),
            addList.ToList(),
            dnssecStatus);
    }
}
