#nullable enable

using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Text;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Protocol;

internal static partial class DnsWireProtocol
{
    /// <summary>
    /// Attempts to parse and validate an upstream DNS response payload against expected transaction ID and Question section
    /// without throwing exceptions on corrupt wire payloads or mismatches.
    /// </summary>
    /// <param name="packet">Raw DNS response wire bytes.</param>
    /// <param name="expectedTransactionId">Expected 16-bit upstream transaction ID sent in the query.</param>
    /// <param name="expectedSpec">Expected question specification sent upstream.</param>
    /// <param name="logger">Optional logger for trace-level per-RR logging and RFC 2181 TTL warnings.</param>
    /// <returns>Non-throwing <see cref="WireParseResult{T}"/> holding decoded <see cref="DnsMessage"/> or failure classification.</returns>
    public static WireParseResult<DnsMessage> TryParseDnsResponse(
        ReadOnlySpan<byte> packet,
        ushort expectedTransactionId,
        DnsQuerySpec expectedSpec,
        ILogger? logger = null)
    {
        // Validate minimum length, exact transaction ID match, and QR=1 response bit.
        if (packet.Length < 12)
        {
            return WireParseResult<DnsMessage>.Fail(
                WireParseStatus.TruncatedHeader,
                $"DNS response too short ({packet.Length} bytes).");
        }

        ushort id = BinaryPrimitives.ReadUInt16BigEndian(packet[0..2]);
        if (id != expectedTransactionId)
        {
            return WireParseResult<DnsMessage>.Fail(
                WireParseStatus.TransactionIdMismatch,
                $"Transaction ID mismatch (expected 0x{expectedTransactionId:X4}, got 0x{id:X4}).");
        }

        ushort rawFlags = BinaryPrimitives.ReadUInt16BigEndian(packet[2..4]);
        bool isResponse = (rawFlags & 0x8000) != 0;
        if (!isResponse)
        {
            return WireParseResult<DnsMessage>.Fail(
                WireParseStatus.InvalidHeaderFlags,
                "Received packet has QR=0 instead of QR=1.");
        }

        var header = new DnsHeader(
            Id: id,
            RawFlags: rawFlags,
            IsResponse: true,
            Opcode: (byte)((rawFlags >> 11) & 0x0F),
            AuthoritativeAnswer: (rawFlags & 0x0400) != 0,
            Truncated: (rawFlags & 0x0200) != 0,
            RecursionDesired: (rawFlags & 0x0100) != 0,
            RecursionAvailable: (rawFlags & 0x0080) != 0,
            AuthenticData: (rawFlags & 0x0020) != 0,
            CheckingDisabled: (rawFlags & 0x0010) != 0,
            HeaderResponseCode: (byte)(rawFlags & 0x000F),
            QuestionCount: BinaryPrimitives.ReadUInt16BigEndian(packet[4..6]),
            AnswerCount: BinaryPrimitives.ReadUInt16BigEndian(packet[6..8]),
            AuthorityCount: BinaryPrimitives.ReadUInt16BigEndian(packet[8..10]),
            AdditionalCount: BinaryPrimitives.ReadUInt16BigEndian(packet[10..12]));

        // Enforce safe RR count upper bounds before allocating lists.
        if (header.QuestionCount > 16 ||
            header.QuestionCount + header.AnswerCount + header.AuthorityCount + header.AdditionalCount > MaxRRsPerMessage)
        {
            return WireParseResult<DnsMessage>.Fail(
                WireParseStatus.TooManyRecords,
                "Upstream DNS response exceeds safe RR count limits.");
        }

        // Decode Question section.
        int offset = 12;
        var questions = new List<DnsQuestion>(header.QuestionCount);
        for (int i = 0; i < header.QuestionCount; i++)
        {
            if (!TryReadDnsName(packet, ref offset, strictNoForwardPointers: false, out string qname, out WireParseStatus qnameStatus, out string? qnameErr))
            {
                return WireParseResult<DnsMessage>.Fail(qnameStatus, qnameErr ?? "Invalid question QNAME.");
            }
            if (offset + 4 > packet.Length)
            {
                return WireParseResult<DnsMessage>.Fail(
                    WireParseStatus.TruncatedData,
                    "Truncated DNS question section.");
            }
            ushort qtype = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
            ushort qclass = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
            offset += 4;
            questions.Add(new DnsQuestion(qname, qtype, qclass));
        }

        // Decode Answer, Authority, and Additional sections including EDNS0 OPT validation.
        EdnsInfo? ednsInfo = null;
        if (!TryReadResourceRecords(packet, ref offset, header.AnswerCount, "Answer", ref ednsInfo, logger, out List<DnsResourceRecord> answers, out WireParseStatus secStatus, out string? secErr))
        {
            return WireParseResult<DnsMessage>.Fail(secStatus, secErr ?? "Invalid Answer section.");
        }
        if (!TryReadResourceRecords(packet, ref offset, header.AuthorityCount, "Authority", ref ednsInfo, logger, out List<DnsResourceRecord> authorities, out secStatus, out secErr))
        {
            return WireParseResult<DnsMessage>.Fail(secStatus, secErr ?? "Invalid Authority section.");
        }
        if (!TryReadResourceRecords(packet, ref offset, header.AdditionalCount, "Additional", ref ednsInfo, logger, out List<DnsResourceRecord> additionals, out secStatus, out secErr))
        {
            return WireParseResult<DnsMessage>.Fail(secStatus, secErr ?? "Invalid Additional section.");
        }

        uint effectiveRcode = ednsInfo is not null
            ? ((uint)ednsInfo.ExtendedRcode << 4) | header.HeaderResponseCode
            : header.HeaderResponseCode;

        // Enforce RFC 5452 §9.1 question consistency check against expected upstream query.
        if (questions.Count > 0)
        {
            DnsQuestion respQ = questions[0];
            if (!string.Equals(DnsNameUtil.NormalizeFqdn(respQ.Name), DnsNameUtil.NormalizeFqdn(expectedSpec.DomainName), StringComparison.Ordinal) ||
                respQ.QType != expectedSpec.QType ||
                respQ.QClass != expectedSpec.QClass)
            {
                return WireParseResult<DnsMessage>.Fail(
                    WireParseStatus.QuestionMismatch,
                    $"Upstream response question mismatch: expected ({expectedSpec.DomainName}, {expectedSpec.QType}, {expectedSpec.QClass}), " +
                    $"got ({respQ.Name}, {respQ.QType}, {respQ.QClass}).");
            }
        }
        else if (effectiveRcode == 0)
        {
            return WireParseResult<DnsMessage>.Fail(
                WireParseStatus.QuestionMismatch,
                "Upstream NOERROR response missing Question section.");
        }

        return WireParseResult<DnsMessage>.Ok(
            new DnsMessage(header, effectiveRcode, ednsInfo, questions, answers, authorities, additionals));
    }

    /// <summary>
    /// Attempts to parse <paramref name="count"/> DNS resource records from <paramref name="packet"/> starting at <paramref name="offset"/>,
    /// clamping MSB-set TTLs to 0 per RFC 2181 §8 and extracting the single EDNS0 OPT record from Additional.
    /// </summary>
    private static bool TryReadResourceRecords(
        ReadOnlySpan<byte> packet,
        ref int offset,
        ushort count,
        string sectionName,
        ref EdnsInfo? ednsInfo,
        ILogger? logger,
        out List<DnsResourceRecord> records,
        out WireParseStatus errorStatus,
        out string? errorMessage)
    {
        var list = new List<DnsResourceRecord>(count);
        for (int i = 0; i < count; i++)
        {
            if (!TryReadDnsName(packet, ref offset, strictNoForwardPointers: false, out string name, out errorStatus, out errorMessage))
            {
                records = list;
                return false;
            }
            if (offset + 10 > packet.Length)
            {
                records = list;
                errorStatus = WireParseStatus.TruncatedData;
                errorMessage = $"Truncated RR header in {sectionName}.";
                return false;
            }

            ushort rrType = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
            ushort rrClass = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
            uint ttl = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(offset + 4, 4));
            ushort rdLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 8, 2));
            offset += 10;

            if (offset + rdLength > packet.Length)
            {
                records = list;
                errorStatus = WireParseStatus.TruncatedData;
                errorMessage = $"RDATA ({rdLength} bytes) exceeds packet bounds in {sectionName}.";
                return false;
            }

            byte[] rawRData = packet.Slice(offset, rdLength).ToArray();
            string rdataDisplay;
            DnsRDataDetails? parsedData = null;

            // Validate OPT placement/uniqueness/owner or parse normal RR TTL & RDATA.
            if (rrType == 41)
            {
                if (sectionName != "Additional")
                {
                    records = list;
                    errorStatus = WireParseStatus.InvalidOpt;
                    errorMessage = $"Misplaced OPT RR in {sectionName} section.";
                    return false;
                }
                if (ednsInfo is not null)
                {
                    records = list;
                    errorStatus = WireParseStatus.InvalidOpt;
                    errorMessage = "Duplicate OPT RR in Additional section.";
                    return false;
                }
                if (name != ".")
                {
                    records = list;
                    errorStatus = WireParseStatus.InvalidOpt;
                    errorMessage = $"OPT RR owner must be '.' (got '{name}').";
                    return false;
                }
                if (!TryParseOptRecord(rawRData, rrClass, ttl, strictClientChecks: false, logger, out ednsInfo, out errorStatus, out errorMessage))
                {
                    records = list;
                    return false;
                }
                rdataDisplay = ednsInfo.OptionsSummary.Count > 0 ? string.Join("; ", ednsInfo.OptionsSummary) : "<EDNS0 OPT>";
            }
            else
            {
                if ((ttl & 0x80000000u) != 0)
                {
                    if (logger is not null)
                    {
                        Log_UpstreamRrMsbTtlClamped(logger, name, DnsTypes.FormatRecordType(rrType), $"0x{ttl:X8}");
                    }
                    ttl = 0;
                }

                if (!TryParseRData(packet, offset, rdLength, rrType, rrClass, out rdataDisplay, out parsedData, out errorStatus, out errorMessage))
                {
                    records = list;
                    return false;
                }
            }

#if DEBUG
            if (logger?.IsEnabled(LogLevel.Trace) == true)
            {
                Log_ParsedResourceRecordTrace(
                    logger,
                    sectionName,
                    name,
                    ttl,
                    DnsTypes.FormatClass(rrClass),
                    DnsTypes.FormatRecordType(rrType),
                    rdataDisplay);
            }
#endif

            offset += rdLength;
            list.Add(new DnsResourceRecord(name, rrType, rrClass, ttl, rdLength, rdataDisplay, rawRData, parsedData));
        }

        records = list;
        errorStatus = WireParseStatus.Success;
        errorMessage = null;
        return true;
    }

    /// <summary>
    /// Attempts to decode an RFC 6891 EDNS0 <c>OPT</c> pseudo-record's extended RCODE, version, <c>DO</c> flag,
    /// and TLV options (NSID, COOKIE, RFC 7828 keepalive, RFC 8914 EDE).
    /// </summary>
    private static bool TryParseOptRecord(
        ReadOnlySpan<byte> rdata,
        ushort udpPayloadSize,
        uint rawTtl,
        bool strictClientChecks,
        ILogger? logger,
        out EdnsInfo ednsInfo,
        out WireParseStatus errorStatus,
        out string? errorMessage)
    {
        byte extRcode = (byte)((rawTtl >> 24) & 0xFF);
        byte version = (byte)((rawTtl >> 16) & 0xFF);
        bool dnssecOk = (rawTtl & 0x8000) != 0;

        ushort? keepaliveCs = null;
        bool keepaliveRequested = false;
        var summary = new List<string>();
        int pos = 0;

        // Walk EDNS0 (OptionCode, OptionLength, OptionData) TLV records within RDATA bounds.
        while (pos < rdata.Length)
        {
            if (pos + 4 > rdata.Length)
            {
                ednsInfo = default!;
                errorStatus = WireParseStatus.InvalidOpt;
                errorMessage = "Truncated EDNS0 option header.";
                return false;
            }
            ushort optCode = BinaryPrimitives.ReadUInt16BigEndian(rdata.Slice(pos, 2));
            ushort optLen = BinaryPrimitives.ReadUInt16BigEndian(rdata.Slice(pos + 2, 2));
            pos += 4;
            if (pos + optLen > rdata.Length)
            {
                ednsInfo = default!;
                errorStatus = WireParseStatus.InvalidOpt;
                errorMessage = $"EDNS0 option {optCode} exceeds OPT RDATA.";
                return false;
            }

            ReadOnlySpan<byte> optData = rdata.Slice(pos, optLen);
            pos += optLen;

            switch (optCode)
            {
                case 3:
                    summary.Add($"NSID=\"{FormatAsciiOrHex(optData)}\"");
                    break;
                case 10:
                    if (optLen != 8 && optLen is < 16 or > 40)
                    {
                        if (strictClientChecks)
                        {
                            ednsInfo = default!;
                            errorStatus = WireParseStatus.InvalidOpt;
                            errorMessage = $"Invalid RFC 7873 DNS COOKIE option length {optLen}.";
                            return false;
                        }
                        if (logger is not null)
                        {
                            Log_UpstreamNonStandardCookieLength(logger, optLen);
                        }
                    }
                    summary.Add($"COOKIE={Convert.ToHexString(optData)}");
                    break;
                case 11:
                    if (optLen == 0)
                    {
                        keepaliveRequested = true;
                        summary.Add("TCP-KEEPALIVE(empty)");
                    }
                    else if (optLen == 2)
                    {
                        keepaliveCs = BinaryPrimitives.ReadUInt16BigEndian(optData);
                        summary.Add($"TCP-KEEPALIVE={keepaliveCs.Value * 0.1:0.0}s");
                    }
                    else
                    {
                        ednsInfo = default!;
                        errorStatus = WireParseStatus.InvalidOpt;
                        errorMessage = $"Invalid RFC 7828 keepalive option length {optLen}.";
                        return false;
                    }
                    break;
                case 15:
                    if (optLen < 2)
                    {
                        if (strictClientChecks)
                        {
                            ednsInfo = default!;
                            errorStatus = WireParseStatus.InvalidOpt;
                            errorMessage = $"Invalid RFC 8914 EDE option length {optLen}.";
                            return false;
                        }
                        summary.Add($"EDE=(0x{Convert.ToHexString(optData)})");
                    }
                    else
                    {
                        ushort infoCode = BinaryPrimitives.ReadUInt16BigEndian(optData[0..2]);
                        string extra = optLen > 2 ? Encoding.UTF8.GetString(optData[2..]) : string.Empty;
                        summary.Add(string.IsNullOrEmpty(extra) ? $"EDE({infoCode})" : $"EDE({infoCode}: \"{extra}\")");
                    }
                    break;
                default:
                    summary.Add($"OPT-{optCode}=(0x{Convert.ToHexString(optData)})");
                    break;
            }
        }

        ednsInfo = new EdnsInfo(extRcode, version, udpPayloadSize, dnssecOk, keepaliveCs, keepaliveRequested, summary);
        errorStatus = WireParseStatus.Success;
        errorMessage = null;
        return true;
    }

    /// <summary>
    /// Attempts to decompress a wire-format DNS domain name starting at <paramref name="offset"/> with cycle protection,
    /// 255-byte total wire-length enforcement, and optional forward-pointer prohibition.
    /// </summary>
    private static bool TryReadDnsName(
        ReadOnlySpan<byte> packet,
        ref int offset,
        bool strictNoForwardPointers,
        out string domainName,
        out WireParseStatus errorStatus,
        out string? errorMessage)
    {
        if (offset < 0 || offset >= packet.Length)
        {
            domainName = string.Empty;
            errorStatus = WireParseStatus.CompressionError;
            errorMessage = "DNS name offset out of bounds.";
            return false;
        }

        var labels = new List<string>();
        int currentOffset = offset;
        int endOffset = -1;
        int jumps = 0;
        int totalWireBytes = 0;
        var visitedPointers = new HashSet<int>();

        // Follow label lengths and compression pointers until hitting root zero octet (0x00).
        while (true)
        {
            if (currentOffset >= packet.Length)
            {
                domainName = string.Empty;
                errorStatus = WireParseStatus.TruncatedData;
                errorMessage = "Unexpected end of packet in DNS name.";
                return false;
            }
            byte len = packet[currentOffset];

            if (len == 0)
            {
                totalWireBytes += 1;
                if (totalWireBytes > 255)
                {
                    domainName = string.Empty;
                    errorStatus = WireParseStatus.CompressionError;
                    errorMessage = "Decompressed DNS name exceeds 255 bytes.";
                    return false;
                }
                if (endOffset == -1) endOffset = currentOffset + 1;
                break;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (currentOffset + 1 >= packet.Length)
                {
                    domainName = string.Empty;
                    errorStatus = WireParseStatus.TruncatedData;
                    errorMessage = "Truncated compression pointer.";
                    return false;
                }
                int ptr = ((len & 0x3F) << 8) | packet[currentOffset + 1];
                if (ptr < 12)
                {
                    domainName = string.Empty;
                    errorStatus = WireParseStatus.CompressionError;
                    errorMessage = "Compression pointer targets DNS header.";
                    return false;
                }
                if (ptr >= packet.Length)
                {
                    domainName = string.Empty;
                    errorStatus = WireParseStatus.CompressionError;
                    errorMessage = "Compression pointer out of bounds.";
                    return false;
                }
                if (strictNoForwardPointers && ptr >= currentOffset)
                {
                    domainName = string.Empty;
                    errorStatus = WireParseStatus.CompressionError;
                    errorMessage = "Forward compression pointer violates RFC 1035 §4.1.4.";
                    return false;
                }
                if (!visitedPointers.Add(currentOffset) || ++jumps > 64)
                {
                    domainName = string.Empty;
                    errorStatus = WireParseStatus.CompressionError;
                    errorMessage = "Compression pointer loop.";
                    return false;
                }
                if (endOffset == -1) endOffset = currentOffset + 2;
                currentOffset = ptr;
                continue;
            }

            if ((len & 0xC0) != 0)
            {
                domainName = string.Empty;
                errorStatus = WireParseStatus.CompressionError;
                errorMessage = $"Unsupported DNS label type 0x{len:X2}.";
                return false;
            }

            currentOffset++;
            if (currentOffset + len > packet.Length)
            {
                domainName = string.Empty;
                errorStatus = WireParseStatus.TruncatedData;
                errorMessage = "DNS label extends past packet.";
                return false;
            }
            totalWireBytes += 1 + len;
            if (totalWireBytes > 255)
            {
                domainName = string.Empty;
                errorStatus = WireParseStatus.CompressionError;
                errorMessage = "Decompressed DNS name exceeds 255 bytes.";
                return false;
            }

            labels.Add(EscapeDnsLabel(packet.Slice(currentOffset, len)));
            currentOffset += len;
        }

        offset = endOffset;
        domainName = labels.Count == 0 ? "." : string.Join('.', labels);
        errorStatus = WireParseStatus.Success;
        errorMessage = null;
        return true;
    }
}
