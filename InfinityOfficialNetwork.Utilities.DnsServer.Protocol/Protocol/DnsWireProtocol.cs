#nullable enable

using System.Buffers.Binary;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Protocol;

/// <summary>
/// RFC-compliant binary DNS wire codec handling incoming client query validation, outgoing compressed
/// response serialization with atomic RFC 2181 §9 RRSet truncation, outgoing DNS-over-TCP/UDP query encoding,
/// and strict upstream response parsing (RFC 1035 / 2181 / 3597 / 4034 / 4035 / 5452 / 6891 / 7828 / 9460).
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Centralizes all wire-format framing/serialization and bounds-checked decoding without
/// external DNS libraries or unsafe memory operations.
/// </para>
/// <para>
/// <b>Contract:</b> All hot-path parsing and query encoding entry points return explicit non-throwing
/// <see cref="WireParseResult{T}"/> outcomes when rejecting malformed packets, compression loops, forward pointers,
/// misplaced <c>OPT</c> records, invalid domain names, or mismatched upstream question sections.
/// All methods are synchronous (no <c>ref</c> spans cross async boundaries) and thread-safe.
/// </para>
/// </remarks>
internal static partial class DnsWireProtocol
{
    private const int MaxRRsPerMessage = 2048;
    private const string Base32HexAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUV";

    /// <summary>
    /// Attempts to validate and decode a raw client DNS wire query packet into an <see cref="IncomingDnsQuery"/>
    /// without throwing exceptions on malformed inputs.
    /// </summary>
    /// <param name="packet">Raw DNS wire packet bytes (excluding the 2-byte TCP length prefix).</param>
    /// <param name="logger">Optional logger for trace-level packet parse diagnostics.</param>
    /// <returns>Non-throwing <see cref="WireParseResult{T}"/> containing header flags, first question, and optional EDNS0 state.</returns>
    public static WireParseResult<IncomingDnsQuery> TryParseIncomingQuery(ReadOnlySpan<byte> packet, ILogger? logger = null)
    {
        // Enforce minimum 12-byte RFC 1035 DNS header and verify request orientation (QR=0, TC=0).
        if (packet.Length < 12)
        {
            return WireParseResult<IncomingDnsQuery>.Fail(
                WireParseStatus.TruncatedHeader,
                "Incoming DNS query shorter than 12 bytes.");
        }

        ushort id = BinaryPrimitives.ReadUInt16BigEndian(packet[0..2]);
        ushort rawFlags = BinaryPrimitives.ReadUInt16BigEndian(packet[2..4]);
        bool isResponse = (rawFlags & 0x8000) != 0;
        if (isResponse)
        {
            return WireParseResult<IncomingDnsQuery>.Fail(
                WireParseStatus.InvalidHeaderFlags,
                "Incoming packet on server socket has QR=1.");
        }

        if ((rawFlags & 0x0200) != 0)
        {
            return WireParseResult<IncomingDnsQuery>.Fail(
                WireParseStatus.InvalidHeaderFlags,
                "Incoming DNS query has invalid TC=1 truncation flag set.");
        }

        byte opcode = (byte)((rawFlags >> 11) & 0x0F);
        bool rd = (rawFlags & 0x0100) != 0;
        bool ad = (rawFlags & 0x0020) != 0;
        bool cd = (rawFlags & 0x0010) != 0;

        ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(packet[4..6]);
        ushort anCount = BinaryPrimitives.ReadUInt16BigEndian(packet[6..8]);
        ushort nsCount = BinaryPrimitives.ReadUInt16BigEndian(packet[8..10]);
        ushort arCount = BinaryPrimitives.ReadUInt16BigEndian(packet[10..12]);

        // Protect parser against excessive RR count amplification bombs.
        if (qdCount + anCount + nsCount + arCount > MaxRRsPerMessage)
        {
            return WireParseResult<IncomingDnsQuery>.Fail(
                WireParseStatus.TooManyRecords,
                $"Incoming DNS query exceeds max RR count ({MaxRRsPerMessage}).");
        }

        // Standard queries (Opcode 0) must carry exactly 1 Question and empty Answer/Authority sections.
        if (opcode == 0)
        {
            if (qdCount != 1)
            {
                return WireParseResult<IncomingDnsQuery>.Fail(
                    WireParseStatus.InvalidSectionCount,
                    $"Standard query must have QDCOUNT=1 (got {qdCount}).");
            }
            if (anCount != 0 || nsCount != 0)
            {
                return WireParseResult<IncomingDnsQuery>.Fail(
                    WireParseStatus.InvalidSectionCount,
                    $"Standard query must have ANCOUNT=0 and NSCOUNT=0 (got AN={anCount}, NS={nsCount}).");
            }
        }

        // Parse Question section with strict backward-only compression pointer validation.
        int offset = 12;
        DnsQuestion? question = null;
        for (int i = 0; i < qdCount; i++)
        {
            if (!TryReadDnsName(packet, ref offset, strictNoForwardPointers: true, out string qname, out WireParseStatus nameStatus, out string? nameError))
            {
                return WireParseResult<IncomingDnsQuery>.Fail(nameStatus, nameError ?? "Invalid question QNAME.");
            }
            if (offset + 4 > packet.Length)
            {
                return WireParseResult<IncomingDnsQuery>.Fail(
                    WireParseStatus.TruncatedData,
                    "Truncated question section.");
            }
            ushort qtype = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
            ushort qclass = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
            offset += 4;
            question ??= new DnsQuestion(qname, qtype, qclass);
        }

        // Skip Answer/Authority sections cleanly while rejecting misplaced OPT records.
        EdnsInfo? clientEdns = null;
        if (!TrySkipRawResourceRecords(packet, ref offset, anCount, rejectOpt: opcode == 0, strictNoForwardPointers: true, out WireParseStatus skipStatus, out string? skipError))
        {
            return WireParseResult<IncomingDnsQuery>.Fail(skipStatus, skipError ?? "Invalid Answer RR in incoming query.");
        }
        if (!TrySkipRawResourceRecords(packet, ref offset, nsCount, rejectOpt: opcode == 0, strictNoForwardPointers: true, out skipStatus, out skipError))
        {
            return WireParseResult<IncomingDnsQuery>.Fail(skipStatus, skipError ?? "Invalid Authority RR in incoming query.");
        }

        // Parse Additional section looking for a single root-owned OPT pseudo-record per RFC 6891.
        for (int i = 0; i < arCount; i++)
        {
            if (!TryReadDnsName(packet, ref offset, strictNoForwardPointers: true, out string owner, out WireParseStatus nameStatus, out string? nameError))
            {
                return WireParseResult<IncomingDnsQuery>.Fail(nameStatus, nameError ?? "Invalid Additional RR owner.");
            }
            if (offset + 10 > packet.Length)
            {
                return WireParseResult<IncomingDnsQuery>.Fail(
                    WireParseStatus.TruncatedData,
                    "Truncated additional RR.");
            }
            ushort rrType = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
            ushort rrClass = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
            uint ttl = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(offset + 4, 4));
            ushort rdLen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 8, 2));
            offset += 10;

            if (offset + rdLen > packet.Length)
            {
                return WireParseResult<IncomingDnsQuery>.Fail(
                    WireParseStatus.TruncatedData,
                    "Truncated additional RDATA.");
            }
            if (rrType == 41)
            {
                if (clientEdns is not null)
                {
                    return WireParseResult<IncomingDnsQuery>.Fail(
                        WireParseStatus.InvalidOpt,
                        "Multiple OPT RRs in incoming DNS query violate RFC 6891 §6.1.1.");
                }
                if (owner != ".")
                {
                    return WireParseResult<IncomingDnsQuery>.Fail(
                        WireParseStatus.InvalidOpt,
                        $"OPT RR owner must be '.' (got '{owner}') per RFC 6891 §6.1.2.");
                }
                if (!TryParseOptRecord(packet.Slice(offset, rdLen), rrClass, ttl, strictClientChecks: true, logger, out clientEdns, out WireParseStatus optStatus, out string? optError))
                {
                    return WireParseResult<IncomingDnsQuery>.Fail(optStatus, optError ?? "Invalid EDNS0 OPT record.");
                }
            }
            offset += rdLen;
        }

        // Standard queries must not contain trailing unparsed garbage bytes.
        if (opcode == 0 && offset != packet.Length)
        {
            return WireParseResult<IncomingDnsQuery>.Fail(
                WireParseStatus.TrailingBytes,
                $"Incoming DNS query contains {packet.Length - offset} trailing unparsed bytes.");
        }

#if DEBUG
        if (logger?.IsEnabled(LogLevel.Trace) == true)
        {
            Log_ParsedIncomingQueryTrace(
                logger,
                $"0x{id:X4}",
                opcode,
                qdCount,
                anCount,
                nsCount,
                arCount,
                question?.Name ?? "none",
                question is not null ? DnsTypes.FormatRecordType(question.QType) : "none",
                clientEdns is not null ? $"v{clientEdns.Version}/UDP={clientEdns.UdpPayloadSize}/DO={clientEdns.DnssecOk}" : "none");
        }
#endif

        return WireParseResult<IncomingDnsQuery>.Ok(
            new IncomingDnsQuery(id, opcode, rd, cd, question, clientEdns, ad));
    }

    /// <summary>
    /// Attempts to validate and skip over non-question RRs in incoming query packets while optionally rejecting misplaced <c>OPT</c> RRs.
    /// </summary>
    private static bool TrySkipRawResourceRecords(
        ReadOnlySpan<byte> packet,
        ref int offset,
        ushort count,
        bool rejectOpt,
        bool strictNoForwardPointers,
        out WireParseStatus errorStatus,
        out string? errorMessage)
    {
        for (int i = 0; i < count; i++)
        {
            if (!TryReadDnsName(packet, ref offset, strictNoForwardPointers, out _, out errorStatus, out errorMessage))
            {
                return false;
            }
            if (offset + 10 > packet.Length)
            {
                errorStatus = WireParseStatus.TruncatedData;
                errorMessage = "Truncated RR header in incoming query.";
                return false;
            }
            ushort rrType = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
            if (rejectOpt && rrType == 41)
            {
                errorStatus = WireParseStatus.InvalidOpt;
                errorMessage = "OPT RR misplaced outside Additional section.";
                return false;
            }
            ushort rdLen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 8, 2));
            offset += 10;
            if (offset + rdLen > packet.Length)
            {
                errorStatus = WireParseStatus.TruncatedData;
                errorMessage = "Truncated RR RDATA in incoming query.";
                return false;
            }
            offset += rdLen;
        }

        errorStatus = WireParseStatus.Success;
        errorMessage = null;
        return true;
    }

    /// <summary>
    /// Builds a minimal 12-byte error response frame echoing the transaction ID, Opcode, RD, and CD flags for malformed requests.
    /// </summary>
    /// <param name="rawRequest">Raw request bytes (up to first 4 bytes are inspected).</param>
    /// <param name="rcode">4-bit response error code (e.g., <c>1</c>=FORMERR, <c>2</c>=SERVFAIL).</param>
    /// <returns>12-byte wire-ready DNS response packet.</returns>
    public static byte[] BuildSimpleErrorResponse(ReadOnlySpan<byte> rawRequest, byte rcode)
    {
        // Preserve raw TxId and safe query flags (Opcode, RD, CD) while setting QR=1 and RA=1.
        byte[] resp = new byte[12];
        if (rawRequest.Length >= 2)
        {
            resp[0] = rawRequest[0];
            resp[1] = rawRequest[1];
        }

        ushort reqFlags = rawRequest.Length >= 4 ? BinaryPrimitives.ReadUInt16BigEndian(rawRequest[2..4]) : (ushort)0;
        ushort respFlags = (ushort)(0x8080 | (reqFlags & 0x7910) | (rcode & 0x0F));
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(2, 2), respFlags);
        return resp;
    }

    /// <summary>
    /// Serializes a resolved <see cref="DnsMessage"/> into a compressed wire packet bounded by <paramref name="maxBytes"/>,
    /// enforcing atomic RFC 2181 §9 RRSet inclusion across Answer, Authority, and Additional sections and appending EDNS0 OPT when negotiated.
    /// </summary>
    /// <param name="request">Decoded client request providing TxId, Opcode, RD, CD, Question, and EDNS preferences.</param>
    /// <param name="resolved">Resolved or error <see cref="DnsMessage"/> payload.</param>
    /// <param name="maxBytes">Maximum outgoing message byte size (512..4096 for UDP; 65535 for TCP).</param>
    /// <param name="advertisedUdpPayloadSize">Server UDP payload size written into OPT CLASS field.</param>
    /// <param name="isTcp"><see langword="true"/> when replying over client TCP (enables RFC 7828 keepalive OPT reply).</param>
    /// <param name="tcpKeepaliveSeconds">Server TCP idle timeout in seconds converted to 100ms units for RFC 7828.</param>
    /// <param name="minimalResponses">When <see langword="true"/>, omits optional Authority NS records on positive recursive answers.</param>
    /// <param name="enableIPv6">When <see langword="false"/>, strips all <c>AAAA</c> (28) records from outgoing client packets.</param>
    /// <param name="dnssecEnabled">When <see langword="false"/>, forces <c>DO=0</c>, <c>AD=0</c>, and strips all DNSSEC records from client replies.</param>
    /// <param name="logger">Optional logger for Additional RRSet rollback diagnostics.</param>
    /// <returns>A <see cref="WireResponsePacket"/> containing encoded bytes and final header counts.</returns>
    public static WireResponsePacket BuildWireResponse(
        IncomingDnsQuery request,
        DnsMessage resolved,
        int maxBytes,
        int advertisedUdpPayloadSize,
        bool isTcp,
        int tcpKeepaliveSeconds,
        bool minimalResponses,
        bool enableIPv6 = true,
        bool dnssecEnabled = true,
        ILogger? logger = null)
    {
        // Reserve 12-byte DNS header and serialize the client Question first.
        var writer = new DnsPacketWriter();
        writer.WriteZeros(12);

        ushort qdCount = 0;
        ushort qType = 0;
        if (request.Question is { } q)
        {
            if (!writer.TryWriteDomainNameCompressed(q.Name))
            {
                writer.WriteByte(0x00);
            }
            writer.WriteUInt16(q.QType);
            writer.WriteUInt16(q.QClass);
            qdCount = 1;
            qType = q.QType;
        }

        // Compute EDNS0 OPT byte reservation so the OPT RR always fits inside maxBytes when requested.
        bool isBadVers = resolved.EffectiveResponseCode == 16;
        bool clientDnssecOk = dnssecEnabled && (request.Edns?.DnssecOk ?? false);
        bool includeClientOpt = request.Edns is not null;
        bool includeTcpKeepalive = includeClientOpt &&
                                   !isBadVers &&
                                   isTcp &&
                                   request.Edns!.KeepaliveRequested;

        int reservedOptBytes = includeClientOpt ? (includeTcpKeepalive ? 17 : 11) : 0;
        int rrBudget = Math.Max(writer.Length, maxBytes - reservedOptBytes);

        ushort anCount = 0;
        ushort nsCount = 0;
        ushort arCount = 0;
        bool truncated = false;

        if (!isBadVers)
        {
            // Emit Answer section grouped atomically by (Name, Type, Class) RRSet per RFC 2181 §9, preserving CNAME chain ordering.
            var answerSets = resolved.Answers
                .Where(r => ShouldIncludeRecordForClient(r, qType, clientDnssecOk, enableIPv6, dnssecEnabled))
                .GroupBy(r => (Name: DnsNameUtil.NormalizeFqdn(r.Name), r.Type, r.RawClass));

            foreach (var rrSet in answerSets)
            {
                DnsPacketWriter.WriterCheckpoint checkpoint = writer.CreateCheckpoint();
                ushort addedInSet = 0;
                WriteRrOutcome outcome = WriteRrOutcome.Written;

                foreach (DnsResourceRecord rr in rrSet)
                {
                    outcome = writer.TryWriteResourceRecord(rr, rrBudget);
                    if (outcome != WriteRrOutcome.Written)
                    {
                        break;
                    }
                    addedInSet++;
                }

                if (outcome != WriteRrOutcome.Written)
                {
                    writer.RollbackTo(checkpoint);
                    if (outcome == WriteRrOutcome.Overflow)
                    {
                        truncated = true;
                        if (logger is not null)
                        {
                            Log_TruncatedSectionBeforeRrSet(
                                logger,
                                "Answer",
                                rrSet.Key.Name,
                                DnsTypes.FormatRecordType(rrSet.Key.Type),
                                maxBytes);
                        }
                        break;
                    }
                    continue;
                }

                anCount += addedInSet;
            }

            // Omit optional Authority NS records on positive recursive answers when MinimalResponses is enabled.
            bool omitOptionalPositiveAuthority = minimalResponses &&
                                                 request.RecursionDesired &&
                                                 resolved.EffectiveResponseCode == 0 &&
                                                 anCount > 0;

            // Emit Authority section grouped atomically by (Name, Type, Class) RRSet per RFC 2181 §9.
            if (!truncated && !omitOptionalPositiveAuthority)
            {
                var authoritySets = resolved.Authorities
                    .Where(r => ShouldIncludeRecordForClient(r, qType, clientDnssecOk, enableIPv6, dnssecEnabled))
                    .GroupBy(r => (Name: DnsNameUtil.NormalizeFqdn(r.Name), r.Type, r.RawClass));

                foreach (var rrSet in authoritySets)
                {
                    DnsPacketWriter.WriterCheckpoint checkpoint = writer.CreateCheckpoint();
                    ushort addedInSet = 0;
                    WriteRrOutcome outcome = WriteRrOutcome.Written;

                    foreach (DnsResourceRecord rr in rrSet)
                    {
                        outcome = writer.TryWriteResourceRecord(rr, rrBudget);
                        if (outcome != WriteRrOutcome.Written)
                        {
                            break;
                        }
                        addedInSet++;
                    }

                    if (outcome != WriteRrOutcome.Written)
                    {
                        writer.RollbackTo(checkpoint);
                        if (outcome == WriteRrOutcome.Overflow)
                        {
                            truncated = true;
                            if (logger is not null)
                            {
                                Log_TruncatedSectionBeforeRrSet(
                                    logger,
                                    "Authority",
                                    rrSet.Key.Name,
                                    DnsTypes.FormatRecordType(rrSet.Key.Type),
                                    maxBytes);
                            }
                            break;
                        }
                        continue;
                    }

                    nsCount += addedInSet;
                }
            }

            // Emit Additional section RRSets best-effort without setting TC=1 when an optional Additional RRSet overflows.
            if (!truncated)
            {
                var additionalSets = resolved.Additionals
                    .Where(r => r.Type != 41 && ShouldIncludeRecordForClient(r, qType, clientDnssecOk, enableIPv6, dnssecEnabled))
                    .GroupBy(r => (Name: DnsNameUtil.NormalizeFqdn(r.Name), r.Type, r.RawClass));

                foreach (var rrSet in additionalSets)
                {
                    DnsPacketWriter.WriterCheckpoint checkpoint = writer.CreateCheckpoint();
                    ushort addedInSet = 0;
                    WriteRrOutcome outcome = WriteRrOutcome.Written;

                    foreach (DnsResourceRecord rr in rrSet)
                    {
                        outcome = writer.TryWriteResourceRecord(rr, rrBudget);
                        if (outcome != WriteRrOutcome.Written)
                        {
                            break;
                        }
                        addedInSet++;
                    }

                    if (outcome != WriteRrOutcome.Written)
                    {
                        writer.RollbackTo(checkpoint);
                        if (outcome == WriteRrOutcome.Overflow && logger is not null)
                        {
                            Log_OmittedAdditionalRrSet(
                                logger,
                                rrSet.Key.Name,
                                DnsTypes.FormatRecordType(rrSet.Key.Type),
                                maxBytes);
                        }
                    }
                    else
                    {
                        arCount += addedInSet;
                    }
                }
            }
        }

        // Append EDNS0 OPT pseudo-record carrying extended RCODE, DO bit, UDP buffer size, and optional TCP keepalive timeout.
        if (includeClientOpt && writer.Length + reservedOptBytes <= maxBytes)
        {
            byte extRcode = (byte)((resolved.EffectiveResponseCode >> 4) & 0xFF);
            bool echoDo = clientDnssecOk && !isBadVers;
            uint optTtl = ((uint)extRcode << 24) | (echoDo ? 0x00008000u : 0u);
            writer.WriteByte(0x00); // Root owner
            writer.WriteUInt16(41); // OPT
            writer.WriteUInt16((ushort)Math.Clamp(advertisedUdpPayloadSize, 512, 4096));
            writer.WriteUInt32(optTtl);

            if (includeTcpKeepalive)
            {
                writer.WriteUInt16(6);
                writer.WriteUInt16(11);
                writer.WriteUInt16(2);
                writer.WriteUInt16((ushort)Math.Clamp((long)tcpKeepaliveSeconds * 10L, 0L, ushort.MaxValue));
            }
            else
            {
                writer.WriteUInt16(0);
            }

            arCount++;
        }

        // Stamp final 12-byte wire header flags including RFC 6840 §5.7-5.8 validated AD bit (always 0 when DNSSEC is globally disabled).
        bool setAdBit = dnssecEnabled && resolved.IsAuthenticData && !isBadVers && (clientDnssecOk || request.AuthenticData);
        byte lowRcode = (!includeClientOpt && resolved.EffectiveResponseCode > 15)
            ? (byte)2
            : (byte)(resolved.EffectiveResponseCode & 0x0F);
        ushort flags = (ushort)(
            0x8000 |                                // QR=1
            ((request.Opcode & 0x0F) << 11) |       // Opcode
            (truncated ? 0x0200 : 0) |              // TC
            (request.RecursionDesired ? 0x0100 : 0) | // RD
            0x0080 |                                // RA=1
            (setAdBit ? 0x0020 : 0) |               // AD (validated locally from root trust anchors)
            (request.CheckingDisabled ? 0x0010 : 0) | // CD
            lowRcode);                              // RCODE

        byte[] bytes = writer.ToPacketWithHeader(request.Id, flags, qdCount, anCount, nsCount, arCount);
        return new WireResponsePacket(bytes, truncated, anCount, nsCount, arCount);
    }

    /// <summary>
    /// Filters outgoing client resource records for disabled IPv6 (<c>AAAA</c>), globally disabled DNSSEC,
    /// or unrequested DNSSEC RR types (<c>RRSIG</c>, <c>NSEC</c>, <c>NSEC3</c>) when <c>DO=0</c>.
    /// </summary>
    private static bool ShouldIncludeRecordForClient(
        DnsResourceRecord rr,
        ushort clientQType,
        bool clientDnssecOk,
        bool enableIPv6,
        bool dnssecEnabled)
    {
        if (!enableIPv6 && rr.Type == 28) return false;
        if (!dnssecEnabled && rr.Type is 43 or 46 or 47 or 48 or 50 or 51 or 59 or 60) return false;
        if (clientDnssecOk || clientQType == 255) return true;
        if (rr.Type is 46 or 47 or 50 && rr.Type != clientQType) return false;
        return true;
    }

    /// <summary>
    /// Attempts to build an uncompressed upstream DNS-over-TCP query payload (excluding the 2-byte TCP frame length prefix)
    /// optionally including an EDNS0 <c>OPT</c> record requesting RFC 7828 TCP keepalive, without throwing on invalid QNAMEs.
    /// </summary>
    /// <param name="transactionId">Unique in-flight 16-bit upstream transaction ID.</param>
    /// <param name="spec">Target DNS question (<c>QNAME</c>, <c>QTYPE</c>, <c>QCLASS</c>).</param>
    /// <param name="recursionDesired"><c>RD</c> header bit (<see langword="false"/> for iterative queries; <see langword="true"/> for forwarding).</param>
    /// <param name="includeEdns"><see langword="true"/> to append EDNS0 OPT with RFC 7828 empty keepalive option.</param>
    /// <param name="dnssecOk"><see langword="true"/> to set EDNS0 <c>DO=1</c>.</param>
    /// <param name="checkingDisabled"><see langword="true"/> to set the DNS header Checking Disabled (<c>CD=1</c>) flag.</param>
    /// <returns>Non-throwing <see cref="WireParseResult{T}"/> containing wire query bytes or an <see cref="WireParseStatus.InvalidDomainName"/> failure.</returns>
    public static WireParseResult<byte[]> TryBuildTcpDnsQuery(
        ushort transactionId,
        DnsQuerySpec spec,
        bool recursionDesired,
        bool includeEdns,
        bool dnssecOk,
        bool checkingDisabled = false)
    {
        WireParseResult<byte[]> qnameResult = TryEncodeDomainName(spec.DomainName);
        if (!qnameResult.IsSuccess)
        {
            return qnameResult;
        }

        byte[] qname = qnameResult.Value!;
        int optLength = includeEdns ? 15 : 0;
        byte[] packet = new byte[12 + qname.Length + 4 + optLength];
        Span<byte> span = packet.AsSpan();

        ushort flags = (ushort)((recursionDesired ? 0x0100 : 0) | (checkingDisabled ? 0x0010 : 0));
        BinaryPrimitives.WriteUInt16BigEndian(span[0..2], transactionId);
        BinaryPrimitives.WriteUInt16BigEndian(span[2..4], flags);
        BinaryPrimitives.WriteUInt16BigEndian(span[4..6], 1);
        BinaryPrimitives.WriteUInt16BigEndian(span[6..8], 0);
        BinaryPrimitives.WriteUInt16BigEndian(span[8..10], 0);
        BinaryPrimitives.WriteUInt16BigEndian(span[10..12], includeEdns ? (ushort)1 : (ushort)0);

        qname.CopyTo(span[12..]);
        int offset = 12 + qname.Length;
        BinaryPrimitives.WriteUInt16BigEndian(span.Slice(offset, 2), spec.QType);
        BinaryPrimitives.WriteUInt16BigEndian(span.Slice(offset + 2, 2), spec.QClass);
        offset += 4;

        // Append EDNS0 OPT (4096 UDP size, optional DO bit, and empty RFC 7828 edns-tcp-keepalive option 11).
        if (includeEdns)
        {
            span[offset++] = 0x00;
            BinaryPrimitives.WriteUInt16BigEndian(span.Slice(offset, 2), 41);
            BinaryPrimitives.WriteUInt16BigEndian(span.Slice(offset + 2, 2), 4096);
            BinaryPrimitives.WriteUInt32BigEndian(span.Slice(offset + 4, 4), dnssecOk ? 0x00008000u : 0u);
            BinaryPrimitives.WriteUInt16BigEndian(span.Slice(offset + 8, 2), 4);
            offset += 10;

            BinaryPrimitives.WriteUInt16BigEndian(span.Slice(offset, 2), 11); // RFC 7828
            BinaryPrimitives.WriteUInt16BigEndian(span.Slice(offset + 2, 2), 0);
        }

        return WireParseResult<byte[]>.Ok(packet);
    }

    /// <summary>
    /// Attempts to build an uncompressed upstream DNS-over-UDP query datagram without the RFC 7828 TCP keepalive option
    /// (per RFC 7828 §3.2, <c>edns-tcp-keepalive</c> is strictly forbidden over UDP), without throwing on invalid QNAMEs.
    /// </summary>
    /// <param name="transactionId">Unique 16-bit upstream transaction ID.</param>
    /// <param name="spec">Target DNS question (<c>QNAME</c>, <c>QTYPE</c>, <c>QCLASS</c>).</param>
    /// <param name="recursionDesired"><c>RD</c> header bit.</param>
    /// <param name="includeEdns"><see langword="true"/> to append 11-byte EDNS0 <c>OPT</c> record.</param>
    /// <param name="dnssecOk"><see langword="true"/> to set EDNS0 <c>DO=1</c>.</param>
    /// <param name="checkingDisabled"><see langword="true"/> to set the <c>CD=1</c> header flag.</param>
    /// <param name="udpPayloadSize">Advertised requester UDP payload size (default 1232 bytes).</param>
    /// <returns>Non-throwing <see cref="WireParseResult{T}"/> containing datagram bytes or an <see cref="WireParseStatus.InvalidDomainName"/> failure.</returns>
    public static WireParseResult<byte[]> TryBuildUdpDnsQuery(
        ushort transactionId,
        DnsQuerySpec spec,
        bool recursionDesired,
        bool includeEdns,
        bool dnssecOk,
        bool checkingDisabled = false,
        ushort udpPayloadSize = 1232)
    {
        WireParseResult<byte[]> qnameResult = TryEncodeDomainName(spec.DomainName);
        if (!qnameResult.IsSuccess)
        {
            return qnameResult;
        }

        byte[] qname = qnameResult.Value!;
        int optLength = includeEdns ? 11 : 0;
        byte[] packet = new byte[12 + qname.Length + 4 + optLength];
        Span<byte> span = packet.AsSpan();

        ushort flags = (ushort)((recursionDesired ? 0x0100 : 0) | (checkingDisabled ? 0x0010 : 0));
        BinaryPrimitives.WriteUInt16BigEndian(span[0..2], transactionId);
        BinaryPrimitives.WriteUInt16BigEndian(span[2..4], flags);
        BinaryPrimitives.WriteUInt16BigEndian(span[4..6], 1);
        BinaryPrimitives.WriteUInt16BigEndian(span[6..8], 0);
        BinaryPrimitives.WriteUInt16BigEndian(span[8..10], 0);
        BinaryPrimitives.WriteUInt16BigEndian(span[10..12], includeEdns ? (ushort)1 : (ushort)0);

        qname.CopyTo(span[12..]);
        int offset = 12 + qname.Length;
        BinaryPrimitives.WriteUInt16BigEndian(span.Slice(offset, 2), spec.QType);
        BinaryPrimitives.WriteUInt16BigEndian(span.Slice(offset + 2, 2), spec.QClass);
        offset += 4;

        if (includeEdns)
        {
            span[offset++] = 0x00;
            BinaryPrimitives.WriteUInt16BigEndian(span.Slice(offset, 2), 41);
            BinaryPrimitives.WriteUInt16BigEndian(span.Slice(offset + 2, 2), udpPayloadSize);
            BinaryPrimitives.WriteUInt32BigEndian(span.Slice(offset + 4, 4), dnssecOk ? 0x00008000u : 0u);
            BinaryPrimitives.WriteUInt16BigEndian(span.Slice(offset + 8, 2), 0);
        }

        return WireParseResult<byte[]>.Ok(packet);
    }

    /// <summary>
    /// Attempts to encode a domain name string into uncompressed RFC 1035 wire label format ending with <c>0x00</c> without throwing.
    /// </summary>
    /// <param name="domainName">Input domain name (or <c>"."</c> for root).</param>
    /// <returns>Non-throwing <see cref="WireParseResult{T}"/> wrapping wire-encoded label bytes or an invalid domain name status.</returns>
    public static WireParseResult<byte[]> TryEncodeDomainName(string domainName)
    {
        if (!DnsNameUtil.TryParseWireLabels(domainName, out byte[][] labels, out string? error))
        {
            return WireParseResult<byte[]>.Fail(
                WireParseStatus.InvalidDomainName,
                error ?? $"Invalid domain name '{domainName}'.");
        }

        if (labels.Length == 0)
        {
            return WireParseResult<byte[]>.Ok(new byte[] { 0x00 });
        }

        int totalLen = 1;
        foreach (byte[] l in labels)
        {
            totalLen += 1 + l.Length;
        }

        byte[] result = new byte[totalLen];
        int pos = 0;
        foreach (byte[] label in labels)
        {
            result[pos++] = (byte)label.Length;
            label.CopyTo(result, pos);
            pos += label.Length;
        }
        result[pos] = 0x00;
        return WireParseResult<byte[]>.Ok(result);
    }

#if DEBUG
    /// <summary>Logs trace-level details of a decoded incoming client DNS query packet.</summary>
    [LoggerMessage(
        Level = LogLevel.Trace,
        Message = "Parsed Incoming Query: TxId={TxId}, Opcode={Opcode}, QD={Qd}, AN={An}, NS={Ns}, AR={Ar}, QName={QName}, QType={QType}, Edns={Edns}")]
    private static partial void Log_ParsedIncomingQueryTrace(
        ILogger logger,
        string txId,
        byte opcode,
        ushort qd,
        ushort an,
        ushort ns,
        ushort ar,
        string qName,
        string qType,
        string edns);

    /// <summary>Logs trace-level details of each decoded resource record in an upstream DNS response.</summary>
    [LoggerMessage(
        Level = LogLevel.Trace,
        Message = "  [{Section}] {Name} TTL={Ttl} {Class} {Type} {RData}")]
    private static partial void Log_ParsedResourceRecordTrace(
        ILogger logger,
        string section,
        string name,
        uint ttl,
        string @class,
        string type,
        string rData);
#endif

    /// <summary>Logs atomic RFC 2181 §9 section truncation prior to exceeding response byte budget.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Truncated {Section} section atomically before RRSet ({Name}, {Type}) due to {MaxBytes}-byte limit per RFC 2181 §9.")]
    private static partial void Log_TruncatedSectionBeforeRrSet(
        ILogger logger,
        string section,
        string name,
        string type,
        int maxBytes);

    /// <summary>Logs omission of an optional Additional RRSet that would exceed response byte budget.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Omitted Additional RRSet ({Name}, {Type}) from response due to {MaxBytes}-byte limit per RFC 2181 §9.")]
    private static partial void Log_OmittedAdditionalRrSet(
        ILogger logger,
        string name,
        string type,
        int maxBytes);

    /// <summary>Logs clamping of an upstream resource record TTL whose sign bit (MSB) was set per RFC 2181 §8.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Upstream RR ({Name}, {Type}) had MSB set in TTL ({TtlHex}); clamping to 0 per RFC 2181 §8.")]
    private static partial void Log_UpstreamRrMsbTtlClamped(
        ILogger logger,
        string name,
        string type,
        string ttlHex);

    /// <summary>Logs a non-standard EDNS0 DNS COOKIE option length received from an upstream responder.</summary>
    [LoggerMessage(
        Level = LogLevel.Debug,
        Message = "Upstream returned non-standard COOKIE option length {Len}.")]
    private static partial void Log_UpstreamNonStandardCookieLength(ILogger logger, ushort len);
}
