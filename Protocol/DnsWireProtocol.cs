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
/// Categorizes non-throwing DNS wire validation, encoding, and decoding outcomes returned by <see cref="DnsWireProtocol"/>.
/// </summary>
internal enum WireParseStatus
{
    /// <summary>Wire encoding or decoding completed strictly within RFC packet and label bounds.</summary>
    Success = 0,

    /// <summary>Message is shorter than the mandatory 12-byte RFC 1035 DNS header.</summary>
    TruncatedHeader,

    /// <summary>Unexpected DNS header orientation or flags (e.g., <c>QR=1</c> or <c>TC=1</c> on a client query, or <c>QR=0</c> on a response).</summary>
    InvalidHeaderFlags,

    /// <summary>Total declared section RR count exceeds safe parser amplification bounds.</summary>
    TooManyRecords,

    /// <summary>Standard query (<c>Opcode=0</c>) violates required <c>QDCOUNT=1</c> / empty Answer+Authority section constraints.</summary>
    InvalidSectionCount,

    /// <summary>Packet ended prematurely inside a question, RR header, RDATA field, or EDNS0 TLV option.</summary>
    TruncatedData,

    /// <summary>DNS domain name decompression encountered out-of-bounds offsets, forward pointers (in queries), unknown label types, or pointer cycles.</summary>
    CompressionError,

    /// <summary>Invalid EDNS0 <c>OPT</c> placement, duplicate <c>OPT</c>, non-root owner name, or malformed option length.</summary>
    InvalidOpt,

    /// <summary>Standard query packet contains unparsed trailing bytes after the Additional section.</summary>
    TrailingBytes,

    /// <summary>Upstream response 16-bit transaction ID does not match the outgoing query ID.</summary>
    TransactionIdMismatch,

    /// <summary>Upstream response Question tuple mismatches the issued query per RFC 5452 §9.1.</summary>
    QuestionMismatch,

    /// <summary>Malformed RDATA payload or RDLENGTH mismatch for a known RR type.</summary>
    CorruptRData,

    /// <summary>Domain name string could not be encoded within RFC 1035 label/length/escape constraints.</summary>
    InvalidDomainName
}

/// <summary>
/// Non-throwing wire parse or encode outcome wrapping either a valid <typeparamref name="T"/> result
/// or a structured <see cref="WireParseStatus"/> and diagnostic message.
/// </summary>
/// <typeparam name="T">Decoded or encoded wire artifact type.</typeparam>
/// <param name="Status">Structured parse/encode outcome code.</param>
/// <param name="Value">Produced value when <see cref="Status"/> is <see cref="WireParseStatus.Success"/>; otherwise <see langword="default"/>.</param>
/// <param name="ErrorMessage">Diagnostic failure detail when <see cref="Status"/> is not <see cref="WireParseStatus.Success"/>.</param>
internal readonly record struct WireParseResult<T>(
    WireParseStatus Status,
    T? Value,
    string? ErrorMessage)
{
    /// <summary>Gets <see langword="true"/> when encoding/decoding succeeded and <see cref="Value"/> is non-null.</summary>
    public bool IsSuccess => Status == WireParseStatus.Success && Value is not null;

    /// <summary>Constructs a successful <see cref="WireParseResult{T}"/>.</summary>
    /// <param name="value">Valid decoded or encoded result.</param>
    /// <returns>Successful <see cref="WireParseResult{T}"/>.</returns>
    public static WireParseResult<T> Ok(T value) => new(WireParseStatus.Success, value, null);

    /// <summary>Constructs a failed <see cref="WireParseResult{T}"/> without throwing exceptions.</summary>
    /// <param name="status">Structured failure reason.</param>
    /// <param name="errorMessage">Human-readable failure detail.</param>
    /// <returns>Failed <see cref="WireParseResult{T}"/>.</returns>
    public static WireParseResult<T> Fail(WireParseStatus status, string errorMessage) => new(status, default, errorMessage);
}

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
    /// <param name="recursionDesired"><c>RD</c> header bit (<see langword="false"/> for iterative/dummy queries; <see langword="true"/> for forwarding).</param>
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

    /// <summary>
    /// Attempts to decode RDATA bytes into both a presentation display string and an optional structured <see cref="DnsRDataDetails"/> model.
    /// </summary>
    private static bool TryParseRData(
        ReadOnlySpan<byte> packet,
        int offset,
        ushort rdLength,
        ushort rrType,
        ushort rrClass,
        out string display,
        out DnsRDataDetails? structured,
        out WireParseStatus errorStatus,
        out string? errorMessage)
    {
        ReadOnlySpan<byte> rdata = packet.Slice(offset, rdLength);
        int end = offset + rdLength;

        // Per RFC 3597 §5, class-specific types in non-IN classes must be treated as opaque hexadecimal.
        if (rrClass != 1 && rrType is 1 or 28 or 33 or 64 or 65)
        {
            display = rdata.Length == 0 ? "\\# 0" : $"\\# {rdata.Length} {Convert.ToHexString(rdata)}";
            structured = null;
            errorStatus = WireParseStatus.Success;
            errorMessage = null;
            return true;
        }

        // Parse known types into display strings and structured records while validating exact lengths.
        switch (rrType)
        {
            case 1:
                if (rdLength != 4)
                {
                    display = string.Empty;
                    structured = null;
                    errorStatus = WireParseStatus.CorruptRData;
                    errorMessage = $"Invalid A length {rdLength}.";
                    return false;
                }
                var ipv4 = new IPAddress(rdata);
                display = ipv4.ToString();
                structured = new AddressRecordData(ipv4);
                break;

            case 28:
                if (rdLength != 16)
                {
                    display = string.Empty;
                    structured = null;
                    errorStatus = WireParseStatus.CorruptRData;
                    errorMessage = $"Invalid AAAA length {rdLength}.";
                    return false;
                }
                var ipv6 = new IPAddress(rdata);
                display = ipv6.ToString();
                structured = new AddressRecordData(ipv6);
                break;

            case 2:
            case 3:
            case 4:
            case 5:
            case 7:
            case 8:
            case 9:
            case 12:
            case 39:
                {
                    int pos = offset;
                    if (!TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string target, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    if (pos != end)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = $"Invalid {DnsTypes.FormatRecordType(rrType)} RDATA.";
                        return false;
                    }
                    display = target;
                    structured = new DomainTargetRecordData(target);
                    break;
                }

            case 6:
                {
                    int pos = offset;
                    if (!TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string mname, out errorStatus, out errorMessage) ||
                        !TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string rname, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    if (pos + 20 != end)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid SOA RDATA.";
                        return false;
                    }
                    uint serial = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos, 4));
                    uint refresh = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos + 4, 4));
                    uint retry = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos + 8, 4));
                    uint expire = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos + 12, 4));
                    uint minimum = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos + 16, 4));
                    display = $"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}";
                    structured = new SoaRecordData(mname, rname, serial, refresh, retry, expire, minimum);
                    break;
                }

            case 14:
            case 17:
                {
                    int pos = offset;
                    if (!TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string first, out errorStatus, out errorMessage) ||
                        !TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string second, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    if (pos != end)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = $"Invalid {DnsTypes.FormatRecordType(rrType)} RDATA.";
                        return false;
                    }
                    display = $"{first} {second}";
                    structured = new TwoDomainRecordData(first, second);
                    break;
                }

            case 15:
            case 18:
            case 21:
            case 36:
                {
                    if (rdLength < 3)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = $"Invalid {DnsTypes.FormatRecordType(rrType)} RDATA.";
                        return false;
                    }
                    ushort pref = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    int pos = offset + 2;
                    if (!TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string host, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    if (pos != end)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = $"Invalid {DnsTypes.FormatRecordType(rrType)} RDATA.";
                        return false;
                    }
                    display = $"{pref} {host}";
                    structured = new PrefDomainRecordData(pref, host);
                    break;
                }

            case 16:
            case 99:
                {
                    var parts = new List<string>();
                    int pos = offset;
                    while (pos < end)
                    {
                        if (!TryReadCharacterString(packet, ref pos, end, out string text, out errorStatus, out errorMessage))
                        {
                            display = string.Empty;
                            structured = null;
                            return false;
                        }
                        parts.Add($"\"{text}\"");
                    }
                    display = parts.Count == 0 ? "\"\"" : string.Join(' ', parts);
                    structured = null;
                    break;
                }

            case 33:
                {
                    if (rdLength < 7)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid SRV RDATA.";
                        return false;
                    }
                    ushort priority = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    ushort weight = BinaryPrimitives.ReadUInt16BigEndian(rdata[2..4]);
                    ushort port = BinaryPrimitives.ReadUInt16BigEndian(rdata[4..6]);
                    int pos = offset + 6;
                    if (!TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string target, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    if (pos != end)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid SRV RDATA.";
                        return false;
                    }
                    display = $"{priority} {weight} {port} {target}";
                    structured = new SrvRecordData(priority, weight, port, target);
                    break;
                }

            case 35:
                {
                    if (rdLength < 8)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid NAPTR RDATA.";
                        return false;
                    }
                    ushort order = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    ushort pref = BinaryPrimitives.ReadUInt16BigEndian(rdata[2..4]);
                    int pos = offset + 4;
                    if (!TryReadRawCharString(packet, ref pos, end, out byte[] flags, out errorStatus, out errorMessage) ||
                        !TryReadRawCharString(packet, ref pos, end, out byte[] services, out errorStatus, out errorMessage) ||
                        !TryReadRawCharString(packet, ref pos, end, out byte[] regexp, out errorStatus, out errorMessage) ||
                        !TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string replacement, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    if (pos != end)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid NAPTR RDATA.";
                        return false;
                    }
                    display = $"{order} {pref} \"{Encoding.UTF8.GetString(flags)}\" \"{Encoding.UTF8.GetString(services)}\" \"{Encoding.UTF8.GetString(regexp)}\" {replacement}";
                    structured = new NaptrRecordData(order, pref, flags, services, regexp, replacement);
                    break;
                }

            case 46:
                {
                    if (rdLength < 19)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid RRSIG RDATA.";
                        return false;
                    }
                    byte[] header18 = rdata[0..18].ToArray();
                    ushort typeCovered = BinaryPrimitives.ReadUInt16BigEndian(header18.AsSpan(0, 2));
                    int pos = offset + 18;
                    if (!TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string signer, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    if (pos > end)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid RRSIG RDATA.";
                        return false;
                    }
                    byte[] sigBytes = packet[pos..end].ToArray();
                    display = $"{DnsTypes.FormatRecordType(typeCovered)} signer={signer} ({sigBytes.Length}B sig)";
                    structured = new RrsigRecordData(header18, signer, sigBytes);
                    break;
                }

            case 47:
                {
                    int pos = offset;
                    if (!TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string nextDomain, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    if (pos > end)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid NSEC RDATA: NextDomain exceeds RDLENGTH.";
                        return false;
                    }
                    byte[] bitmaps = packet[pos..end].ToArray();
                    if (!TryDecodeTypeBitMaps(bitmaps, out string types, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    display = string.IsNullOrEmpty(types) ? nextDomain : $"{nextDomain} {types}";
                    structured = new NsecRecordData(nextDomain, bitmaps);
                    break;
                }

            case 43:
            case 59:
            case 32769:
                {
                    if (rdLength < 5)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid DS/CDS/DLV RDATA.";
                        return false;
                    }
                    ushort keyTag = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    byte alg = rdata[2];
                    byte digestType = rdata[3];
                    byte[] digest = rdata[4..].ToArray();
                    display = $"{keyTag} {alg} {digestType} {Convert.ToHexString(digest)}";
                    structured = new DsRecordData(keyTag, alg, digestType, digest);
                    break;
                }

            case 48:
            case 60:
                {
                    if (rdLength < 5)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid DNSKEY RDATA.";
                        return false;
                    }
                    ushort keyFlags = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    byte protocol = rdata[2];
                    byte alg = rdata[3];
                    byte[] pubKey = rdata[4..].ToArray();
                    ushort keyTag = DnssecCryptoVerifier.ComputeKeyTag(rdata);
                    display = $"{keyFlags} {protocol} {alg} {Convert.ToBase64String(pubKey)}";
                    structured = new DnskeyRecordData(keyFlags, protocol, alg, pubKey, keyTag);
                    break;
                }

            case 50:
                {
                    if (rdLength < 6)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid NSEC3 RDATA.";
                        return false;
                    }
                    byte hashAlg = rdata[0];
                    byte nsec3Flags = rdata[1];
                    ushort iterations = BinaryPrimitives.ReadUInt16BigEndian(rdata[2..4]);
                    byte saltLen = rdata[4];
                    int pos = 5 + saltLen;
                    if (pos + 1 > rdLength)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid NSEC3 salt.";
                        return false;
                    }
                    byte[] salt = rdata.Slice(5, saltLen).ToArray();
                    byte hashLen = rdata[pos++];
                    if (pos + hashLen > rdLength)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid NSEC3 hash.";
                        return false;
                    }
                    byte[] nextHashBytes = rdata.Slice(pos, hashLen).ToArray();
                    string nextHash = ToBase32Hex(nextHashBytes);
                    pos += hashLen;
                    byte[] bitMaps = rdata[pos..].ToArray();
                    if (!TryDecodeTypeBitMaps(bitMaps, out string types, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    display = $"{hashAlg} {nsec3Flags} {iterations} {nextHash} {types}";
                    structured = new Nsec3RecordData(hashAlg, nsec3Flags, iterations, salt, nextHashBytes, bitMaps);
                    break;
                }

            case 64:
            case 65:
                {
                    if (rdLength < 3)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid SVCB/HTTPS RDATA.";
                        return false;
                    }
                    ushort prio = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    int pos = offset + 2;
                    if (!TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string target, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    if (pos > end)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid SVCB/HTTPS RDATA: TargetName exceeds RDLENGTH.";
                        return false;
                    }
                    byte[] svcParams = packet[pos..end].ToArray();
                    display = $"{prio} {target} ({svcParams.Length}B params)";
                    structured = new SvcbRecordData(prio, target, svcParams);
                    break;
                }

            case 257:
                {
                    if (rdLength < 2)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid CAA RDATA.";
                        return false;
                    }
                    byte tagLen = rdata[1];
                    if (2 + tagLen > rdLength)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid CAA tag.";
                        return false;
                    }
                    display = $"{rdata[0]} {Encoding.ASCII.GetString(rdata.Slice(2, tagLen))} \"{Encoding.UTF8.GetString(rdata[(2 + tagLen)..])}\"";
                    structured = null;
                    break;
                }

            default:
                display = rdata.Length == 0 ? "\\# 0" : $"\\# {rdata.Length} {Convert.ToHexString(rdata)}";
                structured = null;
                break;
        }

        errorStatus = WireParseStatus.Success;
        errorMessage = null;
        return true;
    }

    /// <summary>
    /// Attempts to decode RFC 4034/5155 NSEC/NSEC3 Type Bit Maps windows into space-delimited RR type mnemonics.
    /// </summary>
    private static bool TryDecodeTypeBitMaps(
        ReadOnlySpan<byte> span,
        out string typesText,
        out WireParseStatus errorStatus,
        out string? errorMessage)
    {
        var types = new List<string>();
        int pos = 0;
        int prevWindow = -1;

        while (pos < span.Length)
        {
            if (pos + 2 > span.Length)
            {
                typesText = string.Empty;
                errorStatus = WireParseStatus.CorruptRData;
                errorMessage = "Truncated TypeBitMaps.";
                return false;
            }
            byte window = span[pos];
            byte mapLen = span[pos + 1];
            pos += 2;
            if (mapLen is 0 or > 32 || window <= prevWindow || pos + mapLen > span.Length)
            {
                typesText = string.Empty;
                errorStatus = WireParseStatus.CorruptRData;
                errorMessage = "Invalid TypeBitMaps.";
                return false;
            }
            prevWindow = window;

            for (int i = 0; i < mapLen; i++)
            {
                byte b = span[pos + i];
                if (b == 0) continue;
                for (int bit = 0; bit < 8; bit++)
                {
                    if ((b & (0x80 >> bit)) != 0)
                    {
                        types.Add(DnsTypes.FormatRecordType((ushort)((window * 256) + (i * 8) + bit)));
                    }
                }
            }
            pos += mapLen;
        }

        typesText = string.Join(' ', types);
        errorStatus = WireParseStatus.Success;
        errorMessage = null;
        return true;
    }

    /// <summary>Attempts to read one length-prefixed DNS character-string decoded as UTF-8.</summary>
    private static bool TryReadCharacterString(
        ReadOnlySpan<byte> packet,
        ref int pos,
        int end,
        out string text,
        out WireParseStatus errorStatus,
        out string? errorMessage)
    {
        if (!TryReadRawCharString(packet, ref pos, end, out byte[] raw, out errorStatus, out errorMessage))
        {
            text = string.Empty;
            return false;
        }

        text = Encoding.UTF8.GetString(raw);
        return true;
    }

    /// <summary>Attempts to read one raw length-prefixed DNS character-string octet array within <paramref name="end"/> bounds.</summary>
    private static bool TryReadRawCharString(
        ReadOnlySpan<byte> packet,
        ref int pos,
        int end,
        out byte[] bytes,
        out WireParseStatus errorStatus,
        out string? errorMessage)
    {
        if (pos >= end)
        {
            bytes = Array.Empty<byte>();
            errorStatus = WireParseStatus.CorruptRData;
            errorMessage = "Expected character-string length.";
            return false;
        }
        byte len = packet[pos++];
        if (pos + len > end)
        {
            bytes = Array.Empty<byte>();
            errorStatus = WireParseStatus.CorruptRData;
            errorMessage = "Character-string exceeds RDATA.";
            return false;
        }
        bytes = packet.Slice(pos, len).ToArray();
        pos += len;
        errorStatus = WireParseStatus.Success;
        errorMessage = null;
        return true;
    }

    /// <summary>
    /// Escapes raw wire label bytes into unambiguous RFC 4343 presentation text, escaping spaces (<c>0x20</c>),
    /// control bytes, dots, and backslashes so <c>Trim()</c> cannot strip label whitespace.
    /// </summary>
    private static string EscapeDnsLabel(ReadOnlySpan<byte> labelBytes)
    {
        var sb = new StringBuilder(labelBytes.Length);
        foreach (byte b in labelBytes)
        {
            if (b is (byte)'.' or (byte)'\\') sb.Append('\\').Append((char)b);
            else if (b <= 0x20 || b >= 0x7F) sb.Append('\\').Append(b.ToString("D3", CultureInfo.InvariantCulture));
            else sb.Append((char)b);
        }
        return sb.ToString();
    }

    /// <summary>Formats printable ASCII bytes verbatim or falls back to prefixed uppercase hex for binary bytes.</summary>
    private static string FormatAsciiOrHex(ReadOnlySpan<byte> data)
    {
        foreach (byte b in data)
        {
            if (b < 0x20 || b >= 0x7F) return $"0x{Convert.ToHexString(data)}";
        }
        return Encoding.ASCII.GetString(data);
    }

    /// <summary>Encodes binary hash bytes using RFC 4648 §7 Base32Hex encoding without padding for NSEC3 display.</summary>
    private static string ToBase32Hex(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return string.Empty;
        var sb = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0, bitsLeft = 0;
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
        if (bitsLeft > 0) sb.Append(Base32HexAlphabet[(buffer << (5 - bitsLeft)) & 0x1F]);
        return sb.ToString();
    }

    private enum WriteRrOutcome
    {
        Written,
        Overflow,
        InvalidData
    }

    /// <summary>
    /// Stateful DNS wire serializer supporting RFC 1035 domain name compression and transactional
    /// checkpoint rollback for atomic RRSet packing.
    /// </summary>
    private sealed class DnsPacketWriter
    {
        private readonly MemoryStream _stream = new();
        private readonly Dictionary<string, ushort> _compressionOffsets = new(StringComparer.Ordinal);
        private readonly List<string> _compressionKeyOrder = new();

        /// <summary>Gets the current written packet byte count.</summary>
        public int Length => (int)_stream.Position;

        /// <summary>Snapshot of stream position and compression dictionary cardinality enabling atomic RRSet rollback.</summary>
        public readonly record struct WriterCheckpoint(long StreamPos, int CompressionKeyCount);

        /// <summary>Captures a rollback checkpoint at the current stream position.</summary>
        public WriterCheckpoint CreateCheckpoint() => new(_stream.Position, _compressionKeyOrder.Count);

        /// <summary>Rewinds stream position and removes any compression pointer offsets registered after <paramref name="checkpoint"/>.</summary>
        public void RollbackTo(WriterCheckpoint checkpoint)
        {
            _stream.Position = checkpoint.StreamPos;
            _stream.SetLength(checkpoint.StreamPos);
            while (_compressionKeyOrder.Count > checkpoint.CompressionKeyCount)
            {
                int lastIdx = _compressionKeyOrder.Count - 1;
                _compressionOffsets.Remove(_compressionKeyOrder[lastIdx]);
                _compressionKeyOrder.RemoveAt(lastIdx);
            }
        }

        /// <summary>Writes <paramref name="count"/> zero bytes (used to reserve the 12-byte DNS header).</summary>
        public void WriteZeros(int count)
        {
            for (int i = 0; i < count; i++) _stream.WriteByte(0);
        }

        /// <summary>Appends a single octet to the packet stream.</summary>
        public void WriteByte(byte b) => _stream.WriteByte(b);

        /// <summary>Writes an unsigned 16-bit integer in big-endian network byte order.</summary>
        public void WriteUInt16(ushort value)
        {
            Span<byte> buf = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(buf, value);
            _stream.Write(buf);
        }

        /// <summary>Writes an unsigned 32-bit integer in big-endian network byte order.</summary>
        public void WriteUInt32(uint value)
        {
            Span<byte> buf = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(buf, value);
            _stream.Write(buf);
        }

        /// <summary>Writes raw payload bytes verbatim to the packet stream.</summary>
        public void WriteBytes(ReadOnlySpan<byte> bytes) => _stream.Write(bytes);

        /// <summary>Attempts to write a domain name allowing RFC 1035 compression pointers.</summary>
        public bool TryWriteDomainNameCompressed(string domainName) =>
            TryWriteDomainNameInternal(domainName, allowCompression: true);

        /// <summary>Attempts to write a domain name without emitting compression pointers (per RFC 3597 / 4034 / 9460).</summary>
        public bool TryWriteDomainNameUncompressed(string domainName) =>
            TryWriteDomainNameInternal(domainName, allowCompression: false);

        /// <summary>
        /// Attempts to encode domain labels incrementally, emitting 2-byte compression pointers when suffixes match earlier offsets &lt; 16384.
        /// </summary>
        private bool TryWriteDomainNameInternal(string domainName, bool allowCompression)
        {
            if (!DnsNameUtil.TryParseWireLabels(domainName, out byte[][] labels, out _))
            {
                return false;
            }

            if (labels.Length == 0)
            {
                _stream.WriteByte(0x00);
                return true;
            }

            for (int i = 0; i < labels.Length; i++)
            {
                string suffixKey = DnsNameUtil.BuildCanonicalSuffixKey(labels, i);
                if (allowCompression && _compressionOffsets.TryGetValue(suffixKey, out ushort existingOffset))
                {
                    WriteUInt16((ushort)(0xC000 | existingOffset));
                    return true;
                }

                long pos = _stream.Position;
                if (allowCompression && pos is >= 12 and < 16384 && !_compressionOffsets.ContainsKey(suffixKey))
                {
                    _compressionOffsets[suffixKey] = (ushort)pos;
                    _compressionKeyOrder.Add(suffixKey);
                }

                byte[] labelBytes = labels[i];
                _stream.WriteByte((byte)labelBytes.Length);
                _stream.Write(labelBytes, 0, labelBytes.Length);
            }

            _stream.WriteByte(0x00);
            return true;
        }

        /// <summary>
        /// Attempts to append a resource record while keeping total packet length within <paramref name="maxLength"/>,
        /// rolling back cleanly if the record overflows or contains an unencodable domain name.
        /// </summary>
        public WriteRrOutcome TryWriteResourceRecord(DnsResourceRecord rr, int maxLength)
        {
            WriterCheckpoint checkpoint = CreateCheckpoint();

            if (!TryWriteDomainNameCompressed(rr.Name))
            {
                RollbackTo(checkpoint);
                return WriteRrOutcome.InvalidData;
            }
            WriteUInt16(rr.Type);
            WriteUInt16(rr.RawClass);
            WriteUInt32(rr.Ttl);

            long rdLenPos = _stream.Position;
            WriteUInt16(0);
            long rdataStart = _stream.Position;

            // Dispatch RDATA serialization using strict RFC 3597 / 4034 / 9460 compression eligibility rules.
            bool encodedOk = rr.ParsedData switch
            {
                DomainTargetRecordData d when rr.Type is 2 or 3 or 4 or 5 or 7 or 8 or 9 or 12 =>
                    TryWriteDomainNameCompressed(d.TargetDomain),

                DomainTargetRecordData d =>
                    TryWriteDomainNameUncompressed(d.TargetDomain),

                TwoDomainRecordData td when rr.Type == 14 =>
                    TryWriteDomainNameCompressed(td.First) && TryWriteDomainNameCompressed(td.Second),

                TwoDomainRecordData td =>
                    TryWriteDomainNameUncompressed(td.First) && TryWriteDomainNameUncompressed(td.Second),

                PrefDomainRecordData pd when rr.Type == 15 =>
                    WriteUInt16AndName(pd.Preference, pd.TargetDomain, compressed: true),

                PrefDomainRecordData pd =>
                    WriteUInt16AndName(pd.Preference, pd.TargetDomain, compressed: false),

                SoaRecordData soa =>
                    WriteSoa(soa),

                SrvRecordData srv =>
                    WriteSrv(srv),

                NaptrRecordData naptr =>
                    WriteNaptr(naptr),

                RrsigRecordData rrsig =>
                    WriteRrsig(rrsig),

                NsecRecordData nsec =>
                    WriteNsec(nsec),

                SvcbRecordData svcb =>
                    WriteSvcb(svcb),

                _ => WriteRawRData(rr.RawRData)
            };

            if (!encodedOk)
            {
                RollbackTo(checkpoint);
                return WriteRrOutcome.InvalidData;
            }

            // Roll back cleanly if total size or RDLENGTH bounds were exceeded.
            long endPos = _stream.Position;
            if (endPos > maxLength || (endPos - rdataStart) > ushort.MaxValue)
            {
                RollbackTo(checkpoint);
                return WriteRrOutcome.Overflow;
            }

            // Backfill actual RDLENGTH at rdLenPos and restore end cursor.
            ushort rdLen = (ushort)(endPos - rdataStart);
            _stream.Position = rdLenPos;
            WriteUInt16(rdLen);
            _stream.Position = endPos;
            return WriteRrOutcome.Written;
        }

        private bool WriteUInt16AndName(ushort value, string name, bool compressed)
        {
            WriteUInt16(value);
            return compressed ? TryWriteDomainNameCompressed(name) : TryWriteDomainNameUncompressed(name);
        }

        private bool WriteSoa(SoaRecordData soa)
        {
            if (!TryWriteDomainNameCompressed(soa.MName) || !TryWriteDomainNameCompressed(soa.RName))
            {
                return false;
            }
            WriteUInt32(soa.Serial);
            WriteUInt32(soa.Refresh);
            WriteUInt32(soa.Retry);
            WriteUInt32(soa.Expire);
            WriteUInt32(soa.Minimum);
            return true;
        }

        private bool WriteSrv(SrvRecordData srv)
        {
            WriteUInt16(srv.Priority);
            WriteUInt16(srv.Weight);
            WriteUInt16(srv.Port);
            return TryWriteDomainNameUncompressed(srv.Target);
        }

        private bool WriteNaptr(NaptrRecordData naptr)
        {
            if (naptr.Flags.Length > 255 || naptr.Services.Length > 255 || naptr.Regexp.Length > 255)
            {
                return false;
            }
            WriteUInt16(naptr.Order);
            WriteUInt16(naptr.Preference);
            WriteCharString(naptr.Flags);
            WriteCharString(naptr.Services);
            WriteCharString(naptr.Regexp);
            return TryWriteDomainNameUncompressed(naptr.Replacement);
        }

        private bool WriteRrsig(RrsigRecordData rrsig)
        {
            if (rrsig.Header18.Length != 18)
            {
                return false;
            }
            WriteBytes(rrsig.Header18);
            if (!TryWriteDomainNameUncompressed(rrsig.Signer))
            {
                return false;
            }
            WriteBytes(rrsig.Signature);
            return true;
        }

        private bool WriteNsec(NsecRecordData nsec)
        {
            if (!TryWriteDomainNameUncompressed(nsec.NextDomain))
            {
                return false;
            }
            WriteBytes(nsec.TypeBitMaps);
            return true;
        }

        private bool WriteSvcb(SvcbRecordData svcb)
        {
            WriteUInt16(svcb.Priority);
            if (!TryWriteDomainNameUncompressed(svcb.Target))
            {
                return false;
            }
            WriteBytes(svcb.SvcParams);
            return true;
        }

        private bool WriteRawRData(byte[] rawRData)
        {
            WriteBytes(rawRData);
            return true;
        }

        /// <summary>Writes a 1-byte length prefix followed by raw character-string bytes.</summary>
        private void WriteCharString(byte[] bytes)
        {
            _stream.WriteByte((byte)bytes.Length);
            _stream.Write(bytes, 0, bytes.Length);
        }

        /// <summary>Materializes the packet byte array and stamps the 12-byte big-endian DNS header.</summary>
        public byte[] ToPacketWithHeader(ushort id, ushort flags, ushort qd, ushort an, ushort ns, ushort ar)
        {
            byte[] packet = _stream.ToArray();
            Span<byte> span = packet.AsSpan();
            BinaryPrimitives.WriteUInt16BigEndian(span[0..2], id);
            BinaryPrimitives.WriteUInt16BigEndian(span[2..4], flags);
            BinaryPrimitives.WriteUInt16BigEndian(span[4..6], qd);
            BinaryPrimitives.WriteUInt16BigEndian(span[6..8], an);
            BinaryPrimitives.WriteUInt16BigEndian(span[8..10], ns);
            BinaryPrimitives.WriteUInt16BigEndian(span[10..12], ar);
            return packet;
        }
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
