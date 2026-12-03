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
/// response serialization with atomic RFC 2181 §9 RRSet truncation, outgoing DNS-over-TCP query encoding,
/// and strict upstream response parsing (RFC 1035 / 2181 / 3597 / 4034 / 4035 / 5452 / 6891 / 7828 / 9460).
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Centralizes all wire-format framing/serialization and bounds-checked decoding without
/// external DNS libraries or unsafe memory operations.
/// </para>
/// <para>
/// <b>Contract:</b> Rejects malformed wire packets, compression loops, forward pointers in queries,
/// misplaced <c>OPT</c> records, and mismatched upstream question sections by throwing <see cref="InvalidDataException"/>.
/// All methods are synchronous (no <c>ref</c> spans cross async boundaries) and thread-safe.
/// </para>
/// </remarks>
internal static partial class DnsWireProtocol
{
    private const int MaxRRsPerMessage = 2048;
    private const string Base32HexAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUV";

    /// <summary>
    /// Validates and decodes a raw client DNS wire query packet into an <see cref="IncomingDnsQuery"/>.
    /// </summary>
    /// <param name="packet">Raw DNS wire packet bytes (excluding the 2-byte TCP length prefix).</param>
    /// <param name="logger">Optional logger for trace-level packet parse diagnostics.</param>
    /// <returns>Parsed <see cref="IncomingDnsQuery"/> containing header flags, first question, and optional EDNS0 state.</returns>
    /// <exception cref="InvalidDataException">Thrown on truncated headers, <c>QR=1</c>, <c>TC=1</c>, forward compression pointers, misplaced OPT, or trailing bytes.</exception>
    public static IncomingDnsQuery ParseIncomingQuery(ReadOnlySpan<byte> packet, ILogger? logger = null)
    {
        // Enforce minimum 12-byte RFC 1035 DNS header and verify request orientation (QR=0, TC=0).
        if (packet.Length < 12)
        {
            throw new InvalidDataException("Incoming DNS query shorter than 12 bytes.");
        }

        ushort id = BinaryPrimitives.ReadUInt16BigEndian(packet[0..2]);
        ushort rawFlags = BinaryPrimitives.ReadUInt16BigEndian(packet[2..4]);
        bool isResponse = (rawFlags & 0x8000) != 0;
        if (isResponse)
        {
            throw new InvalidDataException("Incoming packet on server socket has QR=1.");
        }

        if ((rawFlags & 0x0200) != 0)
        {
            throw new InvalidDataException("Incoming DNS query has invalid TC=1 truncation flag set.");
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
            throw new InvalidDataException($"Incoming DNS query exceeds max RR count ({MaxRRsPerMessage}).");
        }

        // Standard queries (Opcode 0) must carry exactly 1 Question and empty Answer/Authority sections.
        if (opcode == 0)
        {
            if (qdCount != 1)
            {
                throw new InvalidDataException($"Standard query must have QDCOUNT=1 (got {qdCount}).");
            }
            if (anCount != 0 || nsCount != 0)
            {
                throw new InvalidDataException($"Standard query must have ANCOUNT=0 and NSCOUNT=0 (got AN={anCount}, NS={nsCount}).");
            }
        }

        // Parse Question section with strict backward-only compression pointer validation.
        int offset = 12;
        DnsQuestion? question = null;
        for (int i = 0; i < qdCount; i++)
        {
            string qname = ReadDnsName(packet, ref offset, strictNoForwardPointers: true);
            if (offset + 4 > packet.Length)
            {
                throw new InvalidDataException("Truncated question section.");
            }
            ushort qtype = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
            ushort qclass = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
            offset += 4;
            question ??= new DnsQuestion(qname, qtype, qclass);
        }

        // Skip Answer/Authority sections cleanly while rejecting misplaced OPT records.
        EdnsInfo? clientEdns = null;
        SkipRawResourceRecords(packet, ref offset, anCount, rejectOpt: opcode == 0, strictNoForwardPointers: true);
        SkipRawResourceRecords(packet, ref offset, nsCount, rejectOpt: opcode == 0, strictNoForwardPointers: true);

        // Parse Additional section looking for a single root-owned OPT pseudo-record per RFC 6891.
        for (int i = 0; i < arCount; i++)
        {
            string owner = ReadDnsName(packet, ref offset, strictNoForwardPointers: true);
            if (offset + 10 > packet.Length) throw new InvalidDataException("Truncated additional RR.");
            ushort rrType = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
            ushort rrClass = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
            uint ttl = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(offset + 4, 4));
            ushort rdLen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 8, 2));
            offset += 10;

            if (offset + rdLen > packet.Length) throw new InvalidDataException("Truncated additional RDATA.");
            if (rrType == 41)
            {
                if (clientEdns is not null)
                {
                    throw new InvalidDataException("Multiple OPT RRs in incoming DNS query violate RFC 6891 §6.1.1.");
                }
                if (owner != ".")
                {
                    throw new InvalidDataException($"OPT RR owner must be '.' (got '{owner}') per RFC 6891 §6.1.2.");
                }
                clientEdns = ParseOptRecord(packet.Slice(offset, rdLen), rrClass, ttl, strictClientChecks: true, logger);
            }
            offset += rdLen;
        }

        // Standard queries must not contain trailing unparsed garbage bytes.
        if (opcode == 0 && offset != packet.Length)
        {
            throw new InvalidDataException($"Incoming DNS query contains {packet.Length - offset} trailing unparsed bytes.");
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

        return new IncomingDnsQuery(id, opcode, rd, cd, question, clientEdns, ad);
    }

    /// <summary>
    /// Validates and skips over non-question RRs in incoming query packets while optionally rejecting misplaced <c>OPT</c> RRs.
    /// </summary>
    /// <param name="packet">Raw DNS packet span.</param>
    /// <param name="offset">Current byte cursor advanced past the skipped records.</param>
    /// <param name="count">Number of resource records to scan and skip.</param>
    /// <param name="rejectOpt"><see langword="true"/> to reject OPT (41) encountered outside Additional section.</param>
    /// <param name="strictNoForwardPointers"><see langword="true"/> to forbid forward name compression pointers.</param>
    private static void SkipRawResourceRecords(
        ReadOnlySpan<byte> packet,
        ref int offset,
        ushort count,
        bool rejectOpt,
        bool strictNoForwardPointers)
    {
        for (int i = 0; i < count; i++)
        {
            _ = ReadDnsName(packet, ref offset, strictNoForwardPointers);
            if (offset + 10 > packet.Length) throw new InvalidDataException("Truncated RR header in incoming query.");
            ushort rrType = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
            if (rejectOpt && rrType == 41) throw new InvalidDataException("OPT RR misplaced outside Additional section.");
            ushort rdLen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 8, 2));
            offset += 10;
            if (offset + rdLen > packet.Length) throw new InvalidDataException("Truncated RR RDATA in incoming query.");
            offset += rdLen;
        }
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
            writer.WriteDomainNameCompressed(q.Name);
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
                bool setFit = true;

                foreach (DnsResourceRecord rr in rrSet)
                {
                    if (!writer.TryWriteResourceRecord(rr, rrBudget))
                    {
                        setFit = false;
                        break;
                    }
                    addedInSet++;
                }

                if (!setFit)
                {
                    writer.RollbackTo(checkpoint);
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
                    bool setFit = true;

                    foreach (DnsResourceRecord rr in rrSet)
                    {
                        if (!writer.TryWriteResourceRecord(rr, rrBudget))
                        {
                            setFit = false;
                            break;
                        }
                        addedInSet++;
                    }

                    if (!setFit)
                    {
                        writer.RollbackTo(checkpoint);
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
                    bool setFit = true;

                    foreach (DnsResourceRecord rr in rrSet)
                    {
                        if (!writer.TryWriteResourceRecord(rr, rrBudget))
                        {
                            setFit = false;
                            break;
                        }
                        addedInSet++;
                    }

                    if (!setFit)
                    {
                        writer.RollbackTo(checkpoint);
                        if (logger is not null)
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
                writer.WriteUInt16((ushort)Math.Min(ushort.MaxValue, tcpKeepaliveSeconds * 10));
            }
            else
            {
                writer.WriteUInt16(0);
            }

            arCount++;
        }

        // Stamp final 12-byte wire header flags including RFC 6840 §5.7-5.8 validated AD bit (always 0 when DNSSEC is globally disabled).
        bool setAdBit = dnssecEnabled && resolved.IsAuthenticData && !isBadVers && (clientDnssecOk || request.AuthenticData);
        byte lowRcode = (byte)(resolved.EffectiveResponseCode & 0x0F);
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
    /// <param name="rr">Candidate resource record.</param>
    /// <param name="clientQType">Client QTYPE code.</param>
    /// <param name="clientDnssecOk"><see langword="true"/> if client set <c>DO=1</c> and DNSSEC is enabled.</param>
    /// <param name="enableIPv6"><see langword="true"/> when IPv6 responses are enabled.</param>
    /// <param name="dnssecEnabled"><see langword="true"/> when server DNSSEC support is enabled.</param>
    /// <returns><see langword="true"/> if the record should be serialized to the client.</returns>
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
    /// Builds an uncompressed upstream DNS-over-TCP query payload (excluding the 2-byte TCP frame length prefix)
    /// optionally including an EDNS0 <c>OPT</c> record requesting RFC 7828 TCP keepalive.
    /// </summary>
    /// <param name="transactionId">Unique in-flight 16-bit upstream transaction ID.</param>
    /// <param name="spec">Target DNS question (<c>QNAME</c>, <c>QTYPE</c>, <c>QCLASS</c>).</param>
    /// <param name="recursionDesired"><c>RD</c> header bit (<see langword="false"/> for iterative/dummy queries; <see langword="true"/> for forwarding).</param>
    /// <param name="includeEdns"><see langword="true"/> to append EDNS0 OPT with RFC 7828 empty keepalive option.</param>
    /// <param name="dnssecOk"><see langword="true"/> to set EDNS0 <c>DO=1</c>.</param>
    /// <param name="checkingDisabled"><see langword="true"/> to set the DNS header Checking Disabled (<c>CD=1</c>) flag.</param>
    /// <returns>Complete DNS wire query message ready for 2-byte length-prefixed framing.</returns>
    public static byte[] BuildTcpDnsQuery(
        ushort transactionId,
        DnsQuerySpec spec,
        bool recursionDesired,
        bool includeEdns,
        bool dnssecOk,
        bool checkingDisabled = false)
    {
        // Encode QNAME uncompressed and pre-allocate exact buffer size for header + question + optional EDNS OPT.
        byte[] qname = EncodeDomainName(spec.DomainName);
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

        // Copy encoded QNAME followed by QTYPE and QCLASS.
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

        return packet;
    }

    /// <summary>
    /// Builds an uncompressed upstream DNS-over-UDP query datagram without the RFC 7828 TCP keepalive option
    /// (per RFC 7828 §3.2, <c>edns-tcp-keepalive</c> is strictly forbidden over UDP).
    /// </summary>
    /// <param name="transactionId">Unique 16-bit upstream transaction ID.</param>
    /// <param name="spec">Target DNS question (<c>QNAME</c>, <c>QTYPE</c>, <c>QCLASS</c>).</param>
    /// <param name="recursionDesired"><c>RD</c> header bit.</param>
    /// <param name="includeEdns"><see langword="true"/> to append 11-byte EDNS0 <c>OPT</c> record.</param>
    /// <param name="dnssecOk"><see langword="true"/> to set EDNS0 <c>DO=1</c>.</param>
    /// <param name="checkingDisabled"><see langword="true"/> to set the <c>CD=1</c> header flag.</param>
    /// <param name="udpPayloadSize">Advertised requester UDP payload size (default 1232 bytes).</param>
    /// <returns>Complete DNS wire query datagram ready for UDP socket transmission.</returns>
    public static byte[] BuildUdpDnsQuery(
        ushort transactionId,
        DnsQuerySpec spec,
        bool recursionDesired,
        bool includeEdns,
        bool dnssecOk,
        bool checkingDisabled = false,
        ushort udpPayloadSize = 1232)
    {
        byte[] qname = EncodeDomainName(spec.DomainName);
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

        return packet;
    }

    /// <summary>
    /// Encodes a domain name string into uncompressed RFC 1035 wire label format ending with <c>0x00</c>.
    /// </summary>
    /// <param name="domainName">Input domain name (or <c>"."</c> for root).</param>
    /// <returns>Uncompressed wire-encoded domain name bytes.</returns>
    public static byte[] EncodeDomainName(string domainName)
    {
        byte[][] labels = DnsNameUtil.ParseWireLabels(domainName);
        if (labels.Length == 0) return new byte[] { 0x00 };

        int totalLen = 1 + labels.Sum(l => 1 + l.Length);
        byte[] result = new byte[totalLen];
        int pos = 0;
        foreach (byte[] label in labels)
        {
            result[pos++] = (byte)label.Length;
            label.CopyTo(result, pos);
            pos += label.Length;
        }
        result[pos] = 0x00;
        return result;
    }

    /// <summary>
    /// Parses and validates an upstream DNS response payload against expected transaction ID and Question section.
    /// </summary>
    /// <param name="packet">Raw DNS response wire bytes.</param>
    /// <param name="expectedTransactionId">Expected 16-bit upstream transaction ID sent in the query.</param>
    /// <param name="expectedSpec">Expected question specification sent upstream.</param>
    /// <param name="logger">Optional logger for trace-level per-RR logging and RFC 2181 TTL warnings.</param>
    /// <returns>Decoded <see cref="DnsMessage"/> with parsed RDATA records and effective 12-bit RCODE.</returns>
    /// <exception cref="InvalidDataException">Thrown on header errors, TxId mismatch, Question mismatch, or corrupt RDATA.</exception>
    public static DnsMessage ParseDnsResponse(
        ReadOnlySpan<byte> packet,
        ushort expectedTransactionId,
        DnsQuerySpec expectedSpec,
        ILogger? logger = null)
    {
        // Validate minimum length, exact transaction ID match, and QR=1 response bit.
        if (packet.Length < 12) throw new InvalidDataException($"DNS response too short ({packet.Length} bytes).");

        ushort id = BinaryPrimitives.ReadUInt16BigEndian(packet[0..2]);
        if (id != expectedTransactionId)
        {
            throw new InvalidDataException($"Transaction ID mismatch (expected 0x{expectedTransactionId:X4}, got 0x{id:X4}).");
        }

        ushort rawFlags = BinaryPrimitives.ReadUInt16BigEndian(packet[2..4]);
        bool isResponse = (rawFlags & 0x8000) != 0;
        if (!isResponse) throw new InvalidDataException("Received packet has QR=0 instead of QR=1.");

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
            throw new InvalidDataException("Upstream DNS response exceeds safe RR count limits.");
        }

        // Decode Question section.
        int offset = 12;
        var questions = new List<DnsQuestion>(header.QuestionCount);
        for (int i = 0; i < header.QuestionCount; i++)
        {
            string qname = ReadDnsName(packet, ref offset, strictNoForwardPointers: false);
            if (offset + 4 > packet.Length) throw new InvalidDataException("Truncated DNS question section.");
            ushort qtype = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
            ushort qclass = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
            offset += 4;
            questions.Add(new DnsQuestion(qname, qtype, qclass));
        }

        // Decode Answer, Authority, and Additional sections including EDNS0 OPT validation.
        EdnsInfo? ednsInfo = null;
        List<DnsResourceRecord> answers = ReadResourceRecords(packet, ref offset, header.AnswerCount, "Answer", ref ednsInfo, logger);
        List<DnsResourceRecord> authorities = ReadResourceRecords(packet, ref offset, header.AuthorityCount, "Authority", ref ednsInfo, logger);
        List<DnsResourceRecord> additionals = ReadResourceRecords(packet, ref offset, header.AdditionalCount, "Additional", ref ednsInfo, logger);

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
                throw new InvalidDataException(
                    $"Upstream response question mismatch: expected ({expectedSpec.DomainName}, {expectedSpec.QType}, {expectedSpec.QClass}), " +
                    $"got ({respQ.Name}, {respQ.QType}, {respQ.QClass}).");
            }
        }
        else if (effectiveRcode == 0)
        {
            throw new InvalidDataException("Upstream NOERROR response missing Question section.");
        }

        return new DnsMessage(header, effectiveRcode, ednsInfo, questions, answers, authorities, additionals);
    }

    /// <summary>
    /// Parses <paramref name="count"/> DNS resource records from <paramref name="packet"/> starting at <paramref name="offset"/>,
    /// clamping MSB-set TTLs to 0 per RFC 2181 §8 and extracting the single EDNS0 OPT record from Additional.
    /// </summary>
    /// <param name="packet">Full DNS response buffer (for pointer decompression).</param>
    /// <param name="offset">Current cursor position updated after reading all records in this section.</param>
    /// <param name="count">Expected RR count for this section.</param>
    /// <param name="sectionName">Section name (<c>Answer</c>, <c>Authority</c>, or <c>Additional</c>) for error reporting and OPT validation.</param>
    /// <param name="ednsInfo">Receives parsed EDNS0 OPT metadata if present in Additional.</param>
    /// <param name="logger">Optional logger for trace/debug diagnostics.</param>
    /// <returns>List of decoded <see cref="DnsResourceRecord"/> objects.</returns>
    private static List<DnsResourceRecord> ReadResourceRecords(
        ReadOnlySpan<byte> packet,
        ref int offset,
        ushort count,
        string sectionName,
        ref EdnsInfo? ednsInfo,
        ILogger? logger)
    {
        var list = new List<DnsResourceRecord>(count);
        for (int i = 0; i < count; i++)
        {
            string name = ReadDnsName(packet, ref offset, strictNoForwardPointers: false);
            if (offset + 10 > packet.Length) throw new InvalidDataException($"Truncated RR header in {sectionName}.");

            ushort rrType = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
            ushort rrClass = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
            uint ttl = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(offset + 4, 4));
            ushort rdLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 8, 2));
            offset += 10;

            if (offset + rdLength > packet.Length)
            {
                throw new InvalidDataException($"RDATA ({rdLength} bytes) exceeds packet bounds in {sectionName}.");
            }

            byte[] rawRData = packet.Slice(offset, rdLength).ToArray();
            string rdataDisplay;
            DnsRDataDetails? parsedData = null;

            // Validate OPT placement/uniqueness/owner or parse normal RR TTL & RDATA.
            if (rrType == 41)
            {
                if (sectionName != "Additional")
                {
                    throw new InvalidDataException($"Misplaced OPT RR in {sectionName} section.");
                }
                if (ednsInfo is not null)
                {
                    throw new InvalidDataException("Duplicate OPT RR in Additional section.");
                }
                if (name != ".")
                {
                    throw new InvalidDataException($"OPT RR owner must be '.' (got '{name}').");
                }
                ednsInfo = ParseOptRecord(rawRData, rrClass, ttl, strictClientChecks: false, logger);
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

                (rdataDisplay, parsedData) = ParseRData(packet, offset, rdLength, rrType, rrClass);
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

        return list;
    }

    /// <summary>
    /// Decodes an RFC 6891 EDNS0 <c>OPT</c> pseudo-record's extended RCODE, version, <c>DO</c> flag,
    /// and TLV options (NSID, COOKIE, RFC 7828 keepalive, RFC 8914 EDE).
    /// </summary>
    /// <param name="rdata">Raw OPT RDATA option stream.</param>
    /// <param name="udpPayloadSize">UDP payload size value carried in the OPT CLASS field.</param>
    /// <param name="rawTtl">32-bit packed OPT TTL holding extended RCODE, version, and flags.</param>
    /// <param name="strictClientChecks"><see langword="true"/> when validating client queries (enforces strict COOKIE/EDE option lengths).</param>
    /// <param name="logger">Optional logger for non-standard upstream option length warnings.</param>
    /// <returns>Decoded <see cref="EdnsInfo"/> record.</returns>
    private static EdnsInfo ParseOptRecord(
        ReadOnlySpan<byte> rdata,
        ushort udpPayloadSize,
        uint rawTtl,
        bool strictClientChecks,
        ILogger? logger)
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
            if (pos + 4 > rdata.Length) throw new InvalidDataException("Truncated EDNS0 option header.");
            ushort optCode = BinaryPrimitives.ReadUInt16BigEndian(rdata.Slice(pos, 2));
            ushort optLen = BinaryPrimitives.ReadUInt16BigEndian(rdata.Slice(pos + 2, 2));
            pos += 4;
            if (pos + optLen > rdata.Length) throw new InvalidDataException($"EDNS0 option {optCode} exceeds OPT RDATA.");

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
                            throw new InvalidDataException($"Invalid RFC 7873 DNS COOKIE option length {optLen}.");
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
                        throw new InvalidDataException($"Invalid RFC 7828 keepalive option length {optLen}.");
                    }
                    break;
                case 15:
                    if (optLen < 2)
                    {
                        if (strictClientChecks)
                        {
                            throw new InvalidDataException($"Invalid RFC 8914 EDE option length {optLen}.");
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

        return new EdnsInfo(extRcode, version, udpPayloadSize, dnssecOk, keepaliveCs, keepaliveRequested, summary);
    }

    /// <summary>
    /// Decompresses a wire-format DNS domain name starting at <paramref name="offset"/> with cycle protection,
    /// 255-byte total wire-length enforcement, and optional forward-pointer prohibition.
    /// </summary>
    /// <param name="packet">Complete DNS message buffer.</param>
    /// <param name="offset">Input start offset; updated upon return to the byte immediately after the un-jumped label sequence.</param>
    /// <param name="strictNoForwardPointers"><see langword="true"/> to forbid compression pointers targeting <c>&gt;= currentOffset</c>.</param>
    /// <returns>Escaped presentation domain string (or <c>"."</c> for root).</returns>
    private static string ReadDnsName(ReadOnlySpan<byte> packet, ref int offset, bool strictNoForwardPointers)
    {
        if (offset < 0 || offset >= packet.Length) throw new InvalidDataException("DNS name offset out of bounds.");

        var labels = new List<string>();
        int currentOffset = offset;
        int endOffset = -1;
        int jumps = 0;
        int totalWireBytes = 0;
        var visitedPointers = new HashSet<int>();

        // Follow label lengths and compression pointers until hitting root zero octet (0x00).
        while (true)
        {
            if (currentOffset >= packet.Length) throw new InvalidDataException("Unexpected end of packet in DNS name.");
            byte len = packet[currentOffset];

            if (len == 0)
            {
                totalWireBytes += 1;
                if (totalWireBytes > 255) throw new InvalidDataException("Decompressed DNS name exceeds 255 bytes.");
                if (endOffset == -1) endOffset = currentOffset + 1;
                break;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (currentOffset + 1 >= packet.Length) throw new InvalidDataException("Truncated compression pointer.");
                int ptr = ((len & 0x3F) << 8) | packet[currentOffset + 1];
                if (ptr < 12) throw new InvalidDataException("Compression pointer targets DNS header.");
                if (ptr >= packet.Length) throw new InvalidDataException("Compression pointer out of bounds.");
                if (strictNoForwardPointers && ptr >= currentOffset)
                {
                    throw new InvalidDataException("Forward compression pointer violates RFC 1035 §4.1.4.");
                }
                if (!visitedPointers.Add(currentOffset) || ++jumps > 64)
                {
                    throw new InvalidDataException("Compression pointer loop.");
                }
                if (endOffset == -1) endOffset = currentOffset + 2;
                currentOffset = ptr;
                continue;
            }

            if ((len & 0xC0) != 0) throw new InvalidDataException($"Unsupported DNS label type 0x{len:X2}.");

            currentOffset++;
            if (currentOffset + len > packet.Length) throw new InvalidDataException("DNS label extends past packet.");
            totalWireBytes += 1 + len;
            if (totalWireBytes > 255) throw new InvalidDataException("Decompressed DNS name exceeds 255 bytes.");

            labels.Add(EscapeDnsLabel(packet.Slice(currentOffset, len)));
            currentOffset += len;
        }

        offset = endOffset;
        return labels.Count == 0 ? "." : string.Join('.', labels);
    }

    /// <summary>
    /// Decodes RDATA bytes into both a presentation display string and an optional structured <see cref="DnsRDataDetails"/> model.
    /// </summary>
    /// <param name="packet">Full DNS message span (needed to resolve compressed domain pointers inside RDATA).</param>
    /// <param name="offset">Start offset of RDATA within <paramref name="packet"/>.</param>
    /// <param name="rdLength">Exact byte length of this RR's RDATA.</param>
    /// <param name="rrType">16-bit RR type code.</param>
    /// <param name="rrClass">16-bit RR class code.</param>
    /// <returns>Tuple of presentation text and optional structured <see cref="DnsRDataDetails"/>.</returns>
    private static (string Display, DnsRDataDetails? Structured) ParseRData(
        ReadOnlySpan<byte> packet,
        int offset,
        ushort rdLength,
        ushort rrType,
        ushort rrClass)
    {
        ReadOnlySpan<byte> rdata = packet.Slice(offset, rdLength);
        int end = offset + rdLength;

        // Per RFC 3597 §5, class-specific types in non-IN classes must be treated as opaque hexadecimal.
        if (rrClass != 1 && rrType is 1 or 28 or 33 or 64 or 65)
        {
            return (rdata.Length == 0 ? "\\# 0" : $"\\# {rdata.Length} {Convert.ToHexString(rdata)}", null);
        }

        // Parse known types into display strings and structured records while validating exact lengths.
        switch (rrType)
        {
            case 1:
                if (rdLength != 4) throw new InvalidDataException($"Invalid A length {rdLength}.");
                var ipv4 = new IPAddress(rdata);
                return (ipv4.ToString(), new AddressRecordData(ipv4));

            case 28:
                if (rdLength != 16) throw new InvalidDataException($"Invalid AAAA length {rdLength}.");
                var ipv6 = new IPAddress(rdata);
                return (ipv6.ToString(), new AddressRecordData(ipv6));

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
                    string target = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    if (pos != end) throw new InvalidDataException($"Invalid {DnsTypes.FormatRecordType(rrType)} RDATA.");
                    return (target, new DomainTargetRecordData(target));
                }

            case 6:
                {
                    int pos = offset;
                    string mname = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    string rname = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    if (pos + 20 != end) throw new InvalidDataException("Invalid SOA RDATA.");
                    uint serial = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos, 4));
                    uint refresh = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos + 4, 4));
                    uint retry = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos + 8, 4));
                    uint expire = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos + 12, 4));
                    uint minimum = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos + 16, 4));
                    return ($"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}",
                        new SoaRecordData(mname, rname, serial, refresh, retry, expire, minimum));
                }

            case 14:
            case 17:
                {
                    int pos = offset;
                    string first = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    string second = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    if (pos != end) throw new InvalidDataException($"Invalid {DnsTypes.FormatRecordType(rrType)} RDATA.");
                    return ($"{first} {second}", new TwoDomainRecordData(first, second));
                }

            case 15:
            case 18:
            case 21:
            case 36:
                {
                    if (rdLength < 3) throw new InvalidDataException($"Invalid {DnsTypes.FormatRecordType(rrType)} RDATA.");
                    ushort pref = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    int pos = offset + 2;
                    string host = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    if (pos != end) throw new InvalidDataException($"Invalid {DnsTypes.FormatRecordType(rrType)} RDATA.");
                    return ($"{pref} {host}", new PrefDomainRecordData(pref, host));
                }

            case 16:
            case 99:
                {
                    var parts = new List<string>();
                    int pos = offset;
                    while (pos < end) parts.Add($"\"{ReadCharacterString(packet, ref pos, end)}\"");
                    return (parts.Count == 0 ? "\"\"" : string.Join(' ', parts), null);
                }

            case 33:
                {
                    if (rdLength < 7) throw new InvalidDataException("Invalid SRV RDATA.");
                    ushort priority = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    ushort weight = BinaryPrimitives.ReadUInt16BigEndian(rdata[2..4]);
                    ushort port = BinaryPrimitives.ReadUInt16BigEndian(rdata[4..6]);
                    int pos = offset + 6;
                    string target = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    if (pos != end) throw new InvalidDataException("Invalid SRV RDATA.");
                    return ($"{priority} {weight} {port} {target}", new SrvRecordData(priority, weight, port, target));
                }

            case 35:
                {
                    if (rdLength < 8) throw new InvalidDataException("Invalid NAPTR RDATA.");
                    ushort order = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    ushort pref = BinaryPrimitives.ReadUInt16BigEndian(rdata[2..4]);
                    int pos = offset + 4;
                    byte[] flags = ReadRawCharString(packet, ref pos, end);
                    byte[] services = ReadRawCharString(packet, ref pos, end);
                    byte[] regexp = ReadRawCharString(packet, ref pos, end);
                    string replacement = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    if (pos != end) throw new InvalidDataException("Invalid NAPTR RDATA.");
                    return ($"{order} {pref} \"{Encoding.UTF8.GetString(flags)}\" \"{Encoding.UTF8.GetString(services)}\" \"{Encoding.UTF8.GetString(regexp)}\" {replacement}",
                        new NaptrRecordData(order, pref, flags, services, regexp, replacement));
                }

            case 46:
                {
                    if (rdLength < 19) throw new InvalidDataException("Invalid RRSIG RDATA.");
                    byte[] header18 = rdata[0..18].ToArray();
                    ushort typeCovered = BinaryPrimitives.ReadUInt16BigEndian(header18.AsSpan(0, 2));
                    int pos = offset + 18;
                    string signer = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    if (pos > end) throw new InvalidDataException("Invalid RRSIG RDATA.");
                    byte[] sigBytes = packet[pos..end].ToArray();
                    return ($"{DnsTypes.FormatRecordType(typeCovered)} signer={signer} ({sigBytes.Length}B sig)",
                        new RrsigRecordData(header18, signer, sigBytes));
                }

            case 47:
                {
                    int pos = offset;
                    string nextDomain = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    if (pos > end) throw new InvalidDataException("Invalid NSEC RDATA: NextDomain exceeds RDLENGTH.");
                    byte[] bitmaps = packet[pos..end].ToArray();
                    string types = DecodeTypeBitMaps(bitmaps);
                    return (string.IsNullOrEmpty(types) ? nextDomain : $"{nextDomain} {types}",
                        new NsecRecordData(nextDomain, bitmaps));
                }

            case 43:
            case 59:
            case 32769:
                {
                    if (rdLength < 5) throw new InvalidDataException("Invalid DS/CDS/DLV RDATA.");
                    ushort keyTag = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    byte alg = rdata[2];
                    byte digestType = rdata[3];
                    byte[] digest = rdata[4..].ToArray();
                    return ($"{keyTag} {alg} {digestType} {Convert.ToHexString(digest)}",
                        new DsRecordData(keyTag, alg, digestType, digest));
                }

            case 48:
            case 60:
                {
                    if (rdLength < 5) throw new InvalidDataException("Invalid DNSKEY RDATA.");
                    ushort keyFlags = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    byte protocol = rdata[2];
                    byte alg = rdata[3];
                    byte[] pubKey = rdata[4..].ToArray();
                    ushort keyTag = DnssecCryptoVerifier.ComputeKeyTag(rdata);
                    return ($"{keyFlags} {protocol} {alg} {Convert.ToBase64String(pubKey)}",
                        new DnskeyRecordData(keyFlags, protocol, alg, pubKey, keyTag));
                }

            case 50:
                {
                    if (rdLength < 6) throw new InvalidDataException("Invalid NSEC3 RDATA.");
                    byte hashAlg = rdata[0];
                    byte nsec3Flags = rdata[1];
                    ushort iterations = BinaryPrimitives.ReadUInt16BigEndian(rdata[2..4]);
                    byte saltLen = rdata[4];
                    int pos = 5 + saltLen;
                    if (pos + 1 > rdLength) throw new InvalidDataException("Invalid NSEC3 salt.");
                    byte[] salt = rdata.Slice(5, saltLen).ToArray();
                    byte hashLen = rdata[pos++];
                    if (pos + hashLen > rdLength) throw new InvalidDataException("Invalid NSEC3 hash.");
                    byte[] nextHashBytes = rdata.Slice(pos, hashLen).ToArray();
                    string nextHash = ToBase32Hex(nextHashBytes);
                    pos += hashLen;
                    byte[] bitMaps = rdata[pos..].ToArray();
                    string types = DecodeTypeBitMaps(bitMaps);
                    return ($"{hashAlg} {nsec3Flags} {iterations} {nextHash} {types}",
                        new Nsec3RecordData(hashAlg, nsec3Flags, iterations, salt, nextHashBytes, bitMaps));
                }

            case 64:
            case 65:
                {
                    if (rdLength < 3) throw new InvalidDataException("Invalid SVCB/HTTPS RDATA.");
                    ushort prio = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    int pos = offset + 2;
                    string target = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    if (pos > end) throw new InvalidDataException("Invalid SVCB/HTTPS RDATA: TargetName exceeds RDLENGTH.");
                    byte[] svcParams = packet[pos..end].ToArray();
                    return ($"{prio} {target} ({svcParams.Length}B params)",
                        new SvcbRecordData(prio, target, svcParams));
                }

            case 257:
                {
                    if (rdLength < 2) throw new InvalidDataException("Invalid CAA RDATA.");
                    byte tagLen = rdata[1];
                    if (2 + tagLen > rdLength) throw new InvalidDataException("Invalid CAA tag.");
                    return ($"{rdata[0]} {Encoding.ASCII.GetString(rdata.Slice(2, tagLen))} \"{Encoding.UTF8.GetString(rdata[(2 + tagLen)..])}\"", null);
                }

            default:
                return (rdata.Length == 0 ? "\\# 0" : $"\\# {rdata.Length} {Convert.ToHexString(rdata)}", null);
        }
    }

    /// <summary>
    /// Decodes RFC 4034/5155 NSEC/NSEC3 Type Bit Maps windows into space-delimited RR type mnemonics.
    /// </summary>
    /// <param name="span">Raw bitmap window sequence bytes.</param>
    /// <returns>Space-separated string of RR type names present in the bitmap.</returns>
    private static string DecodeTypeBitMaps(ReadOnlySpan<byte> span)
    {
        var types = new List<string>();
        int pos = 0;
        int prevWindow = -1;

        while (pos < span.Length)
        {
            if (pos + 2 > span.Length) throw new InvalidDataException("Truncated TypeBitMaps.");
            byte window = span[pos];
            byte mapLen = span[pos + 1];
            pos += 2;
            if (mapLen is 0 or > 32 || window <= prevWindow || pos + mapLen > span.Length)
            {
                throw new InvalidDataException("Invalid TypeBitMaps.");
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
        return string.Join(' ', types);
    }

    /// <summary>
    /// Reads one length-prefixed DNS character-string decoded as UTF-8.
    /// </summary>
    /// <param name="packet">Packet buffer span.</param>
    /// <param name="pos">Cursor position advanced past the character-string.</param>
    /// <param name="end">Exclusive end bound of the enclosing RDATA.</param>
    /// <returns>Decoded string text.</returns>
    private static string ReadCharacterString(ReadOnlySpan<byte> packet, ref int pos, int end) =>
        Encoding.UTF8.GetString(ReadRawCharString(packet, ref pos, end));

    /// <summary>
    /// Reads one raw length-prefixed DNS character-string octet array within <paramref name="end"/> bounds.
    /// </summary>
    /// <param name="packet">Packet buffer span.</param>
    /// <param name="pos">Cursor position advanced past the character-string.</param>
    /// <param name="end">Exclusive end bound of the enclosing RDATA.</param>
    /// <returns>Raw character-string payload bytes without the leading length octet.</returns>
    private static byte[] ReadRawCharString(ReadOnlySpan<byte> packet, ref int pos, int end)
    {
        if (pos >= end) throw new InvalidDataException("Expected character-string length.");
        byte len = packet[pos++];
        if (pos + len > end) throw new InvalidDataException("Character-string exceeds RDATA.");
        byte[] bytes = packet.Slice(pos, len).ToArray();
        pos += len;
        return bytes;
    }

    /// <summary>
    /// Escapes raw wire label bytes into unambiguous RFC 4343 presentation text, escaping spaces (<c>0x20</c>),
    /// control bytes, dots, and backslashes so <c>Trim()</c> cannot strip label whitespace.
    /// </summary>
    /// <param name="labelBytes">Raw octets of a single DNS wire label.</param>
    /// <returns>Presentation-escaped label string.</returns>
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

    /// <summary>
    /// Formats printable ASCII bytes verbatim or falls back to prefixed uppercase hex for binary bytes.
    /// </summary>
    /// <param name="data">Option payload bytes (e.g., NSID).</param>
    /// <returns>Formatted ASCII or <c>0xHEX</c> string.</returns>
    private static string FormatAsciiOrHex(ReadOnlySpan<byte> data)
    {
        foreach (byte b in data)
        {
            if (b < 0x20 || b >= 0x7F) return $"0x{Convert.ToHexString(data)}";
        }
        return Encoding.ASCII.GetString(data);
    }

    /// <summary>
    /// Encodes binary hash bytes using RFC 4648 §7 Base32Hex encoding without padding for NSEC3 display.
    /// </summary>
    /// <param name="data">Raw salt or hash digest bytes.</param>
    /// <returns>Uppercase Base32Hex string.</returns>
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

        /// <summary>
        /// Snapshot of stream position and compression dictionary cardinality enabling atomic RRSet rollback.
        /// </summary>
        /// <param name="StreamPos">Saved stream write cursor position.</param>
        /// <param name="CompressionKeyCount">Count of compression suffixes registered before the checkpoint.</param>
        public readonly record struct WriterCheckpoint(long StreamPos, int CompressionKeyCount);

        /// <summary>Captures a rollback checkpoint at the current stream position.</summary>
        /// <returns>Immutable <see cref="WriterCheckpoint"/> snapshot.</returns>
        public WriterCheckpoint CreateCheckpoint() => new(_stream.Position, _compressionKeyOrder.Count);

        /// <summary>
        /// Rewinds stream position and removes any compression pointer offsets registered after <paramref name="checkpoint"/>.
        /// </summary>
        /// <param name="checkpoint">Previously captured checkpoint state.</param>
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
        /// <param name="count">Number of zero octets to append.</param>
        public void WriteZeros(int count)
        {
            for (int i = 0; i < count; i++) _stream.WriteByte(0);
        }

        /// <summary>Appends a single octet to the packet stream.</summary>
        /// <param name="b">Byte value to write.</param>
        public void WriteByte(byte b) => _stream.WriteByte(b);

        /// <summary>Writes an unsigned 16-bit integer in big-endian network byte order.</summary>
        /// <param name="value">16-bit unsigned integer.</param>
        public void WriteUInt16(ushort value)
        {
            Span<byte> buf = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(buf, value);
            _stream.Write(buf);
        }

        /// <summary>Writes an unsigned 32-bit integer in big-endian network byte order.</summary>
        /// <param name="value">32-bit unsigned integer.</param>
        public void WriteUInt32(uint value)
        {
            Span<byte> buf = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(buf, value);
            _stream.Write(buf);
        }

        /// <summary>Writes raw payload bytes verbatim to the packet stream.</summary>
        /// <param name="bytes">Read-only byte span to append.</param>
        public void WriteBytes(ReadOnlySpan<byte> bytes) => _stream.Write(bytes);

        /// <summary>Writes a domain name allowing RFC 1035 compression pointers.</summary>
        /// <param name="domainName">Domain name to serialize.</param>
        public void WriteDomainNameCompressed(string domainName) =>
            WriteDomainNameInternal(domainName, allowCompression: true);

        /// <summary>Writes a domain name without emitting compression pointers (per RFC 3597 / 4034 / 9460).</summary>
        /// <param name="domainName">Domain name to serialize verbatim.</param>
        public void WriteDomainNameUncompressed(string domainName) =>
            WriteDomainNameInternal(domainName, allowCompression: false);

        /// <summary>
        /// Encodes domain labels incrementally, emitting 2-byte compression pointers when suffixes match earlier offsets &lt; 16384.
        /// </summary>
        /// <param name="domainName">Domain name string.</param>
        /// <param name="allowCompression"><see langword="true"/> to permit compression pointers.</param>
        private void WriteDomainNameInternal(string domainName, bool allowCompression)
        {
            byte[][] labels = DnsNameUtil.ParseWireLabels(domainName);
            if (labels.Length == 0)
            {
                _stream.WriteByte(0x00);
                return;
            }

            for (int i = 0; i < labels.Length; i++)
            {
                string suffixKey = DnsNameUtil.BuildCanonicalSuffixKey(labels, i);
                if (allowCompression && _compressionOffsets.TryGetValue(suffixKey, out ushort existingOffset))
                {
                    WriteUInt16((ushort)(0xC000 | existingOffset));
                    return;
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
        }

        /// <summary>
        /// Attempts to append a resource record while keeping total packet length within <paramref name="maxLength"/>,
        /// rolling back cleanly if the record overflows.
        /// </summary>
        /// <param name="rr">Resource record to serialize.</param>
        /// <param name="maxLength">Maximum allowable wire stream length in bytes.</param>
        /// <returns><see langword="true"/> if the record fit and was committed; <see langword="false"/> if rolled back.</returns>
        public bool TryWriteResourceRecord(DnsResourceRecord rr, int maxLength)
        {
            WriterCheckpoint checkpoint = CreateCheckpoint();

            WriteDomainNameCompressed(rr.Name);
            WriteUInt16(rr.Type);
            WriteUInt16(rr.RawClass);
            WriteUInt32(rr.Ttl);

            long rdLenPos = _stream.Position;
            WriteUInt16(0);
            long rdataStart = _stream.Position;

            // Dispatch RDATA serialization using strict RFC 3597 / 4034 / 9460 compression eligibility rules.
            switch (rr.ParsedData)
            {
                case DomainTargetRecordData d when rr.Type is 2 or 3 or 4 or 5 or 7 or 8 or 9 or 12:
                    WriteDomainNameCompressed(d.TargetDomain);
                    break;

                case DomainTargetRecordData d:
                    WriteDomainNameUncompressed(d.TargetDomain);
                    break;

                case TwoDomainRecordData td when rr.Type == 14:
                    WriteDomainNameCompressed(td.First);
                    WriteDomainNameCompressed(td.Second);
                    break;

                case TwoDomainRecordData td:
                    WriteDomainNameUncompressed(td.First);
                    WriteDomainNameUncompressed(td.Second);
                    break;

                case PrefDomainRecordData pd when rr.Type == 15:
                    WriteUInt16(pd.Preference);
                    WriteDomainNameCompressed(pd.TargetDomain);
                    break;

                case PrefDomainRecordData pd:
                    WriteUInt16(pd.Preference);
                    WriteDomainNameUncompressed(pd.TargetDomain);
                    break;

                case SoaRecordData soa:
                    WriteDomainNameCompressed(soa.MName);
                    WriteDomainNameCompressed(soa.RName);
                    WriteUInt32(soa.Serial);
                    WriteUInt32(soa.Refresh);
                    WriteUInt32(soa.Retry);
                    WriteUInt32(soa.Expire);
                    WriteUInt32(soa.Minimum);
                    break;

                case SrvRecordData srv:
                    WriteUInt16(srv.Priority);
                    WriteUInt16(srv.Weight);
                    WriteUInt16(srv.Port);
                    WriteDomainNameUncompressed(srv.Target);
                    break;

                case NaptrRecordData naptr:
                    WriteUInt16(naptr.Order);
                    WriteUInt16(naptr.Preference);
                    WriteCharString(naptr.Flags);
                    WriteCharString(naptr.Services);
                    WriteCharString(naptr.Regexp);
                    WriteDomainNameUncompressed(naptr.Replacement);
                    break;

                case RrsigRecordData rrsig:
                    WriteBytes(rrsig.Header18);
                    WriteDomainNameUncompressed(rrsig.Signer);
                    WriteBytes(rrsig.Signature);
                    break;

                case NsecRecordData nsec:
                    WriteDomainNameUncompressed(nsec.NextDomain);
                    WriteBytes(nsec.TypeBitMaps);
                    break;

                case SvcbRecordData svcb:
                    WriteUInt16(svcb.Priority);
                    WriteDomainNameUncompressed(svcb.Target);
                    WriteBytes(svcb.SvcParams);
                    break;

                default:
                    WriteBytes(rr.RawRData);
                    break;
            }

            // Roll back cleanly if total size or RDLENGTH bounds were exceeded.
            long endPos = _stream.Position;
            if (endPos > maxLength || (endPos - rdataStart) > ushort.MaxValue)
            {
                RollbackTo(checkpoint);
                return false;
            }

            // Backfill actual RDLENGTH at rdLenPos and restore end cursor.
            ushort rdLen = (ushort)(endPos - rdataStart);
            _stream.Position = rdLenPos;
            WriteUInt16(rdLen);
            _stream.Position = endPos;
            return true;
        }

        /// <summary>Writes a 1-byte length prefix followed by raw character-string bytes.</summary>
        /// <param name="bytes">Character-string bytes (0..255 bytes).</param>
        private void WriteCharString(byte[] bytes)
        {
            _stream.WriteByte((byte)bytes.Length);
            _stream.Write(bytes, 0, bytes.Length);
        }

        /// <summary>Materializes the packet byte array and stamps the 12-byte big-endian DNS header.</summary>
        /// <param name="id">DNS transaction ID.</param>
        /// <param name="flags">Encoded 16-bit header flags/opcode/rcode word.</param>
        /// <param name="qd">Question count.</param>
        /// <param name="an">Answer RR count.</param>
        /// <param name="ns">Authority RR count.</param>
        /// <param name="ar">Additional RR count.</param>
        /// <returns>Complete serialized DNS wire packet.</returns>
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
