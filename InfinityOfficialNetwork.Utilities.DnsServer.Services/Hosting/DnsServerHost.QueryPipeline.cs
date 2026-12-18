#nullable enable

using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Networking;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Hosting;

internal sealed partial class DnsServerHost
{
    /// <summary>
    /// Parses a client DNS request packet, validates protocol rules (Opcode, EDNS version, RFC 7828 keepalive, QTYPE/QCLASS),
    /// dispatches to <see cref="IDnsRecursiveResolver"/>, and encodes the wire response packet.
    /// </summary>
    /// <param name="rawQuery">Raw DNS wire packet bytes (without 2-byte TCP framing).</param>
    /// <param name="isTcp"><see langword="true"/> for TCP client queries; <see langword="false"/> for UDP.</param>
    /// <param name="clientEndPoint">Remote client endpoint for diagnostics.</param>
    /// <param name="cancellationToken">Server shutdown cancellation token.</param>
    /// <returns>Encoded DNS wire response bytes, or empty array when a malformed non-query packet should be dropped silently.</returns>
    private async Task<byte[]> ProcessQueryPacketAsync(
        byte[] rawQuery,
        bool isTcp,
        EndPoint? clientEndPoint,
        CancellationToken cancellationToken)
    {
        long startTicks = Environment.TickCount64;
        string transport = isTcp ? "TCP" : "UDP";

#if DEBUG
        if (_logger.IsEnabled(LogLevel.Trace))
        {
            Log_RawIncomingPacketTrace(transport, rawQuery.Length, Convert.ToHexString(rawQuery));
        }
#endif

        IPAddress? clientIp = (clientEndPoint as IPEndPoint)?.Address;

        // Parse incoming client request packet non-throwingly and mute/drop abusive malformed floods early.
        WireParseResult<IncomingDnsQuery> parseResult = DnsWireProtocol.TryParseIncomingQuery(rawQuery, _logger);
        if (!parseResult.IsSuccess)
        {
            if (clientIp is not null &&
                _anomalyModeler.EvaluateMalformedPacket(clientIp).Action == TrafficAdmissionAction.DropMalformedFlood)
            {
                return Array.Empty<byte>();
            }

            string reason = parseResult.ErrorMessage ?? parseResult.Status.ToString();
            if (rawQuery.Length >= 12 && (rawQuery[2] & 0x80) == 0)
            {
                ushort txId = BinaryPrimitives.ReadUInt16BigEndian(rawQuery.AsSpan(0, 2));
                Log_MalformedDnsQuery(transport, $"0x{txId:X4}", rawQuery.Length, clientEndPoint, reason);
                return DnsWireProtocol.BuildSimpleErrorResponse(rawQuery, rcode: 1);
            }

            Log_IgnoredInvalidPacket(transport, rawQuery.Length, clientEndPoint, reason);
            return Array.Empty<byte>();
        }
        IncomingDnsQuery request = parseResult.Value!;

        // Enrich current request scope with parsed DNS header and question attributes.
        using IDisposable queryScope = DnsRequestContextAccessor.Push(
            _logger,
            ("DnsTxId", $"0x{request.Id:X4}"),
            ("Opcode", request.Opcode),
            ("QName", request.Question?.Name ?? "<none>"),
            ("QType", request.Question is { } qq ? DnsTypes.FormatRecordType(qq.QType) : "<none>"),
            ("QClass", request.Question is { } qc ? DnsTypes.FormatClass(qc.QClass) : "<none>"),
            ("RD", request.RecursionDesired),
            ("AD", request.AuthenticData),
            ("CD", request.CheckingDisabled),
            ("DO", request.Edns?.DnssecOk ?? false));

        int maxResponseBytes = isTcp
            ? ushort.MaxValue
            : (request.Edns is not null
                ? Math.Clamp((int)request.Edns.UdpPayloadSize, 512, _options.Listener.MaxUdpResponseSize)
                : 512);

        Log_DnsRequest(
            transport,
            clientEndPoint,
            $"0x{request.Id:X4}",
            request.Opcode,
            request.Question?.Name ?? "<none>",
            request.Question is not null ? DnsTypes.FormatRecordType(request.Question.QType) : "<none>",
            request.Question is not null ? DnsTypes.FormatClass(request.Question.QClass) : "<none>",
            request.RecursionDesired,
            request.AuthenticData,
            request.CheckingDisabled,
            request.Edns is not null,
            request.Edns?.DnssecOk ?? false,
            request.Edns?.UdpPayloadSize ?? 512,
            maxResponseBytes);

        // Enforce RFC protocol gates: Opcode, EDNS version, RFC 7828 keepalive option, Question validity, and QClass.
        if (request.Opcode != 0)
        {
            Log_UnsupportedOpcode(request.Opcode, clientEndPoint);
            return BuildAndLogErrorResponse(request, rcode: 4, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (request.Edns is { Version: > 0 })
        {
            Log_UnsupportedEdnsVersion(request.Edns.Version, clientEndPoint);
            return BuildAndLogErrorResponse(request, rcode: 16, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (isTcp && request.Edns is { KeepaliveTimeoutCs: not null })
        {
            Log_InvalidClientTcpKeepaliveTimeout(request.Edns.KeepaliveTimeoutCs.Value);
            return BuildAndLogErrorResponse(request, rcode: 1, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (request.Question is null)
        {
            Log_MissingQuestionSection();
            return BuildAndLogErrorResponse(request, rcode: 1, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (request.Question.QType is 0 or 41)
        {
            Log_InvalidMetaQType(DnsTypes.FormatRecordType(request.Question.QType), request.Question.Name);
            return BuildAndLogErrorResponse(request, rcode: 1, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (request.Question.QType is 249 or 250 or 251 or 252 or 253 or 254)
        {
            Log_UnsupportedZoneTransferQType(DnsTypes.FormatRecordType(request.Question.QType), request.Question.Name);
            return BuildAndLogErrorResponse(request, rcode: 4, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (request.Question.QClass is not (1 or 255))
        {
            Log_RefusedNonInQClass(DnsTypes.FormatClass(request.Question.QClass), request.Question.Name);
            return BuildAndLogErrorResponse(request, rcode: 5, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        // Treat queries for 0.0.0.0 or 0.0.0.0.in-addr.arpa as a deterministic shutdown sentinel when running in --test mode.
        string normSentinelCandidate = DnsNameUtil.NormalizeFqdn(request.Question.Name);
        if (_runtimeControl.IsTestMode &&
            (string.Equals(normSentinelCandidate, "0.0.0.0", StringComparison.Ordinal) ||
             string.Equals(normSentinelCandidate, "0.0.0.0.in-addr.arpa", StringComparison.Ordinal)))
        {
            using IDisposable? sentinelScope = _logger.BeginScope(new DnsLogScope(
                ("ScopeType", "Internal"),
                ("InternalScope", "TestSentinel"),
                ("SentinelQuery", request.Question.Name),
                ("Transport", transport)));

            Log_TestSentinelShutdownTriggered(
                transport,
                clientEndPoint,
                request.Question.Name,
                DnsTypes.FormatRecordType(request.Question.QType));

            var sentinelAnswers = new List<DnsResourceRecord>();
            if (request.Question.QType is 1 or 255)
            {
                byte[] zeroBytes = IPAddress.Any.GetAddressBytes();
                sentinelAnswers.Add(new DnsResourceRecord(
                    request.Question.Name,
                    Type: 1,
                    RawClass: 1,
                    Ttl: 1,
                    RdLength: (ushort)zeroBytes.Length,
                    RData: "0.0.0.0",
                    RawRData: zeroBytes,
                    ParsedData: new AddressRecordData(IPAddress.Any)));
            }
            else if (request.Question.QType is 12)
            {
                WireParseResult<byte[]> ptrRes = DnsWireProtocol.TryEncodeDomainName("sentinel.shutdown");
                byte[] ptrBytes = ptrRes.IsSuccess ? ptrRes.Value! : Array.Empty<byte>();
                sentinelAnswers.Add(new DnsResourceRecord(
                    request.Question.Name,
                    Type: 12,
                    RawClass: 1,
                    Ttl: 1,
                    RdLength: (ushort)ptrBytes.Length,
                    RData: "sentinel.shutdown.",
                    RawRData: ptrBytes,
                    ParsedData: new DomainTargetRecordData("sentinel.shutdown.")));
            }

            var sentinelHeader = new DnsHeader(
                Id: request.Id,
                RawFlags: 0x8080,
                IsResponse: true,
                Opcode: 0,
                AuthoritativeAnswer: true,
                Truncated: false,
                RecursionDesired: request.RecursionDesired,
                RecursionAvailable: true,
                AuthenticData: false,
                CheckingDisabled: request.CheckingDisabled,
                HeaderResponseCode: 0,
                QuestionCount: 1,
                AnswerCount: (ushort)sentinelAnswers.Count,
                AuthorityCount: 0,
                AdditionalCount: 0);

            var sentinelMessage = new DnsMessage(
                sentinelHeader,
                EffectiveResponseCode: 0,
                EdnsInfo: null,
                new[] { new DnsQuestion(request.Question.Name, request.Question.QType, request.Question.QClass) },
                sentinelAnswers,
                Array.Empty<DnsResourceRecord>(),
                Array.Empty<DnsResourceRecord>());

            WireResponsePacket sentinelWire = DnsWireProtocol.BuildWireResponse(
                request,
                sentinelMessage,
                maxResponseBytes,
                _options.Listener.MaxUdpResponseSize,
                isTcp,
                _options.Listener.ClientTcpIdleTimeoutSeconds,
                _options.Resolution.MinimalResponses,
                _options.EnableIPv6,
                _options.Dnssec.Enabled,
                _logger);

            // Delay host stop briefly so the UDP/TCP client receives the acknowledgment reply before sockets close.
            using (ExecutionContext.SuppressFlow())
            {
                _ = Task.Run(async () =>
                {
                    await Task.Delay(75);
                    try
                    {
                        _lifetime.StopApplication();
                    }
                    catch (ObjectDisposedException)
                    {
                    }
                });
            }

            return sentinelWire.Bytes;
        }

        bool clientDnssecOk = _options.Dnssec.Enabled && (request.Edns?.DnssecOk ?? false);
        DnsQuerySpec spec = new(request.Question.Name, request.Question.QType, request.Question.QClass);

        // Execute non-recursive local lookup or asynchronous TCP-only recursive resolution, then serialize wire packet.
        try
        {
            DnsMessage resolvedMessage;
            bool fromCache;
            bool coalesced = false;
            int networkQueries = 0;
            IPEndPoint? finalResponder = null;

            if (!request.RecursionDesired)
            {
                resolvedMessage = _resolver.ResolveNonRecursiveFromCacheOrReferral(spec, clientDnssecOk, clientIp);
                fromCache = resolvedMessage.Answers.Count > 0 || resolvedMessage.EffectiveResponseCode == 3;
                Log_NonRecursiveResponsePrepared(
                    spec.DomainName,
                    DnsTypes.FormatRecordType(spec.QType),
                    DnsTypes.FormatRCode(resolvedMessage.EffectiveResponseCode),
                    resolvedMessage.DnssecStatus,
                    resolvedMessage.Answers.Count,
                    resolvedMessage.Authorities.Count,
                    resolvedMessage.Additionals.Count);
            }
            else
            {
                RecursiveResolutionResult rec = await _resolver.ResolveAsync(
                    spec,
                    useEdns: true,
                    dnssecOk: clientDnssecOk,
                    perExchangeTimeout: _options.Upstream.QueryTimeout,
                    totalBudget: _options.Resolution.QueryBudget,
                    cancellationToken,
                    checkingDisabled: request.CheckingDisabled,
                    clientAddress: clientIp);

                resolvedMessage = rec.Message;
                fromCache = rec.FromCache;
                coalesced = rec.Coalesced;
                networkQueries = rec.NetworkQueries;
                finalResponder = rec.FinalResponder;
            }

            WireResponsePacket wirePacket = DnsWireProtocol.BuildWireResponse(
                request,
                resolvedMessage,
                maxResponseBytes,
                _options.Listener.MaxUdpResponseSize,
                isTcp,
                _options.Listener.ClientTcpIdleTimeoutSeconds,
                _options.Resolution.MinimalResponses,
                _options.EnableIPv6,
                _options.Dnssec.Enabled,
                _logger);

            long elapsedMs = Math.Max(0, Environment.TickCount64 - startTicks);
            bool responseAd = _options.Dnssec.Enabled &&
                              resolvedMessage.EffectiveResponseCode != 16 &&
                              resolvedMessage.IsAuthenticData &&
                              (clientDnssecOk || request.AuthenticData);

            Log_DnsResponse(
                transport,
                clientEndPoint,
                $"0x{request.Id:X4}",
                spec.DomainName,
                DnsTypes.FormatRecordType(spec.QType),
                DnsTypes.FormatRCode(resolvedMessage.EffectiveResponseCode),
                responseAd,
                resolvedMessage.DnssecStatus,
                wirePacket.Truncated,
                wirePacket.AnswerCount,
                wirePacket.AuthorityCount,
                wirePacket.AdditionalCount,
                wirePacket.Bytes.Length,
                fromCache,
                coalesced,
                networkQueries,
                finalResponder?.ToString() ?? "local",
                elapsedMs);

            return wirePacket.Bytes;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            Log_DnsResolutionAborted(spec.DomainName, DnsTypes.FormatRecordType(spec.QType));
            throw;
        }
        catch (Exception ex) when (ex is TimeoutException or InvalidDataException or IOException or SocketException)
        {
            long elapsedMs = Math.Max(0, Environment.TickCount64 - startTicks);
            Log_DnsResolutionExpectedFailure(
                transport,
                clientEndPoint,
                $"0x{request.Id:X4}",
                spec.DomainName,
                DnsTypes.FormatRecordType(spec.QType),
                elapsedMs,
                ex.GetType().Name,
                ex.Message);

            return BuildAndLogErrorResponse(request, rcode: 2, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }
        catch (Exception ex)
        {
            long elapsedMs = Math.Max(0, Environment.TickCount64 - startTicks);
            Log_DnsResolutionUnexpectedFailure(
                ex,
                transport,
                clientEndPoint,
                $"0x{request.Id:X4}",
                spec.DomainName,
                DnsTypes.FormatRecordType(spec.QType),
                elapsedMs,
                ex.GetType().Name,
                ex.Message);

            return BuildAndLogErrorResponse(request, rcode: 2, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }
    }

    /// <summary>
    /// Builds an EDNS-aware DNS error packet for <paramref name="rcode"/> and logs the structured error summary.
    /// </summary>
    /// <param name="request">Decoded incoming client request.</param>
    /// <param name="rcode">Extended DNS response code.</param>
    /// <param name="maxResponseBytes">Negotiated response size ceiling.</param>
    /// <param name="isTcp"><see langword="true"/> for TCP client responses.</param>
    /// <param name="clientEndPoint">Remote client IP and port.</param>
    /// <param name="startTicks"><see cref="Environment.TickCount64"/> timestamp when query processing began.</param>
    /// <returns>Serialized DNS error packet bytes.</returns>
    private byte[] BuildAndLogErrorResponse(
        IncomingDnsQuery request,
        uint rcode,
        int maxResponseBytes,
        bool isTcp,
        EndPoint? clientEndPoint,
        long startTicks)
    {
        WireResponsePacket wirePacket = DnsWireProtocol.BuildWireResponse(
            request,
            DnsMessage.CreateError(request.Question, rcode),
            maxResponseBytes,
            _options.Listener.MaxUdpResponseSize,
            isTcp,
            _options.Listener.ClientTcpIdleTimeoutSeconds,
            _options.Resolution.MinimalResponses,
            _options.EnableIPv6,
            _options.Dnssec.Enabled,
            _logger);

        long elapsedMs = Math.Max(0, Environment.TickCount64 - startTicks);
        Log_DnsErrorResponse(
            isTcp ? "TCP" : "UDP",
            clientEndPoint,
            $"0x{request.Id:X4}",
            DnsTypes.FormatRCode(rcode),
            wirePacket.Truncated,
            wirePacket.Bytes.Length,
            elapsedMs);

        return wirePacket.Bytes;
    }
}
