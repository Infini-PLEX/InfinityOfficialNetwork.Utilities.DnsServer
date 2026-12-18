#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Models;

/// <summary>
/// Represents a serialized outgoing DNS wire response packet together with header metrics captured during serialization.
/// </summary>
/// <param name="Bytes">The complete DNS response packet bytes ready to transmit over UDP or TCP (excluding the 2-byte TCP length prefix).</param>
/// <param name="Truncated"><see langword="true"/> if the <c>TC</c> header bit was set because Answer or Authority RRSets exceeded the packet byte budget.</param>
/// <param name="AnswerCount">Final <c>ANCOUNT</c> written to the wire header.</param>
/// <param name="AuthorityCount">Final <c>NSCOUNT</c> written to the wire header.</param>
/// <param name="AdditionalCount">Final <c>ARCOUNT</c> written to the wire header (including the EDNS0 <c>OPT</c> record when present).</param>
/// <remarks>
/// <para><b>Purpose:</b> Decouples wire encoding in <c>DnsWireProtocol</c> from transport transmission and access logging.</para>
/// <para><b>Contract:</b> Immutable record produced per client reply.</para>
/// </remarks>
internal sealed record WireResponsePacket(
    byte[] Bytes,
    bool Truncated,
    ushort AnswerCount,
    ushort AuthorityCount,
    ushort AdditionalCount);
