#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Models;

/// <summary>
/// Represents a parsed incoming client DNS request header, optional single question, and optional EDNS0 OPT state.
/// </summary>
/// <param name="Id">Client 16-bit DNS transaction ID to echo verbatim in responses.</param>
/// <param name="Opcode">4-bit DNS opcode extracted from the request header (0 = standard QUERY).</param>
/// <param name="RecursionDesired">Value of the client's <c>RD</c> flag.</param>
/// <param name="CheckingDisabled">Value of the client's <c>CD</c> flag to echo in server responses.</param>
/// <param name="Question">The parsed first question entry, or <see langword="null"/> if <c>QDCOUNT=0</c> on non-standard opcodes.</param>
/// <param name="Edns">Parsed EDNS0 OPT pseudo-RR metadata if supplied by the client, or <see langword="null"/>.</param>
/// <param name="AuthenticData">Value of the client's <c>AD</c> flag indicating interest in authentic-data signaling per RFC 6840 §5.7.</param>
/// <remarks>
/// <para><b>Contract:</b> Constructed strictly by <c>DnsWireProtocol.ParseIncomingQuery</c> after validating packet structure and RFC constraints.</para>
/// </remarks>
internal sealed record IncomingDnsQuery(
    ushort Id,
    byte Opcode,
    bool RecursionDesired,
    bool CheckingDisabled,
    DnsQuestion? Question,
    EdnsInfo? Edns,
    bool AuthenticData = false);
