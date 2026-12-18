#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Models;

/// <summary>
/// Represents the 12-byte RFC 1035 DNS message header fields in decoded immutable form.
/// </summary>
/// <param name="Id">16-bit DNS transaction identifier.</param>
/// <param name="RawFlags">Unmodified 16-bit flags/codes word from wire offsets 2..3.</param>
/// <param name="IsResponse"><see langword="true"/> if <c>QR=1</c> (response); <see langword="false"/> if <c>QR=0</c> (query).</param>
/// <param name="Opcode">4-bit operation code.</param>
/// <param name="AuthoritativeAnswer"><c>AA</c> flag indicating whether the responder is authoritative for the zone.</param>
/// <param name="Truncated"><c>TC</c> flag indicating message truncation (always invalid over DNS-over-TCP).</param>
/// <param name="RecursionDesired"><c>RD</c> flag echoed from query.</param>
/// <param name="RecursionAvailable"><c>RA</c> flag indicating recursive resolution support.</param>
/// <param name="AuthenticData"><c>AD</c> DNSSEC authentic-data flag.</param>
/// <param name="CheckingDisabled"><c>CD</c> DNSSEC checking-disabled flag.</param>
/// <param name="HeaderResponseCode">Lower 4-bit <c>RCODE</c> carried inside the base header.</param>
/// <param name="QuestionCount">Number of entries in Question section.</param>
/// <param name="AnswerCount">Number of resource records in Answer section.</param>
/// <param name="AuthorityCount">Number of resource records in Authority section.</param>
/// <param name="AdditionalCount">Number of resource records in Additional section.</param>
/// <remarks>
/// <para><b>Contract:</b> When EDNS0 is present, combine <see cref="HeaderResponseCode"/> with <see cref="EdnsInfo.ExtendedRcode"/> via <see cref="DnsMessage.EffectiveResponseCode"/>.</para>
/// </remarks>
internal sealed record DnsHeader(
    ushort Id,
    ushort RawFlags,
    bool IsResponse,
    byte Opcode,
    bool AuthoritativeAnswer,
    bool Truncated,
    bool RecursionDesired,
    bool RecursionAvailable,
    bool AuthenticData,
    bool CheckingDisabled,
    byte HeaderResponseCode,
    ushort QuestionCount,
    ushort AnswerCount,
    ushort AuthorityCount,
    ushort AdditionalCount);
