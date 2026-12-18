#nullable enable

using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Models;

/// <summary>
/// Represents a complete decoded or synthesized DNS protocol message across Question, Answer, Authority, and Additional sections.
/// </summary>
/// <param name="Header">Decoded 12-byte DNS message header.</param>
/// <param name="EffectiveResponseCode">Full 12-bit effective RCODE combining header low 4 bits and EDNS extended RCODE.</param>
/// <param name="EdnsInfo">Parsed EDNS0 OPT record information, or <see langword="null"/> if absent.</param>
/// <param name="Questions">List of questions in the message.</param>
/// <param name="Answers">List of records in the Answer section.</param>
/// <param name="Authorities">List of records in the Authority section.</param>
/// <param name="Additionals">List of records in the Additional section (including OPT when received from upstream).</param>
/// <param name="DnssecStatus">Cryptographic DNSSEC validation outcome evaluated by this server (never blindly copied from upstream).</param>
/// <remarks>
/// <para><b>Contract:</b> Safe to share across concurrent callers; contains read-only section collections.</para>
/// </remarks>
internal sealed record DnsMessage(
    DnsHeader Header,
    uint EffectiveResponseCode,
    EdnsInfo? EdnsInfo,
    IReadOnlyList<DnsQuestion> Questions,
    IReadOnlyList<DnsResourceRecord> Answers,
    IReadOnlyList<DnsResourceRecord> Authorities,
    IReadOnlyList<DnsResourceRecord> Additionals,
    DnssecStatus DnssecStatus = DnssecStatus.Indeterminate)
{
    /// <summary>Gets whether local cryptographic DNSSEC validation verified this message as <see cref="DnssecStatus.Secure"/>.</summary>
    public bool IsAuthenticData => DnssecStatus == DnssecStatus.Secure;

    /// <summary>
    /// Constructs a synthetic empty error response <see cref="DnsMessage"/> preserving the optional single client question.
    /// </summary>
    /// <param name="question">The original client question to echo back, or <see langword="null"/> if unavailable.</param>
    /// <param name="rcode">Full effective response code (supports 4-bit base and extended 12-bit codes like <c>16</c> = BADVERS).</param>
    /// <param name="dnssecStatus">Optional DNSSEC status attached to the error message (e.g., <see cref="DnssecStatus.Bogus"/> on validation SERVFAIL).</param>
    /// <returns>An initialized <see cref="DnsMessage"/> ready for wire encoding by <c>DnsWireProtocol.BuildWireResponse</c>.</returns>
    public static DnsMessage CreateError(DnsQuestion? question, uint rcode, DnssecStatus dnssecStatus = DnssecStatus.Indeterminate)
    {
        // Populate Question section only if the incoming query supplied a valid question.
        DnsQuestion[] qList = question is not null ? new[] { question } : Array.Empty<DnsQuestion>();

        // Construct standard QR=1, RA=1 error header carrying the lower 4 RCODE bits.
        var header = new DnsHeader(
            Id: 0,
            RawFlags: (ushort)(0x8080 | (rcode & 0x0F)),
            IsResponse: true,
            Opcode: 0,
            AuthoritativeAnswer: false,
            Truncated: false,
            RecursionDesired: false,
            RecursionAvailable: true,
            AuthenticData: false,
            CheckingDisabled: false,
            HeaderResponseCode: (byte)(rcode & 0x0F),
            QuestionCount: (ushort)qList.Length,
            AnswerCount: 0,
            AuthorityCount: 0,
            AdditionalCount: 0);

        return new DnsMessage(
            header,
            rcode,
            EdnsInfo: null,
            qList,
            Array.Empty<DnsResourceRecord>(),
            Array.Empty<DnsResourceRecord>(),
            Array.Empty<DnsResourceRecord>(),
            dnssecStatus);
    }
}
