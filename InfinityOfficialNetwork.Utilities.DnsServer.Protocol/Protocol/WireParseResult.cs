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
