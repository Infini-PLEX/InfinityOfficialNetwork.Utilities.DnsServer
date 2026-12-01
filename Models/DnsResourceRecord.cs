#nullable enable

using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Models;

/// <summary>
/// Represents an immutable DNS Resource Record (RR) with both raw wire RDATA and optional structured <see cref="DnsRDataDetails"/>.
/// </summary>
/// <param name="Name">Owner domain name in wire-decoded text syntax (e.g., <c>"example.com"</c> or <c>"."</c>).</param>
/// <param name="Type">16-bit DNS resource record type code.</param>
/// <param name="RawClass">16-bit DNS class code.</param>
/// <param name="Ttl">Remaining time-to-live in seconds (RFC 2181 §8 MSB-set values are normalized to 0).</param>
/// <param name="RdLength">Byte length of the original wire <paramref name="RawRData"/>.</param>
/// <param name="RData">Human-readable presentation string representation for logging and diagnostics.</param>
/// <param name="RawRData">Exact raw RDATA bytes used as fallback when <paramref name="ParsedData"/> is <see langword="null"/>.</param>
/// <param name="ParsedData">Structured parsed RDATA representation enabling compression-aware re-serialization and recursive inspection.</param>
/// <remarks>
/// <para><b>Contract:</b> Immutable record safe to cache and share concurrently across client responses.</para>
/// </remarks>
internal sealed record DnsResourceRecord(
    string Name,
    ushort Type,
    ushort RawClass,
    uint Ttl,
    ushort RdLength,
    string RData,
    byte[] RawRData,
    DnsRDataDetails? ParsedData = null);
