#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;

/// <summary>
/// Abstract base record representing structured, wire-parsed DNS resource record data (RDATA) for well-known record types.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Provides a discriminated, immutable type hierarchy attached to <see cref="DnsResourceRecord.ParsedData"/> so that
/// packet serialization, recursive chasing, and negative caching can inspect fields directly without re-parsing wire bytes.
/// </para>
/// <para>
/// <b>Contract:</b> All derived concrete types are immutable sealed records. Unknown or unparsed RR types set
/// <see cref="DnsResourceRecord.ParsedData"/> to <see langword="null"/> and rely on <see cref="DnsResourceRecord.RawRData"/>.
/// </para>
/// </remarks>
internal abstract record DnsRDataDetails;
