#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Models;

/// <summary>
/// Represents a single entry from the DNS Question section (<c>QNAME</c>, <c>QTYPE</c>, <c>QCLASS</c>).
/// </summary>
/// <param name="Name">Escaped domain name decoded from wire labels or normalized FQDN text.</param>
/// <param name="QType">16-bit record type code.</param>
/// <param name="QClass">16-bit class code (normally 1 = <c>IN</c>).</param>
internal sealed record DnsQuestion(string Name, ushort QType, ushort QClass);
