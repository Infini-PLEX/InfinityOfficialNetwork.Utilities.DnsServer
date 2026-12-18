#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Models;

/// <summary>
/// Immutable tuple identifying a DNS lookup target question (<c>QNAME</c>, <c>QTYPE</c>, <c>QCLASS</c>).
/// </summary>
/// <param name="DomainName">Target domain name string (normalized to FQDN syntax before resolution/caching).</param>
/// <param name="QType">16-bit DNS query type code (e.g., <c>1</c>=A, <c>28</c>=AAAA, <c>43</c>=DS).</param>
/// <param name="QClass">16-bit DNS query class code (typically <c>1</c>=IN).</param>
/// <remarks>
/// <para><b>Contract:</b> Passed into wire query builders, recursive resolution, and response verification.</para>
/// </remarks>
internal sealed record DnsQuerySpec(string DomainName, ushort QType, ushort QClass);
