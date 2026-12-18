#nullable enable

using System.Net;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Caching;

/// <summary>
/// Represents an authoritative or delegated nameserver target with optional in-bailiwick glue IP addresses.
/// </summary>
/// <param name="HostName">Normalized domain hostname of the nameserver (e.g., <c>"ns1.example.com"</c>).</param>
/// <param name="Ttl">Time-to-live in seconds of the delegation NS record.</param>
/// <param name="GlueAddresses">Validated usable IPv4/IPv6 glue addresses supplied alongside the referral.</param>
internal sealed record NsTarget(string HostName, uint Ttl, IReadOnlyList<IPAddress> GlueAddresses);
