#nullable enable

using System.Net;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Models;

/// <summary>
/// Canonical value-equality identifier for an upstream DNS server host/IP and TCP port pair.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Normalizes IP addresses and hostnames into a consistent diagnostic and snapshot key
/// with RFC 3986 bracket formatting for IPv6 literals.
/// </para>
/// <para>
/// <b>Contract:</b> Throws <see cref="ArgumentException"/> if <c>host</c> is empty/whitespace and
/// <see cref="ArgumentOutOfRangeException"/> if <c>port</c> is outside <c>[1, 65535]</c>.
/// </para>
/// </remarks>
internal sealed record DnsServerKey
{
    /// <summary>
    /// Normalized lowercase host string or canonical <see cref="IPAddress.ToString()"/> literal.
    /// </summary>
    public string NormalizedHost { get; }

    /// <summary>
    /// Upstream TCP destination port in range <c>1..65535</c>.
    /// </summary>
    public int Port { get; }

    /// <summary>
    /// Initializes a new <see cref="DnsServerKey"/> by normalizing the host string and validating the port range.
    /// </summary>
    /// <param name="host">IP literal or hostname identifying the upstream DNS server.</param>
    /// <param name="port">Upstream TCP port number (<c>1..65535</c>).</param>
    public DnsServerKey(string host, int port)
    {
        // Validate required host string and TCP port bounds before normalization.
        if (string.IsNullOrWhiteSpace(host)) throw new ArgumentException("Host empty.", nameof(host));
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));

        // Canonicalize IP literals via IPAddress.ToString() or lowercase domain text.
        NormalizedHost = IPAddress.TryParse(host.Trim(), out IPAddress? ip)
            ? ip.ToString()
            : host.Trim().ToLowerInvariant();
        Port = port;
    }

    /// <summary>
    /// Formats the key as <c>[ipv6]:port</c> for IPv6 literals or <c>host:port</c> for IPv4/hostnames.
    /// </summary>
    /// <returns>Human-readable endpoint identifier.</returns>
    public override string ToString() =>
        NormalizedHost.Contains(':') ? $"[{NormalizedHost}]:{Port}" : $"{NormalizedHost}:{Port}";
}
