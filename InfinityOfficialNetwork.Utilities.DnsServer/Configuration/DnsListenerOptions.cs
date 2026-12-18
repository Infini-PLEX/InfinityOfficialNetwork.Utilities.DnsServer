#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Configuration options governing local UDP and TCP DNS server listener sockets, concurrency gates,
/// client TCP idle behavior, and EDNS UDP payload ceilings.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Isolates inbound server socket and framing limits from upstream transport and cache settings
/// under the nested <c>DnsServer:Listener</c> configuration section.
/// </para>
/// <para>
/// <b>Contract:</b> Bound from <c>appsettings.json</c>, environment variables, and CLI overrides, then validated
/// at startup by <see cref="DnsServerOptionsValidator"/> before any sockets are opened.
/// </para>
/// </remarks>
internal sealed class DnsListenerOptions
{
    /// <summary>IPv4 or IPv6 address literal on which UDP and TCP DNS listeners bind.</summary>
    public string BindHost { get; set; } = "127.0.0.1";

    /// <summary>Listening UDP port number (<c>1..65535</c>).</summary>
    public int UdpPort { get; set; } = 53;

    /// <summary>Listening TCP port number (<c>1..65535</c>).</summary>
    public int TcpPort { get; set; } = 53;

    /// <summary>Maximum number of client queries permitted to execute concurrently across UDP and TCP.</summary>
    public int MaxConcurrentClientHandlers { get; set; } = 4096;

    /// <summary>Maximum simultaneous accepted client TCP connections.</summary>
    public int MaxConcurrentTcpConnections { get; set; } = 1024;

    /// <summary>Maximum pipelined in-flight requests allowed concurrently on a single client TCP connection.</summary>
    public int MaxInFlightQueriesPerTcpConnection { get; set; } = 100;

    /// <summary>Server-side idle timeout in seconds for client TCP connections and RFC 7828 advertisements (<c>5..6553</c>).</summary>
    public int ServerTcpIdleTimeoutSeconds { get; set; } = 120; // RFC 1035 §4.2.2

    /// <summary>Maximum UDP response payload size clamped to <c>512..4096</c> (default <c>1232</c> per DNS Flag Day 2020).</summary>
    public int MaxResponseUdpSize { get; set; } = 1232;

    /// <summary>Listener-level toggle for IPv6 support.</summary>
    public bool? EnableIPv6 { get; set; }
}
