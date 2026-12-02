#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Configuration options governing persistent upstream TCP socket timeouts, backoff windows,
/// RFC 8490 DSO KeepAlive probes, and configurable dummy DNS-over-TCP keep-alive queries.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Groups all TCP-only upstream transport and connection-liveness settings under
/// <c>DnsServer:UpstreamTcp</c>.
/// </para>
/// <para>
/// <b>Contract:</b> Validated at startup by <see cref="DnsServerOptionsValidator"/>; dummy query name and type
/// are parsed identically to wire DNS questions before any pooled socket opens.
/// </para>
/// </remarks>
internal sealed class DnsUpstreamTcpOptions
{
    /// <summary>Maximum TCP connect timeout per upstream socket open attempt.</summary>
    public TimeSpan ConnectTimeout { get; set; } = TimeSpan.FromMilliseconds(1500);

    /// <summary>Maximum timeout allocated per individual upstream DNS-over-TCP exchange.</summary>
    public TimeSpan QueryTimeout { get; set; } = TimeSpan.FromMilliseconds(2500);

    /// <summary>Duration an upstream TCP connection may remain idle (no real client queries) before pool eviction.</summary>
    public TimeSpan IdleTimeout { get; set; } = TimeSpan.FromMinutes(2);

    /// <summary>Target interval between RFC 8490 DSO KeepAlive probes while an upstream TCP connection is idle.</summary>
    public TimeSpan KeepAliveInterval { get; set; } = TimeSpan.FromSeconds(25);

    /// <summary>Duration an unreachable or erroring upstream endpoint is deprioritized in candidate selection.</summary>
    public TimeSpan EndpointBackoffDuration { get; set; } = TimeSpan.FromSeconds(45);

    /// <summary>Enables RFC 8490 DNS Stateful Operations (DSO) KeepAlive probes on idle upstream TCP connections.</summary>
    public bool EnableDsoKeepAliveProbe { get; set; } = true;

    /// <summary>
    /// Enables sending a lightweight standard DNS-over-TCP dummy query (<c>RD=0</c>) on idle cached upstream TCP connections
    /// when RFC 8490 DSO is disabled or unsupported by the remote server, resetting application-layer server idle timers.
    /// </summary>
    public bool EnableDummyKeepAliveQuery { get; set; } = true;

    /// <summary>
    /// Frequency at which idle cached upstream TCP connections send dummy keep-alive DNS queries (automatically clamped
    /// below any shorter RFC 7828 <c>edns-tcp-keepalive</c> timeout advertised by the upstream server).
    /// </summary>
    public TimeSpan DummyKeepAliveQueryInterval { get; set; } = TimeSpan.FromSeconds(20);

    /// <summary>Target domain name queried by dummy keep-alive probes (default root <c>"."</c>).</summary>
    public string DummyKeepAliveQueryName { get; set; } = ".";

    /// <summary>DNS RR type mnemonic queried by dummy keep-alive probes (default <c>"NS"</c>).</summary>
    public string DummyKeepAliveQueryType { get; set; } = "NS";
}
