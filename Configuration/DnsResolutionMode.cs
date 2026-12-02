#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

/// <summary>
/// Selects the upstream resolution strategy used when a client query misses the local cache.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Controls whether the resolver walks the global DNS hierarchy iteratively from IANA Root Hints
/// or forwards recursive queries to configured upstream resolvers.
/// </para>
/// <para>
/// <b>Contract:</b> Both modes strictly enforce TCP-only upstream connections managed via <c>IDnsTcpConnectionPool</c>;
/// neither UDP upstream transport nor OS/system DNS resolution is ever used.
/// </para>
/// </remarks>
internal enum DnsResolutionMode
{
    /// <summary>
    /// Perform full iterative recursive resolution (<c>RD=0</c>) starting from hardcoded IANA Root Hints over TCP-only sockets.
    /// </summary>
    RecursiveFromRoots = 0,

    /// <summary>
    /// Forward queries (<c>RD=1</c>) over cached TCP-only connections to the configured <see cref="DnsResolutionOptions.PredefinedUpstreamServers"/> list.
    /// </summary>
    PredefinedUpstream = 1
}
