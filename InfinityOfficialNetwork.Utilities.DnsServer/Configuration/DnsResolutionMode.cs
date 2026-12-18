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
/// <b>Contract:</b> Both modes query candidate endpoints simultaneously using configured upstream transports
/// (UDP-first with parallel pooled TCP fallback when <see cref="DnsUpstreamOptions.EnableUdp"/> is active, or TCP-only);
/// OS/system DNS resolution is never invoked.
/// </para>
/// </remarks>
internal enum DnsResolutionMode
{
    /// <summary>
    /// Perform full iterative recursive resolution (<c>RD=0</c>) starting from hardcoded IANA Root Hints.
    /// </summary>
    RecursiveFromRoots = 0,

    /// <summary>
    /// Forward queries (<c>RD=1</c>) to the configured <see cref="DnsResolutionOptions.PredefinedUpstreamServers"/> list.
    /// </summary>
    PredefinedUpstream = 1
}
