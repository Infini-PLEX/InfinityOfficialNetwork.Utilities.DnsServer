#nullable enable

using System.Net;
using System.Security.Cryptography;
using InfinityOfficialNetwork.Utilities.DnsServer.Caching;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

/// <summary>
/// Provides hardcoded IANA root nameserver hints (<c>a.root-servers.net</c> through <c>m.root-servers.net</c>)
/// with dual-stack IPv4 and IPv6 addresses so iterative recursion operates with zero bootstrap system DNS queries.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Bootstraps the DNS root delegation (<c>"."</c>) at <c>518400s</c> (6-day) root hint TTL.
/// </para>
/// <para>
/// <b>Contract:</b> Each call to <see cref="GetRootServers"/> returns a freshly Fisher-Yates shuffled copy
/// using cryptographic randomness so root traffic distributes evenly across all 13 root operators.
/// </para>
/// </remarks>
internal static class RootHints
{
    private static readonly IReadOnlyList<NsTarget> CachedRootServers = new[]
    {
        Create("a.root-servers.net", "198.41.0.4", "2001:503:ba3e::2:30"),
        Create("b.root-servers.net", "170.247.170.2", "2801:1b8:10::b"),
        Create("c.root-servers.net", "192.33.4.12", "2001:500:2::c"),
        Create("d.root-servers.net", "199.7.91.13", "2001:500:2d::d"),
        Create("e.root-servers.net", "192.203.230.10", "2001:500:a8::e"),
        Create("f.root-servers.net", "192.5.5.241", "2001:500:2f::f"),
        Create("g.root-servers.net", "192.112.36.4", "2001:500:12::d0d"),
        Create("h.root-servers.net", "198.97.190.53", "2001:500:1::53"),
        Create("i.root-servers.net", "192.36.148.17", "2001:7fe::53"),
        Create("j.root-servers.net", "192.58.128.30", "2001:503:c27::2:30"),
        Create("k.root-servers.net", "193.0.14.129", "2001:7fd::1"),
        Create("l.root-servers.net", "199.7.83.42", "2001:500:9f::42"),
        Create("m.root-servers.net", "202.12.27.33", "2001:dc3::35")
    };

    /// <summary>
    /// Returns a cryptographically shuffled copy of all 13 IANA root nameservers and their glue IPs.
    /// </summary>
    /// <param name="enableIPv6">Whether IPv6 root addresses are permitted. When <see langword="false"/>, returns strictly IPv4 addresses.</param>
    /// <returns>Mutable list of root <see cref="NsTarget"/> entries in randomized order.</returns>
    public static List<NsTarget> GetRootServers(bool enableIPv6 = true)
    {
        // Copy static array into a caller-owned list and shuffle via Fisher-Yates.
        var list = new List<NsTarget>(CachedRootServers.Count);
        foreach (NsTarget root in CachedRootServers)
        {
            if (enableIPv6)
            {
                list.Add(root);
            }
            else
            {
                var ipv4Only = root.GlueAddresses.Where(ip => ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork).ToArray();
                list.Add(new NsTarget(root.HostName, root.Ttl, ipv4Only));
            }
        }

        for (int i = list.Count - 1; i > 0; i--)
        {
            int j = RandomNumberGenerator.GetInt32(0, i + 1);
            (list[i], list[j]) = (list[j], list[i]);
        }
        return list;
    }

    /// <summary>
    /// Constructs an immutable <see cref="NsTarget"/> entry for a single root server letter with standard 518400s TTL.
    /// </summary>
    /// <param name="host">Root server FQDN.</param>
    /// <param name="ipv4">IPv4 address literal.</param>
    /// <param name="ipv6">IPv6 address literal.</param>
    /// <returns>Initialized <see cref="NsTarget"/> with dual-stack glue.</returns>
    private static NsTarget Create(string host, string ipv4, string ipv6) =>
        new(host, 518400, new[] { IPAddress.Parse(ipv4), IPAddress.Parse(ipv6) });
}
