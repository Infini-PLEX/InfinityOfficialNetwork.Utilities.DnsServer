#nullable enable

using System.Globalization;
using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

/// <summary>
/// Compiles and evaluates conditional forward domain/subdomain and reverse DNS (<c>.in-addr.arpa</c>,
/// <c>.ip6.arpa</c>, IPv4/IPv6 CIDR) routing rules configured under <see cref="DnsServerOptions.Routing"/>.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Directs matching subtrees (such as internal/split-horizon domains or private reverse lookup zones)
/// directly to designated TCP upstream servers with configurable DNSSEC bypass and <c>RD</c> flags.
/// </para>
/// <para>
/// <b>Contract:</b> Immutable and lock-free after construction. Selects the most specific matching rule via
/// longest normalized domain suffix or longest IP CIDR prefix match, falling back to zero-allocation <see langword="false"/>
/// when no rules are configured.
/// </para>
/// </remarks>
internal sealed class DnsRoutingMatcher
{
    private readonly DomainRoutingEntry[] _domainRules;
    private readonly CidrRoutingEntry[] _cidrRules;

    /// <summary>
    /// Gets a value indicating whether at least one compiled conditional routing rule is configured.
    /// </summary>
    public bool HasRules => _domainRules.Length > 0 || _cidrRules.Length > 0;

    /// <summary>
    /// Initializes a new <see cref="DnsRoutingMatcher"/> by compiling all rules from <paramref name="options"/>.
    /// </summary>
    /// <param name="options">Validated DNS server configuration options.</param>
    public DnsRoutingMatcher(IOptions<DnsServerOptions> options)
    {
        DnsServerOptions opts = options?.Value ?? throw new ArgumentNullException(nameof(options));
        var domainEntries = new List<DomainRoutingEntry>();
        var cidrEntries = new List<CidrRoutingEntry>();

        if (opts.Routing?.Rules is not null)
        {
            int order = 0;
            foreach (DnsRoutingRuleOptions rule in opts.Routing.Rules)
            {
                order++;
                if (rule is null || string.IsNullOrWhiteSpace(rule.Zone) || rule.Nameservers is null)
                {
                    continue;
                }

                // Parse distinct IP or IP:Port upstream TCP endpoints without touching OS/system DNS.
                var endPoints = new List<IPEndPoint>();
                foreach (string rawEp in rule.Nameservers)
                {
                    if (DnsServerOptionsValidator.TryParseUpstreamIpEndPoint(rawEp, out IPEndPoint? ep) && ep is not null)
                    {
                        if (!endPoints.Contains(ep))
                        {
                            endPoints.Add(ep);
                        }
                    }
                }

                if (endPoints.Count == 0)
                {
                    continue;
                }

                // Compile as IPv4/IPv6 CIDR reverse rule if Zone parses as IP or IP/Prefix; otherwise compile as domain suffix rule.
                if (TryParseIpCidr(rule.Zone, out AddressFamily family, out byte[] networkBytes, out int prefixLength, out string canonicalZone))
                {
                    cidrEntries.Add(new CidrRoutingEntry(
                        canonicalZone,
                        family,
                        networkBytes,
                        prefixLength,
                        endPoints,
                        rule.BypassDnssecValidation,
                        rule.RecursionDesired,
                        order));
                }
                else
                {
                    string normalizedZone = DnsNameUtil.NormalizeFqdn(rule.Zone);
                    int arpaBits = ComputeReverseArpaBitSpecificity(normalizedZone);
                    domainEntries.Add(new DomainRoutingEntry(
                        normalizedZone,
                        normalizedZone.Length,
                        arpaBits,
                        endPoints,
                        rule.BypassDnssecValidation,
                        rule.RecursionDesired,
                        order));
                }
            }
        }

        // Order by descending specificity (longest domain suffix / longest CIDR prefix) with config order tie-breaker.
        _domainRules = domainEntries
            .OrderByDescending(static e => e.NormalizedZone == "." ? 0 : e.Length)
            .ThenBy(static e => e.Order)
            .ToArray();

        _cidrRules = cidrEntries
            .OrderByDescending(static e => e.PrefixLength)
            .ThenBy(static e => e.Order)
            .ToArray();
    }

    /// <summary>
    /// Attempts to match <paramref name="normalizedQName"/> against configured domain suffix rules and reverse-IP CIDR rules.
    /// </summary>
    /// <param name="normalizedQName">Normalized lowercase FQDN being resolved.</param>
    /// <param name="matchedRule">When <see langword="true"/>, receives the highest-specificity matching routing target.</param>
    /// <returns><see langword="true"/> if a conditional routing rule applies; otherwise <see langword="false"/>.</returns>
    public bool TryMatch(string normalizedQName, out MatchedRoutingRule? matchedRule)
    {
        if (!HasRules || string.IsNullOrWhiteSpace(normalizedQName))
        {
            matchedRule = null;
            return false;
        }

        DomainRoutingEntry? bestDomain = null;
        if (_domainRules.Length > 0)
        {
            foreach (DomainRoutingEntry entry in _domainRules)
            {
                if (DnsNameUtil.IsSubdomainOrEqual(normalizedQName, entry.NormalizedZone))
                {
                    bestDomain = entry;
                    break;
                }
            }
        }

        CidrRoutingEntry? bestCidr = null;
        if (_cidrRules.Length > 0 &&
            TryParseReverseArpaIp(normalizedQName, out AddressFamily reverseFamily, out byte[] reverseBytes, out int coveredBits))
        {
            foreach (CidrRoutingEntry cidr in _cidrRules)
            {
                if (cidr.Family == reverseFamily &&
                    coveredBits >= cidr.PrefixLength &&
                    MatchesNetworkPrefix(reverseBytes, cidr.NetworkBytes, cidr.PrefixLength))
                {
                    bestCidr = cidr;
                    break;
                }
            }
        }

        // Prefer whichever match is more specific (or CIDR if domain specificity is equal/non-reverse).
        if (bestDomain is not null && bestCidr is not null)
        {
            if (bestDomain.ReverseArpaBits > bestCidr.PrefixLength)
            {
                matchedRule = bestDomain.ToMatch();
                return true;
            }

            matchedRule = bestCidr.ToMatch();
            return true;
        }

        if (bestDomain is not null)
        {
            matchedRule = bestDomain.ToMatch();
            return true;
        }

        if (bestCidr is not null)
        {
            matchedRule = bestCidr.ToMatch();
            return true;
        }

        matchedRule = null;
        return false;
    }

    /// <summary>
    /// Parses a bare IPv4/IPv6 address or CIDR notation (<c>IP/Prefix</c>) into masked big-endian network bytes.
    /// </summary>
    /// <param name="rawZone">Raw zone configuration value.</param>
    /// <param name="family">Parsed <see cref="AddressFamily"/>.</param>
    /// <param name="networkBytes">Masked big-endian address bytes (4 for IPv4, 16 for IPv6).</param>
    /// <param name="prefixLength">Prefix length (<c>0..32</c> for IPv4 or <c>0..128</c> for IPv6).</param>
    /// <param name="canonicalZone">Canonical printable CIDR representation.</param>
    /// <returns><see langword="true"/> if <paramref name="rawZone"/> is a valid IP or CIDR literal; otherwise <see langword="false"/>.</returns>
    public static bool TryParseIpCidr(
        string rawZone,
        out AddressFamily family,
        out byte[] networkBytes,
        out int prefixLength,
        out string canonicalZone)
    {
        family = AddressFamily.Unspecified;
        networkBytes = Array.Empty<byte>();
        prefixLength = 0;
        canonicalZone = string.Empty;

        if (string.IsNullOrWhiteSpace(rawZone))
        {
            return false;
        }

        string trimmed = rawZone.Trim();
        int slashIdx = trimmed.IndexOf('/');
        string ipPart = slashIdx >= 0 ? trimmed[..slashIdx] : trimmed;

        if (!IPAddress.TryParse(ipPart, out IPAddress? ip))
        {
            return false;
        }

        if (ip.IsIPv4MappedToIPv6)
        {
            ip = ip.MapToIPv4();
        }

        family = ip.AddressFamily;
        int maxBits = family == AddressFamily.InterNetwork ? 32 : 128;

        if (slashIdx >= 0)
        {
            string prefixText = trimmed[(slashIdx + 1)..];
            if (!int.TryParse(prefixText, NumberStyles.None, CultureInfo.InvariantCulture, out prefixLength) ||
                prefixLength < 0 ||
                prefixLength > maxBits)
            {
                return false;
            }
        }
        else
        {
            prefixLength = maxBits;
        }

        networkBytes = ip.GetAddressBytes();
        ApplyPrefixMask(networkBytes, prefixLength);
        canonicalZone = $"{new IPAddress(networkBytes)}/{prefixLength}";
        return true;
    }

    /// <summary>
    /// Decodes a normalized reverse DNS query name ending in <c>.in-addr.arpa</c> or <c>.ip6.arpa</c>
    /// back into padded big-endian address bytes and bit coverage length.
    /// </summary>
    /// <param name="normalizedQName">Normalized lowercase FQDN.</param>
    /// <param name="family">Decoded <see cref="AddressFamily"/>.</param>
    /// <param name="addressBytes">Big-endian 4-byte or 16-byte address array.</param>
    /// <param name="coveredBits">Number of leading network bits represented by the reverse labels (<c>8..32</c> or <c>4..128</c>).</param>
    /// <returns><see langword="true"/> if <paramref name="normalizedQName"/> is a valid reverse lookup name.</returns>
    public static bool TryParseReverseArpaIp(
        string normalizedQName,
        out AddressFamily family,
        out byte[] addressBytes,
        out int coveredBits)
    {
        family = AddressFamily.Unspecified;
        addressBytes = Array.Empty<byte>();
        coveredBits = 0;

        // Decode IPv4 reverse labels ("d.c.b.a.in-addr.arpa" -> a.b.c.d).
        const string ipv4Suffix = ".in-addr.arpa";
        if (normalizedQName.EndsWith(ipv4Suffix, StringComparison.Ordinal))
        {
            string hostPart = normalizedQName[..^ipv4Suffix.Length];
            if (string.IsNullOrEmpty(hostPart))
            {
                return false;
            }

            string[] labels = hostPart.Split('.');
            if (labels.Length is < 1 or > 4)
            {
                return false;
            }

            byte[] bytes = new byte[4];
            for (int i = 0; i < labels.Length; i++)
            {
                string lbl = labels[labels.Length - 1 - i];
                if (!byte.TryParse(lbl, NumberStyles.None, CultureInfo.InvariantCulture, out byte octet))
                {
                    return false;
                }
                bytes[i] = octet;
            }

            family = AddressFamily.InterNetwork;
            addressBytes = bytes;
            coveredBits = labels.Length * 8;
            return true;
        }

        // Decode IPv6 reverse nibble labels ("...ip6.arpa").
        const string ipv6Suffix = ".ip6.arpa";
        if (normalizedQName.EndsWith(ipv6Suffix, StringComparison.Ordinal))
        {
            string hostPart = normalizedQName[..^ipv6Suffix.Length];
            if (string.IsNullOrEmpty(hostPart))
            {
                return false;
            }

            string[] labels = hostPart.Split('.');
            if (labels.Length is < 1 or > 32)
            {
                return false;
            }

            byte[] bytes = new byte[16];
            for (int nibbleIdx = 0; nibbleIdx < labels.Length; nibbleIdx++)
            {
                string lbl = labels[labels.Length - 1 - nibbleIdx];
                if (lbl.Length != 1 || !TryParseHexNibble(lbl[0], out int nibble))
                {
                    return false;
                }

                int byteIdx = nibbleIdx >> 1;
                if ((nibbleIdx & 1) == 0)
                {
                    bytes[byteIdx] |= (byte)(nibble << 4);
                }
                else
                {
                    bytes[byteIdx] |= (byte)nibble;
                }
            }

            family = AddressFamily.InterNetworkV6;
            addressBytes = bytes;
            coveredBits = labels.Length * 4;
            return true;
        }

        return false;
    }

    /// <summary>Computes bit specificity if a normalized domain rule targets <c>.in-addr.arpa</c> or <c>.ip6.arpa</c>.</summary>
    private static int ComputeReverseArpaBitSpecificity(string normalizedZone) =>
        TryParseReverseArpaIp(normalizedZone, out _, out _, out int bits) ? bits : 0;

    /// <summary>Masks host bits beyond <paramref name="prefixLength"/> to zero in <paramref name="bytes"/>.</summary>
    private static void ApplyPrefixMask(byte[] bytes, int prefixLength)
    {
        int fullBytes = prefixLength / 8;
        int remBits = prefixLength % 8;

        if (fullBytes < bytes.Length)
        {
            if (remBits > 0)
            {
                byte mask = (byte)(0xFF << (8 - remBits));
                bytes[fullBytes] &= mask;
                fullBytes++;
            }

            for (int i = fullBytes; i < bytes.Length; i++)
            {
                bytes[i] = 0;
            }
        }
    }

    /// <summary>Checks whether <paramref name="candidateBytes"/> shares the leading <paramref name="prefixLength"/> bits of <paramref name="networkBytes"/>.</summary>
    private static bool MatchesNetworkPrefix(byte[] candidateBytes, byte[] networkBytes, int prefixLength)
    {
        int fullBytes = prefixLength / 8;
        for (int i = 0; i < fullBytes; i++)
        {
            if (candidateBytes[i] != networkBytes[i])
            {
                return false;
            }
        }

        int remBits = prefixLength % 8;
        if (remBits > 0)
        {
            byte mask = (byte)(0xFF << (8 - remBits));
            if ((candidateBytes[fullBytes] & mask) != networkBytes[fullBytes])
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Parses a single ASCII hexadecimal nibble character into <c>0..15</c>.</summary>
    private static bool TryParseHexNibble(char ch, out int value)
    {
        if (ch is >= '0' and <= '9') { value = ch - '0'; return true; }
        if (ch is >= 'a' and <= 'f') { value = (ch - 'a') + 10; return true; }
        if (ch is >= 'A' and <= 'F') { value = (ch - 'A') + 10; return true; }
        value = 0;
        return false;
    }

    /// <summary>Compiled domain/reverse-suffix routing rule entry.</summary>
    private sealed record DomainRoutingEntry(
        string NormalizedZone,
        int Length,
        int ReverseArpaBits,
        IReadOnlyList<IPEndPoint> Endpoints,
        bool BypassDnssecValidation,
        bool RecursionDesired,
        int Order)
    {
        /// <summary>Converts this compiled entry into an immutable <see cref="MatchedRoutingRule"/>.</summary>
        public MatchedRoutingRule ToMatch() =>
            new(NormalizedZone, Endpoints, BypassDnssecValidation, RecursionDesired);
    }

    /// <summary>Compiled IPv4/IPv6 CIDR reverse-DNS routing rule entry.</summary>
    private sealed record CidrRoutingEntry(
        string CanonicalZone,
        AddressFamily Family,
        byte[] NetworkBytes,
        int PrefixLength,
        IReadOnlyList<IPEndPoint> Endpoints,
        bool BypassDnssecValidation,
        bool RecursionDesired,
        int Order)
    {
        /// <summary>Converts this compiled entry into an immutable <see cref="MatchedRoutingRule"/>.</summary>
        public MatchedRoutingRule ToMatch() =>
            new(CanonicalZone, Endpoints, BypassDnssecValidation, RecursionDesired);
    }
}
