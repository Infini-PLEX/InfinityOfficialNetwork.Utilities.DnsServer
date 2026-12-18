#nullable enable

using System.Globalization;
using System.Text;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

/// <summary>
/// Domain name normalization, zone-hierarchy comparison, non-throwing RFC 1035/4343 label parsing/escaping,
/// and RFC 6672 DNAME prefix substitution utilities.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Provides consistent case-insensitive, IDNA-normalized, escape-canonicalized FQDN keys
/// for caching, bailiwick checking, compression suffix matching, and wire label serialization without
/// throwing exceptions on malformed domain inputs.
/// </para>
/// <para>
/// <b>Contract:</b> All methods are pure, stateless, and thread-safe. Wire labels strictly enforce RFC 1035
/// size constraints (max 63 bytes per label; max 255 wire bytes per domain name including root null octet).
/// </para>
/// </remarks>
internal static class DnsNameUtil
{
    /// <summary>
    /// Normalizes a domain name into lowercase canonical FQDN form without a trailing dot (or <c>"."</c> for the DNS root).
    /// Converts Unicode labels via IDNA (<see cref="IdnMapping"/>) and canonicalizes backslash/decimal escapes without throwing.
    /// </summary>
    /// <param name="domainName">Input domain name in wire-decoded text or user presentation syntax.</param>
    /// <returns>Canonicalized domain name string (<c>"."</c> for root).</returns>
    public static string NormalizeFqdn(string domainName)
    {
        if (string.IsNullOrWhiteSpace(domainName)) return ".";

        // Collapse blank/root names directly to the canonical root indicator ".".
        string trimmed = domainName.Trim();
        if (trimmed is "" or ".") return ".";

        // Fast path for ordinary unescaped names: strip single trailing dot, apply Punycode if non-ASCII, and lowercase.
        if (trimmed.IndexOf('\\') < 0)
        {
            if (trimmed.EndsWith('.')) trimmed = trimmed[..^1];
            if (string.IsNullOrEmpty(trimmed)) return ".";

            foreach (char c in trimmed)
            {
                if (c > 127)
                {
                    if (TryGetAsciiIdn(trimmed, out string ascii))
                    {
                        trimmed = ascii;
                    }
                    break;
                }
            }
            return trimmed.ToLowerInvariant();
        }

        // Canonicalize backslash and \DDD decimal escapes via non-throwing TryParseWireLabels so cache keys match wire identity.
        if (TryParseWireLabels(trimmed, out byte[][] labels, out _))
        {
            return labels.Length == 0 ? "." : BuildCanonicalSuffixKey(labels, 0);
        }

        if (trimmed.EndsWith('.') && !IsEscapedAt(trimmed, trimmed.Length - 1))
        {
            trimmed = trimmed[..^1];
        }
        return string.IsNullOrEmpty(trimmed) ? "." : trimmed.ToLowerInvariant();
    }

    /// <summary>
    /// Determines whether <paramref name="child"/> is identical to or a descendant subdomain within <paramref name="parent"/>'s bailiwick.
    /// </summary>
    /// <param name="child">Candidate domain name to test.</param>
    /// <param name="parent">Ancestor zone cut or domain name.</param>
    /// <returns><see langword="true"/> if <paramref name="child"/> equals or falls inside <paramref name="parent"/>.</returns>
    public static bool IsSubdomainOrEqual(string child, string parent)
    {
        string c = NormalizeFqdn(child);
        string p = NormalizeFqdn(parent);
        if (p == ".") return true;
        if (c == ".") return false;
        if (c == p) return true;

        return c.EndsWith("." + p, StringComparison.Ordinal) &&
               !IsEscapedAt(c, c.Length - p.Length - 1);
    }

    /// <summary>
    /// Determines whether <paramref name="child"/> is a strict proper descendant of <paramref name="parent"/>.
    /// </summary>
    /// <param name="child">Candidate subdomain name.</param>
    /// <param name="parent">Parent zone name.</param>
    /// <returns><see langword="true"/> if <paramref name="child"/> is strictly below <paramref name="parent"/>.</returns>
    public static bool IsStrictSubdomain(string child, string parent)
    {
        string c = NormalizeFqdn(child);
        string p = NormalizeFqdn(parent);
        return c != p && IsSubdomainOrEqual(c, p);
    }

    /// <summary>
    /// Computes the immediate parent domain name by removing the leftmost unescaped label, or returns <see langword="null"/> for root (<c>"."</c>).
    /// </summary>
    /// <param name="domain">Target domain name.</param>
    /// <returns>Parent domain string, <c>"."</c> for top-level labels, or <see langword="null"/> when already root.</returns>
    public static string? GetParentDomain(string domain)
    {
        string d = NormalizeFqdn(domain);
        if (d == ".") return null;

        int dot = FindFirstUnescapedDot(d);
        return dot < 0 ? "." : d[(dot + 1)..];
    }

    /// <summary>
    /// Attempts to synthesize a rewritten target domain name by applying an RFC 6672 <c>DNAME</c> substitution rule
    /// without throwing exceptions if ownership or wire length bounds fail.
    /// </summary>
    /// <param name="qname">Original queried domain name strictly below <paramref name="dnameOwner"/>.</param>
    /// <param name="dnameOwner">Owner name of the <c>DNAME</c> record.</param>
    /// <param name="dnameTarget">Target domain specified in the <c>DNAME</c> RDATA.</param>
    /// <param name="substituted">When <see langword="true"/>, receives the valid synthesized CNAME target.</param>
    /// <param name="error">When <see langword="false"/>, receives a diagnostic reason.</param>
    /// <returns><see langword="true"/> if substitution succeeded within RFC 1035 bounds; otherwise <see langword="false"/>.</returns>
    public static bool TrySubstituteDname(
        string qname,
        string dnameOwner,
        string dnameTarget,
        out string substituted,
        out string? error)
    {
        string q = NormalizeFqdn(qname);
        string o = NormalizeFqdn(dnameOwner);
        string t = NormalizeFqdn(dnameTarget);

        if (!IsStrictSubdomain(q, o))
        {
            substituted = string.Empty;
            error = $"DNAME owner '{o}' is not an ancestor of '{q}'.";
            return false;
        }

        string prefix = o == "." ? q : q[..^(o.Length + 1)];
        string candidate = t == "." ? prefix : $"{prefix}.{t}";
        if (!TryParseWireLabels(candidate, out _, out error))
        {
            substituted = string.Empty;
            return false;
        }

        substituted = candidate;
        error = null;
        return true;
    }

    /// <summary>
    /// Parses a presentation-format or wire-escaped domain name string into raw RFC 1035 byte labels without throwing.
    /// </summary>
    /// <param name="domainName">Domain name string to parse.</param>
    /// <param name="labels">When <see langword="true"/>, receives one raw octet sequence per DNS label (empty array for <c>"."</c>).</param>
    /// <param name="error">When <see langword="false"/>, receives a diagnostic validation failure reason.</param>
    /// <returns><see langword="true"/> when <paramref name="domainName"/> is valid per RFC 1035; otherwise <see langword="false"/>.</returns>
    public static bool TryParseWireLabels(string? domainName, out byte[][] labels, out string? error)
    {
        labels = Array.Empty<byte[]>();

        if (string.IsNullOrWhiteSpace(domainName))
        {
            error = "Domain name cannot be null or empty.";
            return false;
        }

        string trimmed = domainName.Trim();
        if (trimmed == ".")
        {
            error = null;
            return true;
        }

        bool hasBackslash = trimmed.IndexOf('\\') >= 0;
        bool hasNonAscii = false;
        foreach (char c in trimmed)
        {
            if (c > 127)
            {
                hasNonAscii = true;
                break;
            }
        }

        if (!hasBackslash && hasNonAscii)
        {
            string withoutTrailing = trimmed.EndsWith('.') ? trimmed[..^1] : trimmed;
            if (string.IsNullOrEmpty(withoutTrailing))
            {
                error = null;
                return true;
            }

            if (!TryGetAsciiIdn(withoutTrailing, out string ascii))
            {
                error = $"Invalid IDN domain name '{domainName}'.";
                return false;
            }
            trimmed = ascii;
        }

        var parsedLabels = new List<byte[]>();
        var current = new List<byte>(64);
        int wireBytes = 1;

        for (int i = 0; i < trimmed.Length; i++)
        {
            char ch = trimmed[i];
            if (ch == '\\')
            {
                if (i + 1 >= trimmed.Length)
                {
                    error = $"Dangling backslash escape in domain name '{domainName}'.";
                    return false;
                }

                if (i + 3 < trimmed.Length &&
                    IsAsciiDigit(trimmed[i + 1]) &&
                    IsAsciiDigit(trimmed[i + 2]) &&
                    IsAsciiDigit(trimmed[i + 3]))
                {
                    int val = ((trimmed[i + 1] - '0') * 100) + ((trimmed[i + 2] - '0') * 10) + (trimmed[i + 3] - '0');
                    if (val > 255)
                    {
                        error = $"Invalid decimal escape '\\{val}' in '{domainName}'.";
                        return false;
                    }
                    current.Add((byte)val);
                    i += 3;
                }
                else
                {
                    char escaped = trimmed[++i];
                    if (escaped > 127)
                    {
                        error = $"Non-ASCII escaped character in '{domainName}'.";
                        return false;
                    }
                    current.Add((byte)escaped);
                }

                if (current.Count > 63)
                {
                    error = $"DNS label exceeds 63 bytes in '{domainName}'.";
                    return false;
                }
            }
            else if (ch == '.')
            {
                if (current.Count == 0)
                {
                    error = $"Empty DNS label in '{domainName}'.";
                    return false;
                }

                wireBytes += 1 + current.Count;
                if (wireBytes > 255)
                {
                    error = $"Encoded domain name '{domainName}' exceeds 255 bytes.";
                    return false;
                }

                parsedLabels.Add(current.ToArray());
                current.Clear();

                if (i == trimmed.Length - 1)
                {
                    break;
                }
            }
            else
            {
                if (ch > 127)
                {
                    error = $"Non-ASCII character combined with escape syntax in '{domainName}'.";
                    return false;
                }

                current.Add((byte)ch);
                if (current.Count > 63)
                {
                    error = $"DNS label exceeds 63 bytes in '{domainName}'.";
                    return false;
                }
            }
        }

        if (current.Count > 0)
        {
            wireBytes += 1 + current.Count;
            if (wireBytes > 255)
            {
                error = $"Encoded domain name '{domainName}' exceeds 255 bytes.";
                return false;
            }
            parsedLabels.Add(current.ToArray());
        }

        labels = parsedLabels.ToArray();
        error = null;
        return true;
    }

    /// <summary>
    /// Formats a label suffix slice starting at <paramref name="startIndex"/> into a canonical lowercase, escaped string
    /// for wire compression suffix indexing and escaped name canonicalization.
    /// </summary>
    /// <param name="labels">Pre-parsed raw label byte arrays.</param>
    /// <param name="startIndex">Zero-based index of the leftmost label to include in the key.</param>
    /// <returns>Canonical escaped suffix string (whitespace/control bytes encoded as <c>\DDD</c> including space <c>\032</c>).</returns>
    public static string BuildCanonicalSuffixKey(byte[][] labels, int startIndex)
    {
        var sb = new StringBuilder();
        for (int i = startIndex; i < labels.Length; i++)
        {
            if (i > startIndex) sb.Append('.');
            foreach (byte b in labels[i])
            {
                byte lower = b is >= (byte)'A' and <= (byte)'Z' ? (byte)(b + 32) : b;
                if (lower is (byte)'.' or (byte)'\\')
                {
                    sb.Append('\\').Append((char)lower);
                }
                else if (lower <= 0x20 || lower >= 0x7F)
                {
                    sb.Append('\\').Append(lower.ToString("D3", CultureInfo.InvariantCulture));
                }
                else
                {
                    sb.Append((char)lower);
                }
            }
        }
        return sb.ToString();
    }

    /// <summary>Attempts IDNA conversion via BCL <see cref="IdnMapping"/> without escaping exceptions on malformed IDN.</summary>
    private static bool TryGetAsciiIdn(string value, out string ascii)
    {
        try
        {
            ascii = new IdnMapping().GetAscii(value);
            return true;
        }
        catch (ArgumentException)
        {
            ascii = value;
            return false;
        }
    }

    /// <summary>Determines whether the character at <paramref name="index"/> is preceded by an odd number of backslashes.</summary>
    private static bool IsEscapedAt(string s, int index)
    {
        int backslashes = 0;
        for (int i = index - 1; i >= 0 && s[i] == '\\'; i--)
        {
            backslashes++;
        }
        return (backslashes & 1) == 1;
    }

    /// <summary>Finds the index of the first unescaped dot (<c>.</c>) in a string, skipping backslash escape pairs.</summary>
    private static int FindFirstUnescapedDot(string s)
    {
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] == '\\')
            {
                i++;
                continue;
            }
            if (s[i] == '.')
            {
                return i;
            }
        }
        return -1;
    }

    /// <summary>Checks whether a UTF-16 character is an ASCII decimal digit (<c>'0'..'9'</c>).</summary>
    private static bool IsAsciiDigit(char c) => c is >= '0' and <= '9';
}
