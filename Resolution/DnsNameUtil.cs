#nullable enable

using System.Globalization;
using System.IO;
using System.Text;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Resolution;

/// <summary>
/// Domain name normalization, zone-hierarchy comparison, RFC 1035/4343 label escaping/parsing,
/// and RFC 6672 DNAME prefix substitution utilities.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Provides consistent case-insensitive, IDNA-normalized, escape-canonicalized FQDN keys
/// for caching, bailiwick checking, compression suffix matching, and wire label serialization.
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
    /// Converts Unicode labels via IDNA (<see cref="IdnMapping"/>) and canonicalizes backslash/decimal escapes.
    /// </summary>
    /// <param name="domainName">Input domain name in wire-decoded text or user presentation syntax.</param>
    /// <returns>Canonicalized domain name string (<c>"."</c> for root).</returns>
    public static string NormalizeFqdn(string domainName)
    {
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
                    trimmed = new IdnMapping().GetAscii(trimmed);
                    break;
                }
            }
            return trimmed.ToLowerInvariant();
        }

        // Canonicalize backslash and \DDD decimal escapes (e.g., \065 -> a) via wire-label parsing so cache keys match wire identity.
        try
        {
            byte[][] labels = ParseWireLabels(trimmed);
            return labels.Length == 0 ? "." : BuildCanonicalSuffixKey(labels, 0);
        }
        catch (ArgumentException)
        {
            // Fallback for intentionally malformed strings passed during negative validation paths.
            if (trimmed.EndsWith('.') && !IsEscapedAt(trimmed, trimmed.Length - 1))
            {
                trimmed = trimmed[..^1];
            }
            return string.IsNullOrEmpty(trimmed) ? "." : trimmed.ToLowerInvariant();
        }
    }

    /// <summary>
    /// Determines whether <paramref name="child"/> is identical to or a descendant subdomain within <paramref name="parent"/>'s bailiwick.
    /// </summary>
    /// <param name="child">Candidate domain name to test.</param>
    /// <param name="parent">Ancestor zone cut or domain name.</param>
    /// <returns><see langword="true"/> if <paramref name="child"/> equals or falls inside <paramref name="parent"/>.</returns>
    public static bool IsSubdomainOrEqual(string child, string parent)
    {
        // Normalize both inputs first so trailing dots, case, and escapes compare deterministically.
        string c = NormalizeFqdn(child);
        string p = NormalizeFqdn(parent);
        if (p == ".") return true;
        if (c == ".") return false;
        if (c == p) return true;

        // Require the separating dot immediately before parent to be an unescaped label boundary.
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
        // Root has no parent.
        string d = NormalizeFqdn(domain);
        if (d == ".") return null;

        // Locate the leftmost unescaped dot separator.
        int dot = FindFirstUnescapedDot(d);
        return dot < 0 ? "." : d[(dot + 1)..];
    }

    /// <summary>
    /// Synthesizes a rewritten target domain name by applying an RFC 6672 <c>DNAME</c> substitution rule.
    /// </summary>
    /// <param name="qname">Original queried domain name strictly below <paramref name="dnameOwner"/>.</param>
    /// <param name="dnameOwner">Owner name of the <c>DNAME</c> record.</param>
    /// <param name="dnameTarget">Target domain specified in the <c>DNAME</c> RDATA.</param>
    /// <returns>Synthesized CNAME target domain name, validated against RFC 1035 wire length rules.</returns>
    public static string SubstituteDname(string qname, string dnameOwner, string dnameTarget)
    {
        // Normalize all inputs and enforce strict subdomain ownership per RFC 6672 §2.2.
        string q = NormalizeFqdn(qname);
        string o = NormalizeFqdn(dnameOwner);
        string t = NormalizeFqdn(dnameTarget);

        if (!IsStrictSubdomain(q, o))
        {
            throw new InvalidDataException($"DNAME owner '{o}' is not an ancestor of '{q}'.");
        }

        // Strip owner suffix, append DNAME target, and verify resulting wire encoding fits within 255 octets.
        string prefix = o == "." ? q : q[..^(o.Length + 1)];
        string substituted = t == "." ? prefix : $"{prefix}.{t}";
        _ = ParseWireLabels(substituted);
        return substituted;
    }

    /// <summary>
    /// Parses a presentation-format or wire-escaped domain name string into raw RFC 1035 byte labels.
    /// </summary>
    /// <param name="domainName">Domain name string to parse (must be non-null and non-empty).</param>
    /// <returns>Jagged byte array containing one raw octet sequence per DNS label (empty array for root <c>"."</c>).</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="domainName"/> is <see langword="null"/>.</exception>
    /// <exception cref="ArgumentException">Thrown on empty string, empty label (<c>..</c>), invalid escape, label &gt; 63 bytes, or wire length &gt; 255 bytes.</exception>
    public static byte[][] ParseWireLabels(string domainName)
    {
        // Reject null/empty inputs immediately and short-circuit root dot.
        if (domainName is null) throw new ArgumentNullException(nameof(domainName));
        string trimmed = domainName.Trim();
        if (trimmed.Length == 0) throw new ArgumentException("Domain name cannot be empty.", nameof(domainName));
        if (trimmed == ".") return Array.Empty<byte[]>();

        // Detect escape sequences or non-ASCII code points to apply IDNA normalization where appropriate.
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
            try
            {
                string withoutTrailing = trimmed.EndsWith('.') ? trimmed[..^1] : trimmed;
                if (string.IsNullOrEmpty(withoutTrailing)) return Array.Empty<byte[]>();
                trimmed = new IdnMapping().GetAscii(withoutTrailing);
            }
            catch (ArgumentException ex)
            {
                throw new ArgumentException($"Invalid IDN domain name '{domainName}': {ex.Message}", nameof(domainName), ex);
            }
        }

        // Walk characters incrementally, unescaping \DDD and \X escapes while enforcing 63B label & 255B total bounds.
        var labels = new List<byte[]>();
        var current = new List<byte>(64);
        int wireBytes = 1;

        for (int i = 0; i < trimmed.Length; i++)
        {
            char ch = trimmed[i];
            if (ch == '\\')
            {
                if (i + 1 >= trimmed.Length)
                {
                    throw new ArgumentException($"Dangling backslash escape in domain name '{domainName}'.", nameof(domainName));
                }

                if (i + 3 < trimmed.Length &&
                    IsAsciiDigit(trimmed[i + 1]) &&
                    IsAsciiDigit(trimmed[i + 2]) &&
                    IsAsciiDigit(trimmed[i + 3]))
                {
                    int val = ((trimmed[i + 1] - '0') * 100) + ((trimmed[i + 2] - '0') * 10) + (trimmed[i + 3] - '0');
                    if (val > 255)
                    {
                        throw new ArgumentException($"Invalid decimal escape '\\{val}' in '{domainName}'.", nameof(domainName));
                    }
                    current.Add((byte)val);
                    i += 3;
                }
                else
                {
                    char escaped = trimmed[++i];
                    if (escaped > 127)
                    {
                        throw new ArgumentException($"Non-ASCII escaped character in '{domainName}'.", nameof(domainName));
                    }
                    current.Add((byte)escaped);
                }

                if (current.Count > 63)
                {
                    throw new ArgumentException($"DNS label exceeds 63 bytes in '{domainName}'.", nameof(domainName));
                }
            }
            else if (ch == '.')
            {
                if (current.Count == 0)
                {
                    throw new ArgumentException($"Empty DNS label in '{domainName}'.", nameof(domainName));
                }

                wireBytes += 1 + current.Count;
                if (wireBytes > 255)
                {
                    throw new ArgumentException($"Encoded domain name '{domainName}' exceeds 255 bytes.", nameof(domainName));
                }

                labels.Add(current.ToArray());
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
                    throw new ArgumentException($"Non-ASCII character combined with escape syntax in '{domainName}'.", nameof(domainName));
                }

                current.Add((byte)ch);
                if (current.Count > 63)
                {
                    throw new ArgumentException($"DNS label exceeds 63 bytes in '{domainName}'.", nameof(domainName));
                }
            }
        }

        // Flush final trailing label if no trailing root dot ended the string.
        if (current.Count > 0)
        {
            wireBytes += 1 + current.Count;
            if (wireBytes > 255)
            {
                throw new ArgumentException($"Encoded domain name '{domainName}' exceeds 255 bytes.", nameof(domainName));
            }
            labels.Add(current.ToArray());
        }

        return labels.ToArray();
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
                // Lowercase ASCII A-Z and escape '.', '\\', space (<= 0x20), control chars, and non-printable bytes.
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

    /// <summary>
    /// Determines whether the character at <paramref name="index"/> is preceded by an odd number of backslashes.
    /// </summary>
    /// <param name="s">Input string.</param>
    /// <param name="index">Character position to check.</param>
    /// <returns><see langword="true"/> if the character is backslash-escaped.</returns>
    private static bool IsEscapedAt(string s, int index)
    {
        int backslashes = 0;
        for (int i = index - 1; i >= 0 && s[i] == '\\'; i--)
        {
            backslashes++;
        }
        return (backslashes & 1) == 1;
    }

    /// <summary>
    /// Finds the index of the first unescaped dot (<c>.</c>) in a string, skipping backslash escape pairs.
    /// </summary>
    /// <param name="s">Escaped domain name string.</param>
    /// <returns>Zero-based index of the first unescaped dot, or <c>-1</c> if none exists.</returns>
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

    /// <summary>
    /// Checks whether a UTF-16 character is an ASCII decimal digit (<c>'0'..'9'</c>).
    /// </summary>
    /// <param name="c">Character to evaluate.</param>
    /// <returns><see langword="true"/> if ASCII digit.</returns>
    private static bool IsAsciiDigit(char c) => c is >= '0' and <= '9';
}
