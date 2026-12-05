#nullable enable

using System.Globalization;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Protocol;

/// <summary>
/// Provides fast lookup and formatting helpers mapping standard DNS resource record types, classes,
/// and RCODE numeric identifiers to their IANA mnemonic names and parsing config mnemonics back to wire codes.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Supplies human-readable protocol names for structured logging and supports configuration parsing
/// for features such as <c>DummyKeepAliveQueryType</c>.
/// </para>
/// <para>
/// <b>Contract:</b> Thread-safe and allocation-minimal using frozen/static read-only dictionaries.
/// Unknown numeric codes format as <c>TYPE&lt;n&gt;</c>, <c>CLASS&lt;n&gt;</c>, or <c>RCODE(&lt;n&gt;)</c>.
/// </para>
/// </remarks>
internal static class DnsTypes
{
    private static readonly Dictionary<ushort, string> TypeToName = new()
    {
        [1] = "A",
        [2] = "NS",
        [3] = "MD",
        [4] = "MF",
        [5] = "CNAME",
        [6] = "SOA",
        [7] = "MB",
        [8] = "MG",
        [9] = "MR",
        [10] = "NULL",
        [11] = "WKS",
        [12] = "PTR",
        [13] = "HINFO",
        [14] = "MINFO",
        [15] = "MX",
        [16] = "TXT",
        [17] = "RP",
        [18] = "AFSDB",
        [21] = "RT",
        [28] = "AAAA",
        [29] = "LOC",
        [33] = "SRV",
        [35] = "NAPTR",
        [36] = "KX",
        [37] = "CERT",
        [39] = "DNAME",
        [41] = "OPT",
        [43] = "DS",
        [44] = "SSHFP",
        [46] = "RRSIG",
        [47] = "NSEC",
        [48] = "DNSKEY",
        [50] = "NSEC3",
        [51] = "NSEC3PARAM",
        [52] = "TLSA",
        [53] = "SMIMEA",
        [59] = "CDS",
        [60] = "CDNSKEY",
        [61] = "OPENPGPKEY",
        [62] = "CSYNC",
        [63] = "ZONEMD",
        [64] = "SVCB",
        [65] = "HTTPS",
        [99] = "SPF",
        [108] = "EUI48",
        [109] = "EUI64",
        [249] = "TKEY",
        [250] = "TSIG",
        [251] = "IXFR",
        [252] = "AXFR",
        [253] = "MAILB",
        [254] = "MAILA",
        [255] = "ANY",
        [256] = "URI",
        [257] = "CAA",
        [32769] = "DLV"
    };

    private static readonly Dictionary<string, ushort> NameToType = BuildReverseMap();

    /// <summary>
    /// Builds the case-insensitive reverse mapping from IANA RR type mnemonics to 16-bit numeric wire codes.
    /// </summary>
    /// <returns>Dictionary indexed by uppercase mnemonic string.</returns>
    private static Dictionary<string, ushort> BuildReverseMap()
    {
        // Invert TypeToName once at startup using case-insensitive ordinal string keys.
        var reverse = new Dictionary<string, ushort>(TypeToName.Count, StringComparer.OrdinalIgnoreCase);
        foreach (KeyValuePair<ushort, string> kvp in TypeToName)
        {
            reverse[kvp.Value] = kvp.Key;
        }
        return reverse;
    }

    /// <summary>
    /// Formats a 16-bit DNS RR type code into its standard mnemonic (e.g., <c>A</c>, <c>AAAA</c>, <c>NS</c>)
    /// or <c>TYPE&lt;code&gt;</c> when unassigned.
    /// </summary>
    /// <param name="rrType">16-bit unsigned resource record type.</param>
    /// <returns>Display string representing the RR type.</returns>
    public static string FormatRecordType(ushort rrType) =>
        TypeToName.TryGetValue(rrType, out string? name) ? name : $"TYPE{rrType}";

    /// <summary>
    /// Parses a DNS RR type mnemonic (e.g., <c>"NS"</c>, <c>"A"</c>, <c>"SOA"</c>), decimal code, or RFC 3597 <c>"TYPE&lt;n&gt;"</c> literal.
    /// </summary>
    /// <param name="value">Input configuration or presentation string.</param>
    /// <param name="rrType">When successful, receives the parsed 16-bit record type code.</param>
    /// <returns><see langword="true"/> if parsing succeeded; otherwise <see langword="false"/>.</returns>
    public static bool TryParseRecordType(string? value, out ushort rrType)
    {
        rrType = 0;
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        string trimmed = value.Trim();

        // Check known IANA mnemonic dictionary first.
        if (NameToType.TryGetValue(trimmed, out rrType))
        {
            return true;
        }

        // Support RFC 3597 generic TYPE<N> syntax.
        if (trimmed.StartsWith("TYPE", StringComparison.OrdinalIgnoreCase))
        {
            return ushort.TryParse(trimmed.AsSpan(4), NumberStyles.None, CultureInfo.InvariantCulture, out rrType) &&
                   rrType != 0;
        }

        // Also accept raw unsigned numeric literals (excluding reserved TYPE0).
        return ushort.TryParse(trimmed, NumberStyles.None, CultureInfo.InvariantCulture, out rrType) &&
               rrType != 0;
    }

    /// <summary>
    /// Formats a 16-bit DNS class code into its standard mnemonic (<c>IN</c>, <c>CH</c>, <c>HS</c>, <c>NONE</c>, <c>ANY</c>, or <c>CLASS&lt;n&gt;</c>).
    /// </summary>
    /// <param name="qclass">16-bit unsigned DNS class.</param>
    /// <returns>Formatted class mnemonic string.</returns>
    public static string FormatClass(ushort qclass) => qclass switch
    {
        1 => "IN",
        3 => "CH",
        4 => "HS",
        254 => "NONE",
        255 => "ANY",
        _ => $"CLASS{qclass}"
    };

    /// <summary>
    /// Formats a 12-bit effective DNS RCODE into its IANA mnemonic name or <c>RCODE(&lt;n&gt;)</c>.
    /// </summary>
    /// <param name="rcode">Effective response code combining base header bits and EDNS extended RCODE.</param>
    /// <returns>Formatted RCODE string.</returns>
    public static string FormatRCode(uint rcode) => rcode switch
    {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        16 => "BADVERS",
        _ => $"RCODE({rcode})"
    };
}
