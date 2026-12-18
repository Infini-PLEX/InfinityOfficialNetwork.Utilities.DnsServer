#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Caching;

/// <summary>
/// Ranks cache record trustworthiness per RFC 2181 §5.4.1 so lower-credibility data
/// (e.g., Additional section glue) cannot overwrite higher-credibility authoritative answers.
/// </summary>
/// <remarks>
/// <para><b>Contract:</b> Numeric ordering reflects strict precedence (<c>Authoritative &gt; AdditionalGlue</c>).</para>
/// </remarks>
internal enum CredibilityRank
{
    /// <summary>Lower-trust record harvested from Additional/glue hints.</summary>
    AdditionalGlue = 1,

    /// <summary>Higher-trust record obtained from authoritative or validated recursive answers.</summary>
    Authoritative = 2
}
