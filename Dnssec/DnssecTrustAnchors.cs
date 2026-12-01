#nullable enable

using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;

/// <summary>
/// Provides hardcoded IANA DNSSEC Root Zone Key Signing Key (KSK) <c>DS</c> trust anchors
/// (KSK-2017 key tag <c>20326</c> and KSK-2024 key tag <c>38696</c>) for root validation without external certificate stores.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Anchors the top-down DNSSEC chain of trust at the DNS root (<c>"."</c>) using public IANA root DS digests.
/// </para>
/// <para>
/// <b>Contract:</b> Immutable read-only collection of SHA-256 (<c>DigestType=2</c>), Algorithm 8 (<c>RSASHA256</c>) <see cref="DsRecordData"/> entries.
/// </para>
/// </remarks>
internal static class DnssecTrustAnchors
{
    /// <summary>
    /// Official IANA Root Zone KSK trust anchors (KSK-2017 key tag 20326 and KSK-2024 key tag 38696).
    /// </summary>
    public static IReadOnlyList<DsRecordData> RootDsAnchors { get; } =
    [
        // IANA KSK-2017 (Key Tag 20326, Alg 8 RSASHA256, DigestType 2 SHA-256)
        new DsRecordData(
            KeyTag: 20326,
            Algorithm: 8,
            DigestType: 2,
            Digest: Convert.FromHexString("E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D")),

        // IANA KSK-2024 (Key Tag 38696, Alg 8 RSASHA256, DigestType 2 SHA-256)
        new DsRecordData(
            KeyTag: 38696,
            Algorithm: 8,
            DigestType: 2,
            Digest: Convert.FromHexString("683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"))
    ];
}
