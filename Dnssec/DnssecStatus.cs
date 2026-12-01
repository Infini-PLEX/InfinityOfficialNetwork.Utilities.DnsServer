#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;

/// <summary>
/// Represents the DNSSEC cryptographic validation outcome of a DNS message or cached RRSet per RFC 4033 §5.
/// </summary>
/// <remarks>
/// <para><b>Purpose:</b> Governs wire <c>AD</c> bit signaling (<see cref="Secure"/>) and <c>SERVFAIL</c> blocking (<see cref="Bogus"/>).</para>
/// </remarks>
internal enum DnssecStatus
{
    /// <summary>Validation has not been performed or could not complete due to indeterminate network/state.</summary>
    Indeterminate = 0,

    /// <summary>Authenticated delegation opt-out or unsigned zone proven via signed parent <c>NSEC</c>/<c>NSEC3</c>; served with <c>AD=0</c>.</summary>
    Insecure = 1,

    /// <summary>Cryptographically verified from an IANA root trust anchor down to the RRSet signatures or denial proofs; eligible for <c>AD=1</c>.</summary>
    Secure = 2,

    /// <summary>Cryptographic signature, digest, timestamp, or authenticated denial proof failed verification; triggers <c>SERVFAIL</c> unless <c>CD=1</c>.</summary>
    Bogus = 3
}
