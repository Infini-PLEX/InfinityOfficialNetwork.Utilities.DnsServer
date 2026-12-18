#nullable enable

using InfinityOfficialNetwork.Utilities.DnsServer.Models;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;

/// <summary>
/// Callback delegate supplied to <see cref="IDnssecValidator"/> to fetch raw unvalidated DNSSEC chain records
/// (<c>DS</c> Type 43 and <c>DNSKEY</c> Type 48 with <c>DO=1</c>) via the active upstream resolution transport.
/// </summary>
/// <param name="qname">Normalized domain name to query.</param>
/// <param name="qtype">16-bit RR type (<c>43</c> for <c>DS</c> or <c>48</c> for <c>DNSKEY</c>).</param>
/// <param name="qclass">16-bit DNS class code (typically <c>1</c> = IN).</param>
/// <param name="cancellationToken">Budget/shutdown cancellation token.</param>
/// <returns>Raw <see cref="DnsMessage"/> obtained over TCP-only transport or cache without triggering recursive DNSSEC validation.</returns>
internal delegate Task<DnsMessage> DnssecRecordFetchAsync(
    string qname,
    ushort qtype,
    ushort qclass,
    CancellationToken cancellationToken);

/// <summary>
/// Validates resolved DNS messages against IANA Root Zone trust anchors, verifying chains of <c>DS</c>/<c>DNSKEY</c>,
/// <c>RRSIG</c> signatures, and <c>NSEC</c>/<c>NSEC3</c> authenticated denial-of-existence proofs.
/// </summary>
/// <remarks>
/// <para>
/// <b>Contract:</b> Implementations MUST never install or rely on OS certificate stores, MUST treat zones with valid
/// unsigned delegation proofs as <see cref="DnssecStatus.Insecure"/>, and MUST classify tampered/expired/missing-sig
/// signed zones as <see cref="DnssecStatus.Bogus"/>.
/// </para>
/// </remarks>
internal interface IDnssecValidator
{
    /// <summary>
    /// Evaluates the cryptographic authenticity of <paramref name="message"/> relative to <paramref name="originalSpec"/>.
    /// </summary>
    /// <param name="originalSpec">Normalized client query specification.</param>
    /// <param name="message">Resolved DNS message carrying answers, authorities, and DNSSEC RRs.</param>
    /// <param name="fetchRecordAsync">Non-validating transport callback for retrieving <c>DS</c> and <c>DNSKEY</c> chain links.</param>
    /// <param name="cancellationToken">Budget/shutdown cancellation token.</param>
    /// <returns>Computed <see cref="DnssecStatus"/> (<see cref="DnssecStatus.Secure"/>, <see cref="DnssecStatus.Insecure"/>, or <see cref="DnssecStatus.Bogus"/>).</returns>
    Task<DnssecStatus> ValidateMessageAsync(
        DnsQuerySpec originalSpec,
        DnsMessage message,
        DnssecRecordFetchAsync fetchRecordAsync,
        CancellationToken cancellationToken);

    /// <summary>
    /// Removes expired zone trust-anchor state entries from the validator's internal zone key cache.
    /// </summary>
    /// <returns>Count of expired zone trust entries removed.</returns>
    int ScrubExpiredZoneTrustStates();
}
