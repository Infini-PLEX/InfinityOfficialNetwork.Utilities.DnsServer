#nullable enable

using System.Net;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;

/// <summary>
/// Structured RDATA for IPv4 (<c>A</c>, Type 1) and IPv6 (<c>AAAA</c>, Type 28) host address resource records.
/// </summary>
/// <param name="Address">
/// The parsed IPv4 or IPv6 network address decoded from the 4-byte or 16-byte wire RDATA payload. Must not be <see langword="null"/>.
/// </param>
/// <remarks>
/// <para><b>Contract:</b> Immutable record preserving the exact <see cref="IPAddress"/> family parsed from wire RDATA or constructed for local/referral synthesis.</para>
/// </remarks>
internal sealed record AddressRecordData(IPAddress Address) : DnsRDataDetails;

/// <summary>
/// Structured RDATA for resource records whose entire payload is a single domain name
/// (<c>NS</c>=2, <c>MD</c>=3, <c>MF</c>=4, <c>CNAME</c>=5, <c>MB</c>=7, <c>MG</c>=8, <c>MR</c>=9, <c>PTR</c>=12, <c>DNAME</c>=39).
/// </summary>
/// <param name="TargetDomain">
/// The wire-decoded target domain name in canonical escaped text form (or <c>"."</c> for the root).
/// </param>
/// <remarks>
/// <para><b>Contract:</b> When re-serialized, compression is applied strictly per RFC 3597 §4 (compressed for RFC 1035 legacy types; uncompressed for modern types such as <c>DNAME</c>).</para>
/// </remarks>
internal sealed record DomainTargetRecordData(string TargetDomain) : DnsRDataDetails;

/// <summary>
/// Structured RDATA for resource records containing two consecutive domain names (<c>MINFO</c>=14, <c>RP</c>=17).
/// </summary>
/// <param name="First">The first domain name (mailbox/responsible person).</param>
/// <param name="Second">The second domain name (error mailbox/TXT pointer).</param>
/// <remarks>
/// <para><b>Contract:</b> Wire serializer applies compression for <c>MINFO</c> (14) and disables compression for <c>RP</c> (17) per RFC 3597 §4.</para>
/// </remarks>
internal sealed record TwoDomainRecordData(string First, string Second) : DnsRDataDetails;

/// <summary>
/// Structured RDATA for resource records pairing a 16-bit preference integer with a target domain name
/// (<c>MX</c>=15, <c>AFSDB</c>=18, <c>RT</c>=21, <c>KX</c>=36).
/// </summary>
/// <param name="Preference">16-bit unsigned preference/subtype value (lower values indicate higher priority for MX/RT/KX).</param>
/// <param name="TargetDomain">The target host domain name decoded from RDATA.</param>
/// <remarks>
/// <para><b>Contract:</b> Wire serializer compresses <paramref name="TargetDomain"/> only for <c>MX</c> (15) per RFC 3597 §4.</para>
/// </remarks>
internal sealed record PrefDomainRecordData(ushort Preference, string TargetDomain) : DnsRDataDetails;

/// <summary>
/// Structured RDATA for RFC 2782 <c>SRV</c> (Type 33) service location resource records.
/// </summary>
/// <param name="Priority">Priority of the target host (lower value = more preferred).</param>
/// <param name="Weight">Relative selection weight among records with equal priority.</param>
/// <param name="Port">TCP or UDP service port number on the target host.</param>
/// <param name="Target">Canonical hostname providing the service, always serialized uncompressed per RFC 2782.</param>
internal sealed record SrvRecordData(ushort Priority, ushort Weight, ushort Port, string Target) : DnsRDataDetails;

/// <summary>
/// Structured RDATA for RFC 3403 <c>NAPTR</c> (Type 35) Naming Authority Pointer resource records.
/// </summary>
/// <param name="Order">16-bit order controlling evaluation sequence.</param>
/// <param name="Preference">16-bit preference tiebreaker within the same <paramref name="Order"/>.</param>
/// <param name="Flags">Raw DNS character-string bytes (excluding the length octet) for NAPTR flags.</param>
/// <param name="Services">Raw DNS character-string bytes (excluding the length octet) for NAPTR service fields.</param>
/// <param name="Regexp">Raw DNS character-string bytes (excluding the length octet) for the rewrite regular expression.</param>
/// <param name="Replacement">Next domain name to query when the regular expression is empty, serialized uncompressed.</param>
internal sealed record NaptrRecordData(
    ushort Order,
    ushort Preference,
    byte[] Flags,
    byte[] Services,
    byte[] Regexp,
    string Replacement) : DnsRDataDetails;

/// <summary>
/// Structured RDATA for RFC 4034 <c>RRSIG</c> (Type 46) DNSSEC signature records.
/// </summary>
/// <param name="Header18">Exact 18-byte fixed RRSIG prefix containing Type Covered, Algorithm, Labels, Original TTL, Expiration, Inception, and Key Tag.</param>
/// <param name="Signer">Domain name of the zone signing key owner, serialized uncompressed per RFC 4034 §3.1.7.</param>
/// <param name="Signature">Raw cryptographic signature bytes following <paramref name="Signer"/>.</param>
internal sealed record RrsigRecordData(byte[] Header18, string Signer, byte[] Signature) : DnsRDataDetails;

/// <summary>
/// Structured RDATA for RFC 4034 <c>NSEC</c> (Type 47) authenticated denial-of-existence records.
/// </summary>
/// <param name="NextDomain">Next authoritative owner name in canonical DNS order, serialized uncompressed per RFC 4034 §4.1.1.</param>
/// <param name="TypeBitMaps">Encoded DNSSEC window block bitmaps indicating RR types present at the owner name.</param>
internal sealed record NsecRecordData(string NextDomain, byte[] TypeBitMaps) : DnsRDataDetails;

/// <summary>
/// Structured RDATA for RFC 9460 <c>SVCB</c> (Type 64) and <c>HTTPS</c> (Type 65) service binding records.
/// </summary>
/// <param name="Priority">SvcPriority value (0 indicates AliasMode; non-zero indicates ServiceMode).</param>
/// <param name="Target">TargetName domain name, serialized uncompressed per RFC 9460 §2.2.</param>
/// <param name="SvcParams">Raw wire-encoded SvcParam key/length/value payload bytes.</param>
internal sealed record SvcbRecordData(ushort Priority, string Target, byte[] SvcParams) : DnsRDataDetails;

/// <summary>
/// Structured RDATA for RFC 1035 <c>SOA</c> (Type 6) Start of Authority resource records.
/// </summary>
/// <param name="MName">Primary master nameserver domain name for the zone (compressible on wire).</param>
/// <param name="RName">Encoded responsible party email mailbox domain name (compressible on wire).</param>
/// <param name="Serial">Unsigned 32-bit zone serial number.</param>
/// <param name="Refresh">32-bit zone refresh interval in seconds.</param>
/// <param name="Retry">32-bit failed refresh retry interval in seconds.</param>
/// <param name="Expire">32-bit authority expiration upper bound in seconds.</param>
/// <param name="Minimum">32-bit negative caching ceiling in seconds per RFC 2308 §3/§5.</param>
internal sealed record SoaRecordData(
    string MName,
    string RName,
    uint Serial,
    uint Refresh,
    uint Retry,
    uint Expire,
    uint Minimum) : DnsRDataDetails;

/// <summary>
/// Structured RDATA for RFC 4034 <c>DS</c> (43), <c>CDS</c> (59), and <c>DLV</c> (32769) delegation signer records.
/// </summary>
/// <param name="KeyTag">16-bit key tag identifying the referenced child <c>DNSKEY</c>.</param>
/// <param name="Algorithm">DNSSEC signing algorithm number of the referenced <c>DNSKEY</c>.</param>
/// <param name="DigestType">Hash digest algorithm (<c>1</c>=SHA-1, <c>2</c>=SHA-256, <c>4</c>=SHA-384).</param>
/// <param name="Digest">Raw digest octets computed over canonical owner name and <c>DNSKEY</c> RDATA.</param>
internal sealed record DsRecordData(
    ushort KeyTag,
    byte Algorithm,
    byte DigestType,
    byte[] Digest) : DnsRDataDetails;

/// <summary>
/// Structured RDATA for RFC 4034 <c>DNSKEY</c> (48) and <c>CDNSKEY</c> (60) zone signing key records.
/// </summary>
/// <param name="Flags">16-bit key flags (<c>0x0100</c>=Zone Key, <c>0x0001</c>=SEP/KSK, <c>0x0080</c>=Revoked).</param>
/// <param name="Protocol">Protocol octet (must be <c>3</c> for DNSSEC).</param>
/// <param name="Algorithm">IANA DNSSEC cryptographic algorithm identifier.</param>
/// <param name="PublicKey">Raw algorithm-specific public key bytes (e.g., RFC 3110 RSA, RFC 6605 ECDSA, RFC 8080 Ed25519).</param>
/// <param name="ComputedKeyTag">16-bit key tag precomputed per RFC 4034 Appendix B from full DNSKEY RDATA.</param>
internal sealed record DnskeyRecordData(
    ushort Flags,
    byte Protocol,
    byte Algorithm,
    byte[] PublicKey,
    ushort ComputedKeyTag) : DnsRDataDetails;

/// <summary>
/// Structured RDATA for RFC 5155 <c>NSEC3</c> (50) hashed authenticated denial-of-existence records.
/// </summary>
/// <param name="HashAlgorithm">NSEC3 hash algorithm (<c>1</c>=SHA-1).</param>
/// <param name="Flags">8-bit NSEC3 flags (<c>0x01</c>=Opt-Out).</param>
/// <param name="Iterations">Additional hash iterations performed beyond the base digest.</param>
/// <param name="Salt">Raw salt octets appended to owner hashes.</param>
/// <param name="NextHashedOwnerName">Raw next hashed owner name digest octets in canonical Base32Hex order.</param>
/// <param name="TypeBitMaps">Encoded DNSSEC window block bitmaps indicating RR types present at the original owner name.</param>
internal sealed record Nsec3RecordData(
    byte HashAlgorithm,
    byte Flags,
    ushort Iterations,
    byte[] Salt,
    byte[] NextHashedOwnerName,
    byte[] TypeBitMaps) : DnsRDataDetails;
