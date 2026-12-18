#nullable enable

using System.Buffers.Binary;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;

internal sealed partial class DnssecValidator
{
    /// <summary>Logs DNSSEC validation failure caused by a missing RRSIG in a signed zone.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC validation failed (Bogus): missing RRSIG for ({Owner}, {RecordType}) under {Status} zone '{Zone}'.")]
    private partial void LogMissingRrsig(string owner, string recordType, DnssecStatus status, string zone);

    /// <summary>Logs successful verification of a wildcard-synthesized RRSet signature and its non-existence proof.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "Verified wildcard-synthesized RRSet signature for '{Owner}' (RRSIG.Labels={Labels}, WildcardSource='{WildcardSource}').")]
    private partial void LogWildcardSignatureVerified(string owner, byte labels, string wildcardSource);

    /// <summary>Logs DNSSEC failure when a wildcard-synthesized answer lacks a valid NSEC/NSEC3 non-existence proof.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC validation failed (Bogus): wildcard synthesis NSEC/NSEC3 proof missing or invalid for '{Owner}' under zone '{Zone}'.")]
    private partial void LogWildcardProofFailed(string owner, string zone);

    /// <summary>Logs completion of DNSSEC validation for a positive response.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "DNSSEC positive validation completed for '{QName}' {QType} => {Status}.")]
    private partial void LogPositiveValidationCompleted(string qname, string qtype, DnssecStatus status);

    /// <summary>Logs negative validation failure when zone chain trust failed.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC negative validation failed (Bogus): chain trust for zone '{Zone}' is {Status}.")]
    private partial void LogNegativeChainTrustFailed(string zone, DnssecStatus status);

    /// <summary>Logs negative validation failure when SOA RRSIG verification failed.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC negative validation failed (Bogus): invalid or missing RRSIG on SOA for '{Zone}'.")]
    private partial void LogNegativeSoaSigFailed(string zone);

    /// <summary>Logs negative validation failure when neither NSEC nor NSEC3 records were provided in a signed zone.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC negative validation failed (Bogus): no NSEC or NSEC3 proof present for signed zone '{Zone}'.")]
    private partial void LogNegativeNoProofPresent(string zone);

    /// <summary>Logs RRSIG verification failure on an Authority NSEC RRSet.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC NSEC signature verification failed for '{Owner}' in zone '{Zone}'.")]
    private partial void LogNsecSigFailed(string owner, string zone);

    /// <summary>Logs failure when signed NSEC records fail to prove NXDOMAIN or NODATA.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC NSEC denial proof did not cover ({QName}, {QType}, NxDomain={IsNxDomain}) in zone '{Zone}'.")]
    private partial void LogNsecCoverageFailed(string qname, string qtype, bool isNxDomain, string zone);

    /// <summary>Logs RRSIG verification failure on an Authority NSEC3 RRSet.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC NSEC3 signature verification failed for '{Owner}' in zone '{Zone}'.")]
    private partial void LogNsec3SigFailed(string owner, string zone);

    /// <summary>Logs failure when signed NSEC3 records fail to prove NXDOMAIN or NODATA.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC NSEC3 denial proof failed for ({QName}, {QType}, NxDomain={IsNxDomain}) in zone '{Zone}'.")]
    private partial void LogNsec3CoverageFailed(string qname, string qtype, bool isNxDomain, string zone);

    /// <summary>Logs rejection of an RRSIG whose Signer field is not an ancestor of the RRSet owner.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "Rejected RRSIG for '{Owner}' with non-ancestor Signer '{Signer}'.")]
    private partial void LogNonAncestorSigner(string owner, string signer);

    /// <summary>Logs failure when no candidate RRSIG cryptographically verifies an RRSet.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC verification failed (Bogus): no valid RRSIG verified for ({Owner}, {RecordType}).")]
    private partial void LogNoValidRrsig(string owner, string recordType);

    /// <summary>Logs root trust anchor bootstrap failure when root DNSKEYs or RRSIGs are missing.</summary>
    [LoggerMessage(Level = LogLevel.Error, Message = "DNSSEC root DNSKEY bootstrap failed: root returned Keys={KeyCount}, RRSIGs={SigCount}.")]
    private partial void LogRootBootstrapEmpty(int keyCount, int sigCount);

    /// <summary>Logs root trust anchor bootstrap failure when no root DNSKEY matches hardcoded IANA KSK DS hashes.</summary>
    [LoggerMessage(Level = LogLevel.Error, Message = "DNSSEC root DNSKEY bootstrap failed: no root DNSKEY matched IANA KSK trust anchors (20326/38696).")]
    private partial void LogRootAnchorMismatch();

    /// <summary>Logs root trust anchor bootstrap failure when self-signing root DNSKEY RRSIG verification fails.</summary>
    [LoggerMessage(Level = LogLevel.Error, Message = "DNSSEC root DNSKEY RRSet failed cryptographic RRSIG verification.")]
    private partial void LogRootDnskeyRrsigFailed();

    /// <summary>Logs successful root zone DNSKEY validation and caching against hardcoded IANA trust anchors.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "Validated IANA Root Zone DNSKEY trust chain ({KeyCount} keys, TTL={Ttl}s).")]
    private partial void LogRootTrustValidated(int keyCount, uint ttl);

    /// <summary>Logs RRSIG verification failure on a child zone DS RRSet.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC DS RRSIG verification failed for child zone '{ChildZone}' under '{ParentZone}'.")]
    private partial void LogChildDsSigFailed(string childZone, string parentZone);

    /// <summary>Logs missing child DNSKEY/RRSIG when parent publishes DS records.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC child zone '{ChildZone}' has DS in parent but missing DNSKEY/RRSIG.")]
    private partial void LogChildMissingDnskey(string childZone);

    /// <summary>Logs failure when no child DNSKEY digest matches any parent DS record.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC DS digest mismatch for child zone '{ChildZone}' (none of {KeyCount} DNSKEYs matched {DsCount} DS).")]
    private partial void LogChildDsDigestMismatch(string childZone, int keyCount, int dsCount);

    /// <summary>Logs failure when child DNSKEY RRSet RRSIG verification fails against SEP keys.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC child DNSKEY RRSet RRSIG verification failed for zone '{ChildZone}'.")]
    private partial void LogChildDnskeySigFailed(string childZone);

    /// <summary>Logs successful child DS-to-DNSKEY chain verification.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "DNSSEC DS->DNSKEY trust verified for zone '{ChildZone}' ({KeyCount} keys, TTL={Ttl}s).")]
    private partial void LogChildTrustVerified(string childZone, int keyCount, uint ttl);

    /// <summary>Logs verified transition to Insecure at an unsigned delegation boundary.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "DNSSEC verified unsigned delegation (Insecure) at '{ChildZone}' via parent '{ParentZone}'.")]
    private partial void LogUnsignedDelegationVerified(string childZone, string parentZone);

    /// <summary>Logs verified intra-zone CNAME/DNAME alias on a DS check inside a signed parent zone.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "DNSSEC verified intra-zone CNAME/DNAME alias at '{ChildName}' under signed parent '{ParentZone}'.")]
    private partial void LogIntraZoneAliasVerified(string childName, string parentZone);

    /// <summary>Logs failure when neither DS, intra-zone alias, nor valid denial-of-existence verified for a child zone.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC DS denial proof failed for '{ChildZone}' under signed parent '{ParentZone}'.")]
    private partial void LogChildDsDenialFailed(string childZone, string parentZone);

    /// <summary>Logs rejection of an RRSIG outside its inception/expiration validity window.</summary>
    [LoggerMessage(Level = LogLevel.Debug, Message = "RRSIG expired or not yet valid (KeyTag={KeyTag}, Signer={Signer}).")]
    private partial void LogRrsigTimestampInvalid(ushort keyTag, string signer);

    /// <summary>Logs an unexpected exception during DNSSEC chain-of-trust resolution.</summary>
    [LoggerMessage(Level = LogLevel.Warning, Message = "DNSSEC chain validation encountered unexpected error for zone '{Zone}'.")]
    private partial void LogChainValidationUnexpectedError(Exception ex, string zone);
}
