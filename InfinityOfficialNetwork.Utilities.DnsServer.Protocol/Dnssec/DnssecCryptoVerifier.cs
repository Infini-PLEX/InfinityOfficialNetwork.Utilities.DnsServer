#nullable enable

using System.Buffers.Binary;
using System.Security.Cryptography;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;

/// <summary>
/// Performs DNSSEC cryptographic <c>DS</c> digest comparisons and <c>RRSIG</c> signature verification
/// using .NET 10 first-party <see cref="System.Security.Cryptography"/> primitives (<see cref="RSA"/>,
/// <see cref="ECDsa"/>, <see cref="SHA1"/>, <see cref="SHA256"/>, <see cref="SHA384"/>) and <see cref="Ed25519Verifier"/>.
/// Never accesses OS certificate stores.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Verifies <c>DS -&gt; DNSKEY</c> cryptographic bindings (RFC 4034 §5) and <c>DNSKEY -&gt; RRSIG</c>
/// signatures for RSA (5/7/8/10), ECDSA P-256/P-384 (13/14), and Ed25519 (15).
/// </para>
/// <para>
/// <b>Contract:</b> Thread-safe and stateless; returns <see langword="false"/> safely on malformed key blobs
/// or mismatched signatures without leaking exceptions.
/// </para>
/// </remarks>
internal static class DnssecCryptoVerifier
{
    /// <summary>
    /// Determines whether the given DNSSEC signing algorithm identifier is cryptographically supported by this validator.
    /// </summary>
    /// <param name="algorithm">IANA DNSSEC algorithm number from <c>DS</c>/<c>DNSKEY</c>/<c>RRSIG</c>.</param>
    /// <returns><see langword="true"/> for supported RSA (5, 7, 8, 10), ECDSA (13, 14), and Ed25519 (15) algorithms.</returns>
    public static bool IsSupportedSigningAlgorithm(byte algorithm) =>
        algorithm is 5 or 7 or 8 or 10 or 13 or 14 or 15;

    /// <summary>
    /// Determines whether the given <c>DS</c> digest type identifier is supported (<c>1</c>=SHA-1, <c>2</c>=SHA-256, <c>4</c>=SHA-384).
    /// </summary>
    /// <param name="digestType">IANA DS Digest Type code.</param>
    /// <returns><see langword="true"/> if supported; otherwise <see langword="false"/>.</returns>
    public static bool IsSupportedDigestType(byte digestType) =>
        digestType is 1 or 2 or 4;

    /// <summary>
    /// Computes the RFC 4034 Appendix B 16-bit DNSKEY key tag from raw DNSKEY RDATA (<c>Flags || Protocol || Algorithm || PublicKey</c>).
    /// </summary>
    /// <param name="dnskeyRdata">Raw DNSKEY RDATA bytes (minimum 4 bytes).</param>
    /// <returns>16-bit unsigned key tag.</returns>
    public static ushort ComputeKeyTag(ReadOnlySpan<byte> dnskeyRdata)
    {
        if (dnskeyRdata.Length < 4)
        {
            return 0;
        }

        // Special legacy RFC 4034 Appendix B.1 rule for RSA/MD5 (Algorithm 1).
        if (dnskeyRdata[3] == 1 && dnskeyRdata.Length >= 5)
        {
            return BinaryPrimitives.ReadUInt16BigEndian(dnskeyRdata.Slice(dnskeyRdata.Length - 3, 2));
        }

        // Standard RFC 4034 Appendix B 16-bit one's-complement accumulator.
        uint ac = 0;
        for (int i = 0; i < dnskeyRdata.Length; i++)
        {
            ac += (i & 1) != 0 ? dnskeyRdata[i] : (uint)dnskeyRdata[i] << 8;
        }
        ac += ac >> 16;
        return (ushort)(ac & 0xFFFF);
    }

    /// <summary>
    /// Verifies that a <see cref="DnskeyRecordData"/> matches a parent <see cref="DsRecordData"/> via RFC 4034 §5.1.4 digest hashing.
    /// </summary>
    /// <param name="zoneName">Zone owner name of the DNSKEY record.</param>
    /// <param name="dnskey">Candidate child DNSKEY structured data.</param>
    /// <param name="rawDnskeyRdata">Raw DNSKEY RDATA octets (<c>Flags[2] || Proto[1] || Alg[1] || PublicKey</c>).</param>
    /// <param name="ds">Parent DS record to match against.</param>
    /// <returns><see langword="true"/> if key tag, algorithm, and cryptographic digest match in constant time.</returns>
    public static bool VerifyDsMatchesDnskey(
        string zoneName,
        DnskeyRecordData dnskey,
        ReadOnlySpan<byte> rawDnskeyRdata,
        DsRecordData ds)
    {
        // RFC 4034 §2.1.1/2.1.2 & §5.1.4: DNSKEY matched by DS must be a non-revoked Zone Key using Protocol 3.
        if (dnskey.Protocol != 3 ||
            (dnskey.Flags & 0x0100) == 0 ||
            (dnskey.Flags & 0x0080) != 0 ||
            dnskey.Algorithm != ds.Algorithm ||
            dnskey.ComputedKeyTag != ds.KeyTag ||
            !IsSupportedDigestType(ds.DigestType))
        {
            return false;
        }

        // Build RFC 4034 §5.1.4 digest input: canonical_wire_zone_name || DNSKEY_RDATA.
        byte[] canonicalOwner = DnssecCanonicalizer.EncodeCanonicalDomainName(zoneName);
        byte[] input = new byte[canonicalOwner.Length + rawDnskeyRdata.Length];
        canonicalOwner.CopyTo(input, 0);
        rawDnskeyRdata.CopyTo(input.AsSpan(canonicalOwner.Length));

        byte[] computed = ds.DigestType switch
        {
            1 => SHA1.HashData(input),
            2 => SHA256.HashData(input),
            4 => SHA384.HashData(input),
            _ => Array.Empty<byte>()
        };

        return computed.Length == ds.Digest.Length &&
               CryptographicOperations.FixedTimeEquals(computed, ds.Digest);
    }

    /// <summary>
    /// Cryptographically verifies an <c>RRSIG</c> signature over <paramref name="signedData"/> using <paramref name="dnskey"/>.
    /// </summary>
    /// <param name="dnskey">Zone public key (<c>Flags</c> must include the Zone Key bit <c>0x0100</c> and <c>Protocol=3</c>).</param>
    /// <param name="algorithm">DNSSEC algorithm code from <c>RRSIG.Header18[2]</c>.</param>
    /// <param name="signedData">Canonical RFC 4034 §3.1.8 TBS wire payload.</param>
    /// <param name="signature">Raw signature bytes from <c>RRSIG</c>.</param>
    /// <returns><see langword="true"/> if signature verifies mathematically under <paramref name="dnskey"/>; otherwise <see langword="false"/>.</returns>
    public static bool VerifyRrsigSignature(
        DnskeyRecordData dnskey,
        byte algorithm,
        ReadOnlySpan<byte> signedData,
        ReadOnlySpan<byte> signature)
    {
        // RFC 4034 §2.1.1/2.1.2: must be Zone Key (bit 7 = 0x0100), not Revoked (bit 8 = 0x0080), Protocol == 3, matching algorithm.
        if (dnskey.Protocol != 3 ||
            dnskey.Algorithm != algorithm ||
            (dnskey.Flags & 0x0100) == 0 ||
            (dnskey.Flags & 0x0080) != 0)
        {
            return false;
        }

        return algorithm switch
        {
            5 or 7 => VerifyRsa(dnskey.PublicKey, signedData, signature, HashAlgorithmName.SHA1),
            8 => VerifyRsa(dnskey.PublicKey, signedData, signature, HashAlgorithmName.SHA256),
            10 => VerifyRsa(dnskey.PublicKey, signedData, signature, HashAlgorithmName.SHA512),
            13 => VerifyEcdsa(dnskey.PublicKey, signedData, signature, ECCurve.NamedCurves.nistP256, 32, HashAlgorithmName.SHA256),
            14 => VerifyEcdsa(dnskey.PublicKey, signedData, signature, ECCurve.NamedCurves.nistP384, 48, HashAlgorithmName.SHA384),
            15 => Ed25519Verifier.Verify(dnskey.PublicKey, signedData, signature),
            _ => false
        };
    }

    /// <summary>
    /// Verifies an RSA PKCS#1 v1.5 DNSSEC signature by decoding RFC 3110 exponent/modulus octets directly into <see cref="RSA"/>.
    /// </summary>
    /// <param name="publicKey">RFC 3110 formatted RSA public key octets.</param>
    /// <param name="signedData">TBS canonical bytes.</param>
    /// <param name="signature">RSA signature bytes.</param>
    /// <param name="hashAlgorithm">SHA-1, SHA-256, or SHA-512.</param>
    /// <returns><see langword="true"/> if valid; otherwise <see langword="false"/>.</returns>
    private static bool VerifyRsa(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> signedData,
        ReadOnlySpan<byte> signature,
        HashAlgorithmName hashAlgorithm)
    {
        if (publicKey.Length < 4)
        {
            return false;
        }

        // Decode RFC 3110 §2 exponent length (1-octet or 3-octet 0x00 prefix) followed by exponent and modulus.
        int offset;
        int expLen;
        if (publicKey[0] != 0)
        {
            expLen = publicKey[0];
            offset = 1;
        }
        else
        {
            if (publicKey.Length < 4)
            {
                return false;
            }
            expLen = BinaryPrimitives.ReadUInt16BigEndian(publicKey[1..3]);
            offset = 3;
        }

        if (expLen == 0 || offset + expLen >= publicKey.Length)
        {
            return false;
        }

        byte[] exponent = TrimLeadingZeros(publicKey.Slice(offset, expLen));
        byte[] modulus = TrimLeadingZeros(publicKey[(offset + expLen)..]);
        if (exponent.Length == 0 || modulus.Length < 64)
        {
            return false;
        }

        try
        {
            using RSA rsa = RSA.Create();
            rsa.ImportParameters(new RSAParameters { Exponent = exponent, Modulus = modulus });
            return rsa.VerifyData(signedData, signature, hashAlgorithm, RSASignaturePadding.Pkcs1);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            return false;
        }
    }

    private static byte[] TrimLeadingZeros(ReadOnlySpan<byte> bytes)
    {
        int firstNonZero = 0;
        while (firstNonZero < bytes.Length && bytes[firstNonZero] == 0)
        {
            firstNonZero++;
        }
        return firstNonZero >= bytes.Length ? Array.Empty<byte>() : bytes[firstNonZero..].ToArray();
    }

    /// <summary>
    /// Verifies an ECDSA P-256 or P-384 DNSSEC signature using raw RFC 6605 <c>X || Y</c> coordinates and IEEE P1363 <c>R || S</c>.
    /// </summary>
    /// <param name="publicKey">Raw <c>2 * coordSize</c> EC point octets.</param>
    /// <param name="signedData">TBS canonical bytes.</param>
    /// <param name="signature">Raw <c>2 * coordSize</c> IEEE P1363 signature octets.</param>
    /// <param name="curve">Target NIST elliptic curve.</param>
    /// <param name="coordSize">Coordinate byte size (32 for P-256, 48 for P-384).</param>
    /// <param name="hashAlgorithm">SHA-256 or SHA-384.</param>
    /// <returns><see langword="true"/> if valid; otherwise <see langword="false"/>.</returns>
    private static bool VerifyEcdsa(
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> signedData,
        ReadOnlySpan<byte> signature,
        ECCurve curve,
        int coordSize,
        HashAlgorithmName hashAlgorithm)
    {
        if (publicKey.Length != coordSize * 2 || signature.Length != coordSize * 2)
        {
            return false;
        }

        try
        {
            var ecParams = new ECParameters
            {
                Curve = curve,
                Q = new ECPoint
                {
                    X = publicKey[..coordSize].ToArray(),
                    Y = publicKey[coordSize..].ToArray()
                }
            };

            using ECDsa ecdsa = ECDsa.Create(ecParams);
            return ecdsa.VerifyData(
                signedData,
                signature,
                hashAlgorithm,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            return false;
        }
    }
}
