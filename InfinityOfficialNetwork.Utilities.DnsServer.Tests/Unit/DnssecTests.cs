#nullable enable

using System.Buffers.Binary;
using System.Security.Cryptography;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Unit;

[TestClass]
public sealed class DnssecTests
{
    [TestMethod]
    public void DnssecTrustAnchors_ContainsCurrentRootKsks()
    {
        Assert.IsTrue(DnssecTrustAnchors.RootDsAnchors.Count >= 1);
        Assert.IsTrue(DnssecTrustAnchors.RootDsAnchors.Any(a => a.KeyTag == 20326 || a.KeyTag == 38696));
    }

    [TestMethod]
    public void DnssecCryptoVerifier_ComputeKeyTagAndVerifyEcdsaP256Signature()
    {
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        ECParameters ecParams = ecdsa.ExportParameters(includePrivateParameters: false);

        byte[] pubKey = new byte[64];
        ecParams.Q.X!.CopyTo(pubKey.AsSpan(0, 32));
        ecParams.Q.Y!.CopyTo(pubKey.AsSpan(32, 32));

        // Build DNSKEY RDATA: flags(256) + protocol(3) + alg(13 ECDSAP256SHA256) + pubKey
        byte[] dnskeyRData = new byte[4 + pubKey.Length];
        BinaryPrimitives.WriteUInt16BigEndian(dnskeyRData.AsSpan(0, 2), 256);
        dnskeyRData[2] = 3;
        dnskeyRData[3] = 13;
        pubKey.CopyTo(dnskeyRData.AsSpan(4));

        ushort keyTag = DnssecCryptoVerifier.ComputeKeyTag(dnskeyRData);
        Assert.AreNotEqual((ushort)0, keyTag);

        byte[] signedPayload = "dnssec-signed-rrset-test"u8.ToArray();
        byte[] signature = ecdsa.SignData(signedPayload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        var dnskey = new DnskeyRecordData(256, 3, 13, pubKey, keyTag);
        Assert.IsTrue(DnssecCryptoVerifier.VerifyRrsigSignature(dnskey, 13, signedPayload, signature));

        byte[] tampered = (byte[])signedPayload.Clone();
        tampered[0] ^= 0xFF;
        Assert.IsFalse(DnssecCryptoVerifier.VerifyRrsigSignature(dnskey, 13, tampered, signature));
    }

    [TestMethod]
    public void DnssecCryptoVerifier_VerifyRsaSha256Signature()
    {
        using RSA rsa = RSA.Create(2048);
        RSAParameters p = rsa.ExportParameters(includePrivateParameters: false);

        // RFC 3110 RSA public key wire encoding: [len(exp)] [exp] [modulus]
        byte[] pubKey = new byte[1 + p.Exponent!.Length + p.Modulus!.Length];
        pubKey[0] = (byte)p.Exponent.Length;
        p.Exponent.CopyTo(pubKey.AsSpan(1));
        p.Modulus.CopyTo(pubKey.AsSpan(1 + p.Exponent.Length));

        byte[] dnskeyRData = new byte[4 + pubKey.Length];
        BinaryPrimitives.WriteUInt16BigEndian(dnskeyRData.AsSpan(0, 2), 256);
        dnskeyRData[2] = 3;
        dnskeyRData[3] = 8;
        pubKey.CopyTo(dnskeyRData.AsSpan(4));
        ushort keyTag = DnssecCryptoVerifier.ComputeKeyTag(dnskeyRData);

        byte[] data = "rsa-sha256-rrset-bytes"u8.ToArray();
        byte[] sig = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        var dnskey = new DnskeyRecordData(256, 3, 8, pubKey, keyTag);
        Assert.IsTrue(DnssecCryptoVerifier.VerifyRrsigSignature(dnskey, 8, data, sig));
    }

    [TestMethod]
    public void DnssecCanonicalizer_IsWithinValidityWindow_RespectsClockSkew()
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        byte[] header = new byte[18];
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(8, 4), (uint)(now + 60));  // expires in 60s
        BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(12, 4), (uint)(now - 60)); // incepted 60s ago

        var validSig = new RrsigRecordData(header, "example.com.", new byte[64]);
        Assert.IsTrue(DnssecCanonicalizer.IsWithinValidityWindow(validSig, now, clockSkewSeconds: 300));

        byte[] expiredHeader = new byte[18];
        BinaryPrimitives.WriteUInt32BigEndian(expiredHeader.AsSpan(8, 4), (uint)(now - 1000));
        BinaryPrimitives.WriteUInt32BigEndian(expiredHeader.AsSpan(12, 4), (uint)(now - 5000));
        var expiredSig = new RrsigRecordData(expiredHeader, "example.com.", new byte[64]);
        Assert.IsFalse(DnssecCanonicalizer.IsWithinValidityWindow(expiredSig, now, clockSkewSeconds: 300));
    }

    [TestMethod]
    public async Task DnssecValidator_DisabledReturnsIndeterminate_AndScrubIsSafe()
    {
        var validator = new DnssecValidator(
            new DnssecValidationOptions { Enabled = false },
            NullLogger<DnssecValidator>.Instance);

        var spec = new DnsQuerySpec("example.com.", 1, 1);
        var header = new DnsHeader(1, 0x8180, IsResponse: true, Opcode: 0, AuthoritativeAnswer: false, Truncated: false, RecursionDesired: true, RecursionAvailable: true, AuthenticData: false, CheckingDisabled: false, HeaderResponseCode: 0, QuestionCount: 1, AnswerCount: 0, AuthorityCount: 0, AdditionalCount: 0);
        var msg = new DnsMessage(header, 0, null, [new DnsQuestion("example.com.", 1, 1)], [], [], []);

        DnssecStatus status = await validator.ValidateMessageAsync(
            spec,
            msg,
            (_, _, _, _) => Task.FromResult(msg),
            CancellationToken.None);

        Assert.AreEqual(DnssecStatus.Indeterminate, status);
        Assert.AreEqual(0, validator.ScrubExpiredZoneTrustStates());
    }
}
