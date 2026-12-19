#nullable enable

using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Unit;

[TestClass]
public sealed class DnssecComprehensiveTests
{
    [TestMethod]
    public void Ed25519Verifier_Rfc8032VectorsAndMalformedInputs()
    {
        // RFC 8032 §7.1 TEST 1 (empty message).
        byte[] pk1 = Convert.FromHexString("D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A");
        byte[] sig1 = Convert.FromHexString(
            "E5564300C360AC729086E2CC806E828A84877F1EB8E5D974D873E06522490155" +
            "5FB8821590A33BACC61E39701CF9B46BD25BF5F0595BBE24655141438E7A100B");
        Assert.IsTrue(Ed25519Verifier.Verify(pk1, Array.Empty<byte>(), sig1));

        // RFC 8032 §7.1 TEST 2 (1-byte message 0x72).
        byte[] pk2 = Convert.FromHexString("3D4017C3E843895A92B70AA74D1B7EBC9C982CCF2EC4968CC0CD55F12AF4660C");
        byte[] sig2 = Convert.FromHexString(
            "92A009A9F0D4CAB8720E820B5F642540A2B27B5416503F8FB3762223EBDB69DA" +
            "085AC1E43E15996E458F3613D0F11D8C387B2EAEB4302AEEB00D291612BB0C00");
        Assert.IsTrue(Ed25519Verifier.Verify(pk2, [0x72], sig2));

        // Tampered message & signature.
        Assert.IsFalse(Ed25519Verifier.Verify(pk2, [0x73], sig2));
        byte[] badSig = (byte[])sig1.Clone();
        badSig[0] ^= 0x01;
        Assert.IsFalse(Ed25519Verifier.Verify(pk1, Array.Empty<byte>(), badSig));

        // Wrong lengths.
        Assert.IsFalse(Ed25519Verifier.Verify(new byte[31], Array.Empty<byte>(), sig1));
        Assert.IsFalse(Ed25519Verifier.Verify(pk1, Array.Empty<byte>(), new byte[63]));

        // Non-canonical S >= L (fill S with 0xFF).
        byte[] nonCanonical = (byte[])sig1.Clone();
        nonCanonical.AsSpan(32, 32).Fill(0xFF);
        Assert.IsFalse(Ed25519Verifier.Verify(pk1, Array.Empty<byte>(), nonCanonical));

        // Non-canonical Y >= P in public key.
        byte[] badPk = new byte[32];
        badPk.AsSpan().Fill(0xFF);
        badPk[31] = 0x7F;
        Assert.IsFalse(Ed25519Verifier.Verify(badPk, Array.Empty<byte>(), sig1));
    }

    [TestMethod]
    public void DnssecCanonicalizer_CoversRdataSortingBitmapsAndNsec3()
    {
        // Canonical domain name & wildcard synthesis.
        CollectionAssert.AreEqual(new byte[] { 0x00 }, DnssecCanonicalizer.EncodeCanonicalDomainName("."));
        Assert.IsTrue(DnssecCanonicalizer.TryBuildSignedOwnerWire("www.example.com", 2, out byte[] wcWire));
        Assert.AreEqual((byte)'*', wcWire[1]);
        Assert.IsFalse(DnssecCanonicalizer.TryBuildSignedOwnerWire("example.com", 5, out _));

        // Compare canonical DNS names (RFC 4034 §6.1).
        Assert.IsTrue(DnssecCanonicalizer.CompareCanonicalDnsNames("a.example.com", "b.example.com") < 0);
        Assert.IsTrue(DnssecCanonicalizer.CompareCanonicalDnsNames("example.com", "a.example.com") < 0);
        Assert.AreEqual(0, DnssecCanonicalizer.CompareCanonicalDnsNames("EXAMPLE.COM", "example.com."));

        // Canonical RDATA for name-bearing types.
        byte[] rawSoa = FakeDnsPacketBuilder.SoaRData("NS1.EXAMPLE.COM", "HM.EXAMPLE.COM");
        var soaRr = new DnsResourceRecord("example.com", 6, 1, 300, (ushort)rawSoa.Length, "SOA", rawSoa, new SoaRecordData("NS1.EXAMPLE.COM", "HM.EXAMPLE.COM", 1, 3600, 600, 86400, 300));
        Assert.IsTrue(DnssecCanonicalizer.BuildCanonicalRData(soaRr).Length > 20);

        byte[] rawMx = FakeDnsPacketBuilder.MxRData(10, "MAIL.EXAMPLE.COM");
        var mxRr = new DnsResourceRecord("example.com", 15, 1, 300, (ushort)rawMx.Length, "MX", rawMx, new PrefDomainRecordData(10, "MAIL.EXAMPLE.COM"));
        Assert.IsTrue(DnssecCanonicalizer.BuildCanonicalRData(mxRr).Length > 4);

        byte[] rawSrv = FakeDnsPacketBuilder.SrvRData(10, 20, 443, "SVC.EXAMPLE.COM");
        var srvRr = new DnsResourceRecord("example.com", 33, 1, 300, (ushort)rawSrv.Length, "SRV", rawSrv, new SrvRecordData(10, 20, 443, "SVC.EXAMPLE.COM"));
        Assert.IsTrue(DnssecCanonicalizer.BuildCanonicalRData(srvRr).Length > 6);

        var naptrRr = new DnsResourceRecord("example.com", 35, 1, 300, 0, "NAPTR", [], new NaptrRecordData(1, 2, [0x75], [], [], "TARGET.EXAMPLE.COM"));
        Assert.IsTrue(DnssecCanonicalizer.BuildCanonicalRData(naptrRr).Length > 6);

        var nsRr = new DnsResourceRecord("example.com", 2, 1, 300, 0, "NS", [], new DomainTargetRecordData("NS1.EXAMPLE.COM"));
        Assert.IsTrue(DnssecCanonicalizer.BuildCanonicalRData(nsRr).Length > 2);

        var rpRr = new DnsResourceRecord("example.com", 17, 1, 300, 0, "RP", [], new TwoDomainRecordData("A.EXAMPLE.COM", "B.EXAMPLE.COM"));
        Assert.IsTrue(DnssecCanonicalizer.BuildCanonicalRData(rpRr).Length > 4);

        var rrsigRr = new DnsResourceRecord("example.com", 46, 1, 300, 0, "RRSIG", [], new RrsigRecordData(new byte[18], "EXAMPLE.COM", [1, 2, 3]));
        Assert.IsTrue(DnssecCanonicalizer.BuildCanonicalRData(rrsigRr).Length > 20);

        byte[] nsecRaw = FakeDnsPacketBuilder.NsecRData("Z.EXAMPLE.COM", FakeDnsPacketBuilder.BuildTypeBitmap(1));
        var nsecRr = new DnsResourceRecord("example.com", 47, 1, 300, (ushort)nsecRaw.Length, "NSEC", nsecRaw, new NsecRecordData("Z.EXAMPLE.COM", FakeDnsPacketBuilder.BuildTypeBitmap(1)));
        Assert.IsTrue(DnssecCanonicalizer.BuildCanonicalRData(nsecRr).Length > 2);

        // NSEC coverage (linear & wrap-around).
        Assert.IsTrue(DnssecCanonicalizer.NsecCoversName("a.example.com", "c.example.com", "b.example.com"));
        Assert.IsFalse(DnssecCanonicalizer.NsecCoversName("a.example.com", "c.example.com", "d.example.com"));
        Assert.IsTrue(DnssecCanonicalizer.NsecCoversName("z.example.com", "example.com", "zz.example.com"));
        Assert.IsTrue(DnssecCanonicalizer.NsecCoversName("example.com", "example.com", "anything.example.com"));

        // TypeBitMaps.
        byte[] bm = FakeDnsPacketBuilder.BuildTypeBitmap(1, 2, 6, 28, 41, 46, 47, 50);
        Assert.IsTrue(DnssecCanonicalizer.TypeBitmapContains(bm, 1));
        Assert.IsTrue(DnssecCanonicalizer.TypeBitmapContains(bm, 28));
        Assert.IsFalse(DnssecCanonicalizer.TypeBitmapContains(bm, 16));
        IReadOnlyList<ushort> decoded = DnssecCanonicalizer.DecodeTypeBitmap(bm);
        Assert.IsTrue(decoded.Contains((ushort)1));
        Assert.IsTrue(decoded.Contains((ushort)28));
        Assert.IsTrue(decoded.Contains((ushort)41));
        Assert.IsTrue(decoded.Contains((ushort)46));

        // NSEC3 hashing, Base32Hex, and coverage.
        byte[] hash = DnssecCanonicalizer.ComputeNsec3Sha1Hash("example.com", [0xAA, 0xBB], 1);
        Assert.AreEqual(20, hash.Length);
        string b32 = DnssecCanonicalizer.ToBase32Hex(hash);
        Assert.IsTrue(DnssecCanonicalizer.TryDecodeBase32Hex(b32, out byte[] roundTrip));
        CollectionAssert.AreEqual(hash, roundTrip);
        Assert.IsFalse(DnssecCanonicalizer.TryDecodeBase32Hex("!!!INVALID!!!", out _));

        byte[] low = new byte[20]; low[0] = 0x10;
        byte[] mid = new byte[20]; mid[0] = 0x50;
        byte[] high = new byte[20]; high[0] = 0x90;
        Assert.IsTrue(DnssecCanonicalizer.Nsec3CoversHash(low, high, mid));
        Assert.IsFalse(DnssecCanonicalizer.Nsec3CoversHash(low, high, low));
        Assert.IsTrue(DnssecCanonicalizer.Nsec3CoversHash(high, low, [0xA0, .. new byte[19]]));
        Assert.IsTrue(DnssecCanonicalizer.Nsec3CoversHash(mid, mid, high));
    }

    [TestMethod]
    public void DnssecCryptoVerifier_CoversAlgorithmsDigestsAndKeyFlags()
    {
        Assert.IsTrue(DnssecCryptoVerifier.IsSupportedSigningAlgorithm(5));
        Assert.IsTrue(DnssecCryptoVerifier.IsSupportedSigningAlgorithm(8));
        Assert.IsTrue(DnssecCryptoVerifier.IsSupportedSigningAlgorithm(13));
        Assert.IsTrue(DnssecCryptoVerifier.IsSupportedSigningAlgorithm(14));
        Assert.IsTrue(DnssecCryptoVerifier.IsSupportedSigningAlgorithm(15));
        Assert.IsFalse(DnssecCryptoVerifier.IsSupportedSigningAlgorithm(16));
        Assert.IsTrue(DnssecCryptoVerifier.IsSupportedDigestType(1));
        Assert.IsTrue(DnssecCryptoVerifier.IsSupportedDigestType(2));
        Assert.IsTrue(DnssecCryptoVerifier.IsSupportedDigestType(4));
        Assert.IsFalse(DnssecCryptoVerifier.IsSupportedDigestType(99));

        // ECDSA P-384 verify.
        using ECDsa p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        ECParameters ec384 = p384.ExportParameters(false);
        byte[] pub384 = new byte[96];
        ec384.Q.X!.CopyTo(pub384.AsSpan(0, 48));
        ec384.Q.Y!.CopyTo(pub384.AsSpan(48, 48));
        byte[] payload = "p384-test"u8.ToArray();
        byte[] sig384 = p384.SignData(payload, HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        var key384 = new DnskeyRecordData(256, 3, 14, pub384, 1);
        Assert.IsTrue(DnssecCryptoVerifier.VerifyRrsigSignature(key384, 14, payload, sig384));

        // Non-zone key (flag 0), revoked key (0x0080), wrong protocol rejected.
        Assert.IsFalse(DnssecCryptoVerifier.VerifyRrsigSignature(key384 with { Flags = 0 }, 14, payload, sig384));
        Assert.IsFalse(DnssecCryptoVerifier.VerifyRrsigSignature(key384 with { Flags = 256 | 0x0080 }, 14, payload, sig384));
        Assert.IsFalse(DnssecCryptoVerifier.VerifyRrsigSignature(key384 with { Protocol = 2 }, 14, payload, sig384));

        // DS digest verification for SHA-1, SHA-256, SHA-384.
        using var zone = new FakeDnssecZone("example.com");
        byte[] ownerWire = DnssecCanonicalizer.EncodeCanonicalDomainName("example.com");
        byte[] dsInput = FakeDnsPacketBuilder.Concat(ownerWire, zone.DnskeyRData);
        Assert.IsTrue(DnssecCryptoVerifier.VerifyDsMatchesDnskey("example.com", zone.DnskeyDetails, zone.DnskeyRData, new DsRecordData(zone.KeyTag, 13, 1, SHA1.HashData(dsInput))));
        Assert.IsTrue(DnssecCryptoVerifier.VerifyDsMatchesDnskey("example.com", zone.DnskeyDetails, zone.DnskeyRData, zone.DsDetails));
        Assert.IsTrue(DnssecCryptoVerifier.VerifyDsMatchesDnskey("example.com", zone.DnskeyDetails, zone.DnskeyRData, new DsRecordData(zone.KeyTag, 13, 4, SHA384.HashData(dsInput))));
        Assert.IsFalse(DnssecCryptoVerifier.VerifyDsMatchesDnskey("example.com", zone.DnskeyDetails, zone.DnskeyRData, new DsRecordData(zone.KeyTag, 13, 99, new byte[32])));
        Assert.IsFalse(DnssecCryptoVerifier.VerifyDsMatchesDnskey("example.com", zone.DnskeyDetails, zone.DnskeyRData, new DsRecordData((ushort)(zone.KeyTag ^ 1), 13, 2, zone.DsDetails.Digest)));
    }

    [TestMethod]
    public async Task DnssecValidator_FullSignedChain_ValidatesPositiveWildcardAndNegativeNsec()
    {
        using var root = new FakeDnssecZone(".");
        using var tld = new FakeDnssecZone("test");
        using var example = new FakeDnssecZone("example.test");

        var validator = new DnssecValidator(
            new DnssecValidationOptions { Enabled = true, ClockSkewSeconds = 300, MinRecordTtlSeconds = 60, MaxPositiveTtlSeconds = 3600, MaxNegativeTtlSeconds = 600 },
            NullLogger<DnssecValidator>.Instance,
            [root.DsDetails]);

        Task<DnsMessage> FetchAsync(string qname, ushort qtype, ushort qclass, CancellationToken ct)
        {
            string norm = qname.Trim().TrimEnd('.');
            if (norm.Length == 0 || norm == ".") norm = ".";
            if (norm == "." && qtype == 48) return Task.FromResult(root.BuildSelfSignedDnskeyMessage());
            if (norm == "test" && qtype == 43) return Task.FromResult(root.BuildSignedDsMessage(tld));
            if (norm == "test" && qtype == 48) return Task.FromResult(tld.BuildSignedDnskeyMessage());
            if (norm == "example.test" && qtype == 43) return Task.FromResult(tld.BuildSignedDsMessage(example));
            if (norm == "example.test" && qtype == 48) return Task.FromResult(example.BuildSignedDnskeyMessage());
            return Task.FromResult(FakeDnssecZone.BuildMessage(qname, qtype, 3, [], []));
        }

        // 1. Valid positive A record (chain . -> example.test).
        DnsResourceRecord aRec = FakeDnssecZone.BuildARecord("www.example.test", "93.184.216.34");
        DnsResourceRecord aSig = example.SignRrSet([aRec]);
        DnsMessage posMsg = FakeDnssecZone.BuildMessage("www.example.test", 1, 0, [aRec, aSig], []);
        DnssecStatus posStatus = await validator.ValidateMessageAsync(new DnsQuerySpec("www.example.test", 1, 1), posMsg, FetchAsync, CancellationToken.None);
        Assert.AreEqual(DnssecStatus.Secure, posStatus);

        // 2. Bogus tampered signature.
        DnsResourceRecord badSig = example.SignRrSet([aRec], corruptSignature: true);
        DnsMessage bogusMsg = FakeDnssecZone.BuildMessage("www.example.test", 1, 0, [aRec, badSig], []);
        Assert.AreEqual(DnssecStatus.Bogus, await validator.ValidateMessageAsync(new DnsQuerySpec("www.example.test", 1, 1), bogusMsg, FetchAsync, CancellationToken.None));

        // 3. Missing RRSIG on signed zone.
        DnsMessage unsignedMsg = FakeDnssecZone.BuildMessage("www.example.test", 1, 0, [aRec], []);
        Assert.AreEqual(DnssecStatus.Bogus, await validator.ValidateMessageAsync(new DnsQuerySpec("www.example.test", 1, 1), unsignedMsg, FetchAsync, CancellationToken.None));

        // 4. Expired RRSIG.
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        DnsResourceRecord expSig = example.SignRrSet([aRec], inceptionUnix: now - 7200, expirationUnix: now - 3600);
        DnsMessage expMsg = FakeDnssecZone.BuildMessage("www.example.test", 1, 0, [aRec, expSig], []);
        Assert.AreEqual(DnssecStatus.Bogus, await validator.ValidateMessageAsync(new DnsQuerySpec("www.example.test", 1, 1), expMsg, FetchAsync, CancellationToken.None));

        // 5. Wildcard positive answer + NSEC non-existence proof.
        DnsResourceRecord wcA = FakeDnssecZone.BuildARecord("sub.example.test", "192.0.2.50");
        DnsResourceRecord wcSig = example.SignRrSet([wcA], labelCountOverride: 2);
        DnsResourceRecord wcNsec = FakeDnssecZone.BuildNsecRecord("a.example.test", "z.example.test", [1, 46, 47]);
        DnsResourceRecord wcNsecSig = example.SignRrSet([wcNsec]);
        DnsMessage wcMsg = FakeDnssecZone.BuildMessage("sub.example.test", 1, 0, [wcA, wcSig], [wcNsec, wcNsecSig]);
        Assert.AreEqual(DnssecStatus.Secure, await validator.ValidateMessageAsync(new DnsQuerySpec("sub.example.test", 1, 1), wcMsg, FetchAsync, CancellationToken.None));

        // 6. Negative NSEC NXDOMAIN proof (covers qname + wildcard).
        DnsResourceRecord soa = FakeDnssecZone.BuildSoaRecord("example.test");
        DnsResourceRecord soaSig = example.SignRrSet([soa]);
        DnsResourceRecord nsecApex = FakeDnssecZone.BuildNsecRecord("example.test", "zzz.example.test", [2, 6, 46, 47, 48]);
        DnsResourceRecord nsecApexSig = example.SignRrSet([nsecApex]);
        DnsMessage nxMsg = FakeDnssecZone.BuildMessage("missing.example.test", 1, 3, [], [soa, soaSig, nsecApex, nsecApexSig]);
        Assert.AreEqual(DnssecStatus.Secure, await validator.ValidateMessageAsync(new DnsQuerySpec("missing.example.test", 1, 1), nxMsg, FetchAsync, CancellationToken.None));

        // 7. Negative NSEC NODATA proof (exact owner bitmap missing TXT=16).
        DnsResourceRecord nsecExact = FakeDnssecZone.BuildNsecRecord("www.example.test", "zzz.example.test", [1, 46, 47]);
        DnsResourceRecord nsecExactSig = example.SignRrSet([nsecExact]);
        DnsMessage nodataMsg = FakeDnssecZone.BuildMessage("www.example.test", 16, 0, [], [soa, soaSig, nsecExact, nsecExactSig]);
        Assert.AreEqual(DnssecStatus.Secure, await validator.ValidateMessageAsync(new DnsQuerySpec("www.example.test", 16, 1), nodataMsg, FetchAsync, CancellationToken.None));

        // 8. Negative NSEC proof with missing SOA signature -> Bogus.
        DnsMessage badNeg = FakeDnssecZone.BuildMessage("missing.example.test", 1, 3, [], [soa, nsecApex, nsecApexSig]);
        Assert.AreEqual(DnssecStatus.Bogus, await validator.ValidateMessageAsync(new DnsQuerySpec("missing.example.test", 1, 1), badNeg, FetchAsync, CancellationToken.None));

        // 9. Negative NSEC3 NODATA proof.
        byte[] nextHash = Enumerable.Repeat((byte)0xFF, 20).ToArray();
        DnsResourceRecord nsec3Exact = FakeDnssecZone.BuildNsec3Record("example.test", "www.example.test", nextHash, [1, 46, 47]);
        DnsResourceRecord nsec3ExactSig = example.SignRrSet([nsec3Exact]);
        DnsMessage nsec3Nodata = FakeDnssecZone.BuildMessage("www.example.test", 16, 0, [], [soa, soaSig, nsec3Exact, nsec3ExactSig]);
        Assert.AreEqual(DnssecStatus.Secure, await validator.ValidateMessageAsync(new DnsQuerySpec("www.example.test", 16, 1), nsec3Nodata, FetchAsync, CancellationToken.None));

        // 10. RRSIG-only response for QType==46 / SERVFAIL bypasses to Indeterminate.
        DnsMessage rrsigOnlyMsg = FakeDnssecZone.BuildMessage("www.example.test", 46, 0, [aSig], []);
        Assert.AreEqual(DnssecStatus.Indeterminate, await validator.ValidateMessageAsync(new DnsQuerySpec("www.example.test", 46, 1), rrsigOnlyMsg, FetchAsync, CancellationToken.None));
        Assert.AreEqual(DnssecStatus.Indeterminate, await validator.ValidateMessageAsync(new DnsQuerySpec("www.example.test", 1, 1), FakeDnssecZone.BuildMessage("www.example.test", 1, 2, [], []), FetchAsync, CancellationToken.None));

        // 11. Unsigned child delegation (DS NODATA NSEC proof -> Insecure).
        DnsResourceRecord dsSoa = FakeDnssecZone.BuildSoaRecord("test");
        DnsResourceRecord dsSoaSig = root.SignRrSet([dsSoa]);
        DnsResourceRecord dsNsec = FakeDnssecZone.BuildNsecRecord("unsigned.example.test", "z.example.test", [2, 46, 47]);
        DnsResourceRecord dsNsecSig = example.SignRrSet([dsNsec]);
        Task<DnsMessage> FetchUnsignedAsync(string qname, ushort qtype, ushort qclass, CancellationToken ct)
        {
            if (qname == "unsigned.example.test" && qtype == 43)
                return Task.FromResult(FakeDnssecZone.BuildMessage(qname, qtype, 0, [], [FakeDnssecZone.BuildSoaRecord("example.test"), example.SignRrSet([FakeDnssecZone.BuildSoaRecord("example.test")]), dsNsec, dsNsecSig]));
            return FetchAsync(qname, qtype, qclass, ct);
        }
        DnsMessage unsignedChildMsg = FakeDnssecZone.BuildMessage("a.unsigned.example.test", 1, 0, [FakeDnssecZone.BuildARecord("a.unsigned.example.test", "1.2.3.4")], []);
        DnssecStatus unsignedStatus = await validator.ValidateMessageAsync(new DnsQuerySpec("a.unsigned.example.test", 1, 1), unsignedChildMsg, FetchUnsignedAsync, CancellationToken.None);
        Assert.AreEqual(DnssecStatus.Insecure, unsignedStatus);
    }

    [TestMethod]
    public async Task DnssecValidator_RootBootstrapFailureModes_ReturnExpectedStatuses()
    {
        using var root = new FakeDnssecZone(".");
        using var fake = new FakeDnssecZone(".");

        // Empty root DNSKEY -> Bogus.
        var vEmpty = new DnssecValidator(new DnssecValidationOptions { Enabled = true }, NullLogger<DnssecValidator>.Instance, [root.DsDetails]);
        DnsMessage qMsg = FakeDnssecZone.BuildMessage("a.com", 1, 0, [FakeDnssecZone.BuildARecord("a.com", "1.2.3.4")], []);
        Assert.AreEqual(DnssecStatus.Bogus, await vEmpty.ValidateMessageAsync(new DnsQuerySpec("a.com", 1, 1), qMsg, (_, _, _, _) => Task.FromResult(FakeDnssecZone.BuildMessage(".", 48, 0, [], [])), CancellationToken.None));

        // Root anchor mismatch -> Bogus.
        var vMismatch = new DnssecValidator(new DnssecValidationOptions { Enabled = true }, NullLogger<DnssecValidator>.Instance, [root.DsDetails]);
        Assert.AreEqual(DnssecStatus.Bogus, await vMismatch.ValidateMessageAsync(new DnsQuerySpec("a.com", 1, 1), qMsg, (_, _, _, _) => Task.FromResult(fake.BuildSelfSignedDnskeyMessage()), CancellationToken.None));

        // Root SERVFAIL -> Indeterminate (uncached).
        var vServfail = new DnssecValidator(new DnssecValidationOptions { Enabled = true }, NullLogger<DnssecValidator>.Instance, [root.DsDetails]);
        Assert.AreEqual(DnssecStatus.Indeterminate, await vServfail.ValidateMessageAsync(new DnsQuerySpec("a.com", 1, 1), qMsg, (_, _, _, _) => Task.FromResult(FakeDnssecZone.BuildMessage(".", 48, 2, [], [])), CancellationToken.None));

        // Canceled root fetch -> Indeterminate.
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.AreEqual(DnssecStatus.Indeterminate, await vServfail.ValidateMessageAsync(new DnsQuerySpec("a.com", 1, 1), qMsg, (_, _, _, _) => Task.FromResult(root.BuildSelfSignedDnskeyMessage()), cts.Token));
    }
}
