#nullable enable

using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Unit;

[TestClass]
public sealed class DnssecChainAndNegativeDeepTests
{
    private sealed class TraceLogger<T> : ILogger<T>
    {
        public IDisposable BeginScope<TState>(TState state) where TState : notnull => NullScope.Instance;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => _ = formatter(state, exception);

        private sealed class NullScope : IDisposable
        {
            public static readonly NullScope Instance = new();
            public void Dispose() { }
        }
    }

    [TestMethod]
    public async Task ChainValidation_IntraZoneCnameDnameOnDs_NonCutInheritance_And_UnexpectedFetchException()
    {
        using var rootZone = new FakeDnssecZone(".");
        using var orgZone = new FakeDnssecZone("org.");

        var validator = new DnssecValidator(
            new DnssecValidationOptions
            {
                Enabled = true,
                MaxNsec3Iterations = 10,
                ClockSkewSeconds = 300,
                MaxZoneTrustCacheEntries = 100,
                MinRecordTtlSeconds = 300,
                MaxPositiveTtlSeconds = 86400,
                MaxNegativeTtlSeconds = 3600
            },
            new TraceLogger<DnssecValidator>(),
            [rootZone.DsDetails]);

        DnsResourceRecord orgSoa = FakeDnssecZone.BuildSoaRecord("org.");
        DnsResourceRecord orgSoaSig = orgZone.SignRrSet([orgSoa]);

        byte[] cnameTargetWire = DnsWireProtocol.TryEncodeDomainName("target.org.").Value!;
        var dsCname = new DnsResourceRecord(
            "alias-ds.org.", 5, 1, 300, (ushort)cnameTargetWire.Length, "target.org.", cnameTargetWire,
            new DomainTargetRecordData("target.org."));
        DnsResourceRecord dsCnameSig = orgZone.SignRrSet([dsCname]);

        byte[] dnameTargetWire = DnsWireProtocol.TryEncodeDomainName("dest.org.").Value!;
        var orgDname = new DnsResourceRecord(
            "dname-parent.org.", 39, 1, 300, (ushort)dnameTargetWire.Length, "dest.org.", dnameTargetWire,
            new DomainTargetRecordData("dest.org."));
        DnsResourceRecord orgDnameSig = orgZone.SignRrSet([orgDname]);

        // Intra-zone non-cut node (no NS bit, no DS bit) -> inherits org. zone keys directly
        DnsResourceRecord nonCutNsec = FakeDnssecZone.BuildNsecRecord("leaf.org.", "other.org.", [1, 46]);
        DnsResourceRecord nonCutNsecSig = orgZone.SignRrSet([nonCutNsec]);

        DnssecRecordFetchAsync fetcher = (qn, qtype, qclass, ct) =>
        {
            string norm = DnsNameUtil.NormalizeFqdn(qn);
            if (norm == "." && qtype == 48) return Task.FromResult(rootZone.BuildSignedDnskeyMessage());
            if (norm == "org" && qtype == 43) return Task.FromResult(rootZone.BuildSignedDsMessage(orgZone));
            if (norm == "org" && qtype == 48) return Task.FromResult(orgZone.BuildSignedDnskeyMessage());

            // Subcase B1a: Signed CNAME on DS lookup
            if (norm == "alias-ds.org" && qtype == 43)
            {
                return Task.FromResult(FakeDnssecZone.BuildMessage("alias-ds.org.", 43, 0, [dsCname, dsCnameSig], []));
            }

            // Subcase B1b: Signed DNAME covering DS lookup
            if (norm == "sub.dname-parent.org" && qtype == 43)
            {
                return Task.FromResult(FakeDnssecZone.BuildMessage("sub.dname-parent.org.", 43, 0, [orgDname, orgDnameSig], []));
            }

            // Subcase B2 intra-zone non-cut inheritance
            if (norm == "leaf.org" && qtype == 43)
            {
                return Task.FromResult(FakeDnssecZone.BuildMessage("leaf.org.", 43, 0, [], [orgSoa, orgSoaSig, nonCutNsec, nonCutNsecSig]));
            }

            // Simulated unexpected exception inside chain fetcher -> Indeterminate
            if (norm == "explode.org" && qtype == 43)
            {
                throw new InvalidOperationException("simulated chain fetcher fault");
            }

            return Task.FromResult(FakeDnssecZone.BuildMessage(norm, qtype, 0, [], [orgSoa, orgSoaSig]));
        };

        // 1. Validate response for "alias-ds.org." where DS returned parent-signed CNAME (Subcase B1)
        DnsResourceRecord aAlias = FakeDnssecZone.BuildARecord("alias-ds.org.", "192.0.2.50");
        DnsResourceRecord aAliasSig = orgZone.SignRrSet([aAlias]);
        Assert.AreEqual(DnssecStatus.Secure, await validator.ValidateMessageAsync(
            new DnsQuerySpec("alias-ds.org", 1, 1),
            FakeDnssecZone.BuildMessage("alias-ds.org.", 1, 0, [aAlias, aAliasSig], []),
            fetcher, CancellationToken.None));

        // 2. Validate response for "sub.dname-parent.org." where DS returned parent-signed covering DNAME (Subcase B1)
        DnsResourceRecord aDname = FakeDnssecZone.BuildARecord("sub.dname-parent.org.", "192.0.2.51");
        DnsResourceRecord aDnameSig = orgZone.SignRrSet([aDname]);
        Assert.AreEqual(DnssecStatus.Secure, await validator.ValidateMessageAsync(
            new DnsQuerySpec("sub.dname-parent.org", 1, 1),
            FakeDnssecZone.BuildMessage("sub.dname-parent.org.", 1, 0, [aDname, aDnameSig], []),
            fetcher, CancellationToken.None));

        // 3. Validate intra-zone non-cut node "leaf.org." -> inherited Secure from parent org.
        DnsResourceRecord aLeaf = FakeDnssecZone.BuildARecord("leaf.org.", "192.0.2.52");
        DnsResourceRecord aLeafSig = orgZone.SignRrSet([aLeaf]);
        Assert.AreEqual(DnssecStatus.Secure, await validator.ValidateMessageAsync(
            new DnsQuerySpec("leaf.org", 1, 1),
            FakeDnssecZone.BuildMessage("leaf.org.", 1, 0, [aLeaf, aLeafSig], []),
            fetcher, CancellationToken.None));

        // 4. Chain fetcher throwing unexpected exception -> safe Indeterminate without unhandled propagation
        using var explodeZone = new FakeDnssecZone("explode.org.");
        DnsResourceRecord aExp = FakeDnssecZone.BuildARecord("explode.org.", "192.0.2.53");
        DnsResourceRecord aExpSig = explodeZone.SignRrSet([aExp]);
        Assert.AreEqual(DnssecStatus.Indeterminate, await validator.ValidateMessageAsync(
            new DnsQuerySpec("explode.org", 1, 1),
            FakeDnssecZone.BuildMessage("explode.org.", 1, 0, [aExp, aExpSig], []),
            fetcher, CancellationToken.None));
    }

    [TestMethod]
    public async Task NegativeNsec3_DirectDelegationNoDs_OptOutSpan_And_InconsistentGroupFiltering()
    {
        using var rootZone = new FakeDnssecZone(".");
        using var n3Zone = new FakeDnssecZone("nsec3.");

        var validator = new DnssecValidator(
            new DnssecValidationOptions
            {
                Enabled = true,
                MaxNsec3Iterations = 5,
                ClockSkewSeconds = 300,
                MaxZoneTrustCacheEntries = 100,
                MinRecordTtlSeconds = 300,
                MaxPositiveTtlSeconds = 86400,
                MaxNegativeTtlSeconds = 3600
            },
            new TraceLogger<DnssecValidator>(),
            [rootZone.DsDetails]);

        DnsResourceRecord n3Soa = FakeDnssecZone.BuildSoaRecord("nsec3.");
        DnsResourceRecord n3SoaSig = n3Zone.SignRrSet([n3Soa]);

        // Pre-compute Opt-Out span covering "optout.nsec3." (which hashes to ~0xE1...)
        byte[] allOnesHash = Enumerable.Repeat((byte)0xFF, 20).ToArray();
        byte[] spanOwnerHash = Enumerable.Repeat((byte)0x22, 20).ToArray();
        string spanOwnerB32 = DnssecCanonicalizer.ToBase32Hex(spanOwnerHash);
        byte[] zeroNsec3Raw = FakeDnsPacketBuilder.Nsec3RData(1, flags: 1, 0, Array.Empty<byte>(), allOnesHash, FakeDnsPacketBuilder.BuildTypeBitmap([2, 6, 46, 48]));
        var zeroSpanNsec3 = new DnsResourceRecord($"{spanOwnerB32}.nsec3.", 50, 1, 300, (ushort)zeroNsec3Raw.Length, "NSEC3", zeroNsec3Raw,
            new Nsec3RecordData(1, 1, 0, Array.Empty<byte>(), allOnesHash, FakeDnsPacketBuilder.BuildTypeBitmap([2, 6, 46, 48])));
        DnsResourceRecord zeroSpanSig = n3Zone.SignRrSet([zeroSpanNsec3]);

        // Direct NSEC3 match for "signed-cut-nods.nsec3." carrying NS(2) without DS(43)
        byte[] nextDummy = Enumerable.Repeat((byte)0x11, 20).ToArray();
        DnsResourceRecord cutNsec3 = FakeDnssecZone.BuildNsec3Record("nsec3.", "signed-cut-nods.nsec3.", nextDummy, [2]);
        DnsResourceRecord cutNsec3Sig = n3Zone.SignRrSet([cutNsec3]);

        // Inconsistent algorithm NSEC3 (hashAlg = 2) -> filtered out by ParseConsistentNsec3Groups
        byte[] badAlgRaw = FakeDnsPacketBuilder.Nsec3RData(2, flags: 0, 0, Array.Empty<byte>(), allOnesHash, FakeDnsPacketBuilder.BuildTypeBitmap([1]));
        var badAlgNsec3 = new DnsResourceRecord($"{spanOwnerB32}.nsec3.", 50, 1, 300, (ushort)badAlgRaw.Length, "NSEC3", badAlgRaw,
            new Nsec3RecordData(2, 0, 0, Array.Empty<byte>(), allOnesHash, FakeDnsPacketBuilder.BuildTypeBitmap([1])));
        DnsResourceRecord badAlgSig = n3Zone.SignRrSet([badAlgNsec3]);

        // Wrong parent zone NSEC3 -> filtered out by ownerParent != zoneApex check
        var wrongParentNsec3 = new DnsResourceRecord($"{spanOwnerB32}.other.", 50, 1, 300, (ushort)zeroNsec3Raw.Length, "NSEC3", zeroNsec3Raw,
            new Nsec3RecordData(1, 1, 0, Array.Empty<byte>(), allOnesHash, FakeDnsPacketBuilder.BuildTypeBitmap([2])));
        DnsResourceRecord wrongParentSig = n3Zone.SignRrSet([wrongParentNsec3]);

        // Apex NSEC3 covering up to spanOwnerHash (0x22...) so it does NOT cover optout.nsec3 (0xE1...)
        DnsResourceRecord apexNsec3 = FakeDnssecZone.BuildNsec3Record("nsec3.", "nsec3.", spanOwnerHash, [2, 6, 46, 48]);
        DnsResourceRecord apexNsec3Sig = n3Zone.SignRrSet([apexNsec3]);

        DnssecRecordFetchAsync fetcher = (qn, qtype, qclass, ct) =>
        {
            string norm = DnsNameUtil.NormalizeFqdn(qn);
            if (norm == "." && qtype == 48) return Task.FromResult(rootZone.BuildSignedDnskeyMessage());
            if (norm == "nsec3" && qtype == 43) return Task.FromResult(rootZone.BuildSignedDsMessage(n3Zone));
            if (norm == "nsec3" && qtype == 48) return Task.FromResult(n3Zone.BuildSignedDnskeyMessage());

            if (norm == "signed-cut-nods.nsec3" && qtype == 43)
            {
                return Task.FromResult(FakeDnssecZone.BuildMessage("signed-cut-nods.nsec3.", 43, 0, [], [n3Soa, n3SoaSig, cutNsec3, cutNsec3Sig]));
            }

            if (norm == "optout.nsec3" && qtype == 43)
            {
                return Task.FromResult(FakeDnssecZone.BuildMessage("optout.nsec3.", 43, 0, [], [n3Soa, n3SoaSig, apexNsec3, apexNsec3Sig, zeroSpanNsec3, zeroSpanSig]));
            }

            if (norm == "badalg.nsec3" && qtype == 43)
            {
                return Task.FromResult(FakeDnssecZone.BuildMessage("badalg.nsec3.", 43, 0, [], [n3Soa, n3SoaSig, badAlgNsec3, badAlgSig, wrongParentNsec3, wrongParentSig]));
            }

            return Task.FromResult(FakeDnssecZone.BuildMessage(norm, qtype, 0, [], [n3Soa, n3SoaSig]));
        };

        // 1. Direct NSEC3 NS without DS delegation cut -> Unsigned zone transitions cleanly to Insecure
        Assert.AreEqual(DnssecStatus.Insecure, await validator.ValidateMessageAsync(
            new DnsQuerySpec("www.signed-cut-nods.nsec3", 1, 1),
            FakeDnssecZone.BuildMessage("www.signed-cut-nods.nsec3.", 1, 0, [FakeDnssecZone.BuildARecord("www.signed-cut-nods.nsec3.", "192.0.2.60")], []),
            fetcher, CancellationToken.None));

        // 2. NSEC3 Opt-Out covering span -> Unsigned delegation proven -> Insecure
        Assert.AreEqual(DnssecStatus.Insecure, await validator.ValidateMessageAsync(
            new DnsQuerySpec("www.optout.nsec3", 1, 1),
            FakeDnssecZone.BuildMessage("www.optout.nsec3.", 1, 0, [FakeDnssecZone.BuildARecord("www.optout.nsec3.", "192.0.2.61")], []),
            fetcher, CancellationToken.None));

        // 3. Invalid hashAlg=2 and wrong-parent NSEC3 filtered -> no valid proof -> Bogus
        Assert.AreEqual(DnssecStatus.Bogus, await validator.ValidateMessageAsync(
            new DnsQuerySpec("www.badalg.nsec3", 1, 1),
            FakeDnssecZone.BuildMessage("www.badalg.nsec3.", 1, 0, [FakeDnssecZone.BuildARecord("www.badalg.nsec3.", "192.0.2.62")], []),
            fetcher, CancellationToken.None));

        // 4. Direct exact NSEC3 NODATA at nsec3. -> Proven Secure
        DnsResourceRecord exactApexNsec3 = FakeDnssecZone.BuildNsec3Record("nsec3.", "leaf.nsec3.", nextDummy, [1, 46], flags: 1);
        DnsResourceRecord exactApexNsec3Sig = n3Zone.SignRrSet([exactApexNsec3]);
        Assert.AreEqual(DnssecStatus.Secure, await validator.ValidateMessageAsync(
            new DnsQuerySpec("leaf.nsec3", 28, 1),
            FakeDnssecZone.BuildMessage("leaf.nsec3.", 28, 0, [], [n3Soa, n3SoaSig, exactApexNsec3, exactApexNsec3Sig]),
            fetcher, CancellationToken.None));
    }
}
