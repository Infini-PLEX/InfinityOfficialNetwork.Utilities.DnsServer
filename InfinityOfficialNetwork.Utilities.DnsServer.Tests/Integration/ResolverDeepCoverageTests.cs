#nullable enable

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Integration;

[TestClass]
public sealed class ResolverDeepCoverageTests
{
    private static (DnsRecursiveResolver Resolver, DnsRecordCache Cache, FakeNetworkTransportFactory Factory, DnsTcpConnectionPool Pool, UpstreamServerHealthManager Health, DnsTrafficAnomalyModeler Anomaly) CreateEnv(
        Action<DnsServerOptions>? configure = null,
        IReadOnlyList<DsRecordData>? customRoots = null)
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Cache.MinRecordTtlSeconds = 0;
        opts.Cache.Scraping.Timeout = TimeSpan.FromSeconds(5);
        opts.Cache.Scraping.Types = ["A", "AAAA", "NS", "TXT", "MX", "SOA"];
        opts.Cache.Scraping.MaxTypeWorkersPerDomain = 2;
        opts.Cache.Scraping.MaxPrimaryTypeFailures = 1;
        opts.Cache.Scraping.MaxSecondaryTypeFailures = 2;
        configure?.Invoke(opts);

        var options = Options.Create(opts);
        var factory = new FakeNetworkTransportFactory();
        var health = new UpstreamServerHealthManager(options, NullLogger<UpstreamServerHealthManager>.Instance);
        var pool = new DnsTcpConnectionPool(options, factory, health, NullLogger<DnsTcpConnectionPool>.Instance, NullLoggerFactory.Instance);
        var executor = new UpstreamTransportExecutor(pool, factory, health, options, NullLogger<UpstreamTransportExecutor>.Instance);
        var cache = new DnsRecordCache(options, NullLogger<DnsRecordCache>.Instance);
        var routing = new DnsRoutingMatcher(options);
        var anomaly = new DnsTrafficAnomalyModeler(options, NullLogger<DnsTrafficAnomalyModeler>.Instance);
        var dnssecOpts = opts.Dnssec.ToValidationOptions(opts.Cache.MinRecordTtlSeconds, opts.Cache.MaxPositiveTtlSeconds, opts.Cache.MaxNegativeTtlSeconds);
        var validator = customRoots is null
            ? new DnssecValidator(dnssecOpts, NullLogger<DnssecValidator>.Instance)
            : new DnssecValidator(dnssecOpts, NullLogger<DnssecValidator>.Instance, customRoots);
        var resolver = new DnsRecursiveResolver(executor, health, cache, validator, routing, anomaly, options, NullLogger<DnsRecursiveResolver>.Instance);
        return (resolver, cache, factory, pool, health, anomaly);
    }

    private static string ExtractQName(byte[] q) => DnsNameUtil.NormalizeFqdn(DnsWireProtocol.TryParseIncomingQuery(q).Value!.Question!.Name);
    private static ushort ExtractQType(byte[] q) => DnsWireProtocol.TryParseIncomingQuery(q).Value!.Question!.QType;
    private static ushort ExtractTxId(byte[] q) => BinaryPrimitives.ReadUInt16BigEndian(q.AsSpan(0, 2));
    private static byte[] EncodeName(string name) => DnsWireProtocol.TryEncodeDomainName(name).Value!;

    private static byte[] BuildSoaRdata(string zone, uint minTtl = 120) =>
        FakeDnsPacketBuilder.SoaRData($"ns1.{zone.TrimEnd('.')}.", $"hostmaster.{zone.TrimEnd('.')}.", minimum: minTtl);

    [TestMethod]
    public async Task Resolver_Chasing_InlineNxDomain_OutOfBailiwickCnameAfterNxDomain_InlineLoop_DnameFailure_AndBailiwickStrip()
    {
        var (resolver, _, factory, pool, _, _) = CreateEnv(o =>
        {
            o.Resolution.Mode = DnsResolutionMode.PredefinedUpstream;
            o.Resolution.UpstreamForwarders = ["198.51.100.1:53"];
            o.Cache.MinRecordTtlSeconds = 60;
        });

        await using (pool)
        {
            factory.UdpHandler = (ep, q, _) =>
            {
                ushort id = ExtractTxId(q);
                string qn = ExtractQName(q);
                ushort qt = ExtractQType(q);

                if (qn == "inline-nx.example")
                {
                    return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                        .WithHeader(id: id, isResponse: true, rcode: 3, aa: true, rd: true, ra: true)
                        .AddQuestion(qn, qt)
                        .AddAnswer(qn, 5, 1, 30, EncodeName("missing.example."))
                        .AddAuthority("missing.example", 6, 1, 45, BuildSoaRdata("missing.example", 45))
                        .Build());
                }

                if (qn == "oob-nx.zone1.example")
                {
                    return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                        .WithHeader(id: id, isResponse: true, rcode: 3, aa: true, rd: true, ra: true)
                        .AddQuestion(qn, qt)
                        .AddAnswer(qn, 5, 1, 30, EncodeName("final.zone2.example."))
                        .Build());
                }

                if (qn == "final.zone2.example")
                {
                    return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                        .WithHeader(id: id, isResponse: true, rcode: 0, aa: true, rd: true, ra: true)
                        .AddQuestion(qn, qt)
                        .AddAnswer(qn, 1, 1, 15, IPAddress.Parse("192.0.2.77").GetAddressBytes())
                        .Build());
                }

                if (qn == "loop-inline.example")
                {
                    return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                        .WithHeader(id: id, isResponse: true, rcode: 0, aa: true, rd: true, ra: true)
                        .AddQuestion(qn, qt)
                        .AddAnswer("loop-inline.example", 5, 1, 60, EncodeName("hop2.example."))
                        .AddAnswer("hop2.example", 5, 1, 60, EncodeName("loop-inline.example."))
                        .Build());
                }

                if (qn == "toolong.longdname.example")
                {
                    string longLabel = new('a', 60);
                    string longTarget = $"{longLabel}.{longLabel}.{longLabel}.{longLabel}.org";
                    return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                        .WithHeader(id: id, isResponse: true, rcode: 0, aa: true, rd: true, ra: true)
                        .AddQuestion(qn, qt)
                        .AddAnswer("longdname.example", 39, 1, 120, EncodeName(longTarget))
                        .Build());
                }

                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, IPAddress.Parse("192.0.2.1")));
            };

            // Invalid domain name -> immediate FORMERR without network calls
            RecursiveResolutionResult badName = await resolver.ResolveAsync(
                new DnsQuerySpec(new string('x', 70) + ".example", 1, 1), true, false, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(3), CancellationToken.None);
            Assert.AreEqual(1u, badName.Message.EffectiveResponseCode);

            // Inline terminal NXDOMAIN
            RecursiveResolutionResult inlineNx = await resolver.ResolveAsync(
                new DnsQuerySpec("inline-nx.example", 1, 1), true, false, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(3), CancellationToken.None);
            Assert.AreEqual(3u, inlineNx.Message.EffectiveResponseCode);
            Assert.AreEqual(1, inlineNx.Message.Answers.Count);

            // Out-of-bailiwick CNAME chase from NXDOMAIN + MinRecordTtl bump (15s -> 60s)
            RecursiveResolutionResult oobRes = await resolver.ResolveAsync(
                new DnsQuerySpec("oob-nx.zone1.example", 1, 1), true, false, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(3), CancellationToken.None);
            Assert.AreEqual(0u, oobRes.Message.EffectiveResponseCode);
            Assert.IsTrue(oobRes.Message.Answers.Any(a => a.Type == 1 && a.Ttl >= 60));

            // Inline CNAME loop -> SERVFAIL
            RecursiveResolutionResult loopRes = await resolver.ResolveAsync(
                new DnsQuerySpec("loop-inline.example", 1, 1), true, false, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(3), CancellationToken.None);
            Assert.AreEqual(2u, loopRes.Message.EffectiveResponseCode);

            // DNAME >255 substitution failure -> SERVFAIL
            RecursiveResolutionResult dnameFail = await resolver.ResolveAsync(
                new DnsQuerySpec("toolong.longdname.example", 1, 1), true, false, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(3), CancellationToken.None);
            Assert.AreEqual(2u, dnameFail.Message.EffectiveResponseCode);
        }

        // 2. Iterative mode bailiwick filtering: strip rogue out-of-bailiwick Answer and rogue SOA in negative reply
        var (iterResolver, _, iterFactory, iterPool, _, _) = CreateEnv(o =>
        {
            o.Resolution.Mode = DnsResolutionMode.RecursiveFromRoots;
            o.Cache.FallbackNegativeTtlSeconds = 25;
        });

        await using (iterPool)
        {
            IPAddress tldIp = IPAddress.Parse("198.51.100.55");
            iterFactory.UdpHandler = (ep, q, _) =>
            {
                ushort id = ExtractTxId(q);
                string qn = ExtractQName(q);
                ushort qt = ExtractQType(q);

                if (ep.Address.Equals(tldIp))
                {
                    return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                        .WithHeader(id: id, isResponse: true, rcode: 0, aa: true, rd: false, ra: false)
                        .AddQuestion(qn, qt)
                        .AddAnswer(qn, 1, 1, 120, IPAddress.Parse("203.0.113.44").GetAddressBytes())
                        .AddAnswer("google.com", 1, 1, 120, IPAddress.Parse("6.6.6.6").GetAddressBytes())
                        .AddAuthority("completely-unrelated.net", 6, 1, 60, BuildSoaRdata("completely-unrelated.net", 60))
                        .Build());
                }

                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildReferralResponse(q, "example", "ns1.example", tldIp));
            };

            RecursiveResolutionResult iterRes = await iterResolver.ResolveAsync(
                new DnsQuerySpec("host.example", 1, 1), true, false, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(4), CancellationToken.None);
            Assert.AreEqual(0u, iterRes.Message.EffectiveResponseCode);
            Assert.IsFalse(iterRes.Message.Answers.Any(a => a.Name.Contains("google.com", StringComparison.OrdinalIgnoreCase)));
            Assert.IsTrue(iterRes.Message.Answers.Any(a => a.RData == "203.0.113.44"));
        }
    }

    [TestMethod]
    public async Task Resolver_NamespaceEnrichment_TrafficDampening_CdBypassOnBogus_AndRd0AllBranches()
    {
        using var rootZone = new FakeDnssecZone(".");
        using var signedZone = new FakeDnssecZone("signed.example.");

        var (resolver, cache, factory, pool, _, _) = CreateEnv(
            o =>
            {
                o.Resolution.Mode = DnsResolutionMode.PredefinedUpstream;
                o.Resolution.UpstreamForwarders = ["198.51.100.1:53"];
                o.EnableIPv6 = false;
                o.Dnssec.Enabled = true;
                o.Cache.MaximizeNamespaceResponses = true;
                o.Resolution.MinimalResponses = false;
                o.TrafficProtection.Enabled = true;
                o.TrafficProtection.EwmaWindowSeconds = 1.0;
                o.TrafficProtection.ClientBurstQpsThreshold = 5.0;
                o.TrafficProtection.ClientErrorRatioThreshold = 0.5;
            },
            customRoots: [rootZone.DsDetails]);

        await using (pool)
        {
            cache.StorePositive(
                "enriched.example", 2, 1, dnssecOk: true, isCnameAlias: false,
                [new DnsResourceRecord("enriched.example.", 2, 1, 300, (ushort)EncodeName("ns1.enriched.example.").Length, "ns1.enriched.example.", EncodeName("ns1.enriched.example."), new DomainTargetRecordData("ns1.enriched.example."))],
                [], CredibilityRank.Authoritative, DnssecStatus.Insecure);
            cache.StorePositive(
                "enriched.example", 28, 1, dnssecOk: true, isCnameAlias: false,
                [new DnsResourceRecord("enriched.example.", 28, 1, 300, 16, "2001:db8::1", IPAddress.Parse("2001:db8::1").GetAddressBytes(), new AddressRecordData(IPAddress.Parse("2001:db8::1")))],
                [], CredibilityRank.Authoritative, DnssecStatus.Insecure);
            cache.StorePositive(
                "enriched.example", 1, 1, dnssecOk: true, isCnameAlias: false,
                [new DnsResourceRecord("enriched.example.", 1, 1, 300, 4, "192.0.2.5", IPAddress.Parse("192.0.2.5").GetAddressBytes(), new AddressRecordData(IPAddress.Parse("192.0.2.5")))],
                [], CredibilityRank.Authoritative, DnssecStatus.Insecure);
            cache.StoreNegative("nx-rd0.example", 1, 1, dnssecOk: true, isNxDomain: true,
                [FakeDnssecZone.BuildSoaRecord("nx-rd0.example.", 120)],
                DnssecStatus.Insecure);
            cache.StoreNegative("nodata-rd0.example", 1, 1, dnssecOk: true, isNxDomain: false,
                [FakeDnssecZone.BuildSoaRecord("nodata-rd0.example.", 120)],
                DnssecStatus.Insecure);

            // RD=0 SpecialUse (localhost)
            DnsMessage rd0Local = resolver.ResolveNonRecursiveFromCacheOrReferral(new DnsQuerySpec("localhost", 1, 1), dnssecOk: false, clientAddress: IPAddress.Parse("192.0.2.10"));
            Assert.AreEqual(0u, rd0Local.EffectiveResponseCode);
            Assert.IsTrue(rd0Local.Answers.Count > 0);

            // RD=0 AAAA when EnableIPv6=false
            DnsMessage rd0V6 = resolver.ResolveNonRecursiveFromCacheOrReferral(new DnsQuerySpec("anything.example", 28, 1), dnssecOk: false);
            Assert.AreEqual(0u, rd0V6.EffectiveResponseCode);
            Assert.AreEqual(0, rd0V6.Answers.Count);

            // RD=0 ANY hitting cached NXDOMAIN
            DnsMessage rd0AnyNx = resolver.ResolveNonRecursiveFromCacheOrReferral(new DnsQuerySpec("nx-rd0.example", 255, 1), dnssecOk: false);
            Assert.AreEqual(3u, rd0AnyNx.EffectiveResponseCode);

            // RD=0 Positive cache hit enriched with namespace NS and filtering AAAA
            DnsMessage rd0Pos = resolver.ResolveNonRecursiveFromCacheOrReferral(new DnsQuerySpec("enriched.example", 1, 1), dnssecOk: false);
            Assert.AreEqual(0u, rd0Pos.EffectiveResponseCode);
            Assert.IsTrue(rd0Pos.Authorities.Any(a => a.Type == 2));
            Assert.IsFalse(rd0Pos.Additionals.Any(a => a.Type == 28));

            // RD=0 cached NXDOMAIN & NODATA
            Assert.AreEqual(3u, resolver.ResolveNonRecursiveFromCacheOrReferral(new DnsQuerySpec("nx-rd0.example", 1, 1)).EffectiveResponseCode);
            Assert.AreEqual(0u, resolver.ResolveNonRecursiveFromCacheOrReferral(new DnsQuerySpec("nodata-rd0.example", 1, 1)).EffectiveResponseCode);

            // RD=0 miss -> delegation referral with glue
            cache.StoreDelegation("deleg.example", [new NsTarget("ns1.deleg.example", 300, [IPAddress.Parse("198.51.100.88")])]);
            DnsMessage rd0Ref = resolver.ResolveNonRecursiveFromCacheOrReferral(new DnsQuerySpec("www.deleg.example", 1, 1));
            Assert.AreEqual(0u, rd0Ref.EffectiveResponseCode);
            Assert.AreEqual(1, rd0Ref.Authorities.Count);
            Assert.AreEqual(1, rd0Ref.Additionals.Count);

            // RD=1 AAAA when EnableIPv6=false
            RecursiveResolutionResult rd1V6 = await resolver.ResolveAsync(
                new DnsQuerySpec("www.example", 28, 1), true, false, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(2), CancellationToken.None, clientAddress: IPAddress.Parse("192.0.2.10"));
            Assert.AreEqual(0u, rd1V6.Message.EffectiveResponseCode);
            Assert.AreEqual(0, rd1V6.Message.Answers.Count);

            // Pre-build signed DNSKEY/DS and corrupt RRSIG packets for signed.example
            DnsResourceRecord rootKey = rootZone.BuildDnskeyRecord();
            DnsResourceRecord rootKeySig = rootZone.SignRrSet([rootKey]);

            DnsResourceRecord childDs = signedZone.BuildDsRecord();
            DnsResourceRecord childDsSig = rootZone.SignRrSet([childDs]);

            DnsResourceRecord childKey = signedZone.BuildDnskeyRecord();
            DnsResourceRecord childKeySig = signedZone.SignRrSet([childKey]);

            DnsResourceRecord realA = FakeDnssecZone.BuildARecord("signed.example.", "192.0.2.99");
            DnsResourceRecord bogusSig = signedZone.SignRrSet([realA], corruptSignature: true);

            factory.UdpHandler = (ep, q, _) =>
            {
                ushort id = ExtractTxId(q);
                string qn = ExtractQName(q);
                ushort qt = ExtractQType(q);

                if (qn == "." && qt == 48)
                {
                    return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                        .WithHeader(id: id, isResponse: true, aa: true, rd: true, ra: true)
                        .AddQuestion(".", 48)
                        .AddAnswer(".", 48, 1, 3600, rootKey.RawRData)
                        .AddAnswer(".", 46, 1, 3600, rootKeySig.RawRData)
                        .Build());
                }
                if (qn == "signed.example" && qt == 43)
                {
                    return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                        .WithHeader(id: id, isResponse: true, aa: true, rd: true, ra: true)
                        .AddQuestion(qn, 43)
                        .AddAnswer(qn, 43, 1, 3600, childDs.RawRData)
                        .AddAnswer(qn, 46, 1, 3600, childDsSig.RawRData)
                        .Build());
                }
                if (qn == "signed.example" && qt == 48)
                {
                    return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                        .WithHeader(id: id, isResponse: true, aa: true, rd: true, ra: true)
                        .AddQuestion(qn, 48)
                        .AddAnswer(qn, 48, 1, 3600, childKey.RawRData)
                        .AddAnswer(qn, 46, 1, 3600, childKeySig.RawRData)
                        .Build());
                }
                if (qn == "signed.example" && qt == 1)
                {
                    return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                        .WithHeader(id: id, isResponse: true, aa: true, rd: true, ra: true)
                        .AddQuestion(qn, 1)
                        .AddAnswer(qn, 1, 1, 300, realA.RawRData)
                        .AddAnswer(qn, 46, 1, 300, bogusSig.RawRData)
                        .Build());
                }

                // TLD DS query for ".example." -> unsigned referral / NODATA
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, rcode: 0));
            };

            // CD=0 rejects Bogus with SERVFAIL (2)
            RecursiveResolutionResult bogusCd0 = await resolver.ResolveAsync(
                new DnsQuerySpec("signed.example", 1, 1), true, true, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(4), CancellationToken.None, checkingDisabled: false);
            Assert.AreEqual(2u, bogusCd0.Message.EffectiveResponseCode);
            Assert.AreEqual(DnssecStatus.Bogus, bogusCd0.Message.DnssecStatus);

            // CD=1 returns answers despite Bogus validation status
            RecursiveResolutionResult bogusCd1 = await resolver.ResolveAsync(
                new DnsQuerySpec("signed.example", 1, 1), true, true, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(4), CancellationToken.None, checkingDisabled: true);
            Assert.AreEqual(0u, bogusCd1.Message.EffectiveResponseCode);
            Assert.IsTrue(bogusCd1.Message.Answers.Count > 0);

            // Client flood burst triggering DampenReject -> immediate SERVFAIL with 0 extra network queries
            IPAddress abusiveClient = IPAddress.Parse("203.0.113.250");
            factory.UdpHandler = (ep, q, _) => Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, rcode: 2));
            bool sawZeroNetworkReject = false;
            for (int i = 0; i < 60; i++)
            {
                int prev = factory.UdpRequestsSent;
                RecursiveResolutionResult burstRes = await resolver.ResolveAsync(
                    new DnsQuerySpec($"bad{i}.flood.test", 1, 1), true, false, TimeSpan.FromMilliseconds(200), TimeSpan.FromSeconds(1), CancellationToken.None, clientAddress: abusiveClient);
                if (burstRes.Message.EffectiveResponseCode == 2 && burstRes.NetworkQueries == 0 && factory.UdpRequestsSent == prev)
                {
                    sawZeroNetworkReject = true;
                    break;
                }
            }
            Assert.IsTrue(sawZeroNetworkReject);
            Assert.IsTrue(resolver.ScrubTransientState() >= 0);
        }
    }

    [TestMethod]
    public async Task Resolver_RoutingRules_SingleFlightCoalescingAndCancel_GluelessNs_DsParentCut_AndLameReferrals()
    {
        var (resolver, _, factory, pool, _, _) = CreateEnv(o =>
        {
            o.Resolution.Mode = DnsResolutionMode.PredefinedUpstream;
            o.Resolution.UpstreamForwarders = ["198.51.100.1:53"];
            o.Routing.Rules =
            [
                new DnsRoutingRuleOptions
                {
                    Zone = "corp.local",
                    Nameservers = ["192.0.2.10:53", "192.0.2.11:53"],
                    BypassDnssecValidation = true,
                    RecursionDesired = true
                },
                new DnsRoutingRuleOptions
                {
                    Zone = "10.20.30.0/24",
                    Nameservers = ["192.0.2.12:53"],
                    BypassDnssecValidation = true,
                    RecursionDesired = false
                },
                new DnsRoutingRuleOptions
                {
                    Zone = "fd00:abcd::/32",
                    Nameservers = ["192.0.2.13:53"],
                    BypassDnssecValidation = true,
                    RecursionDesired = false
                },
                new DnsRoutingRuleOptions
                {
                    Zone = "deadroute.local",
                    Nameservers = ["0.0.0.0:53"],
                    BypassDnssecValidation = true
                }
            ];
        });

        await using (pool)
        {
            factory.UdpHandler = async (ep, q, ct) =>
            {
                string qn = ExtractQName(q);
                ushort id = ExtractTxId(q);
                if (qn == "sf.corp.local")
                {
                    await Task.Delay(80, ct);
                    return FakeDnsFixtures.BuildResponse(q, IPAddress.Parse("10.1.1.1"));
                }
                if (ep.Address.Equals(IPAddress.Parse("192.0.2.10")) && qn == "tc.corp.local")
                {
                    return FakeDnsFixtures.BuildResponse(q, truncated: true);
                }
                if (ep.Address.Equals(IPAddress.Parse("192.0.2.12")))
                {
                    return new FakeDnsPacketBuilder()
                        .WithHeader(id: id, isResponse: true, aa: true, rd: false, ra: false)
                        .AddQuestion(qn, ExtractQType(q))
                        .AddAnswer(qn, 12, 1, 300, EncodeName("host5.internal."))
                        .Build();
                }
                if (ep.Address.Equals(IPAddress.Parse("192.0.2.13")))
                {
                    return new FakeDnsPacketBuilder()
                        .WithHeader(id: id, isResponse: true, aa: true, rd: false, ra: false)
                        .AddQuestion(qn, ExtractQType(q))
                        .AddAnswer(qn, 12, 1, 300, EncodeName("v6host.internal."))
                        .Build();
                }
                return FakeDnsFixtures.BuildResponse(q, IPAddress.Parse("192.0.2.50"));
            };

            factory.TcpHandler = (ep, q, _) => Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, IPAddress.Parse("10.9.9.9")));

            using var cancelFollowerCts = new CancellationTokenSource(20);
            Task<RecursiveResolutionResult> leader = resolver.ResolveAsync(
                new DnsQuerySpec("sf.corp.local", 1, 1), true, false, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(3), CancellationToken.None);
            Task<RecursiveResolutionResult> follower = resolver.ResolveAsync(
                new DnsQuerySpec("sf.corp.local", 1, 1), true, false, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(3), CancellationToken.None);
            Task<RecursiveResolutionResult> canceledFollower = resolver.ResolveAsync(
                new DnsQuerySpec("sf.corp.local", 1, 1), true, false, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(3), cancelFollowerCts.Token);

            await Task.WhenAll(leader, follower, canceledFollower);
            Assert.AreEqual(0u, leader.Result.Message.EffectiveResponseCode);
            Assert.AreEqual(0u, follower.Result.Message.EffectiveResponseCode);
            Assert.IsTrue(leader.Result.Coalesced || follower.Result.Coalesced);
            Assert.AreEqual(2u, canceledFollower.Result.Message.EffectiveResponseCode);

            RecursiveResolutionResult routedTcp = await resolver.ResolveAsync(
                new DnsQuerySpec("tc.corp.local", 1, 1), true, false, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(3), CancellationToken.None);
            Assert.AreEqual(0u, routedTcp.Message.EffectiveResponseCode);

            RecursiveResolutionResult ptr4 = await resolver.ResolveAsync(
                new DnsQuerySpec("5.30.20.10.in-addr.arpa", 12, 1), true, false, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(3), CancellationToken.None);
            Assert.AreEqual(0u, ptr4.Message.EffectiveResponseCode);
            RecursiveResolutionResult ptr6 = await resolver.ResolveAsync(
                new DnsQuerySpec("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.c.b.a.0.0.d.f.ip6.arpa", 12, 1), true, false, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(3), CancellationToken.None);
            Assert.AreEqual(0u, ptr6.Message.EffectiveResponseCode);

            RecursiveResolutionResult deadRoute = await resolver.ResolveAsync(
                new DnsQuerySpec("x.deadroute.local", 1, 1), true, false, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(3), CancellationToken.None);
            Assert.AreEqual(2u, deadRoute.Message.EffectiveResponseCode);
        }

        // 2. Iterative glueless NS resolution (forceResolveUncached fallback), DS parent cut, & last-resort non-AA SOA
        var (iterRes, iterCache, iterFactory, iterPool, _, _) = CreateEnv(o =>
        {
            o.Resolution.Mode = DnsResolutionMode.RecursiveFromRoots;
            o.Upstream.QueryTimeout = TimeSpan.FromMilliseconds(200);
            o.Upstream.Retry.MaxRetries = 0;
        });

        await using (iterPool)
        {
            IPAddress gluelessNsIp = IPAddress.Parse("198.51.100.70");
            IPAddress helperCutIp = IPAddress.Parse("198.51.100.71");
            IPAddress deadGlueIp = IPAddress.Parse("198.51.100.72");

            iterCache.StoreDelegation("glueless.example",
            [
                new NsTarget("deadns.glueless.example", 300, [deadGlueIp]),
                new NsTarget("ns.helper.net", 300, Array.Empty<IPAddress>())
            ]);
            iterCache.StoreDelegation("helper.net",
            [
                new NsTarget("ns1.helper.net", 300, [helperCutIp])
            ]);

            iterFactory.UdpHandler = (ep, q, _) =>
            {
                ushort id = ExtractTxId(q);
                string qn = ExtractQName(q);
                ushort qt = ExtractQType(q);

                if (ep.Address.Equals(deadGlueIp))
                {
                    return Task.FromResult<byte[]?>(null);
                }
                if (ep.Address.Equals(helperCutIp) && qn == "ns.helper.net")
                {
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, gluelessNsIp));
                }
                if (ep.Address.Equals(gluelessNsIp))
                {
                    if (qn == "non-aa-soa.glueless.example")
                    {
                        return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                            .WithHeader(id: id, isResponse: true, rcode: 0, aa: false, rd: false, ra: false)
                            .AddQuestion(qn, qt)
                            .AddAuthority("glueless.example", 6, 1, 120, BuildSoaRdata("glueless.example", 120))
                            .Build());
                    }
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, IPAddress.Parse("203.0.113.88")));
                }
                if (qt == 43 && qn == "sub.helper.net")
                {
                    byte[] dsWire = [0x01, 0x02, 0x08, 0x02, 0xAA, 0xBB, 0xCC, 0xDD];
                    return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                        .WithHeader(id: id, isResponse: true, rcode: 0, aa: false, rd: false, ra: false)
                        .AddQuestion(qn, 43)
                        .AddAuthority("sub.helper.net", 43, 1, 300, dsWire)
                        .Build());
                }

                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, rcode: 3));
            };

            RecursiveResolutionResult gluelessOk = await iterRes.ResolveAsync(
                new DnsQuerySpec("app.glueless.example", 1, 1), true, false, TimeSpan.FromMilliseconds(250), TimeSpan.FromSeconds(4), CancellationToken.None);
            Assert.AreEqual(0u, gluelessOk.Message.EffectiveResponseCode);
            Assert.IsTrue(gluelessOk.Message.Answers.Any(a => a.RData == "203.0.113.88"));

            RecursiveResolutionResult nonAaSoa = await iterRes.ResolveAsync(
                new DnsQuerySpec("non-aa-soa.glueless.example", 1, 1), true, false, TimeSpan.FromMilliseconds(250), TimeSpan.FromSeconds(4), CancellationToken.None);
            Assert.AreEqual(0u, nonAaSoa.Message.EffectiveResponseCode);

            iterCache.StoreDelegation("sub.helper.net", [new NsTarget("ns1.sub.helper.net", 300, [gluelessNsIp])]);
            RecursiveResolutionResult dsRes = await iterRes.ResolveAsync(
                new DnsQuerySpec("sub.helper.net", 43, 1), true, false, TimeSpan.FromMilliseconds(250), TimeSpan.FromSeconds(4), CancellationToken.None);
            Assert.AreEqual(0u, dsRes.Message.EffectiveResponseCode);
        }
    }

    [TestMethod]
    public async Task Resolver_Scraping_NsecBitmapDiscovery_CnameRefresh_Preemption_AndNxShortCircuit()
    {
        using var rootZone = new FakeDnssecZone(".");
        using var exampleZone = new FakeDnssecZone("example.");
        using var scrapeNsecZone = new FakeDnssecZone("scrape-nsec.example.");

        var (resolver, cache, factory, pool, health, _) = CreateEnv(
            o =>
            {
                o.Resolution.Mode = DnsResolutionMode.PredefinedUpstream;
                o.Resolution.UpstreamForwarders = ["198.51.100.1:53"];
                o.Dnssec.Enabled = true;
                o.EnableIPv6 = false;
                o.Cache.Scraping.Types = ["A", "AAAA", "TXT"];
                o.Cache.Scraping.MaxTypeWorkersPerDomain = 2;
            },
            customRoots: [rootZone.DsDetails]);

        DnsResourceRecord rootKey = rootZone.BuildDnskeyRecord();
        DnsResourceRecord rootKeySig = rootZone.SignRrSet([rootKey]);
        DnsResourceRecord exampleDs = exampleZone.BuildDsRecord();
        DnsResourceRecord exampleDsSig = rootZone.SignRrSet([exampleDs]);
        DnsResourceRecord exampleKey = exampleZone.BuildDnskeyRecord();
        DnsResourceRecord exampleKeySig = exampleZone.SignRrSet([exampleKey]);
        DnsResourceRecord scrapeDs = scrapeNsecZone.BuildDsRecord();
        DnsResourceRecord scrapeDsSig = exampleZone.SignRrSet([scrapeDs]);
        DnsResourceRecord scrapeKey = scrapeNsecZone.BuildDnskeyRecord();
        DnsResourceRecord scrapeKeySig = scrapeNsecZone.SignRrSet([scrapeKey]);

        DnsResourceRecord scrapeNsecRr = FakeDnssecZone.BuildNsecRecord("scrape-nsec.example.", "z.scrape-nsec.example.", [1, 16, 33, 47]);
        DnsResourceRecord scrapeNsecSig = scrapeNsecZone.SignRrSet([scrapeNsecRr]);

        DnsResourceRecord exSoa = FakeDnssecZone.BuildSoaRecord("example.");
        DnsResourceRecord exSoaSig = exampleZone.SignRrSet([exSoa]);
        DnsResourceRecord exNxNsec = FakeDnssecZone.BuildNsecRecord("example.", "z.example.", [6, 46, 47]);
        DnsResourceRecord exNxNsecSig = exampleZone.SignRrSet([exNxNsec]);

        DnsResourceRecord scrapeARec = FakeDnssecZone.BuildARecord("scrape-nsec.example.", "192.0.2.80");
        DnsResourceRecord scrapeASig = scrapeNsecZone.SignRrSet([scrapeARec]);

        byte[]? TryServeSignedChain(string qn, ushort qt, ushort id)
        {
            if (qn == "." && qt == 48)
            {
                return new FakeDnsPacketBuilder()
                    .WithHeader(id: id, isResponse: true, aa: true, rd: true, ra: true)
                    .AddQuestion(".", 48)
                    .AddAnswer(".", 48, 1, 3600, rootKey.RawRData)
                    .AddAnswer(".", 46, 1, 3600, rootKeySig.RawRData)
                    .Build();
            }
            if (qn == "example" && qt == 43)
            {
                return new FakeDnsPacketBuilder()
                    .WithHeader(id: id, isResponse: true, aa: true, rd: true, ra: true)
                    .AddQuestion("example", 43)
                    .AddAnswer("example", 43, 1, 3600, exampleDs.RawRData)
                    .AddAnswer("example", 46, 1, 3600, exampleDsSig.RawRData)
                    .Build();
            }
            if (qn == "example" && qt == 48)
            {
                return new FakeDnsPacketBuilder()
                    .WithHeader(id: id, isResponse: true, aa: true, rd: true, ra: true)
                    .AddQuestion("example", 48)
                    .AddAnswer("example", 48, 1, 3600, exampleKey.RawRData)
                    .AddAnswer("example", 46, 1, 3600, exampleKeySig.RawRData)
                    .Build();
            }
            if (qn == "scrape-nsec.example" && qt == 43)
            {
                return new FakeDnsPacketBuilder()
                    .WithHeader(id: id, isResponse: true, aa: true, rd: true, ra: true)
                    .AddQuestion(qn, 43)
                    .AddAnswer(qn, 43, 1, 3600, scrapeDs.RawRData)
                    .AddAnswer(qn, 46, 1, 3600, scrapeDsSig.RawRData)
                    .Build();
            }
            if (qn == "scrape-nsec.example" && qt == 48)
            {
                return new FakeDnsPacketBuilder()
                    .WithHeader(id: id, isResponse: true, aa: true, rd: true, ra: true)
                    .AddQuestion(qn, 48)
                    .AddAnswer(qn, 48, 1, 3600, scrapeKey.RawRData)
                    .AddAnswer(qn, 46, 1, 3600, scrapeKeySig.RawRData)
                    .Build();
            }
            if (qt == 43 && qn.EndsWith(".example", StringComparison.Ordinal))
            {
                // Prove unsigned child delegation under example. via signed NSEC (no DS type in bitmap)
                return new FakeDnsPacketBuilder()
                    .WithHeader(id: id, isResponse: true, aa: true, rd: true, ra: true)
                    .AddQuestion(qn, 43)
                    .AddAuthority("example.", 6, 1, 300, exSoa.RawRData)
                    .AddAuthority("example.", 46, 1, 300, exSoaSig.RawRData)
                    .AddAuthority("example.", 47, 1, 300, exNxNsec.RawRData)
                    .AddAuthority("example.", 46, 1, 300, exNxNsecSig.RawRData)
                    .Build();
            }
            return null;
        }

        await using (pool)
        {
            Assert.AreEqual(DnsScrapeOutcome.Skipped, await resolver.ScrapeDomainAllTypesAsync(".", 1, true, CancellationToken.None));
            Assert.AreEqual(DnsScrapeOutcome.Skipped, await resolver.ScrapeDomainAllTypesAsync("localhost", 1, true, CancellationToken.None));

            cache.StoreNegative("dead.example", 1, 1, dnssecOk: true, isNxDomain: true,
                [FakeDnssecZone.BuildSoaRecord("dead.example.", 120)],
                DnssecStatus.Insecure);
            Assert.AreEqual(DnsScrapeOutcome.NxDomain, await resolver.ScrapeDomainAllTypesAsync("dead.example", 1, true, CancellationToken.None));

            using (health.EnterClientActivityScope("busy.example"))
            {
                Assert.AreEqual(DnsScrapeOutcome.PreemptedByClient, await resolver.ScrapeDomainAllTypesAsync("busy.example", 1, true, CancellationToken.None));
            }

            var scrapedTypes = new ConcurrentBag<ushort>();
            factory.UdpHandler = (ep, q, _) =>
            {
                ushort id = ExtractTxId(q);
                string qn = ExtractQName(q);
                ushort qt = ExtractQType(q);
                scrapedTypes.Add(qt);

                byte[]? dnssecReply = TryServeSignedChain(qn, qt, id);
                if (dnssecReply is not null)
                {
                    return Task.FromResult<byte[]?>(dnssecReply);
                }

                if (qn == "scrape-nsec.example" && qt == 47)
                {
                    return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                        .WithHeader(id: id, isResponse: true, rcode: 0, aa: true, rd: true, ra: true)
                        .AddQuestion(qn, 47)
                        .AddAnswer(qn, 47, 1, 300, scrapeNsecRr.RawRData)
                        .AddAnswer(qn, 46, 1, 300, scrapeNsecSig.RawRData)
                        .Build());
                }

                if (qn == "scrape-nsec.example" && qt == 1)
                {
                    return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                        .WithHeader(id: id, isResponse: true, rcode: 0, aa: true, rd: true, ra: true)
                        .AddQuestion(qn, 1)
                        .AddAnswer(qn, 1, 1, 300, scrapeARec.RawRData)
                        .AddAnswer(qn, 46, 1, 300, scrapeASig.RawRData)
                        .Build());
                }

                if (qn == "scrape-nsec.example")
                {
                    // Return signed NODATA/answer so validation marks Secure
                    DnsResourceRecord rec = FakeDnssecZone.BuildNsecRecord(qn + ".", "z.scrape-nsec.example.", [1, 16, 33, 47]);
                    DnsResourceRecord sig = scrapeNsecZone.SignRrSet([rec]);
                    return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                        .WithHeader(id: id, isResponse: true, rcode: 0, aa: true, rd: true, ra: true)
                        .AddQuestion(qn, qt)
                        .AddAuthority("scrape-nsec.example.", 6, 1, 300, FakeDnssecZone.BuildSoaRecord("scrape-nsec.example.").RawRData)
                        .AddAuthority("scrape-nsec.example.", 46, 1, 300, scrapeNsecZone.SignRrSet([FakeDnssecZone.BuildSoaRecord("scrape-nsec.example.")]).RawRData)
                        .AddAuthority("scrape-nsec.example.", 47, 1, 300, rec.RawRData)
                        .AddAuthority("scrape-nsec.example.", 46, 1, 300, sig.RawRData)
                        .Build());
                }

                if (qn == "scrape-nx.example" && qt == 1)
                {
                    return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                        .WithHeader(id: id, isResponse: true, rcode: 3, aa: true, rd: true, ra: true)
                        .AddQuestion(qn, 1)
                        .AddAuthority("example.", 6, 1, 300, exSoa.RawRData)
                        .AddAuthority("example.", 46, 1, 300, exSoaSig.RawRData)
                        .AddAuthority("example.", 47, 1, 300, exNxNsec.RawRData)
                        .AddAuthority("example.", 46, 1, 300, exNxNsecSig.RawRData)
                        .Build());
                }

                if (qn == "phase2-nx.example" && qt != 1)
                {
                    return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                        .WithHeader(id: id, isResponse: true, rcode: 3, aa: true, rd: true, ra: true)
                        .AddQuestion(qn, qt)
                        .AddAuthority("example.", 6, 1, 300, exSoa.RawRData)
                        .AddAuthority("example.", 46, 1, 300, exSoaSig.RawRData)
                        .AddAuthority("example.", 47, 1, 300, exNxNsec.RawRData)
                        .AddAuthority("example.", 46, 1, 300, exNxNsecSig.RawRData)
                        .Build());
                }

                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, IPAddress.Parse("192.0.2.80")));
            };

            DnsScrapeOutcome scrapeOk = await resolver.ScrapeDomainAllTypesAsync("scrape-nsec.example", 1, dnssecOk: true, CancellationToken.None);
            Assert.AreEqual(DnsScrapeOutcome.Success, scrapeOk);
            Assert.IsTrue(scrapedTypes.Contains((ushort)33), "NSEC bitmap should schedule SRV (33).");

            DnsScrapeOutcome scrapeNx = await resolver.ScrapeDomainAllTypesAsync("scrape-nx.example", 1, dnssecOk: true, CancellationToken.None);
            Assert.AreEqual(DnsScrapeOutcome.NxDomain, scrapeNx);

            DnsScrapeOutcome scrapePhase2Nx = await resolver.ScrapeDomainAllTypesAsync("phase2-nx.example", 1, dnssecOk: true, CancellationToken.None);
            Assert.AreEqual(DnsScrapeOutcome.NxDomain, scrapePhase2Nx);

            Assert.IsTrue(await resolver.RefreshCachedRecordAsync("any.example", 28, 1, false, CancellationToken.None));
            Assert.IsTrue(await resolver.RefreshCachedRecordAsync("localhost", 1, 1, false, CancellationToken.None));

            var (refreshResolver, _, refreshFactory, refreshPool, _, _) = CreateEnv(o =>
            {
                o.Resolution.Mode = DnsResolutionMode.PredefinedUpstream;
                o.Resolution.UpstreamForwarders = ["198.51.100.1:53"];
                o.Dnssec.Enabled = false;
            });
            await using (refreshPool)
            {
                refreshFactory.UdpHandler = (ep, q, _) =>
                {
                    string qn = ExtractQName(q);
                    if (qn == "alias-refresh.example")
                    {
                        return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildCnameResponse(q, "real-refresh.example"));
                    }
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, IPAddress.Parse("192.0.2.90")));
                };
                Assert.IsTrue(await refreshResolver.RefreshCachedRecordAsync("alias-refresh.example", 1, 1, dnssecOk: false, CancellationToken.None));
            }

            factory.UdpHandler = async (_, _, ct) =>
            {
                await Task.Delay(500, ct);
                return null;
            };
            var (timeoutResolver, _, _, timeoutPool, _, _) = CreateEnv(o =>
            {
                o.Resolution.Mode = DnsResolutionMode.PredefinedUpstream;
                o.Resolution.UpstreamForwarders = ["198.51.100.1:53"];
                o.Resolution.QueryBudget = TimeSpan.FromMilliseconds(80);
                o.Upstream.QueryTimeout = TimeSpan.FromMilliseconds(80);
                o.Upstream.Retry.MaxRetries = 0;
            });
            await using (timeoutPool)
            {
                Assert.IsFalse(await timeoutResolver.RefreshCachedRecordAsync("slow.example", 1, 1, false, CancellationToken.None));
            }
        }
    }
}
