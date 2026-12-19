#nullable enable

using System.Net;
using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Integration;

[TestClass]
public sealed class DnsRecursiveResolverComprehensiveTests
{
    private static readonly TimeSpan ExchangeTimeout = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan Budget = TimeSpan.FromSeconds(5);

    private static (DnsRecursiveResolver Resolver, DnsRecordCache Cache, FakeNetworkTransportFactory Factory, DnsTcpConnectionPool Pool, UpstreamServerHealthManager Health) CreateEnv(
        Action<DnsServerOptions>? configure = null,
        IDnssecValidator? customValidator = null)
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Cache.MinRecordTtlSeconds = 0;
        opts.Cache.Scraping.Timeout = TimeSpan.FromSeconds(5);
        opts.Cache.Scraping.Types = ["A", "AAAA", "NS", "TXT", "MX"];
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
        IDnssecValidator validator = customValidator ?? new DnssecValidator(dnssecOpts, NullLogger<DnssecValidator>.Instance);
        var resolver = new DnsRecursiveResolver(executor, health, cache, dnssecOpts is not null ? validator : validator, routing, anomaly, options, NullLogger<DnsRecursiveResolver>.Instance);
        return (resolver, cache, factory, pool, health);
    }

    private static string ExtractQName(byte[] query)
    {
        IncomingDnsQuery req = DnsWireProtocol.TryParseIncomingQuery(query).Value!;
        return DnsNameUtil.NormalizeFqdn(req.Question!.Name);
    }

    private static ushort ExtractQType(byte[] query) =>
        DnsWireProtocol.TryParseIncomingQuery(query).Value!.Question!.QType;

    [TestMethod]
    public async Task Resolver_SingleFlightCoalescing_SharesOneUpstreamCall()
    {
        var (resolver, _, factory, pool, _) = CreateEnv();
        await using (pool)
        {
            var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            int calls = 0;
            factory.UdpHandler = async (_, query, _) =>
            {
                Interlocked.Increment(ref calls);
                await gate.Task;
                return FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("192.0.2.50"), 300);
            };

            var spec = new DnsQuerySpec("coalesce.example", 1, 1);
            Task<RecursiveResolutionResult> t1 = resolver.ResolveAsync(spec, true, false, ExchangeTimeout, Budget, CancellationToken.None);
            Task<RecursiveResolutionResult> t2 = resolver.ResolveAsync(spec, true, false, ExchangeTimeout, Budget, CancellationToken.None);

            await Task.Delay(100);
            gate.SetResult();
            RecursiveResolutionResult[] results = await Task.WhenAll(t1, t2);

            Assert.AreEqual(0u, results[0].Message.EffectiveResponseCode);
            Assert.AreEqual(0u, results[1].Message.EffectiveResponseCode);
            Assert.IsTrue(calls == 1 || results.Any(r => r.Coalesced));
        }
    }

    [TestMethod]
    public async Task Resolver_CnameLoopAndDnameSynthesis()
    {
        var (resolver, _, factory, pool, _) = CreateEnv(o => o.Resolution.MaxCnameDepth = 4);
        await using (pool)
        {
            factory.UdpHandler = (_, query, _) =>
            {
                string name = ExtractQName(query);
                if (name == "loop-a.example")
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildCnameResponse(query, "loop-b.example", 300));
                if (name == "loop-b.example")
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildCnameResponse(query, "loop-a.example", 300));
                if (name == "sub.old.example")
                {
                    ushort qid = (ushort)((query[0] << 8) | query[1]);
                    byte[] dnameResp = new FakeDnsPacketBuilder()
                        .WithHeader(id: qid, isResponse: true, aa: true, rd: true, ra: true, rcode: 0)
                        .AddQuestion(name, 1, 1)
                        .AddAnswer("old.example", 39, 1, 300, FakeDnsPacketBuilder.EncodeName("new.example"))
                        .Build();
                    return Task.FromResult<byte[]?>(dnameResp);
                }
                if (name == "sub.new.example")
                {
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("192.0.2.77"), 300));
                }
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, rcode: 3));
            };

            // CNAME loop terminates gracefully without hanging
            RecursiveResolutionResult loopRes = await resolver.ResolveAsync(new DnsQuerySpec("loop-a.example", 1, 1), true, false, ExchangeTimeout, Budget, CancellationToken.None);
            Assert.IsNotNull(loopRes);

            // DNAME substitution resolves sub.old.example -> sub.new.example -> 192.0.2.77
            RecursiveResolutionResult dnameRes = await resolver.ResolveAsync(new DnsQuerySpec("sub.old.example", 1, 1), true, false, ExchangeTimeout, Budget, CancellationToken.None);
            Assert.AreEqual(0u, dnameRes.Message.EffectiveResponseCode);
            Assert.IsTrue(dnameRes.Message.Answers.Any(r => r.Type == 1 && r.RData == "192.0.2.77"));
        }
    }

    [TestMethod]
    public async Task Resolver_IterativeGluelessNsReferralAndNonRecursiveCache()
    {
        var (resolver, cache, factory, pool, _) = CreateEnv(o =>
        {
            o.Resolution.Mode = DnsResolutionMode.RecursiveFromRoots;
            o.Resolution.MaxDelegationHops = 6;
            o.Resolution.MaxNsResolutionDepth = 3;
        });

        await using (pool)
        {
            factory.UdpHandler = (ep, query, _) =>
            {
                string name = ExtractQName(query);
                ushort qtype = ExtractQType(query);
                if (name == "ns1.helper.test" && qtype == 1)
                {
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("198.51.100.77"), 300));
                }
                if (ep.Address.Equals(IPAddress.Parse("198.51.100.77")))
                {
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("192.0.2.88"), 300));
                }
                // Root/TLD returns glueless referral to ns1.helper.test
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildReferralResponse(query, "glueless.test", "ns1.helper.test", glueIp: null, ttl: 300));
            };

            RecursiveResolutionResult res = await resolver.ResolveAsync(new DnsQuerySpec("www.glueless.test", 1, 1), true, false, ExchangeTimeout, Budget, CancellationToken.None);
            Assert.AreEqual(0u, res.Message.EffectiveResponseCode);
            Assert.IsTrue(res.Message.Answers.Any(a => a.RData == "192.0.2.88"));

            // Non-recursive from cache now hits the cached answer
            DnsMessage nonRec = resolver.ResolveNonRecursiveFromCacheOrReferral(new DnsQuerySpec("www.glueless.test", 1, 1), dnssecOk: false);
            Assert.AreEqual(0u, nonRec.EffectiveResponseCode);
            Assert.IsTrue(nonRec.Answers.Any(a => a.RData == "192.0.2.88"));

            // Non-recursive referral for uncached domain with cached delegation
            cache.StoreDelegation("ref.test", [new NsTarget("ns1.ref.test", 300, [IPAddress.Parse("198.51.100.90")])]);
            DnsMessage refRes = resolver.ResolveNonRecursiveFromCacheOrReferral(new DnsQuerySpec("host.ref.test", 1, 1), dnssecOk: false);
            Assert.IsTrue(refRes.Authorities.Any(r => r.Type == 2));
        }
    }

    [TestMethod]
    public async Task Resolver_ScrapeDomainAllTypes_SuccessPreemptionNxDomainAndFailure()
    {
        var (resolver, cache, factory, pool, health) = CreateEnv(o =>
        {
            o.Cache.Scraping.Types = ["A", "AAAA", "NS", "TXT", "MX"];
            o.EnableIPv6 = false; // AAAA skipped
        });

        await using (pool)
        {
            factory.UdpHandler = (_, query, _) =>
            {
                string name = ExtractQName(query);
                ushort qtype = ExtractQType(query);

                ushort qid = (ushort)((query[0] << 8) | query[1]);
                if (name == "nx.example")
                {
                    byte[] nx = new FakeDnsPacketBuilder()
                        .WithHeader(id: qid, isResponse: true, aa: true, rd: true, ra: true, rcode: 3)
                        .AddQuestion(name, qtype, 1)
                        .AddAuthority("example", 6, 1, 120, FakeDnsPacketBuilder.SoaRData("ns1.example", "h.example", 1, 3600, 900, 604800, 120))
                        .Build();
                    return Task.FromResult<byte[]?>(nx);
                }
                if (name == "fail.example")
                {
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, rcode: 2));
                }
                if (qtype == 1)
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("192.0.2.40"), 300));
                if (qtype == 16)
                    return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                        .WithHeader(id: qid, isResponse: true, aa: true, rd: true, ra: true)
                        .AddQuestion(name, qtype, 1)
                        .AddAnswer(name, 16, 1, 300, FakeDnsPacketBuilder.TxtRData("v=spf1 -all"))
                        .Build());
                return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                    .WithHeader(id: qid, isResponse: true, aa: true, rd: true, ra: true)
                    .AddQuestion(name, qtype, 1)
                    .AddAuthority(name, 6, 1, 120, FakeDnsPacketBuilder.SoaRData("ns1." + name, "h." + name, 1, 3600, 900, 604800, 120))
                    .Build());
            };

            // Root & special-use skipped
            Assert.AreEqual(DnsScrapeOutcome.Skipped, await resolver.ScrapeDomainAllTypesAsync(".", 1, false, CancellationToken.None));
            Assert.AreEqual(DnsScrapeOutcome.Skipped, await resolver.ScrapeDomainAllTypesAsync("app.localhost", 1, false, CancellationToken.None));

            // Preempted when live client queries same domain
            using (health.EnterClientActivityScope("busy.example"))
            {
                Assert.AreEqual(DnsScrapeOutcome.PreemptedByClient, await resolver.ScrapeDomainAllTypesAsync("busy.example", 1, false, CancellationToken.None));
            }

            // Full scrape succeeds and caches A + TXT
            DnsScrapeOutcome ok = await resolver.ScrapeDomainAllTypesAsync("scrape.example", 1, false, CancellationToken.None);
            Assert.AreEqual(DnsScrapeOutcome.Success, ok);
            Assert.IsTrue(cache.TryGetEntry("scrape.example", 1, 1, false, out _));
            Assert.IsTrue(cache.TryGetEntry("scrape.example", 16, 1, false, out _));

            // NXDOMAIN stops scrape immediately
            Assert.AreEqual(DnsScrapeOutcome.NxDomain, await resolver.ScrapeDomainAllTypesAsync("nx.example", 1, false, CancellationToken.None));

            // Upstream SERVFAIL fails primary scrape
            Assert.AreEqual(DnsScrapeOutcome.Failed, await resolver.ScrapeDomainAllTypesAsync("fail.example", 1, false, CancellationToken.None));

            // RefreshCachedRecordAsync works for normal, disabled IPv6, special-use, and failing domains
            Assert.IsTrue(await resolver.RefreshCachedRecordAsync("scrape.example", 1, 1, false, CancellationToken.None));
            Assert.IsTrue(await resolver.RefreshCachedRecordAsync("scrape.example", 28, 1, false, CancellationToken.None));
            Assert.IsTrue(await resolver.RefreshCachedRecordAsync("localhost", 1, 1, false, CancellationToken.None));
            Assert.IsFalse(await resolver.RefreshCachedRecordAsync("fail.example", 1, 1, false, CancellationToken.None));

            // ScrubTransientState runs cleanly
            Assert.IsTrue(resolver.ScrubTransientState() >= 0);
        }
    }

    [TestMethod]
    public async Task Resolver_UnanimousRefusedEarlyExitAndRoutingBypassDnssec()
    {
        var (resolver, _, factory, pool, _) = CreateEnv(o =>
        {
            o.Resolution.Mode = DnsResolutionMode.PredefinedUpstream;
            o.Resolution.UpstreamForwarders = ["198.51.100.1:53", "198.51.100.2:53"];
            o.Routing.Rules =
            [
                new DnsRoutingRuleOptions
                {
                    Zone = "corp.internal",
                    Nameservers = ["198.51.100.99:53"],
                    BypassDnssecValidation = true,
                    RecursionDesired = true
                }
            ];
            o.Dnssec.Enabled = true;
        });

        await using (pool)
        {
            factory.UdpHandler = (ep, query, _) =>
            {
                if (ep.Address.Equals(IPAddress.Parse("198.51.100.99")))
                {
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("10.1.2.3"), 120));
                }
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, rcode: 5)); // REFUSED
            };

            // Conditional route bypasses DNSSEC and answers from 198.51.100.99
            RecursiveResolutionResult corpRes = await resolver.ResolveAsync(new DnsQuerySpec("db.corp.internal", 1, 1), true, false, ExchangeTimeout, Budget, CancellationToken.None);
            Assert.AreEqual(0u, corpRes.Message.EffectiveResponseCode);
            Assert.AreEqual("10.1.2.3", corpRes.Message.Answers[0].RData);

            // Both predefined upstreams refuse -> resolver rejects REFUSED and returns SERVFAIL
            RecursiveResolutionResult refRes = await resolver.ResolveAsync(new DnsQuerySpec("refused.example", 1, 1), true, false, ExchangeTimeout, Budget, CancellationToken.None);
            Assert.AreEqual(2u, refRes.Message.EffectiveResponseCode);
        }
    }
}
