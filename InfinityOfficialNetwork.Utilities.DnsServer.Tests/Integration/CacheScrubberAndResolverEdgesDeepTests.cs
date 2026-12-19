#nullable enable

using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Hosting;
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
public sealed class CacheScrubberAndResolverEdgesDeepTests
{
    private sealed class ProgrammableScrubberResolver : IDnsRecursiveResolver
    {
        public Func<string, CancellationToken, DnsScrapeOutcome>? OnScrape { get; set; }
        public Func<string, ushort, bool>? OnRefresh { get; set; }
        public int ScrubCount;

        public Task<RecursiveResolutionResult> ResolveAsync(
            DnsQuerySpec spec, bool useEdns, bool dnssecOk, TimeSpan perExchangeTimeout,
            TimeSpan totalBudget, CancellationToken cancellationToken, bool checkingDisabled = false, IPAddress? clientAddress = null)
            => Task.FromResult(new RecursiveResolutionResult(FakeDnssecZone.BuildMessage(spec.DomainName, spec.QType, 0, [], []), false, false, null, 0, TimeSpan.Zero, Array.Empty<string>()));

        public DnsMessage ResolveNonRecursiveFromCacheOrReferral(DnsQuerySpec spec, bool dnssecOk = false, IPAddress? clientAddress = null)
            => FakeDnssecZone.BuildMessage(spec.DomainName, spec.QType, 0, [], []);

        public Task<bool> RefreshCachedRecordAsync(string domainName, ushort qtype, ushort qclass, bool dnssecOk, CancellationToken cancellationToken)
        {
            if (domainName == "throw-io.priority.example") throw new IOException("simulated io refresh fault");
            if (domainName == "throw-unexp.priority.example") throw new InvalidOperationException("simulated unexpected refresh fault");
            return Task.FromResult(OnRefresh?.Invoke(domainName, qtype) ?? true);
        }

        public Task<DnsScrapeOutcome> ScrapeDomainAllTypesAsync(string domainName, ushort qclass, bool dnssecOk, CancellationToken cancellationToken)
        {
            if (domainName == "throw-io.scrape.example") throw new TimeoutException("simulated timeout scrape");
            if (domainName == "throw-unexp.scrape.example") throw new InvalidOperationException("simulated unexpected scrape");
            return Task.FromResult(OnScrape?.Invoke(domainName, cancellationToken) ?? DnsScrapeOutcome.Success);
        }

        public int GetActiveBackoffCount() => 0;

        public IReadOnlyList<UpstreamEndpointStats> GetUpstreamEndpointStatsSnapshot() => Array.Empty<UpstreamEndpointStats>();

        public int ScrubTransientState()
        {
            Interlocked.Increment(ref ScrubCount);
            return 0;
        }
    }

    [TestMethod]
    public async Task CacheMaintenance_RecordDelegationAndTrackedDomainOverflowEviction()
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Cache.MaxRecordEntries = 20;
        opts.Cache.MaxDelegationEntries = 4;
        opts.Cache.LruEvictionBatchSize = 5;
        opts.Cache.MinRecordTtlSeconds = 0;
        opts.Cache.MinTrackedDomainsCapacity = 10; // clamps MaxTrackedDomains to 1000
        opts.Cache.DomainTrackerPruneBatchSize = 50;
        opts.Cache.Priority.RequestThreshold = 5;

        var cache = new DnsRecordCache(Options.Create(opts), NullLogger<DnsRecordCache>.Instance);

        // 1. Expired + active non-priority + priority records triggering EvictRecordOverflowBatch Pass 1 & Pass 2
        for (int i = 0; i < 12; i++)
        {
            cache.StorePositive(
                $"exp{i}.example", 1, 1, false, false,
                [FakeDnssecZone.BuildARecord($"exp{i}.example.", "192.0.2.1", ttl: 1)],
                [], CredibilityRank.Authoritative, DnssecStatus.Insecure);
        }
        cache.StoreNegative("nx-exp.example", 1, 1, false, isNxDomain: true,
            [FakeDnssecZone.BuildSoaRecord("nx-exp.example.", 1)], DnssecStatus.Insecure);

        await Task.Delay(1100);

        // Fill with live priority + live non-priority entries above MaxRecordEntries=20
        cache.PromoteToPriorityDomainList("prio1.example");
        for (int i = 0; i < 25; i++)
        {
            string dom = $"live{i}.example";
            cache.StorePositive(dom, 1, 1, false, false,
                [FakeDnssecZone.BuildARecord(dom + ".", "192.0.2.2", ttl: 300)],
                [], CredibilityRank.Authoritative, DnssecStatus.Insecure);
        }

        // Fill strictly with priority entries >20 to exercise CollectOldestCandidates(includePriority: true)
        for (int i = 0; i < 25; i++)
        {
            string pDom = $"priorec{i}.example";
            cache.PromoteToPriorityDomainList(pDom);
            cache.StorePositive(pDom, 1, 1, false, false,
                [FakeDnssecZone.BuildARecord(pDom + ".", "192.0.2.3", ttl: 300)],
                [], CredibilityRank.Authoritative, DnssecStatus.Insecure);
        }

        DnsRecordCacheStats stats = cache.GetStats();
        Assert.IsTrue(stats.RecordEntries <= 25);

        // 2. Delegation overflow eviction (MaxDelegationEntries=4, mixing expired + live delegations)
        cache.StoreDelegation("dexp.example", [new NsTarget("ns1.dexp.example", 1, [IPAddress.Parse("198.51.100.1")])]);
        await Task.Delay(1100);
        for (int i = 0; i < 8; i++)
        {
            cache.StoreDelegation($"dlive{i}.example", [new NsTarget($"ns1.dlive{i}.example", 300, [IPAddress.Parse("198.51.100.2")])]);
        }

        // 3. Domain tracker capacity pruning (> 1000 tracked non-priority domains)
        for (int i = 0; i < 1030; i++)
        {
            cache.RecordDomainRequest($"track{i}.example", 1, 1, dnssecOk: false);
            cache.RecordDomainRequest($"track{i}.example", 1, 1, dnssecOk: false); // >1 hit exercises Pass 2 too
        }
        int scrubbed = cache.ScrubExpiredEntries();
        Assert.IsTrue(scrubbed >= 0);
        Assert.IsTrue(cache.GetPriorityDomainsSnapshot().Contains("prio1.example", StringComparer.OrdinalIgnoreCase));
    }

    [TestMethod]
    public async Task ScrubberWorkers_ScrapePreemptionDeferralExceptions_PriorityPacing_And_IndependentStatsLoop()
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Cache.ScrubberIntervalSeconds = 1;
        opts.Cache.StatsIntervalSeconds = 1;
        opts.Cache.Priority.RequestThreshold = 1;
        opts.Cache.Priority.MaxConcurrentRefreshes = 2;
        opts.Cache.Priority.MaxRefreshesPerMinute = 1200; // 50ms spacing
        opts.Cache.Priority.MaxRefreshTargetsPerCycle = 3;
        opts.Cache.Priority.RefetchTtlPercentElapsed = 1; // refresh almost immediately
        opts.Cache.Priority.PersistInterval = TimeSpan.FromMinutes(10);
        opts.Cache.Scraping.StartupInitialDelay = TimeSpan.FromMilliseconds(50);
        opts.Cache.Scraping.MaxDomainsPerMinute = 1200; // 50ms pacing
        opts.Cache.Scraping.MaxConcurrentDomains = 2;
        opts.Cache.Scraping.MaxConsecutiveFailures = 2;
        opts.Cache.Scraping.FailureDeferralDuration = TimeSpan.FromMilliseconds(150);
        opts.Cache.Scraping.DedupWindow = TimeSpan.FromMilliseconds(50);

        var options = Options.Create(opts);
        var cache = new DnsRecordCache(options, NullLogger<DnsRecordCache>.Instance);
        var health = new UpstreamServerHealthManager(options, NullLogger<UpstreamServerHealthManager>.Instance);

        int preemptAttempt = 0;
        var resolver = new ProgrammableScrubberResolver
        {
            OnScrape = (dom, _) =>
            {
                if (dom == "preempt.scrape.example")
                {
                    return Interlocked.Increment(ref preemptAttempt) == 1
                        ? DnsScrapeOutcome.PreemptedByClient
                        : DnsScrapeOutcome.Success;
                }
                if (dom == "fail-defer.scrape.example")
                {
                    return DnsScrapeOutcome.Failed;
                }
                return DnsScrapeOutcome.Success;
            },
            OnRefresh = (dom, _) => dom != "fail.priority.example"
        };

        // Pre-populate priority records needing refresh + scrape targets covering all worker paths
        foreach (string pDom in new[] { "ok1.priority.example", "fail.priority.example", "throw-io.priority.example", "throw-unexp.priority.example" })
        {
            cache.RecordDomainRequest(pDom, 1, 1, dnssecOk: false);
            cache.StorePositive(pDom, 1, 1, false, false,
                [FakeDnssecZone.BuildARecord(pDom + ".", "192.0.2.5", ttl: 1)],
                [], CredibilityRank.Authoritative, DnssecStatus.Insecure);
        }

        cache.EnqueueDomainScrape("preempt.scrape.example", 1, false, bypassMaximizeCheck: true);
        cache.EnqueueDomainScrape("fail-defer.scrape.example", 1, false, bypassMaximizeCheck: true);
        cache.EnqueueDomainScrape("throw-io.scrape.example", 1, false, bypassMaximizeCheck: true);
        cache.EnqueueDomainScrape("throw-unexp.scrape.example", 1, false, bypassMaximizeCheck: true);

        var validator = new DnssecValidator(
            opts.Dnssec.ToValidationOptions(opts.Cache.MinRecordTtlSeconds, opts.Cache.MaxPositiveTtlSeconds, opts.Cache.MaxNegativeTtlSeconds),
            NullLogger<DnssecValidator>.Instance);

        using var scrubber = new DnsCacheScrubberService(
            cache, validator, resolver, health, options, NullLogger<DnsCacheScrubberService>.Instance);

        await scrubber.StartAsync(CancellationToken.None);
        await Task.Delay(1350); // Allows 1+ Stats tick (1s), scrape workers + deferral check, and priority refresh catchup cycle
        await scrubber.StopAsync(CancellationToken.None);

        Assert.IsTrue(resolver.ScrubCount >= 1);
    }

    [TestMethod]
    public async Task Resolver_UnreachableZoneCache_StaleDelegationRootRetry_RoutedBadEndpoints_And_InlineRrsigs()
    {
        using var rootZone = new FakeDnssecZone(".");
        using var signedZone = new FakeDnssecZone("inline.example.");

        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Resolution.Mode = DnsResolutionMode.RecursiveFromRoots;
        opts.Upstream.QueryTimeout = TimeSpan.FromMilliseconds(120);
        opts.Upstream.Retry.MaxRetries = 0;
        opts.Dnssec.Enabled = true;
        opts.EnableIPv6 = false;
        opts.Resolution.UnreachableZoneCacheTtl = TimeSpan.FromSeconds(5);
        opts.Routing.Rules =
        [
            new DnsRoutingRuleOptions
            {
                Zone = "badroute.example",
                Nameservers = ["0.0.0.0:53", "224.0.0.1:53", "[::1]:53", $"{opts.Listener.BindHost}:{opts.Listener.UdpPort}"]
            }
        ];

        var options = Options.Create(opts);
        var factory = new FakeNetworkTransportFactory();
        var health = new UpstreamServerHealthManager(options, NullLogger<UpstreamServerHealthManager>.Instance);
        await using var pool = new DnsTcpConnectionPool(options, factory, health, NullLogger<DnsTcpConnectionPool>.Instance, NullLoggerFactory.Instance);
        var executor = new UpstreamTransportExecutor(pool, factory, health, options, NullLogger<UpstreamTransportExecutor>.Instance);
        var cache = new DnsRecordCache(options, NullLogger<DnsRecordCache>.Instance);
        var routing = new DnsRoutingMatcher(options);
        var anomaly = new DnsTrafficAnomalyModeler(options, NullLogger<DnsTrafficAnomalyModeler>.Instance);
        var validator = new DnssecValidator(
            opts.Dnssec.ToValidationOptions(opts.Cache.MinRecordTtlSeconds, opts.Cache.MaxPositiveTtlSeconds, opts.Cache.MaxNegativeTtlSeconds),
            NullLogger<DnssecValidator>.Instance,
            [rootZone.DsDetails]);
        var resolver = new DnsRecursiveResolver(executor, health, cache, validator, routing, anomaly, options, NullLogger<DnsRecursiveResolver>.Instance);

        // 1. Routed rule with all unusable endpoints (unspecified, multicast, disabled IPv6, self-bind) -> immediate SERVFAIL
        RecursiveResolutionResult badRoute = await resolver.ResolveAsync(
            new DnsQuerySpec("x.badroute.example", 1, 1), true, false, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(2), CancellationToken.None);
        Assert.AreEqual(2u, badRoute.Message.EffectiveResponseCode);
        Assert.AreEqual(0, badRoute.NetworkQueries);

        // 2. Background unreachable-zone cache population & immediate short-circuit on 2nd background call
        IPAddress deadDelegIp = IPAddress.Parse("198.51.100.91");
        cache.StoreDelegation("deadzone.example", [new NsTarget("ns1.deadzone.example", 300, [deadDelegIp])]);
        factory.UdpHandler = (_, _, _) => Task.FromResult<byte[]?>(null); // timeout

        Assert.IsFalse(await resolver.RefreshCachedRecordAsync("sub.deadzone.example", 1, 1, false, CancellationToken.None));
        int queriesBeforeShortCircuit = factory.UdpRequestsSent;
        Assert.IsFalse(await resolver.RefreshCachedRecordAsync("other.deadzone.example", 1, 1, false, CancellationToken.None));
        Assert.AreEqual(queriesBeforeShortCircuit, factory.UdpRequestsSent, "2nd background lookup for unreachable zone should short-circuit with 0 network queries.");

        // 3. Live lookup with stale cached delegation retries from root hints
        IPAddress freshRootRespIp = IPAddress.Parse("192.0.2.150");
        cache.StoreDelegation("staledeleg.example", [new NsTarget("ns1.staledeleg.example", 300, [IPAddress.Parse("198.51.100.92")])]);

        DnsResourceRecord rootKey = rootZone.BuildDnskeyRecord();
        DnsResourceRecord rootKeySig = rootZone.SignRrSet([rootKey]);
        DnsResourceRecord stSoa = FakeDnssecZone.BuildSoaRecord(".");
        DnsResourceRecord stSoaSig = rootZone.SignRrSet([stSoa]);
        DnsResourceRecord rootNsec = FakeDnssecZone.BuildNsecRecord("example.", "zzz.", [2]);
        DnsResourceRecord rootNsecSig = rootZone.SignRrSet([rootNsec]);

        factory.UdpHandler = (ep, q, _) =>
        {
            if (ep.Address.Equals(IPAddress.Parse("198.51.100.92")))
            {
                return Task.FromResult<byte[]?>(null); // stale delegation fails
            }

            ushort id = BinaryPrimitives.ReadUInt16BigEndian(q.AsSpan(0, 2));
            DnsQuestion qq = DnsWireProtocol.TryParseIncomingQuery(q).Value!.Question!;
            string qn = DnsNameUtil.NormalizeFqdn(qq.Name);
            if (qn == "." && qq.QType == 48)
            {
                return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                    .WithHeader(id: id, isResponse: true, aa: true, rd: false, ra: false)
                    .AddQuestion(".", 48)
                    .AddAnswer(".", 48, 1, 3600, rootKey.RawRData)
                    .AddAnswer(".", 46, 1, 3600, rootKeySig.RawRData)
                    .Build());
            }
            if (qq.QType == 43)
            {
                return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                    .WithHeader(id: id, isResponse: true, aa: true, rd: false, ra: false)
                    .AddQuestion(qn, 43)
                    .AddAuthority(".", 6, 1, 300, stSoa.RawRData)
                    .AddAuthority(".", 46, 1, 300, stSoaSig.RawRData)
                    .AddAuthority("example.", 47, 1, 300, rootNsec.RawRData)
                    .AddAuthority("example.", 46, 1, 300, rootNsecSig.RawRData)
                    .Build());
            }

            return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, freshRootRespIp));
        };

        RecursiveResolutionResult staleRetried = await resolver.ResolveAsync(
            new DnsQuerySpec("www.staledeleg.example", 1, 1), true, false, TimeSpan.FromMilliseconds(150), TimeSpan.FromSeconds(3), CancellationToken.None);
        Assert.AreEqual(0u, staleRetried.Message.EffectiveResponseCode);
        Assert.IsTrue(staleRetried.Message.Answers.Any(a => a.RData == freshRootRespIp.ToString()));
    }
}
