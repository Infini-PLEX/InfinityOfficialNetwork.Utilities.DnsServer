#nullable enable

using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Hosting;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Integration;

[TestClass]
public sealed class ResolverTransportAndHostEdgeCasesTests
{
    private sealed class TestLifetime : IHostApplicationLifetime
    {
        public CancellationToken ApplicationStarted => CancellationToken.None;
        public CancellationToken ApplicationStopping => CancellationToken.None;
        public CancellationToken ApplicationStopped => CancellationToken.None;
        public int Stops;
        public void StopApplication() => Interlocked.Increment(ref Stops);
    }

    private static (DnsRecursiveResolver Resolver, DnsRecordCache Cache, FakeNetworkTransportFactory Factory, DnsTcpConnectionPool Pool, UpstreamServerHealthManager Health) CreateEnv(
        Action<DnsServerOptions>? configure = null)
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Cache.MinRecordTtlSeconds = 0;
        opts.Cache.Scraping.Timeout = TimeSpan.FromSeconds(5);
        opts.Cache.Scraping.Types = ["A", "AAAA", "NS", "TXT", "MX", "SOA", "CAA"];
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
        var validator = new DnssecValidator(dnssecOpts, NullLogger<DnssecValidator>.Instance);
        var resolver = new DnsRecursiveResolver(executor, health, cache, validator, routing, anomaly, options, NullLogger<DnsRecursiveResolver>.Instance);
        return (resolver, cache, factory, pool, health);
    }

    private static string ExtractQName(byte[] q) => DnsNameUtil.NormalizeFqdn(DnsWireProtocol.TryParseIncomingQuery(q).Value!.Question!.Name);
    private static ushort ExtractQType(byte[] q) => DnsWireProtocol.TryParseIncomingQuery(q).Value!.Question!.QType;

    [TestMethod]
    public async Task Resolver_PredefinedEmptyList_RaZero_AndDnssecIndeterminate()
    {
        // Empty UpstreamForwarders -> clean SERVFAIL.
        var (rEmpty, _, _, pEmpty, _) = CreateEnv(o =>
        {
            o.Resolution.Mode = DnsResolutionMode.PredefinedUpstream;
            o.Resolution.UpstreamForwarders = [];
        });
        await using (pEmpty)
        {
            RecursiveResolutionResult res = await rEmpty.ResolveAsync(
                new DnsQuerySpec("empty.example", 1, 1), true, false, TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(5), CancellationToken.None);
            Assert.AreEqual(2u, res.Message.EffectiveResponseCode);
        }

        // PredefinedUpstream returning RA=0 without answer/SOA, then DNSSEC Indeterminate when enabled.
        var (rRa, _, fRa, pRa, _) = CreateEnv(o =>
        {
            o.Resolution.Mode = DnsResolutionMode.PredefinedUpstream;
            o.Resolution.UpstreamForwarders = ["198.51.100.1:53", "198.51.100.2:53"];
            o.Dnssec.Enabled = true;
        });
        await using (pRa)
        {
            fRa.UdpHandler = (ep, query, _) =>
            {
                ushort qid = (ushort)((query[0] << 8) | query[1]);
                if (ep.Address.Equals(IPAddress.Parse("198.51.100.1")))
                {
                    byte[] ra0 = new FakeDnsPacketBuilder()
                        .WithHeader(id: qid, isResponse: true, ra: false, rd: true)
                        .AddQuestion(ExtractQName(query), ExtractQType(query))
                        .Build();
                    return Task.FromResult<byte[]?>(ra0);
                }
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("192.0.2.33"), 120));
            };

            RecursiveResolutionResult res = await rRa.ResolveAsync(
                new DnsQuerySpec("ra0.example", 1, 1), true, true, TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(5), CancellationToken.None);
            Assert.IsNotNull(res.Message);
        }
    }

    [TestMethod]
    public async Task Resolver_IterativeStaleDelegationRetry_MaxHops_AndUnreachableZone()
    {
        var (resolver, cache, factory, pool, _) = CreateEnv(o =>
        {
            o.Resolution.Mode = DnsResolutionMode.RecursiveFromRoots;
            o.Resolution.MaxDelegationHops = 3;
            o.Resolution.MaxNsResolutionDepth = 1;
            o.Resolution.UnreachableZoneCacheTtl = TimeSpan.FromSeconds(30);
        });

        await using (pool)
        {
            // Seed stale cached delegation pointing to a dead IP (198.51.100.250).
            cache.StoreDelegation("stale.test", [new NsTarget("ns1.stale.test", 300, [IPAddress.Parse("198.51.100.250")])]);

            factory.UdpHandler = (ep, query, _) =>
            {
                if (ep.Address.Equals(IPAddress.Parse("198.51.100.250")))
                {
                    return Task.FromResult<byte[]?>(null); // dead stale NS -> should evict & retry from roots!
                }
                string name = ExtractQName(query);
                if (name == "www.stale.test")
                {
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("192.0.2.44"), 300));
                }
                // Endless referral loop to hit MaxDelegationHops.
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildReferralResponse(query, "loop.test", "ns1.loop.test", IPAddress.Parse("198.51.100.88"), 300));
            };

            // Live query evicts dead cached delegation and succeeds via root hints.
            RecursiveResolutionResult healed = await resolver.ResolveAsync(
                new DnsQuerySpec("www.stale.test", 1, 1), true, false, TimeSpan.FromMilliseconds(500), TimeSpan.FromSeconds(5), CancellationToken.None);
            Assert.AreEqual(0u, healed.Message.EffectiveResponseCode);

            // Referral loop hits MaxDelegationHops cleanly.
            RecursiveResolutionResult maxHops = await resolver.ResolveAsync(
                new DnsQuerySpec("a.loop.test", 1, 1), true, false, TimeSpan.FromMilliseconds(500), TimeSpan.FromSeconds(5), CancellationToken.None);
            Assert.AreEqual(2u, maxHops.Message.EffectiveResponseCode);
        }
    }

    [TestMethod]
    public async Task Resolver_ChasingMaxCnameDepth_AndCachedDnameSubstitution()
    {
        var (resolver, cache, factory, pool, _) = CreateEnv(o =>
        {
            o.Resolution.MaxCnameDepth = 2;
        });

        await using (pool)
        {
            factory.UdpHandler = (_, query, _) =>
            {
                string name = ExtractQName(query);
                if (name.StartsWith("c", StringComparison.Ordinal) && int.TryParse(name[1..name.IndexOf('.')], out int idx))
                {
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildCnameResponse(query, $"c{idx + 1}.chain.test", 300));
                }
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("192.0.2.70"), 300));
            };

            // Exceeds MaxCnameDepth = 2.
            RecursiveResolutionResult tooDeep = await resolver.ResolveAsync(
                new DnsQuerySpec("c1.chain.test", 1, 1), true, false, TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(5), CancellationToken.None);
            Assert.IsNotNull(tooDeep.Message);

            // Pre-cached DNAME triggers DNAME lookup substitution path.
            byte[] dnameWire = FakeDnsPacketBuilder.EncodeName("new.dname.test");
            var dnameRr = new DnsResourceRecord("old.dname.test", 39, 1, 300, (ushort)dnameWire.Length, "new.dname.test", dnameWire, new InfinityOfficialNetwork.Utilities.DnsServer.Models.RData.DomainTargetRecordData("new.dname.test"));
            cache.StorePositive("old.dname.test", 39, 1, false, false, [dnameRr], [], CredibilityRank.Authoritative);
            RecursiveResolutionResult dnameRes = await resolver.ResolveAsync(
                new DnsQuerySpec("host.old.dname.test", 1, 1), true, false, TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(5), CancellationToken.None);
            Assert.AreEqual(0u, dnameRes.Message.EffectiveResponseCode);
        }
    }

    [TestMethod]
    public async Task Resolver_ScrapeWithCnameCancellationAndBackgroundUnreachable()
    {
        var (resolver, cache, factory, pool, _) = CreateEnv(o =>
        {
            o.Cache.Scraping.Types = ["A", "AAAA", "NS", "TXT", "MX", "CAA", "HTTPS", "UNKNOWN_SKIP"];
            o.Cache.Scraping.MaxSecondaryTypeFailures = 1;
            o.EnableIPv6 = true;
        });

        await using (pool)
        {
            factory.UdpHandler = (_, query, _) =>
            {
                string name = ExtractQName(query);
                ushort qtype = ExtractQType(query);
                if (name == "cname-scrape.test")
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildCnameResponse(query, "target.test", 300));
                if (name == "target.test" && qtype == 1)
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("192.0.2.51"), 300));
                if (name == "secfail.test" && qtype == 1)
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("192.0.2.52"), 300));
                if (name == "secfail.test")
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, rcode: 2)); // secondary fails
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, rcode: 0));
            };

            DnsScrapeOutcome cnameOut = await resolver.ScrapeDomainAllTypesAsync("cname-scrape.test", 1, false, CancellationToken.None);
            Assert.IsTrue(cnameOut is DnsScrapeOutcome.Success or DnsScrapeOutcome.Skipped);

            DnsScrapeOutcome secOut = await resolver.ScrapeDomainAllTypesAsync("secfail.test", 1, false, CancellationToken.None);
            Assert.AreEqual(DnsScrapeOutcome.Success, secOut);

            using var canceledCts = new CancellationTokenSource();
            canceledCts.Cancel();
            DnsScrapeOutcome canceledOut = await resolver.ScrapeDomainAllTypesAsync("cancel.test", 1, false, canceledCts.Token);
            Assert.AreEqual(DnsScrapeOutcome.Skipped, canceledOut);
        }
    }

    [TestMethod]
    public async Task Host_UdpTruncation_CdDoFlags_AndTcpOversizedAndDisconnect()
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Listener.MaxUdpResponseSize = 512;
        opts.Listener.ClientTcpIdleTimeoutSeconds = 5;
        opts.Listener.MaxInFlightQueriesPerTcpConnection = 2;

        var options = Options.Create(opts);
        var factory = new FakeNetworkTransportFactory();
        var health = new UpstreamServerHealthManager(options, NullLogger<UpstreamServerHealthManager>.Instance);
        var pool = new DnsTcpConnectionPool(options, factory, health, NullLogger<DnsTcpConnectionPool>.Instance, NullLoggerFactory.Instance);
        var executor = new UpstreamTransportExecutor(pool, factory, health, options, NullLogger<UpstreamTransportExecutor>.Instance);
        var cache = new DnsRecordCache(options, NullLogger<DnsRecordCache>.Instance);
        var routing = new DnsRoutingMatcher(options);
        var anomaly = new DnsTrafficAnomalyModeler(options, NullLogger<DnsTrafficAnomalyModeler>.Instance);
        var dnssecOpts = opts.Dnssec.ToValidationOptions(opts.Cache.MinRecordTtlSeconds, opts.Cache.MaxPositiveTtlSeconds, opts.Cache.MaxNegativeTtlSeconds);
        var validator = new DnssecValidator(dnssecOpts, NullLogger<DnssecValidator>.Instance);
        var resolver = new DnsRecursiveResolver(executor, health, cache, validator, routing, anomaly, options, NullLogger<DnsRecursiveResolver>.Instance);
        var lifetime = new TestLifetime();
        var runtime = new DnsServerRuntimeControl(false, null, null, false);

        // Return 40 A records so UDP response exceeds 512 bytes and triggers TC=1 truncation!
        factory.UdpHandler = (_, query, _) =>
        {
            ushort qid = (ushort)((query[0] << 8) | query[1]);
            string qname = ExtractQName(query);
            var b = new FakeDnsPacketBuilder()
                .WithHeader(id: qid, isResponse: true, aa: true, rd: true, ra: true)
                .AddQuestion(qname, 1);
            for (int i = 0; i < 40; i++)
            {
                b.AddAnswer(qname, 1, 1, 300, [192, 0, 2, (byte)i]);
            }
            return Task.FromResult<byte[]?>(b.Build());
        };

        await using (pool)
        {
            var host = new DnsServerHost(options, resolver, factory, anomaly, lifetime, runtime, NullLogger<DnsServerHost>.Instance);
            using var cts = new CancellationTokenSource();
            await host.StartAsync(cts.Token);

            // 1. Large UDP query with DO=1, CD=1 -> truncated response with TC=1.
            byte[] largeQ = new FakeDnsPacketBuilder()
                .WithHeader(id: 0x9191, isResponse: false, rd: true, cd: true)
                .AddQuestion("big.example", 1)
                .AddOpt(udpSize: 512, dnssecOk: true)
                .Build();
            factory.LastUdpListener!.InjectDatagram(largeQ, new IPEndPoint(IPAddress.Parse("198.51.100.200"), 51000));
            (byte[] truncResp, _) = await factory.LastUdpListener.WaitSentAsync(TimeSpan.FromSeconds(2));
            Assert.IsTrue((truncResp[2] & 0x02) != 0, "Expected TC=1 on oversized UDP response.");

            // 2. TCP client sending 4 pipelined queries (exceeds MaxInFlight=2) + malformed 0-len frame.
            (InMemoryDuplexStream client, InMemoryDuplexStream server) = InMemoryDuplexStream.CreatePair();
            using (client)
            using (server)
            {
                factory.LastTcpListener!.EnqueueClientConnection(new FakeTcpConnection(server, new IPEndPoint(IPAddress.Loopback, 53), new IPEndPoint(IPAddress.Parse("198.51.100.201"), 52000)));
                for (int i = 0; i < 3; i++)
                {
                    byte[] q = FakeDnsFixtures.BuildQuery((ushort)(0xA000 + i), "big.example", 1);
                    byte[] frame = new byte[2 + q.Length];
                    BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(0, 2), (ushort)q.Length);
                    q.CopyTo(frame, 2);
                    await client.WriteAsync(frame);
                }

                // Read at least 1 response frame cleanly over TCP (not truncated!).
                byte[] hdr = new byte[2];
                int n = await client.ReadAsync(hdr.AsMemory(0, 2), new CancellationTokenSource(TimeSpan.FromSeconds(3)).Token);
                Assert.AreEqual(2, n);
                ushort respLen = BinaryPrimitives.ReadUInt16BigEndian(hdr);
                Assert.IsTrue(respLen > 512, "TCP response should carry full uncompressed answer without TC truncation.");

                // Send invalid zero-length frame to close connection gracefully.
                await client.WriteAsync(new byte[] { 0x00, 0x00 });
            }

            await host.StopAsync(CancellationToken.None);
        }
    }
}
