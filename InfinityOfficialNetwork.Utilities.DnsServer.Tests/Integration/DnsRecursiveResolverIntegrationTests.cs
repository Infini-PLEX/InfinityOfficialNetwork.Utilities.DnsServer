#nullable enable

using System.Net;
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
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Integration;

[TestClass]
public sealed class DnsRecursiveResolverIntegrationTests
{
    [TestMethod]
    public async Task Resolver_PredefinedUpstream_CachesHitAndChasesCname()
    {
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        options.Resolution.Mode = DnsResolutionMode.PredefinedUpstream;
        options.Resolution.UpstreamForwarders = ["198.51.100.1:53"];

        var factory = new FakeNetworkTransportFactory
        {
            UdpHandler = (_, query, _) =>
            {
                IncomingDnsQuery req = DnsWireProtocol.TryParseIncomingQuery(query).Value!;
                string qname = DnsNameUtil.NormalizeFqdn(req.Question!.Name);
                if (qname == "alias.example.com")
                {
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildCnameResponse(query, "target.example.com."));
                }
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("93.184.216.34")));
            }
        };

        var routing = new DnsRoutingMatcher(Options.Create(options));
        var cache = new DnsRecordCache(Options.Create(options), NullLogger<DnsRecordCache>.Instance);
        var dnssec = new DnssecValidator(options.Dnssec.ToValidationOptions(300), NullLogger<DnssecValidator>.Instance);
        var health = new UpstreamServerHealthManager(Options.Create(options), NullLogger<UpstreamServerHealthManager>.Instance);
        var anomaly = new DnsTrafficAnomalyModeler(Options.Create(options), NullLogger<DnsTrafficAnomalyModeler>.Instance);
        await using var pool = new DnsTcpConnectionPool(Options.Create(options), factory, health, NullLogger<DnsTcpConnectionPool>.Instance, NullLoggerFactory.Instance);
        var executor = new UpstreamTransportExecutor(pool, factory, health, Options.Create(options), NullLogger<UpstreamTransportExecutor>.Instance);
        var resolver = new DnsRecursiveResolver(executor, health, cache, dnssec, routing, anomaly, Options.Create(options), NullLogger<DnsRecursiveResolver>.Instance);

        // First query resolves CNAME -> A across network.
        RecursiveResolutionResult r1 = await resolver.ResolveAsync(new DnsQuerySpec("alias.example.com.", 1, 1), false, false, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(2), CancellationToken.None);
        Assert.IsTrue(r1.Message.Answers.Any(a => a.Type == 5));
        Assert.IsTrue(r1.Message.Answers.Any(a => a.Type == 1 && ((AddressRecordData)a.ParsedData!).Address.ToString() == "93.184.216.34"));
        int sentAfterFirst = Volatile.Read(ref factory.UdpRequestsSent);
        Assert.IsTrue(sentAfterFirst >= 2, $"Expected >= 2 UDP requests, got {sentAfterFirst}");

        // Second query hits local cache with 0 extra network queries.
        RecursiveResolutionResult r2 = await resolver.ResolveAsync(new DnsQuerySpec("alias.example.com.", 1, 1), false, false, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(2), CancellationToken.None);
        Assert.IsTrue(r2.FromCache);
        Assert.AreEqual(sentAfterFirst, Volatile.Read(ref factory.UdpRequestsSent));
    }

    [TestMethod]
    public async Task Resolver_IterativeFromRoots_FollowsReferralToAuthoritativeAnswer()
    {
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        options.Resolution.Mode = DnsResolutionMode.RecursiveFromRoots;

        var authIp = IPAddress.Parse("198.51.100.77");
        var factory = new FakeNetworkTransportFactory
        {
            UdpHandler = (ep, query, _) =>
            {
                if (ep.Address.Equals(authIp))
                {
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("203.0.113.10"), ttl: 300, authoritative: true));
                }
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildReferralResponse(query, "example.test.", "ns1.example.test.", authIp));
            }
        };

        var routing = new DnsRoutingMatcher(Options.Create(options));
        var cache = new DnsRecordCache(Options.Create(options), NullLogger<DnsRecordCache>.Instance);
        var dnssec = new DnssecValidator(options.Dnssec.ToValidationOptions(300), NullLogger<DnssecValidator>.Instance);
        var health = new UpstreamServerHealthManager(Options.Create(options), NullLogger<UpstreamServerHealthManager>.Instance);
        var anomaly = new DnsTrafficAnomalyModeler(Options.Create(options), NullLogger<DnsTrafficAnomalyModeler>.Instance);
        await using var pool = new DnsTcpConnectionPool(Options.Create(options), factory, health, NullLogger<DnsTcpConnectionPool>.Instance, NullLoggerFactory.Instance);
        var executor = new UpstreamTransportExecutor(pool, factory, health, Options.Create(options), NullLogger<UpstreamTransportExecutor>.Instance);
        var resolver = new DnsRecursiveResolver(executor, health, cache, dnssec, routing, anomaly, Options.Create(options), NullLogger<DnsRecursiveResolver>.Instance);

        RecursiveResolutionResult res = await resolver.ResolveAsync(new DnsQuerySpec("www.example.test.", 1, 1), false, false, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(2), CancellationToken.None);
        Assert.AreEqual(0u, res.Message.EffectiveResponseCode);
        Assert.AreEqual("203.0.113.10", ((AddressRecordData)res.Message.Answers[0].ParsedData!).Address.ToString());
    }

    [TestMethod]
    public async Task Resolver_ConditionalRouting_RoutesMatchingDomainToDedicatedServer()
    {
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        options.Resolution.UpstreamForwarders = ["198.51.100.1:53"];
        options.Routing.Rules =
        [
            new DnsRoutingRuleOptions
            {
                Zone = "corp.internal",
                Nameservers = ["192.0.2.53:53"]
            }
        ];

        var factory = new FakeNetworkTransportFactory
        {
            UdpHandler = (ep, query, _) =>
            {
                IPAddress answer = ep.Address.Equals(IPAddress.Parse("192.0.2.53"))
                    ? IPAddress.Parse("10.0.0.42")
                    : IPAddress.Parse("93.184.216.34");
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, answer));
            }
        };

        var routing = new DnsRoutingMatcher(Options.Create(options));
        var cache = new DnsRecordCache(Options.Create(options), NullLogger<DnsRecordCache>.Instance);
        var dnssec = new DnssecValidator(options.Dnssec.ToValidationOptions(300), NullLogger<DnssecValidator>.Instance);
        var health = new UpstreamServerHealthManager(Options.Create(options), NullLogger<UpstreamServerHealthManager>.Instance);
        var anomaly = new DnsTrafficAnomalyModeler(Options.Create(options), NullLogger<DnsTrafficAnomalyModeler>.Instance);
        await using var pool = new DnsTcpConnectionPool(Options.Create(options), factory, health, NullLogger<DnsTcpConnectionPool>.Instance, NullLoggerFactory.Instance);
        var executor = new UpstreamTransportExecutor(pool, factory, health, Options.Create(options), NullLogger<UpstreamTransportExecutor>.Instance);
        var resolver = new DnsRecursiveResolver(executor, health, cache, dnssec, routing, anomaly, Options.Create(options), NullLogger<DnsRecursiveResolver>.Instance);

        RecursiveResolutionResult res = await resolver.ResolveAsync(new DnsQuerySpec("git.corp.internal.", 1, 1), false, false, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(2), CancellationToken.None);
        Assert.AreEqual("10.0.0.42", ((AddressRecordData)res.Message.Answers[0].ParsedData!).Address.ToString());
    }
}
