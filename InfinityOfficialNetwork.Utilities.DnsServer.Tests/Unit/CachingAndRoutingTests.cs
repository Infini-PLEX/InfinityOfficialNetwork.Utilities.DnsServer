#nullable enable

using System.Net;
using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Unit;

[TestClass]
public sealed class CachingAndRoutingTests
{
    [TestMethod]
    public void DnsRecordCache_StoresRetrievesPositiveNegativeAndRejectsBogus()
    {
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        options.Cache.MinRecordTtlSeconds = 300;
        var cache = new DnsRecordCache(Options.Create(options), NullLogger<DnsRecordCache>.Instance);

        var ip1 = IPAddress.Parse("93.184.216.34");
        byte[] raw1 = ip1.GetAddressBytes();
        var aRec = new DnsResourceRecord("example.com.", 1, 1, 10, (ushort)raw1.Length, ip1.ToString(), raw1, new AddressRecordData(ip1));
        // Bogus entry must be rejected.
        cache.StorePositive("example.com.", 1, 1, dnssecOk: false, isCnameAlias: false, [aRec], [], CredibilityRank.Authoritative, DnssecStatus.Bogus);
        Assert.IsFalse(cache.TryGetEntry("example.com.", 1, 1, false, out _));

        // Valid authoritative entry must be stored with min TTL floor >= 300s.
        cache.StorePositive("example.com.", 1, 1, dnssecOk: false, isCnameAlias: false, [aRec], [], CredibilityRank.Authoritative, DnssecStatus.Insecure);
        Assert.IsTrue(cache.TryGetEntry("example.com.", 1, 1, false, out CachedRecordResult? hit));
        Assert.IsNotNull(hit);
        Assert.AreEqual(CachedResultKind.Positive, hit.Kind);
        Assert.AreEqual(1, hit.Records.Count);
        Assert.IsTrue(hit.Records[0].Ttl >= 295u, $"Expected TTL >= 295, got {hit.Records[0].Ttl}");

        // Lower credibility must NOT overwrite authoritative entry.
        var ip2 = IPAddress.Parse("192.0.2.99");
        byte[] raw2 = ip2.GetAddressBytes();
        var worseRec = new DnsResourceRecord("example.com.", 1, 1, 600, (ushort)raw2.Length, ip2.ToString(), raw2, new AddressRecordData(ip2));
        cache.StorePositive("example.com.", 1, 1, false, isCnameAlias: false, [worseRec], [], CredibilityRank.AdditionalGlue, DnssecStatus.Indeterminate);
        Assert.IsTrue(cache.TryGetEntry("example.com.", 1, 1, false, out CachedRecordResult? stillGood));
        Assert.AreEqual("93.184.216.34", ((AddressRecordData)stillGood!.Records[0].ParsedData!).Address.ToString());

        // NXDOMAIN caching.
        DnsResourceRecord soa = DnsSpecialUseHandler.BuildSyntheticSoa("example.com.", "ns1.example.com.", "hostmaster.example.com.", 300);
        cache.StoreNegative("missing.example.com.", 1, 1, false, isNxDomain: true, [soa], DnssecStatus.Insecure, allowFallbackWithoutSoa: false);
        Assert.IsTrue(cache.TryGetNxDomain("missing.example.com.", 1, false, out CachedRecordResult? nxHit));
        Assert.AreEqual(CachedResultKind.NxDomain, nxHit!.Kind);
    }

    [TestMethod]
    public void DnsRecordCache_DelegationAndPriorityPromotion_WorkProperly()
    {
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        options.Cache.Priority.RequestThreshold = 2;
        var cache = new DnsRecordCache(Options.Create(options), NullLogger<DnsRecordCache>.Instance);

        cache.StoreDelegation("example.com.", [new NsTarget("ns1.example.com.", 3600, [IPAddress.Parse("198.51.100.10")])]);
        Assert.IsTrue(cache.TryGetDelegation("example.com.", out List<NsTarget>? servers));
        Assert.AreEqual(1, servers!.Count);
        Assert.IsTrue(cache.RemoveDelegation("example.com."));
        Assert.IsFalse(cache.TryGetDelegation("example.com.", out _));

        // Recording below threshold does not promote; reaching threshold promotes.
        cache.RecordDomainRequest("priority.example.", 1, 1, false);
        Assert.AreEqual(0, cache.GetPriorityDomainsSnapshot().Count);

        cache.RecordDomainRequest("priority.example.", 1, 1, false);
        IReadOnlyList<string> promoted = cache.GetPriorityDomainsSnapshot();
        CollectionAssert.Contains(promoted.ToList(), "priority.example");

        DnsRecordCacheStats stats = cache.GetStats();
        Assert.AreEqual(1, stats.PriorityDomainCount);
    }

    [TestMethod]
    public void DnsRoutingMatcher_MatchesDomainAndReverseArpaCidrRules()
    {
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        options.Routing.Rules =
        [
            new DnsRoutingRuleOptions
            {
                Zone = "corp.local",
                Nameservers = ["192.0.2.53:53"]
            },
            new DnsRoutingRuleOptions
            {
                Zone = "10.20.0.0/16",
                Nameservers = ["192.0.2.53:53"]
            }
        ];

        var matcher = new DnsRoutingMatcher(Options.Create(options));
        Assert.IsTrue(matcher.HasRules);

        Assert.IsTrue(matcher.TryMatch("api.corp.local", out MatchedRoutingRule? domainMatch));
        Assert.AreEqual("192.0.2.53", domainMatch!.Endpoints[0].Address.ToString());

        Assert.IsTrue(matcher.TryMatch("5.1.20.10.in-addr.arpa", out MatchedRoutingRule? cidrMatch));
        Assert.AreEqual("192.0.2.53", cidrMatch!.Endpoints[0].Address.ToString());

        Assert.IsFalse(matcher.TryMatch("public.example.com", out _));
        Assert.IsTrue(DnsRoutingMatcher.TryParseReverseArpaIp("4.3.2.1.in-addr.arpa", out System.Net.Sockets.AddressFamily family, out byte[] addrBytes, out int coveredBits));
        Assert.AreEqual(System.Net.Sockets.AddressFamily.InterNetwork, family);
        Assert.AreEqual(32, coveredBits);
        Assert.AreEqual("1.2.3.4", new IPAddress(addrBytes).ToString());
    }

    [TestMethod]
    public void DnsSpecialUseHandler_ResolvesLocalhostAndInvalidDomains()
    {
        var localhostA = new DnsQuerySpec("localhost.", 1, 1);
        Assert.IsTrue(DnsSpecialUseHandler.TryResolveSpecialUseDomain(localhostA, "localhost.", enableIPv6: false, dnssecEnabled: false, out DnsMessage? localhostMsg));
        Assert.AreEqual(0u, localhostMsg!.EffectiveResponseCode);
        Assert.AreEqual("127.0.0.1", ((AddressRecordData)localhostMsg.Answers[0].ParsedData!).Address.ToString());

        var invalidQ = new DnsQuerySpec("does-not-exist.invalid.", 1, 1);
        Assert.IsTrue(DnsSpecialUseHandler.TryResolveSpecialUseDomain(invalidQ, "does-not-exist.invalid.", enableIPv6: false, dnssecEnabled: false, out DnsMessage? invalidMsg));
        Assert.AreEqual(3u, invalidMsg!.EffectiveResponseCode); // NXDOMAIN
    }
}
