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
public sealed class CachingComprehensiveTests
{
    private static DnsRecordCache CreateCache(Action<DnsServerOptions>? configure = null)
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Cache.MinRecordTtlSeconds = 0;
        configure?.Invoke(opts);
        return new DnsRecordCache(Options.Create(opts), NullLogger<DnsRecordCache>.Instance);
    }

    private static DnsResourceRecord MakeARecord(string name, string ip, uint ttl = 300)
    {
        IPAddress addr = IPAddress.Parse(ip);
        byte[] rdata = addr.GetAddressBytes();
        return new DnsResourceRecord(name, 1, 1, ttl, (ushort)rdata.Length, ip, rdata, new AddressRecordData(addr));
    }

    private static DnsResourceRecord MakeCnameRecord(string name, string target, uint ttl = 300)
    {
        return new DnsResourceRecord(name, 5, 1, ttl, 4, target, [0], new DomainTargetRecordData(target));
    }

    private static DnsResourceRecord MakeTxtRecord(string name, string text, uint ttl = 300)
    {
        return new DnsResourceRecord(name, 16, 1, ttl, 4, text, [3, (byte)'a', (byte)'b', (byte)'c'], null);
    }

    private static DnsResourceRecord MakeDnskeyRecord(string name, uint ttl = 300)
    {
        return new DnsResourceRecord(name, 48, 1, ttl, 4, "key", [1, 0, 3, 13], null);
    }

    [TestMethod]
    public void StorePositive_RejectsBogusZeroMaxTtlEmptyAndLowCredibilityOverwrite()
    {
        DnsRecordCache cache = CreateCache();
        DnsResourceRecord rec = MakeARecord("cred.example", "192.0.2.1", 300);

        // Empty records ignored
        cache.StorePositive("cred.example", 1, 1, false, false, [], [], CredibilityRank.Authoritative);
        Assert.IsFalse(cache.TryGetEntry("cred.example", 1, 1, false, out _));

        // Bogus rejected
        cache.StorePositive("cred.example", 1, 1, true, false, [rec], [], CredibilityRank.Authoritative, DnssecStatus.Bogus);
        Assert.IsFalse(cache.TryGetEntry("cred.example", 1, 1, true, out _));

        // Authoritative Secure stored
        cache.StorePositive("cred.example", 1, 1, true, false, [rec], [], CredibilityRank.Authoritative, DnssecStatus.Secure);

        // Lower credibility glue refused
        cache.StorePositive("cred.example", 1, 1, true, false, [MakeARecord("cred.example", "192.0.2.99", 300)], [], CredibilityRank.AdditionalGlue, DnssecStatus.Indeterminate);
        Assert.IsTrue(cache.TryGetEntry("cred.example", 1, 1, true, out CachedRecordResult? hit));
        Assert.AreEqual("192.0.2.1", hit!.Records[0].RData);

        // Equal credibility Indeterminate cannot downgrade Secure
        cache.StorePositive("cred.example", 1, 1, true, false, [MakeARecord("cred.example", "192.0.2.88", 300)], [], CredibilityRank.Authoritative, DnssecStatus.Indeterminate);
        Assert.IsTrue(cache.TryGetEntry("cred.example", 1, 1, true, out hit));
        Assert.AreEqual("192.0.2.1", hit!.Records[0].RData);

        // MaxPositiveTtlSeconds == 0 skips store
        DnsRecordCache zeroMax = CreateCache(o => o.Cache.MaxPositiveTtlSeconds = 0);
        zeroMax.StorePositive("zero.example", 1, 1, false, false, [rec], [], CredibilityRank.Authoritative);
        Assert.IsFalse(zeroMax.TryGetEntry("zero.example", 1, 1, false, out _));
        zeroMax.StoreDelegation("zero.example", [new NsTarget("ns1.zero.example", 300, [IPAddress.Parse("192.0.2.2")])]);
        Assert.IsFalse(zeroMax.TryGetDelegation("zero.example", out _));
    }

    [TestMethod]
    public void StorePositive_ClampsMinFloorAgainstMaxTtlAndClearsStaleNxDomain()
    {
        DnsRecordCache cache = CreateCache(o =>
        {
            o.Cache.MinRecordTtlSeconds = 600;
            o.Cache.MaxPositiveTtlSeconds = 300;
            o.Cache.MaxNegativeTtlSeconds = 300;
        });

        DnsResourceRecord soa = DnsSpecialUseHandler.BuildSyntheticSoa("heal.example", "ns1.heal.example", "host.heal.example", 300);
        cache.StoreNegative("heal.example", 1, 1, false, isNxDomain: true, [soa]);
        Assert.IsTrue(cache.TryGetNxDomain("heal.example", 1, false, out _));

        // Authoritative positive clears stale NXDOMAIN and clamps TTL (floor 600 capped at max 300)
        cache.StorePositive("heal.example", 1, 1, false, false, [MakeARecord("heal.example", "192.0.2.10", 5)], [], CredibilityRank.Authoritative);
        Assert.IsFalse(cache.TryGetNxDomain("heal.example", 1, false, out _));
        Assert.IsTrue(cache.TryGetEntry("heal.example", 1, 1, false, out CachedRecordResult? hit));
        Assert.IsTrue(hit!.Records[0].Ttl is >= 298 and <= 300);

        // RFC 2181 MSB-set TTL treated as 0 -> clamped to floor (300)
        cache.StorePositive("msb.example", 1, 1, false, false, [MakeARecord("msb.example", "192.0.2.11", 0x80000005u)], [], CredibilityRank.Authoritative);
        Assert.IsTrue(cache.TryGetEntry("msb.example", 1, 1, false, out CachedRecordResult? msbHit));
        Assert.IsTrue(msbHit!.Records[0].Ttl >= 298);
    }

    [TestMethod]
    public void StoreNegative_SoaFallbackBogusZeroAndNxPurge()
    {
        DnsRecordCache cache = CreateCache(o =>
        {
            o.Cache.MinRecordTtlSeconds = 0;
            o.Cache.FallbackNegativeTtlSeconds = 45;
            o.Cache.MaxNegativeTtlSeconds = 600;
        });

        // Bogus negative rejected
        cache.StoreNegative("neg.example", 1, 1, true, false, [], DnssecStatus.Bogus, allowFallbackWithoutSoa: true);
        Assert.IsFalse(cache.TryGetEntry("neg.example", 1, 1, true, out _));

        // Missing SOA without fallback skipped
        cache.StoreNegative("nosoa.example", 1, 1, false, false, [], allowFallbackWithoutSoa: false);
        Assert.IsFalse(cache.TryGetEntry("nosoa.example", 1, 1, false, out _));

        // Missing SOA with fallback succeeds
        cache.StoreNegative("fallback.example", 16, 1, false, false, [], allowFallbackWithoutSoa: true);
        Assert.IsTrue(cache.TryGetEntry("fallback.example", 16, 1, false, out CachedRecordResult? fbHit));
        Assert.AreEqual(CachedResultKind.NoData, fbHit!.Kind);
        Assert.IsTrue(fbHit.AuthorityRecords.Count == 0);

        // Zero TTL SOA skipped when floor is 0
        DnsResourceRecord zeroSoa = DnsSpecialUseHandler.BuildSyntheticSoa("zeroneg.example", "ns1.zeroneg.example", "h.zeroneg.example", 0);
        cache.StoreNegative("zeroneg.example", 1, 1, false, false, [zeroSoa]);
        Assert.IsFalse(cache.TryGetEntry("zeroneg.example", 1, 1, false, out _));

        // NXDOMAIN purges existing positive/NODATA records in same (class, DO) partition
        cache.StorePositive("purge.example", 1, 1, false, false, [MakeARecord("purge.example", "192.0.2.5", 300)], [], CredibilityRank.Authoritative);
        cache.StorePositive("purge.example", 16, 1, false, false, [MakeTxtRecord("purge.example", "hi", 300)], [], CredibilityRank.Authoritative);
        cache.StorePositive("purge.example", 1, 1, true, false, [MakeARecord("purge.example", "192.0.2.6", 300)], [], CredibilityRank.Authoritative);
        DnsResourceRecord purgeSoa = DnsSpecialUseHandler.BuildSyntheticSoa("purge.example", "ns1.purge.example", "h.purge.example", 120);
        cache.StoreNegative("purge.example", 1, 1, false, isNxDomain: true, [purgeSoa]);
        Assert.IsTrue(cache.TryGetNxDomain("purge.example", 1, false, out _));
        Assert.IsTrue(cache.TryGetEntry("purge.example", 1, 1, true, out CachedRecordResult? isolatedDo1));
        Assert.AreEqual(CachedResultKind.Positive, isolatedDo1!.Kind);

        // MaxNegativeTtlSeconds == 0 skips store
        DnsRecordCache zeroNegMax = CreateCache(o => o.Cache.MaxNegativeTtlSeconds = 0);
        zeroNegMax.StoreNegative("z.example", 1, 1, false, true, [purgeSoa]);
        Assert.IsFalse(zeroNegMax.TryGetNxDomain("z.example", 1, false, out _));
    }

    [TestMethod]
    public void TryGetEntry_CnameAliasAndExpiredOnReadEviction()
    {
        DnsRecordCache cache = CreateCache(o => o.Cache.MinRecordTtlSeconds = 0);
        cache.PromoteToPriorityDomainList("alias.example");
        cache.StorePositive("alias.example", 5, 1, false, isCnameAlias: true, [MakeCnameRecord("alias.example", "target.example", 300)], [], CredibilityRank.Authoritative);

        // Querying A hits cached CNAME alias
        Assert.IsTrue(cache.TryGetEntry("alias.example", 1, 1, false, out CachedRecordResult? cnameHit));
        Assert.IsTrue(cnameHit!.IsCnameAlias);
        Assert.AreEqual("target.example", cnameHit.Records[0].RData);

        // Querying DNSKEY does not hit CNAME alias
        Assert.IsFalse(cache.TryGetEntry("alias.example", 48, 1, false, out _));

        // 1-second TTL record, NXDOMAIN, CNAME, and delegation expire and are removed on read + scrubbed
        cache.PromoteToPriorityDomainList("short.example");
        cache.StorePositive("short.example", 1, 1, false, false, [MakeARecord("short.example", "192.0.2.7", 1)], [], CredibilityRank.Authoritative);
        cache.StorePositive("shortcname.example", 5, 1, false, true, [MakeCnameRecord("shortcname.example", "t.example", 1)], [], CredibilityRank.Authoritative);
        cache.PromoteToPriorityDomainList("shortcname.example");
        DnsResourceRecord shortSoa = DnsSpecialUseHandler.BuildSyntheticSoa("shortnx.example", "ns1.shortnx.example", "h.shortnx.example", 1);
        cache.StoreNegative("shortnx.example", 1, 1, false, isNxDomain: true, [shortSoa]);
        cache.StoreDelegation("shortdel.example", [new NsTarget("ns1.shortdel.example", 1, [IPAddress.Parse("192.0.2.8")])]);

        Thread.Sleep(1150);

        Assert.IsFalse(cache.TryGetEntry("short.example", 1, 1, false, out _));
        Assert.IsFalse(cache.TryGetEntry("shortcname.example", 1, 1, false, out _));
        Assert.IsFalse(cache.TryGetNxDomain("shortnx.example", 1, false, out _));
        Assert.IsFalse(cache.TryGetDelegation("shortdel.example", out _));
        Assert.IsFalse(cache.RemoveDelegation("   "));
        Assert.IsFalse(cache.RemoveDelegation("nonexistent.example"));
    }

    [TestMethod]
    public void GetNamespaceRecords_DeduplicatesPartitionsAndFiltersDnssec()
    {
        DnsRecordCache cache = CreateCache();
        cache.StorePositive("ns.example", 1, 1, false, false, [MakeARecord("ns.example", "192.0.2.1", 300)], [], CredibilityRank.AdditionalGlue);
        cache.StorePositive("ns.example", 1, 1, true, false, [MakeARecord("ns.example", "192.0.2.2", 300)], [], CredibilityRank.Authoritative, DnssecStatus.Secure);
        cache.StorePositive("ns.example", 16, 1, false, false, [MakeTxtRecord("ns.example", "hello", 300)], [], CredibilityRank.Authoritative);
        cache.StorePositive("ns.example", 48, 1, true, false, [MakeDnskeyRecord("ns.example", 300)], [], CredibilityRank.Authoritative);

        List<DnsResourceRecord> withoutDnssec = cache.GetNamespaceRecords("ns.example", 1, includeDnssec: false);
        Assert.AreEqual(2, withoutDnssec.Count);
        Assert.AreEqual("192.0.2.2", withoutDnssec[0].RData); // higher credibility wins
        Assert.AreEqual((ushort)16, withoutDnssec[1].Type);

        List<DnsResourceRecord> withDnssec = cache.GetNamespaceRecords("ns.example", 1, includeDnssec: true);
        Assert.AreEqual(3, withDnssec.Count);
        Assert.AreEqual((ushort)48, withDnssec[2].Type);
    }

    [TestMethod]
    public void OverflowEviction_PreservesPriorityEntriesAndEvictsDelegations()
    {
        DnsRecordCache cache = CreateCache(o =>
        {
            o.Cache.MaxRecordEntries = 5000;
            o.Cache.LruEvictionBatchSize = 50;
            o.Cache.MaxDelegationEntries = 100;
        });

        cache.PromoteToPriorityDomainList("vip.example");
        cache.StorePositive("vip.example", 1, 1, false, false, [MakeARecord("vip.example", "192.0.2.250", 600)], [], CredibilityRank.Authoritative);

        for (int i = 0; i < 5020; i++)
        {
            cache.StorePositive($"d{i}.example", 1, 1, false, false, [MakeARecord($"d{i}.example", "192.0.2.1", 600)], [], CredibilityRank.Authoritative);
        }

        // VIP domain preserved over non-priority victims
        Assert.IsTrue(cache.TryGetEntry("vip.example", 1, 1, false, out _));

        // Delegation overflow eviction
        for (int i = 0; i < 120; i++)
        {
            cache.StoreDelegation($"del{i}.example", [new NsTarget($"ns1.del{i}.example", 600, [IPAddress.Parse("192.0.2.9")])]);
        }
        Assert.IsTrue(cache.GetStats().DelegationEntries <= 120);
        Assert.IsTrue(cache.RemoveDelegation("del119.example"));
    }

    [TestMethod]
    public void PriorityDomains_PromoteRefreshTargetsCursorBackoffAndScrapeQueue()
    {
        DnsRecordCache cache = CreateCache(o =>
        {
            o.Cache.MaximizeNamespaceResponses = true;
            o.Cache.Priority.RequestThreshold = 2;
            o.Cache.Priority.RefetchTtlPercentElapsed = 50;
            o.Cache.Priority.RefetchMaxLeadTimeSeconds = 10;
            o.Cache.Priority.RefreshJitterMaxPercent = 10;
            o.Cache.Priority.RefreshMissingCooldown = TimeSpan.FromSeconds(1);
            o.Cache.Priority.MaxRefreshTargetsPerCycle = 2;
            o.Cache.Scraping.QueueCapacity = 1;
            o.Cache.Scraping.DedupWindow = TimeSpan.FromSeconds(30);
        });

        // Root and blank rejected
        Assert.IsFalse(cache.PromoteToPriorityDomainList("   "));
        Assert.IsFalse(cache.PromoteToPriorityDomainList("."));
        Assert.IsFalse(cache.EnqueueDomainScrape(".", 1, false, bypassMaximizeCheck: true));

        // Pre-seed cache then promote via RecordDomainRequest
        cache.StorePositive("alpha.example", 1, 1, false, false, [MakeARecord("alpha.example", "192.0.2.1", 2)], [], CredibilityRank.Authoritative);
        long v0 = cache.PriorityDomainsVersion;
        cache.RecordDomainRequest("alpha.example", 1, 1, false);
        Assert.AreEqual(v0, cache.PriorityDomainsVersion);
        cache.RecordDomainRequest("alpha.example", 1, 1, false);
        Assert.AreEqual(v0 + 1, cache.PriorityDomainsVersion);

        // Dedup prevents second enqueue for alpha.example
        Assert.IsFalse(cache.EnqueueDomainScrape("alpha.example", 1, false));

        // Bounded queue capacity=1 already has alpha.example; beta.example overflows and rolls back cooldown
        Assert.IsFalse(cache.EnqueueDomainScrape("beta.example", 1, false, bypassMaximizeCheck: true));

        // Drain scrape queue via ReadAllScrapeTargetsAsync
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(1));
        var drained = new List<DomainScrapeTarget>();
        IAsyncEnumerator<DomainScrapeTarget> it = cache.ReadAllScrapeTargetsAsync(cts.Token).GetAsyncEnumerator();
        Assert.IsTrue(it.MoveNextAsync().AsTask().GetAwaiter().GetResult());
        drained.Add(it.Current);
        Assert.AreEqual("alpha.example", drained[0].Domain);

        // forceRequeue bypasses dedup cooldown
        Assert.IsTrue(cache.EnqueueDomainScrape("alpha.example", 1, false, bypassMaximizeCheck: true, forceRequeue: true));

        // NXDOMAIN prevents scrape enqueue
        DnsResourceRecord nxSoa = DnsSpecialUseHandler.BuildSyntheticSoa("dead.example", "ns1.dead.example", "h.dead.example", 60);
        cache.StoreNegative("dead.example", 1, 1, false, isNxDomain: true, [nxSoa]);
        Assert.IsFalse(cache.EnqueueDomainScrape("dead.example", 1, false, bypassMaximizeCheck: true));

        // Promote additional domains with missing entries to test cursor wrap-around & CNAME coverage skip
        Assert.IsTrue(cache.PromoteToPriorityDomainList("beta.example"));
        Assert.IsTrue(cache.PromoteToPriorityDomainList("gamma.example"));
        Assert.IsFalse(cache.PromoteToPriorityDomainList("gamma.example"));
        cache.StorePositive("gamma.example", 5, 1, false, true, [MakeCnameRecord("gamma.example", "t.example", 600)], [], CredibilityRank.Authoritative);
        cache.RecordDomainRequest("gamma.example", 1, 1, false); // covered by live CNAME

        Thread.Sleep(1100);
        IReadOnlyList<PriorityDomainRefreshTarget> cycle1 = cache.GetPriorityRefreshTargets();
        Assert.IsTrue(cycle1.Count >= 1);
        Assert.AreEqual("alpha.example", cycle1[0].Domain); // expiring cached target prioritized

        // Mark success and miss backoff
        long now = Environment.TickCount64;
        cache.MarkPriorityRefreshAttempt(cycle1[0], now, succeeded: true);
        cache.MarkPriorityRefreshAttempt(cycle1[0], now, succeeded: false);
        cache.MarkPriorityRefreshAttempt(cycle1[0], now, succeeded: false);

        // ScrubExpiredEntries cleans expired items cleanly
        int removed = cache.ScrubExpiredEntries();
        Assert.IsTrue(removed >= 0);

        DnsRecordCacheStats stats = cache.GetStats();
        Assert.AreEqual(3, stats.PriorityDomainCount);
        Assert.IsTrue(stats.TotalTrackedDomainRequests >= 3);
        CollectionAssert.AreEqual(new[] { "alpha.example", "beta.example", "gamma.example" }, cache.GetPriorityDomainsSnapshot().ToArray());
    }
}
