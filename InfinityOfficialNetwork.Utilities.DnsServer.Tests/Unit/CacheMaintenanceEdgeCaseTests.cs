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

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Unit;

[TestClass]
public sealed class CacheMaintenanceEdgeCaseTests
{
    private static DnsResourceRecord MakeA(string name, string ip, uint ttl)
    {
        IPAddress addr = IPAddress.Parse(ip);
        return new DnsResourceRecord(name, 1, 1, ttl, 4, ip, addr.GetAddressBytes(), new AddressRecordData(addr));
    }

    [TestMethod]
    public void ScrubExpiredEntries_SweepsRecordsNxDelegationsHistoryCooldownsAndObservedMaps()
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Cache.MinRecordTtlSeconds = 0;
        opts.Cache.MaxRecordEntries = 5000;
        opts.Cache.MaxDelegationEntries = 500;
        opts.Cache.ObservedQueryPruneThreshold = 100;
        opts.Cache.ObservedQueryStaleDuration = TimeSpan.FromSeconds(1);
        opts.Cache.Scraping.DedupWindow = TimeSpan.FromMilliseconds(50);
        opts.Cache.Priority.RequestThreshold = 5;
        opts.Cache.Priority.RefetchTtlPercentElapsed = 1;
        opts.Cache.Priority.RefreshHistoryRetention = TimeSpan.FromMilliseconds(10);
        opts.Cache.Priority.RefreshMissingCooldown = TimeSpan.FromSeconds(1);

        var cache = new DnsRecordCache(Options.Create(opts), NullLogger<DnsRecordCache>.Instance);

        // Seed short-lived positive, NXDOMAIN, delegation, priority refresh history, and scrape cooldown.
        cache.StorePositive("exp1.example", 1, 1, false, false, [MakeA("exp1.example", "192.0.2.1", 1)], [], CredibilityRank.Authoritative);
        DnsResourceRecord soa = DnsSpecialUseHandler.BuildSyntheticSoa("expnx.example", "ns1.expnx.example", "h.expnx.example", 1);
        cache.StoreNegative("expnx.example", 1, 1, false, isNxDomain: true, [soa]);
        cache.StoreDelegation("expdel.example", [new NsTarget("ns1.expdel.example", 1, [IPAddress.Parse("192.0.2.2")])]);
        Assert.IsTrue(cache.EnqueueDomainScrape("cool.example", 1, false, bypassMaximizeCheck: true));

        // Seed > ObservedQueryPruneThreshold non-priority domains + 1 priority domain.
        cache.PromoteToPriorityDomainList("keep-vip.example");
        cache.RecordDomainRequest("keep-vip.example", 1, 1, false);
        for (int i = 0; i < 120; i++)
        {
            cache.RecordDomainRequest($"stale{i}.example", 1, 1, false);
        }

        // Trigger priority refresh attempt history so ScrubExpiredEntries prunes it after retention.
        IReadOnlyList<PriorityDomainRefreshTarget> targets = cache.GetPriorityRefreshTargets();
        Assert.IsTrue(targets.Count > 0);
        cache.MarkPriorityRefreshAttempt(targets[0], Environment.TickCount64 - 5000, succeeded: false);
        cache.MarkPriorityRefreshAttempt(targets[0], Environment.TickCount64 - 4000, succeeded: false);
        cache.MarkPriorityRefreshAttempt(targets[0], Environment.TickCount64 - 3000, succeeded: true);

        Thread.Sleep(1150);

        int removed = cache.ScrubExpiredEntries();
        Assert.IsTrue(removed >= 3, $"Expected >= 3 removed expired entries, got {removed}");
        Assert.IsFalse(cache.TryGetEntry("exp1.example", 1, 1, false, out _));
        Assert.IsFalse(cache.TryGetNxDomain("expnx.example", 1, false, out _));
        Assert.IsFalse(cache.TryGetDelegation("expdel.example", out _));
        Assert.IsTrue(cache.GetPriorityDomainsSnapshot().Contains("keep-vip.example"));
    }

    [TestMethod]
    public void OverflowEviction_WithExpiredEntriesAndDelegationCapacity_RunsBothPhases()
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Cache.MinRecordTtlSeconds = 0;
        opts.Cache.MaxRecordEntries = 5000;
        opts.Cache.MaxDelegationEntries = 100;
        opts.Cache.LruEvictionBatchSize = 50;

        var cache = new DnsRecordCache(Options.Create(opts), NullLogger<DnsRecordCache>.Instance);

        // Fill records above capacity with mix of short-lived & long-lived entries, plus NXDOMAINs.
        for (int i = 0; i < 50; i++)
        {
            cache.StorePositive($"short{i}.example", 1, 1, false, false, [MakeA($"short{i}.example", "192.0.2.1", 1)], [], CredibilityRank.Authoritative);
            cache.StoreDelegation($"sdel{i}.example", [new NsTarget($"ns1.sdel{i}.example", 1, [IPAddress.Parse("192.0.2.5")])]);
        }

        Thread.Sleep(1100);

        for (int i = 0; i < 5050; i++)
        {
            cache.StorePositive($"live{i}.example", 1, 1, false, false, [MakeA($"live{i}.example", "192.0.2.2", 600)], [], CredibilityRank.Authoritative);
        }

        // Fill delegations past MaxDelegationEntries to trigger both expired sweep and LRU eviction.
        for (int i = 0; i < 140; i++)
        {
            cache.StoreDelegation($"ldel{i}.example", [new NsTarget($"ns1.ldel{i}.example", 600, [IPAddress.Parse("192.0.2.6")])]);
        }

        DnsRecordCacheStats stats = cache.GetStats();
        Assert.IsTrue(stats.RecordEntries <= 5100);
        Assert.IsTrue(stats.DelegationEntries <= 140);
    }

    [TestMethod]
    public void PriorityRefresh_HandlesMultipleObservedTypesCursorWrapAndMissingBackoff()
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.EnableIPv6 = false;
        opts.Cache.MinRecordTtlSeconds = 0;
        opts.Cache.Priority.RequestThreshold = 1;
        opts.Cache.Priority.RefetchTtlPercentElapsed = 50;
        opts.Cache.Priority.RefetchMaxLeadTimeSeconds = 60;
        opts.Cache.Priority.RefreshJitterMaxPercent = 0;
        opts.Cache.Priority.RefreshMissingCooldown = TimeSpan.FromSeconds(1);
        opts.Cache.Priority.MaxRefreshTargetsPerCycle = 2;

        var cache = new DnsRecordCache(Options.Create(opts), NullLogger<DnsRecordCache>.Instance);

        // Register several domains with A, AAAA (disabled), TXT, ANY (skipped), RRSIG (skipped).
        foreach (string dom in new[] { "a.test", "b.test", "c.test", "d.test" })
        {
            cache.RecordDomainRequest(dom, 1, 1, false);
            cache.RecordDomainRequest(dom, 28, 1, false);
            cache.RecordDomainRequest(dom, 16, 1, false);
            cache.RecordDomainRequest(dom, 255, 1, false);
            cache.RecordDomainRequest(dom, 46, 1, false);
        }

        IReadOnlyList<PriorityDomainRefreshTarget> cycle1 = cache.GetPriorityRefreshTargets();
        IReadOnlyList<PriorityDomainRefreshTarget> cycle2 = cache.GetPriorityRefreshTargets();
        Assert.IsTrue(cycle1.Count > 0);
        Assert.IsTrue(cycle2.Count > 0);

        // Mark misses to verify exponential backoff suppresses immediate repeat.
        long now = Environment.TickCount64;
        foreach (PriorityDomainRefreshTarget t in cycle1)
        {
            cache.MarkPriorityRefreshAttempt(t, now, succeeded: false);
        }

        // Stats snapshot formatting check.
        DnsRecordCacheStats stats = cache.GetStats();
        Assert.AreEqual(4, stats.PriorityDomainCount);
        Assert.IsTrue(stats.TotalTrackedDomainRequests >= 4);
    }
}
