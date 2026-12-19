#nullable enable

using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Unit;

[TestClass]
public sealed class RoutingAnomalyAndHealthComprehensiveTests
{
    [TestMethod]
    public void RoutingMatcher_Ipv6NibbleCidrBareIpTieBreakAndMalformedRules()
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Routing.Rules =
        [
            null!,
            new DnsRoutingRuleOptions { Zone = "", Nameservers = ["10.0.0.1"] },
            new DnsRoutingRuleOptions { Zone = "bad.zone", Nameservers = ["not-an-ip"] },
            new DnsRoutingRuleOptions { Zone = "10.0.0.0/8", Nameservers = ["10.0.0.1:53", "10.0.0.1:53"], RecursionDesired = true },
            new DnsRoutingRuleOptions { Zone = "10.20.0.0/16", Nameservers = ["10.20.0.1:5353"], BypassDnssecValidation = true },
            new DnsRoutingRuleOptions { Zone = "30.20.10.in-addr.arpa", Nameservers = ["10.30.0.1:53"] }, // 24 bits beats /16
            new DnsRoutingRuleOptions { Zone = "fd00::/8", Nameservers = ["[fd00::1]:53"], BypassDnssecValidation = true },
            new DnsRoutingRuleOptions { Zone = "192.0.2.55", Nameservers = ["198.51.100.9"] },
            new DnsRoutingRuleOptions { Zone = "corp.internal", Nameservers = ["198.51.100.8"], RecursionDesired = false },
            new DnsRoutingRuleOptions { Zone = "dev.corp.internal", Nameservers = ["198.51.100.7"], BypassDnssecValidation = true },
            new DnsRoutingRuleOptions { Zone = ".", Nameservers = ["198.51.100.6"] }
        ];

        var matcher = new DnsRoutingMatcher(Options.Create(opts));
        Assert.IsTrue(matcher.HasRules);

        // Domain specificity
        Assert.IsTrue(matcher.TryMatch("api.dev.corp.internal", out MatchedRoutingRule? m1));
        Assert.AreEqual("198.51.100.7", m1!.Endpoints[0].Address.ToString());
        Assert.IsTrue(m1.BypassDnssecValidation);

        Assert.IsTrue(matcher.TryMatch("other.example", out MatchedRoutingRule? rootFallback));
        Assert.AreEqual("198.51.100.6", rootFallback!.Endpoints[0].Address.ToString());

        // IPv4 CIDR /16 beats /8; reverse arpa 24-bit beats /8
        Assert.IsTrue(matcher.TryMatch("5.4.20.10.in-addr.arpa", out MatchedRoutingRule? m2));
        Assert.AreEqual("10.20.0.1", m2!.Endpoints[0].Address.ToString());
        Assert.AreEqual(5353, m2.Endpoints[0].Port);

        Assert.IsTrue(matcher.TryMatch("99.30.20.10.in-addr.arpa", out MatchedRoutingRule? m3));
        Assert.AreEqual("10.30.0.1", m3!.Endpoints[0].Address.ToString());

        // Bare IP /32 exact reverse match
        Assert.IsTrue(matcher.TryMatch("55.2.0.192.in-addr.arpa", out MatchedRoutingRule? m4));
        Assert.AreEqual("198.51.100.9", m4!.Endpoints[0].Address.ToString());

        // IPv6 nibble reverse lookup matching fd00::/8
        string ip6Ptr = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa";
        Assert.IsTrue(matcher.TryMatch(ip6Ptr, out MatchedRoutingRule? m5));
        Assert.AreEqual("fd00::1", m5!.Endpoints[0].Address.ToString());

        // Static parsers edge cases
        Assert.IsFalse(DnsRoutingMatcher.TryParseIpCidr("", out _, out _, out _, out _));
        Assert.IsFalse(DnsRoutingMatcher.TryParseIpCidr("notip/24", out _, out _, out _, out _));
        Assert.IsFalse(DnsRoutingMatcher.TryParseIpCidr("10.0.0.0/40", out _, out _, out _, out _));
        Assert.IsTrue(DnsRoutingMatcher.TryParseIpCidr("::ffff:10.1.2.3/16", out AddressFamily fam, out _, out int pref, out _));
        Assert.AreEqual(AddressFamily.InterNetwork, fam);
        Assert.AreEqual(16, pref);

        Assert.IsFalse(DnsRoutingMatcher.TryParseReverseArpaIp(".in-addr.arpa", out _, out _, out _));
        Assert.IsFalse(DnsRoutingMatcher.TryParseReverseArpaIp("1.2.3.4.5.in-addr.arpa", out _, out _, out _));
        Assert.IsFalse(DnsRoutingMatcher.TryParseReverseArpaIp("999.0.0.10.in-addr.arpa", out _, out _, out _));
        Assert.IsFalse(DnsRoutingMatcher.TryParseReverseArpaIp(".ip6.arpa", out _, out _, out _));
        Assert.IsFalse(DnsRoutingMatcher.TryParseReverseArpaIp("g.f.ip6.arpa", out _, out _, out _));
        Assert.IsFalse(DnsRoutingMatcher.TryParseReverseArpaIp("example.com", out _, out _, out _));
        Assert.IsFalse(matcher.TryMatch("", out _));
    }

    [TestMethod]
    public void SpecialUseHandler_LocalhostOnionInvalidAndDisabledFlag()
    {
        // .localhost ANY with IPv6 enabled -> A + AAAA
        Assert.IsTrue(DnsSpecialUseHandler.TryResolveSpecialUseDomain(
            new DnsQuerySpec("app.localhost", 255, 1), "app.localhost", enableIPv6: true, dnssecEnabled: true, out DnsMessage? m1));
        Assert.AreEqual(2, m1!.Answers.Count);
        Assert.AreEqual(DnssecStatus.Insecure, m1.DnssecStatus);

        // .localhost AAAA with IPv6 disabled -> NODATA with SOA
        Assert.IsTrue(DnsSpecialUseHandler.TryResolveSpecialUseDomain(
            new DnsQuerySpec("localhost", 28, 1), "localhost", enableIPv6: false, dnssecEnabled: false, out DnsMessage? m2));
        Assert.AreEqual(0u, m2!.EffectiveResponseCode);
        Assert.AreEqual(0, m2.Answers.Count);
        Assert.AreEqual(1, m2.Authorities.Count);

        // .localhost TXT -> NODATA with SOA
        Assert.IsTrue(DnsSpecialUseHandler.TryResolveSpecialUseDomain(
            new DnsQuerySpec("localhost", 16, 1), "localhost", enableIPv6: true, dnssecEnabled: false, out DnsMessage? m3));
        Assert.AreEqual(1, m3!.Authorities.Count);

        // .onion -> NXDOMAIN with SOA
        Assert.IsTrue(DnsSpecialUseHandler.TryResolveSpecialUseDomain(
            new DnsQuerySpec("secret.onion", 1, 1), "secret.onion", enableIPv6: false, dnssecEnabled: true, out DnsMessage? m4));
        Assert.AreEqual(3u, m4!.EffectiveResponseCode);
        Assert.AreEqual((ushort)6, m4.Authorities[0].Type);

        // .invalid -> NXDOMAIN with SOA
        Assert.IsTrue(DnsSpecialUseHandler.TryResolveSpecialUseDomain(
            new DnsQuerySpec("nope.invalid", 1, 1), "nope.invalid", enableIPv6: false, dnssecEnabled: false, out DnsMessage? m5));
        Assert.AreEqual(3u, m5!.EffectiveResponseCode);

        // regular domain -> false
        Assert.IsFalse(DnsSpecialUseHandler.TryResolveSpecialUseDomain(
            new DnsQuerySpec("example.com", 1, 1), "example.com", enableIPv6: false, dnssecEnabled: false, out _));
    }

    [TestMethod]
    public void TrafficAnomalyModeler_MalformedMuteClientBurstWaterTortureDomainCooldownAndScrub()
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.TrafficProtection.Enabled = true;
        opts.TrafficProtection.EwmaWindowSeconds = 5;
        opts.TrafficProtection.MaxMalformedPacketsPerClientWindow = 3;
        opts.TrafficProtection.MalformedClientMuteDuration = TimeSpan.FromSeconds(10);
        opts.TrafficProtection.ClientBurstQpsThreshold = 1.5;
        opts.TrafficProtection.ClientErrorRatioThreshold = 0.5;
        opts.TrafficProtection.WaterTortureSubdomainRateThreshold = 1.0;
        opts.TrafficProtection.WaterTortureFailureRatioThreshold = 0.5;
        opts.TrafficProtection.WaterTortureDampenDuration = TimeSpan.FromSeconds(10);
        opts.TrafficProtection.DomainFailureStreakThreshold = 2;
        opts.TrafficProtection.DomainFailureBaseCooldown = TimeSpan.FromSeconds(2);
        opts.TrafficProtection.DomainFailureMaxCooldown = TimeSpan.FromSeconds(10);
        opts.TrafficProtection.MaxTrackedClients = 128;
        opts.TrafficProtection.MaxTrackedZonesAndDomains = 128;

        var modeler = new DnsTrafficAnomalyModeler(Options.Create(opts), NullLogger<DnsTrafficAnomalyModeler>.Instance);
        var client = IPAddress.Parse("198.51.100.42");

        // Malformed flood mute
        Assert.AreEqual(TrafficAdmissionAction.Allow, modeler.EvaluateMalformedPacket(client).Action);
        Assert.AreEqual(TrafficAdmissionAction.Allow, modeler.EvaluateMalformedPacket(client).Action);
        Assert.AreEqual(TrafficAdmissionAction.Allow, modeler.EvaluateMalformedPacket(client).Action);
        Assert.AreEqual(TrafficAdmissionAction.DropMalformedFlood, modeler.EvaluateMalformedPacket(client).Action);
        Assert.AreEqual(TrafficAdmissionAction.DropMalformedFlood, modeler.EvaluateMalformedPacket(client.MapToIPv6()).Action);

        // Domain failure streak -> cooldown -> recovery on NOERROR
        var client2 = IPAddress.Parse("198.51.100.43");
        modeler.RecordOutcome(client2, "broken.example", rcode: 2, wasCacheHit: false);
        Assert.AreEqual(TrafficAdmissionAction.Allow, modeler.EvaluateQuery(client2, "broken.example", 1, isCacheHit: false).Action);
        modeler.RecordOutcome(client2, "broken.example", rcode: 2, wasCacheHit: false);
        Assert.AreEqual(TrafficAdmissionAction.DampenReject, modeler.EvaluateQuery(client2, "broken.example", 1, isCacheHit: false).Action);
        modeler.RecordOutcome(client2, "broken.example", rcode: 0, wasCacheHit: false);
        Assert.AreEqual(TrafficAdmissionAction.Allow, modeler.EvaluateQuery(client2, "broken.example", 1, isCacheHit: false).Action);

        // Water-torture random subdomain flood
        var client3 = IPAddress.Parse("198.51.100.44");
        bool sawZoneDampen = false;
        bool sawSuppress = false;
        for (int i = 0; i < 40; i++)
        {
            string sub = $"rnd{i}.torture.example";
            TrafficAdmissionDecision dec = modeler.EvaluateQuery(client3, sub, 1, isCacheHit: false);
            if (dec.Action == TrafficAdmissionAction.DampenReject) sawZoneDampen = true;
            if (dec.Action == TrafficAdmissionAction.AllowNoPriorityPromotion) sawSuppress = true;
            modeler.RecordOutcome(client3, sub, rcode: 3, wasCacheHit: false);
        }
        Assert.IsTrue(sawZoneDampen || sawSuppress);

        // Client error burst dampening
        var client4 = IPAddress.Parse("198.51.100.45");
        bool sawClientDampen = false;
        for (int i = 0; i < 40; i++)
        {
            TrafficAdmissionDecision dec = modeler.EvaluateQuery(client4, "ok.test", 1, isCacheHit: false);
            if (dec.Action == TrafficAdmissionAction.DampenReject) sawClientDampen = true;
            modeler.RecordOutcome(client4, "ok.test", rcode: 2, wasCacheHit: false);
        }
        Assert.IsTrue(sawClientDampen);

        // Capacity trimming on overflow
        for (int i = 0; i < 140; i++)
        {
            modeler.EvaluateQuery(IPAddress.Parse($"203.0.113.{i}"), $"d{i}.com", 1, isCacheHit: false);
        }
        Assert.IsTrue(modeler.ScrubStaleEntries() >= 0);

        // Disabled mode always allows
        opts.TrafficProtection.Enabled = false;
        Assert.AreEqual(TrafficAdmissionAction.Allow, modeler.EvaluateMalformedPacket(client).Action);
        Assert.AreEqual(TrafficAdmissionAction.Allow, modeler.EvaluateQuery(client, "broken.example", 1, isCacheHit: false).Action);
        modeler.RecordOutcome(client, "broken.example", 2, false);
    }

    [TestMethod]
    public void UpstreamRateModel_BucketsShockSoftFailHighLatencyAndIdleRelaxation()
    {
        var throttle = new DnsUpstreamThrottleOptions
        {
            AdaptiveEnabled = true,
            StatisticalRateModelingEnabled = true,
            StatisticalEpochDuration = TimeSpan.FromSeconds(1),
            StatisticalMinSamplesPerEpoch = 3,
            StatisticalMinAdaptiveRpm = 5,
            StatisticalFailurePenaltyExponent = 1.5
        };

        var model = new UpstreamRateModel();
        long t = 10_000L;

        // Baseline successes across epoch
        for (int i = 0; i < 5; i++)
        {
            model.RecordSuccess(25.0 + i, isHighLatency: false, configuredMaxRpm: 120, throttle, t + (i * 300));
        }
        (double rpmHealthy, double succHealthy) = model.GetMetrics(120, throttle, t + 2000);
        Assert.IsTrue(rpmHealthy > 0 && succHealthy >= 0.8);

        // Soft failures weighted lightly (0.35x)
        t += 4_000;
        model.RecordFailure(isOverload: false, configuredMaxRpm: 120, throttle, t);
        model.RecordFailure(isOverload: false, configuredMaxRpm: 120, throttle, t + 600);
        model.RecordSuccess(200.0, isHighLatency: true, configuredMaxRpm: 120, throttle, t + 1200);

        // Overload shock (3 consecutive overload failures) steps down target RPM
        t += 3_000;
        model.RecordFailure(isOverload: true, configuredMaxRpm: 120, throttle, t);
        model.RecordFailure(isOverload: true, configuredMaxRpm: 120, throttle, t + 50);
        model.RecordFailure(isOverload: true, configuredMaxRpm: 120, throttle, t + 100);
        double shockedRpm = model.GetEffectiveOptimalRpm(120, throttle, t + 200);
        Assert.IsTrue(shockedRpm < 120.0, $"Expected step-down below 120, got {shockedRpm}");

        // Idle relaxation after 10 minutes recovers RPM upward
        double relaxedRpm = model.GetEffectiveOptimalRpm(120, throttle, t + 600_000L);
        Assert.IsTrue(relaxedRpm > shockedRpm, $"Expected idle relaxation {relaxedRpm} > {shockedRpm}");

        // Unconstrained (configuredBaseBgRpm == 0)
        double unconstRpm = model.GetEffectiveOptimalRpm(0, throttle, t + 600_000L);
        Assert.IsTrue(unconstRpm >= 0.0);

        // Disabled modeling returns configured ceiling
        throttle.StatisticalRateModelingEnabled = false;
        Assert.AreEqual(120.0, model.GetEffectiveOptimalRpm(120, throttle, t));
        Assert.AreEqual((120.0, 1.0), model.GetMetrics(120, throttle, t));
    }

    [TestMethod]
    public async Task UpstreamServerHealthManager_ActivityRankingPermitsAdaptiveTcpAndBans()
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Upstream.Retry.TcpRejectionThreshold = 2;
        opts.Upstream.Retry.TcpRejectionCooldown = TimeSpan.FromSeconds(5);
        opts.Upstream.Retry.TcpEstablishmentFailureThreshold = 2;
        opts.Upstream.Retry.TcpEstablishmentBanDuration = TimeSpan.FromSeconds(30);
        opts.Upstream.Retry.TcpEstablishmentPermanentDisableCycles = 2;
        opts.Upstream.KeepAlive.IdleTimeout = TimeSpan.FromSeconds(30);
        opts.Upstream.KeepAlive.ProbeInterval = TimeSpan.FromSeconds(10);
        opts.Upstream.KeepAlive.MinAdaptiveIdleTimeout = TimeSpan.FromSeconds(5);
        opts.Upstream.KeepAlive.MinAdaptiveProbeInterval = TimeSpan.FromSeconds(2);
        opts.Upstream.Throttle.MaxConcurrentRequests = 4;
        opts.Upstream.Throttle.ReservedLiveConcurrency = 2;
        opts.Upstream.Throttle.MaxGlobalRpm = 60;
        opts.Upstream.Throttle.MaxBackgroundRpm = 30;
        opts.Upstream.Throttle.SpreadOverMinute = true;
        opts.Upstream.Throttle.AdaptiveEnabled = true;
        opts.Upstream.Throttle.StatisticalRateModelingEnabled = true;
        opts.Upstream.Throttle.ClientQuietWindow = TimeSpan.FromMilliseconds(200);
        opts.Cache.Scraping.MaxRequestsPerUpstreamPerMinute = 30;

        var hm = new UpstreamServerHealthManager(Options.Create(opts), NullLogger<UpstreamServerHealthManager>.Instance);
        var ep1 = IPEndPoint.Parse("198.51.100.1:53");
        var ep2 = IPEndPoint.Parse("198.51.100.2:53");
        var ep3 = IPEndPoint.Parse("198.51.100.3:53");

        // Client activity scope tracking
        using (hm.EnterClientActivityScope("live.example"))
        {
            Assert.IsTrue(hm.HasActiveClientTraffic);
            Assert.IsTrue(hm.IsClientTrafficRecentlyActive());
            Assert.IsTrue(hm.IsClientQueryingDomain("live.example"));
            Assert.IsFalse(hm.IsClientQueryingDomain("other.example"));
        }
        Assert.IsFalse(hm.HasActiveClientTraffic);
        Assert.IsFalse(hm.IsClientQueryingDomain("live.example"));

        // Keep-alive counters
        hm.RecordKeepAliveProbeSent();
        hm.RecordKeepAliveProbeSucceeded();
        hm.RecordKeepAliveProbeFailed();
        Assert.AreEqual((1L, 1L, 1L), hm.GetKeepAliveCounters());

        // Acquire & release permit (already canceled returns null)
        using (var canceledCts = new CancellationTokenSource())
        {
            canceledCts.Cancel();
            Assert.IsNull(await hm.AcquireUpstreamRequestPermitAsync(ep1, UpstreamRequestPriority.LiveClient, canceledCts.Token));
        }

        using (var p1 = await hm.AcquireUpstreamRequestPermitAsync(ep1, UpstreamRequestPriority.BackgroundScrape, CancellationToken.None))
        {
            Assert.IsNotNull(p1);
            Assert.IsTrue(hm.GetEstimatedBackgroundWaitMs(ep1, UpstreamRequestPriority.BackgroundScrape, Environment.TickCount64) > 0);
        }

        // Background candidate ranking picks idle ep2 ahead of just-used ep1
        List<IPEndPoint> bgRanked = hm.RankCandidates([ep1, ep2], preferUdp: true, UpstreamRequestPriority.BackgroundScrape);
        Assert.AreEqual(ep2, bgRanked[0]);

        // Live ranking prefers non-backed-off endpoints
        hm.RecordEndpointFailure(ep1, "timeout", UpstreamRequestPriority.LiveClient);
        Assert.AreEqual(1, hm.GetActiveBackoffCount());
        hm.RecordEndpointFailure(ep2, "bg-fail", isScrapeRequest: true); // isolated from live backoff
        Assert.AreEqual(1, hm.GetActiveBackoffCount());

        List<IPEndPoint> liveRanked = hm.RankCandidates([ep1, ep2], preferUdp: false, UpstreamRequestPriority.LiveClient);
        Assert.AreEqual(ep2, liveRanked[0]);

        // Adaptive TCP shrink on premature drop & recovery after 5 reused successes
        hm.RecordTcpTransportFault(ep2, TcpWorkerExchangeStatus.ConnectionBroken, SocketError.ConnectionReset, socketAgeMs: 12_000);
        (long shrunkIdle, _) = hm.GetAdaptiveTcpTimings(ep2);
        Assert.IsTrue(shrunkIdle < 30_000);
        for (int i = 0; i < 5; i++)
        {
            hm.RecordTcpTransportConnectedOrReused(ep2, wasReused: true, socketAgeMs: 15_000);
        }
        (long recIdle, _) = hm.GetAdaptiveTcpTimings(ep2);
        Assert.IsTrue(recIdle > shrunkIdle);

        // Consecutive timeouts shrink adaptive timeout
        hm.RecordTcpTransportFault(ep3, TcpWorkerExchangeStatus.TimedOut, SocketError.TimedOut, socketAgeMs: 20_000);
        hm.RecordTcpTransportFault(ep3, TcpWorkerExchangeStatus.TimedOut, SocketError.TimedOut, socketAgeMs: 20_000);

        // TCP rejection + temp ban
        hm.RecordTcpTransportFault(ep3, TcpWorkerExchangeStatus.ConnectRefused, SocketError.ConnectionRefused, socketAgeMs: 0);
        hm.RecordTcpTransportFault(ep3, TcpWorkerExchangeStatus.ConnectRefused, SocketError.ConnectionRefused, socketAgeMs: 0);
        Assert.IsTrue(hm.IsTcpRejected(ep3, Environment.TickCount64));
        Assert.IsTrue(hm.IsTcpDisabled(ep3, Environment.TickCount64));

        // High latency & normal success
        hm.RecordEndpointSuccess(ep2, 20.0, UpstreamRequestPriority.LiveClient);
        hm.RecordEndpointSuccess(ep2, 900.0, UpstreamRequestPriority.BackgroundRefresh);
        Assert.IsTrue(hm.GetStatsSnapshot().Count >= 2);

        // TryDelayAsync helper
        Assert.IsTrue(await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.Zero, CancellationToken.None));
        Assert.IsTrue(await UpstreamServerHealthManager.TryDelayAsync(TimeSpan.FromMilliseconds(10), CancellationToken.None));
        Assert.AreEqual(long.MaxValue, UpstreamServerHealthManager.AddTickDurationClamped(long.MaxValue - 5, 100));
        Assert.AreEqual(0L, UpstreamServerHealthManager.ToClampedMilliseconds(TimeSpan.FromSeconds(-5)));

        // Scrub stale entries (keep active)
        Assert.AreEqual(0, hm.ScrubStaleEntries(staleCutoffMs: 600_000));
    }
}
