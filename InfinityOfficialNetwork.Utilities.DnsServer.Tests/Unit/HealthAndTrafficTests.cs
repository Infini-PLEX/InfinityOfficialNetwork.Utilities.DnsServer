#nullable enable

using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Unit;

[TestClass]
public sealed class HealthAndTrafficTests
{
    [TestMethod]
    public void DnsTrafficAnomalyModeler_AllowsNormalAndMutesMalformedFlood()
    {
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        options.TrafficProtection.Enabled = true;
        options.TrafficProtection.MaxMalformedPacketsPerClientWindow = 3;
        var modeler = new DnsTrafficAnomalyModeler(Options.Create(options), NullLogger<DnsTrafficAnomalyModeler>.Instance);
        var client = IPAddress.Parse("198.51.100.77");

        // Normal query allowed.
        Assert.AreEqual(TrafficAdmissionAction.Allow, modeler.EvaluateQuery(client, "ok.example.com.", 1, isCacheHit: false).Action);

        // Repeated malformed packets trigger mute.
        TrafficAdmissionDecision last = TrafficAdmissionDecision.Allowed;
        for (int i = 0; i < 15; i++)
        {
            last = modeler.EvaluateMalformedPacket(client);
        }
        Assert.AreEqual(TrafficAdmissionAction.DropMalformedFlood, last.Action);
    }

    [TestMethod]
    public void UpstreamRateModel_AdaptsOptimalRpmOnSuccessAndFailure()
    {
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        options.Upstream.Throttle.StatisticalRateModelingEnabled = true;
        options.Upstream.Throttle.StatisticalEpochDuration = TimeSpan.FromMilliseconds(50);
        options.Upstream.Throttle.StatisticalMinSamplesPerEpoch = 3;
        options.Upstream.Throttle.StatisticalMinAdaptiveRpm = 6;

        var model = new UpstreamRateModel();
        long now = Environment.TickCount64;
        for (int i = 0; i < 5; i++)
        {
            model.RecordSuccess(15.0, isHighLatency: false, configuredMaxRpm: 120, options.Upstream.Throttle, now);
        }
        (double goodRpm, double goodProb) = model.GetMetrics(120, options.Upstream.Throttle, now);
        Assert.IsTrue(goodRpm > 0.0, $"Expected goodRpm > 0, got {goodRpm}");
        Assert.IsTrue(goodProb > 0.5, $"Expected goodProb > 0.5, got {goodProb}");

        for (int i = 0; i < 10; i++)
        {
            model.RecordFailure(isOverload: true, configuredMaxRpm: 120, options.Upstream.Throttle, now + 100);
        }
        (double badRpm, double badProb) = model.GetMetrics(120, options.Upstream.Throttle, now + 200);
        Assert.IsTrue(badRpm <= goodRpm, $"Expected badRpm ({badRpm}) <= goodRpm ({goodRpm})");
        Assert.IsTrue(badProb < goodProb, $"Expected badProb ({badProb}) < goodProb ({goodProb})");
    }

    [TestMethod]
    public void UpstreamServerHealthManager_TracksBackoffTcpBanAndKeepAliveCounters()
    {
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        options.Upstream.Retry.TcpRejectionThreshold = 2;
        options.Upstream.Retry.TcpEstablishmentFailureThreshold = 2;
        options.Upstream.Retry.TcpEstablishmentBanDuration = TimeSpan.FromMinutes(10);
        var manager = new UpstreamServerHealthManager(Options.Create(options), NullLogger<UpstreamServerHealthManager>.Instance);

        var ep = new IPEndPoint(IPAddress.Parse("198.51.100.5"), 53);

        // Keep-alive probe counters.
        manager.RecordKeepAliveProbeSent();
        manager.RecordKeepAliveProbeSent();
        manager.RecordKeepAliveProbeSucceeded();
        manager.RecordKeepAliveProbeFailed();
        (long sent, long ok, long fail) = manager.GetKeepAliveCounters();
        Assert.AreEqual(2L, sent);
        Assert.AreEqual(1L, ok);
        Assert.AreEqual(1L, fail);

        // Live failures trigger backoff; background failures do NOT trigger client backoff.
        manager.RecordEndpointFailure(ep, "bg-fail", UpstreamRequestPriority.BackgroundRefresh);
        Assert.IsFalse(manager.IsBackedOff(ep, Environment.TickCount64));

        manager.RecordEndpointFailure(ep, "live-fail", UpstreamRequestPriority.LiveClient);
        Assert.IsTrue(manager.IsBackedOff(ep, Environment.TickCount64));

        // Repeated TCP refusal triggers TCP rejection & ban.
        manager.RecordTcpTransportFault(ep, TcpWorkerExchangeStatus.ConnectRefused, SocketError.ConnectionRefused, 0);
        manager.RecordTcpTransportFault(ep, TcpWorkerExchangeStatus.ConnectRefused, SocketError.ConnectionRefused, 0);
        Assert.IsTrue(manager.IsTcpRejected(ep, Environment.TickCount64));
        Assert.IsTrue(manager.IsTcpDisabled(ep, Environment.TickCount64));

        // Stats snapshot reports recorded requests cleanly.
        manager.RecordEndpointSuccess(ep, 25.0, UpstreamRequestPriority.LiveClient);
        IReadOnlyList<UpstreamEndpointStats> stats = manager.GetStatsSnapshot();
        Assert.AreEqual(1, stats.Count);
        Assert.AreEqual(1L, stats[0].SuccessfulRequests);
        Assert.IsTrue(stats[0].TotalRequests >= 2L);
    }

    [TestMethod]
    public async Task UpstreamServerHealthManager_EnforcesBackgroundConcurrencyAndPermits()
    {
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        options.Upstream.Throttle.MaxConcurrentRequests = 4;
        options.Upstream.Throttle.ReservedLiveConcurrency = 2;
        var manager = new UpstreamServerHealthManager(Options.Create(options), NullLogger<UpstreamServerHealthManager>.Instance);
        var ep = new IPEndPoint(IPAddress.Parse("198.51.100.9"), 53);

        using UpstreamServerHealthManager.UpstreamRequestPermit? p1 = await manager.AcquireUpstreamRequestPermitAsync(ep, UpstreamRequestPriority.LiveClient, CancellationToken.None);
        using UpstreamServerHealthManager.UpstreamRequestPermit? p2 = await manager.AcquireUpstreamRequestPermitAsync(ep, UpstreamRequestPriority.BackgroundRefresh, CancellationToken.None);
        Assert.IsNotNull(p1);
        Assert.IsNotNull(p2);
    }
}
