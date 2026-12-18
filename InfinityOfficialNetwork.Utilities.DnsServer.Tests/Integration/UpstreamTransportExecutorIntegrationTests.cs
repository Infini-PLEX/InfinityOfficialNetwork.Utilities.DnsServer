#nullable enable

using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Integration;

[TestClass]
public sealed class UpstreamTransportExecutorIntegrationTests
{
    [TestMethod]
    public async Task Executor_TruncatedUdp_FallsBackToPooledTcp()
    {
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        var factory = new FakeNetworkTransportFactory
        {
            UdpHandler = (_, query, _) => Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, truncated: true)),
            TcpHandler = (_, query, _) => Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("192.0.2.88")))
        };

        var health = new UpstreamServerHealthManager(Options.Create(options), NullLogger<UpstreamServerHealthManager>.Instance);
        await using var pool = new DnsTcpConnectionPool(Options.Create(options), factory, health, NullLogger<DnsTcpConnectionPool>.Instance, NullLoggerFactory.Instance);
        var executor = new UpstreamTransportExecutor(pool, factory, health, Options.Create(options), NullLogger<UpstreamTransportExecutor>.Instance);

        var ep = new IPEndPoint(IPAddress.Parse("198.51.100.1"), 53);
        using IDisposable liveScope = UpstreamRequestContext.BeginScope(UpstreamRequestPriority.LiveClient);
        (DnsMessage? msg, IPEndPoint? responder, int queriesSent, string? err) = await executor.ExecuteRaceWithRetriesAsync(
            [ep],
            ".",
            new DnsQuerySpec("big.example.com.", 1, 1),
            recursionDesired: true,
            useEdns: true,
            dnssecOk: false,
            checkingDisabled: false,
            TimeSpan.FromSeconds(2),
            isScrapeRequest: false,
            (qr, _, _) => (qr.Message.EffectiveResponseCode == 0 && qr.Message.Answers.Count > 0, null),
            CancellationToken.None);

        Assert.IsNotNull(msg, err);
        Assert.AreEqual(ep, responder);
        Assert.IsTrue(queriesSent >= 1);
        Assert.AreEqual("192.0.2.88", ((AddressRecordData)msg.Answers[0].ParsedData!).Address.ToString());
        Assert.IsTrue(Volatile.Read(ref factory.UdpRequestsSent) >= 1);
        Assert.IsTrue(Volatile.Read(ref factory.TcpFramesReceived) >= 1);
    }

    [TestMethod]
    public async Task Executor_BackgroundQuery_QueriesOneServerAtATime()
    {
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        var factory = new FakeNetworkTransportFactory
        {
            UdpHandler = (_, query, _) => Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("93.184.216.34")))
        };

        var health = new UpstreamServerHealthManager(Options.Create(options), NullLogger<UpstreamServerHealthManager>.Instance);
        await using var pool = new DnsTcpConnectionPool(Options.Create(options), factory, health, NullLogger<DnsTcpConnectionPool>.Instance, NullLoggerFactory.Instance);
        var executor = new UpstreamTransportExecutor(pool, factory, health, Options.Create(options), NullLogger<UpstreamTransportExecutor>.Instance);

        IPEndPoint[] candidates =
        [
            new(IPAddress.Parse("198.51.100.1"), 53),
            new(IPAddress.Parse("198.51.100.2"), 53),
            new(IPAddress.Parse("198.51.100.3"), 53)
        ];

        using IDisposable bgScope = UpstreamRequestContext.BeginScope(UpstreamRequestPriority.BackgroundRefresh);
        (DnsMessage? msg, _, _, string? err) = await executor.ExecuteRaceWithRetriesAsync(
            candidates,
            ".",
            new DnsQuerySpec("bg.example.com.", 1, 1),
            recursionDesired: true,
            useEdns: false,
            dnssecOk: false,
            checkingDisabled: false,
            TimeSpan.FromSeconds(2),
            isScrapeRequest: false,
            (qr, _, _) => (qr.Message.Answers.Count > 0, null),
            CancellationToken.None);

        Assert.IsNotNull(msg, err);
        Assert.AreEqual(1, Volatile.Read(ref factory.UdpRequestsSent));
        Assert.AreEqual(0, Volatile.Read(ref factory.TcpConnectionsOpened));
    }

    [TestMethod]
    public async Task Executor_UdpFailure_EscalatesToTcpOnRetry()
    {
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        var factory = new FakeNetworkTransportFactory
        {
            UdpSendFaultInjector = _ => SocketError.ConnectionReset,
            TcpHandler = (_, query, _) => Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("192.0.2.55")))
        };

        var health = new UpstreamServerHealthManager(Options.Create(options), NullLogger<UpstreamServerHealthManager>.Instance);
        await using var pool = new DnsTcpConnectionPool(Options.Create(options), factory, health, NullLogger<DnsTcpConnectionPool>.Instance, NullLoggerFactory.Instance);
        var executor = new UpstreamTransportExecutor(pool, factory, health, Options.Create(options), NullLogger<UpstreamTransportExecutor>.Instance);

        using IDisposable liveScope = UpstreamRequestContext.BeginScope(UpstreamRequestPriority.LiveClient);
        (DnsMessage? msg, _, _, string? err) = await executor.ExecuteRaceWithRetriesAsync(
            [new IPEndPoint(IPAddress.Parse("198.51.100.1"), 53)],
            ".",
            new DnsQuerySpec("fallback.example.com.", 1, 1),
            recursionDesired: true,
            useEdns: false,
            dnssecOk: false,
            checkingDisabled: false,
            TimeSpan.FromSeconds(2),
            isScrapeRequest: false,
            (qr, _, _) => (qr.Message.Answers.Count > 0, null),
            CancellationToken.None);

        Assert.IsNotNull(msg, err);
        Assert.AreEqual("192.0.2.55", ((AddressRecordData)msg.Answers[0].ParsedData!).Address.ToString());
    }
}
