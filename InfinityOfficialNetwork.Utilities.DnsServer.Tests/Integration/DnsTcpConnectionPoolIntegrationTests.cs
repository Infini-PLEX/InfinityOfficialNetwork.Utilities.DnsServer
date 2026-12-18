#nullable enable

using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Integration;

[TestClass]
public sealed class DnsTcpConnectionPoolIntegrationTests
{
    [TestMethod]
    public async Task TcpPool_ReusesPersistentConnectionAndReportsKeepAliveMetadata()
    {
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        options.Upstream.KeepAlive.EnableSocketKeepAlive = true;

        var factory = new FakeNetworkTransportFactory
        {
            TcpHandler = (_, query, _) => Task.FromResult<byte[]?>(
                FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("93.184.216.34"), ttl: 300))
        };
        var health = new UpstreamServerHealthManager(Options.Create(options), NullLogger<UpstreamServerHealthManager>.Instance);
        await using var pool = new DnsTcpConnectionPool(
            Options.Create(options),
            factory,
            health,
            NullLogger<DnsTcpConnectionPool>.Instance,
            NullLoggerFactory.Instance);

        var ep = new IPEndPoint(IPAddress.Parse("198.51.100.1"), 53);
        var spec = new DnsQuerySpec("example.com.", 1, 1);

        UpstreamExchangeResult r1 = await pool.QueryEndPointAsync(ep, spec, true, true, false, TimeSpan.FromSeconds(2), CancellationToken.None);
        UpstreamExchangeResult r2 = await pool.QueryEndPointAsync(ep, spec, true, true, false, TimeSpan.FromSeconds(2), CancellationToken.None);

        Assert.IsTrue(r1.IsSuccess, r1.ErrorMessage);
        Assert.IsTrue(r2.IsSuccess, r2.ErrorMessage);
        Assert.IsFalse(r1.Result!.ReusedConnection);
        Assert.IsTrue(r2.Result!.ReusedConnection);
        Assert.AreEqual(1, Volatile.Read(ref factory.TcpConnectionsOpened));
        Assert.IsTrue(factory.LastTcpKeepAliveEnabled);

        KeepAliveSummary ka = pool.GetKeepAliveSummary();
        Assert.AreEqual(1, ka.SocketKeepAliveConnections);

        IReadOnlyList<ConnectionSnapshot> snaps = pool.GetSnapshots();
        Assert.AreEqual(1, snaps.Count);
        Assert.IsTrue(snaps[0].SocketKeepAliveEnabled);
        Assert.AreEqual(2L, snaps[0].QueriesCompleted);
    }

    [TestMethod]
    public async Task TcpPool_FallsBackFromEdnsOnBadVers()
    {
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        int attempt = 0;
        var factory = new FakeNetworkTransportFactory
        {
            TcpHandler = (_, query, _) =>
            {
                int current = Interlocked.Increment(ref attempt);
                if (current == 1)
                {
                    // Return BADVERS (extended RCODE 16) with OPT.
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, addOpt: true, optExtRcode: 16));
                }
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("203.0.113.42")));
            }
        };
        var health = new UpstreamServerHealthManager(Options.Create(options), NullLogger<UpstreamServerHealthManager>.Instance);
        await using var pool = new DnsTcpConnectionPool(Options.Create(options), factory, health, NullLogger<DnsTcpConnectionPool>.Instance, NullLoggerFactory.Instance);

        UpstreamExchangeResult res = await pool.QueryEndPointAsync(
            new IPEndPoint(IPAddress.Parse("198.51.100.2"), 53),
            new DnsQuerySpec("legacy.example.", 1, 1),
            recursionDesired: true,
            useEdns: true,
            dnssecOk: false,
            TimeSpan.FromSeconds(2),
            CancellationToken.None);

        Assert.IsTrue(res.IsSuccess, res.ErrorMessage);
        Assert.AreEqual(2, attempt);
        Assert.AreEqual("203.0.113.42", ((AddressRecordData)res.Result!.Message.Answers[0].ParsedData!).Address.ToString());
    }

    [TestMethod]
    public async Task TcpPool_ConnectRefused_TracksFaultAndDisablesAfterThreshold()
    {
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        options.Upstream.Retry.TcpEstablishmentFailureThreshold = 2;
        var factory = new FakeNetworkTransportFactory
        {
            TcpConnectFaultInjector = _ => SocketError.ConnectionRefused
        };
        var health = new UpstreamServerHealthManager(Options.Create(options), NullLogger<UpstreamServerHealthManager>.Instance);
        await using var pool = new DnsTcpConnectionPool(Options.Create(options), factory, health, NullLogger<DnsTcpConnectionPool>.Instance, NullLoggerFactory.Instance);

        var ep = new IPEndPoint(IPAddress.Parse("198.51.100.3"), 53);
        var spec = new DnsQuerySpec("refused.example.", 1, 1);

        UpstreamExchangeResult r1 = await pool.QueryEndPointAsync(ep, spec, true, false, false, TimeSpan.FromSeconds(1), CancellationToken.None);
        UpstreamExchangeResult r2 = await pool.QueryEndPointAsync(ep, spec, true, false, false, TimeSpan.FromSeconds(1), CancellationToken.None);

        Assert.IsFalse(r1.IsSuccess);
        Assert.IsFalse(r2.IsSuccess);
        Assert.IsTrue(health.IsTcpDisabled(ep, Environment.TickCount64));
    }
}
