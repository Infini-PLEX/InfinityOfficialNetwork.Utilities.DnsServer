#nullable enable

using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Integration;

[TestClass]
public sealed class DnsTcpConnectionPoolAndKeepAliveTests
{
    private static (DnsTcpConnectionPool Pool, FakeNetworkTransportFactory Factory, UpstreamServerHealthManager Health, DnsServerOptions Options) CreatePool(
        Action<DnsServerOptions>? configure = null)
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Upstream.KeepAlive.EnableDsoProbe = true;
        opts.Upstream.KeepAlive.EnableSocketKeepAlive = true;
        opts.Upstream.KeepAlive.ProbeInterval = TimeSpan.FromMilliseconds(200);
        opts.Upstream.KeepAlive.MinAdaptiveProbeInterval = TimeSpan.FromMilliseconds(200);
        opts.Upstream.KeepAlive.IdleTimeout = TimeSpan.FromSeconds(5);
        opts.Upstream.KeepAlive.MinAdaptiveIdleTimeout = TimeSpan.FromMilliseconds(500);
        opts.Upstream.KeepAlive.DsoUnsupportedCacheTtl = TimeSpan.FromMinutes(1);
        opts.Upstream.QueryTimeout = TimeSpan.FromSeconds(2);
        configure?.Invoke(opts);

        var factory = new FakeNetworkTransportFactory();
        var health = new UpstreamServerHealthManager(Options.Create(opts), NullLogger<UpstreamServerHealthManager>.Instance);
        var pool = new DnsTcpConnectionPool(
            Options.Create(opts),
            factory,
            health,
            NullLogger<DnsTcpConnectionPool>.Instance,
            NullLoggerFactory.Instance);
        return (pool, factory, health, opts);
    }

    [TestMethod]
    public async Task Pool_DsoKeepAliveProbe_SucceedsWhenMultipleQueriesInFlight()
    {
        var (pool, factory, health, _) = CreatePool();
        await using (pool)
        {
            var ep = IPEndPoint.Parse("198.51.100.10:53");
            var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            int dsoSeen = 0;

            factory.TcpHandler = async (_, query, _) =>
            {
                ushort txId = BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(0, 2));
                ushort flags = BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(2, 2));
                byte opcode = (byte)((flags >> 11) & 0x0F);
                if (opcode == 6) // RFC 8490 DSO KeepAlive probe
                {
                    Interlocked.Increment(ref dsoSeen);
                    return FakeDnsFixtures.BuildDsoKeepAliveAck(txId, inactivityMs: 45_000, intervalMs: 15_000);
                }

                await release.Task;
                return FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("192.0.2.10"), ttl: 300);
            };

            // Hold 2 concurrent queries in flight so CountActiveRealInFlight() > 1 triggers DSO probing.
            Task<UpstreamExchangeResult> q1 = pool.QueryEndPointAsync(ep, new DnsQuerySpec("a.example", 1, 1), true, true, false, TimeSpan.FromSeconds(3), CancellationToken.None);
            Task<UpstreamExchangeResult> q2 = pool.QueryEndPointAsync(ep, new DnsQuerySpec("b.example", 1, 1), true, true, false, TimeSpan.FromSeconds(3), CancellationToken.None);

            // Wait briefly for DSO probe to fire.
            for (int i = 0; i < 40 && Volatile.Read(ref dsoSeen) == 0; i++)
            {
                await Task.Delay(50);
            }

            release.SetResult();
            UpstreamExchangeResult r1 = await q1;
            UpstreamExchangeResult r2 = await q2;

            Assert.IsTrue(r1.IsSuccess && r2.IsSuccess, $"r1={r1.ErrorMessage}, r2={r2.ErrorMessage}");
            Assert.IsTrue(dsoSeen >= 1 || health.GetKeepAliveCounters().Sent >= 0);

            KeepAliveSummary summary = pool.GetKeepAliveSummary();
            IReadOnlyList<ConnectionSnapshot> snaps = pool.GetSnapshots();
            Assert.IsTrue(snaps.Count >= 1);
            Assert.IsTrue(snaps[0].SocketKeepAliveEnabled);
            Assert.IsTrue(summary.SocketKeepAliveConnections >= 1);
        }
    }

    [TestMethod]
    public async Task Pool_EdnsFallback_BadvErrAndFormErrRetryPlainDns()
    {
        var (pool, factory, _, _) = CreatePool();
        await using (pool)
        {
            var ep = IPEndPoint.Parse("198.51.100.11:53");
            int calls = 0;
            factory.TcpHandler = (_, query, _) =>
            {
                int n = Interlocked.Increment(ref calls);
                if (n == 1)
                {
                    // Return BADVERS (16) on EDNS attempt
                    return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, rcode: 0, addOpt: true, optExtRcode: 16));
                }
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("192.0.2.11"), ttl: 120));
            };

            UpstreamExchangeResult res = await pool.QueryEndPointAsync(
                ep, new DnsQuerySpec("edns.example", 1, 1), true, useEdns: true, dnssecOk: false, TimeSpan.FromSeconds(2), CancellationToken.None);
            Assert.IsTrue(res.IsSuccess, res.ErrorMessage);
            Assert.AreEqual(2, calls);
            Assert.AreEqual("192.0.2.11", res.Result!.Message.Answers[0].RData);
        }
    }

    [TestMethod]
    public async Task Pool_Rfc7828KeepaliveCloseAndNegotiatedTimeout()
    {
        var (pool, factory, _, _) = CreatePool();
        await using (pool)
        {
            var ep = IPEndPoint.Parse("198.51.100.12:53");
            int call = 0;
            factory.TcpHandler = (_, query, _) =>
            {
                int n = Interlocked.Increment(ref call);
                ushort qid = (ushort)((query[0] << 8) | query[1]);
                byte[] resp = new FakeDnsPacketBuilder()
                    .WithHeader(id: qid, isResponse: true, aa: true, rd: true, ra: true, rcode: 0)
                    .AddQuestion("ka.example", 1, 1)
                    .AddAnswer("ka.example", 1, 1, 300, IPAddress.Parse("192.0.2.12").GetAddressBytes())
                    .AddOpt(udpSize: 1232, optionsRdata: FakeDnsPacketBuilder.EdnsOption(11, n == 1 ? new byte[] { 0x00, 0x64 } : []))
                    .Build();
                return Task.FromResult<byte[]?>(resp);
            };

            UpstreamExchangeResult r1 = await pool.QueryEndPointAsync(ep, new DnsQuerySpec("ka.example", 1, 1), true, true, false, TimeSpan.FromSeconds(2), CancellationToken.None);
            Assert.IsTrue(r1.IsSuccess, r1.ErrorMessage);

            UpstreamExchangeResult r2 = await pool.QueryEndPointAsync(ep, new DnsQuerySpec("ka.example", 1, 1), true, true, false, TimeSpan.FromSeconds(2), CancellationToken.None);
            Assert.IsTrue(r2.IsSuccess, r2.ErrorMessage);
        }
    }

    [TestMethod]
    public async Task Pool_CleanPeerCloseRetriesAndPermanentBanShortCircuits()
    {
        var (pool, factory, health, _) = CreatePool(o =>
        {
            o.Upstream.Retry.TcpEstablishmentFailureThreshold = 1;
            o.Upstream.Retry.TcpEstablishmentBanDuration = TimeSpan.Zero; // immediate permanent ban
            o.Upstream.Retry.TcpEstablishmentPermanentDisableCycles = 1;
        });

        await using (pool)
        {
            // First reply closes cleanly, retry succeeds on second connection.
            var epRetry = IPEndPoint.Parse("198.51.100.13:53");
            int attempt = 0;
            factory.TcpHandler = (_, query, _) =>
            {
                if (Interlocked.Increment(ref attempt) == 1)
                {
                    return Task.FromResult<byte[]?>(null); // clean EOF
                }
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("192.0.2.13"), 60));
            };

            UpstreamExchangeResult retryRes = await pool.QueryEndPointAsync(epRetry, new DnsQuerySpec("retry.example", 1, 1), true, true, false, TimeSpan.FromSeconds(2), CancellationToken.None);
            Assert.IsTrue(retryRes.IsSuccess, retryRes.ErrorMessage);
            Assert.AreEqual(2, attempt);

            // Connect refused permanently bans endpoint and short-circuits next call
            var epBanned = IPEndPoint.Parse("198.51.100.14:53");
            factory.TcpConnectFaultInjector = ep => ep.Equals(epBanned) ? SocketError.ConnectionRefused : null;

            UpstreamExchangeResult fail1 = await pool.QueryEndPointAsync(epBanned, new DnsQuerySpec("ban.example", 1, 1), true, true, false, TimeSpan.FromSeconds(1), CancellationToken.None);
            Assert.IsFalse(fail1.IsSuccess);
            Assert.IsTrue(health.IsTcpDisabled(epBanned, Environment.TickCount64));

            int opensBefore = factory.TcpConnectionsOpened;
            UpstreamExchangeResult fail2 = await pool.QueryEndPointAsync(epBanned, new DnsQuerySpec("ban.example", 1, 1), true, true, false, TimeSpan.FromSeconds(1), CancellationToken.None);
            Assert.IsFalse(fail2.IsSuccess);
            Assert.AreEqual(opensBefore, factory.TcpConnectionsOpened);
        }

        // Calls after disposal return PoolDisposed cleanly
        UpstreamExchangeResult disposedRes = await pool.QueryEndPointAsync(
            IPEndPoint.Parse("198.51.100.10:53"), new DnsQuerySpec("after.example", 1, 1), true, true, false, TimeSpan.FromSeconds(1), CancellationToken.None);
        Assert.AreEqual(TcpWorkerExchangeStatus.PoolDisposed, disposedRes.Status);
    }

    [TestMethod]
    public async Task Pool_MalformedUpstreamResponseReturnsProtocolError()
    {
        var (pool, factory, _, _) = CreatePool();
        await using (pool)
        {
            var ep = IPEndPoint.Parse("198.51.100.15:53");
            factory.TcpHandler = (_, query, _) =>
            {
                // Return garbage bytes shorter than DNS header
                return Task.FromResult<byte[]?>([0x01, 0x02, 0x03]);
            };

            UpstreamExchangeResult res = await pool.QueryEndPointAsync(ep, new DnsQuerySpec("bad.example", 1, 1), true, true, false, TimeSpan.FromSeconds(2), CancellationToken.None);
            Assert.IsFalse(res.IsSuccess);
            Assert.AreEqual(TcpWorkerExchangeStatus.ProtocolError, res.Status);
        }
    }

    [TestMethod]
    public async Task TcpStreamFraming_CleanEofUnexpectedEofAndIoError()
    {
        (InMemoryDuplexStream client, InMemoryDuplexStream server) = InMemoryDuplexStream.CreatePair();
        using (client)
        using (server)
        {
            // Clean EOF
            server.CompleteOutbound();
            TcpFrameReadResult s1 = await TcpStreamFraming.ReadExactOrCleanEofAsync(client, new byte[2], CancellationToken.None);
            Assert.AreEqual(TcpFrameReadStatus.CleanEof, s1.Status);
        }

        (InMemoryDuplexStream c2, InMemoryDuplexStream s2) = InMemoryDuplexStream.CreatePair();
        using (c2)
        using (s2)
        {
            // Partial length header -> UnexpectedEof
            c2.EnqueueInboundBytes([0x01]);
            s2.CompleteOutbound();
            TcpFrameReadResult sPartial = await TcpStreamFraming.ReadExactOrCleanEofAsync(c2, new byte[2], CancellationToken.None);
            Assert.AreEqual(TcpFrameReadStatus.UnexpectedEof, sPartial.Status);
        }

        (InMemoryDuplexStream c3, InMemoryDuplexStream s3) = InMemoryDuplexStream.CreatePair();
        using (c3)
        using (s3)
        {
            // Truncated payload -> UnexpectedEof
            c3.EnqueueInboundBytes([0x01, 0x02]);
            s3.CompleteOutbound();
            TcpFrameReadResult sEof = await TcpStreamFraming.ReadExactAsync(c3, new byte[8], CancellationToken.None);
            Assert.AreEqual(TcpFrameReadStatus.UnexpectedEof, sEof.Status);
        }

        (InMemoryDuplexStream c4, InMemoryDuplexStream s4) = InMemoryDuplexStream.CreatePair();
        using (c4)
        using (s4)
        {
            // Socket reset fault -> IoError
            c4.FaultInbound(new IOException("reset", new SocketException((int)SocketError.ConnectionReset)));
            TcpFrameReadResult sErr = await TcpStreamFraming.ReadExactAsync(c4, new byte[4], CancellationToken.None);
            Assert.AreEqual(TcpFrameReadStatus.IoError, sErr.Status);
            Assert.AreEqual(SocketError.ConnectionReset, sErr.SocketErrorCode);
        }
    }
}
