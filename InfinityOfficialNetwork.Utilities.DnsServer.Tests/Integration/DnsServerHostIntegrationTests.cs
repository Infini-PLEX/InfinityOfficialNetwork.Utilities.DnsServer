#nullable enable

using System.Buffers.Binary;
using System.Net;
using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Hosting;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Integration;

[TestClass]
public sealed class DnsServerHostIntegrationTests
{
    private sealed class StubLifetime : IHostApplicationLifetime
    {
        private readonly CancellationTokenSource _stopping = new();
        public CancellationToken ApplicationStarted => CancellationToken.None;
        public CancellationToken ApplicationStopping => _stopping.Token;
        public CancellationToken ApplicationStopped => CancellationToken.None;
        public void StopApplication() => _stopping.Cancel();
    }

    [TestMethod]
    public async Task DnsServerHost_ServesUdpAndTcpPipelinedQueriesViaMockedListeners()
    {
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        var factory = new FakeNetworkTransportFactory
        {
            UdpHandler = (_, query, _) => Task.FromResult<byte[]?>(
                FakeDnsFixtures.BuildResponse(query, IPAddress.Parse("93.184.216.34"), ttl: 300))
        };

        var routing = new DnsRoutingMatcher(Options.Create(options));
        var cache = new DnsRecordCache(Options.Create(options), NullLogger<DnsRecordCache>.Instance);
        var dnssec = new DnssecValidator(options.Dnssec.ToValidationOptions(300), NullLogger<DnssecValidator>.Instance);
        var health = new UpstreamServerHealthManager(Options.Create(options), NullLogger<UpstreamServerHealthManager>.Instance);
        var anomaly = new DnsTrafficAnomalyModeler(Options.Create(options), NullLogger<DnsTrafficAnomalyModeler>.Instance);
        await using var pool = new DnsTcpConnectionPool(Options.Create(options), factory, health, NullLogger<DnsTcpConnectionPool>.Instance, NullLoggerFactory.Instance);
        var executor = new UpstreamTransportExecutor(pool, factory, health, Options.Create(options), NullLogger<UpstreamTransportExecutor>.Instance);
        var resolver = new DnsRecursiveResolver(executor, health, cache, dnssec, routing, anomaly, Options.Create(options), NullLogger<DnsRecursiveResolver>.Instance);
        var control = new DnsServerRuntimeControl(IsTestMode: false, TestTimeout: null, LogFilePath: null, EnableRequestLogging: false);

        await using var host = new DnsServerHost(
            Options.Create(options),
            resolver,
            factory,
            anomaly,
            new StubLifetime(),
            control,
            NullLogger<DnsServerHost>.Instance);

        await host.StartAsync(CancellationToken.None);

        try
        {
            // 1. UDP client query over fake listener.
            byte[] udpQuery = FakeDnsFixtures.BuildQuery(0x1111, "udp.example.com.", 1);
            var clientEp = new IPEndPoint(IPAddress.Loopback, 40001);
            factory.LastUdpListener!.InjectDatagram(udpQuery, clientEp);

            (byte[] udpReply, EndPoint replyTo) = await factory.LastUdpListener.WaitSentAsync(TimeSpan.FromSeconds(3));
            Assert.AreEqual(clientEp, replyTo);
            WireParseResult<DnsMessage> parsedUdp = DnsWireProtocol.TryParseDnsResponse(udpReply, 0x1111, new DnsQuerySpec("udp.example.com.", 1, 1));
            Assert.IsTrue(parsedUdp.IsSuccess, parsedUdp.ErrorMessage);
            Assert.AreEqual("93.184.216.34", ((AddressRecordData)parsedUdp.Value!.Answers[0].ParsedData!).Address.ToString());

            // 2. TCP pipelined client queries over in-memory duplex stream.
            (InMemoryDuplexStream clientStream, InMemoryDuplexStream serverStream) = InMemoryDuplexStream.CreatePair();
            using (clientStream)
            {
                var fakeConn = new FakeTcpConnection(serverStream, new IPEndPoint(IPAddress.Loopback, 5353), new IPEndPoint(IPAddress.Loopback, 40002));
                factory.LastTcpListener!.EnqueueClientConnection(fakeConn);

                byte[] q1 = FakeDnsFixtures.FrameTcp(FakeDnsFixtures.BuildQuery(0x2222, "tcp1.example.com.", 1));
                byte[] q2 = FakeDnsFixtures.FrameTcp(FakeDnsFixtures.BuildQuery(0x3333, "tcp2.example.com.", 1));
                await clientStream.WriteAsync(q1);
                await clientStream.WriteAsync(q2);

                var seenIds = new HashSet<ushort>();
                for (int i = 0; i < 2; i++)
                {
                    byte[] lenBuf = new byte[2];
                    Assert.AreEqual(TcpFrameReadStatus.Success, (await TcpStreamFraming.ReadExactAsync(clientStream, lenBuf, new CancellationTokenSource(3000).Token)).Status);
                    ushort frameLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
                    byte[] body = new byte[frameLen];
                    Assert.AreEqual(TcpFrameReadStatus.Success, (await TcpStreamFraming.ReadExactAsync(clientStream, body, new CancellationTokenSource(3000).Token)).Status);
                    seenIds.Add(BinaryPrimitives.ReadUInt16BigEndian(body.AsSpan(0, 2)));
                }

                CollectionAssert.AreEquivalent(new ushort[] { 0x2222, 0x3333 }, seenIds.ToArray());
                clientStream.CompleteOutbound();
            }
        }
        finally
        {
            await host.StopAsync(CancellationToken.None);
        }
    }
}
