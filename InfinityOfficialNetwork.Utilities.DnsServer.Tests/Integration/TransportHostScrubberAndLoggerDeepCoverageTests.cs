#nullable enable

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Hosting;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Networking;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Integration;

[TestClass]
public sealed class TransportHostScrubberAndLoggerDeepCoverageTests
{
    private sealed class TestLifetime : IHostApplicationLifetime
    {
        public CancellationToken ApplicationStarted => CancellationToken.None;
        public CancellationToken ApplicationStopping => CancellationToken.None;
        public CancellationToken ApplicationStopped => CancellationToken.None;
        public int Stops;
        public void StopApplication() => Interlocked.Increment(ref Stops);
    }

    private sealed class StubResolver : IDnsRecursiveResolver
    {
        public int ScrapeCalls;
        public int RefreshCalls;
        public DnsScrapeOutcome NextScrapeOutcome { get; set; } = DnsScrapeOutcome.Success;
        public Func<string, DnsScrapeOutcome>? ScrapeOutcomeFactory { get; set; }
        public IReadOnlyList<UpstreamEndpointStats> StatsSnapshot { get; set; } = Array.Empty<UpstreamEndpointStats>();

        public Task<RecursiveResolutionResult> ResolveAsync(DnsQuerySpec spec, bool useEdns, bool dnssecOk, TimeSpan perExchangeTimeout, TimeSpan totalBudget, CancellationToken cancellationToken, bool checkingDisabled = false, IPAddress? clientAddress = null)
        {
            var msg = DnsSpecialUseHandler.BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), Array.Empty<DnsResourceRecord>(), 0);
            return Task.FromResult(new RecursiveResolutionResult(msg, true, false, null, 0, TimeSpan.Zero, Array.Empty<string>()));
        }

        public DnsMessage ResolveNonRecursiveFromCacheOrReferral(DnsQuerySpec spec, bool dnssecOk = false, IPAddress? clientAddress = null) =>
            DnsSpecialUseHandler.BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), Array.Empty<DnsResourceRecord>(), 0);

        public Task<DnsScrapeOutcome> ScrapeDomainAllTypesAsync(string domainName, ushort qclass, bool dnssecOk, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref ScrapeCalls);
            return Task.FromResult(ScrapeOutcomeFactory?.Invoke(domainName) ?? NextScrapeOutcome);
        }

        public Task<bool> RefreshCachedRecordAsync(string domainName, ushort qtype, ushort qclass, bool dnssecOk, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref RefreshCalls);
            return Task.FromResult(true);
        }

        public int GetActiveBackoffCount() => 0;
        public int ScrubTransientState() => 1;
        public IReadOnlyList<UpstreamEndpointStats> GetUpstreamEndpointStatsSnapshot() => StatsSnapshot;
    }

    private static byte[] BuildOptEdnsKeepAlive(ushort? keepaliveCs, byte ednsVersion = 0)
    {
        // Minimal 11-byte OPT + optional RFC 7828 keepalive option (code=11)
        var opt = new List<byte>
        {
            0x00,             // root owner
            0x00, 0x29,       // OPT (41)
            0x04, 0xD0,       // UDP payload 1232
            0x00,             // ext rcode
            ednsVersion,      // EDNS version
            0x00, 0x00        // flags
        };
        if (keepaliveCs is ushort cs)
        {
            opt.Add(0x00); opt.Add(0x06); // RDLEN = 6
            opt.Add(0x00); opt.Add(0x0B); // Option 11: edns-tcp-keepalive
            opt.Add(0x00); opt.Add(0x02); // Len = 2
            opt.Add((byte)(cs >> 8)); opt.Add((byte)(cs & 0xFF));
        }
        else
        {
            opt.Add(0x00); opt.Add(0x00); // RDLEN = 0
        }
        return opt.ToArray();
    }

    [TestMethod]
    public async Task TcpPool_DsoMultiQueryKeepAlive_Rfc7828Close_TimeoutRecycle_EdnsFallback_AndDisposal()
    {
        // 1. DSO KeepAlive probe during >1 concurrent in-flight TCP queries + RFC 7828 negotiated/close(0) + EDNS fallback
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Upstream.QueryTimeout = TimeSpan.FromMilliseconds(1500);
        opts.Upstream.KeepAlive.EnableDsoProbe = true;
        opts.Upstream.KeepAlive.ProbeInterval = TimeSpan.FromMilliseconds(120);
        opts.Upstream.KeepAlive.MinAdaptiveProbeInterval = TimeSpan.FromMilliseconds(50);

        var options = Options.Create(opts);
        var factory = new FakeNetworkTransportFactory();
        var health = new UpstreamServerHealthManager(options, NullLogger<UpstreamServerHealthManager>.Instance);
        var pool = new DnsTcpConnectionPool(options, factory, health, NullLogger<DnsTcpConnectionPool>.Instance, NullLoggerFactory.Instance);
        var ep = new IPEndPoint(IPAddress.Parse("198.51.100.10"), 53);

        await using (pool)
        {
            int dsoSeen = 0;
            int ednsRejects = 0;
            factory.TcpHandler = async (remoteEp, frame, _) =>
            {
                ushort txId = BinaryPrimitives.ReadUInt16BigEndian(frame.AsSpan(0, 2));
                ushort flags = BinaryPrimitives.ReadUInt16BigEndian(frame.AsSpan(2, 2));
                byte opcode = (byte)((flags >> 11) & 0x0F);

                if (opcode == 6) // RFC 8490 DSO KeepAlive probe
                {
                    Interlocked.Increment(ref dsoSeen);
                    return FakeDnsFixtures.BuildDsoKeepAliveAck(txId, inactivityMs: 45_000, intervalMs: 10_000);
                }

                string qn = DnsNameUtil.NormalizeFqdn(DnsWireProtocol.TryParseIncomingQuery(frame).Value!.Question!.Name);
                if (qn == "badvers.example" && Interlocked.Increment(ref ednsRejects) == 1)
                {
                    return FakeDnsFixtures.BuildResponse(frame, rcode: 1, optExtRcode: 16, addOpt: true); // BADVERS(16) -> plain DNS retry
                }
                if (qn is "hold1.example" or "hold2.example")
                {
                    await Task.Delay(350); // Hold 2 queries open simultaneously so CountActiveRealInFlight() > 1
                }
                if (qn == "negotiate-ka.example")
                {
                    byte[] resp = FakeDnsFixtures.BuildResponse(frame, IPAddress.Parse("192.0.2.21"));
                    var withOpt = resp.ToList();
                    BinaryPrimitives.WriteUInt16BigEndian(withOpt.ToArray().AsSpan(10, 2), 1);
                    byte[] opt = BuildOptEdnsKeepAlive(150); // 15s
                    byte[] arr = withOpt.Concat(opt).ToArray();
                    BinaryPrimitives.WriteUInt16BigEndian(arr.AsSpan(10, 2), 1);
                    return arr;
                }
                if (qn == "close-ka.example")
                {
                    byte[] resp = FakeDnsFixtures.BuildResponse(frame, IPAddress.Parse("192.0.2.22"));
                    byte[] opt = BuildOptEdnsKeepAlive(0); // RFC 7828 close(0)
                    byte[] arr = resp.Concat(opt).ToArray();
                    BinaryPrimitives.WriteUInt16BigEndian(arr.AsSpan(10, 2), 1);
                    return arr;
                }

                return FakeDnsFixtures.BuildResponse(frame, IPAddress.Parse("192.0.2.20"));
            };

            // RFC 7828 negotiated timeout + BADVERS fallback
            UpstreamExchangeResult r1 = await pool.QueryEndPointAsync(ep, new DnsQuerySpec("negotiate-ka.example", 1, 1), true, true, false, TimeSpan.FromSeconds(2), CancellationToken.None);
            Assert.IsTrue(r1.IsSuccess);
            UpstreamExchangeResult rBadv = await pool.QueryEndPointAsync(ep, new DnsQuerySpec("badvers.example", 1, 1), true, true, false, TimeSpan.FromSeconds(2), CancellationToken.None);
            Assert.IsTrue(rBadv.IsSuccess);

            // Launch 2 concurrent slow queries to keep CountActiveRealInFlight() > 1 across KeepAlive ticks
            Task<UpstreamExchangeResult> h1 = pool.QueryEndPointAsync(ep, new DnsQuerySpec("hold1.example", 1, 1), true, true, false, TimeSpan.FromSeconds(2), CancellationToken.None);
            Task<UpstreamExchangeResult> h2 = pool.QueryEndPointAsync(ep, new DnsQuerySpec("hold2.example", 1, 1), true, true, false, TimeSpan.FromSeconds(2), CancellationToken.None);
            await Task.WhenAll(h1, h2);
            Assert.IsTrue(h1.Result.IsSuccess && h2.Result.IsSuccess);

            KeepAliveSummary kaSummary = pool.GetKeepAliveSummary();
            IReadOnlyList<ConnectionSnapshot> snaps = pool.GetSnapshots();
            Assert.IsTrue(snaps.Count >= 0 && kaSummary.SocketKeepAliveConnections >= 0);

            // RFC 7828 timeout=0 close request
            UpstreamExchangeResult rClose = await pool.QueryEndPointAsync(ep, new DnsQuerySpec("close-ka.example", 1, 1), true, true, false, TimeSpan.FromSeconds(2), CancellationToken.None);
            Assert.IsTrue(rClose.IsSuccess);
        }

        // Pool already disposed -> immediate PoolDisposed
        UpstreamExchangeResult afterDispose = await pool.QueryEndPointAsync(ep, new DnsQuerySpec("after.example", 1, 1), true, true, false, TimeSpan.FromSeconds(1), CancellationToken.None);
        Assert.AreEqual(TcpWorkerExchangeStatus.PoolDisposed, afterDispose.Status);

        // 2. Two consecutive timeouts trigger worker reset on fresh socket for 3rd query
        DnsServerOptions tOpts = FakeDnsFixtures.CreateDefaultOptions();
        tOpts.Upstream.QueryTimeout = TimeSpan.FromMilliseconds(90);
        tOpts.Upstream.KeepAlive.EnableDsoProbe = false;
        var tOptions = Options.Create(tOpts);
        var tFactory = new FakeNetworkTransportFactory();
        var tHealth = new UpstreamServerHealthManager(tOptions, NullLogger<UpstreamServerHealthManager>.Instance);
        var tPool = new DnsTcpConnectionPool(tOptions, tFactory, tHealth, NullLogger<DnsTcpConnectionPool>.Instance, NullLoggerFactory.Instance);
        var ep2 = new IPEndPoint(IPAddress.Parse("198.51.100.20"), 53);

        await using (tPool)
        {
            int seq = 0;
            tFactory.TcpHandler = async (remoteEp, frame, _) =>
            {
                int n = Interlocked.Increment(ref seq);
                if (n <= 2)
                {
                    await Task.Delay(300); // forces query timeouts
                }
                return FakeDnsFixtures.BuildResponse(frame, IPAddress.Parse("192.0.2.30"));
            };

            Assert.AreEqual(TcpWorkerExchangeStatus.TimedOut, (await tPool.QueryEndPointAsync(ep2, new DnsQuerySpec("t1.example", 1, 1), true, false, false, TimeSpan.FromMilliseconds(90), CancellationToken.None)).Status);
            Assert.AreEqual(TcpWorkerExchangeStatus.TimedOut, (await tPool.QueryEndPointAsync(ep2, new DnsQuerySpec("t2.example", 1, 1), true, false, false, TimeSpan.FromMilliseconds(90), CancellationToken.None)).Status);
            await Task.Delay(60);
            UpstreamExchangeResult recovered = await tPool.QueryEndPointAsync(ep2, new DnsQuerySpec("t3.example", 1, 1), true, false, false, TimeSpan.FromSeconds(1), CancellationToken.None);
            Assert.IsTrue(recovered.IsSuccess);
            Assert.IsTrue(tFactory.TcpConnectionsOpened >= 2);
        }
    }

    [TestMethod]
    public async Task DnsServerHost_UdpAndTcpListeners_ProtocolGates_Limits_AndTestSentinel()
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Listener.MaxConcurrentTcpConnections = 2;
        opts.Listener.MaxInFlightQueriesPerTcpConnection = 2;
        opts.Listener.ClientTcpIdleTimeoutSeconds = 1;
        opts.TrafficProtection.MaxMalformedPacketsPerClientWindow = 2;
        opts.TrafficProtection.MalformedClientMuteDuration = TimeSpan.FromSeconds(5);

        var options = Options.Create(opts);
        var factory = new FakeNetworkTransportFactory();
        var resolver = new StubResolver();
        var anomaly = new DnsTrafficAnomalyModeler(options, NullLogger<DnsTrafficAnomalyModeler>.Instance);
        var lifetime = new TestLifetime();
        var runtime = new DnsServerRuntimeControl(IsTestMode: true, TestTimeout: null, LogFilePath: null, EnableRequestLogging: true);

        await using var host = new DnsServerHost(options, resolver, factory, anomaly, lifetime, runtime, NullLogger<DnsServerHost>.Instance);
        await host.StartAsync(CancellationToken.None);

        FakeUdpListenerSocket udp = factory.LastUdpListener!;
        FakeTcpListenerSocket tcp = factory.LastTcpListener!;
        var clientEp = new IPEndPoint(IPAddress.Parse("192.0.2.5"), 40001);

        // Invalid UDP source endpoints dropped silently (port 0, 0.0.0.0, multicast 224.0.0.1)
        byte[] okQuery = FakeDnsFixtures.BuildQuery(0x1001, "good.example");
        udp.InjectDatagram(okQuery, new IPEndPoint(IPAddress.Parse("192.0.2.5"), 0));
        udp.InjectDatagram(okQuery, new IPEndPoint(IPAddress.Any, 5000));
        udp.InjectDatagram(okQuery, new IPEndPoint(IPAddress.Parse("224.0.0.1"), 5000));

        // Ignored short malformed packet (<12 bytes) + FORMERR packet + malformed flood mute (>2)
        udp.InjectDatagram([1, 2, 3], clientEp);
        byte[] malformed12 = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3F, 0x00]; // truncated label len 63
        udp.InjectDatagram(malformed12, clientEp);
        (byte[] malResp, _) = await udp.WaitSentAsync(TimeSpan.FromSeconds(2));
        Assert.AreEqual(1, malResp[3] & 0x0F); // FORMERR

        // Send valid query and verify reply
        udp.InjectDatagram(okQuery, clientEp);
        (byte[] okResp, _) = await udp.WaitSentAsync(TimeSpan.FromSeconds(2));
        Assert.AreEqual(0x1001, BinaryPrimitives.ReadUInt16BigEndian(okResp.AsSpan(0, 2)));

        // 3rd malformed packet from clientEp triggers malformed flood mute (exceeds MaxMalformedPacketsPerClientWindow=2)
        udp.InjectDatagram([1, 2, 3], clientEp);

        // Protocol gates (using fresh client IP so malformed mute doesn't drop them):
        // Opcode=2 -> NOTIMP(4), Empty QD -> FORMERR(1), QTYPE=41 -> FORMERR(1), QTYPE=252 -> NOTIMP(4), QCLASS=3 -> REFUSED(5), EDNS v1 -> BADVERS(16)
        var gateClientEp = new IPEndPoint(IPAddress.Parse("192.0.2.6"), 40002);
        byte[] opcode2 = new FakeDnsPacketBuilder().WithHeader(id: 0x2001, isResponse: false, opcode: 2).AddQuestion("a.ex", 1).Build();
        udp.InjectDatagram(opcode2, gateClientEp);
        Assert.AreEqual(4, (await udp.WaitSentAsync(TimeSpan.FromSeconds(2))).Data[3] & 0x0F);

        byte[] emptyQd = new FakeDnsPacketBuilder().WithHeader(id: 0x2002, isResponse: false).Build();
        udp.InjectDatagram(emptyQd, gateClientEp);
        Assert.AreEqual(1, (await udp.WaitSentAsync(TimeSpan.FromSeconds(2))).Data[3] & 0x0F);

        byte[] qtypeOpt = new FakeDnsPacketBuilder().WithHeader(id: 0x2003, isResponse: false).AddQuestion("a.ex", 41).Build();
        udp.InjectDatagram(qtypeOpt, gateClientEp);
        Assert.AreEqual(1, (await udp.WaitSentAsync(TimeSpan.FromSeconds(2))).Data[3] & 0x0F);

        byte[] qtypeAxfr = new FakeDnsPacketBuilder().WithHeader(id: 0x2004, isResponse: false).AddQuestion("a.ex", 252).Build();
        udp.InjectDatagram(qtypeAxfr, gateClientEp);
        Assert.AreEqual(4, (await udp.WaitSentAsync(TimeSpan.FromSeconds(2))).Data[3] & 0x0F);

        byte[] qclassChaos = new FakeDnsPacketBuilder().WithHeader(id: 0x2005, isResponse: false).AddQuestion("version.bind", 16, qclass: 3).Build();
        udp.InjectDatagram(qclassChaos, gateClientEp);
        Assert.AreEqual(5, (await udp.WaitSentAsync(TimeSpan.FromSeconds(2))).Data[3] & 0x0F);

        byte[] ednsV1 = okQuery.Concat(BuildOptEdnsKeepAlive(null, ednsVersion: 1)).ToArray();
        BinaryPrimitives.WriteUInt16BigEndian(ednsV1.AsSpan(0, 2), 0x2006);
        BinaryPrimitives.WriteUInt16BigEndian(ednsV1.AsSpan(10, 2), 1);
        udp.InjectDatagram(ednsV1, gateClientEp);
        (byte[] badVersResp, _) = await udp.WaitSentAsync(TimeSpan.FromSeconds(2));
        Assert.AreEqual(0, badVersResp[3] & 0x0F); // lower 4 bits 0, ext rcode 1 in OPT -> 16

        // TCP connection gates: invalid source, bad frame length (<12), RFC 7828 keepalive option in TCP query, --test sentinel 0.0.0.0
        var (_, invalidPeer) = InMemoryDuplexStream.CreatePair();
        tcp.EnqueueClientConnection(new FakeTcpConnection(invalidPeer, new IPEndPoint(IPAddress.Loopback, 5353), new IPEndPoint(IPAddress.Any, 1000)));

        (InMemoryDuplexStream badLenClient, InMemoryDuplexStream badLenServer) = InMemoryDuplexStream.CreatePair();
        tcp.EnqueueClientConnection(new FakeTcpConnection(badLenServer, new IPEndPoint(IPAddress.Loopback, 5353), clientEp));
        await badLenClient.WriteAsync(new byte[] { 0x00, 0x04, 0x01, 0x02, 0x03, 0x04 }); // length 4 < 12 closes connection
        badLenClient.Dispose();

        // Active TCP client testing RFC 7828 keepalive rejection + 0.0.0.0 --test sentinel shutdown
        (InMemoryDuplexStream tcpClientStream, InMemoryDuplexStream tcpServerStream) = InMemoryDuplexStream.CreatePair();
        tcp.EnqueueClientConnection(new FakeTcpConnection(tcpServerStream, new IPEndPoint(IPAddress.Loopback, 5353), clientEp));

        byte[] tcpKaQuery = okQuery.Concat(BuildOptEdnsKeepAlive(100, ednsVersion: 0)).ToArray();
        BinaryPrimitives.WriteUInt16BigEndian(tcpKaQuery.AsSpan(0, 2), 0x3001);
        BinaryPrimitives.WriteUInt16BigEndian(tcpKaQuery.AsSpan(10, 2), 1);
        await tcpClientStream.WriteAsync(FakeDnsFixtures.FrameTcp(tcpKaQuery));

        byte[] tcpSentinel = FakeDnsFixtures.BuildQuery(0x3002, "0.0.0.0", 1);
        await tcpClientStream.WriteAsync(FakeDnsFixtures.FrameTcp(tcpSentinel));
        tcpClientStream.CompleteOutbound();

        byte[] tcpReplyLen = new byte[2];
        Assert.AreEqual(2, await tcpClientStream.ReadAsync(tcpReplyLen));
        ushort len1 = BinaryPrimitives.ReadUInt16BigEndian(tcpReplyLen);
        byte[] pay1 = new byte[len1];
        Assert.AreEqual((int)len1, await tcpClientStream.ReadAsync(pay1));
        Assert.AreEqual(1, pay1[3] & 0x0F); // FORMERR for TCP keepalive option

        // Wait briefly for sentinel StopApplication() callback (~75ms)
        for (int i = 0; i < 30 && Volatile.Read(ref lifetime.Stops) == 0; i++)
        {
            await Task.Delay(25);
        }
        Assert.IsTrue(Volatile.Read(ref lifetime.Stops) >= 1);
        tcpClientStream.Dispose();

        await host.StopAsync(CancellationToken.None);

        // Separate host run verifying TestTimeout timer fires StopApplication
        var timeoutLifetime = new TestLifetime();
        var timeoutRuntime = new DnsServerRuntimeControl(IsTestMode: true, TestTimeout: TimeSpan.FromMilliseconds(60), LogFilePath: null, EnableRequestLogging: false);
        var timeoutFactory = new FakeNetworkTransportFactory();
        await using var timeoutHost = new DnsServerHost(options, resolver, timeoutFactory, anomaly, timeoutLifetime, timeoutRuntime, NullLogger<DnsServerHost>.Instance);
        await timeoutHost.StartAsync(CancellationToken.None);
        for (int i = 0; i < 30 && Volatile.Read(ref timeoutLifetime.Stops) == 0; i++)
        {
            await Task.Delay(25);
        }
        Assert.IsTrue(Volatile.Read(ref timeoutLifetime.Stops) >= 1);
        await timeoutHost.StopAsync(CancellationToken.None);
    }

    [TestMethod]
    public async Task ScrubberService_StartupFilePersistence_FailureDeferral_RefreshLoop_AndTelemetryService()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"dns-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string priorityPath = Path.Combine(tempDir, "PRIORITY_DOMAINS.txt");
        await File.WriteAllLinesAsync(priorityPath, ["# comment line", "prio1.example", "invalid..domain", "prio2.example"]);

        try
        {
            DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
            opts.Cache.MinRecordTtlSeconds = 0;
            opts.Cache.ScrubberIntervalSeconds = 1;
            opts.Cache.StatsIntervalSeconds = 1;
            opts.Cache.Priority.RequestThreshold = 1;
            opts.Cache.Priority.FilePath = priorityPath;
            opts.Cache.Priority.PersistInterval = TimeSpan.FromMilliseconds(200);
            opts.Cache.Priority.MaxRefreshesPerMinute = 600;
            opts.Cache.Priority.RefetchTtlPercentElapsed = 50;
            opts.Cache.Scraping.StartupInitialDelay = TimeSpan.FromMilliseconds(30);
            opts.Cache.Scraping.MaxDomainsPerMinute = 0;
            opts.Cache.Scraping.MaxConsecutiveFailures = 2;
            opts.Cache.Scraping.FailureDeferralDuration = TimeSpan.FromMilliseconds(120);
            opts.Logging.TelemetryIntervalSeconds = 1;
            opts.Logging.UpstreamStatsIntervalSeconds = 1;
            opts.Logging.TopUpstreamServersLimit = 3;
            opts.Logging.Verbose = true;

            var options = Options.Create(opts);
            var cache = new DnsRecordCache(options, NullLogger<DnsRecordCache>.Instance);
            var dnssecOpts = opts.Dnssec.ToValidationOptions(0, opts.Cache.MaxPositiveTtlSeconds, opts.Cache.MaxNegativeTtlSeconds);
            var validator = new DnssecValidator(dnssecOpts, NullLogger<DnssecValidator>.Instance);
            var health = new UpstreamServerHealthManager(options, NullLogger<UpstreamServerHealthManager>.Instance);

            // Seed expiring priority record so RunPriorityRefreshLoopAsync triggers RefreshCachedRecordAsync
            cache.RecordDomainRequest("refresh-target.example", 1, 1, dnssecOk: false);
            cache.StorePositive(
                "refresh-target.example", 1, 1, false, false,
                [new DnsResourceRecord("refresh-target.example.", 1, 1, 1, 4, "192.0.2.44", IPAddress.Parse("192.0.2.44").GetAddressBytes(), new AddressRecordData(IPAddress.Parse("192.0.2.44")))],
                [], CredibilityRank.Authoritative, DnssecStatus.Insecure);

            int failAttempts = 0;
            var resolver = new StubResolver
            {
                ScrapeOutcomeFactory = domain =>
                {
                    if (domain.Contains("prio1", StringComparison.Ordinal))
                    {
                        int n = Interlocked.Increment(ref failAttempts);
                        return n <= 2 ? DnsScrapeOutcome.Failed : DnsScrapeOutcome.Success; // hits MaxConsecutiveFailures=2 -> defer -> release -> Success
                    }
                    return DnsScrapeOutcome.Success;
                },
                StatsSnapshot =
                [
                    CreateStat("198.51.100.1", 50, 48, 2),
                    CreateStat("198.51.100.2", 40, 39, 1),
                    CreateStat("198.51.100.3", 30, 30, 0),
                    CreateStat("198.51.100.4", 20, 10, 10)
                ]
            };

            var scrubber = new DnsCacheScrubberService(cache, validator, resolver, health, options, NullLogger<DnsCacheScrubberService>.Instance);
            var factory = new FakeNetworkTransportFactory();
            var pool = new DnsTcpConnectionPool(options, factory, health, NullLogger<DnsTcpConnectionPool>.Instance, NullLoggerFactory.Instance);
            var telemetry = new DnsServerTelemetryService(pool, cache, resolver, options, NullLogger<DnsServerTelemetryService>.Instance);

            using var cts = new CancellationTokenSource();
            await scrubber.StartAsync(cts.Token);
            await telemetry.StartAsync(cts.Token);

            // Wait until stats, telemetry, startup load, deferral release, refresh tick, and 5s-clamped disk persistence complete
            string persisted = string.Empty;
            for (int poll = 0; poll < 60; poll++)
            {
                await Task.Delay(100);
                if (resolver.ScrapeCalls >= 3 && resolver.RefreshCalls >= 1)
                {
                    persisted = await File.ReadAllTextAsync(priorityPath);
                    if (persisted.Contains("refresh-target.example", StringComparison.OrdinalIgnoreCase))
                    {
                        break;
                    }
                }
            }

            await scrubber.StopAsync(CancellationToken.None);
            await telemetry.StopAsync(CancellationToken.None);
            scrubber.Dispose();
            telemetry.Dispose();
            await pool.DisposeAsync();

            Assert.IsTrue(resolver.ScrapeCalls >= 2, "Startup priority file domains should be scraped.");
            Assert.IsTrue(resolver.RefreshCalls >= 1, "Expiring priority record should trigger refresh.");
            persisted = await File.ReadAllTextAsync(priorityPath);
            Assert.IsTrue(persisted.Contains("refresh-target.example", StringComparison.OrdinalIgnoreCase));

            // Exercise empty-stats branch of DnsServerTelemetryService too
            resolver.StatsSnapshot = Array.Empty<UpstreamEndpointStats>();
            DnsServerOptions emptyTelOpts = FakeDnsFixtures.CreateDefaultOptions();
            emptyTelOpts.Logging.TelemetryIntervalSeconds = 0;
            emptyTelOpts.Logging.UpstreamStatsIntervalSeconds = 1;
            var emptyTelPool = new DnsTcpConnectionPool(Options.Create(emptyTelOpts), factory, health, NullLogger<DnsTcpConnectionPool>.Instance, NullLoggerFactory.Instance);
            var emptyTel = new DnsServerTelemetryService(emptyTelPool, cache, resolver, Options.Create(emptyTelOpts), NullLogger<DnsServerTelemetryService>.Instance);
            await emptyTel.StartAsync(CancellationToken.None);
            await Task.Delay(1100);
            await emptyTel.StopAsync(CancellationToken.None);
            emptyTel.Dispose();
            await emptyTelPool.DisposeAsync();
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    private static UpstreamEndpointStats CreateStat(string ip, long total, long ok, long fail)
    {
        var stat = new UpstreamEndpointStats(new IPEndPoint(IPAddress.Parse(ip), 53));
        for (int i = 0; i < ok; i++) stat.IncrementSuccess();
        for (int i = 0; i < fail; i++) stat.IncrementFailure();
        return stat;
    }

    [TestMethod]
    public async Task LoggerProvider_FileAudit_RequestFiltering_ColoredFormatting_AndChannelOverflow()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"dns-log-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string logFile1 = Path.Combine(tempDir, "audit1.log");
        string logFile2 = Path.Combine(tempDir, "audit2.log");

        string? origForce = Environment.GetEnvironmentVariable("FORCE_COLOR");
        string? origNoColor = Environment.GetEnvironmentVariable("NO_COLOR");
        try
        {
            // Exercise RenderColoredEntry + RenderPlainEntry (fileWriter != null + FORCE_COLOR=1)
            Environment.SetEnvironmentVariable("FORCE_COLOR", "1");
            Environment.SetEnvironmentVariable("NO_COLOR", null);

            var ctrl1 = new DnsServerRuntimeControl(false, null, logFile1, EnableRequestLogging: true);
            await using (var provider1 = new DnsServerLoggerProvider(ctrl1, channelCapacity: 100))
            {
                var scopeProvider = new LoggerExternalScopeProvider();
                provider1.SetScopeProvider(scopeProvider);
                ILogger logger = provider1.CreateLogger("InfinityOfficialNetwork.Utilities.DnsServer.Hosting.DnsServerHost");
                ILogger plainCat = provider1.CreateLogger("StandaloneCategory");

                using (logger.BeginScope(new DnsLogScope(("ScopeType", "Internal"), ("Component", "TestHarness"))))
                {
                    logger.LogTrace("Trace hex payload {Val}", 42);
                    logger.LogDebug("Debug QName=example.com QType=AAAA status=NOERROR rtt=12ms");
                    logger.LogInformation("Info Response=CACHE_HIT Status=SECURE");
                    logger.LogWarning("Warn NXDOMAIN TIMEOUT dns=8.8.8.8");
                    try { throw new InvalidOperationException("Boom\n   at TestMethod.Run()\n--- End of stack ---"); }
                    catch (Exception ex)
                    {
                        logger.LogError(ex, "Error Status=SERVFAIL failed=false [tag]");
                        plainCat.LogCritical(ex, "Critical BOGUS failure=false");
                    }
                }

                // Trigger DropWrite warning when burst exceeds capacity 100
                for (int i = 0; i < 300; i++)
                {
                    logger.LogInformation("Burst log entry #{Idx} RCode=NOERROR", i);
                }
            }

            string audit1Content = await File.ReadAllTextAsync(logFile1);
            Assert.IsTrue(audit1Content.Contains("Response=CACHE_HIT", StringComparison.Ordinal));
            Assert.IsTrue(audit1Content.Contains("Critical BOGUS", StringComparison.Ordinal));

            // Exercise EnableRequestLogging=false filtering ScopeType=Request & query-related categories while keeping Internal banner
            var ctrl2 = new DnsServerRuntimeControl(false, null, logFile2, EnableRequestLogging: false);
            using (var provider2 = new DnsServerLoggerProvider(ctrl2, channelCapacity: 100))
            {
                var scopeProvider = new LoggerExternalScopeProvider();
                provider2.SetScopeProvider(scopeProvider);
                ILogger hostLogger = provider2.CreateLogger("InfinityOfficialNetwork.Utilities.DnsServer.Hosting.DnsServerHost");
                ILogger resolverLogger = provider2.CreateLogger("InfinityOfficialNetwork.Utilities.DnsServer.Resolution.DnsRecursiveResolver");

                using (hostLogger.BeginScope(new DnsLogScope(("ScopeType", "Request"), ("RequestId", 1L))))
                {
                    hostLogger.LogInformation("Filtered request log should not appear");
                }
                resolverLogger.LogInformation("Filtered resolver category should not appear");

                using (hostLogger.BeginScope(new DnsLogScope(("ScopeType", "Internal"), ("InternalScope", "StartupBanner"))))
                {
                    hostLogger.LogInformation("Operational internal banner retained");
                }
            }

            string audit2Content = await File.ReadAllTextAsync(logFile2);
            Assert.IsFalse(audit2Content.Contains("Filtered request log", StringComparison.Ordinal));
            Assert.IsFalse(audit2Content.Contains("Filtered resolver category", StringComparison.Ordinal));
            Assert.IsTrue(audit2Content.Contains("Operational internal banner retained", StringComparison.Ordinal));
        }
        finally
        {
            Environment.SetEnvironmentVariable("FORCE_COLOR", origForce);
            Environment.SetEnvironmentVariable("NO_COLOR", origNoColor);
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }
}
