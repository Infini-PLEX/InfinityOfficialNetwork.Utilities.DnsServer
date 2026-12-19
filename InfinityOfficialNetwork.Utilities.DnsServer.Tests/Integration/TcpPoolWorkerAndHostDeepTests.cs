#nullable enable

using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Hosting;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Networking;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Integration;

[TestClass]
public sealed class TcpPoolWorkerAndHostDeepTests
{
    private sealed class TraceLogger<T> : ILogger<T>
    {
        public IDisposable BeginScope<TState>(TState state) where TState : notnull => NullScope.Instance;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            _ = formatter(state, exception);
        }

        private sealed class NullScope : IDisposable
        {
            public static readonly NullScope Instance = new();
            public void Dispose() { }
        }
    }

    private sealed class SlowOrSaturatingResolver : IDnsRecursiveResolver
    {
        public int DelayMs { get; set; }
        public bool ReturnOversizedTcp { get; set; }

        public Task<RecursiveResolutionResult> ResolveAsync(
            DnsQuerySpec spec,
            bool useEdns,
            bool dnssecOk,
            TimeSpan perExchangeTimeout,
            TimeSpan totalBudget,
            CancellationToken cancellationToken,
            bool checkingDisabled = false,
            IPAddress? clientAddress = null)
            => ResolveCoreAsync(spec, cancellationToken);

        private async Task<RecursiveResolutionResult> ResolveCoreAsync(DnsQuerySpec spec, CancellationToken cancellationToken)
        {
            if (DelayMs > 0)
            {
                await Task.Delay(DelayMs, cancellationToken);
            }

            return new RecursiveResolutionResult(
                FakeDnssecZone.BuildMessage(spec.DomainName, spec.QType, 0, [FakeDnssecZone.BuildARecord(spec.DomainName, "192.0.2.1")], []),
                false, false, null, 0, TimeSpan.Zero, Array.Empty<string>());
        }

        public DnsMessage ResolveNonRecursiveFromCacheOrReferral(DnsQuerySpec spec, bool dnssecOk = false, IPAddress? clientAddress = null)
            => FakeDnssecZone.BuildMessage(spec.DomainName, spec.QType, 0, [], []);

        public Task<bool> RefreshCachedRecordAsync(string domainName, ushort qtype, ushort qclass, bool dnssecOk, CancellationToken cancellationToken)
            => Task.FromResult(true);

        public Task<DnsScrapeOutcome> ScrapeDomainAllTypesAsync(string domainName, ushort qclass, bool dnssecOk, CancellationToken cancellationToken)
            => Task.FromResult(DnsScrapeOutcome.Success);

        public int GetActiveBackoffCount() => 0;

        public IReadOnlyList<UpstreamEndpointStats> GetUpstreamEndpointStatsSnapshot() => Array.Empty<UpstreamEndpointStats>();

        public int ScrubTransientState() => 0;
    }

    private sealed class TestLifetime : Microsoft.Extensions.Hosting.IHostApplicationLifetime
    {
        private readonly CancellationTokenSource _stopping = new();
        public CancellationToken ApplicationStarted => CancellationToken.None;
        public CancellationToken ApplicationStopping => _stopping.Token;
        public CancellationToken ApplicationStopped => CancellationToken.None;
        public void StopApplication() => _stopping.Cancel();
    }

    [TestMethod]
    public async Task TcpPool_And_Worker_Reconnect_EdnsFallback_KeepAlive7828_Dso8490_AndErrors()
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Upstream.QueryTimeout = TimeSpan.FromMilliseconds(450);
        opts.Upstream.Retry.MaxRetries = 1;
        opts.Upstream.KeepAlive.EnableDsoProbe = true;
        opts.Upstream.KeepAlive.ProbeInterval = TimeSpan.FromSeconds(1);
        opts.Upstream.KeepAlive.MinAdaptiveProbeInterval = TimeSpan.FromMilliseconds(200);
        opts.Upstream.KeepAlive.MinAdaptiveIdleTimeout = TimeSpan.FromSeconds(1);
        opts.Upstream.KeepAlive.IdleTimeout = TimeSpan.FromSeconds(10);

        var options = Options.Create(opts);
        var factory = new FakeNetworkTransportFactory();
        var health = new UpstreamServerHealthManager(options, new TraceLogger<UpstreamServerHealthManager>());
        await using var pool = new DnsTcpConnectionPool(
            options,
            factory,
            health,
            new TraceLogger<DnsTcpConnectionPool>(),
            NullLoggerFactory.Instance);

        var ep = new IPEndPoint(IPAddress.Parse("198.51.100.20"), 53);

        // 1. Clean EOF on attempt 0 -> retry reconnect on attempt 1 + RFC 7828 keepalive timeout (50 cs = 5s) + trace logging
        int calls = 0;
        factory.TcpHandler = (target, q, ct) =>
        {
            int n = Interlocked.Increment(ref calls);
            if (n == 1)
            {
                return Task.FromResult<byte[]?>(null); // clean EOF mid-reuse triggers attempt 1 retry
            }

            // Build reply with RFC 7828 keepalive option (code 11, len 2, cs=50)
            ushort id = BinaryPrimitives.ReadUInt16BigEndian(q.AsSpan(0, 2));
            string qn = DnsWireProtocol.TryParseIncomingQuery(q).Value!.Question!.Name;
            byte[] kaOpt = FakeDnsPacketBuilder.EdnsOption(11, [0x00, 0x32]); // 50 * 100ms = 5s
            return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                .WithHeader(id: id, isResponse: true, aa: true, rd: true, ra: true)
                .AddQuestion(qn, 1)
                .AddAnswer(qn, 1, 1, 300, IPAddress.Parse("192.0.2.20").GetAddressBytes())
                .AddOpt(optionsRdata: kaOpt)
                .Build());
        };

        UpstreamExchangeResult res1 = await pool.QueryEndPointAsync(
            ep, new DnsQuerySpec("ka7828.example", 1, 1), true, true, false, TimeSpan.FromSeconds(2), CancellationToken.None);
        Assert.IsTrue(res1.IsSuccess);
        Assert.AreEqual(2, calls);

        // 2. EDNS BADVERS (16) -> automatic fallback to plain DNS without EDNS + RFC 7828 immediate close (cs=0)
        int ednsCalls = 0;
        factory.TcpHandler = (target, q, ct) =>
        {
            int n = Interlocked.Increment(ref ednsCalls);
            IncomingDnsQuery parsedQ = DnsWireProtocol.TryParseIncomingQuery(q).Value!;
            if (n == 1 && parsedQ.Edns is not null)
            {
                byte[] badVers = new FakeDnsPacketBuilder()
                    .WithHeader(id: parsedQ.Id, isResponse: true, rcode: 0, rd: true, ra: true)
                    .AddQuestion(parsedQ.Question!.Name, 1)
                    .AddOpt(extRcodeUpper: 1) // effective RCODE 16 (BADVERS)
                    .Build();
                return Task.FromResult<byte[]?>(badVers);
            }

            byte[] closeZeroOpt = FakeDnsPacketBuilder.EdnsOption(11, [0x00, 0x00]); // cs=0 close requested
            return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                .WithHeader(id: parsedQ.Id, isResponse: true, aa: true, rd: true, ra: true)
                .AddQuestion(parsedQ.Question!.Name, 1)
                .AddAnswer(parsedQ.Question.Name, 1, 1, 300, IPAddress.Parse("192.0.2.21").GetAddressBytes())
                .AddOpt(optionsRdata: closeZeroOpt)
                .Build());
        };

        UpstreamExchangeResult ednsFallback = await pool.QueryEndPointAsync(
            ep, new DnsQuerySpec("badvers-tcp.example", 1, 1), true, true, false, TimeSpan.FromSeconds(2), CancellationToken.None);
        Assert.IsTrue(ednsFallback.IsSuccess);
        Assert.AreEqual(2, ednsCalls);

        // 3. Faulted connect states (ConnectTimedOut, ConnectRefused, OperationAborted)
        var deadEp1 = new IPEndPoint(IPAddress.Parse("198.51.100.21"), 53);
        var deadEp2 = new IPEndPoint(IPAddress.Parse("198.51.100.22"), 53);
        factory.TcpConnectFaultInjector = target =>
            target.Equals(deadEp1) ? SocketError.TimedOut : SocketError.ConnectionRefused;

        UpstreamExchangeResult toRes = await pool.QueryEndPointAsync(
            deadEp1, new DnsQuerySpec("t.ex", 1, 1), true, true, false, TimeSpan.FromMilliseconds(200), CancellationToken.None);
        Assert.AreEqual(TcpWorkerExchangeStatus.ConnectTimedOut, toRes.Status);

        UpstreamExchangeResult refRes = await pool.QueryEndPointAsync(
            deadEp2, new DnsQuerySpec("r.ex", 1, 1), true, true, false, TimeSpan.FromMilliseconds(200), CancellationToken.None);
        Assert.AreEqual(TcpWorkerExchangeStatus.ConnectRefused, refRes.Status);

        // Pre-canceled token -> Canceled immediately
        using var cancelCts = new CancellationTokenSource();
        cancelCts.Cancel();
        UpstreamExchangeResult canceledRes = await pool.QueryEndPointAsync(
            ep, new DnsQuerySpec("c.ex", 1, 1), true, true, false, TimeSpan.FromSeconds(1), cancelCts.Token);
        Assert.AreEqual(TcpWorkerExchangeStatus.Canceled, canceledRes.Status);

        // 4. Multi-query in-flight triggering RFC 8490 DSO probe (> 1 concurrent real queries, interval 1s)
        var dsoEp = new IPEndPoint(IPAddress.Parse("198.51.100.23"), 53);
        factory.TcpConnectFaultInjector = null;
        factory.MultiplexTcpFrames = true;
        int dsoProbesObserved = 0;
        var releaseQueriesTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        factory.TcpHandler = async (target, q, ct) =>
        {
            ushort id = BinaryPrimitives.ReadUInt16BigEndian(q.AsSpan(0, 2));
            ushort flags = BinaryPrimitives.ReadUInt16BigEndian(q.AsSpan(2, 2));
            byte opcode = (byte)((flags >> 11) & 0x0F);

            if (opcode == 6) // RFC 8490 DSO probe
            {
                Interlocked.Increment(ref dsoProbesObserved);
                byte[] dsoReply = FakeDnsFixtures.BuildDsoKeepAliveAck(id, inactivityMs: 10_000, intervalMs: 5_000);
                releaseQueriesTcs.TrySetResult();
                return dsoReply;
            }

            await releaseQueriesTcs.Task.WaitAsync(TimeSpan.FromSeconds(3), ct);
            return FakeDnsFixtures.BuildResponse(q, IPAddress.Parse("192.0.2.23"));
        };

        Task<UpstreamExchangeResult> q1 = pool.QueryEndPointAsync(
            dsoEp, new DnsQuerySpec("dso1.example", 1, 1), true, true, false, TimeSpan.FromSeconds(4), CancellationToken.None, priority: UpstreamRequestPriority.LiveClient);
        Task<UpstreamExchangeResult> q2 = pool.QueryEndPointAsync(
            dsoEp, new DnsQuerySpec("dso2.example", 1, 1), true, true, false, TimeSpan.FromSeconds(4), CancellationToken.None, priority: UpstreamRequestPriority.BackgroundScrape);

        await Task.WhenAll(q1, q2);
        factory.MultiplexTcpFrames = false;
        Assert.IsTrue(q1.Result.IsSuccess);
        Assert.IsTrue(q2.Result.IsSuccess);
        Assert.IsTrue(dsoProbesObserved >= 1, "Expected RFC 8490 DSO probe when >1 real queries stayed active past 1s interval.");

        // 5. Malformed response packet & consecutive in-flight timeout suspect socket reset
        var malEp = new IPEndPoint(IPAddress.Parse("198.51.100.24"), 53);
        factory.TcpHandler = (_, _, _) => Task.FromResult<byte[]?>(new byte[] { 1, 2, 3, 4 }); // length < 12 triggers ProtocolError
        UpstreamExchangeResult malTcpRes = await pool.QueryEndPointAsync(
            malEp, new DnsQuerySpec("mal.ex", 1, 1), true, false, false, TimeSpan.FromMilliseconds(300), CancellationToken.None);
        Assert.AreEqual(TcpWorkerExchangeStatus.ProtocolError, malTcpRes.Status);
    }

    [TestMethod]
    public async Task UpstreamExecutor_RetryRotation_EdnsFallback_UdpErrors_And_SequentialReorder()
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Upstream.QueryTimeout = TimeSpan.FromMilliseconds(220);
        opts.Upstream.Retry.MaxRetries = 2;
        opts.Upstream.Retry.BaseDelay = TimeSpan.FromMilliseconds(5);
        opts.Upstream.Retry.MaxDelay = TimeSpan.FromMilliseconds(15);
        opts.Upstream.Throttle.StatisticalRateModelingEnabled = true;
        opts.Upstream.EnableUdp = true;
        opts.Dnssec.Enabled = false;

        var options = Options.Create(opts);
        var factory = new FakeNetworkTransportFactory();
        var health = new UpstreamServerHealthManager(options, NullLogger<UpstreamServerHealthManager>.Instance);
        await using var pool = new DnsTcpConnectionPool(options, factory, health, NullLogger<DnsTcpConnectionPool>.Instance, NullLoggerFactory.Instance);
        var executor = new UpstreamTransportExecutor(pool, factory, health, options, NullLogger<UpstreamTransportExecutor>.Instance);

        var ep1 = new IPEndPoint(IPAddress.Parse("198.51.100.31"), 53);
        var ep2 = new IPEndPoint(IPAddress.Parse("198.51.100.32"), 53);

        // 1. Live client race: Round 0 returns EDNS FORMERR/BADVERS, Round 1 drops EDNS and succeeds
        int udpRound = 0;
        factory.UdpHandler = (ep, q, _) =>
        {
            Interlocked.Increment(ref udpRound);
            IncomingDnsQuery parsedQ = DnsWireProtocol.TryParseIncomingQuery(q).Value!;
            if (parsedQ.Edns is not null)
            {
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, rcode: 1)); // FORMERR when EDNS set
            }
            return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, IPAddress.Parse("192.0.2.31")));
        };

        var ednsDropRes = await executor.ExecuteRaceWithRetriesAsync(
            [ep1, ep2], ".", new DnsQuerySpec("edns-drop.example", 1, 1), true, true, false, false,
            TimeSpan.FromMilliseconds(200), isScrapeRequest: false,
            (qr, _, _) => (qr.Message.EffectiveResponseCode == 0, "bad"),
            CancellationToken.None);
        Assert.IsNotNull(ednsDropRes.Accepted);

        // 2. UDP socket fault + too-short response + mismatched TxId response + TCP retry escalation
        factory.UdpSendFaultInjector = ep => ep.Equals(ep1) ? SocketError.NetworkUnreachable : null;
        factory.UdpHandler = (ep, q, _) =>
        {
            byte[] wrongTx = FakeDnsFixtures.BuildResponse(q, IPAddress.Parse("192.0.2.99"));
            wrongTx[0] ^= 0xFF;
            return Task.FromResult<byte[]?>(wrongTx); // Mismatched TxId causes UDP timeout; retry escalates to TCP
        };
        factory.TcpHandler = (_, q, _) => Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, IPAddress.Parse("192.0.2.32")));

        var tcpEsc = await executor.ExecuteRaceWithRetriesAsync(
            [ep1, ep2], ".", new DnsQuerySpec("tcp-esc.example", 1, 1), true, false, false, false,
            TimeSpan.FromMilliseconds(150), isScrapeRequest: false,
            (qr, _, _) => (qr.Message.EffectiveResponseCode == 0, null),
            CancellationToken.None);
        Assert.IsNotNull(tcpEsc.Accepted);

        // 3. Background sequential reordering when ep3 has degraded statistical goodput and ep4 is healthy
        factory.UdpSendFaultInjector = null;
        var ep3 = new IPEndPoint(IPAddress.Parse("198.51.100.33"), 53);
        var ep4 = new IPEndPoint(IPAddress.Parse("198.51.100.34"), 53);
        for (int i = 0; i < 12; i++)
        {
            health.RecordEndpointFailure(ep3, "bg-overload", UpstreamRequestPriority.BackgroundRefresh);
        }
        factory.UdpHandler = (ep, q, _) => Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, IPAddress.Parse("192.0.2.33")));

        using (UpstreamRequestContext.BeginScope(UpstreamRequestPriority.BackgroundRefresh))
        {
            var seqRes = await executor.ExecuteRaceWithRetriesAsync(
                [ep3, ep4], ".", new DnsQuerySpec("seq-reorder.example", 1, 1), true, false, false, false,
                TimeSpan.FromMilliseconds(200), isScrapeRequest: true,
                (qr, _, _) => (qr.Message.EffectiveResponseCode == 0, null),
                CancellationToken.None);
            Assert.IsNotNull(seqRes.Accepted);
            Assert.AreEqual(ep4, seqRes.Responder);
        }

        // 4. All-terminal-refusal stops retries early without waiting maxRetries
        factory.UdpHandler = (_, q, _) => Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, rcode: 5)); // REFUSED
        var refused = await executor.ExecuteRaceWithRetriesAsync(
            [ep1, ep2], ".", new DnsQuerySpec("refused.example", 1, 1), true, false, false, false,
            TimeSpan.FromMilliseconds(150), isScrapeRequest: false,
            (qr, _, _) => (qr.Message.EffectiveResponseCode == 0, "REFUSED"),
            CancellationToken.None);
        Assert.IsNull(refused.Accepted);
    }

    [TestMethod]
    public async Task DnsServerHost_ConcurrencySaturation_TcpPipelineAndIdleTimeout_And_LoggerBackpressure()
    {
        // Exercise DnsServerLoggerProvider bounded channel overflow + file logging + ExceptionString formatting
        string tempLog = Path.Combine(Path.GetTempPath(), $"dnslog-deep-{Guid.NewGuid():N}.log");
        try
        {
            var logCtrl = new DnsServerRuntimeControl(IsTestMode: false, TestTimeout: null, LogFilePath: tempLog, EnableRequestLogging: true);
            await using (var provider = new DnsServerLoggerProvider(logCtrl, channelCapacity: 100))
            {
                ILogger log = provider.CreateLogger("DeepLogTest");
                for (int i = 0; i < 600; i++)
                {
                    if (i % 50 == 0)
                    {
                        log.LogError(new InvalidOperationException($"err-{i}"), "Burst error {Index}", i);
                    }
                    else
                    {
                        log.LogInformation("Burst info {Index}", i);
                    }
                }
                await Task.Delay(100);
            }
            Assert.IsTrue(File.Exists(tempLog));

            // Exercise DnsServerHost UDP + TCP saturation gates & TCP per-connection pipeline limit & idle timeout
            DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
            opts.Listener.MaxConcurrentClientHandlers = 1;
            opts.Listener.MaxConcurrentTcpConnections = 1;
            opts.Listener.MaxInFlightQueriesPerTcpConnection = 1;
            opts.Listener.ClientTcpIdleTimeoutSeconds = 1;
            opts.TrafficProtection.Enabled = false;

            var resolver = new SlowOrSaturatingResolver { DelayMs = 1250 };
            var factory = new FakeNetworkTransportFactory();
            var options = Options.Create(opts);
            var anomaly = new DnsTrafficAnomalyModeler(options, NullLogger<DnsTrafficAnomalyModeler>.Instance);
            var lifetime = new TestLifetime();
            var runtime = new DnsServerRuntimeControl(IsTestMode: false, TestTimeout: null, LogFilePath: null, EnableRequestLogging: true);

            await using var host = new DnsServerHost(options, resolver, factory, anomaly, lifetime, runtime, new TraceLogger<DnsServerHost>());
            await host.StartAsync(CancellationToken.None);

            FakeUdpListenerSocket udp = factory.LastUdpListener!;
            FakeTcpListenerSocket tcp = factory.LastTcpListener!;
            var clientEp = new IPEndPoint(IPAddress.Parse("192.0.2.40"), 53000);

            // Hold the single global concurrency slot with query 1, then send query 2 which times out waiting for global gate -> SERVFAIL(2)
            udp.InjectDatagram(FakeDnsFixtures.BuildQuery(0x7001, "hold1.example"), clientEp);
            await Task.Delay(60);
            udp.InjectDatagram(FakeDnsFixtures.BuildQuery(0x7002, "sat.example"), clientEp);

            (byte[] r1, _) = await udp.WaitSentAsync(TimeSpan.FromSeconds(4));
            (byte[] r2, _) = await udp.WaitSentAsync(TimeSpan.FromSeconds(4));
            byte[] satReply = BinaryPrimitives.ReadUInt16BigEndian(r1.AsSpan(0, 2)) == 0x7002 ? r1 : r2;
            Assert.AreEqual(2, satReply[3] & 0x0F);

            // TCP connection limit + TCP per-connection pipeline limit (pipeline=1) + idle timeout (1s)
            resolver.DelayMs = 2300;
            (InMemoryDuplexStream c1Stream, InMemoryDuplexStream s1Stream) = InMemoryDuplexStream.CreatePair();
            tcp.EnqueueClientConnection(new FakeTcpConnection(s1Stream, new IPEndPoint(IPAddress.Loopback, 53), clientEp));

            // Second connection while MaxConcurrentTcpConnections=1 is full should be closed cleanly
            (InMemoryDuplexStream c2Stream, InMemoryDuplexStream s2Stream) = InMemoryDuplexStream.CreatePair();
            tcp.EnqueueClientConnection(new FakeTcpConnection(s2Stream, new IPEndPoint(IPAddress.Loopback, 53), clientEp));
            await Task.Delay(50);
            c2Stream.Dispose();

            // Pipeline 2 frames back-to-back on connection 1 (limit=1 -> 2nd frame hits perConnPipelineLimit timeout -> SERVFAIL)
            await c1Stream.WriteAsync(FakeDnsFixtures.FrameTcp(FakeDnsFixtures.BuildQuery(0x8001, "pipe1.example")));
            await c1Stream.WriteAsync(FakeDnsFixtures.FrameTcp(FakeDnsFixtures.BuildQuery(0x8002, "pipe2.example")));

            byte[] fLen = new byte[2];
            int n = await c1Stream.ReadAsync(fLen);
            Assert.AreEqual(2, n);
            ushort fl = BinaryPrimitives.ReadUInt16BigEndian(fLen);
            byte[] fPayload = new byte[fl];
            int readBody = 0;
            while (readBody < fl)
            {
                int r = await c1Stream.ReadAsync(fPayload.AsMemory(readBody));
                if (r == 0) break;
                readBody += r;
            }
            Assert.AreEqual(fl, readBody);

            // Let idle timer (1s) fire on c1Stream to cover Log_ClosingIdleTcpClient
            await Task.Delay(1200);
            c1Stream.Dispose();
        }
        finally
        {
            if (File.Exists(tempLog)) File.Delete(tempLog);
        }
    }
}
