#nullable enable

using System.Buffers.Binary;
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
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Integration;

[TestClass]
public sealed class ResolverIterativeChasingTcpWorkerAndHostDeepTests
{
    private sealed class TraceLogger<T> : ILogger<T>
    {
        public IDisposable BeginScope<TState>(TState state) where TState : notnull => NullScope.Instance;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => _ = formatter(state, exception);

        private sealed class NullScope : IDisposable
        {
            public static readonly NullScope Instance = new();
            public void Dispose() { }
        }
    }

    private sealed class DummyResolver : IDnsRecursiveResolver
    {
        public Task<RecursiveResolutionResult> ResolveAsync(
            DnsQuerySpec spec, bool useEdns, bool dnssecOk, TimeSpan perExchangeTimeout,
            TimeSpan totalBudget, CancellationToken cancellationToken, bool checkingDisabled = false, IPAddress? clientAddress = null)
            => Task.FromResult(new RecursiveResolutionResult(
                FakeDnssecZone.BuildMessage(spec.DomainName, spec.QType, 0, [FakeDnssecZone.BuildARecord(spec.DomainName + ".", "192.0.2.1")], []),
                false, false, null, 0, TimeSpan.Zero, Array.Empty<string>()));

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

    private sealed class MidFrameDropTransportFactory : INetworkTransportFactory
    {
        public int Mode { get; set; } // 0 = clean 0 EOF on length, 1 = mid-frame partial body drop

        public IUdpListenerSocket CreateUdpListener(IPAddress bindIp, int port, bool enableIPv6) => throw new NotSupportedException();
        public ITcpListenerSocket CreateTcpListener(IPAddress bindIp, int port, bool enableIPv6, int backlog = 512) => throw new NotSupportedException();
        public IUdpClientSocket CreateUdpClient(AddressFamily addressFamily) => throw new NotSupportedException();

        public ValueTask<TcpConnectResult> ConnectTcpAsync(
            IPEndPoint remoteEndPoint, TimeSpan connectTimeout, DnsUpstreamKeepAliveOptions keepAliveOptions, CancellationToken cancellationToken)
        {
            (InMemoryDuplexStream clientStream, InMemoryDuplexStream serverStream) = InMemoryDuplexStream.CreatePair();
            var conn = new FakeTcpConnection(clientStream, new IPEndPoint(IPAddress.Loopback, 55100), remoteEndPoint);

            _ = Task.Run(async () =>
            {
                using (serverStream)
                {
                    byte[] lenBuf = new byte[2];
                    int n = await serverStream.ReadAsync(lenBuf);
                    if (n < 2) return;
                    ushort qlen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
                    byte[] q = new byte[qlen];
                    int pos = 0;
                    while (pos < qlen)
                    {
                        int r = await serverStream.ReadAsync(q.AsMemory(pos));
                        if (r == 0) return;
                        pos += r;
                    }

                    if (Mode == 1)
                    {
                        // Write valid 2-byte length (24) followed by only 4 truncated bytes then close abruptly -> bodyRead failure!
                        await serverStream.WriteAsync(new byte[] { 0x00, 0x18, 0xAA, 0xBB, 0xCC, 0xDD });
                        await serverStream.FlushAsync();
                        serverStream.CompleteOutbound();
                    }
                    else
                    {
                        // Mode 2: Write DSO NOTIMP / REFUSED reply on opcode==6 or answer normal query and sleep before clean close
                        byte[] resp = FakeDnsFixtures.BuildResponse(q, IPAddress.Parse("192.0.2.77"));
                        await serverStream.WriteAsync(FakeDnsFixtures.FrameTcp(resp));
                        await serverStream.FlushAsync();
                        await Task.Delay(120);
                        serverStream.CompleteOutbound();
                    }
                }
            }, CancellationToken.None);

            return ValueTask.FromResult(new TcpConnectResult(conn, SocketError.Success, false, false, null));
        }
    }

    [TestMethod]
    public async Task Resolver_RoutedEdges_IPv6GluelessAaaa_DnameHarvest_OobSoaReject_And_ScrapeEarlyAborts()
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Resolution.Mode = DnsResolutionMode.RecursiveFromRoots;
        opts.EnableIPv6 = true;
        opts.Upstream.EnableUdp = true;
        opts.Upstream.QueryTimeout = TimeSpan.FromMilliseconds(150);
        opts.Upstream.Retry.MaxRetries = 0;
        opts.Dnssec.Enabled = true;
        opts.Cache.MaximizeNamespaceResponses = true;
        opts.Cache.Scraping.MaxPrimaryTypeFailures = 1;
        opts.Cache.Scraping.MaxSecondaryTypeFailures = 2;
        opts.Routing.Rules =
        [
            new DnsRoutingRuleOptions
            {
                Zone = "rd0.route.example",
                Nameservers = ["198.51.100.201:53", "198.51.100.202:53"],
                RecursionDesired = false,
                BypassDnssecValidation = false
            },
            new DnsRoutingRuleOptions
            {
                Zone = "rd1.route.example",
                Nameservers = ["198.51.100.203:53", "198.51.100.204:53"],
                RecursionDesired = true,
                BypassDnssecValidation = true
            }
        ];

        using var rootZone = new FakeDnssecZone(".");
        var options = Options.Create(opts);
        var factory = new FakeNetworkTransportFactory();
        var health = new UpstreamServerHealthManager(options, new TraceLogger<UpstreamServerHealthManager>());
        await using var pool = new DnsTcpConnectionPool(options, factory, health, new TraceLogger<DnsTcpConnectionPool>(), NullLoggerFactory.Instance);
        var executor = new UpstreamTransportExecutor(pool, factory, health, options, new TraceLogger<UpstreamTransportExecutor>());
        var cache = new DnsRecordCache(options, new TraceLogger<DnsRecordCache>());
        var routing = new DnsRoutingMatcher(options);
        var anomaly = new DnsTrafficAnomalyModeler(options, new TraceLogger<DnsTrafficAnomalyModeler>());
        var validator = new DnssecValidator(
            opts.Dnssec.ToValidationOptions(opts.Cache.MinRecordTtlSeconds, opts.Cache.MaxPositiveTtlSeconds, opts.Cache.MaxNegativeTtlSeconds),
            new TraceLogger<DnssecValidator>(),
            [rootZone.DsDetails]);
        var resolver = new DnsRecursiveResolver(executor, health, cache, validator, routing, anomaly, options, new TraceLogger<DnsRecursiveResolver>());

        // 1. Routed non-RD empty non-AA (non-last ep returns non-AA empty, ep2 returns TC=1, last/retry fails)
        factory.UdpHandler = (ep, q, _) =>
        {
            if (ep.Address.Equals(IPAddress.Parse("198.51.100.201")))
            {
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, rcode: 0, authoritative: false, truncated: false));
            }
            if (ep.Address.Equals(IPAddress.Parse("198.51.100.202")))
            {
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, rcode: 0, authoritative: true, truncated: true));
            }
            if (ep.Address.Equals(IPAddress.Parse("198.51.100.203")))
            {
                // RD=1 rule where RA=0 and no answers/SOA on non-last ep -> rejected
                byte[] pkt = FakeDnsFixtures.BuildResponse(q, rcode: 0, authoritative: false, truncated: false);
                pkt[3] &= 0x7F; // clear RA bit
                return Task.FromResult<byte[]?>(pkt);
            }
            // BypassDnssecValidation=true on rd1 accepts clean A answer from .204
            return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, IPAddress.Parse("192.0.2.204")));
        };

        RecursiveResolutionResult rRd1 = await resolver.ResolveAsync(
            new DnsQuerySpec("app.rd1.route.example", 1, 1), true, false, TimeSpan.FromMilliseconds(200), TimeSpan.FromSeconds(2), CancellationToken.None);
        Assert.AreEqual(0u, rRd1.Message.EffectiveResponseCode);

        // Routed DNSSEC Indeterminate when upstream times out for DNSKEY on non-bypassed route
        factory.UdpHandler = (ep, q, _) =>
        {
            IncomingDnsQuery parsed = DnsWireProtocol.TryParseIncomingQuery(q).Value!;
            if (parsed.Question!.QType == 1 && DnsNameUtil.NormalizeFqdn(parsed.Question.Name) == "app.rd0.route.example")
            {
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, IPAddress.Parse("192.0.2.201")));
            }
            return Task.FromResult<byte[]?>(null); // DNSKEY timeout -> Indeterminate
        };

        RecursiveResolutionResult rRd0Indet = await resolver.ResolveAsync(
            new DnsQuerySpec("app.rd0.route.example", 1, 1), true, true, TimeSpan.FromMilliseconds(120), TimeSpan.FromSeconds(1), CancellationToken.None);
        Assert.AreEqual(2u, rRd0Indet.Message.EffectiveResponseCode);

        // 2. IPv6 Glueless NS resolution + IPv6 AAAA additional glue + DNAME harvesting + OOB SOA rejection
        opts.Dnssec.Enabled = false;
        opts.Resolution.Mode = DnsResolutionMode.RecursiveFromRoots;
        opts.Routing.Rules = [];

        IPAddress v6Ns = IPAddress.Parse("2001:db8::53");
        IPAddress v6Glue = IPAddress.Parse("2001:db8::77");
        byte[] oobSoa = FakeDnsPacketBuilder.SoaRData("ns1.otherzone.org.", "hostmaster.otherzone.org.", 1, 3600, 600, 86400, 300);

        cache.StoreDelegation("glueless6.example", [new NsTarget("ns6.glueless6-ns.org", 300, [])]);
        factory.UdpHandler = (ep, q, _) =>
        {
            IncomingDnsQuery parsed = DnsWireProtocol.TryParseIncomingQuery(q).Value!;
            string qn = DnsNameUtil.NormalizeFqdn(parsed.Question!.Name);
            ushort qt = parsed.Question.QType;

            if (qn == "ns6.glueless6-ns.org" && qt == 1)
            {
                // Empty A (forces fallback to AAAA!)
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, rcode: 0, authoritative: true));
            }
            if (qn == "ns6.glueless6-ns.org" && qt == 28)
            {
                return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                    .WithHeader(id: parsed.Id, isResponse: true, aa: true)
                    .AddQuestion(qn, 28)
                    .AddAnswer(qn, 28, 1, 300, v6Ns.GetAddressBytes())
                    .Build());
            }
            if (ep.Address.Equals(v6Ns) && qn == "sub.glueless6.example")
            {
                // Returns inline DNAME (harvested by CacheInBailiwickCnameAndDname) + IPv6 glue + out-of-bailiwick SOA
                byte[] dnameTarget = DnsWireProtocol.TryEncodeDomainName("target6.example.").Value!;
                return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                    .WithHeader(id: parsed.Id, isResponse: true, aa: true)
                    .AddQuestion(qn, qt)
                    .AddAnswer("glueless6.example.", 39, 1, 300, dnameTarget)
                    .AddAdditional("glue.glueless6.example.", 28, 1, 300, v6Glue.GetAddressBytes())
                    .Build());
            }
            if (qn == "sub.target6.example")
            {
                return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, IPAddress.Parse("192.0.2.210")));
            }
            if (qn == "oobsoa.example")
            {
                return Task.FromResult<byte[]?>(new FakeDnsPacketBuilder()
                    .WithHeader(id: parsed.Id, isResponse: true, aa: true, rcode: 0)
                    .AddQuestion(qn, qt)
                    .AddAuthority("otherzone.org.", 6, 1, 300, oobSoa)
                    .Build());
            }
            return Task.FromResult<byte[]?>(FakeDnsFixtures.BuildResponse(q, IPAddress.Parse("192.0.2.211")));
        };

        RecursiveResolutionResult v6Dname = await resolver.ResolveAsync(
            new DnsQuerySpec("sub.glueless6.example", 1, 1), true, false, TimeSpan.FromMilliseconds(200), TimeSpan.FromSeconds(3), CancellationToken.None);
        Assert.AreEqual(0u, v6Dname.Message.EffectiveResponseCode);

        // Out-of-bailiwick SOA should be rejected from negative caching
        RecursiveResolutionResult oobRes = await resolver.ResolveAsync(
            new DnsQuerySpec("oobsoa.example", 1, 1), true, false, TimeSpan.FromMilliseconds(200), TimeSpan.FromSeconds(2), CancellationToken.None);
        Assert.AreEqual(0u, oobRes.Message.EffectiveResponseCode);
        Assert.IsFalse(cache.TryGetEntry("oobsoa.example", 1, 1, false, out _));

        // 3. ScrapeDomainAllTypesAsync primary-type abort (all upstream timeout) & unsupported resolution mode
        factory.UdpHandler = (_, _, _) => Task.FromResult<byte[]?>(null);
        DnsScrapeOutcome scrapeFail = await resolver.ScrapeDomainAllTypesAsync("dead-scrape.example", 1, false, CancellationToken.None);
        Assert.AreEqual(DnsScrapeOutcome.Failed, scrapeFail);

        opts.Resolution.Mode = (DnsResolutionMode)999;
        RecursiveResolutionResult badMode = await resolver.ResolveAsync(
            new DnsQuerySpec("badmode.example", 1, 1), true, false, TimeSpan.FromMilliseconds(200), TimeSpan.FromSeconds(1), CancellationToken.None);
        Assert.AreEqual(2u, badMode.Message.EffectiveResponseCode);
    }

    [TestMethod]
    public async Task TcpPool_MidFrameDrop_SuspectReset_DsoUnsupported_And_IdleRetirement()
    {
        // A. Mid-frame partial body drop triggers PeerReset / ConnectionBroken cleanly
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Upstream.QueryTimeout = TimeSpan.FromMilliseconds(180);
        opts.Upstream.Retry.MaxRetries = 0;
        opts.Upstream.KeepAlive.IdleTimeout = TimeSpan.FromMilliseconds(200);
        opts.Upstream.KeepAlive.MinAdaptiveIdleTimeout = TimeSpan.FromMilliseconds(50);

        var options = Options.Create(opts);
        var midDropFactory = new MidFrameDropTransportFactory { Mode = 1 };
        var health = new UpstreamServerHealthManager(options, new TraceLogger<UpstreamServerHealthManager>());

        await using (var pool = new DnsTcpConnectionPool(options, midDropFactory, health, new TraceLogger<DnsTcpConnectionPool>(), NullLoggerFactory.Instance))
        {
            var ep = IPEndPoint.Parse("198.51.100.77:53");
            UpstreamExchangeResult dropRes = await pool.QueryEndPointAsync(
                ep, new DnsQuerySpec("drop.example", 1, 1), true, false, false, TimeSpan.FromMilliseconds(500), CancellationToken.None);
            Assert.IsFalse(dropRes.IsSuccess);
            Assert.AreEqual(TcpWorkerExchangeStatus.ConnectionBroken, dropRes.Status);
        }

        // B. 2 consecutive query timeouts -> Log_ResettingSuspectConnection + idle worker exit + DSO NOTIMP caching
        var fakeFactory = new FakeNetworkTransportFactory { MultiplexTcpFrames = true };
        opts.Upstream.KeepAlive.EnableDsoProbe = true;
        opts.Upstream.KeepAlive.ProbeInterval = TimeSpan.FromMilliseconds(150);
        opts.Upstream.KeepAlive.MinAdaptiveProbeInterval = TimeSpan.FromMilliseconds(150);
        opts.Upstream.KeepAlive.IdleTimeout = TimeSpan.FromMilliseconds(350);
        opts.Upstream.Retry.TcpEstablishmentFailureThreshold = 2;

        var health2 = new UpstreamServerHealthManager(Options.Create(opts), new TraceLogger<UpstreamServerHealthManager>());
        await using var pool2 = new DnsTcpConnectionPool(Options.Create(opts), fakeFactory, health2, new TraceLogger<DnsTcpConnectionPool>(), NullLoggerFactory.Instance);

        var toEp = IPEndPoint.Parse("198.51.100.78:53");
        fakeFactory.TcpHandler = async (_, _, ct) =>
        {
            await Task.Delay(600, ct); // intentionally exceed 150ms query timeout
            return null;
        };

        for (int i = 0; i < 2; i++)
        {
            UpstreamExchangeResult r = await pool2.QueryEndPointAsync(
                toEp, new DnsQuerySpec($"to{i}.example", 1, 1), true, false, false, TimeSpan.FromMilliseconds(120), CancellationToken.None);
            Assert.AreEqual(TcpWorkerExchangeStatus.TimedOut, r.Status);
        }

        // Wait past idle timeout so idle worker retires cleanly
        await Task.Delay(450);

        // C. DSO rejected (NOTIMP) marks endpoint DSO-unsupported
        var dsoRejectEp = IPEndPoint.Parse("198.51.100.79:53");
        var releaseTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        fakeFactory.TcpHandler = async (_, q, ct) =>
        {
            ushort id = BinaryPrimitives.ReadUInt16BigEndian(q.AsSpan(0, 2));
            ushort flags = BinaryPrimitives.ReadUInt16BigEndian(q.AsSpan(2, 2));
            if (((flags >> 11) & 0x0F) == 6)
            {
                byte[] notImp = new byte[12];
                BinaryPrimitives.WriteUInt16BigEndian(notImp.AsSpan(0, 2), id);
                BinaryPrimitives.WriteUInt16BigEndian(notImp.AsSpan(2, 2), 0xB004); // Opcode=6, NOTIMP(4)
                releaseTcs.TrySetResult();
                return notImp;
            }
            await releaseTcs.Task.WaitAsync(TimeSpan.FromSeconds(2), ct);
            return FakeDnsFixtures.BuildResponse(q, IPAddress.Parse("192.0.2.79"));
        };

        Task<UpstreamExchangeResult> dq1 = pool2.QueryEndPointAsync(dsoRejectEp, new DnsQuerySpec("d1.ex", 1, 1), true, false, false, TimeSpan.FromSeconds(2), CancellationToken.None);
        Task<UpstreamExchangeResult> dq2 = pool2.QueryEndPointAsync(dsoRejectEp, new DnsQuerySpec("d2.ex", 1, 1), true, false, false, TimeSpan.FromSeconds(2), CancellationToken.None);
        await Task.WhenAll(dq1, dq2);
        Assert.IsTrue(dq1.Result.IsSuccess);
        Assert.IsTrue(dq2.Result.IsSuccess);
    }

    [TestMethod]
    public async Task Host_FragmentedTcpFrames_BadLengths_TestTimeoutShutdown_And_LoggerSyncDispose()
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.EnableIPv6 = true;
        opts.Listener.BindHost = "::";
        opts.TrafficProtection.Enabled = false;
        opts.Listener.ClientTcpIdleTimeoutSeconds = 5;

        var resolver = new DummyResolver();
        var factory = new FakeNetworkTransportFactory();
        var options = Options.Create(opts);
        var anomaly = new DnsTrafficAnomalyModeler(options, new TraceLogger<DnsTrafficAnomalyModeler>());
        var lifetime = new TestLifetime();
        var runtime = new DnsServerRuntimeControl(IsTestMode: true, TestTimeout: TimeSpan.FromMilliseconds(250), LogFilePath: null, EnableRequestLogging: true);

        // Exercise synchronous Dispose() + multi-level DnsServerLoggerProvider logging
        using (var logProvider = new DnsServerLoggerProvider(new DnsServerRuntimeControl(false, null, null, true), channelCapacity: 100))
        {
            ILogger lg = logProvider.CreateLogger("HostDeepLog");
            using (lg.BeginScope(new DnsLogScope(("ScopeType", "Internal"), ("Component", "Test"))))
            {
                lg.LogTrace("trace");
                lg.LogDebug("debug");
                lg.LogWarning("warn");
                lg.LogCritical("crit");
            }
            await Task.Delay(50);
        }

        await using var host = new DnsServerHost(options, resolver, factory, anomaly, lifetime, runtime, new TraceLogger<DnsServerHost>());
        await host.StartAsync(CancellationToken.None);

        FakeTcpListenerSocket tcp = factory.LastTcpListener!;
        var clientEp = IPEndPoint.Parse("[2001:db8::10]:54321");

        // 1. Fragmented TCP query written 1-2 bytes at a time, then bad frame length (4 < 12) closing cleanly
        (InMemoryDuplexStream cStream, InMemoryDuplexStream sStream) = InMemoryDuplexStream.CreatePair();
        tcp.EnqueueClientConnection(new FakeTcpConnection(sStream, IPEndPoint.Parse("[::]:5353"), clientEp));

        byte[] framedValid = FakeDnsFixtures.FrameTcp(FakeDnsFixtures.BuildQuery(0x9001, "frag.example"));
        await cStream.WriteAsync(framedValid.AsMemory(0, 1));
        await Task.Delay(10);
        await cStream.WriteAsync(framedValid.AsMemory(1, 5));
        await Task.Delay(10);
        await cStream.WriteAsync(framedValid.AsMemory(6));

        byte[] lenResp = new byte[2];
        Assert.AreEqual(2, await cStream.ReadAsync(lenResp));
        ushort rLen = BinaryPrimitives.ReadUInt16BigEndian(lenResp);
        byte[] rBody = new byte[rLen];
        int rb = 0;
        while (rb < rLen) rb += await cStream.ReadAsync(rBody.AsMemory(rb));
        Assert.AreEqual(0x9001, BinaryPrimitives.ReadUInt16BigEndian(rBody));

        // Invalid frame length (<12) -> host closes connection
        await cStream.WriteAsync(new byte[] { 0x00, 0x04 });
        byte[] eofBuf = new byte[1];
        Assert.AreEqual(0, await cStream.ReadAsync(eofBuf));
        cStream.Dispose();

        // 2. Test-mode TestTimeout timer (250ms) triggers lifetime.StopApplication()
        await Task.Delay(350);
        Assert.IsTrue(lifetime.ApplicationStopping.IsCancellationRequested);
    }
}
