#nullable enable

using System.Net;
using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Hosting;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Integration;

[TestClass]
public sealed class DnsServerHostAndServicesComprehensiveTests
{
    private sealed class CapturingLifetime : IHostApplicationLifetime
    {
        private readonly CancellationTokenSource _stop = new();
        public int StopCalls;
        public CancellationToken ApplicationStarted => CancellationToken.None;
        public CancellationToken ApplicationStopping => _stop.Token;
        public CancellationToken ApplicationStopped => _stop.Token;
        public void StopApplication()
        {
            Interlocked.Increment(ref StopCalls);
            _stop.Cancel();
        }
    }

    private sealed class FakeLogger<T> : ILogger<T>
    {
        public readonly System.Collections.Concurrent.ConcurrentQueue<string> Messages = new();
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => Messages.Enqueue(formatter(state, exception));
    }

    private sealed class StubResolver : IDnsRecursiveResolver
    {
        public int RefreshCalls;
        public int ScrapeCalls;
        public Func<string, ushort, DnsScrapeOutcome>? ScrapeHandler { get; set; }
        public IReadOnlyList<UpstreamEndpointStats> Stats { get; set; } = [];

        public DnsMessage ResolveNonRecursiveFromCacheOrReferral(DnsQuerySpec spec, bool dnssecOk = false, IPAddress? clientAddress = null)
            => DnsSpecialUseHandler.BuildSyntheticMessage(spec, [], [], rcode: 0);

        public Task<RecursiveResolutionResult> ResolveAsync(
            DnsQuerySpec spec,
            bool useEdns,
            bool dnssecOk,
            TimeSpan perExchangeTimeout,
            TimeSpan totalBudget,
            CancellationToken cancellationToken,
            bool checkingDisabled = false,
            IPAddress? clientAddress = null)
        {
            DnsMessage msg = DnsSpecialUseHandler.BuildSyntheticMessage(spec, [], [], rcode: 0);
            return Task.FromResult(new RecursiveResolutionResult(msg, false, false, null, 0, TimeSpan.Zero, []));
        }

        public Task<bool> RefreshCachedRecordAsync(string domainName, ushort qtype, ushort qclass, bool dnssecOk, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref RefreshCalls);
            return Task.FromResult(true);
        }

        public Task<DnsScrapeOutcome> ScrapeDomainAllTypesAsync(string domainName, ushort qclass, bool dnssecOk, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref ScrapeCalls);
            return Task.FromResult(ScrapeHandler?.Invoke(domainName, qclass) ?? DnsScrapeOutcome.Success);
        }

        public int GetActiveBackoffCount() => 1;
        public IReadOnlyList<UpstreamEndpointStats> GetUpstreamEndpointStatsSnapshot() => Stats;
        public int ScrubTransientState() => 0;
    }

    [TestMethod]
    public async Task Host_UdpMalformedFloodMute_BadOpcodeAndTestSentinelShutdown()
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.TrafficProtection.Enabled = true;
        opts.TrafficProtection.MaxMalformedPacketsPerClientWindow = 1;
        opts.TrafficProtection.MalformedClientMuteDuration = TimeSpan.FromSeconds(10);
        opts.EnableIPv6 = false;

        var factory = new FakeNetworkTransportFactory();
        var modeler = new DnsTrafficAnomalyModeler(Options.Create(opts), NullLogger<DnsTrafficAnomalyModeler>.Instance);
        var lifetime = new CapturingLifetime();
        var runtime = new DnsServerRuntimeControl(IsTestMode: true, TestTimeout: TimeSpan.FromSeconds(30), LogFilePath: null, EnableRequestLogging: false);
        var resolver = new StubResolver();

        await using var host = new DnsServerHost(Options.Create(opts), resolver, factory, modeler, lifetime, runtime, NullLogger<DnsServerHost>.Instance);
        await host.StartAsync(CancellationToken.None);

        var clientEp = new IPEndPoint(IPAddress.Parse("198.51.100.70"), 40001);

        // 1. Malformed packet #1 -> FORMERR response
        factory.LastUdpListener!.InjectDatagram([0x12, 0x34, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF], clientEp);
        (byte[] formErr, _) = await factory.LastUdpListener.WaitSentAsync(TimeSpan.FromSeconds(2));
        Assert.AreEqual(1, formErr[3] & 0x0F); // FORMERR

        // 2. Malformed packet #2 from same client triggers flood mute (no reply)
        factory.LastUdpListener.InjectDatagram([0x12, 0x35, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF], clientEp);

        // 3. Unsupported Opcode (e.g., UPDATE=5) -> NOTIMP (4)
        byte[] badOpcode = FakeDnsFixtures.BuildQuery(0x2222, "op.example", 1);
        badOpcode[2] = 0x28; // Opcode=5
        factory.LastUdpListener.InjectDatagram(badOpcode, new IPEndPoint(IPAddress.Parse("198.51.100.71"), 40002));
        (byte[] notImp, _) = await factory.LastUdpListener.WaitSentAsync(TimeSpan.FromSeconds(2));
        Assert.AreEqual(4, notImp[3] & 0x0F); // NOTIMP

        // 4. Unsupported EDNS version -> BADVERS (16)
        byte[] badEdns = new FakeDnsPacketBuilder()
            .WithHeader(id: 0x3333, isResponse: false, rd: true)
            .AddQuestion("edns.example", 1)
            .AddOpt(version: 1)
            .Build();
        factory.LastUdpListener.InjectDatagram(badEdns, new IPEndPoint(IPAddress.Parse("198.51.100.72"), 40003));
        (byte[] badVers, _) = await factory.LastUdpListener.WaitSentAsync(TimeSpan.FromSeconds(2));
        Assert.AreEqual(0, badVers[3] & 0x0F); // lower 4 bits of 16

        // 5. Test-mode sentinel query "0.0.0.0" triggers lifetime.StopApplication()
        byte[] sentinel = FakeDnsFixtures.BuildQuery(0x4444, "0.0.0.0", 1);
        factory.LastUdpListener.InjectDatagram(sentinel, new IPEndPoint(IPAddress.Parse("198.51.100.73"), 40004));
        for (int i = 0; i < 40 && Volatile.Read(ref lifetime.StopCalls) == 0; i++)
        {
            await Task.Delay(50);
        }
        Assert.IsTrue(lifetime.StopCalls >= 1);

        await host.StopAsync(CancellationToken.None);
    }

    [TestMethod]
    public async Task Host_TestTimeoutFiresAutomatically()
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        var factory = new FakeNetworkTransportFactory();
        var modeler = new DnsTrafficAnomalyModeler(Options.Create(opts), NullLogger<DnsTrafficAnomalyModeler>.Instance);
        var lifetime = new CapturingLifetime();
        var runtime = new DnsServerRuntimeControl(IsTestMode: true, TestTimeout: TimeSpan.FromMilliseconds(150), LogFilePath: null, EnableRequestLogging: false);

        await using var host = new DnsServerHost(Options.Create(opts), new StubResolver(), factory, modeler, lifetime, runtime, NullLogger<DnsServerHost>.Instance);
        await host.StartAsync(CancellationToken.None);

        for (int i = 0; i < 40 && Volatile.Read(ref lifetime.StopCalls) == 0; i++)
        {
            await Task.Delay(50);
        }
        Assert.IsTrue(lifetime.StopCalls >= 1);
        await host.StopAsync(CancellationToken.None);
    }

    [TestMethod]
    public async Task Host_TcpInvalidFrameAndCleanEofAndSentinel()
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        var factory = new FakeNetworkTransportFactory();
        var modeler = new DnsTrafficAnomalyModeler(Options.Create(opts), NullLogger<DnsTrafficAnomalyModeler>.Instance);
        var lifetime = new CapturingLifetime();
        var runtime = new DnsServerRuntimeControl(IsTestMode: true, TestTimeout: null, LogFilePath: null, EnableRequestLogging: false);

        await using var host = new DnsServerHost(Options.Create(opts), new StubResolver(), factory, modeler, lifetime, runtime, NullLogger<DnsServerHost>.Instance);
        await host.StartAsync(CancellationToken.None);

        // Connection with sub-12-byte invalid frame length closes cleanly
        (InMemoryDuplexStream client1, InMemoryDuplexStream server1) = InMemoryDuplexStream.CreatePair();
        factory.LastTcpListener!.EnqueueClientConnection(new FakeTcpConnection(server1, new IPEndPoint(IPAddress.Loopback, 5353), new IPEndPoint(IPAddress.Parse("198.51.100.80"), 50001)));
        await client1.WriteAsync(new byte[] { 0x00, 0x04, 0x01, 0x02, 0x03, 0x04 });
        await Task.Delay(100);
        client1.Dispose();

        // Connection sending valid sentinel query over TCP
        (InMemoryDuplexStream client2, InMemoryDuplexStream server2) = InMemoryDuplexStream.CreatePair();
        factory.LastTcpListener.EnqueueClientConnection(new FakeTcpConnection(server2, new IPEndPoint(IPAddress.Loopback, 5353), new IPEndPoint(IPAddress.Parse("198.51.100.81"), 50002)));
        byte[] sentinelFrame = FakeDnsFixtures.FrameTcp(FakeDnsFixtures.BuildQuery(0x5555, "0.0.0.0.in-addr.arpa", 12));
        await client2.WriteAsync(sentinelFrame);
        for (int i = 0; i < 40 && Volatile.Read(ref lifetime.StopCalls) == 0; i++)
        {
            await Task.Delay(50);
        }
        client2.Dispose();
        Assert.IsTrue(lifetime.StopCalls >= 1);

        await host.StopAsync(CancellationToken.None);
    }

    [TestMethod]
    public async Task CacheScrubberService_LoadsPriorityFileScrapesDefersAndLogsStats()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"dns-scrubber-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        string priorityPath = Path.Combine(tempDir, "PRIORITY_DOMAINS.txt");
        await File.WriteAllLinesAsync(priorityPath, ["ok.example", "fail.example", "not a valid domain!!", "# comment", ""]);

        try
        {
            DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
            opts.Cache.ScrubberIntervalSeconds = 1;
            opts.Cache.StatsIntervalSeconds = 1;
            opts.Cache.MaximizeNamespaceResponses = true;
            opts.Cache.Priority.FilePath = priorityPath;
            opts.Cache.Priority.PersistInterval = TimeSpan.FromSeconds(5);
            opts.Cache.Priority.RefreshMissingCooldown = TimeSpan.FromSeconds(1);
            opts.Cache.Scraping.StartupInitialDelay = TimeSpan.Zero;
            opts.Cache.Scraping.MaxDomainsPerMinute = 0;
            opts.Cache.Scraping.MaxConcurrentDomains = 2;
            opts.Cache.Scraping.MaxConsecutiveFailures = 2;
            opts.Cache.Scraping.FailureDeferralDuration = TimeSpan.FromMilliseconds(200);
            opts.Cache.Scraping.DedupWindow = TimeSpan.Zero;

            var options = Options.Create(opts);
            var cache = new DnsRecordCache(options, NullLogger<DnsRecordCache>.Instance);
            var dnssec = new DnssecValidator(opts.Dnssec.ToValidationOptions(0, 86400, 3600), NullLogger<DnssecValidator>.Instance);
            var health = new UpstreamServerHealthManager(options, NullLogger<UpstreamServerHealthManager>.Instance);
            var resolver = new StubResolver
            {
                ScrapeHandler = (domain, _) => domain == "fail.example" ? DnsScrapeOutcome.Failed : DnsScrapeOutcome.Success
            };
            var logger = new FakeLogger<DnsCacheScrubberService>();

            using var svc = new DnsCacheScrubberService(cache, dnssec, resolver, health, options, logger);
            await svc.StartAsync(CancellationToken.None);

            for (int i = 0; i < 40 && (resolver.ScrapeCalls < 2 || !logger.Messages.Any(m => m.Contains("Cache Stats:", StringComparison.Ordinal))); i++)
            {
                await Task.Delay(100);
            }

            await svc.StopAsync(CancellationToken.None);

            Assert.IsTrue(cache.GetPriorityDomainsSnapshot().Contains("ok.example"));
            Assert.IsTrue(cache.GetPriorityDomainsSnapshot().Contains("fail.example"));
            Assert.IsTrue(resolver.ScrapeCalls >= 2);
            Assert.IsTrue(logger.Messages.Any(m => m.Contains("Cache Stats:", StringComparison.Ordinal)));
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [TestMethod]
    public async Task TelemetryService_EmitsTopUpstreamStatsAndKeepAliveSummary()
    {
        DnsServerOptions opts = FakeDnsFixtures.CreateDefaultOptions();
        opts.Logging.TelemetryIntervalSeconds = 1;
        opts.Logging.UpstreamStatsIntervalSeconds = 1;
        opts.Logging.TopUpstreamServersLimit = 2;
        opts.Logging.Verbose = true;

        var options = Options.Create(opts);
        var factory = new FakeNetworkTransportFactory();
        var health = new UpstreamServerHealthManager(options, NullLogger<UpstreamServerHealthManager>.Instance);
        await using var pool = new DnsTcpConnectionPool(options, factory, health, NullLogger<DnsTcpConnectionPool>.Instance, NullLoggerFactory.Instance);
        var cache = new DnsRecordCache(options, NullLogger<DnsRecordCache>.Instance);

        var s1 = new UpstreamEndpointStats(IPEndPoint.Parse("198.51.100.1:53"));
        s1.IncrementSuccess(); s1.IncrementSuccess();
        var s2 = new UpstreamEndpointStats(IPEndPoint.Parse("198.51.100.2:53"));
        s2.IncrementSuccess(); s2.IncrementFailure();
        var s3 = new UpstreamEndpointStats(IPEndPoint.Parse("198.51.100.3:53")); // excluded by TopUpstreamServersLimit=2
        s3.IncrementSuccess();
        var sZero = new UpstreamEndpointStats(IPEndPoint.Parse("198.51.100.4:53")); // excluded 0/0

        var resolver = new StubResolver { Stats = [sZero, s3, s2, s1] };
        var logger = new FakeLogger<DnsServerTelemetryService>();

        using var svc = new DnsServerTelemetryService(pool, cache, resolver, options, logger);
        await svc.StartAsync(CancellationToken.None);

        for (int i = 0; i < 30 && !logger.Messages.Any(m => m.Contains("Upstream Stats", StringComparison.Ordinal)); i++)
        {
            await Task.Delay(100);
        }

        await svc.StopAsync(CancellationToken.None);

        Assert.IsTrue(logger.Messages.Any(m => m.Contains("Server Telemetry:", StringComparison.Ordinal) && m.Contains("KeepAliveProbes=", StringComparison.Ordinal)));
        string? upstreamLine = logger.Messages.FirstOrDefault(m => m.Contains("Upstream Stats (", StringComparison.Ordinal));
        Assert.IsNotNull(upstreamLine);
        StringAssert.Contains(upstreamLine, "198.51.100.1:53=2/2");
        StringAssert.Contains(upstreamLine, "198.51.100.2:53=1/2");
        Assert.IsFalse(upstreamLine.Contains("198.51.100.4:53", StringComparison.Ordinal));
        Assert.IsFalse(upstreamLine.Contains("198.51.100.3:53", StringComparison.Ordinal));
    }
}
