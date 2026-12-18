#nullable enable

using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Hosting;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Integration;

[TestClass]
public sealed class HostedServicesIntegrationTests
{
    [TestMethod]
    public async Task TelemetryAndScrubberServices_RunAndStopCleanly()
    {
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        options.Logging.TelemetryIntervalSeconds = 1;
        options.Logging.UpstreamStatsIntervalSeconds = 1;
        options.Cache.ScrubberIntervalSeconds = 1;
        options.Cache.StatsIntervalSeconds = 1;
        options.Cache.Priority.FilePath = Path.Combine(Path.GetTempPath(), $"priority-test-{Guid.NewGuid():N}.txt");

        var factory = new FakeNetworkTransportFactory();
        var routing = new DnsRoutingMatcher(Options.Create(options));
        var cache = new DnsRecordCache(Options.Create(options), NullLogger<DnsRecordCache>.Instance);
        var dnssec = new DnssecValidator(options.Dnssec.ToValidationOptions(300), NullLogger<DnssecValidator>.Instance);
        var health = new UpstreamServerHealthManager(Options.Create(options), NullLogger<UpstreamServerHealthManager>.Instance);
        var anomaly = new DnsTrafficAnomalyModeler(Options.Create(options), NullLogger<DnsTrafficAnomalyModeler>.Instance);
        await using var pool = new DnsTcpConnectionPool(Options.Create(options), factory, health, NullLogger<DnsTcpConnectionPool>.Instance, NullLoggerFactory.Instance);
        var executor = new UpstreamTransportExecutor(pool, factory, health, Options.Create(options), NullLogger<UpstreamTransportExecutor>.Instance);
        var resolver = new DnsRecursiveResolver(executor, health, cache, dnssec, routing, anomaly, Options.Create(options), NullLogger<DnsRecursiveResolver>.Instance);

        using var telemetry = new DnsServerTelemetryService(pool, cache, resolver, Options.Create(options), NullLogger<DnsServerTelemetryService>.Instance);
        using var scrubber = new DnsCacheScrubberService(cache, dnssec, resolver, health, Options.Create(options), NullLogger<DnsCacheScrubberService>.Instance);

        try
        {
            await telemetry.StartAsync(CancellationToken.None);
            await scrubber.StartAsync(CancellationToken.None);
            await Task.Delay(250);
            await telemetry.StopAsync(CancellationToken.None);
            await scrubber.StopAsync(CancellationToken.None);

            // Verify keep-alive summary stays consistent even with zero active TCP connections.
            KeepAliveSummary summary = pool.GetKeepAliveSummary();
            Assert.AreEqual(0, summary.SocketKeepAliveConnections);
        }
        finally
        {
            if (File.Exists(options.Cache.Priority.FilePath))
            {
                File.Delete(options.Cache.Priority.FilePath);
            }
        }
    }
}
