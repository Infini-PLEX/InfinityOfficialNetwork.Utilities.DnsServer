#nullable enable

using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Hosting;
using InfinityOfficialNetwork.Utilities.DnsServer.Networking;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Unit;

[TestClass]
public sealed class ConfigurationCliAndDiComprehensiveTests
{
    private static DnsServerOptions Valid() => FakeDnsFixtures.CreateDefaultOptions();

    [TestMethod]
    public void OptionsValidator_RejectsNullRootAndNullSections()
    {
        var validator = new DnsServerOptionsValidator();
        Assert.IsTrue(validator.Validate(null, null!).Failed);

        var blank = new DnsServerOptions
        {
            Listener = null!,
            Resolution = null!,
            Upstream = null!,
            Dnssec = null!,
            Cache = null!,
            Routing = null!,
            Security = null!,
            TrafficProtection = null!,
            Logging = null!
        };
        ValidateOptionsResult res = validator.Validate(null, blank);
        Assert.IsTrue(res.Failed);
        Assert.IsTrue(res.Failures!.Count() >= 9);

        DnsServerOptions subNull = Valid();
        subNull.Upstream.Retry = null!;
        subNull.Upstream.Throttle = null!;
        subNull.Upstream.KeepAlive = null!;
        subNull.Cache.Priority = null!;
        subNull.Cache.Scraping = null!;
        ValidateOptionsResult subRes = validator.Validate(null, subNull);
        Assert.IsTrue(subRes.Failed);
        Assert.IsTrue(subRes.Failures!.Count() >= 5);
    }

    [TestMethod]
    public void OptionsValidator_ListenerBoundsAndIPv6BindChecks()
    {
        var validator = new DnsServerOptionsValidator();

        DnsServerOptions o1 = Valid();
        o1.EnableIPv6 = false;
        o1.Listener.BindHost = "::1";
        o1.Listener.UdpPort = 70000;
        o1.Listener.TcpPort = -1;
        o1.Listener.MaxConcurrentClientHandlers = 0;
        o1.Listener.MaxConcurrentTcpConnections = 0;
        o1.Listener.MaxInFlightQueriesPerTcpConnection = 0;
        o1.Listener.ClientTcpIdleTimeoutSeconds = 4;
        o1.Listener.MaxUdpResponseSize = 256;
        ValidateOptionsResult r1 = validator.Validate(null, o1);
        Assert.IsTrue(r1.Failed);
        Assert.IsTrue(r1.Failures!.Count() >= 8);

        DnsServerOptions o2 = Valid();
        o2.EnableIPv6 = true;
        o2.Listener.BindHost = "::1";
        Assert.IsTrue(validator.Validate(null, o2).Succeeded);

        DnsServerOptions o3 = Valid();
        o3.EnableIPv6 = false;
        o3.Listener.BindHost = "::"; // IPv6Any permitted
        Assert.IsTrue(validator.Validate(null, o3).Succeeded);

        DnsServerOptions o4 = Valid();
        o4.Listener.ClientTcpIdleTimeoutSeconds = 7000;
        o4.Listener.MaxUdpResponseSize = 8000;
        Assert.IsTrue(validator.Validate(null, o4).Failed);
    }

    [TestMethod]
    public void OptionsValidator_ResolutionAndSelfLoopForwarderChecks()
    {
        var validator = new DnsServerOptionsValidator();

        DnsServerOptions o1 = Valid();
        o1.Resolution.Mode = (DnsResolutionMode)999;
        o1.Resolution.QueryBudget = TimeSpan.Zero;
        o1.Resolution.MaxCnameDepth = 200;
        o1.Resolution.MaxDelegationHops = 0;
        o1.Resolution.MaxNsResolutionDepth = 64;
        o1.Resolution.UnreachableZoneCacheTtl = TimeSpan.FromDays(40);
        o1.Resolution.MaxUnreachableZoneCacheEntries = 10;
        ValidateOptionsResult r1 = validator.Validate(null, o1);
        Assert.IsTrue(r1.Failed);
        Assert.IsTrue(r1.Failures!.Count() >= 7);

        // PredefinedUpstream with only IPv6 when IPv6 disabled
        DnsServerOptions o2 = Valid();
        o2.EnableIPv6 = false;
        o2.Resolution.Mode = DnsResolutionMode.PredefinedUpstream;
        o2.Resolution.UpstreamForwarders = ["[2001:db8::1]:53"];
        ValidateOptionsResult r2 = validator.Validate(null, o2);
        Assert.IsTrue(r2.Failed);
        StringAssert.Contains(r2.FailureMessage, "IPv4");

        // Self-loop, unspecified, and hostname endpoints rejected
        DnsServerOptions o3 = Valid();
        o3.Listener.BindHost = "127.0.0.1";
        o3.Listener.UdpPort = 5353;
        o3.Listener.TcpPort = 5354;
        o3.Resolution.UpstreamForwarders = ["127.0.0.1:5353", "0.0.0.0:53", "dns.google:53", "255.255.255.255:53"];
        ValidateOptionsResult r3 = validator.Validate(null, o3);
        Assert.IsTrue(r3.Failed);
        Assert.IsTrue(r3.Failures!.Count() >= 4);

        // BindHost = 0.0.0.0 matching IPv4 forwarder on same port
        DnsServerOptions o4 = Valid();
        o4.Listener.BindHost = "0.0.0.0";
        o4.Listener.UdpPort = 5353;
        o4.Resolution.UpstreamForwarders = ["198.51.100.1:5353"];
        Assert.IsTrue(validator.Validate(null, o4).Failed);
    }

    [TestMethod]
    public void OptionsValidator_UpstreamRetryThrottleKeepAliveAndDnssecBounds()
    {
        var validator = new DnsServerOptionsValidator();
        DnsServerOptions o = Valid();

        o.Upstream.TcpConnectTimeout = TimeSpan.Zero;
        o.Upstream.QueryTimeout = TimeSpan.FromDays(40);
        o.Upstream.Retry.MaxRetries = 25;
        o.Upstream.Retry.BaseDelay = TimeSpan.FromSeconds(5);
        o.Upstream.Retry.MaxDelay = TimeSpan.FromSeconds(1);
        o.Upstream.Retry.BackoffBaseDuration = TimeSpan.FromSeconds(10);
        o.Upstream.Retry.BackoffMaxDuration = TimeSpan.FromSeconds(2);
        o.Upstream.Retry.TcpRejectionThreshold = 0;
        o.Upstream.Retry.TcpRejectionCooldown = TimeSpan.FromSeconds(-1);
        o.Upstream.Retry.TcpEstablishmentFailureThreshold = 0;
        o.Upstream.Retry.TcpEstablishmentBanDuration = TimeSpan.FromDays(31);
        o.Upstream.Retry.TcpEstablishmentPermanentDisableCycles = -1;

        o.Upstream.Throttle.MaxGlobalRpm = -1;
        o.Upstream.Throttle.MaxBackgroundRpm = -1;
        o.Upstream.Throttle.MaxConcurrentRequests = 10;
        o.Upstream.Throttle.ReservedLiveConcurrency = 10;
        o.Upstream.Throttle.AdaptiveMinMultiplier = 0.01;
        o.Upstream.Throttle.AdaptiveDecayFactor = 0.99;
        o.Upstream.Throttle.AdaptiveRecoveryStep = 0.9;
        o.Upstream.Throttle.HighLatencyThresholdMs = 0;
        o.Upstream.Throttle.ClientQuietWindow = TimeSpan.FromSeconds(-1);
        o.Upstream.Throttle.StatisticalEpochDuration = TimeSpan.FromMilliseconds(500);
        o.Upstream.Throttle.StatisticalMinSamplesPerEpoch = 0;
        o.Upstream.Throttle.StatisticalMinAdaptiveRpm = 0;
        o.Upstream.Throttle.StatisticalFailurePenaltyExponent = double.NaN;

        o.Upstream.KeepAlive.IdleTimeout = TimeSpan.Zero;
        o.Upstream.KeepAlive.MinAdaptiveIdleTimeout = TimeSpan.FromSeconds(5);
        o.Upstream.KeepAlive.ProbeInterval = TimeSpan.FromDays(31);
        o.Upstream.KeepAlive.MinAdaptiveProbeInterval = TimeSpan.Zero;
        o.Upstream.KeepAlive.AdaptiveShrinkFactor = 0.1;
        o.Upstream.KeepAlive.SocketKeepAliveTime = TimeSpan.FromHours(48);
        o.Upstream.KeepAlive.SocketKeepAliveInterval = TimeSpan.FromHours(2);
        o.Upstream.KeepAlive.SocketKeepAliveRetryCount = 0;
        o.Upstream.KeepAlive.DsoUnsupportedCacheTtl = TimeSpan.FromSeconds(-1);

        o.Dnssec.ClockSkewSeconds = 999999;
        o.Dnssec.MaxNsec3Iterations = 5000;
        o.Dnssec.MaxZoneTrustCacheEntries = 5;
        o.Dnssec.ChainFetchTimeout = TimeSpan.Zero;

        ValidateOptionsResult res = validator.Validate(null, o);
        Assert.IsTrue(res.Failed);
        Assert.IsTrue(res.Failures!.Count() >= 30);

        DnsServerOptions negConc = Valid();
        negConc.Upstream.Throttle.MaxConcurrentRequests = -1;
        negConc.Upstream.Throttle.ReservedLiveConcurrency = -1;
        Assert.IsTrue(validator.Validate(null, negConc).Failed);
    }

    [TestMethod]
    public void OptionsValidator_CachePriorityScrapingTrafficLoggingAndRoutingBounds()
    {
        var validator = new DnsServerOptionsValidator();
        DnsServerOptions o = Valid();

        o.Cache.ScrubberIntervalSeconds = 0;
        o.Cache.StatsIntervalSeconds = -1;
        o.Cache.MinRecordTtlSeconds = 9_999_999;
        o.Cache.MaxPositiveTtlSeconds = 0;
        o.Cache.MaxNegativeTtlSeconds = 10;
        o.Cache.FallbackNegativeTtlSeconds = 20;
        o.Cache.MaxRecordEntries = 100;
        o.Cache.MaxDelegationEntries = 10;
        o.Cache.LruEvictionBatchSize = 0;
        o.Cache.DomainTrackerPruneBatchSize = 0;
        o.Cache.MinTrackedDomainsCapacity = 10;
        o.Cache.ObservedQueryPruneThreshold = 10;
        o.Cache.ObservedQueryStaleDuration = TimeSpan.FromDays(40);

        o.Cache.Priority.RequestThreshold = 0;
        o.Cache.Priority.RefetchTtlPercentElapsed = 100;
        o.Cache.Priority.RefetchMaxLeadTimeSeconds = 0;
        o.Cache.Priority.MaxConcurrentRefreshes = 0;
        o.Cache.Priority.MaxRefreshesPerMinute = -1;
        o.Cache.Priority.MaxRefreshTargetsPerCycle = -1;
        o.Cache.Priority.RefreshJitterMaxPercent = 50;
        o.Cache.Priority.RefreshMissingCooldown = TimeSpan.FromSeconds(-1);
        o.Cache.Priority.RefreshHistoryRetention = TimeSpan.FromDays(40);
        o.Cache.Priority.PersistInterval = TimeSpan.FromSeconds(-1);
        o.Cache.Priority.FilePath = "  ";
        o.Cache.Priority.MaxObservedQueryTypesPerDomain = 5;
        o.Cache.Priority.MaxObservedQueryTypesForPriorityDomain = 2;

        o.Cache.Scraping.Timeout = TimeSpan.Zero;
        o.Cache.Scraping.MaxRequestsPerUpstreamPerMinute = -1;
        o.Cache.Scraping.MaxConsecutiveFailures = 0;
        o.Cache.Scraping.FailureDeferralDuration = TimeSpan.FromDays(31);
        o.Cache.Scraping.QueueCapacity = -1;
        o.Cache.Scraping.StartupInitialDelay = TimeSpan.FromSeconds(-1);
        o.Cache.Scraping.MaxDomainsPerMinute = -1;
        o.Cache.Scraping.MaxConcurrentDomains = 0;
        o.Cache.Scraping.MaxTypeWorkersPerDomain = 0;
        o.Cache.Scraping.MaxPrimaryTypeFailures = 0;
        o.Cache.Scraping.MaxSecondaryTypeFailures = 0;
        o.Cache.Scraping.DedupWindow = TimeSpan.FromDays(31);
        o.Cache.Scraping.Types = ["OPT", "ANY", "NOTATYPE"];

        o.TrafficProtection.EwmaWindowSeconds = 0.5;
        o.TrafficProtection.ClientBurstQpsThreshold = 0;
        o.TrafficProtection.ClientErrorRatioThreshold = 0.01;
        o.TrafficProtection.MaxMalformedPacketsPerClientWindow = 0;
        o.TrafficProtection.MalformedClientMuteDuration = TimeSpan.FromDays(31);
        o.TrafficProtection.WaterTortureSubdomainRateThreshold = double.PositiveInfinity;
        o.TrafficProtection.WaterTortureFailureRatioThreshold = 2.0;
        o.TrafficProtection.WaterTortureDampenDuration = TimeSpan.FromSeconds(-1);
        o.TrafficProtection.DomainFailureStreakThreshold = 0;
        o.TrafficProtection.DomainFailureBaseCooldown = TimeSpan.FromSeconds(10);
        o.TrafficProtection.DomainFailureMaxCooldown = TimeSpan.FromSeconds(2);
        o.TrafficProtection.MaxTrackedClients = 10;
        o.TrafficProtection.MaxTrackedZonesAndDomains = 10;

        o.Logging.TelemetryIntervalSeconds = -1;
        o.Logging.UpstreamStatsIntervalSeconds = -1;
        o.Logging.TopUpstreamServersLimit = 0;
        o.Logging.LogChannelCapacity = 10;

        o.Routing.Rules =
        [
            null!,
            new DnsRoutingRuleOptions { Zone = "", Nameservers = [] },
            new DnsRoutingRuleOptions { Zone = "10.0.0.0/99", Nameservers = ["10.0.0.1:53"] },
            new DnsRoutingRuleOptions { Zone = "10.0.0.5", Nameservers = ["10.0.0.1:53"] },
            new DnsRoutingRuleOptions { Zone = new string('a', 70) + ".com", Nameservers = ["bad-ep"] }
        ];

        ValidateOptionsResult res = validator.Validate(null, o);
        Assert.IsTrue(res.Failed);
        Assert.IsTrue(res.Failures!.Count() >= 45);

        // Empty scraping types list
        DnsServerOptions emptyTypes = Valid();
        emptyTypes.Cache.Scraping.Types = [];
        Assert.IsTrue(validator.Validate(null, emptyTypes).Failed);
    }

    [TestMethod]
    public void TryParseUpstreamIpEndPoint_AllSyntaxesAndInvalidCases()
    {
        Assert.IsTrue(DnsServerOptionsValidator.TryParseUpstreamIpEndPoint("1.1.1.1", out var ep1));
        Assert.AreEqual(53, ep1!.Port);
        Assert.IsTrue(DnsServerOptionsValidator.TryParseUpstreamIpEndPoint("1.1.1.1:853", out var ep2));
        Assert.AreEqual(853, ep2!.Port);
        Assert.IsTrue(DnsServerOptionsValidator.TryParseUpstreamIpEndPoint("[::1]", out var ep3));
        Assert.AreEqual(53, ep3!.Port);
        Assert.IsTrue(DnsServerOptionsValidator.TryParseUpstreamIpEndPoint("[2001:db8::1]:5353", out var ep4));
        Assert.AreEqual(5353, ep4!.Port);
        Assert.IsTrue(DnsServerOptionsValidator.TryParseUpstreamIpEndPoint("::ffff:192.0.2.1", out var ep5));
        Assert.AreEqual(System.Net.Sockets.AddressFamily.InterNetwork, ep5!.AddressFamily);

        Assert.IsFalse(DnsServerOptionsValidator.TryParseUpstreamIpEndPoint("", out _));
        Assert.IsFalse(DnsServerOptionsValidator.TryParseUpstreamIpEndPoint("[", out _));
        Assert.IsFalse(DnsServerOptionsValidator.TryParseUpstreamIpEndPoint("[]", out _));
        Assert.IsFalse(DnsServerOptionsValidator.TryParseUpstreamIpEndPoint("[1.2.3.4]:53", out _));
        Assert.IsFalse(DnsServerOptionsValidator.TryParseUpstreamIpEndPoint("[::1]53", out _));
        Assert.IsFalse(DnsServerOptionsValidator.TryParseUpstreamIpEndPoint("[::1]:0", out _));
        Assert.IsFalse(DnsServerOptionsValidator.TryParseUpstreamIpEndPoint("[::1]:99999", out _));
        Assert.IsFalse(DnsServerOptionsValidator.TryParseUpstreamIpEndPoint("example.com:53", out _));
        Assert.IsFalse(DnsServerOptionsValidator.TryParseUpstreamIpEndPoint("1.1.1.1:99999", out _));
        Assert.IsFalse(DnsServerOptionsValidator.TryParseUpstreamIpEndPoint("1.1.1.1:abc", out _));
        Assert.IsFalse(DnsServerOptionsValidator.TryParseUpstreamIpEndPoint("1:2:3:bad", out _));
    }

    [TestMethod]
    public void DnsCliParser_ExhaustiveFlagsAndErrorPaths()
    {
        Assert.IsTrue(DnsCliParser.TryParseCliOverrides(
            ["--verbose", "--request-logging", "--log-file=/tmp/dns-test.log", "--test", "--timeout", "1h"],
            out CliOverrides cli1,
            out string? err1), err1);
        Assert.IsTrue(cli1.Verbose);
        Assert.AreEqual(true, cli1.EnableRequestLogging);
        Assert.AreEqual("/tmp/dns-test.log", cli1.LogFilePath);
        Assert.AreEqual(TimeSpan.FromHours(1), cli1.TestTimeout);

        Assert.IsTrue(DnsCliParser.TryParseCliOverrides(
            ["--request-logging=false", "--log-file", "audit.log", "--test", "--timeout=500ms"],
            out CliOverrides cli2,
            out string? err2), err2);
        Assert.AreEqual(false, cli2.EnableRequestLogging);
        Assert.AreEqual("audit.log", cli2.LogFilePath);
        Assert.AreEqual(TimeSpan.FromMilliseconds(500), cli2.TestTimeout);

        // Bare seconds
        Assert.IsTrue(DnsCliParser.TryParseFlexibleTimeout("42", out TimeSpan bare));
        Assert.AreEqual(TimeSpan.FromSeconds(42), bare);
        Assert.IsTrue(DnsCliParser.TryParseFlexibleTimeout("1.5m", out TimeSpan mins));
        Assert.AreEqual(TimeSpan.FromSeconds(90), mins);
        Assert.IsFalse(DnsCliParser.TryParseFlexibleTimeout("999999999999h", out _));
        Assert.IsFalse(DnsCliParser.TryParseFlexibleTimeout("NaNs", out _));
        Assert.IsFalse(DnsCliParser.TryParseFlexibleTimeout("not-a-duration", out _));

        // Every error branch
        Assert.IsFalse(DnsCliParser.TryParseCliOverrides(["--request-logging=maybe"], out _, out _));
        Assert.IsFalse(DnsCliParser.TryParseCliOverrides(["--host="], out _, out _));
        Assert.IsFalse(DnsCliParser.TryParseCliOverrides(["--udp-port"], out _, out _));
        Assert.IsFalse(DnsCliParser.TryParseCliOverrides(["--udp-port=0"], out _, out _));
        Assert.IsFalse(DnsCliParser.TryParseCliOverrides(["--tcp-port=abc"], out _, out _));
        Assert.IsFalse(DnsCliParser.TryParseCliOverrides(["--mode="], out _, out _));
        Assert.IsFalse(DnsCliParser.TryParseCliOverrides(["--upstream", "   "], out _, out _));
        Assert.IsFalse(DnsCliParser.TryParseCliOverrides(["--upstream="], out _, out _));
        Assert.IsFalse(DnsCliParser.TryParseCliOverrides(["--test", "--timeout=0s"], out _, out _));
        Assert.IsFalse(DnsCliParser.TryParseCliOverrides(["--test", "--timeout=48h"], out _, out _));
        Assert.IsFalse(DnsCliParser.TryParseCliOverrides(["--test", "--timeout=bogus"], out _, out _));
        Assert.IsFalse(DnsCliParser.TryParseCliOverrides(["--log-file", "   "], out _, out _));
        Assert.IsFalse(DnsCliParser.TryParseCliOverrides(["--log-file"], out _, out _));

        // FilterHostArgs leaves unknown args and drops inline/separate DNS flags cleanly
        string[] filtered = DnsCliParser.FilterHostArgs([
            "--verbose", "--request-logging=true", "--host", "--keep-me",
            "--udp-port=53", "--log-file", "x.log", "positional"
        ]);
        CollectionAssert.AreEqual(new[] { "--keep-me", "positional" }, filtered);
    }

    [TestMethod]
    public async Task AddDnsServerServices_RegistersFullDiGraphWithoutBindingSockets()
    {
        var services = new ServiceCollection();
        IConfiguration config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["DnsServer:EnableIPv6"] = "false",
                ["DnsServer:Listener:BindHost"] = "127.0.0.1",
                ["DnsServer:Listener:UdpPort"] = "5353",
                ["DnsServer:Listener:TcpPort"] = "5353",
                ["DnsServer:Resolution:Mode"] = "PredefinedUpstream",
                ["DnsServer:Resolution:UpstreamForwarders:0"] = "198.51.100.1:53"
            })
            .Build();

        services.AddSingleton(config);
        services.AddLogging();
        services.AddSingleton<Microsoft.Extensions.Hosting.IHostApplicationLifetime>(new FakeHostApplicationLifetime());
        var runtime = new DnsServerRuntimeControl(
            IsTestMode: false,
            TestTimeout: null,
            LogFilePath: null,
            EnableRequestLogging: false);

        services.AddDnsServerServices(runtime, o => o.Cache.MaxRecordEntries = 6000);

        Assert.ThrowsException<ArgumentNullException>(() =>
            DnsServerServiceCollectionExtensions.AddDnsServerServices(null!, runtime));
        Assert.ThrowsException<ArgumentNullException>(() =>
            services.AddDnsServerServices(null!));

        await using ServiceProvider sp = services.BuildServiceProvider();
        Assert.IsNotNull(sp.GetRequiredService<IValidateOptions<DnsServerOptions>>());
        Assert.IsNotNull(sp.GetRequiredService<INetworkTransportFactory>());
        Assert.IsNotNull(sp.GetRequiredService<DnsRoutingMatcher>());
        Assert.IsNotNull(sp.GetRequiredService<IDnsRecordCache>());
        Assert.IsNotNull(sp.GetRequiredService<DnssecValidationOptions>());
        Assert.IsNotNull(sp.GetRequiredService<IDnssecValidator>());
        Assert.IsNotNull(sp.GetRequiredService<UpstreamServerHealthManager>());
        Assert.IsNotNull(sp.GetRequiredService<DnsTrafficAnomalyModeler>());
        Assert.IsNotNull(sp.GetRequiredService<IDnsTcpConnectionPool>());
        Assert.IsNotNull(sp.GetRequiredService<UpstreamTransportExecutor>());
        Assert.IsNotNull(sp.GetRequiredService<IDnsRecursiveResolver>());
        Assert.AreEqual(6000, sp.GetRequiredService<IOptions<DnsServerOptions>>().Value.Cache.MaxRecordEntries);
        Assert.AreEqual(3, sp.GetServices<IHostedService>().Count());
    }

    private sealed class FakeHostApplicationLifetime : IHostApplicationLifetime
    {
        public CancellationToken ApplicationStarted => CancellationToken.None;
        public CancellationToken ApplicationStopping => CancellationToken.None;
        public CancellationToken ApplicationStopped => CancellationToken.None;
        public void StopApplication() { }
    }
}
