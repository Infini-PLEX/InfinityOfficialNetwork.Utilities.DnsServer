#nullable enable

using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;
using Microsoft.Extensions.Options;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Unit;

[TestClass]
public sealed class ConfigurationAndCliTests
{
    [TestMethod]
    public void OptionsValidator_AcceptsValidDefaults()
    {
        var validator = new DnsServerOptionsValidator();
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();

        ValidateOptionsResult result = validator.Validate(null, options);
        Assert.IsTrue(result.Succeeded, result.FailureMessage);
    }

    [TestMethod]
    public void OptionsValidator_RejectsInvalidPortsAndKeepAliveBounds()
    {
        var validator = new DnsServerOptionsValidator();
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        options.Listener.UdpPort = 0;
        options.Listener.BindHost = "not-an-ip";
        options.Upstream.KeepAlive.SocketKeepAliveRetryCount = 99;
        options.Upstream.KeepAlive.ProbeInterval = TimeSpan.FromSeconds(1);
        options.Upstream.KeepAlive.MinAdaptiveProbeInterval = TimeSpan.FromSeconds(10);

        ValidateOptionsResult result = validator.Validate(null, options);
        Assert.IsTrue(result.Failed);
        Assert.IsTrue(result.Failures!.Count() >= 3);
    }

    [TestMethod]
    public void OptionsValidator_RejectsPredefinedModeWithoutForwarders()
    {
        var validator = new DnsServerOptionsValidator();
        DnsServerOptions options = FakeDnsFixtures.CreateDefaultOptions();
        options.Resolution.Mode = DnsResolutionMode.PredefinedUpstream;
        options.Resolution.UpstreamForwarders = [];

        ValidateOptionsResult result = validator.Validate(null, options);
        Assert.IsTrue(result.Failed);
    }

    [TestMethod]
    public void DnsCliParser_ParsesValidFlagsAndFiltersHostArgs()
    {
        string[] args =
        [
            "-v",
            "--host=127.0.0.2",
            "--udp-port", "5354",
            "--tcp-port=5355",
            "--mode", "PredefinedUpstream",
            "--upstream", "1.1.1.1:53, 8.8.8.8:53",
            "--test",
            "--timeout=90s",
            "--no-request-logging",
            "--urls", "http://ignored-host-arg"
        ];

        bool ok = DnsCliParser.TryParseCliOverrides(args, out CliOverrides cli, out string? error);
        Assert.IsTrue(ok, error);
        Assert.IsTrue(cli.Verbose);
        Assert.AreEqual("127.0.0.2", cli.Host);
        Assert.AreEqual(5354, cli.UdpPort);
        Assert.AreEqual(5355, cli.TcpPort);
        Assert.AreEqual(DnsResolutionMode.PredefinedUpstream, cli.Mode);
        CollectionAssert.AreEqual(new[] { "1.1.1.1:53", "8.8.8.8:53" }, cli.UpstreamServers);
        Assert.IsTrue(cli.TestMode);
        Assert.AreEqual(TimeSpan.FromSeconds(90), cli.TestTimeout);
        Assert.AreEqual(false, cli.EnableRequestLogging);

        string[] filtered = DnsCliParser.FilterHostArgs(args);
        CollectionAssert.AreEqual(new[] { "--urls", "http://ignored-host-arg" }, filtered);
    }

    [TestMethod]
    public void DnsCliParser_RejectsTimeoutWithoutTestAndInvalidPorts()
    {
        Assert.IsFalse(DnsCliParser.TryParseCliOverrides(["--timeout", "30s"], out _, out string? err1));
        StringAssert.Contains(err1, "--test");

        Assert.IsFalse(DnsCliParser.TryParseCliOverrides(["--udp-port", "70000"], out _, out _));
        Assert.IsFalse(DnsCliParser.TryParseCliOverrides(["--mode", "UnknownMode"], out _, out _));
        Assert.IsFalse(DnsCliParser.TryParseCliOverrides(["--host", "--verbose"], out _, out _));
    }

    [TestMethod]
    public void DnsCliParser_ParsesFlexibleTimeouts()
    {
        Assert.IsTrue(DnsCliParser.TryParseFlexibleTimeout("250ms", out TimeSpan ms));
        Assert.AreEqual(TimeSpan.FromMilliseconds(250), ms);
        Assert.IsTrue(DnsCliParser.TryParseFlexibleTimeout("45s", out TimeSpan sec));
        Assert.AreEqual(TimeSpan.FromSeconds(45), sec);
        Assert.IsTrue(DnsCliParser.TryParseFlexibleTimeout("2m", out TimeSpan min));
        Assert.AreEqual(TimeSpan.FromMinutes(2), min);
        Assert.IsTrue(DnsCliParser.TryParseFlexibleTimeout("00:01:15", out TimeSpan ts));
        Assert.AreEqual(TimeSpan.FromSeconds(75), ts);
    }
}
