#nullable enable

using System.Reflection;
using InfinityOfficialNetwork.Utilities.DnsServer.Hosting;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using Microsoft.Extensions.Logging;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Unit;

[TestClass]
public sealed class LoggingComprehensiveTests
{
    [TestMethod]
    public void DnsRequestContextAccessor_NestedPushDeltaAndIdempotentPop()
    {
        ILogger logger = new LoggerFactory().CreateLogger("TestCat");

        Assert.IsNull(DnsRequestContextAccessor.CurrentScopeObject);
        Assert.IsFalse(DnsRequestContextAccessor.IsCurrentScopeRequest);
        Assert.IsFalse(DnsRequestContextAccessor.IsCurrentScopeQueryRelated);

        IDisposable outer = DnsRequestContextAccessor.Push(
            logger,
            ("ScopeType", "Internal"),
            ("InternalScope", "DnsCacheScrubber.DomainScrape"));
        Assert.IsTrue(DnsRequestContextAccessor.IsCurrentScopeQueryRelated);
        Assert.IsFalse(DnsRequestContextAccessor.IsCurrentScopeRequest);
        Assert.AreEqual("Internal", DnsRequestContextAccessor.GetValue("ScopeType"));

        using (DnsRequestContextAccessor.PushWithLoggerDelta(
            logger,
            [("QName", "example.com"), ("QType", "AAAA")],
            ("ScopeType", "Request"),
            ("RequestId", "req-1")))
        {
            Assert.IsTrue(DnsRequestContextAccessor.IsCurrentScopeRequest);
            Assert.AreEqual("example.com", DnsRequestContextAccessor.GetValue("QName"));
            Assert.AreEqual("req-1", DnsRequestContextAccessor.GetValue("RequestId"));
        }

        Assert.IsFalse(DnsRequestContextAccessor.IsCurrentScopeRequest);
        Assert.IsNull(DnsRequestContextAccessor.GetValue("QName"));

        // Pop idempotency
        outer.Dispose();
        outer.Dispose();
        Assert.IsNull(DnsRequestContextAccessor.CurrentScopeObject);
    }

    [TestMethod]
    public void DnsLogConsoleFormatter_RendersAllLevelsKeywordsScopesAndExceptions()
    {
        Type providerType = typeof(DnsServerLoggerProvider);
        MethodInfo renderPlain = providerType.GetMethod("RenderPlainEntry", BindingFlags.NonPublic | BindingFlags.Static)!;
        MethodInfo renderColored = providerType.GetMethod("RenderColoredEntry", BindingFlags.NonPublic | BindingFlags.Static)!;
        Type scopeEntryType = providerType.GetNestedType("ScopeEntry", BindingFlags.NonPublic)!;

        Array scopeList = Array.CreateInstance(scopeEntryType, 2);
        ConstructorInfo scopeCtor = scopeEntryType.GetConstructors()[0];
        var scopePairs = new List<KeyValuePair<string, object?>>
        {
            new("ScopeType", "Request"),
            new("QName", "example.com"),
            new("QType", "HTTPS")
        };
        scopeList.SetValue(scopeCtor.Invoke(["ScopeType=Request QName: 'example.com' Arr=[1, 2] QType=HTTPS", scopePairs]), 0);
        scopeList.SetValue(scopeCtor.Invoke(["ScopeType=Internal", null]), 1);

        var typedScopes = Activator.CreateInstance(typeof(List<>).MakeGenericType(scopeEntryType))!;
        MethodInfo addMethod = typedScopes.GetType().GetMethod("Add")!;
        addMethod.Invoke(typedScopes, [scopeList.GetValue(0)]);
        addMethod.Invoke(typedScopes, [scopeList.GetValue(1)]);

        var statePairs = new List<KeyValuePair<string, object?>>
        {
            new("{OriginalFormat}", "ignored"),
            new("Status", "NOERROR"),
            new("NullVal", null),
            new("Latency", 12.5)
        };

        string exText = "System.InvalidOperationException: Boom\n   at MyApp.Foo() in bar.cs:line 1\n--- End of stack trace ---\n";
        DateTimeOffset ts = DateTimeOffset.Now;

        foreach (LogLevel lvl in new[] { LogLevel.Trace, LogLevel.Debug, LogLevel.Information, LogLevel.Warning, LogLevel.Error, LogLevel.Critical, LogLevel.None })
        {
            string plain = (string)renderPlain.Invoke(null, [
                ts, lvl, "InfinityOfficialNetwork.DnsServer", new EventId(42),
                typedScopes, "NOERROR NXDOMAIN SERVFAIL BOGUS SECURE AAAA HTTPS 192.0.2.1 12ms 5s 2m 1h (true, false)", exText
            ])!;
            Assert.IsTrue(plain.Contains("[42]", StringComparison.Ordinal));
            Assert.IsTrue(plain.Contains("Boom", StringComparison.Ordinal));

            string colored = (string)renderColored.Invoke(null, [
                ts, lvl, lvl == LogLevel.Debug ? "BareCategory" : "Ns.DnsServer", new EventId(7),
                typedScopes, statePairs, "NOERROR NXDOMAIN NODATA CACHE_HIT CACHE_MISS INSECURE TIMEOUT REFUSED FORMERR FAILED AAAA CNAME DNSKEY RRSIG HTTPS SVCB TXT SOA PTR SRV MX NS DS 12.5ms 3s 192.0.2.1; [ok] (x) | true false", exText
            ])!;
            Assert.IsTrue(colored.Contains("\x1b[", StringComparison.Ordinal));
            Assert.IsTrue(colored.Contains("Boom", StringComparison.Ordinal));
        }
    }

    [TestMethod]
    public async Task DnsServerLoggerProvider_FileOutputSuppressionAndDisposeAsync()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"dns-log-test-{Guid.NewGuid():N}");
        string logFile = Path.Combine(tempDir, "audit.log");
        try
        {
            var runtime = new DnsServerRuntimeControl(
                IsTestMode: false,
                TestTimeout: null,
                LogFilePath: logFile,
                EnableRequestLogging: false);

            await using (var provider = new DnsServerLoggerProvider(runtime, channelCapacity: 100))
            {
                provider.SetScopeProvider(new LoggerExternalScopeProvider());

                ILogger opLogger = provider.CreateLogger("InfinityOfficialNetwork.Utilities.DnsServer.Hosting.DnsServerHost");
                ILogger queryCatLogger = provider.CreateLogger("InfinityOfficialNetwork.Utilities.DnsServer.Resolution.DnsRecursiveResolver");

                // Operational log written even when request logging disabled
                opLogger.LogInformation("OPERATIONAL_BANNER_LINE");

                // Query category suppressed
                queryCatLogger.LogInformation("SUPPRESSED_QUERY_CAT");

                // Query scope suppressed
                using (opLogger.BeginScope(new Dictionary<string, object?> { ["ScopeType"] = "Request", ["QName"] = "secret.example" }))
                {
                    opLogger.LogInformation("SUPPRESSED_REQUEST_SCOPE");
                }

                // Internal scrape scope suppressed
                using (opLogger.BeginScope(new Dictionary<string, object?> { ["InternalScope"] = "DnsCacheScrubber.DomainScrape" }))
                {
                    opLogger.LogInformation("SUPPRESSED_SCRAPE_SCOPE");
                }

                // None / empty message ignored
                opLogger.Log(LogLevel.None, "IGNORED");
                opLogger.LogInformation("");

                // Exception written to file
                opLogger.LogError(new InvalidOperationException("TEST_EX"), "OP_ERROR_LINE");

                await provider.DisposeAsync();
                // Double dispose safe
                await provider.DisposeAsync();
                provider.Dispose();
            }

            string content = await File.ReadAllTextAsync(logFile);
            StringAssert.Contains(content, "OPERATIONAL_BANNER_LINE");
            StringAssert.Contains(content, "OP_ERROR_LINE");
            StringAssert.Contains(content, "TEST_EX");
            Assert.IsFalse(content.Contains("SUPPRESSED_QUERY_CAT", StringComparison.Ordinal));
            Assert.IsFalse(content.Contains("SUPPRESSED_REQUEST_SCOPE", StringComparison.Ordinal));
            Assert.IsFalse(content.Contains("SUPPRESSED_SCRAPE_SCOPE", StringComparison.Ordinal));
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
    public void DnsServerLoggerProvider_HandlesChannelBurstOverflowAndSyncDispose()
    {
        var runtime = new DnsServerRuntimeControl(false, null, LogFilePath: null, EnableRequestLogging: true);
        using var provider = new DnsServerLoggerProvider(runtime, channelCapacity: 100);
        ILogger logger = provider.CreateLogger("BurstLogger");

        for (int i = 0; i < 600; i++)
        {
            logger.LogDebug("Burst message {Index} NOERROR 10ms", i);
        }

        provider.Dispose();
        provider.Dispose(); // idempotent
    }
}
