#nullable enable

using System.IO;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Hosting;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace InfinityOfficialNetwork.Utilities.DnsServer;

/// <summary>
/// Application entry point configuring .NET 10 Generic Host Dependency Injection, configuration precedence
/// (<c>appsettings.json</c> &lt; environment variables &lt; CLI overrides), strict CLI parsing, scoped console logging,
/// and core DNS hosted services registered via <see cref="DnsServerServiceCollectionExtensions.AddDnsServerServices"/>.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Bootstraps the DNS server runtime cleanly under standard .NET 10 and NativeAOT environments
/// with explicit validation of CLI flags and configuration bindings before socket binding occurs.
/// </para>
/// <para>
/// <b>Contract:</b> Returns <c>0</c> on clean exit and <c>1</c> on invalid CLI arguments, options validation failures,
/// socket permission errors, or unhandled fatal host exceptions. All lifecycle logs carry an <c>Internal</c> scope.
/// </para>
/// </remarks>
internal static partial class Program
{
#if DEBUG
    private const string BuildModeName = "DEBUG";
#else
    private const string BuildModeName = "RELEASE";
#endif

    /// <summary>
    /// Configures and executes the DNS server Generic Host asynchronously until termination.
    /// </summary>
    /// <param name="args">Command-line arguments passed to the executable.</param>
    /// <returns>Process exit code (<c>0</c> for normal shutdown, <c>1</c> on configuration or fatal startup error).</returns>
    public static async Task<int> Main(string[] args)
    {
        if (!DnsCliParser.TryParseCliOverrides(args, out CliOverrides cli, out string? cliError))
        {
            Console.Error.WriteLine($"CLI configuration error: {cliError}");
            return 1;
        }

        string[] hostArgs = DnsCliParser.FilterHostArgs(args);
        HostApplicationBuilder builder = Host.CreateApplicationBuilder(hostArgs);

        // Insert AppContext.BaseDirectory appsettings.json BEFORE environment variables and CLI sources
        // only when it differs from ContentRootPath/appsettings.json so Env Vars and CLI always take precedence.
        string contentSettingsPath = Path.GetFullPath(Path.Combine(builder.Environment.ContentRootPath, "appsettings.json"));
        string baseSettingsPath = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "appsettings.json"));
        if (!string.Equals(contentSettingsPath, baseSettingsPath, StringComparison.OrdinalIgnoreCase) &&
            File.Exists(baseSettingsPath))
        {
            int insertIndex = 0;
            for (int i = 0; i < builder.Configuration.Sources.Count; i++)
            {
                if (builder.Configuration.Sources[i] is JsonConfigurationSource)
                {
                    insertIndex = i + 1;
                }
            }

            var baseJsonSource = new JsonConfigurationSource
            {
                Path = baseSettingsPath,
                Optional = true,
                ReloadOnChange = true
            };
            baseJsonSource.ResolveFileProvider();
            builder.Configuration.Sources.Insert(insertIndex, baseJsonSource);
        }

        // Resolve early Logging + RuntimeControl settings before registering custom logger provider.
        IConfigurationSection loggingSection = builder.Configuration.GetSection("DnsServer:Logging");
        bool configEnableReqLog = loggingSection.GetValue<bool?>("EnableRequestLogging") ?? true;
        bool configVerbose = loggingSection.GetValue<bool?>("Verbose") ?? false;
        int configLogChannelCapacity = loggingSection.GetValue<int?>("LogChannelCapacity") ?? 10_000;

        bool effectiveEnableRequestLogging = cli.EnableRequestLogging ?? configEnableReqLog;
        bool effectiveVerbose = cli.Verbose || configVerbose;
        TimeSpan? effectiveTestTimeout = cli.TestMode ? (cli.TestTimeout ?? TimeSpan.FromMinutes(3)) : null;

        string? effectiveLogFilePath = cli.LogFilePath;
        if (cli.TestMode && string.IsNullOrWhiteSpace(effectiveLogFilePath))
        {
            effectiveLogFilePath = Path.Combine(
                "public",
                "assets",
                "aistudio",
                $"test-run-{DateTime.UtcNow:yyyyMMdd-HHmmss}.log");
        }

        var runtimeControl = new DnsServerRuntimeControl(
            cli.TestMode,
            effectiveTestTimeout,
            effectiveLogFilePath,
            effectiveEnableRequestLogging);

        // Configure custom scoped console + optional file logger honoring EnableRequestLogging.
        builder.Logging.ClearProviders();
        DnsServerLoggerProvider loggerProvider;
        try
        {
            loggerProvider = new DnsServerLoggerProvider(runtimeControl, configLogChannelCapacity);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            Console.Error.WriteLine($"Failed to initialize log provider (LogFile='{effectiveLogFilePath ?? "none"}'): {ex.Message}");
            return 1;
        }
        using DnsServerLoggerProvider ownedLoggerProvider = loggerProvider;
        builder.Logging.AddProvider(loggerProvider);

#if DEBUG
        builder.Logging.SetMinimumLevel(effectiveVerbose ? LogLevel.Trace : LogLevel.Debug);
#else
        builder.Logging.SetMinimumLevel(effectiveVerbose ? LogLevel.Debug : LogLevel.Information);
#endif
        builder.Logging.AddFilter("Microsoft", LogLevel.Warning);
        builder.Logging.AddFilter("System", LogLevel.Warning);

        // Wire all DNS server services, networking factory, resolver, cache, and hosted services.
        builder.Services.AddDnsServerServices(runtimeControl, opts =>
        {
            if (cli.Verbose) opts.Logging.Verbose = true;
            if (cli.EnableRequestLogging.HasValue) opts.Logging.EnableRequestLogging = cli.EnableRequestLogging.Value;
            if (!string.IsNullOrWhiteSpace(cli.Host)) opts.Listener.BindHost = cli.Host;
            if (cli.UdpPort.HasValue) opts.Listener.UdpPort = cli.UdpPort.Value;
            if (cli.TcpPort.HasValue) opts.Listener.TcpPort = cli.TcpPort.Value;
            if (cli.Mode.HasValue) opts.Resolution.Mode = cli.Mode.Value;
            if (cli.UpstreamServers is not null) opts.Resolution.UpstreamForwarders = cli.UpstreamServers;
        });

        IHost host = builder.Build();
        ILogger logger = host.Services.GetRequiredService<ILoggerFactory>()
            .CreateLogger("InfinityOfficialNetwork.Utilities.DnsServer.Program");

        using IDisposable? mainScope = logger.BeginScope(new DnsLogScope(
            ("ScopeType", "Internal"),
            ("InternalScope", "Program.Main"),
            ("Service", nameof(Program))));

        try
        {
            // Force options validation up front and log startup parameters under the Internal main scope.
            DnsServerOptions opts = host.Services.GetRequiredService<IOptions<DnsServerOptions>>().Value;
            string upstreamSummary = opts.Resolution.Mode == DnsResolutionMode.PredefinedUpstream
                ? string.Join(", ", opts.Resolution.UpstreamForwarders)
                : "IANA-Root-Hints";

            string transportLabel = opts.Upstream.EnableUdp
                ? "Strict-UDP-First+TCP-On-Demand"
                : "TCP-Only";

            Log_ServerStarting(
                logger,
                opts.Listener.BindHost,
                opts.Listener.UdpPort,
                opts.Listener.BindHost,
                opts.Listener.TcpPort,
                opts.Resolution.Mode,
                upstreamSummary,
                opts.Routing.Rules.Count,
                opts.EnableIPv6,
                transportLabel,
                opts.Upstream.Retry.MaxRetries,
                opts.Dnssec.Enabled,
                opts.Cache.MaximizeNamespaceResponses,
                opts.Cache.Priority.RequestThreshold,
                opts.Cache.Priority.RefetchTtlPercentElapsed,
                opts.Cache.Priority.RefetchMaxLeadTimeSeconds,
                opts.Cache.Scraping.MaxRequestsPerUpstreamPerMinute,
                opts.Cache.ScrubberIntervalSeconds,
                opts.Cache.StatsIntervalSeconds,
                opts.Cache.MinRecordTtlSeconds,
                opts.Cache.MaxRecordEntries,
                opts.Cache.FallbackNegativeTtlSeconds,
                opts.Upstream.KeepAlive.EnableSocketKeepAlive,
                opts.Upstream.KeepAlive.EnableDsoProbe,
                opts.TrafficProtection.Enabled,
                opts.Logging.Verbose,
                opts.Logging.EnableRequestLogging,
                opts.Resolution.MinimalResponses,
                opts.Resolution.EnableSpecialUseLocalDomains,
                opts.Security.AllowPrivateNameserverIps,
                opts.Security.AllowLoopbackNameserverIps,
                runtimeControl.IsTestMode,
                runtimeControl.TestTimeout?.ToString() ?? "none",
                runtimeControl.LogFilePath ?? "none",
                BuildModeName);

            await host.RunAsync();
            Log_ServerExitedCleanly(logger);
            return 0;
        }
        catch (OptionsValidationException ex)
        {
            Log_InvalidConfiguration(logger, ex, string.Join("; ", ex.Failures));
            return 1;
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.AccessDenied)
        {
            Log_PermissionDeniedBinding(logger, ex, ex.SocketErrorCode);
            return 1;
        }
        catch (Exception ex)
        {
            Log_FatalServerError(logger, ex, ex.GetType().Name, ex.Message);
            return 1;
        }
        finally
        {
            if (host is IAsyncDisposable asyncDisposable)
            {
                await asyncDisposable.DisposeAsync();
            }
            else
            {
                host.Dispose();
            }
        }
    }

    /// <summary>Logs server startup configuration and active feature parameters.</summary>
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Starting DnsServer on UDP {UdpBindHost}:{UdpPort} and TCP {TcpBindHost}:{TcpPort} " +
                  "(ResolutionMode={ResolutionMode}, Upstream={Upstream}, RoutingRules={RoutingRules}, EnableIPv6={EnableIPv6}, UpstreamTransport={UpstreamTransport}, " +
                  "MaxRetries={MaxRetries}, Dnssec={DnssecValidation}, MaximizeNamespace={MaximizeNamespace}, " +
                  "PriorityThreshold={PriorityThreshold}, PriorityRefetch={PriorityRefetchPct}%/{PriorityRefetchLead}s, ScrapeRpmPerUpstream={ScrapeRpm}, ScrubberInterval={ScrubberInterval}s, CacheStatsInterval={CacheStatsInterval}s, " +
                  "MinTtl={MinTtl}s, MaxCacheEntries={MaxCacheEntries}, FallbackNegTtl={FallbackNegTtl}s, SocketKeepAlive={SocketKeepAlive}, KeepAliveDso={DsoKeepAlive}, " +
                  "TrafficProtection={TrafficProtectionEnabled}, Verbose={Verbose}, RequestLogging={RequestLogging}, MinimalResponses={MinimalResponses}, " +
                  "SpecialUseLocalDomains={SpecialUse}, AllowPrivateNs={AllowPrivate}, AllowLoopbackNs={AllowLoopback}, " +
                  "TestMode={TestMode}, TestTimeout={TestTimeout}, LogFile={LogFile}, BuildMode={BuildMode})")]
    private static partial void Log_ServerStarting(
        ILogger logger,
        string udpBindHost,
        int udpPort,
        string tcpBindHost,
        int tcpPort,
        DnsResolutionMode resolutionMode,
        string upstream,
        int routingRules,
        bool enableIPv6,
        string upstreamTransport,
        int maxRetries,
        bool dnssecValidation,
        bool maximizeNamespace,
        int priorityThreshold,
        int priorityRefetchPct,
        int priorityRefetchLead,
        int scrapeRpm,
        int scrubberInterval,
        int cacheStatsInterval,
        uint minTtl,
        int maxCacheEntries,
        uint fallbackNegTtl,
        bool socketKeepAlive,
        bool dsoKeepAlive,
        bool trafficProtectionEnabled,
        bool verbose,
        bool requestLogging,
        bool minimalResponses,
        bool specialUse,
        bool allowPrivate,
        bool allowLoopback,
        bool testMode,
        string testTimeout,
        string logFile,
        string buildMode);

    /// <summary>Logs clean shutdown exit of the DNS server host.</summary>
    [LoggerMessage(Level = LogLevel.Information, Message = "DNS server host exited cleanly.")]
    private static partial void Log_ServerExitedCleanly(ILogger logger);

    /// <summary>Logs fatal startup configuration validation failures.</summary>
    [LoggerMessage(Level = LogLevel.Critical, Message = "Invalid DNS server configuration: {Failures}")]
    private static partial void Log_InvalidConfiguration(ILogger logger, Exception ex, string failures);

    /// <summary>Logs fatal OS socket permission failure when binding DNS ports.</summary>
    [LoggerMessage(
        Level = LogLevel.Critical,
        Message = "Permission denied binding DNS port ({ErrorCode}). Run as Administrator/root or grant CAP_NET_BIND_SERVICE.")]
    private static partial void Log_PermissionDeniedBinding(ILogger logger, Exception ex, SocketError errorCode);

    /// <summary>Logs unhandled fatal host exception prior to shutdown.</summary>
    [LoggerMessage(Level = LogLevel.Critical, Message = "Fatal DNS server error ({ExceptionType}): {Message}")]
    private static partial void Log_FatalServerError(ILogger logger, Exception ex, string exceptionType, string message);
}
