#nullable enable

using System.Globalization;
using System.IO;
using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Caching;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Hosting;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;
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
/// and core DNS hosted services.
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
    private static readonly string[] ValueFlags = ["--host", "--udp-port", "--tcp-port", "--mode", "--upstream", "--timeout", "--log-file"];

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
        // Parse and strictly validate known DNS CLI flags before building the Generic Host.
        if (!TryParseCliOverrides(args, out CliOverrides cli, out string? cliError))
        {
            Console.Error.WriteLine($"CLI configuration error: {cliError}");
            return 1;
        }

        string[] hostArgs = FilterHostArgs(args);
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

        // Register strongly-typed DNS configuration, validator, routing matcher, health manager, transport executor, pool, cache, resolver, and hosted services.
        builder.Services
            .AddOptions<DnsServerOptions>()
            .BindConfiguration("DnsServer")
            .Configure(opts =>
            {
                if (cli.Verbose) opts.Logging.Verbose = true;
                if (cli.EnableRequestLogging.HasValue) opts.Logging.EnableRequestLogging = cli.EnableRequestLogging.Value;
                if (!string.IsNullOrWhiteSpace(cli.Host)) opts.Listener.BindHost = cli.Host;
                if (cli.UdpPort.HasValue) opts.Listener.UdpPort = cli.UdpPort.Value;
                if (cli.TcpPort.HasValue) opts.Listener.TcpPort = cli.TcpPort.Value;
                if (cli.Mode.HasValue) opts.Resolution.Mode = cli.Mode.Value;
                if (cli.UpstreamServers is not null) opts.Resolution.PredefinedUpstreamServers = cli.UpstreamServers;
            });

        builder.Services.AddSingleton(runtimeControl);
        builder.Services.AddSingleton<IValidateOptions<DnsServerOptions>, DnsServerOptionsValidator>();
        builder.Services.AddSingleton<DnsRoutingMatcher>();
        builder.Services.AddSingleton<IDnsRecordCache, DnsRecordCache>();
        builder.Services.AddSingleton<IDnssecValidator, DnssecValidator>();
        builder.Services.AddSingleton<UpstreamServerHealthManager>();
        builder.Services.AddSingleton<IDnsTcpConnectionPool, DnsTcpConnectionPool>();
        builder.Services.AddSingleton<UpstreamTransportExecutor>();
        builder.Services.AddSingleton<IDnsRecursiveResolver, DnsRecursiveResolver>();

        builder.Services.AddHostedService<DnsServerHost>();
        builder.Services.AddHostedService<DnsServerTelemetryService>();
        builder.Services.AddHostedService<DnsCacheScrubberService>();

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
                ? string.Join(", ", opts.Resolution.PredefinedUpstreamServers)
                : "IANA-Root-Hints";

            string transportLabel = opts.Upstream.EnableUdp
                ? $"UDP-{(int)Math.Round(opts.Upstream.UdpFallbackDelay.TotalMilliseconds)}ms-TCP"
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
                opts.Cache.PriorityDomainRequestThreshold,
                opts.Cache.PriorityRefetchTtlPercentElapsed,
                opts.Cache.PriorityRefetchMaxLeadTimeSeconds,
                opts.Cache.MaxScrapeRequestsPerUpstreamPerMinute,
                opts.Cache.ScrubberIntervalSeconds,
                opts.Cache.StatsIntervalSeconds,
                opts.Cache.MinRecordTtlSeconds,
                opts.Cache.MaxRecordCacheEntries,
                opts.Cache.FallbackNegativeTtlSeconds,
                opts.Upstream.KeepAlive.EnableDsoProbe,
                opts.Upstream.KeepAlive.EnableDummyQuery,
                (int)opts.Upstream.KeepAlive.DummyQueryInterval.TotalMilliseconds,
                opts.Upstream.KeepAlive.DummyQueryName,
                opts.Upstream.KeepAlive.DummyQueryType,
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
                  "MinTtl={MinTtl}s, MaxCacheEntries={MaxCacheEntries}, FallbackNegTtl={FallbackNegTtl}s, KeepAliveDso={DsoKeepAlive}, " +
                  "DummyKeepAlive={DummyKeepAlive}/{DummyIntervalMs}ms [{DummyQName} {DummyQType}], " +
                  "Verbose={Verbose}, RequestLogging={RequestLogging}, MinimalResponses={MinimalResponses}, " +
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
        bool dsoKeepAlive,
        bool dummyKeepAlive,
        int dummyIntervalMs,
        string dummyQName,
        string dummyQType,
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

    /// <summary>
    /// Captures validated CLI override values extracted from process arguments.
    /// </summary>
    /// <param name="Verbose"><see langword="true"/> when <c>-v</c> or <c>--verbose</c> was supplied.</param>
    /// <param name="Host">Optional bind IP address override from <c>--host</c>.</param>
    /// <param name="UdpPort">Optional UDP port override from <c>--udp-port</c>.</param>
    /// <param name="TcpPort">Optional TCP port override from <c>--tcp-port</c>.</param>
    /// <param name="Mode">Optional resolution mode override from <c>--mode</c>.</param>
    /// <param name="UpstreamServers">Optional comma-separated upstream server list from <c>--upstream</c>.</param>
    /// <param name="TestMode"><see langword="true"/> when <c>--test</c> was supplied.</param>
    /// <param name="TestTimeout">Optional parsed duration from <c>--timeout</c>.</param>
    /// <param name="LogFilePath">Optional log file destination from <c>--log-file</c>.</param>
    /// <param name="EnableRequestLogging">Optional override for per-request log emission from <c>--request-logging</c>/<c>--no-request-logging</c>.</param>
    private sealed record CliOverrides(
        bool Verbose,
        string? Host,
        int? UdpPort,
        int? TcpPort,
        DnsResolutionMode? Mode,
        List<string>? UpstreamServers,
        bool TestMode,
        TimeSpan? TestTimeout,
        string? LogFilePath,
        bool? EnableRequestLogging);

    /// <summary>
    /// Extracts and validates DNS-specific CLI arguments, rejecting missing values, malformed integers,
    /// out-of-range ports, invalid timeouts, and unknown resolution modes instead of silently ignoring errors.
    /// </summary>
    /// <param name="args">Raw CLI argument array.</param>
    /// <param name="overrides">Receives parsed override values on success.</param>
    /// <param name="error">Receives a descriptive human-readable message on failure.</param>
    /// <returns><see langword="true"/> if all recognized DNS CLI arguments are valid; otherwise <see langword="false"/>.</returns>
    private static bool TryParseCliOverrides(string[] args, out CliOverrides overrides, out string? error)
    {
        bool verbose = false;
        string? host = null;
        int? udpPort = null;
        int? tcpPort = null;
        DnsResolutionMode? mode = null;
        List<string>? upstreams = null;
        bool testMode = false;
        TimeSpan? testTimeout = null;
        string? logFile = null;
        bool? enableReqLog = null;

        static CliOverrides EmptyOverrides() => new(false, null, null, null, null, null, false, null, null, null);

        // Walk arguments once in order, distinguishing --flag=value from separate "--flag value" tokens.
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (arg is "-v" or "--verbose")
            {
                verbose = true;
                continue;
            }

            if (string.Equals(arg, "--test", StringComparison.OrdinalIgnoreCase))
            {
                testMode = true;
                continue;
            }

            if (string.Equals(arg, "--no-request-logging", StringComparison.OrdinalIgnoreCase))
            {
                enableReqLog = false;
                continue;
            }

            if (string.Equals(arg, "--request-logging", StringComparison.OrdinalIgnoreCase))
            {
                enableReqLog = true;
                continue;
            }

            if (arg.StartsWith("--request-logging=", StringComparison.OrdinalIgnoreCase))
            {
                string rawBool = arg["--request-logging=".Length..];
                if (!bool.TryParse(rawBool, out bool parsedReqLog))
                {
                    overrides = EmptyOverrides();
                    error = $"Invalid --request-logging value '{rawBool}'; expected true or false.";
                    return false;
                }
                enableReqLog = parsedReqLog;
                continue;
            }

            if (TryMatchCliFlag(args, ref i, "--host", out string? hostVal, out string? hostErr))
            {
                if (hostErr is not null)
                {
                    overrides = EmptyOverrides();
                    error = hostErr;
                    return false;
                }
                host = hostVal;
                continue;
            }

            if (TryMatchCliFlag(args, ref i, "--udp-port", out string? udpVal, out string? udpErr))
            {
                if (udpErr is not null || !int.TryParse(udpVal, CultureInfo.InvariantCulture, out int parsedUdp) || parsedUdp is < 1 or > 65535)
                {
                    overrides = EmptyOverrides();
                    error = udpErr ?? $"Invalid --udp-port value '{udpVal}'; expected integer 1..65535.";
                    return false;
                }
                udpPort = parsedUdp;
                continue;
            }

            if (TryMatchCliFlag(args, ref i, "--tcp-port", out string? tcpVal, out string? tcpErr))
            {
                if (tcpErr is not null || !int.TryParse(tcpVal, CultureInfo.InvariantCulture, out int parsedTcp) || parsedTcp is < 1 or > 65535)
                {
                    overrides = EmptyOverrides();
                    error = tcpErr ?? $"Invalid --tcp-port value '{tcpVal}'; expected integer 1..65535.";
                    return false;
                }
                tcpPort = parsedTcp;
                continue;
            }

            if (TryMatchCliFlag(args, ref i, "--mode", out string? modeVal, out string? modeErr))
            {
                if (modeErr is not null ||
                    !Enum.TryParse<DnsResolutionMode>(modeVal, ignoreCase: true, out DnsResolutionMode parsedMode) ||
                    !Enum.IsDefined(parsedMode))
                {
                    overrides = EmptyOverrides();
                    error = modeErr ?? $"Invalid --mode value '{modeVal}'; expected RecursiveFromRoots or PredefinedUpstream.";
                    return false;
                }
                mode = parsedMode;
                continue;
            }

            if (TryMatchCliFlag(args, ref i, "--upstream", out string? upstreamVal, out string? upstreamErr))
            {
                if (upstreamErr is not null || string.IsNullOrWhiteSpace(upstreamVal))
                {
                    overrides = EmptyOverrides();
                    error = upstreamErr ?? "Invalid --upstream value; expected comma-separated IP or IP:Port entries.";
                    return false;
                }
                upstreams = upstreamVal
                    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .ToList();
                continue;
            }

            if (TryMatchCliFlag(args, ref i, "--timeout", out string? timeoutVal, out string? timeoutErr))
            {
                if (timeoutErr is not null ||
                    !TryParseFlexibleTimeout(timeoutVal!, out TimeSpan parsedTimeout) ||
                    parsedTimeout <= TimeSpan.Zero ||
                    parsedTimeout > TimeSpan.FromHours(24))
                {
                    overrides = EmptyOverrides();
                    error = timeoutErr ?? $"Invalid --timeout value '{timeoutVal}'; expected positive TimeSpan (e.g. '00:02:30', '180s', '3m').";
                    return false;
                }
                testTimeout = parsedTimeout;
                continue;
            }

            if (TryMatchCliFlag(args, ref i, "--log-file", out string? logFileVal, out string? logFileErr))
            {
                if (logFileErr is not null || string.IsNullOrWhiteSpace(logFileVal))
                {
                    overrides = EmptyOverrides();
                    error = logFileErr ?? "Invalid --log-file value; expected non-empty path.";
                    return false;
                }
                logFile = logFileVal.Trim();
            }
        }

        if (testTimeout.HasValue && !testMode)
        {
            overrides = EmptyOverrides();
            error = "Option '--timeout' requires '--test' mode to be specified.";
            return false;
        }

        overrides = new CliOverrides(
            verbose,
            host,
            udpPort,
            tcpPort,
            mode,
            upstreams,
            testMode,
            testTimeout,
            logFile,
            enableReqLog);
        error = null;
        return true;
    }

    /// <summary>
    /// Parses a test timeout specification supporting both standard <see cref="TimeSpan"/> formats
    /// and compact numeric suffix shorthands (<c>ms</c>, <c>s</c>, <c>m</c>, <c>h</c>).
    /// </summary>
    /// <param name="raw">Raw CLI timeout value string.</param>
    /// <param name="duration">Receives parsed duration on success.</param>
    /// <returns><see langword="true"/> when <paramref name="raw"/> parsed cleanly.</returns>
    private static bool TryParseFlexibleTimeout(string raw, out TimeSpan duration)
    {
        static bool TryCreateBounded(double value, double maxAbsUnits, Func<double, TimeSpan> factory, out TimeSpan result)
        {
            if (!double.IsFinite(value) || Math.Abs(value) > maxAbsUnits)
            {
                result = TimeSpan.Zero;
                return false;
            }
            result = factory(value);
            return true;
        }

        string trimmed = raw.Trim();
        if (trimmed.EndsWith("ms", StringComparison.OrdinalIgnoreCase) &&
            double.TryParse(trimmed[..^2], CultureInfo.InvariantCulture, out double msVal))
        {
            return TryCreateBounded(msVal, 9_000_000_000_000.0, TimeSpan.FromMilliseconds, out duration);
        }

        if ((trimmed.EndsWith('s') || trimmed.EndsWith('S')) &&
            double.TryParse(trimmed[..^1], CultureInfo.InvariantCulture, out double sVal))
        {
            return TryCreateBounded(sVal, 9_000_000_000.0, TimeSpan.FromSeconds, out duration);
        }

        if ((trimmed.EndsWith('m') || trimmed.EndsWith('M')) &&
            double.TryParse(trimmed[..^1], CultureInfo.InvariantCulture, out double mVal))
        {
            return TryCreateBounded(mVal, 150_000_000.0, TimeSpan.FromMinutes, out duration);
        }

        if ((trimmed.EndsWith('h') || trimmed.EndsWith('H')) &&
            double.TryParse(trimmed[..^1], CultureInfo.InvariantCulture, out double hVal))
        {
            return TryCreateBounded(hVal, 2_500_000.0, TimeSpan.FromHours, out duration);
        }

        if (double.TryParse(trimmed, CultureInfo.InvariantCulture, out double bareSeconds))
        {
            return TryCreateBounded(bareSeconds, 9_000_000_000.0, TimeSpan.FromSeconds, out duration);
        }

        return TimeSpan.TryParse(trimmed, CultureInfo.InvariantCulture, out duration);
    }

    /// <summary>
    /// Attempts to match a CLI option in either <c>--flag=value</c> or <c>--flag value</c> syntax without swallowing
    /// an adjacent option flag when the value token is omitted.
    /// </summary>
    /// <param name="args">Full argument array.</param>
    /// <param name="index">Current scanner index; incremented by <c>1</c> when consuming a separate value token.</param>
    /// <param name="flagName">Exact flag prefix including leading dashes (e.g., <c>"--host"</c>).</param>
    /// <param name="value">Receives the extracted string value when matched validly.</param>
    /// <param name="error">Receives an error description when the flag matched but lacked a non-flag value.</param>
    /// <returns><see langword="true"/> if <paramref name="args"/>[<paramref name="index"/>] matched <paramref name="flagName"/>.</returns>
    private static bool TryMatchCliFlag(string[] args, ref int index, string flagName, out string? value, out string? error)
    {
        string current = args[index];
        value = null;
        error = null;

        if (current.StartsWith(flagName + "=", StringComparison.OrdinalIgnoreCase))
        {
            string inlineVal = current[(flagName.Length + 1)..];
            if (string.IsNullOrWhiteSpace(inlineVal))
            {
                error = $"Option '{flagName}' requires a non-empty value.";
                return true;
            }
            value = inlineVal;
            return true;
        }

        if (string.Equals(current, flagName, StringComparison.OrdinalIgnoreCase))
        {
            if (index + 1 >= args.Length || args[index + 1].StartsWith('-'))
            {
                error = $"Option '{flagName}' is missing its argument value.";
                return true;
            }

            index++;
            value = args[index];
            return true;
        }

        return false;
    }

    /// <summary>
    /// Removes custom DNS CLI flags before passing remaining arguments to <see cref="Host.CreateApplicationBuilder(string[])"/>.
    /// </summary>
    /// <param name="args">Raw CLI argument array.</param>
    /// <returns>Filtered argument array containing only generic host parameters.</returns>
    private static string[] FilterHostArgs(string[] args)
    {
        var list = new List<string>(args.Length);
        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            if (a is "-v" or "--verbose" or "--test" or "--no-request-logging" or "--request-logging" ||
                a.StartsWith("--request-logging=", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            bool matchedSeparate = false;
            bool matchedInline = false;
            foreach (string flag in ValueFlags)
            {
                if (string.Equals(a, flag, StringComparison.OrdinalIgnoreCase))
                {
                    matchedSeparate = true;
                    break;
                }
                if (a.StartsWith(flag + "=", StringComparison.OrdinalIgnoreCase))
                {
                    matchedInline = true;
                    break;
                }
            }

            if (matchedSeparate)
            {
                if (i + 1 < args.Length && !args[i + 1].StartsWith('-'))
                {
                    i++;
                }
                continue;
            }

            if (matchedInline)
            {
                continue;
            }

            list.Add(a);
        }

        return list.ToArray();
    }
}
