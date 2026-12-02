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
    private static readonly string[] ValueFlags = ["--host", "--udp-port", "--tcp-port", "--mode", "--upstream"];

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

            builder.Configuration.Sources.Insert(insertIndex, new JsonConfigurationSource
            {
                Path = baseSettingsPath,
                Optional = true,
                ReloadOnChange = true
            });
        }

        // Configure scoped multi-line console logging with Trace under DEBUG or Debug with -v/--verbose in Release.
        builder.Logging.ClearProviders();
        builder.Logging.AddSimpleConsole(options =>
        {
            options.IncludeScopes = true;
            options.SingleLine = false;
            options.TimestampFormat = "yyyy-MM-dd HH:mm:ss.fff ";
        });

#if DEBUG
        builder.Logging.SetMinimumLevel(LogLevel.Trace);
#else
        builder.Logging.SetMinimumLevel(cli.Verbose ? LogLevel.Debug : LogLevel.Information);
#endif
        builder.Logging.AddFilter("Microsoft", LogLevel.Warning);
        builder.Logging.AddFilter("System", LogLevel.Warning);

        // Register strongly-typed DNS configuration, validator, TCP-only pool, cache, resolver, and hosted services.
        builder.Services
            .AddOptions<DnsServerOptions>()
            .BindConfiguration("DnsServer")
            .Configure(opts =>
            {
                if (cli.Verbose) opts.Verbose = true;
                if (!string.IsNullOrWhiteSpace(cli.Host)) opts.BindHost = cli.Host;
                if (cli.UdpPort.HasValue) opts.UdpPort = cli.UdpPort.Value;
                if (cli.TcpPort.HasValue) opts.TcpPort = cli.TcpPort.Value;
                if (cli.Mode.HasValue) opts.ResolutionMode = cli.Mode.Value;
                if (cli.UpstreamServers is not null) opts.PredefinedUpstreamServers = cli.UpstreamServers;
            });

        builder.Services.AddSingleton<IValidateOptions<DnsServerOptions>, DnsServerOptionsValidator>();
        builder.Services.AddSingleton<IDnsRecordCache, DnsRecordCache>();
        builder.Services.AddSingleton<IDnssecValidator, DnssecValidator>();
        builder.Services.AddSingleton<IDnsTcpConnectionPool, DnsTcpConnectionPool>();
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
            string upstreamSummary = opts.ResolutionMode == DnsResolutionMode.PredefinedUpstream
                ? string.Join(", ", opts.PredefinedUpstreamServers)
                : "IANA-Root-Hints";

            Log_ServerStarting(
                logger,
                opts.BindHost,
                opts.UdpPort,
                opts.BindHost,
                opts.TcpPort,
                opts.ResolutionMode,
                upstreamSummary,
                opts.EnableUpstreamHedging,
                (int)opts.UpstreamHedgingDelay.TotalMilliseconds,
                opts.EnableDnssecValidation,
                opts.MaximizeNamespaceResponses,
                opts.PriorityDomainRequestThreshold,
                opts.CacheScrubberIntervalSeconds,
                opts.CacheStatsIntervalSeconds,
                opts.MaxRecordCacheEntries,
                opts.EnableDsoKeepAliveProbe,
                opts.EnableDummyKeepAliveQuery,
                (int)opts.DummyKeepAliveQueryInterval.TotalMilliseconds,
                opts.DummyKeepAliveQueryName,
                opts.DummyKeepAliveQueryType,
                opts.Verbose,
                opts.MinimalResponses,
                opts.EnableSpecialUseLocalDomains,
                opts.AllowPrivateNameserverIps,
                opts.AllowLoopbackNameserverIps,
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
                  "(ResolutionMode={ResolutionMode}, Upstream={Upstream}, UpstreamTransport=TCP-Only, Hedging={Hedging}/{HedgeDelayMs}ms, " +
                  "DnssecValidation={DnssecValidation}, MaximizeNamespace={MaximizeNamespace}, PriorityThreshold={PriorityThreshold}, " +
                  "ScrubberInterval={ScrubberInterval}s, CacheStatsInterval={CacheStatsInterval}s, MaxCacheEntries={MaxCacheEntries}, " +
                  "KeepAliveDso={DsoKeepAlive}, DummyKeepAlive={DummyKeepAlive}/{DummyIntervalMs}ms [{DummyQName} {DummyQType}], " +
                  "Verbose={Verbose}, MinimalResponses={MinimalResponses}, SpecialUseLocalDomains={SpecialUse}, " +
                  "AllowPrivateNs={AllowPrivate}, AllowLoopbackNs={AllowLoopback}, BuildMode={BuildMode})")]
    private static partial void Log_ServerStarting(
        ILogger logger,
        string udpBindHost,
        int udpPort,
        string tcpBindHost,
        int tcpPort,
        DnsResolutionMode resolutionMode,
        string upstream,
        bool hedging,
        int hedgeDelayMs,
        bool dnssecValidation,
        bool maximizeNamespace,
        int priorityThreshold,
        int scrubberInterval,
        int cacheStatsInterval,
        int maxCacheEntries,
        bool dsoKeepAlive,
        bool dummyKeepAlive,
        int dummyIntervalMs,
        string dummyQName,
        string dummyQType,
        bool verbose,
        bool minimalResponses,
        bool specialUse,
        bool allowPrivate,
        bool allowLoopback,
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
    private sealed record CliOverrides(
        bool Verbose,
        string? Host,
        int? UdpPort,
        int? TcpPort,
        DnsResolutionMode? Mode,
        List<string>? UpstreamServers);

    /// <summary>
    /// Extracts and validates DNS-specific CLI arguments, rejecting missing values, malformed integers,
    /// out-of-range ports, and unknown resolution modes instead of silently ignoring errors.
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

        // Walk arguments once in order, distinguishing --flag=value from separate "--flag value" tokens.
        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (arg is "-v" or "--verbose")
            {
                verbose = true;
                continue;
            }

            if (TryMatchCliFlag(args, ref i, "--host", out string? hostVal, out string? hostErr))
            {
                if (hostErr is not null)
                {
                    overrides = new CliOverrides(false, null, null, null, null, null);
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
                    overrides = new CliOverrides(false, null, null, null, null, null);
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
                    overrides = new CliOverrides(false, null, null, null, null, null);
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
                    overrides = new CliOverrides(false, null, null, null, null, null);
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
                    overrides = new CliOverrides(false, null, null, null, null, null);
                    error = upstreamErr ?? "Invalid --upstream value; expected comma-separated IP or IP:Port entries.";
                    return false;
                }
                upstreams = upstreamVal
                    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .ToList();
            }
        }

        overrides = new CliOverrides(verbose, host, udpPort, tcpPort, mode, upstreams);
        error = null;
        return true;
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
            if (a is "-v" or "--verbose")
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
