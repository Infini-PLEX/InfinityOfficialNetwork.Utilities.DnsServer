#nullable enable

using System.Globalization;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;

namespace InfinityOfficialNetwork.Utilities.DnsServer;

/// <summary>
/// Captures validated CLI override values extracted from process command-line arguments.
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
internal sealed record CliOverrides(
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
/// Strict parser and filter for DNS server CLI override flags prior to building the .NET Generic Host.
/// </summary>
internal static class DnsCliParser
{
    private static readonly string[] ValueFlags = ["--host", "--udp-port", "--tcp-port", "--mode", "--upstream", "--timeout", "--log-file"];

    /// <summary>
    /// Extracts and validates DNS-specific CLI arguments, rejecting missing values, malformed integers,
    /// out-of-range ports, invalid timeouts, and unknown resolution modes instead of silently ignoring errors.
    /// </summary>
    /// <param name="args">Raw CLI argument array.</param>
    /// <param name="overrides">Receives parsed override values on success.</param>
    /// <param name="error">Receives a descriptive human-readable message on failure.</param>
    /// <returns><see langword="true"/> if all recognized DNS CLI arguments are valid; otherwise <see langword="false"/>.</returns>
    public static bool TryParseCliOverrides(string[] args, out CliOverrides overrides, out string? error)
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
    public static bool TryParseFlexibleTimeout(string raw, out TimeSpan duration)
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
    /// Removes custom DNS CLI flags before passing remaining arguments to the generic host builder.
    /// </summary>
    /// <param name="args">Raw CLI argument array.</param>
    /// <returns>Filtered argument array containing only generic host parameters.</returns>
    public static string[] FilterHostArgs(string[] args)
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

    /// <summary>
    /// Attempts to match a CLI option in either <c>--flag=value</c> or <c>--flag value</c> syntax without swallowing
    /// an adjacent option flag when the value token is omitted.
    /// </summary>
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
}
