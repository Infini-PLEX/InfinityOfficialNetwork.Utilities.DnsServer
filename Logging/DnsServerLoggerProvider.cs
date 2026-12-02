#nullable enable

using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using InfinityOfficialNetwork.Utilities.DnsServer.Hosting;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Logging;

/// <summary>
/// Thread-safe custom <see cref="ILoggerProvider"/> supporting structured DNS scopes, runtime suppression of
/// per-request logs (<c>ScopeType=Request</c>) when disabled, cross-platform ANSI-colorized multi-line console
/// rendering (including colorized scopes and inner scope tokens), and optional plain-text log-file capture
/// (used automatically in <c>--test</c> mode or via <c>--log-file</c>).
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Gives operators independent control over noisy per-request logging vs. <c>Internal</c> operational
/// telemetry (cache stats, scrubber sweeps, priority promotions/refreshes, keep-alive probes, lifecycle, and
/// test sentinel events) while rendering readable color-coded console output and clean uncolored audit log files.
/// </para>
/// <para>
/// <b>Contract:</b> Inspects the innermost active <c>ScopeType</c> property (or falls back to
/// <see cref="DnsRequestContextAccessor.IsCurrentScopeRequest"/>); drops <c>Request</c>-scoped messages when
/// <see cref="DnsServerRuntimeControl.EnableRequestLogging"/> is <see langword="false"/>, and serializes console/file
/// writes through a single synchronized lock with auto-flush enabled.
/// </para>
/// </remarks>
internal sealed class DnsServerLoggerProvider : ILoggerProvider, ISupportExternalScope
{
    private const int StdOutputHandle = -11;
    private const int StdErrorHandle = -12;
    private const uint EnableVirtualTerminalProcessing = 0x0004;

    private const string AnsiReset = "\x1b[0m";
    private const string AnsiBold = "\x1b[1m";
    private const string AnsiDim = "\x1b[90m";
    private const string AnsiRed = "\x1b[91m";
    private const string AnsiGreen = "\x1b[32m";
    private const string AnsiYellow = "\x1b[33m";
    private const string AnsiMagenta = "\x1b[35m";
    private const string AnsiCyan = "\x1b[36m";
    private const string AnsiBoldMagenta = "\x1b[1;35m";
    private const string AnsiBoldCyan = "\x1b[1;36m";
    private const string AnsiCriticalBadge = "\x1b[1;97;41m";

    private readonly DnsServerRuntimeControl _runtimeControl;
    private readonly object _writeLock = new();
    private readonly StreamWriter? _fileWriter;
    private readonly bool _useColorOut;
    private readonly bool _useColorErr;
    private IExternalScopeProvider _scopeProvider = new LoggerExternalScopeProvider();
    private bool _disposed;

    /// <summary>
    /// Initializes a new <see cref="DnsServerLoggerProvider"/> bound to startup runtime controls and optional log file output.
    /// </summary>
    /// <param name="runtimeControl">Immutable runtime control specifying <c>EnableRequestLogging</c> and optional log file path.</param>
    public DnsServerLoggerProvider(DnsServerRuntimeControl runtimeControl)
    {
        _runtimeControl = runtimeControl ?? throw new ArgumentNullException(nameof(runtimeControl));
        _useColorOut = DetectAnsiColorSupport(isErrorStream: false);
        _useColorErr = DetectAnsiColorSupport(isErrorStream: true);

        if (!string.IsNullOrWhiteSpace(runtimeControl.LogFilePath))
        {
            string fullPath = Path.GetFullPath(runtimeControl.LogFilePath);
            string? directory = Path.GetDirectoryName(fullPath);
            if (!string.IsNullOrWhiteSpace(directory))
            {
                Directory.CreateDirectory(directory);
            }

            var stream = new FileStream(fullPath, FileMode.Create, FileAccess.Write, FileShare.ReadWrite);
            _fileWriter = new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false))
            {
                AutoFlush = true
            };
        }
    }

    /// <summary>
    /// Assigns the external scope provider shared across logger instances.
    /// </summary>
    /// <param name="scopeProvider">External scope provider supplied by Microsoft.Extensions.Logging.</param>
    public void SetScopeProvider(IExternalScopeProvider scopeProvider)
    {
        _scopeProvider = scopeProvider ?? throw new ArgumentNullException(nameof(scopeProvider));
    }

    /// <summary>
    /// Creates a category-bound <see cref="ILogger"/> backed by this provider.
    /// </summary>
    /// <param name="categoryName">Fully qualified logger category name.</param>
    /// <returns>Thread-safe <see cref="DnsServerLogger"/> instance.</returns>
    public ILogger CreateLogger(string categoryName) => new DnsServerLogger(this, categoryName);

    /// <summary>
    /// Formats and emits a single log record to console and optional log file after evaluating request-log suppression.
    /// </summary>
    /// <typeparam name="TState">Structured log state type.</typeparam>
    /// <param name="categoryName">Logger category name.</param>
    /// <param name="logLevel">Severity level.</param>
    /// <param name="eventId">Event identifier.</param>
    /// <param name="state">Structured state payload.</param>
    /// <param name="exception">Optional associated exception.</param>
    /// <param name="formatter">Message formatter delegate.</param>
    internal void WriteLog<TState>(
        string categoryName,
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter)
    {
        if (logLevel == LogLevel.None || Volatile.Read(ref _disposed))
        {
            return;
        }

        // Collect all active scope entries outermost-to-innermost and determine innermost ScopeType ("Request" vs "Internal").
        var scopeEntries = new List<ScopeEntry>();
        var collectorState = new ScopeCollectorState(scopeEntries);

        _scopeProvider.ForEachScope(
            static (scope, callbackState) =>
            {
                if (scope is IEnumerable<KeyValuePair<string, object?>> pairs)
                {
                    foreach (KeyValuePair<string, object?> kvp in pairs)
                    {
                        if (string.Equals(kvp.Key, "ScopeType", StringComparison.Ordinal) && kvp.Value is string st)
                        {
                            callbackState.InnermostScopeType = st;
                        }
                    }
                }

                string? rendered = scope?.ToString();
                if (!string.IsNullOrWhiteSpace(rendered))
                {
                    callbackState.Scopes.Add(new ScopeEntry(rendered, scope));
                }
            },
            collectorState);

        // Drop per-request logs when EnableRequestLogging is disabled, while preserving Internal logs (even under Request flows).
        string? innermostScopeType = collectorState.InnermostScopeType;
        bool isRequestLog = innermostScopeType is not null
            ? string.Equals(innermostScopeType, "Request", StringComparison.OrdinalIgnoreCase)
            : DnsRequestContextAccessor.IsCurrentScopeRequest;

        if (!_runtimeControl.EnableRequestLogging && isRequestLog)
        {
            return;
        }

        string message = formatter(state, exception);
        if (string.IsNullOrEmpty(message) && exception is null)
        {
            return;
        }

        DateTimeOffset timestamp = DateTimeOffset.Now;
        bool isErrorStream = logLevel >= LogLevel.Warning;
        bool useColor = isErrorStream ? _useColorErr : _useColorOut;

        string? plainEntry = (_fileWriter is not null || !useColor)
            ? RenderPlainEntry(timestamp, logLevel, categoryName, eventId, scopeEntries, message, exception)
            : null;

        string? coloredEntry = useColor
            ? RenderColoredEntry(
                timestamp,
                logLevel,
                categoryName,
                eventId,
                scopeEntries,
                state as IEnumerable<KeyValuePair<string, object?>>,
                message,
                exception)
            : null;

        lock (_writeLock)
        {
            if (_disposed)
            {
                return;
            }

            TextWriter target = isErrorStream ? Console.Error : Console.Out;
            target.Write(coloredEntry ?? plainEntry!);
            if (plainEntry is not null)
            {
                _fileWriter?.Write(plainEntry);
            }
        }
    }

    /// <summary>
    /// Flushes and disposes any attached file log writer safely.
    /// </summary>
    public void Dispose()
    {
        lock (_writeLock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _fileWriter?.Flush();
            _fileWriter?.Dispose();
        }
    }

    /// <summary>Renders an uncolored structured multi-line log entry suitable for log files and redirected output.</summary>
    private static string RenderPlainEntry(
        DateTimeOffset timestamp,
        LogLevel logLevel,
        string categoryName,
        EventId eventId,
        List<ScopeEntry> scopeEntries,
        string message,
        Exception? exception)
    {
        var sb = new StringBuilder(256);
        sb.Append(timestamp.ToString("yyyy-MM-dd HH:mm:ss.fff ", CultureInfo.InvariantCulture));
        sb.Append(FormatLogLevel(logLevel));
        sb.Append(": ");
        sb.Append(categoryName);
        sb.Append('[');
        sb.Append(eventId.Id);
        sb.Append(']');
        sb.AppendLine();

        foreach (ScopeEntry scope in scopeEntries)
        {
            sb.Append("      => ");
            sb.AppendLine(scope.Rendered);
        }

        if (!string.IsNullOrEmpty(message))
        {
            sb.Append("      ");
            sb.AppendLine(message);
        }

        if (exception is not null)
        {
            sb.Append("      ");
            sb.AppendLine(exception.ToString());
        }

        return sb.ToString();
    }

    /// <summary>Renders an ANSI-colorized multi-line log entry with highlighted scopes, inner scope values, and messages.</summary>
    private static string RenderColoredEntry(
        DateTimeOffset timestamp,
        LogLevel logLevel,
        string categoryName,
        EventId eventId,
        List<ScopeEntry> scopeEntries,
        IEnumerable<KeyValuePair<string, object?>>? statePairs,
        string message,
        Exception? exception)
    {
        var sb = new StringBuilder(384);

        // Timestamp (dimmed) + Level tag (severity color)
        sb.Append(AnsiDim);
        sb.Append(timestamp.ToString("yyyy-MM-dd HH:mm:ss.fff ", CultureInfo.InvariantCulture));
        sb.Append(GetLevelColor(logLevel));
        sb.Append(FormatLogLevel(logLevel));
        sb.Append(AnsiDim);
        sb.Append(": ");

        // Category (namespace dimmed, class name bold) + [EventId] (dimmed)
        int lastDot = categoryName.LastIndexOf('.');
        if (lastDot >= 0 && lastDot < categoryName.Length - 1)
        {
            sb.Append(categoryName.AsSpan(0, lastDot + 1));
            sb.Append(AnsiReset);
            sb.Append(AnsiBold);
            sb.Append(categoryName.AsSpan(lastDot + 1));
            sb.Append(AnsiReset);
        }
        else
        {
            sb.Append(AnsiReset);
            sb.Append(AnsiBold);
            sb.Append(categoryName);
            sb.Append(AnsiReset);
        }

        sb.Append(AnsiDim);
        sb.Append('[');
        sb.Append(eventId.Id);
        sb.Append(']');
        sb.Append(AnsiReset);
        sb.AppendLine();

        // Scopes (with colorization inside each scope line)
        foreach (ScopeEntry scope in scopeEntries)
        {
            sb.Append(AnsiDim);
            sb.Append("      => ");
            sb.Append(AnsiReset);

            var scopePairs = scope.RawScope as IEnumerable<KeyValuePair<string, object?>>;
            AppendColorizedStructuredText(sb, scope.Rendered, scopePairs, baseColor: AnsiReset, isScope: true);
            sb.Append(AnsiReset);
            sb.AppendLine();
        }

        // Message body
        if (!string.IsNullOrEmpty(message))
        {
            string messageBaseColor = logLevel switch
            {
                LogLevel.Trace => AnsiDim,
                LogLevel.Warning => AnsiYellow,
                LogLevel.Error or LogLevel.Critical => AnsiRed,
                _ => AnsiReset
            };

            sb.Append("      ");
            sb.Append(messageBaseColor);
            AppendColorizedStructuredText(sb, message, statePairs, messageBaseColor, isScope: false);
            sb.Append(AnsiReset);
            sb.AppendLine();
        }

        // Exception details (exception headers in red, stack trace frames dimmed)
        if (exception is not null)
        {
            sb.Append("      ");
            AppendColorizedException(sb, exception.ToString());
            sb.Append(AnsiReset);
            sb.AppendLine();
        }

        return sb.ToString();
    }

    /// <summary>
    /// Colorizes structured <c>Key=Value</c> / <c>Key: Value</c> pairs, template parameter values,
    /// and recognizable DNS/numeric tokens within a scope or message line.
    /// </summary>
    private static void AppendColorizedStructuredText(
        StringBuilder sb,
        string text,
        IEnumerable<KeyValuePair<string, object?>>? pairs,
        string baseColor,
        bool isScope)
    {
        List<(string Key, string Value)>? paramValues = ExtractParamValues(pairs);

        int i = 0;
        while (i < text.Length)
        {
            // 1. Match structured Key=Value (anywhere) or Key: Value (inside scopes).
            if ((i == 0 || !IsWordChar(text[i - 1])) && char.IsLetter(text[i]))
            {
                int keyEnd = i + 1;
                while (keyEnd < text.Length && IsKeyChar(text[keyEnd]))
                {
                    keyEnd++;
                }

                bool isEqualsKv = keyEnd < text.Length &&
                                  text[keyEnd] == '=' &&
                                  (keyEnd + 1 >= text.Length || (text[keyEnd + 1] != '=' && text[keyEnd + 1] != '>'));
                bool isColonSpaceKv = isScope &&
                                      keyEnd + 1 < text.Length &&
                                      text[keyEnd] == ':' &&
                                      text[keyEnd + 1] == ' ';

                if (isEqualsKv || isColonSpaceKv)
                {
                    string key = text[i..keyEnd];
                    int sepLen = isColonSpaceKv ? 2 : 1;
                    int valStart = keyEnd + sepLen;
                    int valEnd = ScanValueEnd(text, valStart);

                    sb.Append(AnsiCyan);
                    sb.Append(text.AsSpan(i, keyEnd - i));
                    sb.Append(AnsiDim);
                    sb.Append(text.AsSpan(keyEnd, sepLen));

                    if (valEnd > valStart)
                    {
                        string val = text[valStart..valEnd];
                        sb.Append(GetValueColor(key, val, baseColor));
                        sb.Append(val);
                    }

                    sb.Append(baseColor);
                    i = valEnd;
                    continue;
                }
            }

            // 2. Match template parameter values extracted from structured log/scope state.
            if (paramValues is not null && (i == 0 || !IsWordChar(text[i - 1])))
            {
                bool matchedParam = false;
                ReadOnlySpan<char> remaining = text.AsSpan(i);
                foreach ((string key, string val) in paramValues)
                {
                    if (remaining.StartsWith(val, StringComparison.Ordinal))
                    {
                        int afterIdx = i + val.Length;
                        if (afterIdx == text.Length || !IsWordChar(text[afterIdx]))
                        {
                            sb.Append(GetValueColor(key, val, baseColor));
                            sb.Append(val);
                            sb.Append(baseColor);
                            i = afterIdx;
                            matchedParam = true;
                            break;
                        }
                    }
                }

                if (matchedParam)
                {
                    continue;
                }
            }

            // 3. Match standalone DNS outcomes, record types, booleans, numbers, or IPs.
            if (i == 0 || !IsWordChar(text[i - 1]))
            {
                int tokEnd = i;
                while (tokEnd < text.Length && IsTokenChar(text[tokEnd]))
                {
                    tokEnd++;
                }

                if (tokEnd > i)
                {
                    ReadOnlySpan<char> token = text.AsSpan(i, tokEnd - i);
                    string? tokenColor = GetStandaloneTokenColor(token);
                    if (tokenColor is not null)
                    {
                        sb.Append(tokenColor);
                        sb.Append(token);
                        sb.Append(baseColor);
                        i = tokEnd;
                        continue;
                    }
                }
            }

            // 4. Dim structural delimiters slightly when using default text color.
            char ch = text[i];
            if (baseColor == AnsiReset && ch is ',' or ';' or '|' or '(' or ')' or '[' or ']')
            {
                sb.Append(AnsiDim);
                sb.Append(ch);
                sb.Append(AnsiReset);
            }
            else
            {
                sb.Append(ch);
            }

            i++;
        }
    }

    /// <summary>Colorizes an exception string with red headers and dimmed stack-trace frame lines.</summary>
    private static void AppendColorizedException(StringBuilder sb, string exceptionText)
    {
        int start = 0;
        while (start < exceptionText.Length)
        {
            int newlineIdx = exceptionText.IndexOf('\n', start);
            int lineEnd = newlineIdx >= 0 ? newlineIdx + 1 : exceptionText.Length;
            ReadOnlySpan<char> line = exceptionText.AsSpan(start, lineEnd - start);

            ReadOnlySpan<char> trimmed = line.TrimStart();
            bool isStackFrame = trimmed.StartsWith("at ", StringComparison.Ordinal) ||
                                trimmed.StartsWith("--- End of ", StringComparison.Ordinal);

            sb.Append(isStackFrame ? AnsiDim : AnsiRed);
            sb.Append(line);
            start = lineEnd;
        }
    }

    /// <summary>Extracts non-empty formatted key-value parameter pairs ordered longest-value-first.</summary>
    private static List<(string Key, string Value)>? ExtractParamValues(IEnumerable<KeyValuePair<string, object?>>? pairs)
    {
        if (pairs is null)
        {
            return null;
        }

        List<(string Key, string Value)>? list = null;
        foreach (KeyValuePair<string, object?> kvp in pairs)
        {
            if (string.Equals(kvp.Key, "{OriginalFormat}", StringComparison.Ordinal))
            {
                continue;
            }

            string? val = kvp.Value switch
            {
                null => null,
                string s => s,
                IFormattable f => f.ToString(null, CultureInfo.InvariantCulture),
                _ => kvp.Value.ToString()
            };

            if (string.IsNullOrWhiteSpace(val))
            {
                continue;
            }

            list ??= new List<(string Key, string Value)>(6);
            list.Add((kvp.Key, val));
        }

        if (list is { Count: > 1 })
        {
            list.Sort(static (a, b) => b.Value.Length.CompareTo(a.Value.Length));
        }

        return list;
    }

    /// <summary>Finds the end index of a structured key's value token, respecting quotes and bracketed spans.</summary>
    private static int ScanValueEnd(string text, int start)
    {
        if (start >= text.Length)
        {
            return start;
        }

        char first = text[start];
        if (first is '\'' or '"')
        {
            int idx = start + 1;
            while (idx < text.Length)
            {
                if (text[idx] == '\\' && idx + 1 < text.Length)
                {
                    idx += 2;
                    continue;
                }
                if (text[idx] == first)
                {
                    return idx + 1;
                }
                idx++;
            }
            return text.Length;
        }

        if (first == '[')
        {
            int depth = 1;
            int idx = start + 1;
            while (idx < text.Length && depth > 0)
            {
                if (text[idx] == '[') depth++;
                else if (text[idx] == ']') depth--;
                idx++;
            }
            return idx;
        }

        int end = start;
        while (end < text.Length)
        {
            char c = text[end];
            if (char.IsWhiteSpace(c) || c is ',' or ')' or ']' or ';' or '|')
            {
                break;
            }
            end++;
        }

        return end;
    }

    /// <summary>Selects a semantic ANSI color for a named key/value pair.</summary>
    private static string GetValueColor(string? key, string value, string fallbackColor)
    {
        if (string.Equals(key, "ScopeType", StringComparison.OrdinalIgnoreCase))
        {
            if (string.Equals(value, "Request", StringComparison.OrdinalIgnoreCase))
            {
                return AnsiBoldCyan;
            }
            if (string.Equals(value, "Internal", StringComparison.OrdinalIgnoreCase))
            {
                return AnsiBoldMagenta;
            }
        }

        string? tokenColor = GetStandaloneTokenColor(value);
        if (tokenColor is not null)
        {
            return tokenColor;
        }

        if (string.Equals(key, "QType", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(key, "RecordType", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(key, "Type", StringComparison.OrdinalIgnoreCase))
        {
            return AnsiMagenta;
        }

        // Preserve readability on error/warning messages while still highlighting structured parameters.
        return fallbackColor == AnsiReset ? AnsiBold : fallbackColor;
    }

    /// <summary>Selects a semantic ANSI color for standalone DNS keywords, booleans, numbers, durations, or IPv4 tokens.</summary>
    private static string? GetStandaloneTokenColor(ReadOnlySpan<char> token)
    {
        if (token.IsEmpty)
        {
            return null;
        }

        if (token.Equals("NOERROR", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("CACHE_HIT", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("CacheHit", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("SECURE", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("VALID", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("true", StringComparison.OrdinalIgnoreCase))
        {
            return AnsiGreen;
        }

        if (token.Equals("NXDOMAIN", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("NODATA", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("CACHE_MISS", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("CacheMiss", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("INSECURE", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("TIMEOUT", StringComparison.OrdinalIgnoreCase))
        {
            return AnsiYellow;
        }

        if (token.Equals("SERVFAIL", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("REFUSED", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("FORMERR", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("BOGUS", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("FAILED", StringComparison.OrdinalIgnoreCase) ||
            token.Equals("false", StringComparison.OrdinalIgnoreCase))
        {
            return AnsiRed;
        }

        // Multi-letter DNS RR types (skip single-letter "A" in prose so English "A ..." isn't miscolored).
        if (token.Equals("AAAA", StringComparison.Ordinal) ||
            token.Equals("CNAME", StringComparison.Ordinal) ||
            token.Equals("DNSKEY", StringComparison.Ordinal) ||
            token.Equals("RRSIG", StringComparison.Ordinal) ||
            token.Equals("HTTPS", StringComparison.Ordinal) ||
            token.Equals("SVCB", StringComparison.Ordinal) ||
            token.Equals("TXT", StringComparison.Ordinal) ||
            token.Equals("SOA", StringComparison.Ordinal) ||
            token.Equals("PTR", StringComparison.Ordinal) ||
            token.Equals("SRV", StringComparison.Ordinal) ||
            token.Equals("MX", StringComparison.Ordinal) ||
            token.Equals("NS", StringComparison.Ordinal) ||
            token.Equals("DS", StringComparison.Ordinal))
        {
            return AnsiMagenta;
        }

        if (IsNumericOrDurationOrIp(token))
        {
            return AnsiYellow;
        }

        return null;
    }

    private static bool IsNumericOrDurationOrIp(ReadOnlySpan<char> token)
    {
        if (!char.IsAsciiDigit(token[0]))
        {
            return false;
        }

        ReadOnlySpan<char> body = token;
        if (body.EndsWith("ms", StringComparison.Ordinal))
        {
            body = body[..^2];
        }
        else if (body.Length > 1 && body[^1] is 's' or 'm' or 'h')
        {
            body = body[..^1];
        }

        if (body.IsEmpty)
        {
            return false;
        }

        foreach (char c in body)
        {
            if (!char.IsAsciiDigit(c) && c != '.')
            {
                return false;
            }
        }

        return char.IsAsciiDigit(body[^1]);
    }

    private static bool IsWordChar(char c) => char.IsLetterOrDigit(c) || c is '_' or '-';
    private static bool IsKeyChar(char c) => char.IsLetterOrDigit(c) || c is '_' or '.' or '-';
    private static bool IsTokenChar(char c) => char.IsLetterOrDigit(c) || c is '_' or '.' or '-';

    /// <summary>Maps <see cref="LogLevel"/> values to compact 4-character tags matching .NET console formatters.</summary>
    private static string FormatLogLevel(LogLevel level) => level switch
    {
        LogLevel.Trace => "trce",
        LogLevel.Debug => "dbug",
        LogLevel.Information => "info",
        LogLevel.Warning => "warn",
        LogLevel.Error => "fail",
        LogLevel.Critical => "crit",
        _ => "none"
    };

    /// <summary>Maps <see cref="LogLevel"/> values to cross-platform ANSI foreground/badge sequences.</summary>
    private static string GetLevelColor(LogLevel level) => level switch
    {
        LogLevel.Trace => AnsiDim,
        LogLevel.Debug => AnsiCyan,
        LogLevel.Information => AnsiGreen,
        LogLevel.Warning => AnsiYellow,
        LogLevel.Error => AnsiRed,
        LogLevel.Critical => AnsiCriticalBadge,
        _ => AnsiReset
    };

    /// <summary>
    /// Detects whether ANSI escape sequences are supported on the target console stream across Windows, Linux, and macOS.
    /// </summary>
    private static bool DetectAnsiColorSupport(bool isErrorStream)
    {
        if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("NO_COLOR")) ||
            string.Equals(Environment.GetEnvironmentVariable("CLICOLOR"), "0", StringComparison.Ordinal) ||
            string.Equals(Environment.GetEnvironmentVariable("TERM"), "dumb", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        bool isRedirected = isErrorStream ? Console.IsErrorRedirected : Console.IsOutputRedirected;
        bool forceColor = !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("FORCE_COLOR")) ||
                          !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CLICOLOR_FORCE"));

        if (isRedirected && !forceColor)
        {
            return false;
        }

        if (OperatingSystem.IsWindows())
        {
            if (isRedirected && forceColor)
            {
                return true;
            }

            return TryEnableWindowsVirtualTerminal(isErrorStream ? StdErrorHandle : StdOutputHandle);
        }

        return true;
    }

    /// <summary>
    /// Enables <c>ENABLE_VIRTUAL_TERMINAL_PROCESSING</c> on the specified Windows standard console handle.
    /// </summary>
    private static bool TryEnableWindowsVirtualTerminal(int stdHandleId)
    {
        try
        {
            nint handle = GetStdHandle(stdHandleId);
            if (handle == 0 || handle == -1)
            {
                return false;
            }

            if (GetConsoleMode(handle, out uint mode) == 0)
            {
                return false;
            }

            if ((mode & EnableVirtualTerminalProcessing) != 0)
            {
                return true;
            }

            return SetConsoleMode(handle, mode | EnableVirtualTerminalProcessing) != 0;
        }
        catch
        {
            return false;
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint GetStdHandle(int nStdHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int GetConsoleMode(nint hConsoleHandle, out uint lpMode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int SetConsoleMode(nint hConsoleHandle, uint dwMode);

    /// <summary>Captures a rendered scope string alongside its original structured state object.</summary>
    private readonly record struct ScopeEntry(string Rendered, object? RawScope);

    /// <summary>Mutable callback state passed into <see cref="IExternalScopeProvider.ForEachScope{TState}"/> without closure allocations.</summary>
    private sealed class ScopeCollectorState
    {
        /// <summary>Gets the ordered list of active scopes from outer to inner.</summary>
        public List<ScopeEntry> Scopes { get; }

        /// <summary>Gets or sets the innermost observed <c>ScopeType</c> value.</summary>
        public string? InnermostScopeType { get; set; }

        /// <summary>Initializes a new collector wrapping <paramref name="scopes"/>.</summary>
        public ScopeCollectorState(List<ScopeEntry> scopes) => Scopes = scopes;
    }

    /// <summary>
    /// Lightweight category-bound <see cref="ILogger"/> forwarding log emissions and scopes to <see cref="DnsServerLoggerProvider"/>.
    /// </summary>
    private sealed class DnsServerLogger : ILogger
    {
        private readonly DnsServerLoggerProvider _provider;
        private readonly string _categoryName;

        /// <summary>Initializes a new <see cref="DnsServerLogger"/> for <paramref name="categoryName"/>.</summary>
        public DnsServerLogger(DnsServerLoggerProvider provider, string categoryName)
        {
            _provider = provider;
            _categoryName = categoryName;
        }

        /// <inheritdoc />
        public IDisposable BeginScope<TState>(TState state) where TState : notnull =>
            _provider._scopeProvider.Push(state);

        /// <inheritdoc />
        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None;

        /// <inheritdoc />
        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            _provider.WriteLog(_categoryName, logLevel, eventId, state, exception, formatter);
        }
    }
}