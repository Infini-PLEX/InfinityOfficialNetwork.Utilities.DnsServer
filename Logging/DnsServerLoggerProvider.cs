#nullable enable

using System.Globalization;
using System.IO;
using System.Text;
using InfinityOfficialNetwork.Utilities.DnsServer.Hosting;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Logging;

/// <summary>
/// Thread-safe custom <see cref="ILoggerProvider"/> supporting structured DNS scopes, runtime suppression of
/// per-request logs (<c>ScopeType=Request</c>) when disabled, clean timestamped multi-line console rendering,
/// and optional simultaneous log-file capture (used automatically in <c>--test</c> mode or via <c>--log-file</c>).
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Gives operators independent control over noisy per-request logging vs. <c>Internal</c> operational
/// telemetry (cache stats, scrubber sweeps, priority promotions/refreshes, keep-alive probes, lifecycle, and
/// test sentinel events) while writing identical uncolored output to console and test audit log files.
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
    private readonly DnsServerRuntimeControl _runtimeControl;
    private readonly object _writeLock = new();
    private readonly StreamWriter? _fileWriter;
    private IExternalScopeProvider _scopeProvider = new LoggerExternalScopeProvider();
    private bool _disposed;

    /// <summary>
    /// Initializes a new <see cref="DnsServerLoggerProvider"/> bound to startup runtime controls and optional log file output.
    /// </summary>
    /// <param name="runtimeControl">Immutable runtime control specifying <c>EnableRequestLogging</c> and optional log file path.</param>
    public DnsServerLoggerProvider(DnsServerRuntimeControl runtimeControl)
    {
        _runtimeControl = runtimeControl ?? throw new ArgumentNullException(nameof(runtimeControl));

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

        // Collect all active scope lines outermost-to-innermost and determine innermost ScopeType ("Request" vs "Internal").
        var scopeStrings = new List<string>();
        var collectorState = new ScopeCollectorState(scopeStrings);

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
                    callbackState.Scopes.Add(rendered);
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

        // Render structured multi-line record matching SimpleConsole layout without ANSI noise.
        var sb = new StringBuilder(256);
        sb.Append(DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss.fff ", CultureInfo.InvariantCulture));
        sb.Append(FormatLogLevel(logLevel));
        sb.Append(": ");
        sb.Append(categoryName);
        sb.Append('[');
        sb.Append(eventId.Id);
        sb.Append(']');
        sb.AppendLine();

        foreach (string scopeText in scopeStrings)
        {
            sb.Append("      => ");
            sb.AppendLine(scopeText);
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

        string renderedEntry = sb.ToString();

        lock (_writeLock)
        {
            if (_disposed)
            {
                return;
            }

            TextWriter target = logLevel >= LogLevel.Warning ? Console.Error : Console.Out;
            target.Write(renderedEntry);
            _fileWriter?.Write(renderedEntry);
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

    /// <summary>Mutable callback state passed into <see cref="IExternalScopeProvider.ForEachScope{TState}"/> without closure allocations.</summary>
    private sealed class ScopeCollectorState
    {
        /// <summary>Gets the ordered list of formatted scope strings from outer to inner.</summary>
        public List<string> Scopes { get; }

        /// <summary>Gets or sets the innermost observed <c>ScopeType</c> value.</summary>
        public string? InnermostScopeType { get; set; }

        /// <summary>Initializes a new collector wrapping <paramref name="scopes"/>.</summary>
        public ScopeCollectorState(List<string> scopes) => Scopes = scopes;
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
