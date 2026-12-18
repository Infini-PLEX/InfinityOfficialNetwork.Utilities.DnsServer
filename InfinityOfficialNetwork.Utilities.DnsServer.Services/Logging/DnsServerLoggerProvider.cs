#nullable enable

using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Channels;
using System.Threading.Tasks;
using InfinityOfficialNetwork.Utilities.DnsServer.Hosting;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Logging;

/// <summary>
/// Thread-safe non-blocking custom <see cref="ILoggerProvider"/> supporting structured DNS scopes,
/// asynchronous background rendering, lossy backpressure protection against console stalls,
/// and optional plain audit log files.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Decouples packet/query execution threads from console/disk I/O bottlenecks. Under extreme log spam
/// or console rendering stalls, caller threads never block; non-critical logs are dropped if the internal buffer saturates.
/// </para>
/// <para>
/// <b>Contract:</b> All emitted log records preserve synchronous <see cref="IExternalScopeProvider"/> context before enqueueing
/// onto a bounded drop-write channel drained by a dedicated asynchronous background worker task.
/// </para>
/// </remarks>
internal sealed partial class DnsServerLoggerProvider : ILoggerProvider, ISupportExternalScope, IAsyncDisposable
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
    private readonly StreamWriter? _fileWriter;
    private readonly bool _useColorOut;
    private readonly bool _useColorErr;

    private readonly Channel<LogMessagePayload> _channel;
    private readonly Task _workerTask;
    private readonly CancellationTokenSource _cts = new();

    private IExternalScopeProvider _scopeProvider = new LoggerExternalScopeProvider();
    private int _droppedLogsCount;
    private int _disposeState;

    /// <summary>
    /// Initializes a new <see cref="DnsServerLoggerProvider"/>, starts the background logging consumer task,
    /// configures ANSI terminal modes, and enables non-blocking asynchronous console logging.
    /// </summary>
    /// <param name="runtimeControl">Runtime control specifying request logging toggles and audit log file path.</param>
    /// <param name="channelCapacity">Configured bounded log channel capacity (<c>&gt;= 100</c>).</param>
    public DnsServerLoggerProvider(DnsServerRuntimeControl runtimeControl, int channelCapacity = 10_000)
    {
        _runtimeControl = runtimeControl ?? throw new ArgumentNullException(nameof(runtimeControl));
        int boundedCapacity = Math.Clamp(channelCapacity, 100, 1_000_000);

        // Re-assert QuickEdit mode and clear mouse-capture flags to ensure text selection is enabled.
        EnableWindowsQuickEditMode();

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

        // Bounded channel: If the console stalls, DropWrite ensures caller threads NEVER block.
        _channel = Channel.CreateBounded<LogMessagePayload>(new BoundedChannelOptions(boundedCapacity)
        {
            SingleWriter = false,
            SingleReader = true,
            FullMode = BoundedChannelFullMode.DropWrite
        });

        // Dedicated background worker task for writing asynchronously to stdout/stderr and file.
        _workerTask = Task.Run(ProcessLogQueueAsync);
    }

    /// <inheritdoc />
    public void SetScopeProvider(IExternalScopeProvider scopeProvider)
    {
        _scopeProvider = scopeProvider ?? throw new ArgumentNullException(nameof(scopeProvider));
    }

    /// <inheritdoc />
    public ILogger CreateLogger(string categoryName) => new DnsServerLogger(this, categoryName);

    /// <summary>
    /// Captures the structured state and scopes synchronously (to preserve execution context),
    /// then enqueues to the background writer queue without blocking.
    /// </summary>
    internal void WriteLog<TState>(
        string categoryName,
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter)
    {
        ArgumentNullException.ThrowIfNull(categoryName);
        ArgumentNullException.ThrowIfNull(formatter);

        if (logLevel == LogLevel.None || Volatile.Read(ref _disposeState) != 0)
        {
            return;
        }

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
                            if (string.Equals(st, "Request", StringComparison.OrdinalIgnoreCase))
                            {
                                callbackState.IsQueryRelated = true;
                            }
                        }
                        else if (string.Equals(kvp.Key, "ResolutionId", StringComparison.Ordinal) ||
                                 string.Equals(kvp.Key, "ResolveTarget", StringComparison.Ordinal) ||
                                 string.Equals(kvp.Key, "ResolveType", StringComparison.Ordinal) ||
                                 string.Equals(kvp.Key, "ScrapeDomain", StringComparison.Ordinal) ||
                                 string.Equals(kvp.Key, "ScrapeQClass", StringComparison.Ordinal) ||
                                 string.Equals(kvp.Key, "UpstreamWorker", StringComparison.Ordinal) ||
                                 string.Equals(kvp.Key, "ProbeType", StringComparison.Ordinal) ||
                                 string.Equals(kvp.Key, "RequestId", StringComparison.Ordinal) ||
                                 string.Equals(kvp.Key, "QueryId", StringComparison.Ordinal) ||
                                 string.Equals(kvp.Key, "DnsTxId", StringComparison.Ordinal) ||
                                 string.Equals(kvp.Key, "QName", StringComparison.Ordinal))
                        {
                            callbackState.IsQueryRelated = true;
                        }
                        else if (string.Equals(kvp.Key, "InternalScope", StringComparison.Ordinal) && kvp.Value is string iscope)
                        {
                            if (iscope.StartsWith("DnsCacheScrubber.DomainScrape", StringComparison.OrdinalIgnoreCase) ||
                                iscope.StartsWith("DnsCacheScrubber.PriorityRefresh", StringComparison.OrdinalIgnoreCase) ||
                                iscope.StartsWith("TcpServerWorker", StringComparison.OrdinalIgnoreCase) ||
                                iscope.StartsWith("TcpKeepAliveProbe", StringComparison.OrdinalIgnoreCase))
                            {
                                callbackState.IsQueryRelated = true;
                            }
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

        // Fast-path drop all query-related logs when request logging is disabled, preserving strictly operational server banners.
        string? innermostScopeType = collectorState.InnermostScopeType;
        bool isRequestLog = innermostScopeType is not null
            ? string.Equals(innermostScopeType, "Request", StringComparison.OrdinalIgnoreCase)
            : DnsRequestContextAccessor.IsCurrentScopeRequest;

        bool isQueryRelated = isRequestLog
            || collectorState.IsQueryRelated
            || DnsRequestContextAccessor.IsCurrentScopeQueryRelated
            || IsQueryRelatedCategory(categoryName);

        if (!_runtimeControl.EnableRequestLogging && isQueryRelated)
        {
            return;
        }

        string message = formatter(state, exception);
        if (string.IsNullOrEmpty(message) && exception is null)
        {
            return;
        }

        // Snapshot state pairs now before returning control to the caller thread.
        List<KeyValuePair<string, object?>>? statePairs = null;
        if (state is IEnumerable<KeyValuePair<string, object?>> pairsList)
        {
            statePairs = new List<KeyValuePair<string, object?>>(pairsList);
        }

        var payload = new LogMessagePayload(
            DateTimeOffset.Now,
            logLevel,
            categoryName,
            eventId,
            scopeEntries,
            statePairs,
            message,
            exception?.ToString());

        if (!_channel.Writer.TryWrite(payload))
        {
            Interlocked.Increment(ref _droppedLogsCount);
        }
    }

    /// <summary>
    /// Asynchronous background worker loop that drains the bounded log channel and writes formatted entries
    /// to console and file asynchronously without blocking worker threads or crashing on broken pipe faults.
    /// </summary>
    private async Task ProcessLogQueueAsync()
    {
        ChannelReader<LogMessagePayload> reader = _channel.Reader;

        try
        {
            while (await reader.WaitToReadAsync(_cts.Token).ConfigureAwait(false))
            {
                while (reader.TryRead(out LogMessagePayload? item))
                {
                    if (item is null)
                    {
                        continue;
                    }

                    try
                    {
                        int dropped = Interlocked.Exchange(ref _droppedLogsCount, 0);
                        if (dropped > 0)
                        {
                            string dropWarning = $"[DnsServerLogger] Warning: Dropped {dropped} log entries due to console/disk saturation.\n";
                            await Console.Error.WriteAsync(dropWarning).ConfigureAwait(false);
                            if (_fileWriter is not null)
                            {
                                await _fileWriter.WriteAsync(dropWarning).ConfigureAwait(false);
                            }
                        }

                        bool isErrorStream = item.LogLevel >= LogLevel.Warning;
                        bool useColor = isErrorStream ? _useColorErr : _useColorOut;

                        string? plainEntry = (_fileWriter is not null || !useColor)
                            ? RenderPlainEntry(item.Timestamp, item.LogLevel, item.CategoryName, item.EventId, item.Scopes, item.Message, item.ExceptionString)
                            : null;

                        string? coloredEntry = useColor
                            ? RenderColoredEntry(item.Timestamp, item.LogLevel, item.CategoryName, item.EventId, item.Scopes, item.StatePairs, item.Message, item.ExceptionString)
                            : null;

                        TextWriter target = isErrorStream ? Console.Error : Console.Out;
                        await target.WriteAsync(coloredEntry ?? plainEntry!).ConfigureAwait(false);

                        if (plainEntry is not null && _fileWriter is not null)
                        {
                            await _fileWriter.WriteAsync(plainEntry).ConfigureAwait(false);
                        }
                    }
                    catch (Exception ex) when (ex is IOException or ObjectDisposedException)
                    {
                        // Console pipe closed or file writer disposed during process teardown; keep draining cleanly.
                    }
                    catch (Exception ex)
                    {
                        try
                        {
                            await Console.Error.WriteLineAsync($"[DnsServerLogger] Failed rendering log entry: {ex.GetType().Name}: {ex.Message}").ConfigureAwait(false);
                        }
                        catch (Exception innerEx) when (innerEx is IOException or ObjectDisposedException)
                        {
                            // Ignore if stderr itself is unavailable.
                        }
                    }
                }
            }
        }
        catch (OperationCanceledException) when (_cts.IsCancellationRequested)
        {
            // Forced shutdown cancellation after drain grace timeout elapsed.
        }
        catch (ChannelClosedException)
        {
            // Channel completed and fully drained.
        }
        catch (ObjectDisposedException)
        {
            // CancellationTokenSource was already torn down after worker wait timeout.
        }
        finally
        {
            if (_fileWriter is not null)
            {
                try
                {
                    await _fileWriter.FlushAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is IOException or ObjectDisposedException)
                {
                    // File stream may already be closed during process exit.
                }

                try
                {
                    await _fileWriter.DisposeAsync().ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is IOException or ObjectDisposedException)
                {
                    // Ignore teardown I/O faults cleanly.
                }
            }
        }
    }

    private const int StdInputHandle = -10;
    private const uint EnableMouseInput = 0x0010;
    private const uint EnableQuickEditMode = 0x0040;
    private const uint EnableExtendedFlags = 0x0080;

    private static void EnableWindowsQuickEditMode()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        try
        {
            nint stdin = GetStdHandle(StdInputHandle);
            if (stdin == 0 || stdin == -1)
            {
                return;
            }

            if (GetConsoleMode(stdin, out uint mode) != 0)
            {
                // Clear mouse input capture so the console host performs text selection,
                // and apply QuickEdit mode using EnableExtendedFlags.
                mode &= ~EnableMouseInput;
                mode |= EnableQuickEditMode | EnableExtendedFlags;
                SetConsoleMode(stdin, mode);
            }
        }
        catch (Exception ex) when (ex is ExternalException or DllNotFoundException or EntryPointNotFoundException or InvalidOperationException or IOException)
        {
        }
    }

    /// <summary>
    /// Detects whether ANSI escape sequences are supported on the target console stream.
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
        catch (Exception ex) when (ex is ExternalException or DllNotFoundException or EntryPointNotFoundException or InvalidOperationException or IOException)
        {
            return false;
        }
    }

    /// <summary>
    /// Completes the log queue channel, waits briefly for pending entries to flush asynchronously,
    /// cancels stalled I/O if needed, and disposes provider resources.
    /// </summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposeState, 1) != 0)
        {
            return;
        }

        _channel.Writer.TryComplete();

        bool workerExited = true;
        try
        {
            using var timeoutCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(1500));
            await _workerTask.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            try
            {
                _cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            try
            {
                using var forceTimeoutCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
                await _workerTask.WaitAsync(forceTimeoutCts.Token).ConfigureAwait(false);
            }
            catch (Exception)
            {
                workerExited = false;
            }
        }
        catch (Exception)
        {
            workerExited = true;
        }

        if (workerExited)
        {
            _cts.Dispose();
        }
    }

    /// <summary>
    /// Synchronously completes the log queue channel, waits for pending logs to drain, and disposes provider resources.
    /// </summary>
    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposeState, 1) != 0)
        {
            return;
        }

        _channel.Writer.TryComplete();

        bool workerExited = true;
        try
        {
            if (!_workerTask.Wait(TimeSpan.FromMilliseconds(1500)))
            {
                try
                {
                    _cts.Cancel();
                }
                catch (ObjectDisposedException)
                {
                }

                workerExited = _workerTask.Wait(TimeSpan.FromMilliseconds(500));
            }
        }
        catch (AggregateException)
        {
            workerExited = true;
        }

        if (workerExited)
        {
            _cts.Dispose();
        }
    }


    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint GetStdHandle(int nStdHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int GetConsoleMode(nint hConsoleHandle, out uint lpMode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int SetConsoleMode(nint hConsoleHandle, uint dwMode);

    private readonly record struct ScopeEntry(string Rendered, object? RawScope);

    private sealed record LogMessagePayload(
        DateTimeOffset Timestamp,
        LogLevel LogLevel,
        string CategoryName,
        EventId EventId,
        List<ScopeEntry> Scopes,
        List<KeyValuePair<string, object?>>? StatePairs,
        string Message,
        string? ExceptionString);

    private sealed class ScopeCollectorState
    {
        public List<ScopeEntry> Scopes { get; }
        public string? InnermostScopeType { get; set; }
        public bool IsQueryRelated { get; set; }
        public ScopeCollectorState(List<ScopeEntry> scopes) => Scopes = scopes;
    }

    private static bool IsQueryRelatedCategory(string categoryName)
    {
        return categoryName.EndsWith(".DnsRecursiveResolver", StringComparison.Ordinal) ||
               categoryName.EndsWith(".UpstreamTransportExecutor", StringComparison.Ordinal) ||
               categoryName.EndsWith(".DnsTcpConnectionPool", StringComparison.Ordinal) ||
               categoryName.EndsWith(".UpstreamServerHealthManager", StringComparison.Ordinal) ||
               categoryName.EndsWith(".DnsSpecialUseHandler", StringComparison.Ordinal) ||
               categoryName.EndsWith(".DnssecValidator", StringComparison.Ordinal) ||
               categoryName.EndsWith(".DnsWireProtocol", StringComparison.Ordinal) ||
               categoryName.EndsWith(".DnsRecordCache", StringComparison.Ordinal) ||
               categoryName.EndsWith(".DnsTrafficAnomalyModeler", StringComparison.Ordinal);
    }

    private sealed class DnsServerLogger : ILogger
    {
        private readonly DnsServerLoggerProvider _provider;
        private readonly string _categoryName;

        public DnsServerLogger(DnsServerLoggerProvider provider, string categoryName)
        {
            _provider = provider;
            _categoryName = categoryName;
        }

        public IDisposable BeginScope<TState>(TState state) where TState : notnull =>
            _provider._scopeProvider.Push(state);

        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None;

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
