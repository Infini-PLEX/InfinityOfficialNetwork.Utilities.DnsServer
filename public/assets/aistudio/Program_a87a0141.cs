#nullable enable

using System;
using System.Buffers.Binary;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CompliantTcpDnsServer;

/// <summary>
/// Application entry point configuring Generic Host Dependency Injection, appsettings.json + CLI options binding,
/// validation, readable scoped console logging (Trace/Debug under DEBUG), and DNS hosted services.
/// </summary>
internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        bool verboseLogging = args.Any(a => a is "-v" or "--verbose");
        string? cliHost = ReadCliValue(args, "--host");
        int? cliUdpPort = ReadCliInt(args, "--udp-port");
        int? cliTcpPort = ReadCliInt(args, "--tcp-port");
        string? cliMode = ReadCliValue(args, "--mode");
        string? cliUpstream = ReadCliValue(args, "--upstream");

        string[] hostArgs = FilterHostArgs(args);
        HostApplicationBuilder builder = Host.CreateApplicationBuilder(hostArgs);

        string baseSettingsPath = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
        if (File.Exists(baseSettingsPath))
        {
            builder.Configuration.AddJsonFile(baseSettingsPath, optional: true, reloadOnChange: true);
        }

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
        builder.Logging.SetMinimumLevel(verboseLogging ? LogLevel.Debug : LogLevel.Information);
#endif
        builder.Logging.AddFilter("Microsoft", LogLevel.Warning);
        builder.Logging.AddFilter("System", LogLevel.Warning);

        builder.Services
            .AddOptions<DnsServerOptions>()
            .BindConfiguration("DnsServer")
            .Configure(opts =>
            {
                if (verboseLogging) opts.Verbose = true;
                if (!string.IsNullOrWhiteSpace(cliHost)) opts.BindHost = cliHost;
                if (cliUdpPort.HasValue) opts.UdpPort = cliUdpPort.Value;
                if (cliTcpPort.HasValue) opts.TcpPort = cliTcpPort.Value;
                if (!string.IsNullOrWhiteSpace(cliMode) &&
                    Enum.TryParse<DnsResolutionMode>(cliMode, ignoreCase: true, out DnsResolutionMode parsedMode))
                {
                    opts.ResolutionMode = parsedMode;
                }
                if (!string.IsNullOrWhiteSpace(cliUpstream))
                {
                    opts.PredefinedUpstreamServers = cliUpstream
                        .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                        .ToList();
                }
            });

        builder.Services.AddSingleton<IValidateOptions<DnsServerOptions>, DnsServerOptionsValidator>();
        builder.Services.AddSingleton<IDnsRecordCache, DnsRecordCache>();
        builder.Services.AddSingleton<IDnsTcpConnectionPool, DnsTcpConnectionPool>();
        builder.Services.AddSingleton<IDnsRecursiveResolver, DnsRecursiveResolver>();

        builder.Services.AddHostedService<DnsServerHost>();
        builder.Services.AddHostedService<DnsServerTelemetryService>();

        IHost host = builder.Build();
        ILogger logger = host.Services.GetRequiredService<ILoggerFactory>().CreateLogger("CompliantTcpDnsServer.Program");

        try
        {
            DnsServerOptions opts = host.Services.GetRequiredService<IOptions<DnsServerOptions>>().Value;
            string upstreamSummary = opts.ResolutionMode == DnsResolutionMode.PredefinedUpstream
                ? string.Join(", ", opts.PredefinedUpstreamServers)
                : "IANA-Root-Hints";

            logger.LogInformation(
                "Starting CompliantTcpDnsServer on UDP {UdpBindHost}:{UdpPort} and TCP {TcpBindHost}:{TcpPort} " +
                "(ResolutionMode={ResolutionMode}, Upstream={Upstream}, UpstreamTransport=TCP-Only, Hedging={Hedging}/{HedgeDelayMs}ms, " +
                "Verbose={Verbose}, MinimalResponses={MinimalResponses}, SpecialUseLocalDomains={SpecialUse}, " +
                "AllowPrivateNs={AllowPrivate}, AllowLoopbackNs={AllowLoopback}, BuildMode={BuildMode})",
                opts.BindHost,
                opts.UdpPort,
                opts.BindHost,
                opts.TcpPort,
                opts.ResolutionMode,
                upstreamSummary,
                opts.EnableUpstreamHedging,
                (int)opts.UpstreamHedgingDelay.TotalMilliseconds,
                opts.Verbose,
                opts.MinimalResponses,
                opts.EnableSpecialUseLocalDomains,
                opts.AllowPrivateNameserverIps,
                opts.AllowLoopbackNameserverIps,
#if DEBUG
                "DEBUG"
#else
                "RELEASE"
#endif
            );

            await host.RunAsync();
            logger.LogInformation("DNS server host exited cleanly.");
            return 0;
        }
        catch (OptionsValidationException ex)
        {
            logger.LogCritical(ex, "Invalid DNS server configuration: {Failures}", string.Join("; ", ex.Failures));
            return 1;
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.AccessDenied)
        {
            logger.LogCritical(
                ex,
                "Permission denied binding DNS port ({ErrorCode}). Run as Administrator/root or grant CAP_NET_BIND_SERVICE.",
                ex.SocketErrorCode);
            return 1;
        }
        catch (Exception ex)
        {
            logger.LogCritical(ex, "Fatal DNS server error ({ExceptionType}): {Message}", ex.GetType().Name, ex.Message);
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

    private static string? ReadCliValue(string[] args, string flagName)
    {
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i].StartsWith(flagName + "=", StringComparison.OrdinalIgnoreCase))
            {
                return args[i][(flagName.Length + 1)..];
            }
            if (string.Equals(args[i], flagName, StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                return args[i + 1];
            }
        }
        return null;
    }

    private static int? ReadCliInt(string[] args, string flagName)
    {
        string? val = ReadCliValue(args, flagName);
        return int.TryParse(val, CultureInfo.InvariantCulture, out int parsed) ? parsed : null;
    }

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
            if (a is "--host" or "--udp-port" or "--tcp-port" or "--mode" or "--upstream")
            {
                i++;
                continue;
            }
            if (a.StartsWith("--host=", StringComparison.OrdinalIgnoreCase) ||
                a.StartsWith("--udp-port=", StringComparison.OrdinalIgnoreCase) ||
                a.StartsWith("--tcp-port=", StringComparison.OrdinalIgnoreCase) ||
                a.StartsWith("--mode=", StringComparison.OrdinalIgnoreCase) ||
                a.StartsWith("--upstream=", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            list.Add(a);
        }
        return list.ToArray();
    }
}

#region Configuration, Structured Scope Formatting & Telemetry Hosted Service

/// <summary>
/// Selects how the server resolves uncached external DNS queries (always using TCP-only upstream transport, never system DNS).
/// </summary>
internal enum DnsResolutionMode
{
    /// <summary>Full iterative recursive resolution starting from hardcoded IANA Root Hints.</summary>
    RecursiveFromRoots = 0,

    /// <summary>Forward queries over TCP-only (RD=1) to predefined IP/port DNS server endpoints.</summary>
    PredefinedUpstream = 1
}

/// <summary>
/// ILogger scope state implementing <see cref="IReadOnlyList{T}"/> for structured providers and
/// readable <c>Key=Value</c> <see cref="ToString"/> rendering for console logs.
/// </summary>
internal sealed class DnsLogScope : IReadOnlyList<KeyValuePair<string, object?>>
{
    private readonly KeyValuePair<string, object?>[] _items;
    private readonly string _formatted;

    public DnsLogScope(params (string Key, object? Value)[] entries)
    {
        _items = new KeyValuePair<string, object?>[entries.Length];
        var sb = new StringBuilder();
        for (int i = 0; i < entries.Length; i++)
        {
            _items[i] = new KeyValuePair<string, object?>(entries[i].Key, entries[i].Value);
            if (i > 0) sb.Append(' ');
            sb.Append(entries[i].Key).Append('=').Append(entries[i].Value ?? "<null>");
        }
        _formatted = sb.ToString();
    }

    public DnsLogScope(IReadOnlyDictionary<string, object?> merged)
    {
        _items = new KeyValuePair<string, object?>[merged.Count];
        var sb = new StringBuilder();
        int i = 0;
        foreach (KeyValuePair<string, object?> kvp in merged)
        {
            _items[i] = kvp;
            if (i > 0) sb.Append(' ');
            sb.Append(kvp.Key).Append('=').Append(kvp.Value ?? "<null>");
            i++;
        }
        _formatted = sb.ToString();
    }

    public int Count => _items.Length;
    public KeyValuePair<string, object?> this[int index] => _items[index];
    public IEnumerator<KeyValuePair<string, object?>> GetEnumerator() => ((IEnumerable<KeyValuePair<string, object?>>)_items).GetEnumerator();
    IEnumerator IEnumerable.GetEnumerator() => _items.GetEnumerator();
    public override string ToString() => _formatted;
}

/// <summary>
/// Tracks and merges the active DNS client request's structured scope properties across async flows
/// so decoupled components (e.g., <see cref="TcpServerWorker"/>) attach readable client request scopes to all logs.
/// </summary>
internal static class DnsRequestContextAccessor
{
    private sealed record ScopeSnapshot(
        IReadOnlyDictionary<string, object?> Merged,
        DnsLogScope FormattedScope);

    private static readonly AsyncLocal<ScopeSnapshot?> CurrentScope = new();

    public static DnsLogScope? CurrentScopeObject => CurrentScope.Value?.FormattedScope;

    public static object? GetValue(string key) =>
        CurrentScope.Value?.Merged.GetValueOrDefault(key);

    public static IDisposable Push(ILogger logger, params (string Key, object? Value)[] entries)
    {
        ScopeSnapshot? previous = CurrentScope.Value;
        var merged = previous is not null
            ? new Dictionary<string, object?>(previous.Merged, StringComparer.Ordinal)
            : new Dictionary<string, object?>(entries.Length, StringComparer.Ordinal);

        foreach ((string key, object? value) in entries)
        {
            merged[key] = value;
        }

        var deltaScope = new DnsLogScope(entries);
        var fullScope = new DnsLogScope(merged);
        CurrentScope.Value = new ScopeSnapshot(merged, fullScope);

        IDisposable? loggerScope = logger.BeginScope(deltaScope);
        return new PopScope(previous, loggerScope);
    }

    private sealed class PopScope : IDisposable
    {
        private readonly ScopeSnapshot? _previous;
        private readonly IDisposable? _loggerScope;
        private int _disposed;

        public PopScope(ScopeSnapshot? previous, IDisposable? loggerScope)
        {
            _previous = previous;
            _loggerScope = loggerScope;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _loggerScope?.Dispose();
                CurrentScope.Value = _previous;
            }
        }
    }
}

/// <summary>
/// Configuration options for the recursive/forwarding UDP+TCP DNS server.
/// </summary>
internal sealed class DnsServerOptions
{
    public string BindHost { get; set; } = "127.0.0.1";
    public int UdpPort { get; set; } = 53;
    public int TcpPort { get; set; } = 53;

    public DnsResolutionMode ResolutionMode { get; set; } = DnsResolutionMode.RecursiveFromRoots;
    public List<string> PredefinedUpstreamServers { get; set; } = new() { "1.1.1.1:53", "8.8.8.8:53" };

    public bool EnableUpstreamHedging { get; set; } = true;
    public TimeSpan UpstreamHedgingDelay { get; set; } = TimeSpan.FromMilliseconds(450);

    public int MaxConcurrentClientHandlers { get; set; } = 4096;
    public int MaxConcurrentTcpConnections { get; set; } = 1024;
    public int MaxInFlightQueriesPerTcpConnection { get; set; } = 100;
    public int ServerTcpIdleTimeoutSeconds { get; set; } = 120; // RFC 1035 §4.2.2

    public TimeSpan PerClientQueryBudget { get; set; } = TimeSpan.FromSeconds(25);
    public TimeSpan UpstreamQueryTimeout { get; set; } = TimeSpan.FromMilliseconds(2500);
    public TimeSpan UpstreamConnectTimeout { get; set; } = TimeSpan.FromMilliseconds(1500);
    public TimeSpan UpstreamIdleTimeout { get; set; } = TimeSpan.FromMinutes(2);
    public TimeSpan UpstreamKeepAliveInterval { get; set; } = TimeSpan.FromSeconds(25);
    public TimeSpan EndpointBackoffDuration { get; set; } = TimeSpan.FromSeconds(45);

    public bool MinimalResponses { get; set; } = true;
    public int MaxResponseUdpSize { get; set; } = 1232; // DNS Flag Day 2020
    public uint MaxPositiveTtlSeconds { get; set; } = 86400;
    public uint MaxNegativeTtlSeconds { get; set; } = 3600;
    public int MaxRecordCacheEntries { get; set; } = 20_000;
    public int MaxDelegationCacheEntries { get; set; } = 10_000;

    public bool EnableSpecialUseLocalDomains { get; set; } = true;
    public bool AllowPrivateNameserverIps { get; set; } = false;
    public bool AllowLoopbackNameserverIps { get; set; } = false;
    public bool EnableDsoKeepAliveProbe { get; set; } = true;

    public int TelemetryIntervalSeconds { get; set; } = 30;
    public bool Verbose { get; set; }
}

/// <summary>
/// Validates <see cref="DnsServerOptions"/> at host startup (including IP-only upstream endpoints to prevent system DNS usage).
/// </summary>
internal sealed class DnsServerOptionsValidator : IValidateOptions<DnsServerOptions>
{
    public ValidateOptionsResult Validate(string? name, DnsServerOptions options)
    {
        var failures = new List<string>();

        if (string.IsNullOrWhiteSpace(options.BindHost) || !IPAddress.TryParse(options.BindHost, out IPAddress? bindIp))
        {
            failures.Add($"BindHost '{options.BindHost}' must be a valid IP address.");
            bindIp = null;
        }

        if (options.UdpPort is < 1 or > 65535)
            failures.Add($"UdpPort {options.UdpPort} must be between 1 and 65535.");

        if (options.TcpPort is < 1 or > 65535)
            failures.Add($"TcpPort {options.TcpPort} must be between 1 and 65535.");

        if (!Enum.IsDefined(options.ResolutionMode))
            failures.Add($"Invalid ResolutionMode '{options.ResolutionMode}'.");

        if (options.ResolutionMode == DnsResolutionMode.PredefinedUpstream)
        {
            if (options.PredefinedUpstreamServers is null || options.PredefinedUpstreamServers.Count == 0)
            {
                failures.Add("PredefinedUpstreamServers must contain at least one IP or IP:Port endpoint when ResolutionMode is PredefinedUpstream.");
            }
            else
            {
                foreach (string entry in options.PredefinedUpstreamServers)
                {
                    if (!TryParseUpstreamIpEndPoint(entry, out IPEndPoint? ep))
                    {
                        failures.Add($"PredefinedUpstreamServers entry '{entry}' must be a valid IP address or IP:Port (hostnames are disallowed because system DNS is disabled).");
                    }
                    else if (bindIp is not null && ep!.Port == options.TcpPort &&
                             (ep.Address.Equals(bindIp) ||
                              ((bindIp.Equals(IPAddress.Any) || bindIp.Equals(IPAddress.IPv6Any)) && IPAddress.IsLoopback(ep.Address))))
                    {
                        failures.Add($"PredefinedUpstreamServers entry '{entry}' points to this DNS server's own listening TCP port.");
                    }
                }
            }
        }

        if (options.UpstreamHedgingDelay <= TimeSpan.Zero)
            failures.Add("UpstreamHedgingDelay must be positive.");

        if (options.MaxConcurrentClientHandlers < 1)
            failures.Add("MaxConcurrentClientHandlers must be >= 1.");

        if (options.MaxConcurrentTcpConnections < 1)
            failures.Add("MaxConcurrentTcpConnections must be >= 1.");

        if (options.MaxInFlightQueriesPerTcpConnection < 1)
            failures.Add("MaxInFlightQueriesPerTcpConnection must be >= 1.");

        if (options.ServerTcpIdleTimeoutSeconds is < 5 or > 6553)
            failures.Add("ServerTcpIdleTimeoutSeconds must be between 5 and 6553 (RFC 7828 100ms unit range).");

        if (options.MaxResponseUdpSize is < 512 or > 4096)
            failures.Add("MaxResponseUdpSize must be between 512 and 4096.");

        if (options.PerClientQueryBudget <= TimeSpan.Zero)
            failures.Add("PerClientQueryBudget must be positive.");

        if (options.UpstreamQueryTimeout <= TimeSpan.Zero)
            failures.Add("UpstreamQueryTimeout must be positive.");

        if (options.UpstreamConnectTimeout <= TimeSpan.Zero)
            failures.Add("UpstreamConnectTimeout must be positive.");

        if (options.UpstreamIdleTimeout <= TimeSpan.Zero)
            failures.Add("UpstreamIdleTimeout must be positive.");

        if (options.UpstreamKeepAliveInterval <= TimeSpan.Zero)
            failures.Add("UpstreamKeepAliveInterval must be positive.");

        if (options.EndpointBackoffDuration < TimeSpan.Zero)
            failures.Add("EndpointBackoffDuration cannot be negative.");

        if (options.MaxRecordCacheEntries < 100)
            failures.Add("MaxRecordCacheEntries must be >= 100.");

        if (options.MaxDelegationCacheEntries < 100)
            failures.Add("MaxDelegationCacheEntries must be >= 100.");

        if (options.TelemetryIntervalSeconds < 0)
            failures.Add("TelemetryIntervalSeconds cannot be negative.");

        return failures.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    public static bool TryParseUpstreamIpEndPoint(string raw, out IPEndPoint? endPoint)
    {
        endPoint = null;
        if (string.IsNullOrWhiteSpace(raw)) return false;

        string trimmed = raw.Trim();
        if (IPEndPoint.TryParse(trimmed, out IPEndPoint? parsedEp))
        {
            if (parsedEp.Port == 0)
            {
                parsedEp = new IPEndPoint(parsedEp.Address, 53);
            }
            endPoint = parsedEp;
            return true;
        }

        if (IPAddress.TryParse(trimmed, out IPAddress? parsedIp))
        {
            endPoint = new IPEndPoint(parsedIp, 53);
            return true;
        }

        return false;
    }
}

/// <summary>
/// Periodic telemetry hosted service logging cache occupancy and active upstream TCP worker metrics.
/// </summary>
internal sealed class DnsServerTelemetryService : BackgroundService
{
    private readonly IDnsTcpConnectionPool _pool;
    private readonly IDnsRecordCache _cache;
    private readonly IDnsRecursiveResolver _resolver;
    private readonly DnsServerOptions _options;
    private readonly ILogger<DnsServerTelemetryService> _logger;

    public DnsServerTelemetryService(
        IDnsTcpConnectionPool pool,
        IDnsRecordCache cache,
        IDnsRecursiveResolver resolver,
        IOptions<DnsServerOptions> options,
        ILogger<DnsServerTelemetryService> logger)
    {
        _pool = pool ?? throw new ArgumentNullException(nameof(pool));
        _cache = cache ?? throw new ArgumentNullException(nameof(cache));
        _resolver = resolver ?? throw new ArgumentNullException(nameof(resolver));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (_options.TelemetryIntervalSeconds <= 0)
        {
            return;
        }

        using IDisposable? scope = _logger.BeginScope(new DnsLogScope(("Component", nameof(DnsServerTelemetryService))));

        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(_options.TelemetryIntervalSeconds));
        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                if (!_options.Verbose && !_logger.IsEnabled(LogLevel.Debug))
                {
                    continue;
                }

                DnsRecordCacheStats stats = _cache.GetStats();
                IReadOnlyList<ConnectionSnapshot> workers = _pool.GetSnapshots();
                int backoffCount = _resolver.GetActiveBackoffCount();

                _logger.LogInformation(
                    "Server Telemetry: Mode={Mode}, ActiveUpstreamWorkers={ActiveWorkers}, CachedRecords={Records}, " +
                    "CachedNxDomains={NxDomains}, CachedDelegations={Delegations}, ActiveEndpointBackoffs={Backoffs}",
                    _options.ResolutionMode,
                    workers.Count,
                    stats.RecordEntries,
                    stats.NxDomainEntries,
                    stats.DelegationEntries,
                    backoffCount);

#if DEBUG
                if (_logger.IsEnabled(LogLevel.Trace))
                {
                    foreach (ConnectionSnapshot w in workers)
                    {
                        _logger.LogTrace(
                            "Worker Snapshot: Endpoint={Endpoint}, Usable={Usable}, ServerClose={ServerClose}, " +
                            "IdleElapsedMs={IdleElapsedMs:0}, IdleTimeoutMs={IdleTimeoutMs:0}, Source={Source}, " +
                            "QueriesCompleted={QueriesCompleted}, InFlight={InFlight}",
                            w.RemoteEndPoint,
                            w.IsUsable,
                            w.ServerRequestedClose,
                            w.IdleElapsed.TotalMilliseconds,
                            w.IdleTimeout.TotalMilliseconds,
                            w.TimeoutSource,
                            w.QueriesCompleted,
                            w.InFlightCount);
                    }
                }
#endif
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            _logger.LogDebug("Telemetry background service stopping.");
        }
    }
}

#endregion

#region Concurrent UDP & TCP DNS Server Hosted Service

/// <summary>
/// Hosted service operating concurrent, non-blocking UDP and TCP DNS listeners dispatching
/// incoming client queries to <see cref="IDnsRecursiveResolver"/> in parallel.
/// </summary>
internal sealed class DnsServerHost : IHostedService, IAsyncDisposable
{
    private readonly DnsServerOptions _options;
    private readonly IPAddress _bindIp;
    private readonly IDnsRecursiveResolver _resolver;
    private readonly ILogger<DnsServerHost> _logger;

    private readonly SemaphoreSlim _clientConcurrencyLimit;
    private readonly SemaphoreSlim _tcpConnectionLimit;
    private readonly CancellationTokenSource _serverCts = new();
    private readonly ConcurrentDictionary<Task, byte> _activeTasks = new();

    private Socket? _udpSocket;
    private TcpListener? _tcpListener;
    private Task? _udpAcceptTask;
    private Task? _tcpAcceptTask;
    private long _nextRequestSeq;
    private long _nextTcpConnSeq;
    private int _disposeState;

    public DnsServerHost(
        IOptions<DnsServerOptions> options,
        IDnsRecursiveResolver resolver,
        ILogger<DnsServerHost> logger)
    {
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _resolver = resolver ?? throw new ArgumentNullException(nameof(resolver));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));

        if (!IPAddress.TryParse(_options.BindHost, out IPAddress? parsedIp))
        {
            throw new ArgumentException($"Bind host '{_options.BindHost}' must be a valid IP address.", nameof(options));
        }

        _bindIp = parsedIp;
        _clientConcurrencyLimit = new SemaphoreSlim(_options.MaxConcurrentClientHandlers, _options.MaxConcurrentClientHandlers);
        _tcpConnectionLimit = new SemaphoreSlim(_options.MaxConcurrentTcpConnections, _options.MaxConcurrentTcpConnections);
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _disposeState) != 0)
        {
            throw new ObjectDisposedException(nameof(DnsServerHost));
        }

        using IDisposable? scope = _logger.BeginScope(new DnsLogScope(
            ("Service", nameof(DnsServerHost)),
            ("BindIp", _bindIp.ToString()),
            ("UdpPort", _options.UdpPort),
            ("TcpPort", _options.TcpPort)));

        _logger.LogInformation("Binding UDP and TCP DNS server listeners...");

        var udpSocket = new Socket(_bindIp.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            if (_bindIp.Equals(IPAddress.IPv6Any))
            {
                udpSocket.DualMode = true;
                _logger.LogDebug("Enabled IPv6 DualMode on UDP socket.");
            }

            if (OperatingSystem.IsWindows())
            {
                const int sioUdpConnReset = -1744830452;
                udpSocket.IOControl((IOControlCode)sioUdpConnReset, new byte[] { 0 }, null);
                _logger.LogDebug("Disabled Windows SIO_UDP_CONNRESET on UDP socket.");
            }

            udpSocket.Bind(new IPEndPoint(_bindIp, _options.UdpPort));
            _udpSocket = udpSocket;
            _logger.LogInformation("UDP DNS listener bound successfully on {EndPoint}.", udpSocket.LocalEndPoint);
        }
        catch (Exception ex)
        {
            _logger.LogCritical(ex, "Failed to bind UDP DNS socket on {BindIp}:{Port}.", _bindIp, _options.UdpPort);
            udpSocket.Dispose();
            throw;
        }

        var tcpListener = new TcpListener(_bindIp, _options.TcpPort);
        try
        {
            if (_bindIp.Equals(IPAddress.IPv6Any))
            {
                tcpListener.Server.DualMode = true;
                _logger.LogDebug("Enabled IPv6 DualMode on TCP listener.");
            }

            tcpListener.Server.NoDelay = true;
            tcpListener.Start(backlog: 512);
            _tcpListener = tcpListener;
            _logger.LogInformation("TCP DNS listener bound successfully on {EndPoint} (backlog=512).", tcpListener.LocalEndpoint);
        }
        catch (Exception ex)
        {
            _logger.LogCritical(ex, "Failed to bind TCP DNS listener on {BindIp}:{Port}.", _bindIp, _options.TcpPort);
            tcpListener.Stop();
            _udpSocket.Dispose();
            _udpSocket = null;
            throw;
        }

        // Suppress StartAsync scope inheritance so individual client requests only carry their own request scopes.
        using (ExecutionContext.SuppressFlow())
        {
            _udpAcceptTask = Task.Run(() => RunUdpAcceptLoopAsync(_serverCts.Token), CancellationToken.None);
            _tcpAcceptTask = Task.Run(() => RunTcpAcceptLoopAsync(_serverCts.Token), CancellationToken.None);
        }

        _logger.LogInformation("DNS UDP and TCP accept loops started.");

        return Task.CompletedTask;
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        if (Interlocked.Exchange(ref _disposeState, 1) != 0)
        {
            return;
        }

        using IDisposable? scope = _logger.BeginScope(new DnsLogScope(
            ("Service", nameof(DnsServerHost)),
            ("Phase", "Shutdown")));

        _logger.LogInformation("Stopping DNS server listeners and draining {ActiveTaskCount} active tasks...", _activeTasks.Count);
        _serverCts.Cancel();

        try { _udpSocket?.Dispose(); } catch (Exception ex) { _logger.LogDebug(ex, "Exception closing UDP socket during shutdown."); }
        try { _tcpListener?.Stop(); } catch (Exception ex) { _logger.LogDebug(ex, "Exception closing TCP listener during shutdown."); }

        if (_udpAcceptTask is not null)
        {
            try { await _udpAcceptTask; } catch (Exception ex) { _logger.LogDebug(ex, "UDP accept loop ended with exception during shutdown."); }
        }
        if (_tcpAcceptTask is not null)
        {
            try { await _tcpAcceptTask; } catch (Exception ex) { _logger.LogDebug(ex, "TCP accept loop ended with exception during shutdown."); }
        }

        Task[] remaining = _activeTasks.Keys.ToArray();
        if (remaining.Length > 0)
        {
            _logger.LogInformation("Waiting up to 5s for {Count} in-flight DNS handlers to finish...", remaining.Length);
            try
            {
                using var drainCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                drainCts.CancelAfter(TimeSpan.FromSeconds(5));
                await Task.WhenAll(remaining).WaitAsync(drainCts.Token);
                _logger.LogInformation("All in-flight DNS handlers completed cleanly.");
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Timed out or canceled waiting for {Remaining} handlers during shutdown.", remaining.Count(t => !t.IsCompleted));
            }
        }
    }

    private async Task RunUdpAcceptLoopAsync(CancellationToken cancellationToken)
    {
        Socket udpSocket = _udpSocket!;
        byte[] recvBuffer = new byte[65535];
        EndPoint anyRemote = new IPEndPoint(_bindIp.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any, 0);

        _logger.LogDebug("UDP accept loop active on {EndPoint}.", udpSocket.LocalEndPoint);

        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                SocketReceiveFromResult result = await udpSocket.ReceiveFromAsync(
                    recvBuffer,
                    SocketFlags.None,
                    anyRemote,
                    cancellationToken);

                if (result.ReceivedBytes <= 0 || result.RemoteEndPoint is not IPEndPoint clientEndPoint)
                {
                    continue;
                }

                long reqId = Interlocked.Increment(ref _nextRequestSeq);
                if (!IsValidClientSourceEndPoint(clientEndPoint))
                {
                    using IDisposable invalidReqScope = DnsRequestContextAccessor.Push(
                        _logger,
                        ("RequestId", reqId),
                        ("Transport", "UDP"),
                        ("ClientEndPoint", clientEndPoint.ToString()));

                    _logger.LogWarning("Dropped UDP packet ({Length} bytes) from invalid/reserved source endpoint {ClientEndPoint}.",
                        result.ReceivedBytes, clientEndPoint);
                    continue;
                }

                byte[] packetCopy = recvBuffer.AsSpan(0, result.ReceivedBytes).ToArray();
                TrackBackgroundTask(HandleUdpQuerySafeAsync(udpSocket, packetCopy, clientEndPoint, reqId, cancellationToken));
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException ex)
            {
                _logger.LogWarning(ex, "UDP socket ReceiveFromAsync error ({SocketErrorCode}): {Message}", ex.SocketErrorCode, ex.Message);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Unexpected error in UDP accept loop: {Message}", ex.Message);
            }
        }

        _logger.LogDebug("UDP accept loop exited.");
    }

    private async Task RunTcpAcceptLoopAsync(CancellationToken cancellationToken)
    {
        TcpListener listener = _tcpListener!;
        _logger.LogDebug("TCP accept loop active on {EndPoint}.", listener.LocalEndpoint);

        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                TcpClient client = await listener.AcceptTcpClientAsync(cancellationToken);
                EndPoint? remoteEp = client.Client.RemoteEndPoint;

                if (remoteEp is IPEndPoint ipEp && !IsValidClientSourceEndPoint(ipEp))
                {
                    using IDisposable? rejectScope = _logger.BeginScope(new DnsLogScope(
                        ("Transport", "TCP"),
                        ("ClientEndPoint", ipEp.ToString())));
                    _logger.LogWarning("Rejected TCP client from invalid/reserved source endpoint {ClientEndPoint}.", ipEp);
                    client.Dispose();
                    continue;
                }

                if (!_tcpConnectionLimit.Wait(0))
                {
                    using IDisposable? limitScope = _logger.BeginScope(new DnsLogScope(
                        ("Transport", "TCP"),
                        ("ClientEndPoint", remoteEp?.ToString() ?? "unknown")));
                    _logger.LogWarning(
                        "TCP connection limit ({MaxTcp}) reached; rejecting incoming connection from {ClientEndPoint}.",
                        _options.MaxConcurrentTcpConnections,
                        remoteEp);
                    client.Dispose();
                    continue;
                }

                client.NoDelay = true;
                long connId = Interlocked.Increment(ref _nextTcpConnSeq);
                TrackBackgroundTask(HandleTcpClientSafeAsync(client, connId, cancellationToken));
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException ex)
            {
                _logger.LogWarning(ex, "TCP listener AcceptTcpClientAsync error ({SocketErrorCode}): {Message}", ex.SocketErrorCode, ex.Message);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Unexpected error in TCP accept loop: {Message}", ex.Message);
            }
        }

        _logger.LogDebug("TCP accept loop exited.");
    }

    private async Task HandleUdpQuerySafeAsync(
        Socket udpSocket,
        byte[] requestPacket,
        IPEndPoint clientEndPoint,
        long reqId,
        CancellationToken serverToken)
    {
        bool acquiredGate = false;

        using IDisposable scope = DnsRequestContextAccessor.Push(
            _logger,
            ("RequestId", reqId),
            ("Transport", "UDP"),
            ("ClientEndPoint", clientEndPoint.ToString()));

        try
        {
#if DEBUG
            if (_logger.IsEnabled(LogLevel.Trace))
            {
                _logger.LogTrace("UDP datagram received: Client={ClientEndPoint}, Length={Length}", clientEndPoint, requestPacket.Length);
            }
#endif

            if (!await _clientConcurrencyLimit.WaitAsync(TimeSpan.FromSeconds(1), serverToken))
            {
                _logger.LogWarning(
                    "Client handler concurrency saturated ({MaxHandlers}); rejecting UDP request ({Length} bytes) from {ClientEndPoint} with SERVFAIL.",
                    _options.MaxConcurrentClientHandlers,
                    requestPacket.Length,
                    clientEndPoint);

                if (requestPacket.Length >= 12 && (requestPacket[2] & 0x80) == 0)
                {
                    byte[] busyResp = DnsWireProtocol.BuildSimpleErrorResponse(requestPacket, rcode: 2);
                    await udpSocket.SendToAsync(busyResp, SocketFlags.None, clientEndPoint, serverToken);
                }
                return;
            }
            acquiredGate = true;

            byte[] responseBytes = await ProcessQueryPacketAsync(
                requestPacket,
                isTcp: false,
                clientEndPoint,
                serverToken);

            if (responseBytes.Length > 0)
            {
#if DEBUG
                if (_logger.IsEnabled(LogLevel.Trace))
                {
                    _logger.LogTrace("Sending UDP response ({Length} bytes) to {ClientEndPoint}. Hex={Hex}",
                        responseBytes.Length, clientEndPoint, Convert.ToHexString(responseBytes));
                }
#endif
                await udpSocket.SendToAsync(responseBytes, SocketFlags.None, clientEndPoint, serverToken);
            }
        }
        catch (OperationCanceledException) when (serverToken.IsCancellationRequested)
        {
            _logger.LogDebug("UDP request handler canceled due to server shutdown.");
        }
        catch (SocketException ex)
        {
            _logger.LogWarning(ex, "Socket error sending UDP response to {ClientEndPoint} ({SocketErrorCode}): {Message}",
                clientEndPoint, ex.SocketErrorCode, ex.Message);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unhandled error processing UDP query from {ClientEndPoint}: {Message}", clientEndPoint, ex.Message);
        }
        finally
        {
            if (acquiredGate)
            {
                _clientConcurrencyLimit.Release();
            }
        }
    }

    private async Task HandleTcpClientSafeAsync(TcpClient client, long connId, CancellationToken serverToken)
    {
        EndPoint? remoteEp = null;
        int queriesOnConnection = 0;

        try
        {
            remoteEp = client.Client.RemoteEndPoint;

            using IDisposable? connScope = _logger.BeginScope(new DnsLogScope(
                ("ConnectionId", connId),
                ("Transport", "TCP"),
                ("ClientEndPoint", remoteEp?.ToString() ?? "unknown")));

            _logger.LogDebug("Accepted TCP client connection #{ConnectionId} from {ClientEndPoint}.", connId, remoteEp);

            using (client)
            await using (NetworkStream stream = client.GetStream())
            using (var writeLock = new SemaphoreSlim(1, 1))
            using (var perConnPipelineLimit = new SemaphoreSlim(_options.MaxInFlightQueriesPerTcpConnection, _options.MaxInFlightQueriesPerTcpConnection))
            {
                var inFlightClientTasks = new ConcurrentDictionary<Task, byte>();
                byte[] lengthBuf = new byte[2];

                while (!serverToken.IsCancellationRequested)
                {
                    using var idleCts = CancellationTokenSource.CreateLinkedTokenSource(serverToken);
                    idleCts.CancelAfter(TimeSpan.FromSeconds(_options.ServerTcpIdleTimeoutSeconds));

                    bool gotFrameHeader;
                    try
                    {
                        gotFrameHeader = await TcpStreamFraming.ReadExactOrCleanEofAsync(stream, lengthBuf, idleCts.Token);
                    }
                    catch (OperationCanceledException) when (!serverToken.IsCancellationRequested)
                    {
                        _logger.LogInformation("Closing idle client TCP connection after {IdleSeconds}s inactivity (QueriesServed={Count}).",
                            _options.ServerTcpIdleTimeoutSeconds, queriesOnConnection);
                        break;
                    }

                    if (!gotFrameHeader)
                    {
                        _logger.LogDebug("Client sent clean TCP FIN (QueriesServed={Count}).", queriesOnConnection);
                        break;
                    }

                    long reqId = Interlocked.Increment(ref _nextRequestSeq);
                    ushort frameLength = BinaryPrimitives.ReadUInt16BigEndian(lengthBuf);

                    if (frameLength < 12)
                    {
                        using IDisposable badFrameScope = DnsRequestContextAccessor.Push(
                            _logger,
                            ("RequestId", reqId),
                            ("ConnectionId", connId),
                            ("Transport", "TCP"),
                            ("ClientEndPoint", remoteEp?.ToString() ?? "unknown"));

                        _logger.LogWarning("Client sent invalid TCP DNS frame length {FrameLength} (< 12 bytes); closing TCP connection.", frameLength);
                        break;
                    }

                    byte[] queryBuffer = new byte[frameLength];
                    using var frameReadCts = CancellationTokenSource.CreateLinkedTokenSource(serverToken);
                    frameReadCts.CancelAfter(TimeSpan.FromSeconds(10));

                    try
                    {
                        await TcpStreamFraming.ReadExactAsync(stream, queryBuffer, frameReadCts.Token);
                    }
                    catch (OperationCanceledException) when (!serverToken.IsCancellationRequested)
                    {
                        using IDisposable slowScope = DnsRequestContextAccessor.Push(
                            _logger,
                            ("RequestId", reqId),
                            ("ConnectionId", connId),
                            ("Transport", "TCP"),
                            ("ClientEndPoint", remoteEp?.ToString() ?? "unknown"));

                        _logger.LogWarning("Timed out reading {FrameLength}-byte TCP DNS frame payload (slowloris guard); closing connection.", frameLength);
                        break;
                    }

                    queriesOnConnection++;

                    if (!await perConnPipelineLimit.WaitAsync(TimeSpan.FromSeconds(2), serverToken))
                    {
                        using IDisposable pipeScope = DnsRequestContextAccessor.Push(
                            _logger,
                            ("RequestId", reqId),
                            ("ConnectionId", connId),
                            ("Transport", "TCP"),
                            ("ClientEndPoint", remoteEp?.ToString() ?? "unknown"));

                        _logger.LogWarning(
                            "Per-connection TCP pipeline limit ({Limit}) exceeded; replying SERVFAIL and closing connection.",
                            _options.MaxInFlightQueriesPerTcpConnection);
                        if ((queryBuffer[2] & 0x80) == 0)
                        {
                            byte[] busyResp = DnsWireProtocol.BuildSimpleErrorResponse(queryBuffer, rcode: 2);
                            await WriteTcpFramedResponseAsync(stream, writeLock, busyResp, serverToken);
                        }
                        break;
                    }

                    Task frameTask = HandleTcpFrameSafeAsync(
                        stream,
                        writeLock,
                        perConnPipelineLimit,
                        queryBuffer,
                        remoteEp,
                        connId,
                        reqId,
                        serverToken);

                    inFlightClientTasks[frameTask] = 0;
                    _ = frameTask.ContinueWith(
                        t => inFlightClientTasks.TryRemove(t, out _),
                        CancellationToken.None,
                        TaskContinuationOptions.ExecuteSynchronously,
                        TaskScheduler.Default);
                }

                Task[] remaining = inFlightClientTasks.Keys.ToArray();
                if (remaining.Length > 0)
                {
                    _logger.LogDebug("Waiting for {Remaining} pipelined TCP queries to complete before socket close...", remaining.Length);
                    try
                    {
                        await Task.WhenAll(remaining).WaitAsync(TimeSpan.FromSeconds(30), serverToken);
                    }
                    catch (Exception ex)
                    {
                        _logger.LogWarning(ex, "Waiting for remaining pipelined TCP queries interrupted.");
                    }
                }
            }
        }
        catch (OperationCanceledException) when (serverToken.IsCancellationRequested)
        {
            _logger.LogDebug("TCP client handler #{ConnectionId} stopped due to server shutdown.", connId);
        }
        catch (IOException ex)
        {
            _logger.LogDebug(ex, "TCP client #{ConnectionId} ({ClientEndPoint}) stream closed: {Message}", connId, remoteEp, ex.Message);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "TCP client #{ConnectionId} ({ClientEndPoint}) terminated with error: {Message}", connId, remoteEp, ex.Message);
        }
        finally
        {
            _tcpConnectionLimit.Release();
            _logger.LogDebug("TCP client connection #{ConnectionId} ({ClientEndPoint}) released.", connId, remoteEp);
        }
    }

    private async Task HandleTcpFrameSafeAsync(
        NetworkStream stream,
        SemaphoreSlim writeLock,
        SemaphoreSlim perConnPipelineLimit,
        byte[] queryBuffer,
        EndPoint? clientEp,
        long connId,
        long reqId,
        CancellationToken serverToken)
    {
        bool acquiredGlobalGate = false;

        using IDisposable scope = DnsRequestContextAccessor.Push(
            _logger,
            ("RequestId", reqId),
            ("ConnectionId", connId),
            ("Transport", "TCP"),
            ("ClientEndPoint", clientEp?.ToString() ?? "unknown"));

        try
        {
            if (!await _clientConcurrencyLimit.WaitAsync(TimeSpan.FromSeconds(1), serverToken))
            {
                _logger.LogWarning(
                    "Global concurrency limit ({MaxHandlers}) saturated; replying SERVFAIL to TCP frame.",
                    _options.MaxConcurrentClientHandlers);

                if (queryBuffer.Length >= 12 && (queryBuffer[2] & 0x80) == 0)
                {
                    byte[] busyResp = DnsWireProtocol.BuildSimpleErrorResponse(queryBuffer, rcode: 2);
                    await WriteTcpFramedResponseAsync(stream, writeLock, busyResp, serverToken);
                }
                return;
            }
            acquiredGlobalGate = true;

            byte[] responseBytes = await ProcessQueryPacketAsync(
                queryBuffer,
                isTcp: true,
                clientEp,
                serverToken);

            if (responseBytes.Length > 0)
            {
#if DEBUG
                if (_logger.IsEnabled(LogLevel.Trace))
                {
                    _logger.LogTrace("Sending TCP framed response ({Length} bytes) to {ClientEndPoint}. Hex={Hex}",
                        responseBytes.Length, clientEp, Convert.ToHexString(responseBytes));
                }
#endif
                await WriteTcpFramedResponseAsync(stream, writeLock, responseBytes, serverToken);
            }
        }
        catch (OperationCanceledException) when (serverToken.IsCancellationRequested)
        {
            _logger.LogDebug("TCP frame request canceled due to server shutdown.");
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
        {
            _logger.LogDebug(ex, "TCP client {ClientEndPoint} disconnected before response could be written.", clientEp);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unhandled error processing TCP frame from {ClientEndPoint}: {Message}", clientEp, ex.Message);
        }
        finally
        {
            if (acquiredGlobalGate)
            {
                _clientConcurrencyLimit.Release();
            }
            perConnPipelineLimit.Release();
        }
    }

    private async Task WriteTcpFramedResponseAsync(
        NetworkStream stream,
        SemaphoreSlim writeLock,
        byte[] responseBytes,
        CancellationToken cancellationToken)
    {
        if (responseBytes.Length > ushort.MaxValue)
        {
            _logger.LogError("Cannot send TCP DNS response exceeding 65535 bytes ({Length} bytes).", responseBytes.Length);
            return;
        }

        byte[] framed = new byte[2 + responseBytes.Length];
        BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)responseBytes.Length);
        responseBytes.CopyTo(framed.AsSpan(2));

        await writeLock.WaitAsync(cancellationToken);
        try
        {
            await stream.WriteAsync(framed, cancellationToken);
            await stream.FlushAsync(cancellationToken);
        }
        finally
        {
            writeLock.Release();
        }
    }

    private async Task<byte[]> ProcessQueryPacketAsync(
        byte[] rawQuery,
        bool isTcp,
        EndPoint? clientEndPoint,
        CancellationToken cancellationToken)
    {
        long startTicks = Environment.TickCount64;
        string transport = isTcp ? "TCP" : "UDP";

#if DEBUG
        if (_logger.IsEnabled(LogLevel.Trace))
        {
            _logger.LogTrace("Raw incoming {Transport} DNS packet ({Length} bytes): {Hex}",
                transport, rawQuery.Length, Convert.ToHexString(rawQuery));
        }
#endif

        IncomingDnsQuery request;
        try
        {
            request = DnsWireProtocol.ParseIncomingQuery(rawQuery, _logger);
        }
        catch (InvalidDataException ex)
        {
            if (rawQuery.Length >= 12 && (rawQuery[2] & 0x80) == 0)
            {
                ushort txId = BinaryPrimitives.ReadUInt16BigEndian(rawQuery.AsSpan(0, 2));
                _logger.LogWarning(ex,
                    "Malformed {Transport} DNS query (TxId=0x{TxId:X4}, Bytes={Bytes}) from {ClientEndPoint}: {Reason}. Replying FORMERR.",
                    transport, txId, rawQuery.Length, clientEndPoint, ex.Message);
                return DnsWireProtocol.BuildSimpleErrorResponse(rawQuery, rcode: 1);
            }

            _logger.LogWarning(ex,
                "Ignored invalid/non-query {Transport} packet (Bytes={Bytes}) from {ClientEndPoint}: {Reason}.",
                transport, rawQuery.Length, clientEndPoint, ex.Message);
            return Array.Empty<byte>();
        }

        using IDisposable queryScope = DnsRequestContextAccessor.Push(
            _logger,
            ("DnsTxId", $"0x{request.Id:X4}"),
            ("Opcode", request.Opcode),
            ("QName", request.Question?.Name ?? "<none>"),
            ("QType", request.Question is { } qq ? DnsTypes.FormatRecordType(qq.QType) : "<none>"),
            ("QClass", request.Question is { } qc ? DnsTypes.FormatClass(qc.QClass) : "<none>"),
            ("RD", request.RecursionDesired),
            ("DO", request.Edns?.DnssecOk ?? false));

        int maxResponseBytes = isTcp
            ? ushort.MaxValue
            : (request.Edns is not null
                ? Math.Clamp((int)request.Edns.UdpPayloadSize, 512, _options.MaxResponseUdpSize)
                : 512);

        _logger.LogInformation(
            "DNS Request: {Transport} {ClientEndPoint} TxId=0x{TxId:X4} Opcode={Opcode} Name={QName} Type={QType} Class={QClass} RD={RD} CD={CD} EDNS={HasEdns} DO={DnssecOk} (ClientUdpMax={UdpMax}, EffectiveMax={EffectiveMax})",
            transport,
            clientEndPoint,
            request.Id,
            request.Opcode,
            request.Question?.Name ?? "<none>",
            request.Question is not null ? DnsTypes.FormatRecordType(request.Question.QType) : "<none>",
            request.Question is not null ? DnsTypes.FormatClass(request.Question.QClass) : "<none>",
            request.RecursionDesired,
            request.CheckingDisabled,
            request.Edns is not null,
            request.Edns?.DnssecOk ?? false,
            request.Edns?.UdpPayloadSize ?? 512,
            maxResponseBytes);

        // RFC 1035 §4.1.1: Non-QUERY opcodes -> NOTIMP (4)
        if (request.Opcode != 0)
        {
            _logger.LogWarning("Unsupported DNS Opcode {Opcode} from {ClientEndPoint}; returning NOTIMP.", request.Opcode, clientEndPoint);
            return BuildAndLogErrorResponse(request, rcode: 4, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        // RFC 6891 §6.1.3: Unsupported EDNS version (> 0) -> BADVERS (16)
        if (request.Edns is { Version: > 0 })
        {
            _logger.LogWarning("Unsupported EDNS version {Version} from {ClientEndPoint}; returning BADVERS (16).", request.Edns.Version, clientEndPoint);
            return BuildAndLogErrorResponse(request, rcode: 16, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        // RFC 7828 §3.3.1: TCP client MUST send empty edns-tcp-keepalive option (length 0); non-empty -> FORMERR (1)
        if (isTcp && request.Edns is { KeepaliveTimeoutCs: not null })
        {
            _logger.LogWarning("Client sent non-empty edns-tcp-keepalive timeout ({Cs}cs) over TCP; returning FORMERR per RFC 7828 §3.3.1.",
                request.Edns.KeepaliveTimeoutCs.Value);
            return BuildAndLogErrorResponse(request, rcode: 1, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (request.Question is null)
        {
            _logger.LogWarning("Standard DNS query missing Question section; returning FORMERR.");
            return BuildAndLogErrorResponse(request, rcode: 1, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (request.Question.QType is 0 or 41) // TYPE0 or OPT(41)
        {
            _logger.LogWarning("Invalid/meta QTYPE {QType} in question for '{QName}'; returning FORMERR.",
                DnsTypes.FormatRecordType(request.Question.QType), request.Question.Name);
            return BuildAndLogErrorResponse(request, rcode: 1, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (request.Question.QType is 249 or 250 or 251 or 252 or 253 or 254) // TKEY, TSIG, IXFR, AXFR, MAILB, MAILA
        {
            _logger.LogWarning("Unsupported zone-transfer/meta QTYPE {QType} for '{QName}'; returning NOTIMP.",
                DnsTypes.FormatRecordType(request.Question.QType), request.Question.Name);
            return BuildAndLogErrorResponse(request, rcode: 4, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        if (request.Question.QClass is not (1 or 255))
        {
            _logger.LogWarning("Refusing non-IN QCLASS {QClass} for '{QName}'.",
                DnsTypes.FormatClass(request.Question.QClass), request.Question.Name);
            return BuildAndLogErrorResponse(request, rcode: 5, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }

        bool clientDnssecOk = request.Edns?.DnssecOk ?? false;
        DnsQuerySpec spec = new(request.Question.Name, request.Question.QType, request.Question.QClass);

        try
        {
            DnsMessage resolvedMessage;
            bool fromCache;
            bool coalesced = false;
            int networkQueries = 0;
            IPEndPoint? finalResponder = null;

            if (!request.RecursionDesired)
            {
                resolvedMessage = _resolver.ResolveNonRecursiveFromCacheOrReferral(spec, clientDnssecOk);
                fromCache = resolvedMessage.Answers.Count > 0 || resolvedMessage.EffectiveResponseCode == 3;
                _logger.LogInformation(
                    "Non-recursive (RD=0) response prepared for {QName} {QType}: RCode={RCode}, Answers={An}, Authorities={Ns}, Additionals={Ar}",
                    spec.DomainName,
                    DnsTypes.FormatRecordType(spec.QType),
                    DnsTypes.FormatRCode(resolvedMessage.EffectiveResponseCode),
                    resolvedMessage.Answers.Count,
                    resolvedMessage.Authorities.Count,
                    resolvedMessage.Additionals.Count);
            }
            else
            {
                RecursiveResolutionResult rec = await _resolver.ResolveAsync(
                    spec,
                    useEdns: true,
                    dnssecOk: clientDnssecOk,
                    perExchangeTimeout: _options.UpstreamQueryTimeout,
                    totalBudget: _options.PerClientQueryBudget,
                    cancellationToken);

                resolvedMessage = rec.Message;
                fromCache = rec.FromCache;
                coalesced = rec.Coalesced;
                networkQueries = rec.NetworkQueries;
                finalResponder = rec.FinalResponder;
            }

            WireResponsePacket wirePacket = DnsWireProtocol.BuildWireResponse(
                request,
                resolvedMessage,
                maxResponseBytes,
                _options.MaxResponseUdpSize,
                isTcp,
                _options.ServerTcpIdleTimeoutSeconds,
                _options.MinimalResponses,
                _logger);

            long elapsedMs = Math.Max(0, Environment.TickCount64 - startTicks);

            _logger.LogInformation(
                "DNS Response: {Transport} {ClientEndPoint} TxId=0x{TxId:X4} {QName} {QType} => {RCode} " +
                "(TC={Truncated}, AN={An}, NS={Ns}, AR={Ar}, WireBytes={WireBytes}, FromCache={FromCache}, Coalesced={Coalesced}, UpstreamTcpQueries={NetQueries}, FinalServer={FinalServer}, ElapsedMs={ElapsedMs})",
                transport,
                clientEndPoint,
                request.Id,
                spec.DomainName,
                DnsTypes.FormatRecordType(spec.QType),
                DnsTypes.FormatRCode(resolvedMessage.EffectiveResponseCode),
                wirePacket.Truncated,
                wirePacket.AnswerCount,
                wirePacket.AuthorityCount,
                wirePacket.AdditionalCount,
                wirePacket.Bytes.Length,
                fromCache,
                coalesced,
                networkQueries,
                finalResponder?.ToString() ?? "local",
                elapsedMs);

            return wirePacket.Bytes;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            _logger.LogDebug("DNS resolution for {QName} {QType} aborted due to server shutdown.",
                spec.DomainName, DnsTypes.FormatRecordType(spec.QType));
            throw;
        }
        catch (Exception ex)
        {
            long elapsedMs = Math.Max(0, Environment.TickCount64 - startTicks);
            _logger.LogError(
                ex,
                "DNS Resolution Failed -> returning SERVFAIL: {Transport} {ClientEndPoint} TxId=0x{TxId:X4} {QName} {QType} ElapsedMs={ElapsedMs} ErrorType={ErrorType} Message={Message}",
                transport,
                clientEndPoint,
                request.Id,
                spec.DomainName,
                DnsTypes.FormatRecordType(spec.QType),
                elapsedMs,
                ex.GetType().Name,
                ex.Message);

            return BuildAndLogErrorResponse(request, rcode: 2, maxResponseBytes, isTcp, clientEndPoint, startTicks);
        }
    }

    private byte[] BuildAndLogErrorResponse(
        IncomingDnsQuery request,
        uint rcode,
        int maxResponseBytes,
        bool isTcp,
        EndPoint? clientEndPoint,
        long startTicks)
    {
        WireResponsePacket wirePacket = DnsWireProtocol.BuildWireResponse(
            request,
            DnsMessage.CreateError(request.Question, rcode),
            maxResponseBytes,
            _options.MaxResponseUdpSize,
            isTcp,
            _options.ServerTcpIdleTimeoutSeconds,
            _options.MinimalResponses,
            _logger);

        long elapsedMs = Math.Max(0, Environment.TickCount64 - startTicks);
        _logger.LogInformation(
            "DNS Error Response: {Transport} {ClientEndPoint} TxId=0x{TxId:X4} => {RCode} (TC={Truncated}, WireBytes={WireBytes}, ElapsedMs={ElapsedMs})",
            isTcp ? "TCP" : "UDP",
            clientEndPoint,
            request.Id,
            DnsTypes.FormatRCode(rcode),
            wirePacket.Truncated,
            wirePacket.Bytes.Length,
            elapsedMs);

        return wirePacket.Bytes;
    }

    private static bool IsValidClientSourceEndPoint(IPEndPoint ep)
    {
        if (ep.Port == 0) return false;
        IPAddress addr = ep.Address.IsIPv4MappedToIPv6 ? ep.Address.MapToIPv4() : ep.Address;
        if (addr.Equals(IPAddress.Any) || addr.Equals(IPAddress.IPv6Any) || addr.Equals(IPAddress.Broadcast))
            return false;
        if (addr.AddressFamily == AddressFamily.InterNetwork)
        {
            byte first = addr.GetAddressBytes()[0];
            if (first is 0 or >= 224) return false;
        }
        else if (addr.IsIPv6Multicast)
        {
            return false;
        }
        return true;
    }

    private void TrackBackgroundTask(Task task)
    {
        _activeTasks[task] = 0;
        _ = task.ContinueWith(
            t => _activeTasks.TryRemove(t, out _),
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync(CancellationToken.None);
        _clientConcurrencyLimit.Dispose();
        _tcpConnectionLimit.Dispose();
        _serverCts.Dispose();
    }
}

#endregion

#region Standards-Compliant Recursive / Predefined-TCP Resolver, Single-Flight & Cache

internal interface IDnsRecursiveResolver
{
    DnsMessage ResolveNonRecursiveFromCacheOrReferral(DnsQuerySpec spec, bool dnssecOk = false);

    Task<RecursiveResolutionResult> ResolveAsync(
        DnsQuerySpec spec,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        TimeSpan totalBudget,
        CancellationToken cancellationToken);

    int GetActiveBackoffCount();
}

internal interface IDnsRecordCache
{
    bool TryGetEntry(string qname, ushort qtype, ushort qclass, bool dnssecOk, out CachedRecordResult? result);

    void StorePositive(
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        bool isCnameAlias,
        IReadOnlyList<DnsResourceRecord> records,
        IReadOnlyList<DnsResourceRecord> authorities,
        CredibilityRank credibility);

    void StoreNegative(
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        bool isNxDomain,
        IReadOnlyList<DnsResourceRecord> authorities);

    bool TryGetDelegation(string zoneCut, out List<NsTarget>? servers);
    void StoreDelegation(string zoneCut, IReadOnlyList<NsTarget> servers);
    DnsRecordCacheStats GetStats();
}

/// <summary>
/// Thread-safe DNS resolver supporting both <see cref="DnsResolutionMode.RecursiveFromRoots"/> (iterative
/// from IANA Root Hints) and <see cref="DnsResolutionMode.PredefinedUpstream"/> (TCP-only forwarding to configured IP endpoints),
/// with single-flight coalescing, staggered upstream hedging, EWMA SRTT server ranking, RFC 9156 ancestor delegation
/// discovery, RFC 2181/9471 bailiwick validation, RFC 6672 DNAME synthesis, RFC 6761/7686 special-use local domains,
/// and RFC 2308 negative caching. Never invokes system DNS resolution.
/// </summary>
internal sealed class DnsRecursiveResolver : IDnsRecursiveResolver
{
    private const int MaxCnameDepth = 16;
    private const int MaxDelegationHops = 24;
    private const int MaxNsResolutionDepth = 6;

    private readonly IDnsTcpConnectionPool _pool;
    private readonly IDnsRecordCache _cache;
    private readonly DnsServerOptions _options;
    private readonly IPAddress _selfBindIp;
    private readonly IReadOnlyList<IPEndPoint> _predefinedUpstreamEndPoints;
    private readonly ILogger<DnsRecursiveResolver> _logger;

    private readonly ConcurrentDictionary<IPEndPoint, long> _unreachableBackoffUntil = new();
    private readonly ConcurrentDictionary<IPEndPoint, double> _endpointRttMs = new();
    private readonly ConcurrentDictionary<SingleFlightKey, SingleFlightEntry> _inFlightLookups = new();
    private long _nextResolutionSeq;

    public DnsRecursiveResolver(
        IDnsTcpConnectionPool pool,
        IDnsRecordCache cache,
        IOptions<DnsServerOptions> options,
        ILogger<DnsRecursiveResolver> logger)
    {
        _pool = pool ?? throw new ArgumentNullException(nameof(pool));
        _cache = cache ?? throw new ArgumentNullException(nameof(cache));
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _selfBindIp = IPAddress.TryParse(_options.BindHost, out IPAddress? parsed) ? parsed : IPAddress.Loopback;

        var predefined = new List<IPEndPoint>();
        if (_options.PredefinedUpstreamServers is not null)
        {
            foreach (string raw in _options.PredefinedUpstreamServers)
            {
                if (DnsServerOptionsValidator.TryParseUpstreamIpEndPoint(raw, out IPEndPoint? ep) && ep is not null)
                {
                    predefined.Add(ep);
                }
            }
        }
        _predefinedUpstreamEndPoints = predefined.Distinct().ToList();
    }

    public int GetActiveBackoffCount()
    {
        long now = Environment.TickCount64;
        int count = 0;
        foreach (var kvp in _unreachableBackoffUntil)
        {
            if (now < kvp.Value) count++;
            else _unreachableBackoffUntil.TryRemove(kvp.Key, out _);
        }
        return count;
    }

    public DnsMessage ResolveNonRecursiveFromCacheOrReferral(DnsQuerySpec spec, bool dnssecOk = false)
    {
        string normalized = DnsNameUtil.NormalizeFqdn(spec.DomainName);

        if (_options.EnableSpecialUseLocalDomains &&
            TryResolveSpecialUseDomain(spec, normalized, out DnsMessage? specialMsg))
        {
            _logger.LogDebug("RD=0 special-use local response returned for {QName} {QType}.", normalized, DnsTypes.FormatRecordType(spec.QType));
            return specialMsg!;
        }

        if (spec.QType != 255 && _cache.TryGetEntry(normalized, spec.QType, spec.QClass, dnssecOk, out CachedRecordResult? cached))
        {
            if (cached!.Kind == CachedResultKind.Positive && !cached.IsCnameAlias)
            {
                _logger.LogDebug("RD=0 positive cache hit for {QName} {QType}.", normalized, DnsTypes.FormatRecordType(spec.QType));
                return BuildSyntheticMessage(spec, cached.Records, cached.AuthorityRecords, 0);
            }

            if (cached.Kind == CachedResultKind.NxDomain)
            {
                _logger.LogDebug("RD=0 NXDOMAIN cache hit for {QName}.", normalized);
                return BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), cached.AuthorityRecords, 3);
            }

            if (cached.Kind == CachedResultKind.NoData)
            {
                _logger.LogDebug("RD=0 NODATA cache hit for {QName} {QType}.", normalized, DnsTypes.FormatRecordType(spec.QType));
                return BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), cached.AuthorityRecords, 0);
            }
        }

        if (_options.ResolutionMode == DnsResolutionMode.PredefinedUpstream)
        {
            _logger.LogDebug("RD=0 cache miss in PredefinedUpstream mode for {QName}; returning root referral without querying upstream.", normalized);
        }

        (string zoneCut, List<NsTarget> targets) = FindClosestDelegation(normalized);
        var authorityNs = new List<DnsResourceRecord>(targets.Count);
        var additionals = new List<DnsResourceRecord>();

        foreach (NsTarget ns in targets)
        {
            byte[] nsRdata = DnsWireProtocol.EncodeDomainName(ns.HostName);
            authorityNs.Add(new DnsResourceRecord(
                zoneCut,
                Type: 2,
                RawClass: 1,
                ns.Ttl,
                (ushort)nsRdata.Length,
                ns.HostName,
                nsRdata,
                new DomainTargetRecordData(ns.HostName)));

            foreach (IPAddress ip in ns.GlueAddresses)
            {
                if (!IsUsableNameserverIp(ip, 53)) continue;
                ushort addrType = ip.AddressFamily == AddressFamily.InterNetwork ? (ushort)1 : (ushort)28;
                byte[] ipBytes = ip.GetAddressBytes();
                additionals.Add(new DnsResourceRecord(
                    ns.HostName,
                    addrType,
                    RawClass: 1,
                    ns.Ttl,
                    (ushort)ipBytes.Length,
                    ip.ToString(),
                    ipBytes,
                    new AddressRecordData(ip)));
            }
        }

        _logger.LogDebug("RD=0 returning referral for {QName} at zone cut '{ZoneCut}' ({NsCount} NS, {GlueCount} Glue).",
            normalized, zoneCut, authorityNs.Count, additionals.Count);

        return BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), authorityNs, rcode: 0, additionals);
    }

    public async Task<RecursiveResolutionResult> ResolveAsync(
        DnsQuerySpec spec,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        TimeSpan totalBudget,
        CancellationToken cancellationToken)
    {
        _ = DnsWireProtocol.EncodeDomainName(spec.DomainName);

        long resId = Interlocked.Increment(ref _nextResolutionSeq);
        using IDisposable scope = DnsRequestContextAccessor.Push(
            _logger,
            ("ResolutionId", resId),
            ("ResolutionMode", _options.ResolutionMode),
            ("ResolveTarget", spec.DomainName),
            ("ResolveType", DnsTypes.FormatRecordType(spec.QType)));

        using var budgetCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budgetCts.CancelAfter(totalBudget);

        var metrics = new ResolutionMetrics();
        long startTicks = Environment.TickCount64;

        try
        {
            string normalized = DnsNameUtil.NormalizeFqdn(spec.DomainName);

            if (_options.EnableSpecialUseLocalDomains &&
                TryResolveSpecialUseDomain(spec, normalized, out DnsMessage? specialMsg))
            {
                _logger.LogInformation("Resolved special-use domain '{QName}' ({QType}) locally per RFC 6761/7686.",
                    normalized, DnsTypes.FormatRecordType(spec.QType));

                return new RecursiveResolutionResult(
                    specialMsg!,
                    FromCache: true,
                    Coalesced: false,
                    FinalResponder: null,
                    NetworkQueries: 0,
                    TimeSpan.FromMilliseconds(Math.Max(0, Environment.TickCount64 - startTicks)),
                    metrics.TraceSteps);
            }

            DnsMessage message = await ResolveWithChasingAsync(
                spec,
                nsDepth: 0,
                useEdns,
                dnssecOk,
                perExchangeTimeout,
                new HashSet<string>(StringComparer.OrdinalIgnoreCase),
                metrics,
                budgetCts.Token);

            return new RecursiveResolutionResult(
                message,
                FromCache: metrics.NetworkQueries == 0 && metrics.CacheHits > 0 && !metrics.AnyCoalesced,
                Coalesced: metrics.AnyCoalesced && metrics.NetworkQueries == 0,
                metrics.LastResponder,
                metrics.NetworkQueries,
                TimeSpan.FromMilliseconds(Math.Max(0, Environment.TickCount64 - startTicks)),
                metrics.TraceSteps);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            var timeoutEx = new TimeoutException(
                $"Resolution for {spec.DomainName} ({DnsTypes.FormatRecordType(spec.QType)}) exceeded {totalBudget.TotalSeconds:0.#}s budget.");
            _logger.LogError(timeoutEx, "DNS resolution timed out after {BudgetSeconds}s for {QName} {QType}.",
                totalBudget.TotalSeconds, spec.DomainName, DnsTypes.FormatRecordType(spec.QType));
            throw timeoutEx;
        }
    }

    private bool TryResolveSpecialUseDomain(DnsQuerySpec spec, string normalizedQName, out DnsMessage? message)
    {
        if (DnsNameUtil.IsSubdomainOrEqual(normalizedQName, "invalid") ||
            DnsNameUtil.IsSubdomainOrEqual(normalizedQName, "onion"))
        {
            string zone = DnsNameUtil.IsSubdomainOrEqual(normalizedQName, "invalid") ? "invalid" : "onion";
            DnsResourceRecord soa = BuildSyntheticSoa(zone, "localhost", "hostmaster.localhost", 3600);
            message = BuildSyntheticMessage(spec, Array.Empty<DnsResourceRecord>(), new[] { soa }, rcode: 3);
            return true;
        }

        if (DnsNameUtil.IsSubdomainOrEqual(normalizedQName, "localhost"))
        {
            var answers = new List<DnsResourceRecord>();
            if (spec.QType is 1 or 255)
            {
                byte[] v4 = IPAddress.Loopback.GetAddressBytes();
                answers.Add(new DnsResourceRecord(
                    normalizedQName, 1, 1, 3600, (ushort)v4.Length, "127.0.0.1", v4, new AddressRecordData(IPAddress.Loopback)));
            }
            if (spec.QType is 28 or 255)
            {
                byte[] v6 = IPAddress.IPv6Loopback.GetAddressBytes();
                answers.Add(new DnsResourceRecord(
                    normalizedQName, 28, 1, 3600, (ushort)v6.Length, "::1", v6, new AddressRecordData(IPAddress.IPv6Loopback)));
            }

            IReadOnlyList<DnsResourceRecord> auth = answers.Count == 0
                ? new[] { BuildSyntheticSoa("localhost", "localhost", "hostmaster.localhost", 3600) }
                : Array.Empty<DnsResourceRecord>();

            message = BuildSyntheticMessage(spec, answers, auth, rcode: 0);
            return true;
        }

        message = null;
        return false;
    }

    private async Task<DnsMessage> ResolveWithChasingAsync(
        DnsQuerySpec initialSpec,
        int nsDepth,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        ResolutionMetrics metrics,
        CancellationToken cancellationToken)
    {
        string currentQName = DnsNameUtil.NormalizeFqdn(initialSpec.DomainName);
        ushort qType = initialSpec.QType;
        ushort qClass = initialSpec.QClass;

        var accumulatedCnames = new List<DnsResourceRecord>();
        var visitedTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int cnameHop = 0; cnameHop <= MaxCnameDepth; cnameHop++)
        {
            if (!visitedTargets.Add(currentQName))
            {
                _logger.LogWarning("CNAME/DNAME alias loop detected at '{Target}' while resolving '{InitialQName}'.",
                    currentQName, initialSpec.DomainName);
                throw new InvalidDataException($"CNAME/DNAME loop detected at '{currentQName}'.");
            }

            SingleFlightResult step = await ResolveSingleStepCoalescedAsync(
                currentQName,
                qType,
                qClass,
                nsDepth,
                useEdns,
                dnssecOk,
                perExchangeTimeout,
                activeNsResolutions,
                metrics,
                cancellationToken);

            DnsMessage msg = step.Message;
            uint rcode = msg.EffectiveResponseCode;
            string answeringCut = step.AnsweringZoneCut ?? ".";

            if (rcode == 3)
            {
                if (accumulatedCnames.Count == 0)
                {
                    return msg;
                }

                DnsResourceRecord? inlineCname = msg.Answers.FirstOrDefault(r =>
                    r.Type == 5 &&
                    DnsNameUtil.NormalizeFqdn(r.Name) == currentQName &&
                    DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                    r.ParsedData is DomainTargetRecordData);

                if (inlineCname is not null && qType is not (5 or 43 or 46 or 47 or 48))
                {
                    string inlineNext = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)inlineCname.ParsedData!).TargetDomain);
                    accumulatedCnames.Add(inlineCname);
                    if (TryCheckInlineTerminalNxDomain(msg, inlineNext, answeringCut, accumulatedCnames, visitedTargets, out string? nextHopTarget))
                    {
                        _logger.LogDebug("Confirmed in-bailiwick terminal NXDOMAIN at '{TerminalTarget}' after CNAME chain.", nextHopTarget);
                        return BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 3);
                    }

                    currentQName = nextHopTarget!;
                    _logger.LogDebug("Continuing CNAME chase after out-of-bailiwick NXDOMAIN to '{NextTarget}'.", currentQName);
                    continue;
                }

                return BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 3);
            }

            List<DnsResourceRecord> directMatches = msg.Answers
                .Where(r => DnsNameUtil.NormalizeFqdn(r.Name) == currentQName &&
                            DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                            (qType == 255 || r.Type == qType || (dnssecOk && IsMatchingRrsig(r, qType))))
                .ToList();

            if (directMatches.Any(r => qType == 255 || r.Type == qType))
            {
                if (accumulatedCnames.Count == 0)
                {
                    return msg;
                }

                accumulatedCnames.AddRange(directMatches);
                return BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 0);
            }

            DnsResourceRecord? cnameRec = qType is not (5 or 43 or 46 or 47 or 48)
                ? msg.Answers.FirstOrDefault(r =>
                    r.Type == 5 &&
                    DnsNameUtil.NormalizeFqdn(r.Name) == currentQName &&
                    DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                    r.ParsedData is DomainTargetRecordData)
                : null;

            if (cnameRec is not null)
            {
                string nextTarget = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)cnameRec.ParsedData!).TargetDomain);
                _logger.LogDebug("Following CNAME hop #{Hop}: '{Source}' -> '{Target}'.", cnameHop + 1, currentQName, nextTarget);
                accumulatedCnames.Add(cnameRec);

                if (dnssecOk)
                {
                    accumulatedCnames.AddRange(msg.Answers.Where(r =>
                        DnsNameUtil.NormalizeFqdn(r.Name) == currentQName && IsMatchingRrsig(r, 5)));
                }

                if (TryResolveChainLocally(
                    msg.Answers,
                    answeringCut,
                    nextTarget,
                    qType,
                    qClass,
                    dnssecOk,
                    accumulatedCnames,
                    visitedTargets,
                    out List<DnsResourceRecord>? finalMatches,
                    out string? remainingTarget))
                {
                    if (qType != 255 && finalMatches is not null &&
                        DnsNameUtil.IsSubdomainOrEqual(remainingTarget!, answeringCut))
                    {
                        _cache.StorePositive(remainingTarget!, qType, qClass, dnssecOk, isCnameAlias: false, finalMatches, msg.Authorities, CredibilityRank.Authoritative);
                    }
                    return BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 0);
                }

                currentQName = remainingTarget ?? nextTarget;
                continue;
            }

            DnsResourceRecord? dnameRec = msg.Answers.FirstOrDefault(r =>
                r.Type == 39 &&
                r.ParsedData is DomainTargetRecordData &&
                DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                DnsNameUtil.IsStrictSubdomain(currentQName, DnsNameUtil.NormalizeFqdn(r.Name)));

            if (dnameRec is not null)
            {
                string owner = DnsNameUtil.NormalizeFqdn(dnameRec.Name);
                string target = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)dnameRec.ParsedData!).TargetDomain);
                string synthesizedTarget = DnsNameUtil.SubstituteDname(currentQName, owner, target);

                _logger.LogDebug("Applying RFC 6672 DNAME '{Owner}' -> '{Target}': rewriting '{QName}' -> '{SynthesizedTarget}'.",
                    owner, target, currentQName, synthesizedTarget);

                accumulatedCnames.Add(dnameRec);
                if (dnssecOk)
                {
                    accumulatedCnames.AddRange(msg.Answers.Where(r =>
                        DnsNameUtil.NormalizeFqdn(r.Name) == owner && IsMatchingRrsig(r, 39)));
                }

                byte[] cnameRdata = DnsWireProtocol.EncodeDomainName(synthesizedTarget);
                accumulatedCnames.Add(new DnsResourceRecord(
                    currentQName,
                    Type: 5,
                    RawClass: qClass,
                    dnameRec.Ttl,
                    (ushort)cnameRdata.Length,
                    synthesizedTarget,
                    cnameRdata,
                    new DomainTargetRecordData(synthesizedTarget)));

                currentQName = synthesizedTarget;
                continue;
            }

            if (accumulatedCnames.Count == 0)
            {
                return msg;
            }

            return BuildSyntheticMessage(initialSpec, accumulatedCnames, msg.Authorities, rcode: 0);
        }

        _logger.LogWarning("Exceeded maximum CNAME/DNAME hop depth ({MaxDepth}) resolving '{QName}'.", MaxCnameDepth, initialSpec.DomainName);
        throw new InvalidDataException($"Exceeded maximum CNAME/DNAME depth ({MaxCnameDepth}) resolving '{initialSpec.DomainName}'.");
    }

    private async Task<SingleFlightResult> ResolveSingleStepCoalescedAsync(
        string qname,
        ushort qtype,
        ushort qclass,
        int nsDepth,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        ResolutionMetrics metrics,
        CancellationToken callerToken)
    {
        if (qtype != 255 && TryLookupCacheWithDname(qname, qtype, qclass, dnssecOk, out SingleFlightResult? cachedStep))
        {
            metrics.CacheHits++;
            _logger.LogDebug("Cache HIT for ({QName}, {QType}, {QClass}, DO={DO}) -> {Kind}.",
                qname, DnsTypes.FormatRecordType(qtype), DnsTypes.FormatClass(qclass), dnssecOk,
                cachedStep!.Message.EffectiveResponseCode == 3 ? "NXDOMAIN" :
                cachedStep.Message.Answers.Count > 0 ? "POSITIVE" : "NODATA");
            return cachedStep;
        }

#if DEBUG
        _logger.LogTrace("Cache MISS for ({QName}, {QType}, {QClass}, DO={DO}) at nsDepth={NsDepth}.",
            qname, DnsTypes.FormatRecordType(qtype), DnsTypes.FormatClass(qclass), dnssecOk, nsDepth);
#endif

        if (qtype == 255 || nsDepth > 0)
        {
            _logger.LogDebug("Executing direct upstream lookup (bypassing SingleFlight) for ({QName}, {QType}, nsDepth={NsDepth}).",
                qname, DnsTypes.FormatRecordType(qtype), nsDepth);

            SingleFlightResult directResult = await ExecuteModeLookupAsync(
                qname, qtype, qclass, nsDepth, useEdns, dnssecOk, perExchangeTimeout, activeNsResolutions, callerToken);

            metrics.NetworkQueries += directResult.NetworkQueries;
            if (directResult.LastResponder is not null) metrics.LastResponder = directResult.LastResponder;
            return directResult;
        }

        var sfKey = new SingleFlightKey(qname, qtype, qclass, dnssecOk);
        object? currentReqId = DnsRequestContextAccessor.GetValue("RequestId");
        bool createdNew = false;

        SingleFlightEntry entry = _inFlightLookups.GetOrAdd(
            sfKey,
            key =>
            {
                createdNew = true;
                return new SingleFlightEntry(
                    currentReqId,
                    () => RunCoalescedLookupAndCleanupAsync(key, useEdns, perExchangeTimeout));
            });

        if (!createdNew)
        {
            metrics.AnyCoalesced = true;
            _logger.LogDebug("SingleFlight FOLLOWER coalesced onto active flight initiated by RequestId={LeaderRequestId} for ({QName}, {QType}, DO={DO}).",
                entry.InitiatorRequestId, qname, DnsTypes.FormatRecordType(qtype), dnssecOk);
        }
        else
        {
            _logger.LogDebug("SingleFlight LEADER initiated for ({QName}, {QType}, DO={DO}).",
                qname, DnsTypes.FormatRecordType(qtype), dnssecOk);
        }

        SingleFlightResult sharedResult = await entry.LazyTask.Value.WaitAsync(callerToken);

        if (entry.TryClaimLeaderMetrics())
        {
            metrics.NetworkQueries += sharedResult.NetworkQueries;
            if (sharedResult.LastResponder is not null) metrics.LastResponder = sharedResult.LastResponder;
        }

        return sharedResult;
    }

    private bool TryLookupCacheWithDname(string qname, ushort qtype, ushort qclass, bool dnssecOk, out SingleFlightResult? result)
    {
        if (_cache.TryGetEntry(qname, qtype, qclass, dnssecOk, out CachedRecordResult? cached))
        {
            DnsMessage cachedMsg = cached!.Kind switch
            {
                CachedResultKind.Positive => BuildSyntheticMessage(new DnsQuerySpec(qname, qtype, qclass), cached.Records, cached.AuthorityRecords, 0),
                CachedResultKind.NxDomain => BuildSyntheticMessage(new DnsQuerySpec(qname, qtype, qclass), Array.Empty<DnsResourceRecord>(), cached.AuthorityRecords, 3),
                _ => BuildSyntheticMessage(new DnsQuerySpec(qname, qtype, qclass), Array.Empty<DnsResourceRecord>(), cached.AuthorityRecords, 0)
            };

            string answeringCut = cached.Records.Count > 0 ? DnsNameUtil.NormalizeFqdn(cached.Records[0].Name) : qname;
            result = new SingleFlightResult(cachedMsg, NetworkQueries: 0, LastResponder: null, AnsweringZoneCut: answeringCut);
            return true;
        }

        string? ancestor = DnsNameUtil.GetParentDomain(qname);
        while (ancestor is not null)
        {
            if (_cache.TryGetEntry(ancestor, 39, qclass, dnssecOk, out CachedRecordResult? dnameCached) &&
                dnameCached!.Kind == CachedResultKind.Positive &&
                dnameCached.Records.Count > 0)
            {
                DnsMessage dnameMsg = BuildSyntheticMessage(
                    new DnsQuerySpec(qname, qtype, qclass),
                    dnameCached.Records,
                    dnameCached.AuthorityRecords,
                    0);
                result = new SingleFlightResult(dnameMsg, NetworkQueries: 0, LastResponder: null, AnsweringZoneCut: ancestor);
                return true;
            }

            ancestor = DnsNameUtil.GetParentDomain(ancestor);
        }

        result = null;
        return false;
    }

    private async Task<SingleFlightResult> RunCoalescedLookupAndCleanupAsync(
        SingleFlightKey sfKey,
        bool useEdns,
        TimeSpan perExchangeTimeout)
    {
        try
        {
            if (TryLookupCacheWithDname(sfKey.QName, sfKey.QType, sfKey.QClass, sfKey.DnssecOk, out SingleFlightResult? cachedStep))
            {
                return cachedStep!;
            }

            using var sharedBudgetCts = new CancellationTokenSource(_options.PerClientQueryBudget);
            var isolatedActiveNs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            return await ExecuteModeLookupAsync(
                sfKey.QName,
                sfKey.QType,
                sfKey.QClass,
                nsDepth: 0,
                useEdns,
                sfKey.DnssecOk,
                perExchangeTimeout,
                isolatedActiveNs,
                sharedBudgetCts.Token);
        }
        finally
        {
            _inFlightLookups.TryRemove(sfKey, out _);
        }
    }

    private Task<SingleFlightResult> ExecuteModeLookupAsync(
        string qname,
        ushort qtype,
        ushort qclass,
        int nsDepth,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        CancellationToken cancellationToken)
    {
        return _options.ResolutionMode switch
        {
            DnsResolutionMode.PredefinedUpstream => ExecutePredefinedUpstreamLookupAsync(
                qname, qtype, qclass, useEdns, dnssecOk, perExchangeTimeout, cancellationToken),

            DnsResolutionMode.RecursiveFromRoots => ExecuteIterativeLookupAsync(
                qname, qtype, qclass, nsDepth, useEdns, dnssecOk, perExchangeTimeout, activeNsResolutions, cancellationToken),

            _ => throw new InvalidOperationException($"Unsupported resolution mode '{_options.ResolutionMode}'.")
        };
    }

    private async Task<SingleFlightResult> ExecutePredefinedUpstreamLookupAsync(
        string qname,
        ushort qtype,
        ushort qclass,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        CancellationToken cancellationToken)
    {
        if (_predefinedUpstreamEndPoints.Count == 0)
        {
            throw new InvalidOperationException("No valid PredefinedUpstreamServers are configured.");
        }

        long now = Environment.TickCount64;
        List<IPEndPoint> orderedUpstreams = _predefinedUpstreamEndPoints
            .OrderBy(ep => IsBackedOff(ep, now) ? 1 : 0)
            .ThenBy(ep => GetEstimatedRttScore(ep))
            .ToList();

        var wireSpec = new DnsQuerySpec(qname, qtype, qclass);

        (DnsMessage? acceptedResponse, IPEndPoint? respondingServer, int networkQueries, Exception? lastErr) =
            await QueryCandidatesWithHedgingAsync(
                orderedUpstreams,
                zoneCutLabel: "<predefined>",
                wireSpec,
                recursionDesired: true,
                useEdns,
                dnssecOk,
                perExchangeTimeout,
                validateResponse: (qr, ep, isLast) =>
                {
                    if (qr.Message.Header.Truncated)
                    {
                        return (false, new IOException($"Upstream {ep} returned TC=1 over TCP."));
                    }

                    uint rcode = qr.Message.EffectiveResponseCode;
                    if (rcode is 1 or 2 or 4 or 5)
                    {
                        return (false, new IOException($"Upstream {ep} returned {DnsTypes.FormatRCode(rcode)}."));
                    }

                    if (!qr.Message.Header.RecursionAvailable &&
                        qr.Message.Answers.Count == 0 &&
                        !qr.Message.Authorities.Any(a => a.Type == 6) &&
                        !isLast)
                    {
                        return (false, new IOException($"Predefined upstream {ep} returned RA=0 without recursive answer/SOA."));
                    }

                    return (true, null);
                },
                cancellationToken);

        if (acceptedResponse is null || respondingServer is null)
        {
            _logger.LogError(lastErr, "All {Count} predefined upstream DNS servers failed resolving '{QName}'.",
                orderedUpstreams.Count, qname);
            throw lastErr ?? new IOException($"All predefined upstream DNS servers failed resolving '{qname}'.");
        }

        uint finalRcode = acceptedResponse.EffectiveResponseCode;
        _logger.LogDebug("Predefined upstream {Server} answered '{QName}' {QType}: RCode={RCode}, AN={An}, NS={Ns}, AR={Ar}",
            respondingServer, qname, DnsTypes.FormatRecordType(qtype), DnsTypes.FormatRCode(finalRcode),
            acceptedResponse.Answers.Count, acceptedResponse.Authorities.Count, acceptedResponse.Additionals.Count);

        if (finalRcode == 3)
        {
            if (acceptedResponse.Answers.Count == 0)
            {
                CacheValidNegativeSoa(qname, qtype, qclass, dnssecOk, isNxDomain: true, ".", acceptedResponse.Authorities);
            }
            else
            {
                CacheReachableChainCnamesAndDnames(acceptedResponse, qname, qclass, dnssecOk);
            }
            return new SingleFlightResult(acceptedResponse, networkQueries, respondingServer, ".");
        }

        if (acceptedResponse.Answers.Count > 0)
        {
            if (qtype != 255)
            {
                List<DnsResourceRecord> direct = acceptedResponse.Answers
                    .Where(r => DnsNameUtil.NormalizeFqdn(r.Name) == qname &&
                                (r.Type == qtype || (dnssecOk && IsMatchingRrsig(r, qtype))))
                    .ToList();

                if (direct.Any(r => r.Type == qtype))
                {
                    _cache.StorePositive(qname, qtype, qclass, dnssecOk, isCnameAlias: false, direct, acceptedResponse.Authorities, CredibilityRank.Authoritative);
                }
                else
                {
                    CacheReachableChainCnamesAndDnames(acceptedResponse, qname, qclass, dnssecOk);
                }
            }

            return new SingleFlightResult(acceptedResponse, networkQueries, respondingServer, ".");
        }

        CacheValidNegativeSoa(qname, qtype, qclass, dnssecOk, isNxDomain: false, ".", acceptedResponse.Authorities);
        return new SingleFlightResult(acceptedResponse, networkQueries, respondingServer, ".");
    }

    private void CacheReachableChainCnamesAndDnames(DnsMessage msg, string startQName, ushort qclass, bool dnssecOk)
    {
        string cursor = startQName;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < MaxCnameDepth && seen.Add(cursor); i++)
        {
            DnsResourceRecord? cname = msg.Answers.FirstOrDefault(r =>
                r.Type == 5 &&
                DnsNameUtil.NormalizeFqdn(r.Name) == cursor &&
                r.ParsedData is DomainTargetRecordData);

            if (cname is not null)
            {
                var toStore = new List<DnsResourceRecord> { cname };
                if (dnssecOk)
                {
                    toStore.AddRange(msg.Answers.Where(r =>
                        DnsNameUtil.NormalizeFqdn(r.Name) == cursor && IsMatchingRrsig(r, 5)));
                }
                _cache.StorePositive(cursor, 5, qclass, dnssecOk, isCnameAlias: true, toStore, Array.Empty<DnsResourceRecord>(), CredibilityRank.Authoritative);
                cursor = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)cname.ParsedData!).TargetDomain);
                continue;
            }

            DnsResourceRecord? dname = msg.Answers.FirstOrDefault(r =>
                r.Type == 39 &&
                r.ParsedData is DomainTargetRecordData &&
                DnsNameUtil.IsStrictSubdomain(cursor, DnsNameUtil.NormalizeFqdn(r.Name)));

            if (dname is not null)
            {
                string owner = DnsNameUtil.NormalizeFqdn(dname.Name);
                var toStore = new List<DnsResourceRecord> { dname };
                if (dnssecOk)
                {
                    toStore.AddRange(msg.Answers.Where(r =>
                        DnsNameUtil.NormalizeFqdn(r.Name) == owner && IsMatchingRrsig(r, 39)));
                }
                _cache.StorePositive(owner, 39, qclass, dnssecOk, isCnameAlias: false, toStore, Array.Empty<DnsResourceRecord>(), CredibilityRank.Authoritative);
                cursor = DnsNameUtil.SubstituteDname(cursor, owner, DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)dname.ParsedData!).TargetDomain));
                continue;
            }

            break;
        }
    }

    private async Task<SingleFlightResult> ExecuteIterativeLookupAsync(
        string qname,
        ushort qtype,
        ushort qclass,
        int nsDepth,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        CancellationToken cancellationToken)
    {
        int totalNetworkQueries = 0;

        if (qname != "." && nsDepth == 0)
        {
            totalNetworkQueries += await PrewarmSharedAncestorDelegationsAsync(
                qname,
                nsDepth,
                useEdns,
                perExchangeTimeout,
                activeNsResolutions,
                cancellationToken);
        }

        (string zoneCut, List<NsTarget> zoneServers) = FindClosestDelegation(qname);
        _logger.LogDebug("Starting iterative resolution for '{QName}' {QType} from closest zone cut '{ZoneCut}' ({NsCount} servers, nsDepth={NsDepth}).",
            qname, DnsTypes.FormatRecordType(qtype), zoneCut, zoneServers.Count, nsDepth);

        for (int hop = 0; hop < MaxDelegationHops; hop++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            (List<IPEndPoint> candidateEndPoints, bool hasUncachedNsNames) = await ResolveZoneEndPointsAsync(
                zoneCut,
                zoneServers,
                nsDepth,
                useEdns,
                perExchangeTimeout,
                activeNsResolutions,
                forceResolveUncached: false,
                cancellationToken);

            if (candidateEndPoints.Count == 0)
            {
                _logger.LogError("No usable/reachable nameserver IPs for zone '{ZoneCut}' while resolving '{QName}'.", zoneCut, qname);
                throw new IOException($"No reachable nameserver IPs for zone '{zoneCut}' while resolving '{qname}'.");
            }

            var wireSpec = new DnsQuerySpec(qname, qtype, qclass);

            (DnsMessage? acceptedResponse, IPEndPoint? respondingServer, int hopQueries, Exception? lastErr) =
                await QueryZoneCandidatesAsync(
                    candidateEndPoints,
                    zoneCut,
                    wireSpec,
                    useEdns,
                    dnssecOk,
                    perExchangeTimeout,
                    cancellationToken);

            totalNetworkQueries += hopQueries;

            // If all cached/glued IPs failed AND this zone has uncached NS names (e.g. out-of-bailiwick NS),
            // resolve those uncached NS names now before failing the zone!
            if (acceptedResponse is null && hasUncachedNsNames && nsDepth < MaxNsResolutionDepth)
            {
                _logger.LogWarning("All {Count} initial endpoints failed for zone '{ZoneCut}'; resolving remaining glueless NS hostnames...",
                    candidateEndPoints.Count, zoneCut);

                (List<IPEndPoint> fallbackEndPoints, _) = await ResolveZoneEndPointsAsync(
                    zoneCut,
                    zoneServers,
                    nsDepth,
                    useEdns,
                    perExchangeTimeout,
                    activeNsResolutions,
                    forceResolveUncached: true,
                    cancellationToken);

                var untriedEndPoints = fallbackEndPoints.Except(candidateEndPoints).ToList();
                if (untriedEndPoints.Count > 0)
                {
                    (acceptedResponse, respondingServer, int fallbackQueries, Exception? fallbackErr) =
                        await QueryZoneCandidatesAsync(
                            untriedEndPoints,
                            zoneCut,
                            wireSpec,
                            useEdns,
                            dnssecOk,
                            perExchangeTimeout,
                            cancellationToken);

                    totalNetworkQueries += fallbackQueries;
                    lastErr = fallbackErr ?? lastErr;
                }
            }

            if (acceptedResponse is null || respondingServer is null)
            {
                _logger.LogError(lastErr, "All candidate nameservers for zone '{ZoneCut}' failed resolving '{QName}'.",
                    zoneCut, qname);
                throw lastErr ?? new IOException($"All nameservers for zone '{zoneCut}' failed resolving '{qname}'.");
            }

            uint finalRcode = acceptedResponse.EffectiveResponseCode;

            _logger.LogDebug(
                "Accepted response from {Server} (Zone='{ZoneCut}'): RCode={RCode}, AA={AA}, AN={An}, NS={Ns}, AR={Ar}",
                respondingServer, zoneCut, DnsTypes.FormatRCode(finalRcode),
                acceptedResponse.Header.AuthoritativeAnswer,
                acceptedResponse.Answers.Count,
                acceptedResponse.Authorities.Count,
                acceptedResponse.Additionals.Count);

            if (finalRcode == 3)
            {
                if (acceptedResponse.Answers.Count == 0)
                {
                    CacheValidNegativeSoa(qname, qtype, qclass, dnssecOk, isNxDomain: true, zoneCut, acceptedResponse.Authorities);
                }
                else
                {
                    CacheInBailiwickCnameAndDname(acceptedResponse, zoneCut, qclass, dnssecOk);
                }
                return new SingleFlightResult(acceptedResponse, totalNetworkQueries, respondingServer, zoneCut);
            }

            if (acceptedResponse.Answers.Count > 0)
            {
                if (qtype != 255)
                {
                    List<DnsResourceRecord> direct = acceptedResponse.Answers
                        .Where(r => DnsNameUtil.NormalizeFqdn(r.Name) == qname &&
                                    DnsNameUtil.IsSubdomainOrEqual(r.Name, zoneCut) &&
                                    (r.Type == qtype || (dnssecOk && IsMatchingRrsig(r, qtype))))
                        .ToList();

                    if (direct.Any(r => r.Type == qtype))
                    {
                        _cache.StorePositive(qname, qtype, qclass, dnssecOk, isCnameAlias: false, direct, acceptedResponse.Authorities, CredibilityRank.Authoritative);
                    }
                    else
                    {
                        CacheInBailiwickCnameAndDname(acceptedResponse, zoneCut, qclass, dnssecOk);
                    }
                }

                return new SingleFlightResult(acceptedResponse, totalNetworkQueries, respondingServer, zoneCut);
            }

            bool hasAuthoritativeSoa = acceptedResponse.Header.AuthoritativeAnswer &&
                                       acceptedResponse.Authorities.Any(a => a.Type == 6);

            if (!hasAuthoritativeSoa &&
                TryExtractReferral(acceptedResponse, zoneCut, qname, out string? nextZoneCut, out List<NsTarget>? nextServers))
            {
                _logger.LogDebug("Referral followed: '{OldCut}' -> '{NewCut}' ({NsCount} servers).",
                    zoneCut, nextZoneCut, nextServers!.Count);

                _cache.StoreDelegation(nextZoneCut!, nextServers);
                zoneCut = nextZoneCut!;
                zoneServers = nextServers;
                continue;
            }

            CacheValidNegativeSoa(qname, qtype, qclass, dnssecOk, isNxDomain: false, zoneCut, acceptedResponse.Authorities);
            return new SingleFlightResult(acceptedResponse, totalNetworkQueries, respondingServer, zoneCut);
        }

        _logger.LogError("Exceeded maximum delegation hops ({MaxHops}) resolving '{QName}'.", MaxDelegationHops, qname);
        throw new InvalidDataException($"Exceeded maximum delegation hops ({MaxDelegationHops}) resolving '{qname}'.");
    }

    private Task<(DnsMessage? Accepted, IPEndPoint? Responder, int QueriesSent, Exception? LastError)> QueryZoneCandidatesAsync(
        IReadOnlyList<IPEndPoint> candidateEndPoints,
        string zoneCut,
        DnsQuerySpec wireSpec,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        CancellationToken cancellationToken)
    {
        return QueryCandidatesWithHedgingAsync(
            candidateEndPoints,
            zoneCut,
            wireSpec,
            recursionDesired: false,
            useEdns,
            dnssecOk,
            perExchangeTimeout,
            validateResponse: (qr, ep, isLast) =>
            {
                if (qr.Message.Header.Truncated)
                {
                    return (false, new IOException($"Nameserver {ep} returned truncated TCP response."));
                }

                uint rcode = qr.Message.EffectiveResponseCode;
                if (rcode is 1 or 2 or 4 or 5)
                {
                    return (false, new IOException($"Nameserver {ep} returned {DnsTypes.FormatRCode(rcode)}."));
                }

                bool hasReferral = TryExtractReferral(qr.Message, zoneCut, wireSpec.DomainName, out _, out _);
                bool hasSoa = qr.Message.Authorities.Any(a => a.Type == 6);

                if (rcode == 3 && !qr.Message.Header.AuthoritativeAnswer && !hasSoa)
                {
                    return (false, new IOException($"Non-authoritative NXDOMAIN without SOA from {ep}."));
                }

                if (rcode == 0 &&
                    !qr.Message.Header.AuthoritativeAnswer &&
                    qr.Message.Answers.Count == 0 &&
                    !hasReferral)
                {
                    if (hasSoa && isLast)
                    {
                        _logger.LogWarning("Accepting last-resort non-AA SOA response from {UpstreamEndPoint} for '{QName}'.", ep, wireSpec.DomainName);
                        return (true, null);
                    }

                    return (false, new IOException($"Lame response from {ep} for zone '{zoneCut}'."));
                }

                return (true, null);
            },
            cancellationToken);
    }

    private async Task<(DnsMessage? Accepted, IPEndPoint? Responder, int QueriesSent, Exception? LastError)> QueryCandidatesWithHedgingAsync(
        IReadOnlyList<IPEndPoint> candidates,
        string zoneCutLabel,
        DnsQuerySpec wireSpec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        Func<DnsQueryResult, IPEndPoint, bool, (bool Valid, Exception? Error)> validateResponse,
        CancellationToken cancellationToken)
    {
        int queriesSent = 0;
        Exception? lastErr = null;
        int idx = 0;

        while (idx < candidates.Count)
        {
            cancellationToken.ThrowIfCancellationRequested();

            IPEndPoint primaryEp = candidates[idx];
            bool primaryIsLast = idx == candidates.Count - 1;

            if (!_options.EnableUpstreamHedging || primaryIsLast)
            {
                var single = await QueryOneEndpointAsync(
                    primaryEp, zoneCutLabel, wireSpec, recursionDesired, useEdns, dnssecOk,
                    perExchangeTimeout, primaryIsLast, validateResponse, () => Interlocked.Increment(ref queriesSent), cancellationToken);

                if (single.Accepted is not null)
                {
                    return (single.Accepted, single.Responder, queriesSent, null);
                }

                lastErr = single.Error ?? lastErr;
                idx++;
                continue;
            }

            // Staggered hedging: query primaryEp, and if no response arrives within UpstreamHedgingDelay, race secondaryEp.
            IPEndPoint hedgeEp = candidates[idx + 1];
            bool hedgeIsLast = (idx + 1) == candidates.Count - 1;

            using var primaryCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            using var hedgeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

            Task<EndpointAttemptResult> primaryTask = QueryOneEndpointAsync(
                primaryEp, zoneCutLabel, wireSpec, recursionDesired, useEdns, dnssecOk,
                perExchangeTimeout, primaryIsLast, validateResponse, () => Interlocked.Increment(ref queriesSent), primaryCts.Token);

            Task delayTask = Task.Delay(_options.UpstreamHedgingDelay, cancellationToken);
            Task firstFinished = await Task.WhenAny(primaryTask, delayTask);

            if (firstFinished == primaryTask)
            {
                EndpointAttemptResult primaryRes = await primaryTask;
                if (primaryRes.Accepted is not null)
                {
                    return (primaryRes.Accepted, primaryRes.Responder, queriesSent, null);
                }

                lastErr = primaryRes.Error ?? lastErr;
                idx++;
                continue;
            }

            // Primary exceeded UpstreamHedgingDelay; launch hedged attempt against next distinct nameserver.
            _logger.LogDebug("Upstream {PrimaryEp} exceeded {HedgeDelayMs}ms for '{QName}' (Zone='{ZoneCut}'); hedging to {HedgeEp}.",
                primaryEp, (int)_options.UpstreamHedgingDelay.TotalMilliseconds, wireSpec.DomainName, zoneCutLabel, hedgeEp);

            Task<EndpointAttemptResult> hedgeTask = QueryOneEndpointAsync(
                hedgeEp, zoneCutLabel, wireSpec, recursionDesired, useEdns, dnssecOk,
                perExchangeTimeout, hedgeIsLast, validateResponse, () => Interlocked.Increment(ref queriesSent), hedgeCts.Token);

            Task<EndpointAttemptResult> winnerTask = await Task.WhenAny(primaryTask, hedgeTask);
            Task<EndpointAttemptResult> runnerUpTask = winnerTask == primaryTask ? hedgeTask : primaryTask;
            CancellationTokenSource runnerUpCts = winnerTask == primaryTask ? hedgeCts : primaryCts;

            EndpointAttemptResult winnerRes = await winnerTask;
            if (winnerRes.Accepted is not null)
            {
                runnerUpCts.Cancel();
                ObserveAndSuppressCanceled(runnerUpTask);
                return (winnerRes.Accepted, winnerRes.Responder, queriesSent, null);
            }

            lastErr = winnerRes.Error ?? lastErr;

            // Winner failed; wait on the runner-up attempt!
            EndpointAttemptResult runnerUpRes = await runnerUpTask;
            if (runnerUpRes.Accepted is not null)
            {
                return (runnerUpRes.Accepted, runnerUpRes.Responder, queriesSent, null);
            }

            lastErr = runnerUpRes.Error ?? lastErr;
            idx += 2;
        }

        return (null, null, queriesSent, lastErr);
    }

    private async Task<EndpointAttemptResult> QueryOneEndpointAsync(
        IPEndPoint ep,
        string zoneCutLabel,
        DnsQuerySpec wireSpec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        TimeSpan perExchangeTimeout,
        bool isLastCandidate,
        Func<DnsQueryResult, IPEndPoint, bool, (bool Valid, Exception? Error)> validateResponse,
        Action onSent,
        CancellationToken cancellationToken)
    {
        long startTicks = Environment.TickCount64;
        try
        {
            _logger.LogDebug("Querying {UpstreamEndPoint} (Zone='{ZoneCut}') for '{QName}' {QType} (RD={RD}, EDNS={Edns}, DO={DO}).",
                ep, zoneCutLabel, wireSpec.DomainName, DnsTypes.FormatRecordType(wireSpec.QType), recursionDesired, useEdns, dnssecOk);

            onSent();

            DnsQueryResult queryResult = await _pool.QueryEndPointAsync(
                ep,
                wireSpec,
                recursionDesired,
                useEdns,
                dnssecOk,
                perExchangeTimeout,
                cancellationToken);

            (bool valid, Exception? validationErr) = validateResponse(queryResult, ep, isLastCandidate);
            if (!valid)
            {
                _logger.LogWarning("Nameserver {UpstreamEndPoint} (Zone='{ZoneCut}') response rejected for '{QName}': {Reason}",
                    ep, zoneCutLabel, wireSpec.DomainName, validationErr?.Message ?? "invalid");
                return new EndpointAttemptResult(null, ep, validationErr);
            }

            double rttMs = Math.Max(1.0, Environment.TickCount64 - startTicks);
            RecordEndpointSuccessRtt(ep, rttMs);
            return new EndpointAttemptResult(queryResult.Message, ep, null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return new EndpointAttemptResult(null, ep, new OperationCanceledException("Query canceled or superseded by hedge."));
        }
        catch (Exception ex) when (ex is TimeoutException or SocketException or IOException or InvalidDataException)
        {
            MarkEndpointUnreachable(ep, ex);
            return new EndpointAttemptResult(null, ep, ex);
        }
    }

    private static void ObserveAndSuppressCanceled(Task task)
    {
        _ = task.ContinueWith(
            static t => _ = t.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
    }

    private void RecordEndpointSuccessRtt(IPEndPoint ep, double rttMs)
    {
        _endpointRttMs.AddOrUpdate(
            ep,
            rttMs,
            (_, existing) => (existing * 0.7) + (rttMs * 0.3));
    }

    private double GetEstimatedRttScore(IPEndPoint ep)
    {
        double baseRtt = _endpointRttMs.TryGetValue(ep, out double rtt) ? rtt : 75.0;
        // Add small 0..20ms jitter so healthy equal-latency servers share load naturally.
        return baseRtt + RandomNumberGenerator.GetInt32(0, 20);
    }

    private void CacheInBailiwickCnameAndDname(DnsMessage msg, string zoneCut, ushort qclass, bool dnssecOk)
    {
        foreach (DnsResourceRecord cname in msg.Answers.Where(r =>
            r.Type == 5 &&
            DnsNameUtil.IsSubdomainOrEqual(r.Name, zoneCut)))
        {
            string owner = DnsNameUtil.NormalizeFqdn(cname.Name);
            var toStore = new List<DnsResourceRecord> { cname };
            if (dnssecOk)
            {
                toStore.AddRange(msg.Answers.Where(r =>
                    DnsNameUtil.NormalizeFqdn(r.Name) == owner && IsMatchingRrsig(r, 5)));
            }
            _cache.StorePositive(owner, 5, qclass, dnssecOk, isCnameAlias: true, toStore, Array.Empty<DnsResourceRecord>(), CredibilityRank.Authoritative);
        }

        foreach (DnsResourceRecord dname in msg.Answers.Where(r =>
            r.Type == 39 &&
            DnsNameUtil.IsSubdomainOrEqual(r.Name, zoneCut)))
        {
            string owner = DnsNameUtil.NormalizeFqdn(dname.Name);
            var toStore = new List<DnsResourceRecord> { dname };
            if (dnssecOk)
            {
                toStore.AddRange(msg.Answers.Where(r =>
                    DnsNameUtil.NormalizeFqdn(r.Name) == owner && IsMatchingRrsig(r, 39)));
            }
            _cache.StorePositive(owner, 39, qclass, dnssecOk, isCnameAlias: false, toStore, Array.Empty<DnsResourceRecord>(), CredibilityRank.Authoritative);
        }
    }

    private void CacheValidNegativeSoa(
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        bool isNxDomain,
        string answeringZoneCut,
        IReadOnlyList<DnsResourceRecord> authorities)
    {
        DnsResourceRecord? validSoa = authorities.FirstOrDefault(a =>
            a.Type == 6 &&
            a.ParsedData is SoaRecordData &&
            DnsNameUtil.IsSubdomainOrEqual(qname, a.Name) &&
            DnsNameUtil.IsSubdomainOrEqual(a.Name, answeringZoneCut));

        if (validSoa is null)
        {
            if (authorities.Any(a => a.Type == 6))
            {
                _logger.LogWarning("Rejected out-of-bailiwick SOA in negative response for '{QName}' from zone '{ZoneCut}'.",
                    qname, answeringZoneCut);
            }
            return;
        }

        IReadOnlyList<DnsResourceRecord> toStoreAuth = dnssecOk ? authorities : new[] { validSoa };
        _cache.StoreNegative(qname, qtype, qclass, dnssecOk, isNxDomain, toStoreAuth);
    }

    private async Task<int> PrewarmSharedAncestorDelegationsAsync(
        string qname,
        int nsDepth,
        bool useEdns,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        CancellationToken cancellationToken)
    {
        int totalPrewarmQueries = 0;
        var ancestors = new List<string>();
        string? cursor = DnsNameUtil.GetParentDomain(qname);
        while (cursor is not null && cursor != ".")
        {
            ancestors.Add(cursor);
            cursor = DnsNameUtil.GetParentDomain(cursor);
        }

        ancestors.Reverse();
        int maxSteps = Math.Min(ancestors.Count, 3);
        object? currentReqId = DnsRequestContextAccessor.GetValue("RequestId");

        for (int i = 0; i < maxSteps; i++)
        {
            string ancestor = ancestors[i];
            if (_cache.TryGetDelegation(ancestor, out _))
            {
                continue;
            }

            if (_cache.TryGetEntry(ancestor, 2, 1, dnssecOk: false, out CachedRecordResult? neg) &&
                neg!.Kind != CachedResultKind.Positive)
            {
                // Already inside an authoritative zone (NODATA for ancestor NS); stop unnecessary deeper prewarm.
                break;
            }

            string guardKey = $"__ns:{ancestor}";
            if (!activeNsResolutions.Add(guardKey))
            {
                continue;
            }

            try
            {
                var sfKey = new SingleFlightKey(ancestor, QType: 2, QClass: 1, DnssecOk: false);
                SingleFlightEntry entry = _inFlightLookups.GetOrAdd(
                    sfKey,
                    key => new SingleFlightEntry(
                        currentReqId,
                        () => RunPrewarmDelegationStepAsync(key, nsDepth, useEdns, perExchangeTimeout)));

                SingleFlightResult res = await entry.LazyTask.Value.WaitAsync(cancellationToken);
                if (entry.TryClaimLeaderMetrics())
                {
                    totalPrewarmQueries += res.NetworkQueries;
                }

                if (res.Message.EffectiveResponseCode == 3)
                {
                    _logger.LogDebug("RFC 9156 prewarm stopped at '{Ancestor}' due to NXDOMAIN.", ancestor);
                    break;
                }

                // If authoritative zone already answered NODATA (no further referral), stop minimizing deeper labels.
                if (res.Message.EffectiveResponseCode == 0 &&
                    res.Message.Header.AuthoritativeAnswer &&
                    res.Message.Answers.Count == 0 &&
                    res.Message.Authorities.Any(a => a.Type == 6))
                {
                    _logger.LogDebug("RFC 9156 prewarm reached authoritative zone boundary at '{Ancestor}' (NODATA).", ancestor);
                    break;
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Non-fatal ancestor prewarm failure for '{Ancestor}'; continuing full QNAME resolution.", ancestor);
                break;
            }
            finally
            {
                activeNsResolutions.Remove(guardKey);
            }
        }

        return totalPrewarmQueries;
    }

    private async Task<SingleFlightResult> RunPrewarmDelegationStepAsync(
        SingleFlightKey sfKey,
        int nsDepth,
        bool useEdns,
        TimeSpan perExchangeTimeout)
    {
        int prewarmQueries = 0;
        try
        {
            if (_cache.TryGetDelegation(sfKey.QName, out _))
            {
                return new SingleFlightResult(
                    BuildSyntheticMessage(new DnsQuerySpec(sfKey.QName, 2, 1), Array.Empty<DnsResourceRecord>(), Array.Empty<DnsResourceRecord>(), 0),
                    0, null, sfKey.QName);
            }

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            (string zoneCut, List<NsTarget> zoneServers) = FindClosestDelegation(sfKey.QName);
            var activeNs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            for (int hop = 0; hop < MaxDelegationHops; hop++)
            {
                (List<IPEndPoint> eps, _) = await ResolveZoneEndPointsAsync(
                    zoneCut, zoneServers, nsDepth + 1, useEdns, perExchangeTimeout, activeNs, forceResolveUncached: false, cts.Token);

                if (eps.Count == 0) break;

                (DnsMessage? resp, IPEndPoint? responder, int sent, Exception? _) = await QueryCandidatesWithHedgingAsync(
                    eps,
                    zoneCut,
                    new DnsQuerySpec(sfKey.QName, 2, 1),
                    recursionDesired: false,
                    useEdns,
                    dnssecOk: false,
                    perExchangeTimeout,
                    validateResponse: (qr, ep, _) =>
                    {
                        if (qr.Message.Header.Truncated) return (false, new IOException("Truncated TCP response."));
                        uint rcode = qr.Message.EffectiveResponseCode;
                        if (rcode is 1 or 2 or 4 or 5) return (false, new IOException($"RCode {rcode}"));
                        bool hasRef = TryExtractReferral(qr.Message, zoneCut, sfKey.QName, out string _, out List<NsTarget> _);
                        if (rcode == 0 && !qr.Message.Header.AuthoritativeAnswer && qr.Message.Answers.Count == 0 && !hasRef)
                        {
                            return (false, new IOException("Lame response"));
                        }
                        return (true, null);
                    },
                    cts.Token);

                prewarmQueries += sent;
                if (resp is null || responder is null) break;

                if (resp.EffectiveResponseCode == 3)
                {
                    return new SingleFlightResult(resp, prewarmQueries, responder, zoneCut);
                }

                if (resp.Answers.Count > 0)
                {
                    List<DnsResourceRecord> nsAnswers = resp.Answers
                        .Where(r => r.Type == 2 &&
                                    DnsNameUtil.NormalizeFqdn(r.Name) == sfKey.QName &&
                                    DnsNameUtil.IsSubdomainOrEqual(r.Name, zoneCut) &&
                                    r.ParsedData is DomainTargetRecordData)
                        .ToList();

                    if (nsAnswers.Count > 0)
                    {
                        var targets = new List<NsTarget>();
                        foreach (DnsResourceRecord ns in nsAnswers)
                        {
                            string host = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)ns.ParsedData!).TargetDomain);
                            if (host == ".") continue;

                            var glue = new List<IPAddress>();
                            if (DnsNameUtil.IsSubdomainOrEqual(host, zoneCut))
                            {
                                foreach (DnsResourceRecord add in resp.Additionals)
                                {
                                    if ((add.Type == 1 || add.Type == 28) &&
                                        DnsNameUtil.NormalizeFqdn(add.Name) == host &&
                                        add.ParsedData is AddressRecordData ad &&
                                        IsUsableNameserverIp(ad.Address, 53))
                                    {
                                        glue.Add(ad.Address);
                                    }
                                }
                            }
                            targets.Add(new NsTarget(host, ns.Ttl, glue));
                        }

                        if (targets.Count > 0)
                        {
                            _cache.StoreDelegation(sfKey.QName, targets);
                            _cache.StorePositive(sfKey.QName, 2, 1, dnssecOk: false, isCnameAlias: false, nsAnswers, resp.Authorities, CredibilityRank.Authoritative);
                        }
                    }

                    return new SingleFlightResult(resp, prewarmQueries, responder, zoneCut);
                }

                if (TryExtractReferral(resp, zoneCut, sfKey.QName, out string? nextCut, out List<NsTarget>? nextServers))
                {
                    _cache.StoreDelegation(nextCut!, nextServers!);
                    if (string.Equals(nextCut, sfKey.QName, StringComparison.OrdinalIgnoreCase))
                    {
                        return new SingleFlightResult(resp, prewarmQueries, responder, zoneCut);
                    }

                    zoneCut = nextCut!;
                    zoneServers = nextServers!;
                    continue;
                }

                CacheValidNegativeSoa(sfKey.QName, 2, 1, dnssecOk: false, isNxDomain: false, zoneCut, resp.Authorities);
                return new SingleFlightResult(resp, prewarmQueries, responder, zoneCut);
            }

            return new SingleFlightResult(
                BuildSyntheticMessage(new DnsQuerySpec(sfKey.QName, 2, 1), Array.Empty<DnsResourceRecord>(), Array.Empty<DnsResourceRecord>(), 0),
                prewarmQueries, null, ".");
        }
        finally
        {
            _inFlightLookups.TryRemove(sfKey, out _);
        }
    }

    private static bool IsMatchingRrsig(DnsResourceRecord rr, ushort coveredType) =>
        rr.Type == 46 &&
        rr.ParsedData is RrsigRecordData sig &&
        BinaryPrimitives.ReadUInt16BigEndian(sig.Header18.AsSpan(0, 2)) == coveredType;

    private static bool TryCheckInlineTerminalNxDomain(
        DnsMessage msg,
        string startTarget,
        string answeringCut,
        List<DnsResourceRecord> accumulated,
        HashSet<string> visitedTargets,
        out string? nextHopTarget)
    {
        string cursor = startTarget;
        for (int i = 0; i < MaxCnameDepth; i++)
        {
            DnsResourceRecord? nextCname = msg.Answers.FirstOrDefault(r =>
                r.Type == 5 &&
                DnsNameUtil.NormalizeFqdn(r.Name) == cursor &&
                DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                r.ParsedData is DomainTargetRecordData);

            if (nextCname is null)
            {
                nextHopTarget = cursor;
                bool terminalInBailiwick = DnsNameUtil.IsSubdomainOrEqual(cursor, answeringCut) &&
                                          msg.Authorities.Any(a => a.Type == 6 &&
                                                                   DnsNameUtil.IsSubdomainOrEqual(cursor, a.Name) &&
                                                                   DnsNameUtil.IsSubdomainOrEqual(a.Name, answeringCut));
                return terminalInBailiwick;
            }

            if (!visitedTargets.Add(cursor))
            {
                throw new InvalidDataException($"CNAME loop detected inside response at '{cursor}'.");
            }

            accumulated.Add(nextCname);
            cursor = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)nextCname.ParsedData!).TargetDomain);
        }

        nextHopTarget = cursor;
        return false;
    }

    private static bool TryResolveChainLocally(
        IReadOnlyList<DnsResourceRecord> answers,
        string answeringCut,
        string startTarget,
        ushort qType,
        ushort qClass,
        bool dnssecOk,
        List<DnsResourceRecord> accumulated,
        HashSet<string> visitedTargets,
        out List<DnsResourceRecord>? finalMatches,
        out string? remainingTarget)
    {
        string cursor = startTarget;
        for (int i = 0; i < MaxCnameDepth; i++)
        {
            List<DnsResourceRecord> direct = answers
                .Where(r => DnsNameUtil.NormalizeFqdn(r.Name) == cursor &&
                            DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                            (qType == 255 || r.Type == qType || (dnssecOk && IsMatchingRrsig(r, qType))))
                .ToList();

            if (direct.Any(r => qType == 255 || r.Type == qType))
            {
                accumulated.AddRange(direct);
                finalMatches = direct;
                remainingTarget = cursor;
                return true;
            }

            DnsResourceRecord? nextCname = answers.FirstOrDefault(r =>
                r.Type == 5 &&
                DnsNameUtil.NormalizeFqdn(r.Name) == cursor &&
                DnsNameUtil.IsSubdomainOrEqual(r.Name, answeringCut) &&
                r.ParsedData is DomainTargetRecordData);

            if (nextCname is null)
            {
                finalMatches = null;
                remainingTarget = cursor;
                return false;
            }

            if (!visitedTargets.Add(cursor))
            {
                throw new InvalidDataException($"CNAME loop detected inside response at '{cursor}'.");
            }

            accumulated.Add(nextCname);
            if (dnssecOk)
            {
                accumulated.AddRange(answers.Where(r =>
                    DnsNameUtil.NormalizeFqdn(r.Name) == cursor && IsMatchingRrsig(r, 5)));
            }
            cursor = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)nextCname.ParsedData!).TargetDomain);
        }

        finalMatches = null;
        remainingTarget = cursor;
        return false;
    }

    private (string ZoneCut, List<NsTarget> Servers) FindClosestDelegation(string qname)
    {
        string? cursor = DnsNameUtil.NormalizeFqdn(qname);
        while (cursor is not null)
        {
            if (_cache.TryGetDelegation(cursor, out List<NsTarget>? cachedServers) && cachedServers!.Count > 0)
            {
                return (cursor, cachedServers);
            }
            cursor = DnsNameUtil.GetParentDomain(cursor);
        }

        return (".", RootHints.GetRootServers());
    }

    private async Task<(List<IPEndPoint> EndPoints, bool HasUncachedNsNames)> ResolveZoneEndPointsAsync(
        string zoneCut,
        IReadOnlyList<NsTarget> targets,
        int nsDepth,
        bool useEdns,
        TimeSpan perExchangeTimeout,
        HashSet<string> activeNsResolutions,
        bool forceResolveUncached,
        CancellationToken cancellationToken)
    {
        var allIps = new List<IPAddress>();
        var uncachedNsNames = new List<string>();

        foreach (NsTarget ns in targets)
        {
            bool foundFromGlueOrCache = false;
            if (ns.GlueAddresses.Count > 0)
            {
                foreach (IPAddress ip in ns.GlueAddresses)
                {
                    if (IsUsableNameserverIp(ip, 53))
                    {
                        allIps.Add(ip);
                        foundFromGlueOrCache = true;
                    }
                }
            }

            if (!foundFromGlueOrCache)
            {
                if (_cache.TryGetEntry(ns.HostName, 1, 1, dnssecOk: false, out CachedRecordResult? cachedA) &&
                    cachedA!.Kind == CachedResultKind.Positive)
                {
                    foreach (DnsResourceRecord rr in cachedA.Records)
                    {
                        if (rr.ParsedData is AddressRecordData addr && IsUsableNameserverIp(addr.Address, 53))
                        {
                            allIps.Add(addr.Address);
                            foundFromGlueOrCache = true;
                        }
                    }
                }

                if (_cache.TryGetEntry(ns.HostName, 28, 1, dnssecOk: false, out CachedRecordResult? cachedAaaa) &&
                    cachedAaaa!.Kind == CachedResultKind.Positive)
                {
                    foreach (DnsResourceRecord rr in cachedAaaa.Records)
                    {
                        if (rr.ParsedData is AddressRecordData addr && IsUsableNameserverIp(addr.Address, 53))
                        {
                            allIps.Add(addr.Address);
                            foundFromGlueOrCache = true;
                        }
                    }
                }
            }

            if (!foundFromGlueOrCache)
            {
                uncachedNsNames.Add(ns.HostName);
            }
        }

        long now = Environment.TickCount64;
        bool needMoreAddresses = forceResolveUncached ||
                                 allIps.Count == 0 ||
                                 allIps.All(ip => IsBackedOff(new IPEndPoint(ip, 53), now));

        if (needMoreAddresses && uncachedNsNames.Count > 0 && nsDepth < MaxNsResolutionDepth)
        {
            _logger.LogDebug("Resolving glueless NS hostnames for zone '{ZoneCut}' (nsDepth={NsDepth}, UncachedCount={Count}, Force={Force}).",
                zoneCut, nsDepth, uncachedNsNames.Count, forceResolveUncached);

            int newlyAddedIps = 0;
            foreach (string nsHost in uncachedNsNames.Take(6))
            {
                if (!activeNsResolutions.Add(nsHost))
                {
                    _logger.LogDebug("Skipping cyclic NS resolution for '{NsHost}'.", nsHost);
                    continue;
                }

                try
                {
                    DnsMessage nsResp = await ResolveWithChasingAsync(
                        new DnsQuerySpec(nsHost, QType: 1, QClass: 1),
                        nsDepth + 1,
                        useEdns,
                        dnssecOk: false,
                        perExchangeTimeout,
                        activeNsResolutions,
                        new ResolutionMetrics(),
                        cancellationToken);

                    foreach (DnsResourceRecord rr in nsResp.Answers)
                    {
                        if (rr.Type == 1 && rr.ParsedData is AddressRecordData addr && IsUsableNameserverIp(addr.Address, 53))
                        {
                            allIps.Add(addr.Address);
                            newlyAddedIps++;
                        }
                    }

                    // Stop once we have at least 1 fresh working IPv4 NS (others remain available on fallback).
                    if (newlyAddedIps > 0) break;

                    DnsMessage nsAaaaResp = await ResolveWithChasingAsync(
                        new DnsQuerySpec(nsHost, QType: 28, QClass: 1),
                        nsDepth + 1,
                        useEdns,
                        dnssecOk: false,
                        perExchangeTimeout,
                        activeNsResolutions,
                        new ResolutionMetrics(),
                        cancellationToken);

                    foreach (DnsResourceRecord rr in nsAaaaResp.Answers)
                    {
                        if (rr.Type == 28 && rr.ParsedData is AddressRecordData addr && IsUsableNameserverIp(addr.Address, 53))
                        {
                            allIps.Add(addr.Address);
                            newlyAddedIps++;
                        }
                    }

                    if (newlyAddedIps > 0) break;
                }
                catch (Exception ex) when (ex is TimeoutException or IOException or SocketException or InvalidDataException)
                {
                    _logger.LogWarning(ex, "Failed resolving glueless nameserver '{NsHost}' for zone '{ZoneCut}': {Message}",
                        nsHost, zoneCut, ex.Message);
                }
                finally
                {
                    activeNsResolutions.Remove(nsHost);
                }
            }
        }

        now = Environment.TickCount64;
        List<IPEndPoint> sorted = allIps
            .Distinct()
            .Select(ip => new IPEndPoint(ip, 53))
            .OrderBy(ep => IsBackedOff(ep, now) ? 1 : 0)
            .ThenBy(ep => ep.AddressFamily == AddressFamily.InterNetwork ? 0 : 1)
            .ThenBy(ep => GetEstimatedRttScore(ep))
            .ToList();

        return (sorted, uncachedNsNames.Count > 0);
    }

    private bool IsUsableNameserverIp(IPAddress rawIp, int port)
    {
        IPAddress ip = rawIp.IsIPv4MappedToIPv6 ? rawIp.MapToIPv4() : rawIp;

        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) ||
            ip.Equals(IPAddress.Broadcast) || ip.Equals(IPAddress.IPv6None))
        {
            _logger.LogWarning("Rejected unspecified/broadcast nameserver IP {Ip}.", rawIp);
            return false;
        }

        if (port == _options.TcpPort &&
            (ip.Equals(_selfBindIp) ||
             ((_selfBindIp.Equals(IPAddress.Any) || _selfBindIp.Equals(IPAddress.IPv6Any)) && IPAddress.IsLoopback(ip))))
        {
            _logger.LogWarning("Rejected self-referential nameserver endpoint {Ip}:{Port}.", rawIp, port);
            return false;
        }

        if (IPAddress.IsLoopback(ip) && !_options.AllowLoopbackNameserverIps)
        {
            _logger.LogWarning("Rejected loopback nameserver glue IP {Ip}.", rawIp);
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            if (b[0] == 0 || (b[0] == 169 && b[1] == 254) || b[0] >= 224)
            {
                _logger.LogWarning("Rejected non-routable/multicast IPv4 nameserver IP {Ip}.", rawIp);
                return false;
            }

            if (!_options.AllowPrivateNameserverIps)
            {
                bool isPrivate = b[0] == 10 ||
                                 (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                                 (b[0] == 192 && b[1] == 168) ||
                                 (b[0] == 100 && b[1] >= 64 && b[1] <= 127);
                if (isPrivate)
                {
                    _logger.LogWarning("Rejected private RFC1918/CGNAT nameserver IP {Ip}.", rawIp);
                    return false;
                }
            }
        }
        else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6Multicast || ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal)
            {
                _logger.LogWarning("Rejected multicast/link-local IPv6 nameserver IP {Ip}.", rawIp);
                return false;
            }

            if (!_options.AllowPrivateNameserverIps)
            {
                byte first = ip.GetAddressBytes()[0];
                if ((first & 0xFE) == 0xFC)
                {
                    _logger.LogWarning("Rejected IPv6 ULA nameserver IP {Ip}.", rawIp);
                    return false;
                }
            }
        }

        return true;
    }

    private void MarkEndpointUnreachable(IPEndPoint ep, Exception ex)
    {
        _unreachableBackoffUntil[ep] = Environment.TickCount64 + (long)_options.EndpointBackoffDuration.TotalMilliseconds;
        _endpointRttMs[ep] = 5000.0;
        _logger.LogWarning(ex, "Marking nameserver {EndPoint} unreachable for {BackoffSeconds}s due to {ErrorType}: {Message}",
            ep, _options.EndpointBackoffDuration.TotalSeconds, ex.GetType().Name, ex.Message);
    }

    private bool IsBackedOff(IPEndPoint ep, long nowTicks)
    {
        if (_unreachableBackoffUntil.TryGetValue(ep, out long until))
        {
            if (nowTicks < until) return true;
            _unreachableBackoffUntil.TryRemove(ep, out _);
        }
        return false;
    }

    private bool TryExtractReferral(
        DnsMessage msg,
        string currentZoneCut,
        string currentQName,
        out string? delegatedZone,
        out List<NsTarget>? servers)
    {
        List<DnsResourceRecord> nsRecords = msg.Authorities
            .Where(r => r.Type == 2 &&
                        r.ParsedData is DomainTargetRecordData &&
                        DnsNameUtil.IsStrictSubdomain(r.Name, currentZoneCut) &&
                        DnsNameUtil.IsSubdomainOrEqual(currentQName, r.Name))
            .ToList();

        if (nsRecords.Count == 0)
        {
            delegatedZone = null;
            servers = null;
            return false;
        }

        string chosenCut = nsRecords
            .Select(r => DnsNameUtil.NormalizeFqdn(r.Name))
            .OrderByDescending(z => z.Length)
            .First();

        var nsList = new List<NsTarget>();
        var seenHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (DnsResourceRecord ns in nsRecords.Where(r => DnsNameUtil.NormalizeFqdn(r.Name) == chosenCut))
        {
            string nsHost = DnsNameUtil.NormalizeFqdn(((DomainTargetRecordData)ns.ParsedData!).TargetDomain);
            if (nsHost == "." || !seenHosts.Add(nsHost)) continue;

            var glueIps = new List<IPAddress>();
            if (DnsNameUtil.IsSubdomainOrEqual(nsHost, currentZoneCut))
            {
                foreach (DnsResourceRecord add in msg.Additionals)
                {
                    if ((add.Type == 1 || add.Type == 28) &&
                        DnsNameUtil.NormalizeFqdn(add.Name) == nsHost &&
                        add.ParsedData is AddressRecordData addrData &&
                        IsUsableNameserverIp(addrData.Address, 53))
                    {
                        glueIps.Add(addrData.Address);
                    }
                }
            }

            nsList.Add(new NsTarget(nsHost, ns.Ttl, glueIps));
        }

        delegatedZone = chosenCut;
        servers = nsList;
        return nsList.Count > 0;
    }

    private static DnsResourceRecord BuildSyntheticSoa(string zone, string mname, string rname, uint ttl)
    {
        byte[] mnameWire = DnsWireProtocol.EncodeDomainName(mname);
        byte[] rnameWire = DnsWireProtocol.EncodeDomainName(rname);
        byte[] rdata = new byte[mnameWire.Length + rnameWire.Length + 20];
        mnameWire.CopyTo(rdata, 0);
        rnameWire.CopyTo(rdata, mnameWire.Length);
        int pos = mnameWire.Length + rnameWire.Length;
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos, 4), 1);
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos + 4, 4), 3600);
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos + 8, 4), 900);
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos + 12, 4), 604800);
        BinaryPrimitives.WriteUInt32BigEndian(rdata.AsSpan(pos + 16, 4), ttl);

        return new DnsResourceRecord(
            zone,
            Type: 6,
            RawClass: 1,
            ttl,
            (ushort)rdata.Length,
            $"{mname} {rname} 1 3600 900 604800 {ttl}",
            rdata,
            new SoaRecordData(mname, rname, 1, 3600, 900, 604800, ttl));
    }

    private static DnsMessage BuildSyntheticMessage(
        DnsQuerySpec initialSpec,
        IReadOnlyList<DnsResourceRecord> answers,
        IReadOnlyList<DnsResourceRecord> authorities,
        byte rcode,
        IReadOnlyList<DnsResourceRecord>? additionals = null)
    {
        IReadOnlyList<DnsResourceRecord> addList = additionals ?? Array.Empty<DnsResourceRecord>();
        ushort rawFlags = (ushort)(0x8080 | (rcode & 0x0F));
        var header = new DnsHeader(
            Id: 0,
            RawFlags: rawFlags,
            IsResponse: true,
            Opcode: 0,
            AuthoritativeAnswer: false,
            Truncated: false,
            RecursionDesired: false,
            RecursionAvailable: true,
            AuthenticData: false,
            CheckingDisabled: false,
            HeaderResponseCode: rcode,
            QuestionCount: 1,
            AnswerCount: (ushort)Math.Min(answers.Count, ushort.MaxValue),
            AuthorityCount: (ushort)Math.Min(authorities.Count, ushort.MaxValue),
            AdditionalCount: (ushort)Math.Min(addList.Count, ushort.MaxValue));

        var questions = new[]
        {
            new DnsQuestion(DnsNameUtil.NormalizeFqdn(initialSpec.DomainName), initialSpec.QType, initialSpec.QClass)
        };

        return new DnsMessage(
            header,
            rcode,
            EdnsInfo: null,
            questions,
            answers.ToList(),
            authorities.ToList(),
            addList.ToList());
    }

    private sealed record EndpointAttemptResult(DnsMessage? Accepted, IPEndPoint Responder, Exception? Error);

    private sealed record SingleFlightKey(string QName, ushort QType, ushort QClass, bool DnssecOk);

    private sealed class SingleFlightEntry
    {
        private int _metricsClaimed;
        public object? InitiatorRequestId { get; }
        public Lazy<Task<SingleFlightResult>> LazyTask { get; }

        public SingleFlightEntry(object? initiatorRequestId, Func<Task<SingleFlightResult>> factory)
        {
            InitiatorRequestId = initiatorRequestId;
            LazyTask = new Lazy<Task<SingleFlightResult>>(factory, LazyThreadSafetyMode.ExecutionAndPublication);
        }

        public bool TryClaimLeaderMetrics() => Interlocked.CompareExchange(ref _metricsClaimed, 1, 0) == 0;
    }

    private sealed record SingleFlightResult(
        DnsMessage Message,
        int NetworkQueries,
        IPEndPoint? LastResponder,
        string? AnsweringZoneCut = null);

    private sealed class ResolutionMetrics
    {
        public int NetworkQueries;
        public int CacheHits;
        public bool AnyCoalesced;
        public IPEndPoint? LastResponder;
        public List<string> TraceSteps { get; } = new();
    }
}

internal static class RootHints
{
    private static readonly IReadOnlyList<NsTarget> CachedRootServers = new[]
    {
        Create("a.root-servers.net", "198.41.0.4", "2001:503:ba3e::2:30"),
        Create("b.root-servers.net", "170.247.170.2", "2801:1b8:10::b"),
        Create("c.root-servers.net", "192.33.4.12", "2001:500:2::c"),
        Create("d.root-servers.net", "199.7.91.13", "2001:500:2d::d"),
        Create("e.root-servers.net", "192.203.230.10", "2001:500:a8::e"),
        Create("f.root-servers.net", "192.5.5.241", "2001:500:2f::f"),
        Create("g.root-servers.net", "192.112.36.4", "2001:500:12::d0d"),
        Create("h.root-servers.net", "198.97.190.53", "2001:500:1::53"),
        Create("i.root-servers.net", "192.36.148.17", "2001:7fe::53"),
        Create("j.root-servers.net", "192.58.128.30", "2001:503:c27::2:30"),
        Create("k.root-servers.net", "193.0.14.129", "2001:7fd::1"),
        Create("l.root-servers.net", "199.7.83.42", "2001:500:9f::42"),
        Create("m.root-servers.net", "202.12.27.33", "2001:dc3::35")
    };

    public static List<NsTarget> GetRootServers()
    {
        var list = new List<NsTarget>(CachedRootServers);
        for (int i = list.Count - 1; i > 0; i--)
        {
            int j = RandomNumberGenerator.GetInt32(0, i + 1);
            (list[i], list[j]) = (list[j], list[i]);
        }
        return list;
    }

    private static NsTarget Create(string host, string ipv4, string ipv6) =>
        new(host, 518400, new[] { IPAddress.Parse(ipv4), IPAddress.Parse(ipv6) });
}

internal enum CredibilityRank
{
    AdditionalGlue = 1,
    Authoritative = 2
}

/// <summary>
/// Thread-safe, bounded, TTL-respecting DNS RRset, delegation, and negative response cache
/// conforming to RFC 1034, RFC 2181 §5.2/§5.4.1/§8, and RFC 2308 §5/§6.
/// </summary>
internal sealed class DnsRecordCache : IDnsRecordCache
{
    private readonly DnsServerOptions _options;
    private readonly ILogger<DnsRecordCache> _logger;

    private readonly ConcurrentDictionary<CacheKey, CachedRecordEntry> _records = new();
    private readonly ConcurrentDictionary<DomainKey, CachedRecordEntry> _nxDomains = new();
    private readonly ConcurrentDictionary<string, CachedDelegationEntry> _delegations = new(StringComparer.OrdinalIgnoreCase);

    public DnsRecordCache(IOptions<DnsServerOptions> options, ILogger<DnsRecordCache> logger)
    {
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    public bool TryGetEntry(string qname, ushort qtype, ushort qclass, bool dnssecOk, out CachedRecordResult? result)
    {
        string norm = DnsNameUtil.NormalizeFqdn(qname);
        long now = Environment.TickCount64;

        var nxKey = new DomainKey(norm, qclass, dnssecOk);
        if (_nxDomains.TryGetValue(nxKey, out CachedRecordEntry? nxEntry))
        {
            if (now < nxEntry.ExpiresAtTicks)
            {
                uint remainingTtl = (uint)Math.Max(1, (nxEntry.ExpiresAtTicks - now) / 1000);
                List<DnsResourceRecord> adjustedAuth = nxEntry.AuthorityRecords
                    .Select(r => r with { Ttl = remainingTtl })
                    .ToList();

                result = new CachedRecordResult(CachedResultKind.NxDomain, false, Array.Empty<DnsResourceRecord>(), adjustedAuth);
                return true;
            }
            _nxDomains.TryRemove(nxKey, out _);
        }

        var key = new CacheKey(norm, qtype, qclass, dnssecOk);
        if (_records.TryGetValue(key, out CachedRecordEntry? entry))
        {
            if (now < entry.ExpiresAtTicks)
            {
                uint remainingTtl = (uint)Math.Max(1, (entry.ExpiresAtTicks - now) / 1000);
                List<DnsResourceRecord> adjustedRecords = entry.Records
                    .Select(r => r with { Ttl = remainingTtl })
                    .ToList();
                List<DnsResourceRecord> adjustedAuth = entry.AuthorityRecords
                    .Select(r => r with { Ttl = remainingTtl })
                    .ToList();

                result = new CachedRecordResult(entry.Kind, entry.IsCnameAlias, adjustedRecords, adjustedAuth);
                return true;
            }
            _records.TryRemove(key, out _);
        }

        if (qtype is not (5 or 43 or 46 or 47 or 48 or 255))
        {
            var cnameKey = new CacheKey(norm, 5, qclass, dnssecOk);
            if (_records.TryGetValue(cnameKey, out CachedRecordEntry? cnameEntry))
            {
                if (now < cnameEntry.ExpiresAtTicks)
                {
                    uint remainingTtl = (uint)Math.Max(1, (cnameEntry.ExpiresAtTicks - now) / 1000);
                    List<DnsResourceRecord> adjustedCname = cnameEntry.Records
                        .Select(r => r with { Ttl = remainingTtl })
                        .ToList();

                    result = new CachedRecordResult(CachedResultKind.Positive, true, adjustedCname, Array.Empty<DnsResourceRecord>());
                    return true;
                }
                _records.TryRemove(cnameKey, out _);
            }
        }

        result = null;
        return false;
    }

    public void StorePositive(
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        bool isCnameAlias,
        IReadOnlyList<DnsResourceRecord> records,
        IReadOnlyList<DnsResourceRecord> authorities,
        CredibilityRank credibility)
    {
        if (records.Count == 0) return;

        uint minTtl = records.Min(r => (r.Ttl & 0x80000000u) != 0 ? 0u : r.Ttl);
        minTtl = Math.Min(minTtl, _options.MaxPositiveTtlSeconds);
        if (minTtl == 0)
        {
            _logger.LogDebug("Skipping cache store for ({QName}, {QType}): effective TTL is 0.", qname, DnsTypes.FormatRecordType(qtype));
            return;
        }

        string norm = DnsNameUtil.NormalizeFqdn(qname);
        long now = Environment.TickCount64;
        long expiresAt = now + (minTtl * 1000L);
        var key = new CacheKey(norm, qtype, qclass, dnssecOk);

        if (_records.TryGetValue(key, out CachedRecordEntry? existing) &&
            now < existing.ExpiresAtTicks &&
            existing.Credibility > credibility)
        {
            _logger.LogDebug("Refused lower-credibility ({NewCred}) cache overwrite for ({QName}, {QType}); keeping ({ExistingCred}).",
                credibility, norm, DnsTypes.FormatRecordType(qtype), existing.Credibility);
            return;
        }

        if (_records.Count >= _options.MaxRecordCacheEntries)
        {
            EvictExpiredOrOldest(_records, _options.MaxRecordCacheEntries, now, "RecordCache");
        }

        List<DnsResourceRecord> normalizedRecords = records.Select(r => r with { Ttl = minTtl }).ToList();
        _records[key] = new CachedRecordEntry(
            CachedResultKind.Positive,
            isCnameAlias,
            credibility,
            normalizedRecords,
            authorities.ToList(),
            expiresAt);

#if DEBUG
        _logger.LogTrace("Cached POSITIVE ({QName}, {QType}, DO={DO}, Count={Count}, TTL={Ttl}s, Cred={Cred}).",
            norm, DnsTypes.FormatRecordType(qtype), dnssecOk, normalizedRecords.Count, minTtl, credibility);
#endif
    }

    public void StoreNegative(
        string qname,
        ushort qtype,
        ushort qclass,
        bool dnssecOk,
        bool isNxDomain,
        IReadOnlyList<DnsResourceRecord> authorities)
    {
        DnsResourceRecord? soa = authorities.FirstOrDefault(a => a.Type == 6 && a.ParsedData is SoaRecordData);
        if (soa?.ParsedData is not SoaRecordData soaData)
        {
            _logger.LogDebug("Skipping negative cache store for '{QName}': no valid SOA record present per RFC 2308 §5.", qname);
            return;
        }

        uint soaTtl = (soa.Ttl & 0x80000000u) != 0 ? 0u : soa.Ttl;
        uint soaMin = (soaData.Minimum & 0x80000000u) != 0 ? 0u : soaData.Minimum;
        uint ttl = Math.Min(Math.Min(soaTtl, soaMin), _options.MaxNegativeTtlSeconds);
        if (ttl == 0)
        {
            _logger.LogDebug("Skipping negative cache store for '{QName}': effective negative TTL is 0.", qname);
            return;
        }

        string norm = DnsNameUtil.NormalizeFqdn(qname);
        long now = Environment.TickCount64;
        long expiresAt = now + (ttl * 1000L);
        List<DnsResourceRecord> normalizedAuth = authorities.Select(a => a with { Ttl = ttl }).ToList();

        if (isNxDomain)
        {
            if (_nxDomains.Count >= _options.MaxRecordCacheEntries)
            {
                EvictExpiredOrOldest(_nxDomains, _options.MaxRecordCacheEntries, now, "NxDomainCache");
            }

            _nxDomains[new DomainKey(norm, qclass, dnssecOk)] = new CachedRecordEntry(
                CachedResultKind.NxDomain,
                IsCnameAlias: false,
                CredibilityRank.Authoritative,
                Array.Empty<DnsResourceRecord>(),
                normalizedAuth,
                expiresAt);

#if DEBUG
            _logger.LogTrace("Cached NXDOMAIN ({QName}, DO={DO}, TTL={Ttl}s, SOA={SoaOwner}).", norm, dnssecOk, ttl, soa.Name);
#endif
        }
        else
        {
            if (_records.Count >= _options.MaxRecordCacheEntries)
            {
                EvictExpiredOrOldest(_records, _options.MaxRecordCacheEntries, now, "RecordCache");
            }

            _records[new CacheKey(norm, qtype, qclass, dnssecOk)] = new CachedRecordEntry(
                CachedResultKind.NoData,
                IsCnameAlias: false,
                CredibilityRank.Authoritative,
                Array.Empty<DnsResourceRecord>(),
                normalizedAuth,
                expiresAt);

#if DEBUG
            _logger.LogTrace("Cached NODATA ({QName}, {QType}, DO={DO}, TTL={Ttl}s, SOA={SoaOwner}).",
                norm, DnsTypes.FormatRecordType(qtype), dnssecOk, ttl, soa.Name);
#endif
        }
    }

    public bool TryGetDelegation(string zoneCut, out List<NsTarget>? servers)
    {
        string norm = DnsNameUtil.NormalizeFqdn(zoneCut);
        if (_delegations.TryGetValue(norm, out CachedDelegationEntry? entry))
        {
            if (Environment.TickCount64 < entry.ExpiresAtTicks)
            {
                servers = entry.Servers.ToList();
                return true;
            }
            _delegations.TryRemove(norm, out _);
        }

        servers = null;
        return false;
    }

    public void StoreDelegation(string zoneCut, IReadOnlyList<NsTarget> servers)
    {
        if (servers.Count == 0) return;

        uint minTtl = servers.Min(s => (s.Ttl & 0x80000000u) != 0 ? 0u : s.Ttl);
        minTtl = Math.Min(minTtl, _options.MaxPositiveTtlSeconds);
        if (minTtl == 0) return;

        long now = Environment.TickCount64;
        if (_delegations.Count >= _options.MaxDelegationCacheEntries)
        {
            EvictExpiredOrOldestDelegations(now);
        }

        string norm = DnsNameUtil.NormalizeFqdn(zoneCut);
        _delegations[norm] = new CachedDelegationEntry(servers.ToList(), now + (minTtl * 1000L));

#if DEBUG
        _logger.LogTrace("Cached delegation for zone '{ZoneCut}' ({NsCount} servers, TTL={Ttl}s).", norm, servers.Count, minTtl);
#endif
    }

    public DnsRecordCacheStats GetStats() => new(_records.Count, _nxDomains.Count, _delegations.Count);

    private void EvictExpiredOrOldest<TKey>(
        ConcurrentDictionary<TKey, CachedRecordEntry> dict,
        int maxEntries,
        long now,
        string cacheName) where TKey : notnull
    {
        int removed = 0;
        foreach (var kvp in dict)
        {
            if (now >= kvp.Value.ExpiresAtTicks && dict.TryRemove(kvp.Key, out _))
            {
                removed++;
            }
        }

        if (removed == 0)
        {
            int toEvict = Math.Max(1, maxEntries / 10);
            foreach (var kvp in dict.OrderBy(k => k.Value.ExpiresAtTicks).Take(toEvict))
            {
                if (dict.TryRemove(kvp.Key, out _)) removed++;
            }
        }

        _logger.LogDebug("Evicted {Count} entries from {CacheName} (Remaining={Remaining}).", removed, cacheName, dict.Count);
    }

    private void EvictExpiredOrOldestDelegations(long now)
    {
        int removed = 0;
        foreach (var kvp in _delegations)
        {
            if (now >= kvp.Value.ExpiresAtTicks && _delegations.TryRemove(kvp.Key, out _))
            {
                removed++;
            }
        }

        if (removed == 0)
        {
            int toEvict = Math.Max(1, _options.MaxDelegationCacheEntries / 10);
            foreach (var kvp in _delegations.OrderBy(k => k.Value.ExpiresAtTicks).Take(toEvict))
            {
                if (_delegations.TryRemove(kvp.Key, out _)) removed++;
            }
        }

        _logger.LogDebug("Evicted {Count} entries from DelegationCache (Remaining={Remaining}).", removed, _delegations.Count);
    }

    private sealed record CacheKey(string QName, ushort QType, ushort QClass, bool DnssecOk);
    private sealed record DomainKey(string QName, ushort QClass, bool DnssecOk);

    private sealed record CachedRecordEntry(
        CachedResultKind Kind,
        bool IsCnameAlias,
        CredibilityRank Credibility,
        IReadOnlyList<DnsResourceRecord> Records,
        IReadOnlyList<DnsResourceRecord> AuthorityRecords,
        long ExpiresAtTicks);

    private sealed record CachedDelegationEntry(IReadOnlyList<NsTarget> Servers, long ExpiresAtTicks);
}

internal static class DnsNameUtil
{
    public static string NormalizeFqdn(string domainName)
    {
        string trimmed = domainName.Trim();
        if (trimmed is "" or ".") return ".";

        if (trimmed.IndexOf('\\') < 0)
        {
            if (trimmed.EndsWith('.')) trimmed = trimmed[..^1];
            if (string.IsNullOrEmpty(trimmed)) return ".";

            foreach (char c in trimmed)
            {
                if (c > 127)
                {
                    trimmed = new IdnMapping().GetAscii(trimmed);
                    break;
                }
            }
            return trimmed.ToLowerInvariant();
        }

        if (trimmed.EndsWith('.') && !IsEscapedAt(trimmed, trimmed.Length - 1))
        {
            trimmed = trimmed[..^1];
        }
        return string.IsNullOrEmpty(trimmed) ? "." : trimmed.ToLowerInvariant();
    }

    public static bool IsSubdomainOrEqual(string child, string parent)
    {
        string c = NormalizeFqdn(child);
        string p = NormalizeFqdn(parent);
        if (p == ".") return true;
        if (c == ".") return false;
        if (c == p) return true;
        return c.EndsWith("." + p, StringComparison.Ordinal) &&
               !IsEscapedAt(c, c.Length - p.Length - 1);
    }

    public static bool IsStrictSubdomain(string child, string parent)
    {
        string c = NormalizeFqdn(child);
        string p = NormalizeFqdn(parent);
        return c != p && IsSubdomainOrEqual(c, p);
    }

    public static string? GetParentDomain(string domain)
    {
        string d = NormalizeFqdn(domain);
        if (d == ".") return null;
        int dot = FindFirstUnescapedDot(d);
        return dot < 0 ? "." : d[(dot + 1)..];
    }

    public static string SubstituteDname(string qname, string dnameOwner, string dnameTarget)
    {
        string q = NormalizeFqdn(qname);
        string o = NormalizeFqdn(dnameOwner);
        string t = NormalizeFqdn(dnameTarget);

        if (!IsStrictSubdomain(q, o))
        {
            throw new InvalidDataException($"DNAME owner '{o}' is not an ancestor of '{q}'.");
        }

        string prefix = o == "." ? q : q[..^(o.Length + 1)];
        string substituted = t == "." ? prefix : $"{prefix}.{t}";
        _ = ParseWireLabels(substituted);
        return substituted;
    }

    public static byte[][] ParseWireLabels(string domainName)
    {
        if (domainName is null) throw new ArgumentNullException(nameof(domainName));
        string trimmed = domainName.Trim();
        if (trimmed.Length == 0) throw new ArgumentException("Domain name cannot be empty.", nameof(domainName));
        if (trimmed == ".") return Array.Empty<byte[]>();

        bool hasBackslash = trimmed.IndexOf('\\') >= 0;
        bool hasNonAscii = false;
        foreach (char c in trimmed)
        {
            if (c > 127)
            {
                hasNonAscii = true;
                break;
            }
        }

        if (!hasBackslash && hasNonAscii)
        {
            try
            {
                string withoutTrailing = trimmed.EndsWith('.') ? trimmed[..^1] : trimmed;
                if (string.IsNullOrEmpty(withoutTrailing)) return Array.Empty<byte[]>();
                trimmed = new IdnMapping().GetAscii(withoutTrailing);
            }
            catch (ArgumentException ex)
            {
                throw new ArgumentException($"Invalid IDN domain name '{domainName}': {ex.Message}", nameof(domainName), ex);
            }
        }

        var labels = new List<byte[]>();
        var current = new List<byte>(64);
        int wireBytes = 1;

        for (int i = 0; i < trimmed.Length; i++)
        {
            char ch = trimmed[i];
            if (ch == '\\')
            {
                if (i + 1 >= trimmed.Length)
                {
                    throw new ArgumentException($"Dangling backslash escape in domain name '{domainName}'.", nameof(domainName));
                }

                if (i + 3 < trimmed.Length &&
                    IsAsciiDigit(trimmed[i + 1]) &&
                    IsAsciiDigit(trimmed[i + 2]) &&
                    IsAsciiDigit(trimmed[i + 3]))
                {
                    int val = ((trimmed[i + 1] - '0') * 100) + ((trimmed[i + 2] - '0') * 10) + (trimmed[i + 3] - '0');
                    if (val > 255)
                    {
                        throw new ArgumentException($"Invalid decimal escape '\\{val}' in '{domainName}'.", nameof(domainName));
                    }
                    current.Add((byte)val);
                    i += 3;
                }
                else
                {
                    char escaped = trimmed[++i];
                    if (escaped > 127)
                    {
                        throw new ArgumentException($"Non-ASCII escaped character in '{domainName}'.", nameof(domainName));
                    }
                    current.Add((byte)escaped);
                }

                if (current.Count > 63)
                {
                    throw new ArgumentException($"DNS label exceeds 63 bytes in '{domainName}'.", nameof(domainName));
                }
            }
            else if (ch == '.')
            {
                if (current.Count == 0)
                {
                    throw new ArgumentException($"Empty DNS label in '{domainName}'.", nameof(domainName));
                }

                wireBytes += 1 + current.Count;
                if (wireBytes > 255)
                {
                    throw new ArgumentException($"Encoded domain name '{domainName}' exceeds 255 bytes.", nameof(domainName));
                }

                labels.Add(current.ToArray());
                current.Clear();

                if (i == trimmed.Length - 1)
                {
                    break;
                }
            }
            else
            {
                if (ch > 127)
                {
                    throw new ArgumentException($"Non-ASCII character combined with escape syntax in '{domainName}'.", nameof(domainName));
                }

                current.Add((byte)ch);
                if (current.Count > 63)
                {
                    throw new ArgumentException($"DNS label exceeds 63 bytes in '{domainName}'.", nameof(domainName));
                }
            }
        }

        if (current.Count > 0)
        {
            wireBytes += 1 + current.Count;
            if (wireBytes > 255)
            {
                throw new ArgumentException($"Encoded domain name '{domainName}' exceeds 255 bytes.", nameof(domainName));
            }
            labels.Add(current.ToArray());
        }

        return labels.ToArray();
    }

    public static string BuildCanonicalSuffixKey(byte[][] labels, int startIndex)
    {
        var sb = new StringBuilder();
        for (int i = startIndex; i < labels.Length; i++)
        {
            if (i > startIndex) sb.Append('.');
            foreach (byte b in labels[i])
            {
                byte lower = b is >= (byte)'A' and <= (byte)'Z' ? (byte)(b + 32) : b;
                if (lower is (byte)'.' or (byte)'\\')
                {
                    sb.Append('\\').Append((char)lower);
                }
                else if (lower < 0x20 || lower >= 0x7F)
                {
                    sb.Append('\\').Append(lower.ToString("D3", CultureInfo.InvariantCulture));
                }
                else
                {
                    sb.Append((char)lower);
                }
            }
        }
        return sb.ToString();
    }

    private static bool IsEscapedAt(string s, int index)
    {
        int backslashes = 0;
        for (int i = index - 1; i >= 0 && s[i] == '\\'; i--)
        {
            backslashes++;
        }
        return (backslashes & 1) == 1;
    }

    private static int FindFirstUnescapedDot(string s)
    {
        for (int i = 0; i < s.Length; i++)
        {
            if (s[i] == '\\')
            {
                i++;
                continue;
            }
            if (s[i] == '.')
            {
                return i;
            }
        }
        return -1;
    }

    private static bool IsAsciiDigit(char c) => c is >= '0' and <= '9';
}

internal enum CachedResultKind { Positive, NxDomain, NoData }

internal sealed record CachedRecordResult(
    CachedResultKind Kind,
    bool IsCnameAlias,
    IReadOnlyList<DnsResourceRecord> Records,
    IReadOnlyList<DnsResourceRecord> AuthorityRecords);

internal sealed record NsTarget(string HostName, uint Ttl, IReadOnlyList<IPAddress> GlueAddresses);

internal sealed record DnsRecordCacheStats(int RecordEntries, int NxDomainEntries, int DelegationEntries);

internal sealed record RecursiveResolutionResult(
    DnsMessage Message,
    bool FromCache,
    bool Coalesced,
    IPEndPoint? FinalResponder,
    int NetworkQueries,
    TimeSpan Elapsed,
    IReadOnlyList<string> TraceSteps);

#endregion

#region Channel-Driven Worker TCP Connection Pool (TCP-Only Upstream Transport)

internal interface IDnsTcpConnectionPool : IAsyncDisposable
{
    Task<DnsQueryResult> QueryEndPointAsync(
        IPEndPoint endPoint,
        DnsQuerySpec spec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        TimeSpan queryTimeout,
        CancellationToken cancellationToken);

    IReadOnlyList<ConnectionSnapshot> GetSnapshots();
}

/// <summary>
/// Thread-safe TCP-only connection pool managing strictly one OS TCP socket and one dedicated
/// <see cref="Channel{T}"/>-backed <see cref="TcpServerWorker"/> per remote <see cref="IPEndPoint"/>.
/// </summary>
internal sealed class DnsTcpConnectionPool : IDnsTcpConnectionPool
{
    private readonly DnsServerOptions _options;
    private readonly ILogger<DnsTcpConnectionPool> _logger;
    private readonly ILoggerFactory _loggerFactory;

    private readonly ConcurrentDictionary<IPEndPoint, TcpServerWorker> _workers = new();
    private readonly ConcurrentDictionary<IPEndPoint, Task> _drainingWorkers = new();
    private readonly object _workerReplaceLock = new();
    private readonly CancellationTokenSource _poolCts = new();
    private int _disposeState;

    public DnsTcpConnectionPool(
        IOptions<DnsServerOptions> options,
        ILogger<DnsTcpConnectionPool> logger,
        ILoggerFactory loggerFactory)
    {
        _options = options?.Value ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _loggerFactory = loggerFactory ?? throw new ArgumentNullException(nameof(loggerFactory));
    }

    public async Task<DnsQueryResult> QueryEndPointAsync(
        IPEndPoint endPoint,
        DnsQuerySpec spec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        TimeSpan queryTimeout,
        CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _disposeState) != 0)
        {
            throw new ObjectDisposedException(nameof(DnsTcpConnectionPool));
        }

        bool attemptEdns = useEdns;
        for (int ednsAttempt = 0; ednsAttempt < 2; ednsAttempt++)
        {
            DnsQueryResult result = await SendViaWorkerWithRetryAsync(
                endPoint,
                spec,
                recursionDesired,
                attemptEdns,
                dnssecOk,
                queryTimeout,
                cancellationToken);

            uint effectiveRcode = result.Message.EffectiveResponseCode;
            if (attemptEdns &&
                ((result.Message.EdnsInfo is null && effectiveRcode is 1 or 4) || effectiveRcode == 16))
            {
                _logger.LogDebug(
                    "Upstream {EndPoint} returned {RCode} (EdnsInfo={HasOpt}) with EDNS0; falling back to plain DNS per RFC 6891 §6.2.2.",
                    endPoint, DnsTypes.FormatRCode(effectiveRcode), result.Message.EdnsInfo is not null);
                attemptEdns = false;
                continue;
            }

            return result;
        }

        throw new InvalidOperationException("Unreachable EDNS retry state.");
    }

    private async Task<DnsQueryResult> SendViaWorkerWithRetryAsync(
        IPEndPoint endPoint,
        DnsQuerySpec spec,
        bool recursionDesired,
        bool useEdns,
        bool dnssecOk,
        TimeSpan queryTimeout,
        CancellationToken cancellationToken)
    {
        DnsLogScope? capturedScope = DnsRequestContextAccessor.CurrentScopeObject;

        for (int attempt = 0; attempt < 2; attempt++)
        {
            var tcs = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
            long deadlineTicks = Environment.TickCount64 + (long)queryTimeout.TotalMilliseconds;

            var workItem = new TcpQueryWorkItem(
                txId => DnsWireProtocol.BuildTcpDnsQuery(txId, spec, recursionDesired, useEdns, dnssecOk),
                queryTimeout,
                deadlineTicks,
                capturedScope,
                tcs);

            TcpServerWorker worker = EnqueueToActiveOrReplacementWorker(endPoint, workItem);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(queryTimeout);

            try
            {
                byte[] responseBytes = await tcs.Task.WaitAsync(timeoutCts.Token);
                DnsMessage parsed = DnsWireProtocol.ParseDnsResponse(responseBytes, workItem.AssignedTxId, spec, _logger);

                if (parsed.EdnsInfo?.KeepaliveTimeoutCs is ushort timeoutUnits)
                {
                    if (timeoutUnits == 0)
                    {
                        _logger.LogDebug("Upstream {EndPoint} signaled RFC 7828 keepalive timeout=0; draining worker.", endPoint);
                        worker.NotifyServerRequestedClose();
                    }
                    else
                    {
                        TimeSpan negotiated = TimeSpan.FromMilliseconds(timeoutUnits * 100.0);
                        _logger.LogDebug("Upstream {EndPoint} negotiated RFC 7828 TCP idle timeout={TimeoutMs}ms.",
                            endPoint, negotiated.TotalMilliseconds);
                        worker.UpdateIdleTimeout(negotiated);
                    }
                }

                return new DnsQueryResult(
                    endPoint,
                    workItem.WasReusedConnection,
                    responseBytes.Length,
                    worker.IdleTimeout,
                    parsed);
            }
            catch (ConnectionBrokenException ex) when (attempt == 0)
            {
                _logger.LogDebug(ex, "TCP connection to {EndPoint} broke during attempt #1; retrying once on fresh connection.", endPoint);
                continue;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                workItem.MarkCancelled();
                throw;
            }
            catch (OperationCanceledException)
            {
                workItem.MarkCancelled();
                var timeoutEx = new TimeoutException(
                    $"Timed out after {queryTimeout.TotalSeconds:0.#}s waiting for TCP response from {endPoint}.");
                _logger.LogWarning(timeoutEx, "Upstream TCP query timed out after {TimeoutSeconds}s to {EndPoint} for {QName} {QType}.",
                    queryTimeout.TotalSeconds, endPoint, spec.DomainName, DnsTypes.FormatRecordType(spec.QType));
                throw timeoutEx;
            }
        }

        throw new IOException($"Failed DNS-over-TCP exchange with {endPoint} after reconnect.");
    }

    private TcpServerWorker EnqueueToActiveOrReplacementWorker(IPEndPoint endPoint, TcpQueryWorkItem workItem)
    {
        if (Volatile.Read(ref _disposeState) != 0)
        {
            throw new ObjectDisposedException(nameof(DnsTcpConnectionPool));
        }

        if (_workers.TryGetValue(endPoint, out TcpServerWorker? fastWorker) &&
            fastWorker.TryEnqueue(workItem))
        {
            return fastWorker;
        }

        lock (_workerReplaceLock)
        {
            if (Volatile.Read(ref _disposeState) != 0)
            {
                throw new ObjectDisposedException(nameof(DnsTcpConnectionPool));
            }

            if (_workers.TryGetValue(endPoint, out TcpServerWorker? existing) &&
                existing.TryEnqueue(workItem))
            {
                return existing;
            }

            Task? predecessorCompletion = existing?.Completion;
            if (predecessorCompletion is null && _drainingWorkers.TryGetValue(endPoint, out Task? draining))
            {
                predecessorCompletion = draining;
            }

            var replacement = new TcpServerWorker(
                endPoint,
                _workers,
                _drainingWorkers,
                predecessorCompletion,
                _options,
                _loggerFactory.CreateLogger<TcpServerWorker>(),
                _poolCts.Token);

            _workers[endPoint] = replacement;
            _drainingWorkers[endPoint] = replacement.Completion;
            replacement.EnsureStarted();

            if (!replacement.TryEnqueue(workItem))
            {
                throw new ObjectDisposedException(nameof(DnsTcpConnectionPool));
            }

            _logger.LogDebug("Created dedicated TCP worker for upstream endpoint {EndPoint} (HadPredecessor={HasPred}).",
                endPoint, predecessorCompletion is not null);

            return replacement;
        }
    }

    public IReadOnlyList<ConnectionSnapshot> GetSnapshots() =>
        _workers.Values.Select(w => w.GetSnapshot()).ToList();

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposeState, 1) != 0)
        {
            return;
        }

        _logger.LogInformation("Disposing DnsTcpConnectionPool and shutting down {Count} active workers...", _workers.Count);
        _poolCts.Cancel();

        TcpServerWorker[] workers;
        Task[] drainingTasks;
        lock (_workerReplaceLock)
        {
            workers = _workers.Values.ToArray();
            _workers.Clear();
            drainingTasks = _drainingWorkers.Values.ToArray();
        }

        foreach (TcpServerWorker w in workers)
        {
            w.BeginShutdown();
        }

        Task[] allWait = workers.Select(w => w.Completion).Concat(drainingTasks).Distinct().ToArray();
        if (allWait.Length > 0)
        {
            try
            {
                await Task.WhenAll(allWait);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Exception awaiting worker completions during pool disposal.");
            }
        }

        _drainingWorkers.Clear();
        _poolCts.Dispose();
    }
}

internal sealed class TcpQueryWorkItem
{
    private int _cancelled;

    public Func<ushort, byte[]> BuildPayload { get; }
    public TimeSpan Timeout { get; }
    public long DeadlineTicks { get; }
    public DnsLogScope? RequestScope { get; }
    public TaskCompletionSource<byte[]> Completion { get; }

    public ushort AssignedTxId { get; set; }
    public bool WasReusedConnection { get; set; }
    public bool IsInternalProbe { get; set; }
    public bool IsCancelled => Volatile.Read(ref _cancelled) != 0;

    public TcpQueryWorkItem(
        Func<ushort, byte[]> buildPayload,
        TimeSpan timeout,
        long deadlineTicks,
        DnsLogScope? requestScope,
        TaskCompletionSource<byte[]> completion)
    {
        BuildPayload = buildPayload;
        Timeout = timeout;
        DeadlineTicks = deadlineTicks;
        RequestScope = requestScope;
        Completion = completion;
    }

    public void MarkCancelled()
    {
        Interlocked.Exchange(ref _cancelled, 1);
        Completion.TrySetCanceled();
    }
}

/// <summary>
/// Dedicated background worker + <see cref="Channel{T}"/> owning the single TCP socket to one upstream <see cref="IPEndPoint"/>.
/// Applies each <see cref="TcpQueryWorkItem"/>'s readable <see cref="DnsLogScope"/> cleanly without cross-request leakage.
/// </summary>
internal sealed class TcpServerWorker
{
    private readonly IPEndPoint _endPoint;
    private readonly ConcurrentDictionary<IPEndPoint, TcpServerWorker> _registry;
    private readonly ConcurrentDictionary<IPEndPoint, Task> _drainingRegistry;
    private readonly Task? _predecessorCompletion;
    private readonly DnsServerOptions _options;
    private readonly ILogger<TcpServerWorker> _logger;
    private readonly CancellationToken _poolShutdownToken;

    private readonly Channel<TcpQueryWorkItem> _channel = Channel.CreateUnbounded<TcpQueryWorkItem>(
        new UnboundedChannelOptions { SingleReader = true, SingleWriter = false });

    private readonly TaskCompletionSource _exitTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly object _lifecycleLock = new();
    private readonly ConcurrentDictionary<ushort, TcpQueryWorkItem> _inFlight = new();

    private bool _accepting = true;
    private bool _started;

    private long _idleTimeoutMs;
    private long _keepAliveIntervalMs;
    private long _lastRealRequestTicks = Environment.TickCount64;
    private long _lastKeepAliveTicks = Environment.TickCount64;
    private long _queriesCompleted;
    private int _consecutiveTimeouts;
    private volatile bool _serverRequestedClose;
    private string _timeoutSource = "RFC1035-Default";

    public Task Completion => _exitTcs.Task;
    public TimeSpan IdleTimeout => TimeSpan.FromMilliseconds(Interlocked.Read(ref _idleTimeoutMs));

    public TcpServerWorker(
        IPEndPoint endPoint,
        ConcurrentDictionary<IPEndPoint, TcpServerWorker> registry,
        ConcurrentDictionary<IPEndPoint, Task> drainingRegistry,
        Task? predecessorCompletion,
        DnsServerOptions options,
        ILogger<TcpServerWorker> logger,
        CancellationToken poolShutdownToken)
    {
        _endPoint = endPoint;
        _registry = registry;
        _drainingRegistry = drainingRegistry;
        _predecessorCompletion = predecessorCompletion;
        _options = options;
        _logger = logger;
        _poolShutdownToken = poolShutdownToken;
        _idleTimeoutMs = (long)options.UpstreamIdleTimeout.TotalMilliseconds;
        _keepAliveIntervalMs = (long)options.UpstreamKeepAliveInterval.TotalMilliseconds;
    }

    public void EnsureStarted()
    {
        lock (_lifecycleLock)
        {
            if (_started || !_accepting || _poolShutdownToken.IsCancellationRequested)
            {
                if (!_started)
                {
                    _drainingRegistry.TryRemove(new KeyValuePair<IPEndPoint, Task>(_endPoint, _exitTcs.Task));
                    _exitTcs.TrySetResult();
                }
                return;
            }

            _started = true;
            using (ExecutionContext.SuppressFlow())
            {
                _ = Task.Run(RunWorkerAsync);
            }
        }
    }

    public bool TryEnqueue(TcpQueryWorkItem item)
    {
        lock (_lifecycleLock)
        {
            if (!_accepting)
            {
                return false;
            }

            if (!_channel.Writer.TryWrite(item))
            {
                return false;
            }

            Interlocked.Exchange(ref _lastRealRequestTicks, Environment.TickCount64);
            return true;
        }
    }

    public void UpdateIdleTimeout(TimeSpan timeout)
    {
        Interlocked.Exchange(ref _idleTimeoutMs, (long)timeout.TotalMilliseconds);
        _timeoutSource = "RFC7828-Negotiated";
    }

    public void NotifyServerRequestedClose()
    {
        _serverRequestedClose = true;
        _timeoutSource = "RFC7828-Close(0)";
        BeginShutdown();
    }

    public void BeginShutdown()
    {
        lock (_lifecycleLock)
        {
            if (_accepting)
            {
                _accepting = false;
                _channel.Writer.TryComplete();
                _registry.TryRemove(new KeyValuePair<IPEndPoint, TcpServerWorker>(_endPoint, this));
            }
        }
    }

    public ConnectionSnapshot GetSnapshot()
    {
        long elapsed = Math.Max(0, Environment.TickCount64 - Interlocked.Read(ref _lastRealRequestTicks));
        bool accepting;
        lock (_lifecycleLock) { accepting = _accepting; }

        return new ConnectionSnapshot(
            new DnsServerKey(_endPoint.Address.ToString(), _endPoint.Port),
            _endPoint,
            accepting && !_serverRequestedClose,
            _serverRequestedClose,
            TimeSpan.FromMilliseconds(elapsed),
            IdleTimeout,
            _timeoutSource,
            Interlocked.Read(ref _queriesCompleted),
            _inFlight.Count);
    }

    private async Task RunWorkerAsync()
    {
        using IDisposable? workerScope = _logger.BeginScope(new DnsLogScope(("UpstreamWorker", _endPoint.ToString())));

        TcpClient? tcpClient = null;
        NetworkStream? stream = null;
        CancellationTokenSource? readerDeadCts = null;
        Task? readerTask = null;
        bool connectionUsedYet = false;
        DsoSupportState dsoState = DsoSupportState.Untested;

        try
        {
            if (_predecessorCompletion is not null)
            {
                _logger.LogDebug("Waiting for predecessor TCP worker on {EndPoint} to close its socket...", _endPoint);
                try { await _predecessorCompletion; } catch { }
            }

            while (!_poolShutdownToken.IsCancellationRequested)
            {
                while (_channel.Reader.TryRead(out TcpQueryWorkItem? item))
                {
                    using IDisposable? itemScope = item.RequestScope is not null
                        ? _logger.BeginScope(item.RequestScope)
                        : null;

                    if (item.IsCancelled || Environment.TickCount64 > item.DeadlineTicks)
                    {
                        _logger.LogDebug("Skipping already canceled/expired queued query item for {EndPoint}.", _endPoint);
                        continue;
                    }

                    Interlocked.Exchange(ref _lastRealRequestTicks, Environment.TickCount64);

                    if (tcpClient is null || stream is null || (readerDeadCts?.IsCancellationRequested ?? true))
                    {
                        await CleanupSocketAsync(tcpClient, readerDeadCts, readerTask);
                        tcpClient = null;
                        stream = null;
                        readerDeadCts = null;
                        readerTask = null;

                        try
                        {
                            (tcpClient, stream) = await OpenSocketAsync(_poolShutdownToken);
                            readerDeadCts = CancellationTokenSource.CreateLinkedTokenSource(_poolShutdownToken);
                            NetworkStream capturedStream = stream;
                            CancellationTokenSource capturedDeadCts = readerDeadCts;

                            // CRITICAL: Suppress active itemScope when starting readerTask so it never inherits Request #1's scope!
                            using (ExecutionContext.SuppressFlow())
                            {
                                readerTask = Task.Run(() => ReadResponseFramesLoopAsync(capturedStream, capturedDeadCts));
                            }

                            connectionUsedYet = false;
                            dsoState = DsoSupportState.Untested;
                            Volatile.Write(ref _consecutiveTimeouts, 0);
                            Interlocked.Exchange(ref _lastKeepAliveTicks, Environment.TickCount64);
                        }
                        catch (Exception ex)
                        {
                            _logger.LogWarning(ex, "Failed to open upstream TCP socket to {EndPoint}: {Message}", _endPoint, ex.Message);
                            item.Completion.TrySetException(ex);
                            continue;
                        }
                    }

                    item.WasReusedConnection = connectionUsedYet;
                    connectionUsedYet = true;

                    bool writeOk = await DispatchQueryItemAsync(stream, item, _poolShutdownToken);
                    if (!writeOk)
                    {
                        await CleanupSocketAsync(tcpClient, readerDeadCts, readerTask);
                        tcpClient = null;
                        stream = null;
                        readerDeadCts = null;
                        readerTask = null;
                    }
                    else
                    {
                        Interlocked.Exchange(ref _lastKeepAliveTicks, Environment.TickCount64);
                    }
                }

                SweepExpiredInFlightItems();

                if (tcpClient is not null &&
                    _inFlight.IsEmpty &&
                    Volatile.Read(ref _consecutiveTimeouts) >= 2)
                {
                    _logger.LogWarning("Resetting suspect upstream TCP connection to {EndPoint} after {Timeouts} consecutive query timeouts.",
                        _endPoint, Volatile.Read(ref _consecutiveTimeouts));
                    await CleanupSocketAsync(tcpClient, readerDeadCts, readerTask);
                    tcpClient = null;
                    stream = null;
                    readerDeadCts = null;
                    readerTask = null;
                    Volatile.Write(ref _consecutiveTimeouts, 0);
                }

                if (_serverRequestedClose && _inFlight.IsEmpty)
                {
                    BeginShutdown();
                    break;
                }

                if (readerDeadCts is { IsCancellationRequested: true })
                {
                    await CleanupSocketAsync(tcpClient, readerDeadCts, readerTask);
                    tcpClient = null;
                    stream = null;
                    readerDeadCts = null;
                    readerTask = null;
                }

                // If there is no active TCP socket (connect failed or peer closed/reset the connection)
                // and no pending work, exit immediately instead of keeping a socketless ghost worker.
                if (tcpClient is null && _inFlight.IsEmpty)
                {
                    lock (_lifecycleLock)
                    {
                        if (_channel.Reader.TryPeek(out _))
                        {
                            continue;
                        }

                        _accepting = false;
                        _channel.Writer.TryComplete();
                        _registry.TryRemove(new KeyValuePair<IPEndPoint, TcpServerWorker>(_endPoint, this));
                    }

                    _logger.LogDebug("Exiting upstream TCP worker for {EndPoint} (no open socket and no pending work).", _endPoint);
                    break;
                }

                long now = Environment.TickCount64;
                long idleTimeoutMs = Interlocked.Read(ref _idleTimeoutMs);
                long timeSinceRequestMs = now - Interlocked.Read(ref _lastRealRequestTicks);
                long remainingIdleMs = Math.Max(0, idleTimeoutMs - timeSinceRequestMs);

                if (remainingIdleMs == 0 && _inFlight.IsEmpty)
                {
                    lock (_lifecycleLock)
                    {
                        if (_channel.Reader.TryPeek(out _))
                        {
                            Interlocked.Exchange(ref _lastRealRequestTicks, Environment.TickCount64);
                            continue;
                        }

                        _accepting = false;
                        _channel.Writer.TryComplete();
                        _registry.TryRemove(new KeyValuePair<IPEndPoint, TcpServerWorker>(_endPoint, this));
                    }

                    _logger.LogDebug("Shutting down idle upstream TCP worker for {EndPoint} after {IdleMs}ms inactivity.", _endPoint, idleTimeoutMs);
                    break;
                }

                bool shouldProbeKeepAlive = tcpClient is not null &&
                                            _options.EnableDsoKeepAliveProbe &&
                                            dsoState != DsoSupportState.Unsupported;

                long keepAliveIntervalMs = Interlocked.Read(ref _keepAliveIntervalMs);
                long keepAliveWaitMs = shouldProbeKeepAlive
                    ? Math.Max(0, keepAliveIntervalMs - (now - Interlocked.Read(ref _lastKeepAliveTicks)))
                    : long.MaxValue;

                long nextExpiryMs = long.MaxValue;
                foreach (TcpQueryWorkItem inflightItem in _inFlight.Values)
                {
                    long rem = Math.Max(50, inflightItem.DeadlineTicks - now);
                    if (rem < nextExpiryMs) nextExpiryMs = rem;
                }

                long waitMs = Math.Min(Math.Min(Math.Max(50, remainingIdleMs), Math.Max(50, keepAliveWaitMs)), nextExpiryMs);

                using var waitCts = readerDeadCts is not null
                    ? CancellationTokenSource.CreateLinkedTokenSource(_poolShutdownToken, readerDeadCts.Token)
                    : CancellationTokenSource.CreateLinkedTokenSource(_poolShutdownToken);
                waitCts.CancelAfter(TimeSpan.FromMilliseconds(Math.Min(waitMs, int.MaxValue)));

                try
                {
                    bool hasMore = await _channel.Reader.WaitToReadAsync(waitCts.Token);
                    if (!hasMore && _inFlight.IsEmpty)
                    {
                        break;
                    }
                }
                catch (OperationCanceledException)
                {
                    if (_poolShutdownToken.IsCancellationRequested)
                    {
                        break;
                    }

                    if (tcpClient is not null &&
                        stream is not null &&
                        readerDeadCts is { IsCancellationRequested: false } &&
                        _options.EnableDsoKeepAliveProbe &&
                        dsoState != DsoSupportState.Unsupported &&
                        Environment.TickCount64 - Interlocked.Read(ref _lastKeepAliveTicks) >= Interlocked.Read(ref _keepAliveIntervalMs))
                    {
                        dsoState = await SendKeepAliveProbeAsync(stream, dsoState, _poolShutdownToken);
                        Interlocked.Exchange(ref _lastKeepAliveTicks, Environment.TickCount64);
                    }
                }
            }
        }
        finally
        {
            BeginShutdown();

            while (_channel.Reader.TryRead(out TcpQueryWorkItem? leftover))
            {
                using IDisposable? leftoverScope = leftover.RequestScope is not null
                    ? _logger.BeginScope(leftover.RequestScope)
                    : null;

                if (!leftover.IsCancelled)
                {
                    leftover.Completion.TrySetException(
                        new ConnectionBrokenException("TCP worker shut down before dispatching request."));
                }
            }

            FailAllInFlight(new ConnectionBrokenException("TCP worker terminated."));
            await CleanupSocketAsync(tcpClient, readerDeadCts, readerTask);

            _drainingRegistry.TryRemove(new KeyValuePair<IPEndPoint, Task>(_endPoint, _exitTcs.Task));
            _exitTcs.TrySetResult();
        }
    }

    private void SweepExpiredInFlightItems()
    {
        long now = Environment.TickCount64;
        foreach (KeyValuePair<ushort, TcpQueryWorkItem> kvp in _inFlight.ToArray())
        {
            TcpQueryWorkItem item = kvp.Value;
            if (!item.IsCancelled && now <= item.DeadlineTicks)
            {
                continue;
            }

            if (_inFlight.TryRemove(kvp.Key, out _))
            {
                using IDisposable? itemScope = item.RequestScope is not null
                    ? _logger.BeginScope(item.RequestScope)
                    : null;

                if (!item.IsCancelled && !item.IsInternalProbe)
                {
                    Interlocked.Increment(ref _consecutiveTimeouts);
                    item.Completion.TrySetException(new TimeoutException(
                        $"In-flight DNS-over-TCP query TxId=0x{kvp.Key:X4} to {_endPoint} expired."));
                    _logger.LogDebug("Swept expired in-flight query TxId=0x{TxId:X4} from {EndPoint}.", kvp.Key, _endPoint);
                }
            }
        }
    }

    private async Task<(TcpClient Client, NetworkStream Stream)> OpenSocketAsync(CancellationToken shutdownToken)
    {
        _logger.LogDebug("Opening upstream TCP connection to {EndPoint} (ConnectTimeout={TimeoutMs}ms)...",
            _endPoint, _options.UpstreamConnectTimeout.TotalMilliseconds);

        var tcpClient = new TcpClient(_endPoint.AddressFamily) { NoDelay = true };
        try
        {
            tcpClient.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
            try
            {
                tcpClient.Client.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, 15);
                tcpClient.Client.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, 5);
                tcpClient.Client.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveRetryCount, 3);
            }
            catch (Exception ex) when (ex is SocketException or PlatformNotSupportedException)
            {
                _logger.LogDebug(ex, "TCP keepalive socket option parameters unsupported on this OS.");
            }

            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
            connectCts.CancelAfter(_options.UpstreamConnectTimeout);

            await tcpClient.ConnectAsync(_endPoint.Address, _endPoint.Port, connectCts.Token);
            _logger.LogDebug("Connected upstream TCP socket {LocalEndPoint} -> {RemoteEndPoint}.",
                tcpClient.Client.LocalEndPoint, _endPoint);

            return (tcpClient, tcpClient.GetStream());
        }
        catch (OperationCanceledException) when (!shutdownToken.IsCancellationRequested)
        {
            tcpClient.Dispose();
            throw new TimeoutException($"Timed out connecting over TCP to {_endPoint}.");
        }
        catch
        {
            tcpClient.Dispose();
            throw;
        }
    }

    private async Task<bool> DispatchQueryItemAsync(
        NetworkStream stream,
        TcpQueryWorkItem item,
        CancellationToken shutdownToken)
    {
        ushort txId = AllocateTxId(item);
        item.AssignedTxId = txId;

        byte[] payload;
        try
        {
            payload = item.BuildPayload(txId);
        }
        catch (Exception ex)
        {
            _inFlight.TryRemove(txId, out _);
            item.Completion.TrySetException(ex);
            return true;
        }

        if (payload.Length > ushort.MaxValue)
        {
            _inFlight.TryRemove(txId, out _);
            item.Completion.TrySetException(new ArgumentException("DNS query exceeds 65535-byte TCP limit."));
            return true;
        }

        byte[] framed = new byte[2 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)payload.Length);
        payload.CopyTo(framed.AsSpan(2));

#if DEBUG
        if (_logger.IsEnabled(LogLevel.Trace))
        {
            _logger.LogTrace("Writing upstream TCP DNS frame (UpstreamTxId=0x{TxId:X4}, Reused={Reused}, Length={Length}): {Hex}",
                txId, item.WasReusedConnection, payload.Length, Convert.ToHexString(payload));
        }
#endif

        using var writeCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
        writeCts.CancelAfter(item.Timeout);

        try
        {
            await stream.WriteAsync(framed, writeCts.Token);
            await stream.FlushAsync(writeCts.Token);
            return true;
        }
        catch (Exception ex)
        {
            _inFlight.TryRemove(txId, out _);
            _logger.LogWarning(ex, "Failed writing upstream TCP DNS frame (TxId=0x{TxId:X4}) to {EndPoint}: {Message}",
                txId, _endPoint, ex.Message);
            item.Completion.TrySetException(new ConnectionBrokenException($"TCP write to {_endPoint} failed.", ex));
            return false;
        }
    }

    private async Task<DsoSupportState> SendKeepAliveProbeAsync(
        NetworkStream stream,
        DsoSupportState dsoState,
        CancellationToken shutdownToken)
    {
        if (dsoState == DsoSupportState.Unsupported)
        {
            return DsoSupportState.Unsupported;
        }

        ushort probeId = AllocateKeepAliveTxId();
        if (probeId == 0)
        {
            return dsoState;
        }

        var probeItem = new TcpQueryWorkItem(
            _ => Array.Empty<byte>(),
            TimeSpan.FromSeconds(2),
            Environment.TickCount64 + 2000,
            requestScope: null,
            new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously))
        {
            AssignedTxId = probeId,
            IsInternalProbe = true
        };

        if (!_inFlight.TryAdd(probeId, probeItem))
        {
            return dsoState;
        }

        try
        {
            byte[] dsoFrame = new byte[2 + 12 + 12];
            Span<byte> s = dsoFrame.AsSpan();
            BinaryPrimitives.WriteUInt16BigEndian(s[0..2], 24);
            BinaryPrimitives.WriteUInt16BigEndian(s[2..4], probeId);
            BinaryPrimitives.WriteUInt16BigEndian(s[4..6], 0x3000); // Opcode=6 (DSO)
            BinaryPrimitives.WriteUInt16BigEndian(s[14..16], 0x0001); // TLV: KeepAlive
            BinaryPrimitives.WriteUInt16BigEndian(s[16..18], 8);
            BinaryPrimitives.WriteUInt32BigEndian(s[18..22], (uint)Interlocked.Read(ref _idleTimeoutMs));
            BinaryPrimitives.WriteUInt32BigEndian(s[22..26], (uint)Interlocked.Read(ref _keepAliveIntervalMs));

            _logger.LogDebug("Sending RFC 8490 DSO KeepAlive probe (TxId=0x{TxId:X4}) to idle upstream {EndPoint}.", probeId, _endPoint);

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
            cts.CancelAfter(TimeSpan.FromSeconds(2));
            await stream.WriteAsync(dsoFrame, cts.Token);
            await stream.FlushAsync(cts.Token);

            byte[] reply = await probeItem.Completion.Task.WaitAsync(cts.Token);
            if (reply.Length >= 12)
            {
                ushort replyFlags = BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(2, 2));
                byte opcode = (byte)((replyFlags >> 11) & 0x0F);
                byte rcode = (byte)(replyFlags & 0x0F);

                if (opcode == 6 && rcode == 0)
                {
                    if (reply.Length >= 24 &&
                        BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(12, 2)) == 0x0001 &&
                        BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(14, 2)) == 8)
                    {
                        uint serverInactivityMs = BinaryPrimitives.ReadUInt32BigEndian(reply.AsSpan(16, 4));
                        uint serverKeepaliveIntervalMs = BinaryPrimitives.ReadUInt32BigEndian(reply.AsSpan(20, 4));

                        if (serverInactivityMs > 0 && serverInactivityMs != uint.MaxValue)
                        {
                            long clamped = Math.Clamp(serverInactivityMs, 5000, 600_000);
                            Interlocked.Exchange(ref _idleTimeoutMs, clamped);
                            _timeoutSource = "RFC8490-DSO";
                        }

                        if (serverKeepaliveIntervalMs > 0 && serverKeepaliveIntervalMs != uint.MaxValue)
                        {
                            long clampedKa = Math.Clamp(serverKeepaliveIntervalMs, 5000, 120_000);
                            Interlocked.Exchange(ref _keepAliveIntervalMs, clampedKa);
                        }
                    }

                    _logger.LogDebug("Upstream {EndPoint} confirmed RFC 8490 DSO KeepAlive support (InactivityMs={InactivityMs}, IntervalMs={IntervalMs}).",
                        _endPoint, Interlocked.Read(ref _idleTimeoutMs), Interlocked.Read(ref _keepAliveIntervalMs));
                    return DsoSupportState.Supported;
                }
            }

            _logger.LogDebug("Upstream {EndPoint} does not support RFC 8490 DSO KeepAlive; disabling further DSO probes on this socket.", _endPoint);
            return DsoSupportState.Unsupported;
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "DSO KeepAlive probe to {EndPoint} unsupported/failed; marking DSO unsupported for this socket.", _endPoint);
            return DsoSupportState.Unsupported;
        }
        finally
        {
            _inFlight.TryRemove(probeId, out _);
        }
    }

    private async Task ReadResponseFramesLoopAsync(NetworkStream stream, CancellationTokenSource deadCts)
    {
        using IDisposable? workerScope = _logger.BeginScope(new DnsLogScope(("UpstreamWorker", _endPoint.ToString())));

        byte[] lenBuf = new byte[2];
        Exception? failure = null;

        try
        {
            while (!deadCts.IsCancellationRequested)
            {
                bool gotHeader = await TcpStreamFraming.ReadExactOrCleanEofAsync(stream, lenBuf, deadCts.Token);
                if (!gotHeader)
                {
                    _logger.LogDebug("Upstream {EndPoint} closed TCP connection cleanly (EOF).", _endPoint);
                    failure = new ConnectionBrokenException($"Upstream {_endPoint} closed TCP connection (EOF).");
                    break;
                }

                ushort msgLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
                if (msgLen < 12)
                {
                    _logger.LogWarning("Upstream {EndPoint} sent invalid DNS TCP frame length {MsgLen} (< 12 bytes).", _endPoint, msgLen);
                    failure = new InvalidDataException($"Invalid DNS TCP response length {msgLen} from {_endPoint}.");
                    break;
                }

                byte[] payload = new byte[msgLen];
                await TcpStreamFraming.ReadExactAsync(stream, payload, deadCts.Token);

                Volatile.Write(ref _consecutiveTimeouts, 0);

                ushort respId = BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(0, 2));
                ushort flags = BinaryPrimitives.ReadUInt16BigEndian(payload.AsSpan(2, 2));
                bool isResponse = (flags & 0x8000) != 0;

                if (!isResponse)
                {
                    byte opcode = (byte)((flags >> 11) & 0x0F);
                    _logger.LogDebug("Ignored server-initiated upstream request frame (Opcode={Opcode}, TxId=0x{TxId:X4}) from {EndPoint}.",
                        opcode, respId, _endPoint);
                    continue;
                }

                if (_inFlight.TryRemove(respId, out TcpQueryWorkItem? item))
                {
                    using IDisposable? itemScope = item.IsInternalProbe
                        ? _logger.BeginScope(new DnsLogScope(("ProbeType", "RFC8490-DSO-KeepAlive")))
                        : (item.RequestScope is not null ? _logger.BeginScope(item.RequestScope) : null);

                    if (!item.IsInternalProbe)
                    {
                        Interlocked.Increment(ref _queriesCompleted);
                    }

#if DEBUG
                    if (_logger.IsEnabled(LogLevel.Trace))
                    {
                        _logger.LogTrace("Received upstream TCP response frame from {EndPoint} (UpstreamTxId=0x{TxId:X4}, Length={Length}): {Hex}",
                            _endPoint, respId, payload.Length, Convert.ToHexString(payload));
                    }
#endif
                    item.Completion.TrySetResult(payload);
                }
                else
                {
                    _logger.LogDebug("Dropped unsolicited/timed-out upstream TCP response (TxId=0x{TxId:X4}, Length={Length}) from {EndPoint}.",
                        respId, payload.Length, _endPoint);
                }
            }
        }
        catch (OperationCanceledException)
        {
            failure = new ConnectionBrokenException("TCP reader canceled.");
        }
        catch (Exception ex)
        {
            if (_inFlight.IsEmpty)
            {
                _logger.LogDebug("Idle upstream TCP connection to {EndPoint} reset/closed by peer: {Message}", _endPoint, ex.Message);
            }
            else
            {
                _logger.LogWarning(ex, "Upstream TCP reader loop for {EndPoint} failed while {Count} queries were in flight: {Message}",
                    _endPoint, _inFlight.Count, ex.Message);
            }

            failure = ex is InvalidDataException
                ? ex
                : new ConnectionBrokenException($"TCP read from {_endPoint} failed.", ex);
        }
        finally
        {
            try { deadCts.Cancel(); } catch { }
            FailAllInFlight(failure ?? new ConnectionBrokenException($"TCP reader for {_endPoint} exited."));
        }
    }

    private ushort AllocateTxId(TcpQueryWorkItem item)
    {
        for (int attempt = 0; attempt < 256; attempt++)
        {
            ushort id = (ushort)RandomNumberGenerator.GetInt32(1, ushort.MaxValue + 1);
            if (_inFlight.TryAdd(id, item))
            {
                return id;
            }
        }

        throw new InvalidOperationException($"Too many concurrent in-flight queries on worker {_endPoint}.");
    }

    private ushort AllocateKeepAliveTxId()
    {
        for (int attempt = 0; attempt < 64; attempt++)
        {
            ushort id = (ushort)RandomNumberGenerator.GetInt32(1, ushort.MaxValue + 1);
            if (!_inFlight.ContainsKey(id)) return id;
        }
        return 0;
    }

    private void FailAllInFlight(Exception ex)
    {
        foreach (ushort id in _inFlight.Keys.ToArray())
        {
            if (_inFlight.TryRemove(id, out TcpQueryWorkItem? item) && !item.IsCancelled)
            {
                using IDisposable? itemScope = item.RequestScope is not null
                    ? _logger.BeginScope(item.RequestScope)
                    : null;

                item.Completion.TrySetException(ex);
            }
        }
    }

    private static async Task CleanupSocketAsync(
        TcpClient? client,
        CancellationTokenSource? readerCts,
        Task? readerTask)
    {
        try { readerCts?.Cancel(); } catch { }
        try { client?.Dispose(); } catch { }
        if (readerTask is not null)
        {
            try { await readerTask; } catch { }
        }
        try { readerCts?.Dispose(); } catch { }
    }

    private enum DsoSupportState { Untested, Supported, Unsupported }
}

internal static class TcpStreamFraming
{
    public static async Task<bool> ReadExactOrCleanEofAsync(
        Stream stream,
        Memory<byte> buffer,
        CancellationToken cancellationToken)
    {
        int totalRead = 0;
        while (totalRead < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer[totalRead..], cancellationToken);
            if (read == 0)
            {
                if (totalRead == 0) return false;
                throw new IOException("Unexpected EOF inside TCP length frame.");
            }
            totalRead += read;
        }
        return true;
    }

    public static async Task ReadExactAsync(
        Stream stream,
        Memory<byte> buffer,
        CancellationToken cancellationToken)
    {
        int totalRead = 0;
        while (totalRead < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer[totalRead..], cancellationToken);
            if (read == 0)
            {
                throw new IOException($"Unexpected EOF reading TCP payload ({totalRead}/{buffer.Length} bytes).");
            }
            totalRead += read;
        }
    }
}

internal sealed class ConnectionBrokenException : IOException
{
    public ConnectionBrokenException(string message) : base(message) { }
    public ConnectionBrokenException(string message, Exception innerException) : base(message, innerException) { }
}

internal sealed record ConnectionSnapshot(
    DnsServerKey ServerKey,
    IPEndPoint RemoteEndPoint,
    bool IsUsable,
    bool ServerRequestedClose,
    TimeSpan IdleElapsed,
    TimeSpan IdleTimeout,
    string TimeoutSource,
    long QueriesCompleted,
    int InFlightCount);

#endregion

#region DNS Wire Protocol (RFC 1035 / 2181 / 3597 / 4034 / 4035 / 5452 / 6891 / 7828 / 9460 / 9619)

internal static class DnsWireProtocol
{
    private const int MaxRRsPerMessage = 2048;
    private const string Base32HexAlphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUV";

    public static IncomingDnsQuery ParseIncomingQuery(ReadOnlySpan<byte> packet, ILogger? logger = null)
    {
        if (packet.Length < 12)
        {
            throw new InvalidDataException("Incoming DNS query shorter than 12 bytes.");
        }

        ushort id = BinaryPrimitives.ReadUInt16BigEndian(packet[0..2]);
        ushort rawFlags = BinaryPrimitives.ReadUInt16BigEndian(packet[2..4]);
        bool isResponse = (rawFlags & 0x8000) != 0;
        if (isResponse)
        {
            throw new InvalidDataException("Incoming packet on server socket has QR=1.");
        }

        if ((rawFlags & 0x0200) != 0)
        {
            throw new InvalidDataException("Incoming DNS query has invalid TC=1 truncation flag set.");
        }

        byte opcode = (byte)((rawFlags >> 11) & 0x0F);
        bool rd = (rawFlags & 0x0100) != 0;
        bool cd = (rawFlags & 0x0010) != 0;

        ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(packet[4..6]);
        ushort anCount = BinaryPrimitives.ReadUInt16BigEndian(packet[6..8]);
        ushort nsCount = BinaryPrimitives.ReadUInt16BigEndian(packet[8..10]);
        ushort arCount = BinaryPrimitives.ReadUInt16BigEndian(packet[10..12]);

        if (qdCount + anCount + nsCount + arCount > MaxRRsPerMessage)
        {
            throw new InvalidDataException($"Incoming DNS query exceeds max RR count ({MaxRRsPerMessage}).");
        }

        if (opcode == 0)
        {
            if (qdCount != 1)
            {
                throw new InvalidDataException($"Standard query must have QDCOUNT=1 (got {qdCount}).");
            }
            if (anCount != 0 || nsCount != 0)
            {
                throw new InvalidDataException($"Standard query must have ANCOUNT=0 and NSCOUNT=0 (got AN={anCount}, NS={nsCount}).");
            }
        }

        int offset = 12;
        DnsQuestion? question = null;
        for (int i = 0; i < qdCount; i++)
        {
            string qname = ReadDnsName(packet, ref offset, strictNoForwardPointers: true);
            if (offset + 4 > packet.Length)
            {
                throw new InvalidDataException("Truncated question section.");
            }
            ushort qtype = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
            ushort qclass = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
            offset += 4;
            question ??= new DnsQuestion(qname, qtype, qclass);
        }

        EdnsInfo? clientEdns = null;
        SkipRawResourceRecords(packet, ref offset, anCount, rejectOpt: opcode == 0, strictNoForwardPointers: true);
        SkipRawResourceRecords(packet, ref offset, nsCount, rejectOpt: opcode == 0, strictNoForwardPointers: true);

        for (int i = 0; i < arCount; i++)
        {
            string owner = ReadDnsName(packet, ref offset, strictNoForwardPointers: true);
            if (offset + 10 > packet.Length) throw new InvalidDataException("Truncated additional RR.");
            ushort rrType = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
            ushort rrClass = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
            uint ttl = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(offset + 4, 4));
            ushort rdLen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 8, 2));
            offset += 10;

            if (offset + rdLen > packet.Length) throw new InvalidDataException("Truncated additional RDATA.");
            if (rrType == 41)
            {
                if (clientEdns is not null)
                {
                    throw new InvalidDataException("Multiple OPT RRs in incoming DNS query violate RFC 6891 §6.1.1.");
                }
                if (owner != ".")
                {
                    throw new InvalidDataException($"OPT RR owner must be '.' (got '{owner}') per RFC 6891 §6.1.2.");
                }
                clientEdns = ParseOptRecord(packet.Slice(offset, rdLen), rrClass, ttl, strictClientChecks: true, logger);
            }
            offset += rdLen;
        }

        if (opcode == 0 && offset != packet.Length)
        {
            throw new InvalidDataException($"Incoming DNS query contains {packet.Length - offset} trailing unparsed bytes.");
        }

#if DEBUG
        if (logger?.IsEnabled(LogLevel.Trace) == true)
        {
            logger.LogTrace(
                "Parsed Incoming Query: TxId=0x{TxId:X4}, Opcode={Opcode}, QD={Qd}, AN={An}, NS={Ns}, AR={Ar}, QName={QName}, QType={QType}, Edns={Edns}",
                id, opcode, qdCount, anCount, nsCount, arCount, question?.Name,
                question is not null ? DnsTypes.FormatRecordType(question.QType) : "none",
                clientEdns is not null ? $"v{clientEdns.Version}/UDP={clientEdns.UdpPayloadSize}/DO={clientEdns.DnssecOk}" : "none");
        }
#endif

        return new IncomingDnsQuery(id, opcode, rd, cd, question, clientEdns);
    }

    private static void SkipRawResourceRecords(
        ReadOnlySpan<byte> packet,
        ref int offset,
        ushort count,
        bool rejectOpt,
        bool strictNoForwardPointers)
    {
        for (int i = 0; i < count; i++)
        {
            _ = ReadDnsName(packet, ref offset, strictNoForwardPointers);
            if (offset + 10 > packet.Length) throw new InvalidDataException("Truncated RR header in incoming query.");
            ushort rrType = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
            if (rejectOpt && rrType == 41) throw new InvalidDataException("OPT RR misplaced outside Additional section.");
            ushort rdLen = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 8, 2));
            offset += 10;
            if (offset + rdLen > packet.Length) throw new InvalidDataException("Truncated RR RDATA in incoming query.");
            offset += rdLen;
        }
    }

    public static byte[] BuildSimpleErrorResponse(ReadOnlySpan<byte> rawRequest, byte rcode)
    {
        byte[] resp = new byte[12];
        if (rawRequest.Length >= 2)
        {
            resp[0] = rawRequest[0];
            resp[1] = rawRequest[1];
        }

        ushort reqFlags = rawRequest.Length >= 4 ? BinaryPrimitives.ReadUInt16BigEndian(rawRequest[2..4]) : (ushort)0;
        ushort respFlags = (ushort)(0x8080 | (reqFlags & 0x7910) | (rcode & 0x0F));
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(2, 2), respFlags);
        return resp;
    }

    public static WireResponsePacket BuildWireResponse(
        IncomingDnsQuery request,
        DnsMessage resolved,
        int maxBytes,
        int advertisedUdpPayloadSize,
        bool isTcp,
        int tcpKeepaliveSeconds,
        bool minimalResponses,
        ILogger? logger = null)
    {
        var writer = new DnsPacketWriter();
        writer.WriteZeros(12);

        ushort qdCount = 0;
        ushort qType = 0;
        if (request.Question is { } q)
        {
            writer.WriteDomainNameCompressed(q.Name);
            writer.WriteUInt16(q.QType);
            writer.WriteUInt16(q.QClass);
            qdCount = 1;
            qType = q.QType;
        }

        bool isBadVers = resolved.EffectiveResponseCode == 16;
        bool clientDnssecOk = request.Edns?.DnssecOk ?? false;
        bool includeClientOpt = request.Edns is not null;
        bool includeTcpKeepalive = includeClientOpt &&
                                   !isBadVers &&
                                   isTcp &&
                                   request.Edns!.KeepaliveRequested;

        int reservedOptBytes = includeClientOpt ? (includeTcpKeepalive ? 17 : 11) : 0;
        int rrBudget = Math.Max(writer.Length, maxBytes - reservedOptBytes);

        ushort anCount = 0;
        ushort nsCount = 0;
        ushort arCount = 0;
        bool truncated = false;

        if (!isBadVers)
        {
            foreach (DnsResourceRecord rr in resolved.Answers)
            {
                if (!ShouldIncludeRecordForClient(rr, qType, clientDnssecOk)) continue;
                if (!writer.TryWriteResourceRecord(rr, rrBudget))
                {
                    truncated = true;
                    break;
                }
                anCount++;
            }

            // On recursive (RD=1) positive answers when MinimalResponses is enabled, omit optional NS Authority records
            // to minimize wire size and prevent needless UDP TC=1 truncation (always keep Authority on NODATA/NXDOMAIN/RD=0).
            bool omitOptionalPositiveAuthority = minimalResponses &&
                                                 request.RecursionDesired &&
                                                 resolved.EffectiveResponseCode == 0 &&
                                                 anCount > 0;

            if (!truncated && !omitOptionalPositiveAuthority)
            {
                foreach (DnsResourceRecord rr in resolved.Authorities)
                {
                    if (!ShouldIncludeRecordForClient(rr, qType, clientDnssecOk)) continue;
                    if (!writer.TryWriteResourceRecord(rr, rrBudget))
                    {
                        truncated = true;
                        break;
                    }
                    nsCount++;
                }
            }

            if (!truncated)
            {
                var additionalSets = resolved.Additionals
                    .Where(r => r.Type != 41 && ShouldIncludeRecordForClient(r, qType, clientDnssecOk))
                    .GroupBy(r => (Name: DnsNameUtil.NormalizeFqdn(r.Name), r.Type, r.RawClass));

                foreach (var rrSet in additionalSets)
                {
                    DnsPacketWriter.WriterCheckpoint checkpoint = writer.CreateCheckpoint();
                    ushort addedInSet = 0;
                    bool setFit = true;

                    foreach (DnsResourceRecord rr in rrSet)
                    {
                        if (!writer.TryWriteResourceRecord(rr, rrBudget))
                        {
                            setFit = false;
                            break;
                        }
                        addedInSet++;
                    }

                    if (!setFit)
                    {
                        writer.RollbackTo(checkpoint);
                        logger?.LogDebug("Omitted Additional RRSet ({Name}, {Type}) from response due to {MaxBytes}-byte limit per RFC 2181 §9.",
                            rrSet.Key.Name, DnsTypes.FormatRecordType(rrSet.Key.Type), maxBytes);
                    }
                    else
                    {
                        arCount += addedInSet;
                    }
                }
            }
        }

        if (includeClientOpt && writer.Length + reservedOptBytes <= maxBytes)
        {
            byte extRcode = (byte)((resolved.EffectiveResponseCode >> 4) & 0xFF);
            bool echoDo = clientDnssecOk && !isBadVers;
            uint optTtl = ((uint)extRcode << 24) | (echoDo ? 0x00008000u : 0u);
            writer.WriteByte(0x00); // Root
            writer.WriteUInt16(41); // OPT
            writer.WriteUInt16((ushort)Math.Clamp(advertisedUdpPayloadSize, 512, 4096));
            writer.WriteUInt32(optTtl);

            if (includeTcpKeepalive)
            {
                writer.WriteUInt16(6);
                writer.WriteUInt16(11);
                writer.WriteUInt16(2);
                writer.WriteUInt16((ushort)Math.Min(ushort.MaxValue, tcpKeepaliveSeconds * 10));
            }
            else
            {
                writer.WriteUInt16(0);
            }

            arCount++;
        }

        byte lowRcode = (byte)(resolved.EffectiveResponseCode & 0x0F);
        ushort flags = (ushort)(
            0x8000 |                                // QR=1
            ((request.Opcode & 0x0F) << 11) |       // Opcode
            (truncated ? 0x0200 : 0) |              // TC
            (request.RecursionDesired ? 0x0100 : 0) | // RD
            0x0080 |                                // RA=1
            (request.CheckingDisabled ? 0x0010 : 0) | // CD
            lowRcode);                              // RCODE

        byte[] bytes = writer.ToPacketWithHeader(request.Id, flags, qdCount, anCount, nsCount, arCount);
        return new WireResponsePacket(bytes, truncated, anCount, nsCount, arCount);
    }

    private static bool ShouldIncludeRecordForClient(DnsResourceRecord rr, ushort clientQType, bool clientDnssecOk)
    {
        if (clientDnssecOk || clientQType == 255) return true;
        if (rr.Type is 46 or 47 or 50 && rr.Type != clientQType) return false;
        return true;
    }

    public static byte[] BuildTcpDnsQuery(
        ushort transactionId,
        DnsQuerySpec spec,
        bool recursionDesired,
        bool includeEdns,
        bool dnssecOk)
    {
        byte[] qname = EncodeDomainName(spec.DomainName);
        int optLength = includeEdns ? 15 : 0;
        byte[] packet = new byte[12 + qname.Length + 4 + optLength];
        Span<byte> span = packet.AsSpan();

        ushort flags = recursionDesired ? (ushort)0x0100 : (ushort)0x0000;
        BinaryPrimitives.WriteUInt16BigEndian(span[0..2], transactionId);
        BinaryPrimitives.WriteUInt16BigEndian(span[2..4], flags);
        BinaryPrimitives.WriteUInt16BigEndian(span[4..6], 1);
        BinaryPrimitives.WriteUInt16BigEndian(span[6..8], 0);
        BinaryPrimitives.WriteUInt16BigEndian(span[8..10], 0);
        BinaryPrimitives.WriteUInt16BigEndian(span[10..12], includeEdns ? (ushort)1 : (ushort)0);

        qname.CopyTo(span[12..]);
        int offset = 12 + qname.Length;
        BinaryPrimitives.WriteUInt16BigEndian(span.Slice(offset, 2), spec.QType);
        BinaryPrimitives.WriteUInt16BigEndian(span.Slice(offset + 2, 2), spec.QClass);
        offset += 4;

        if (includeEdns)
        {
            span[offset++] = 0x00;
            BinaryPrimitives.WriteUInt16BigEndian(span.Slice(offset, 2), 41);
            BinaryPrimitives.WriteUInt16BigEndian(span.Slice(offset + 2, 2), 4096);
            BinaryPrimitives.WriteUInt32BigEndian(span.Slice(offset + 4, 4), dnssecOk ? 0x00008000u : 0u);
            BinaryPrimitives.WriteUInt16BigEndian(span.Slice(offset + 8, 2), 4);
            offset += 10;

            BinaryPrimitives.WriteUInt16BigEndian(span.Slice(offset, 2), 11); // RFC 7828
            BinaryPrimitives.WriteUInt16BigEndian(span.Slice(offset + 2, 2), 0);
        }

        return packet;
    }

    public static byte[] EncodeDomainName(string domainName)
    {
        byte[][] labels = DnsNameUtil.ParseWireLabels(domainName);
        if (labels.Length == 0) return new byte[] { 0x00 };

        int totalLen = 1 + labels.Sum(l => 1 + l.Length);
        byte[] result = new byte[totalLen];
        int pos = 0;
        foreach (byte[] label in labels)
        {
            result[pos++] = (byte)label.Length;
            label.CopyTo(result, pos);
            pos += label.Length;
        }
        result[pos] = 0x00;
        return result;
    }

    public static DnsMessage ParseDnsResponse(
        ReadOnlySpan<byte> packet,
        ushort expectedTransactionId,
        DnsQuerySpec expectedSpec,
        ILogger? logger = null)
    {
        if (packet.Length < 12) throw new InvalidDataException($"DNS response too short ({packet.Length} bytes).");

        ushort id = BinaryPrimitives.ReadUInt16BigEndian(packet[0..2]);
        if (id != expectedTransactionId)
        {
            throw new InvalidDataException($"Transaction ID mismatch (expected 0x{expectedTransactionId:X4}, got 0x{id:X4}).");
        }

        ushort rawFlags = BinaryPrimitives.ReadUInt16BigEndian(packet[2..4]);
        bool isResponse = (rawFlags & 0x8000) != 0;
        if (!isResponse) throw new InvalidDataException("Received packet has QR=0 instead of QR=1.");

        var header = new DnsHeader(
            Id: id,
            RawFlags: rawFlags,
            IsResponse: true,
            Opcode: (byte)((rawFlags >> 11) & 0x0F),
            AuthoritativeAnswer: (rawFlags & 0x0400) != 0,
            Truncated: (rawFlags & 0x0200) != 0,
            RecursionDesired: (rawFlags & 0x0100) != 0,
            RecursionAvailable: (rawFlags & 0x0080) != 0,
            AuthenticData: (rawFlags & 0x0020) != 0,
            CheckingDisabled: (rawFlags & 0x0010) != 0,
            HeaderResponseCode: (byte)(rawFlags & 0x000F),
            QuestionCount: BinaryPrimitives.ReadUInt16BigEndian(packet[4..6]),
            AnswerCount: BinaryPrimitives.ReadUInt16BigEndian(packet[6..8]),
            AuthorityCount: BinaryPrimitives.ReadUInt16BigEndian(packet[8..10]),
            AdditionalCount: BinaryPrimitives.ReadUInt16BigEndian(packet[10..12]));

        if (header.QuestionCount > 16 ||
            header.QuestionCount + header.AnswerCount + header.AuthorityCount + header.AdditionalCount > MaxRRsPerMessage)
        {
            throw new InvalidDataException("Upstream DNS response exceeds safe RR count limits.");
        }

        int offset = 12;
        var questions = new List<DnsQuestion>(header.QuestionCount);
        for (int i = 0; i < header.QuestionCount; i++)
        {
            string qname = ReadDnsName(packet, ref offset, strictNoForwardPointers: false);
            if (offset + 4 > packet.Length) throw new InvalidDataException("Truncated DNS question section.");
            ushort qtype = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
            ushort qclass = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
            offset += 4;
            questions.Add(new DnsQuestion(qname, qtype, qclass));
        }

        EdnsInfo? ednsInfo = null;
        List<DnsResourceRecord> answers = ReadResourceRecords(packet, ref offset, header.AnswerCount, "Answer", ref ednsInfo, logger);
        List<DnsResourceRecord> authorities = ReadResourceRecords(packet, ref offset, header.AuthorityCount, "Authority", ref ednsInfo, logger);
        List<DnsResourceRecord> additionals = ReadResourceRecords(packet, ref offset, header.AdditionalCount, "Additional", ref ednsInfo, logger);

        uint effectiveRcode = ednsInfo is not null
            ? ((uint)ednsInfo.ExtendedRcode << 4) | header.HeaderResponseCode
            : header.HeaderResponseCode;

        if (questions.Count > 0)
        {
            DnsQuestion respQ = questions[0];
            if (!string.Equals(DnsNameUtil.NormalizeFqdn(respQ.Name), DnsNameUtil.NormalizeFqdn(expectedSpec.DomainName), StringComparison.Ordinal) ||
                respQ.QType != expectedSpec.QType ||
                respQ.QClass != expectedSpec.QClass)
            {
                throw new InvalidDataException(
                    $"Upstream response question mismatch: expected ({expectedSpec.DomainName}, {expectedSpec.QType}, {expectedSpec.QClass}), " +
                    $"got ({respQ.Name}, {respQ.QType}, {respQ.QClass}).");
            }
        }
        else if (effectiveRcode == 0)
        {
            throw new InvalidDataException("Upstream NOERROR response missing Question section.");
        }

        return new DnsMessage(header, effectiveRcode, ednsInfo, questions, answers, authorities, additionals);
    }

    private static List<DnsResourceRecord> ReadResourceRecords(
        ReadOnlySpan<byte> packet,
        ref int offset,
        ushort count,
        string sectionName,
        ref EdnsInfo? ednsInfo,
        ILogger? logger)
    {
        var list = new List<DnsResourceRecord>(count);
        for (int i = 0; i < count; i++)
        {
            string name = ReadDnsName(packet, ref offset, strictNoForwardPointers: false);
            if (offset + 10 > packet.Length) throw new InvalidDataException($"Truncated RR header in {sectionName}.");

            ushort rrType = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
            ushort rrClass = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
            uint ttl = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(offset + 4, 4));
            ushort rdLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 8, 2));
            offset += 10;

            if (offset + rdLength > packet.Length)
            {
                throw new InvalidDataException($"RDATA ({rdLength} bytes) exceeds packet bounds in {sectionName}.");
            }

            byte[] rawRData = packet.Slice(offset, rdLength).ToArray();
            string rdataDisplay;
            DnsRDataDetails? parsedData = null;

            if (rrType == 41)
            {
                if (sectionName != "Additional")
                {
                    throw new InvalidDataException($"Misplaced OPT RR in {sectionName} section.");
                }
                if (ednsInfo is not null)
                {
                    throw new InvalidDataException("Duplicate OPT RR in Additional section.");
                }
                if (name != ".")
                {
                    throw new InvalidDataException($"OPT RR owner must be '.' (got '{name}').");
                }
                ednsInfo = ParseOptRecord(rawRData, rrClass, ttl, strictClientChecks: false, logger);
                rdataDisplay = ednsInfo.OptionsSummary.Count > 0 ? string.Join("; ", ednsInfo.OptionsSummary) : "<EDNS0 OPT>";
            }
            else
            {
                if ((ttl & 0x80000000u) != 0)
                {
                    logger?.LogDebug("Upstream RR ({Name}, {Type}) had MSB set in TTL (0x{Ttl:X8}); clamping to 0 per RFC 2181 §8.",
                        name, DnsTypes.FormatRecordType(rrType), ttl);
                    ttl = 0;
                }

                (rdataDisplay, parsedData) = ParseRData(packet, offset, rdLength, rrType, rrClass);
            }

#if DEBUG
            if (logger?.IsEnabled(LogLevel.Trace) == true)
            {
                logger.LogTrace("  [{Section}] {Name} TTL={Ttl} {Class} {Type} {RData}",
                    sectionName, name, ttl, DnsTypes.FormatClass(rrClass), DnsTypes.FormatRecordType(rrType), rdataDisplay);
            }
#endif

            offset += rdLength;
            list.Add(new DnsResourceRecord(name, rrType, rrClass, ttl, rdLength, rdataDisplay, rawRData, parsedData));
        }

        return list;
    }

    private static EdnsInfo ParseOptRecord(
        ReadOnlySpan<byte> rdata,
        ushort udpPayloadSize,
        uint rawTtl,
        bool strictClientChecks,
        ILogger? logger)
    {
        byte extRcode = (byte)((rawTtl >> 24) & 0xFF);
        byte version = (byte)((rawTtl >> 16) & 0xFF);
        bool dnssecOk = (rawTtl & 0x8000) != 0;

        ushort? keepaliveCs = null;
        bool keepaliveRequested = false;
        var summary = new List<string>();
        int pos = 0;

        while (pos < rdata.Length)
        {
            if (pos + 4 > rdata.Length) throw new InvalidDataException("Truncated EDNS0 option header.");
            ushort optCode = BinaryPrimitives.ReadUInt16BigEndian(rdata.Slice(pos, 2));
            ushort optLen = BinaryPrimitives.ReadUInt16BigEndian(rdata.Slice(pos + 2, 2));
            pos += 4;
            if (pos + optLen > rdata.Length) throw new InvalidDataException($"EDNS0 option {optCode} exceeds OPT RDATA.");

            ReadOnlySpan<byte> optData = rdata.Slice(pos, optLen);
            pos += optLen;

            switch (optCode)
            {
                case 3:
                    summary.Add($"NSID=\"{FormatAsciiOrHex(optData)}\"");
                    break;
                case 10:
                    if (optLen != 8 && optLen is < 16 or > 40)
                    {
                        if (strictClientChecks)
                        {
                            throw new InvalidDataException($"Invalid RFC 7873 DNS COOKIE option length {optLen}.");
                        }
                        logger?.LogDebug("Upstream returned non-standard COOKIE option length {Len}.", optLen);
                    }
                    summary.Add($"COOKIE={Convert.ToHexString(optData)}");
                    break;
                case 11:
                    if (optLen == 0)
                    {
                        keepaliveRequested = true;
                        summary.Add("TCP-KEEPALIVE(empty)");
                    }
                    else if (optLen == 2)
                    {
                        keepaliveCs = BinaryPrimitives.ReadUInt16BigEndian(optData);
                        summary.Add($"TCP-KEEPALIVE={keepaliveCs.Value * 0.1:0.0}s");
                    }
                    else
                    {
                        throw new InvalidDataException($"Invalid RFC 7828 keepalive option length {optLen}.");
                    }
                    break;
                case 15:
                    if (optLen < 2)
                    {
                        if (strictClientChecks)
                        {
                            throw new InvalidDataException($"Invalid RFC 8914 EDE option length {optLen}.");
                        }
                        summary.Add($"EDE=(0x{Convert.ToHexString(optData)})");
                    }
                    else
                    {
                        ushort infoCode = BinaryPrimitives.ReadUInt16BigEndian(optData[0..2]);
                        string extra = optLen > 2 ? Encoding.UTF8.GetString(optData[2..]) : string.Empty;
                        summary.Add(string.IsNullOrEmpty(extra) ? $"EDE({infoCode})" : $"EDE({infoCode}: \"{extra}\")");
                    }
                    break;
                default:
                    summary.Add($"OPT-{optCode}=(0x{Convert.ToHexString(optData)})");
                    break;
            }
        }

        return new EdnsInfo(extRcode, version, udpPayloadSize, dnssecOk, keepaliveCs, keepaliveRequested, summary);
    }

    private static string ReadDnsName(ReadOnlySpan<byte> packet, ref int offset, bool strictNoForwardPointers)
    {
        if (offset < 0 || offset >= packet.Length) throw new InvalidDataException("DNS name offset out of bounds.");

        var labels = new List<string>();
        int currentOffset = offset;
        int endOffset = -1;
        int jumps = 0;
        int totalWireBytes = 0;
        var visitedPointers = new HashSet<int>();

        while (true)
        {
            if (currentOffset >= packet.Length) throw new InvalidDataException("Unexpected end of packet in DNS name.");
            byte len = packet[currentOffset];

            if (len == 0)
            {
                totalWireBytes += 1;
                if (totalWireBytes > 255) throw new InvalidDataException("Decompressed DNS name exceeds 255 bytes.");
                if (endOffset == -1) endOffset = currentOffset + 1;
                break;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (currentOffset + 1 >= packet.Length) throw new InvalidDataException("Truncated compression pointer.");
                int ptr = ((len & 0x3F) << 8) | packet[currentOffset + 1];
                if (ptr < 12) throw new InvalidDataException("Compression pointer targets DNS header.");
                if (ptr >= packet.Length) throw new InvalidDataException("Compression pointer out of bounds.");
                if (strictNoForwardPointers && ptr >= currentOffset)
                {
                    throw new InvalidDataException("Forward compression pointer violates RFC 1035 §4.1.4.");
                }
                if (!visitedPointers.Add(currentOffset) || ++jumps > 64)
                {
                    throw new InvalidDataException("Compression pointer loop.");
                }
                if (endOffset == -1) endOffset = currentOffset + 2;
                currentOffset = ptr;
                continue;
            }

            if ((len & 0xC0) != 0) throw new InvalidDataException($"Unsupported DNS label type 0x{len:X2}.");

            currentOffset++;
            if (currentOffset + len > packet.Length) throw new InvalidDataException("DNS label extends past packet.");
            totalWireBytes += 1 + len;
            if (totalWireBytes > 255) throw new InvalidDataException("Decompressed DNS name exceeds 255 bytes.");

            labels.Add(EscapeDnsLabel(packet.Slice(currentOffset, len)));
            currentOffset += len;
        }

        offset = endOffset;
        return labels.Count == 0 ? "." : string.Join('.', labels);
    }

    private static (string Display, DnsRDataDetails? Structured) ParseRData(
        ReadOnlySpan<byte> packet,
        int offset,
        ushort rdLength,
        ushort rrType,
        ushort rrClass)
    {
        ReadOnlySpan<byte> rdata = packet.Slice(offset, rdLength);
        int end = offset + rdLength;

        if (rrClass != 1 && rrType is 1 or 28 or 33 or 64 or 65)
        {
            return (rdata.Length == 0 ? "\\# 0" : $"\\# {rdata.Length} {Convert.ToHexString(rdata)}", null);
        }

        switch (rrType)
        {
            case 1:
                if (rdLength != 4) throw new InvalidDataException($"Invalid A length {rdLength}.");
                var ipv4 = new IPAddress(rdata);
                return (ipv4.ToString(), new AddressRecordData(ipv4));

            case 28:
                if (rdLength != 16) throw new InvalidDataException($"Invalid AAAA length {rdLength}.");
                var ipv6 = new IPAddress(rdata);
                return (ipv6.ToString(), new AddressRecordData(ipv6));

            case 2:
            case 3:
            case 4:
            case 5:
            case 7:
            case 8:
            case 9:
            case 12:
            case 39:
                {
                    int pos = offset;
                    string target = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    if (pos != end) throw new InvalidDataException($"Invalid {DnsTypes.FormatRecordType(rrType)} RDATA.");
                    return (target, new DomainTargetRecordData(target));
                }

            case 6:
                {
                    int pos = offset;
                    string mname = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    string rname = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    if (pos + 20 != end) throw new InvalidDataException("Invalid SOA RDATA.");
                    uint serial = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos, 4));
                    uint refresh = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos + 4, 4));
                    uint retry = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos + 8, 4));
                    uint expire = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos + 12, 4));
                    uint minimum = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos + 16, 4));
                    return ($"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}",
                        new SoaRecordData(mname, rname, serial, refresh, retry, expire, minimum));
                }

            case 14:
            case 17:
                {
                    int pos = offset;
                    string first = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    string second = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    if (pos != end) throw new InvalidDataException($"Invalid {DnsTypes.FormatRecordType(rrType)} RDATA.");
                    return ($"{first} {second}", new TwoDomainRecordData(first, second));
                }

            case 15:
            case 18:
            case 21:
            case 36:
                {
                    if (rdLength < 3) throw new InvalidDataException($"Invalid {DnsTypes.FormatRecordType(rrType)} RDATA.");
                    ushort pref = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    int pos = offset + 2;
                    string host = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    if (pos != end) throw new InvalidDataException($"Invalid {DnsTypes.FormatRecordType(rrType)} RDATA.");
                    return ($"{pref} {host}", new PrefDomainRecordData(pref, host));
                }

            case 16:
            case 99:
                {
                    var parts = new List<string>();
                    int pos = offset;
                    while (pos < end) parts.Add($"\"{ReadCharacterString(packet, ref pos, end)}\"");
                    return (parts.Count == 0 ? "\"\"" : string.Join(' ', parts), null);
                }

            case 33:
                {
                    if (rdLength < 7) throw new InvalidDataException("Invalid SRV RDATA.");
                    ushort priority = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    ushort weight = BinaryPrimitives.ReadUInt16BigEndian(rdata[2..4]);
                    ushort port = BinaryPrimitives.ReadUInt16BigEndian(rdata[4..6]);
                    int pos = offset + 6;
                    string target = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    if (pos != end) throw new InvalidDataException("Invalid SRV RDATA.");
                    return ($"{priority} {weight} {port} {target}", new SrvRecordData(priority, weight, port, target));
                }

            case 35:
                {
                    if (rdLength < 8) throw new InvalidDataException("Invalid NAPTR RDATA.");
                    ushort order = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    ushort pref = BinaryPrimitives.ReadUInt16BigEndian(rdata[2..4]);
                    int pos = offset + 4;
                    byte[] flags = ReadRawCharString(packet, ref pos, end);
                    byte[] services = ReadRawCharString(packet, ref pos, end);
                    byte[] regexp = ReadRawCharString(packet, ref pos, end);
                    string replacement = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    if (pos != end) throw new InvalidDataException("Invalid NAPTR RDATA.");
                    return ($"{order} {pref} \"{Encoding.UTF8.GetString(flags)}\" \"{Encoding.UTF8.GetString(services)}\" \"{Encoding.UTF8.GetString(regexp)}\" {replacement}",
                        new NaptrRecordData(order, pref, flags, services, regexp, replacement));
                }

            case 46:
                {
                    if (rdLength < 19) throw new InvalidDataException("Invalid RRSIG RDATA.");
                    byte[] header18 = rdata[0..18].ToArray();
                    ushort typeCovered = BinaryPrimitives.ReadUInt16BigEndian(header18.AsSpan(0, 2));
                    int pos = offset + 18;
                    string signer = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    if (pos > end) throw new InvalidDataException("Invalid RRSIG RDATA.");
                    byte[] sigBytes = packet[pos..end].ToArray();
                    return ($"{DnsTypes.FormatRecordType(typeCovered)} signer={signer} ({sigBytes.Length}B sig)",
                        new RrsigRecordData(header18, signer, sigBytes));
                }

            case 47:
                {
                    int pos = offset;
                    string nextDomain = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    if (pos > end) throw new InvalidDataException("Invalid NSEC RDATA: NextDomain exceeds RDLENGTH.");
                    byte[] bitmaps = packet[pos..end].ToArray();
                    string types = DecodeTypeBitMaps(bitmaps);
                    return (string.IsNullOrEmpty(types) ? nextDomain : $"{nextDomain} {types}",
                        new NsecRecordData(nextDomain, bitmaps));
                }

            case 43:
            case 59:
            case 32769:
                if (rdLength < 5) throw new InvalidDataException("Invalid DS/CDS/DLV RDATA.");
                return ($"{BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2])} {rdata[2]} {rdata[3]} {Convert.ToHexString(rdata[4..])}", null);

            case 48:
            case 60:
                if (rdLength < 5) throw new InvalidDataException("Invalid DNSKEY RDATA.");
                return ($"{BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2])} {rdata[2]} {rdata[3]} {Convert.ToBase64String(rdata[4..])}", null);

            case 50:
                {
                    if (rdLength < 6) throw new InvalidDataException("Invalid NSEC3 RDATA.");
                    byte saltLen = rdata[4];
                    int pos = 5 + saltLen;
                    if (pos + 1 > rdLength) throw new InvalidDataException("Invalid NSEC3 salt.");
                    byte hashLen = rdata[pos++];
                    if (pos + hashLen > rdLength) throw new InvalidDataException("Invalid NSEC3 hash.");
                    string nextHash = ToBase32Hex(rdata.Slice(pos, hashLen));
                    pos += hashLen;
                    string types = DecodeTypeBitMaps(rdata[pos..]);
                    return ($"{rdata[0]} {rdata[1]} {BinaryPrimitives.ReadUInt16BigEndian(rdata[2..4])} {nextHash} {types}", null);
                }

            case 64:
            case 65:
                {
                    if (rdLength < 3) throw new InvalidDataException("Invalid SVCB/HTTPS RDATA.");
                    ushort prio = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    int pos = offset + 2;
                    string target = ReadDnsName(packet, ref pos, strictNoForwardPointers: false);
                    if (pos > end) throw new InvalidDataException("Invalid SVCB/HTTPS RDATA: TargetName exceeds RDLENGTH.");
                    byte[] svcParams = packet[pos..end].ToArray();
                    return ($"{prio} {target} ({svcParams.Length}B params)",
                        new SvcbRecordData(prio, target, svcParams));
                }

            case 257:
                {
                    if (rdLength < 2) throw new InvalidDataException("Invalid CAA RDATA.");
                    byte tagLen = rdata[1];
                    if (2 + tagLen > rdLength) throw new InvalidDataException("Invalid CAA tag.");
                    return ($"{rdata[0]} {Encoding.ASCII.GetString(rdata.Slice(2, tagLen))} \"{Encoding.UTF8.GetString(rdata[(2 + tagLen)..])}\"", null);
                }

            default:
                return (rdata.Length == 0 ? "\\# 0" : $"\\# {rdata.Length} {Convert.ToHexString(rdata)}", null);
        }
    }

    private static string DecodeTypeBitMaps(ReadOnlySpan<byte> span)
    {
        var types = new List<string>();
        int pos = 0;
        int prevWindow = -1;

        while (pos < span.Length)
        {
            if (pos + 2 > span.Length) throw new InvalidDataException("Truncated TypeBitMaps.");
            byte window = span[pos];
            byte mapLen = span[pos + 1];
            pos += 2;
            if (mapLen is 0 or > 32 || window <= prevWindow || pos + mapLen > span.Length)
            {
                throw new InvalidDataException("Invalid TypeBitMaps.");
            }
            prevWindow = window;

            for (int i = 0; i < mapLen; i++)
            {
                byte b = span[pos + i];
                if (b == 0) continue;
                for (int bit = 0; bit < 8; bit++)
                {
                    if ((b & (0x80 >> bit)) != 0)
                    {
                        types.Add(DnsTypes.FormatRecordType((ushort)((window * 256) + (i * 8) + bit)));
                    }
                }
            }
            pos += mapLen;
        }
        return string.Join(' ', types);
    }

    private static string ReadCharacterString(ReadOnlySpan<byte> packet, ref int pos, int end) =>
        Encoding.UTF8.GetString(ReadRawCharString(packet, ref pos, end));

    private static byte[] ReadRawCharString(ReadOnlySpan<byte> packet, ref int pos, int end)
    {
        if (pos >= end) throw new InvalidDataException("Expected character-string length.");
        byte len = packet[pos++];
        if (pos + len > end) throw new InvalidDataException("Character-string exceeds RDATA.");
        byte[] bytes = packet.Slice(pos, len).ToArray();
        pos += len;
        return bytes;
    }

    private static string EscapeDnsLabel(ReadOnlySpan<byte> labelBytes)
    {
        var sb = new StringBuilder(labelBytes.Length);
        foreach (byte b in labelBytes)
        {
            if (b is (byte)'.' or (byte)'\\') sb.Append('\\').Append((char)b);
            else if (b < 0x20 || b >= 0x7F) sb.Append('\\').Append(b.ToString("D3", CultureInfo.InvariantCulture));
            else sb.Append((char)b);
        }
        return sb.ToString();
    }

    private static string FormatAsciiOrHex(ReadOnlySpan<byte> data)
    {
        foreach (byte b in data)
        {
            if (b < 0x20 || b >= 0x7F) return $"0x{Convert.ToHexString(data)}";
        }
        return Encoding.ASCII.GetString(data);
    }

    private static string ToBase32Hex(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return string.Empty;
        var sb = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0, bitsLeft = 0;
        foreach (byte b in data)
        {
            buffer = (buffer << 8) | b;
            bitsLeft += 8;
            while (bitsLeft >= 5)
            {
                sb.Append(Base32HexAlphabet[(buffer >> (bitsLeft - 5)) & 0x1F]);
                bitsLeft -= 5;
            }
        }
        if (bitsLeft > 0) sb.Append(Base32HexAlphabet[(buffer << (5 - bitsLeft)) & 0x1F]);
        return sb.ToString();
    }

    private sealed class DnsPacketWriter
    {
        private readonly MemoryStream _stream = new();
        private readonly Dictionary<string, ushort> _compressionOffsets = new(StringComparer.Ordinal);
        private readonly List<string> _compressionKeyOrder = new();

        public int Length => (int)_stream.Position;

        public readonly record struct WriterCheckpoint(long StreamPos, int CompressionKeyCount);

        public WriterCheckpoint CreateCheckpoint() => new(_stream.Position, _compressionKeyOrder.Count);

        public void RollbackTo(WriterCheckpoint checkpoint)
        {
            _stream.Position = checkpoint.StreamPos;
            _stream.SetLength(checkpoint.StreamPos);
            while (_compressionKeyOrder.Count > checkpoint.CompressionKeyCount)
            {
                int lastIdx = _compressionKeyOrder.Count - 1;
                _compressionOffsets.Remove(_compressionKeyOrder[lastIdx]);
                _compressionKeyOrder.RemoveAt(lastIdx);
            }
        }

        public void WriteZeros(int count)
        {
            for (int i = 0; i < count; i++) _stream.WriteByte(0);
        }

        public void WriteByte(byte b) => _stream.WriteByte(b);

        public void WriteUInt16(ushort value)
        {
            Span<byte> buf = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(buf, value);
            _stream.Write(buf);
        }

        public void WriteUInt32(uint value)
        {
            Span<byte> buf = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(buf, value);
            _stream.Write(buf);
        }

        public void WriteBytes(ReadOnlySpan<byte> bytes) => _stream.Write(bytes);

        public void WriteDomainNameCompressed(string domainName) =>
            WriteDomainNameInternal(domainName, allowCompression: true);

        public void WriteDomainNameUncompressed(string domainName) =>
            WriteDomainNameInternal(domainName, allowCompression: false);

        private void WriteDomainNameInternal(string domainName, bool allowCompression)
        {
            byte[][] labels = DnsNameUtil.ParseWireLabels(domainName);
            if (labels.Length == 0)
            {
                _stream.WriteByte(0x00);
                return;
            }

            for (int i = 0; i < labels.Length; i++)
            {
                string suffixKey = DnsNameUtil.BuildCanonicalSuffixKey(labels, i);
                if (allowCompression && _compressionOffsets.TryGetValue(suffixKey, out ushort existingOffset))
                {
                    WriteUInt16((ushort)(0xC000 | existingOffset));
                    return;
                }

                long pos = _stream.Position;
                if (allowCompression && pos is >= 12 and < 16384 && !_compressionOffsets.ContainsKey(suffixKey))
                {
                    _compressionOffsets[suffixKey] = (ushort)pos;
                    _compressionKeyOrder.Add(suffixKey);
                }

                byte[] labelBytes = labels[i];
                _stream.WriteByte((byte)labelBytes.Length);
                _stream.Write(labelBytes, 0, labelBytes.Length);
            }

            _stream.WriteByte(0x00);
        }

        public bool TryWriteResourceRecord(DnsResourceRecord rr, int maxLength)
        {
            WriterCheckpoint checkpoint = CreateCheckpoint();

            WriteDomainNameCompressed(rr.Name);
            WriteUInt16(rr.Type);
            WriteUInt16(rr.RawClass);
            WriteUInt32(rr.Ttl);

            long rdLenPos = _stream.Position;
            WriteUInt16(0);
            long rdataStart = _stream.Position;

            switch (rr.ParsedData)
            {
                case DomainTargetRecordData d when rr.Type is 2 or 3 or 4 or 5 or 7 or 8 or 9 or 12:
                    WriteDomainNameCompressed(d.TargetDomain);
                    break;

                case DomainTargetRecordData d:
                    WriteDomainNameUncompressed(d.TargetDomain);
                    break;

                case TwoDomainRecordData td when rr.Type == 14:
                    WriteDomainNameCompressed(td.First);
                    WriteDomainNameCompressed(td.Second);
                    break;

                case TwoDomainRecordData td:
                    WriteDomainNameUncompressed(td.First);
                    WriteDomainNameUncompressed(td.Second);
                    break;

                case PrefDomainRecordData pd when rr.Type == 15:
                    WriteUInt16(pd.Preference);
                    WriteDomainNameCompressed(pd.TargetDomain);
                    break;

                case PrefDomainRecordData pd:
                    WriteUInt16(pd.Preference);
                    WriteDomainNameUncompressed(pd.TargetDomain);
                    break;

                case SoaRecordData soa:
                    WriteDomainNameCompressed(soa.MName);
                    WriteDomainNameCompressed(soa.RName);
                    WriteUInt32(soa.Serial);
                    WriteUInt32(soa.Refresh);
                    WriteUInt32(soa.Retry);
                    WriteUInt32(soa.Expire);
                    WriteUInt32(soa.Minimum);
                    break;

                case SrvRecordData srv:
                    WriteUInt16(srv.Priority);
                    WriteUInt16(srv.Weight);
                    WriteUInt16(srv.Port);
                    WriteDomainNameUncompressed(srv.Target);
                    break;

                case NaptrRecordData naptr:
                    WriteUInt16(naptr.Order);
                    WriteUInt16(naptr.Preference);
                    WriteCharString(naptr.Flags);
                    WriteCharString(naptr.Services);
                    WriteCharString(naptr.Regexp);
                    WriteDomainNameUncompressed(naptr.Replacement);
                    break;

                case RrsigRecordData rrsig:
                    WriteBytes(rrsig.Header18);
                    WriteDomainNameUncompressed(rrsig.Signer);
                    WriteBytes(rrsig.Signature);
                    break;

                case NsecRecordData nsec:
                    WriteDomainNameUncompressed(nsec.NextDomain);
                    WriteBytes(nsec.TypeBitMaps);
                    break;

                case SvcbRecordData svcb:
                    WriteUInt16(svcb.Priority);
                    WriteDomainNameUncompressed(svcb.Target);
                    WriteBytes(svcb.SvcParams);
                    break;

                default:
                    WriteBytes(rr.RawRData);
                    break;
            }

            long endPos = _stream.Position;
            if (endPos > maxLength || (endPos - rdataStart) > ushort.MaxValue)
            {
                RollbackTo(checkpoint);
                return false;
            }

            ushort rdLen = (ushort)(endPos - rdataStart);
            _stream.Position = rdLenPos;
            WriteUInt16(rdLen);
            _stream.Position = endPos;
            return true;
        }

        private void WriteCharString(byte[] bytes)
        {
            _stream.WriteByte((byte)bytes.Length);
            _stream.Write(bytes, 0, bytes.Length);
        }

        public byte[] ToPacketWithHeader(ushort id, ushort flags, ushort qd, ushort an, ushort ns, ushort ar)
        {
            byte[] packet = _stream.ToArray();
            Span<byte> span = packet.AsSpan();
            BinaryPrimitives.WriteUInt16BigEndian(span[0..2], id);
            BinaryPrimitives.WriteUInt16BigEndian(span[2..4], flags);
            BinaryPrimitives.WriteUInt16BigEndian(span[4..6], qd);
            BinaryPrimitives.WriteUInt16BigEndian(span[6..8], an);
            BinaryPrimitives.WriteUInt16BigEndian(span[8..10], ns);
            BinaryPrimitives.WriteUInt16BigEndian(span[10..12], ar);
            return packet;
        }
    }
}

internal static class DnsTypes
{
    private static readonly Dictionary<ushort, string> TypeToName = new()
    {
        [1] = "A",
        [2] = "NS",
        [3] = "MD",
        [4] = "MF",
        [5] = "CNAME",
        [6] = "SOA",
        [7] = "MB",
        [8] = "MG",
        [9] = "MR",
        [10] = "NULL",
        [11] = "WKS",
        [12] = "PTR",
        [13] = "HINFO",
        [14] = "MINFO",
        [15] = "MX",
        [16] = "TXT",
        [17] = "RP",
        [18] = "AFSDB",
        [21] = "RT",
        [28] = "AAAA",
        [29] = "LOC",
        [33] = "SRV",
        [35] = "NAPTR",
        [36] = "KX",
        [37] = "CERT",
        [39] = "DNAME",
        [41] = "OPT",
        [43] = "DS",
        [44] = "SSHFP",
        [46] = "RRSIG",
        [47] = "NSEC",
        [48] = "DNSKEY",
        [50] = "NSEC3",
        [51] = "NSEC3PARAM",
        [52] = "TLSA",
        [53] = "SMIMEA",
        [59] = "CDS",
        [60] = "CDNSKEY",
        [61] = "OPENPGPKEY",
        [62] = "CSYNC",
        [63] = "ZONEMD",
        [64] = "SVCB",
        [65] = "HTTPS",
        [99] = "SPF",
        [108] = "EUI48",
        [109] = "EUI64",
        [249] = "TKEY",
        [250] = "TSIG",
        [251] = "IXFR",
        [252] = "AXFR",
        [253] = "MAILB",
        [254] = "MAILA",
        [255] = "ANY",
        [256] = "URI",
        [257] = "CAA",
        [32769] = "DLV"
    };

    public static string FormatRecordType(ushort rrType) =>
        TypeToName.TryGetValue(rrType, out string? name) ? name : $"TYPE{rrType}";

    public static string FormatClass(ushort qclass) => qclass switch
    {
        1 => "IN",
        3 => "CH",
        4 => "HS",
        254 => "NONE",
        255 => "ANY",
        _ => $"CLASS{qclass}"
    };

    public static string FormatRCode(uint rcode) => rcode switch
    {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        16 => "BADVERS",
        _ => $"RCODE({rcode})"
    };
}

#endregion

#region Immutable Models

internal sealed record WireResponsePacket(
    byte[] Bytes,
    bool Truncated,
    ushort AnswerCount,
    ushort AuthorityCount,
    ushort AdditionalCount);

internal sealed record DnsServerKey
{
    public string NormalizedHost { get; }
    public int Port { get; }

    public DnsServerKey(string host, int port)
    {
        if (string.IsNullOrWhiteSpace(host)) throw new ArgumentException("Host empty.", nameof(host));
        if (port is < 1 or > 65535) throw new ArgumentOutOfRangeException(nameof(port));
        NormalizedHost = IPAddress.TryParse(host.Trim(), out IPAddress? ip) ? ip.ToString() : host.Trim().ToLowerInvariant();
        Port = port;
    }

    public override string ToString() =>
        NormalizedHost.Contains(':') ? $"[{NormalizedHost}]:{Port}" : $"{NormalizedHost}:{Port}";
}

internal sealed record DnsQuerySpec(string DomainName, ushort QType, ushort QClass);

internal sealed record IncomingDnsQuery(
    ushort Id,
    byte Opcode,
    bool RecursionDesired,
    bool CheckingDisabled,
    DnsQuestion? Question,
    EdnsInfo? Edns);

internal sealed record DnsQueryResult(
    IPEndPoint RemoteEndPoint,
    bool ReusedConnection,
    int ByteCount,
    TimeSpan NegotiatedIdleTimeout,
    DnsMessage Message);

internal sealed record DnsHeader(
    ushort Id,
    ushort RawFlags,
    bool IsResponse,
    byte Opcode,
    bool AuthoritativeAnswer,
    bool Truncated,
    bool RecursionDesired,
    bool RecursionAvailable,
    bool AuthenticData,
    bool CheckingDisabled,
    byte HeaderResponseCode,
    ushort QuestionCount,
    ushort AnswerCount,
    ushort AuthorityCount,
    ushort AdditionalCount);

internal sealed record EdnsInfo(
    byte ExtendedRcode,
    byte Version,
    ushort UdpPayloadSize,
    bool DnssecOk,
    ushort? KeepaliveTimeoutCs,
    bool KeepaliveRequested,
    IReadOnlyList<string> OptionsSummary);

internal sealed record DnsQuestion(string Name, ushort QType, ushort QClass);

internal abstract record DnsRDataDetails;
internal sealed record AddressRecordData(IPAddress Address) : DnsRDataDetails;
internal sealed record DomainTargetRecordData(string TargetDomain) : DnsRDataDetails;
internal sealed record TwoDomainRecordData(string First, string Second) : DnsRDataDetails;
internal sealed record PrefDomainRecordData(ushort Preference, string TargetDomain) : DnsRDataDetails;
internal sealed record SrvRecordData(ushort Priority, ushort Weight, ushort Port, string Target) : DnsRDataDetails;
internal sealed record NaptrRecordData(
    ushort Order, ushort Preference, byte[] Flags, byte[] Services, byte[] Regexp, string Replacement) : DnsRDataDetails;
internal sealed record RrsigRecordData(byte[] Header18, string Signer, byte[] Signature) : DnsRDataDetails;
internal sealed record NsecRecordData(string NextDomain, byte[] TypeBitMaps) : DnsRDataDetails;
internal sealed record SvcbRecordData(ushort Priority, string Target, byte[] SvcParams) : DnsRDataDetails;
internal sealed record SoaRecordData(
    string MName, string RName, uint Serial, uint Refresh, uint Retry, uint Expire, uint Minimum) : DnsRDataDetails;

internal sealed record DnsResourceRecord(
    string Name,
    ushort Type,
    ushort RawClass,
    uint Ttl,
    ushort RdLength,
    string RData,
    byte[] RawRData,
    DnsRDataDetails? ParsedData = null);

internal sealed record DnsMessage(
    DnsHeader Header,
    uint EffectiveResponseCode,
    EdnsInfo? EdnsInfo,
    IReadOnlyList<DnsQuestion> Questions,
    IReadOnlyList<DnsResourceRecord> Answers,
    IReadOnlyList<DnsResourceRecord> Authorities,
    IReadOnlyList<DnsResourceRecord> Additionals)
{
    public static DnsMessage CreateError(DnsQuestion? question, uint rcode)
    {
        var qList = question is not null ? new[] { question } : Array.Empty<DnsQuestion>();
        var header = new DnsHeader(
            0, (ushort)(0x8080 | (rcode & 0x0F)), true, 0, false, false, false, true, false, false,
            (byte)(rcode & 0x0F), (ushort)qList.Length, 0, 0, 0);

        return new DnsMessage(
            header, rcode, null, qList,
            Array.Empty<DnsResourceRecord>(), Array.Empty<DnsResourceRecord>(), Array.Empty<DnsResourceRecord>());
    }
}

#endregion