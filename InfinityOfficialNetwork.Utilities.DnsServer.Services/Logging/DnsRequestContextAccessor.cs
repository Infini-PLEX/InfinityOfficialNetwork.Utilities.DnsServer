#nullable enable

using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Logging;

/// <summary>
/// Propagates cumulative DNS request scope metadata across asynchronous control flows via
/// <see cref="AsyncLocal{T}"/> so decoupled background workers (e.g., <c>TcpServerWorker</c>)
/// can re-attach full client request attribution to downstream logs without cross-request leakage.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Bridges per-request correlation (<c>RequestId</c>, <c>Transport</c>, <c>ClientEndPoint</c>,
/// <c>DnsTxId</c>, <c>QName</c>, <c>QType</c>, <c>ResolutionId</c>, etc.) across channel boundaries where
/// <see cref="ExecutionContext.SuppressFlow()"/> is intentionally used for reader loops.
/// </para>
/// <para>
/// <b>Contract:</b> Callers MUST dispose the returned <see cref="IDisposable"/> (via <c>using</c>) before leaving
/// the scope block. When pushing onto an <see cref="ILogger"/> that already holds an active outer scope (such as
/// a TCP connection scope), pass non-duplicated delta keys using
/// <see cref="PushWithLoggerDelta"/> so console output never prints duplicate <c>Key=Value</c> lines.
/// </para>
/// </remarks>
internal static class DnsRequestContextAccessor
{
    /// <summary>
    /// Immutable async-local snapshot pairing raw merged key-value pairs with a formatted <see cref="DnsLogScope"/>.
    /// </summary>
    /// <param name="Merged">Cumulative dictionary of all active scope properties from root to leaf.</param>
    /// <param name="FormattedScope">Pre-rendered <see cref="DnsLogScope"/> reflecting <paramref name="Merged"/>.</param>
    /// <param name="IsRequestScope"><see langword="true"/> when the innermost <c>ScopeType</c> is <c>Request</c>.</param>
    /// <param name="IsQueryRelated"><see langword="true"/> when the scope pertains to query resolution, domain scraping, or upstream transport.</param>
    private sealed record ScopeSnapshot(
        IReadOnlyDictionary<string, object?> Merged,
        DnsLogScope FormattedScope,
        bool IsRequestScope,
        bool IsQueryRelated);

    private static readonly AsyncLocal<ScopeSnapshot?> CurrentScope = new();

    /// <summary>
    /// Gets the cumulative formatted <see cref="DnsLogScope"/> active on the current asynchronous execution flow,
    /// or <see langword="null"/> if executing outside any pushed request context.
    /// </summary>
    public static DnsLogScope? CurrentScopeObject => CurrentScope.Value?.FormattedScope;

    /// <summary>
    /// Gets a value indicating whether the active async-local execution scope represents a client request (<c>ScopeType=Request</c>).
    /// </summary>
    public static bool IsCurrentScopeRequest => CurrentScope.Value?.IsRequestScope ?? false;

    /// <summary>
    /// Gets a value indicating whether the active async-local execution scope represents a client request,
    /// background scrape/refresh, or upstream transport query resolution operation.
    /// </summary>
    public static bool IsCurrentScopeQueryRelated => CurrentScope.Value?.IsQueryRelated ?? false;

    /// <summary>
    /// Looks up a single property value from the active async-local DNS scope dictionary.
    /// </summary>
    /// <param name="key">Property key name (ordinal comparison).</param>
    /// <returns>The stored value if present; otherwise <see langword="null"/>.</returns>
    public static object? GetValue(string key) =>
        CurrentScope.Value?.Merged.GetValueOrDefault(key);

    /// <summary>
    /// Pushes new structured properties into both <see cref="CurrentScopeObject"/> and <paramref name="logger"/>'s scope stack.
    /// </summary>
    /// <param name="logger">Target logger whose <see cref="ILogger.BeginScope{TState}"/> receives the delta entries.</param>
    /// <param name="entries">New or updated structured scope properties.</param>
    /// <returns>A disposable token restoring the previous <see cref="CurrentScope"/> and disposing the logger scope.</returns>
    public static IDisposable Push(ILogger logger, params (string Key, object? Value)[] entries)
    {
        return PushInternal(logger, loggerEntries: entries, contextEntries: entries);
    }

    /// <summary>
    /// Pushes cumulative properties into <see cref="CurrentScopeObject"/> while forwarding only the non-redundant
    /// delta properties to <paramref name="logger"/>, preventing duplicate scope output inside nested scopes
    /// (for example when a TCP connection scope already printed <c>ConnectionId</c>, <c>Transport</c>, and <c>ClientEndPoint</c>).
    /// </summary>
    /// <param name="logger">Target logger receiving only <paramref name="loggerDeltaEntries"/>.</param>
    /// <param name="loggerDeltaEntries">Subset of entries not yet emitted in enclosing <see cref="ILogger"/> scopes.</param>
    /// <param name="extraContextEntries">Additional entries merged into <see cref="CurrentScopeObject"/> for downstream workers.</param>
    /// <returns>A disposable token restoring both scopes cleanly on exit.</returns>
    public static IDisposable PushWithLoggerDelta(
        ILogger logger,
        (string Key, object? Value)[] loggerDeltaEntries,
        params (string Key, object? Value)[] extraContextEntries)
    {
        // Combine delta and ambient context entries so captured worker snapshots have complete request metadata.
        var combined = new (string Key, object? Value)[loggerDeltaEntries.Length + extraContextEntries.Length];
        loggerDeltaEntries.CopyTo(combined, 0);
        extraContextEntries.CopyTo(combined, loggerDeltaEntries.Length);
        return PushInternal(logger, loggerEntries: loggerDeltaEntries, contextEntries: combined);
    }

    /// <summary>
    /// Core push helper updating the async-local merged dictionary and opening the corresponding <see cref="ILogger"/> scope.
    /// </summary>
    /// <param name="logger">Logger instance for <see cref="ILogger.BeginScope{TState}"/>.</param>
    /// <param name="loggerEntries">Properties written to <paramref name="logger"/>.</param>
    /// <param name="contextEntries">Properties merged into <see cref="CurrentScope"/>.</param>
    /// <returns>An idempotent <see cref="PopScope"/> restoration guard.</returns>
    private static IDisposable PushInternal(
        ILogger logger,
        (string Key, object? Value)[] loggerEntries,
        (string Key, object? Value)[] contextEntries)
    {
        // Clone the parent scope map (if any) so mutations remain strictly isolated to this async branch.
        ScopeSnapshot? previous = CurrentScope.Value;
        var merged = previous is not null
            ? new Dictionary<string, object?>(previous.Merged, StringComparer.Ordinal)
            : new Dictionary<string, object?>(contextEntries.Length, StringComparer.Ordinal);

        bool isRequest = previous?.IsRequestScope ?? false;
        bool isQuery = previous?.IsQueryRelated ?? false;
        foreach ((string key, object? value) in contextEntries)
        {
            merged[key] = value;
            if (string.Equals(key, "ScopeType", StringComparison.Ordinal) && value is string st)
            {
                if (string.Equals(st, "Request", StringComparison.OrdinalIgnoreCase))
                {
                    isRequest = true;
                    isQuery = true;
                }
            }
            else if (string.Equals(key, "ResolutionId", StringComparison.Ordinal) ||
                     string.Equals(key, "ResolveTarget", StringComparison.Ordinal) ||
                     string.Equals(key, "ResolveType", StringComparison.Ordinal) ||
                     string.Equals(key, "ScrapeDomain", StringComparison.Ordinal) ||
                     string.Equals(key, "ScrapeQClass", StringComparison.Ordinal) ||
                     string.Equals(key, "UpstreamWorker", StringComparison.Ordinal) ||
                     string.Equals(key, "ProbeType", StringComparison.Ordinal) ||
                     string.Equals(key, "RequestId", StringComparison.Ordinal) ||
                     string.Equals(key, "QueryId", StringComparison.Ordinal) ||
                     string.Equals(key, "DnsTxId", StringComparison.Ordinal) ||
                     string.Equals(key, "QName", StringComparison.Ordinal))
            {
                isQuery = true;
            }
            else if (string.Equals(key, "InternalScope", StringComparison.Ordinal) && value is string iscope)
            {
                if (iscope.StartsWith("DnsCacheScrubber.DomainScrape", StringComparison.OrdinalIgnoreCase) ||
                    iscope.StartsWith("DnsCacheScrubber.PriorityRefresh", StringComparison.OrdinalIgnoreCase) ||
                    iscope.StartsWith("TcpServerWorker", StringComparison.OrdinalIgnoreCase) ||
                    iscope.StartsWith("TcpKeepAliveProbe", StringComparison.OrdinalIgnoreCase))
                {
                    isQuery = true;
                }
            }
        }

        // Publish updated cumulative snapshot to AsyncLocal and push delta entries onto ILogger.
        var deltaScope = new DnsLogScope(loggerEntries);
        var fullScope = new DnsLogScope(merged);
        CurrentScope.Value = new ScopeSnapshot(merged, fullScope, isRequest, isQuery);

        IDisposable? loggerScope = loggerEntries.Length > 0 ? logger.BeginScope(deltaScope) : null;
        return new PopScope(previous, loggerScope);
    }

    /// <summary>
    /// Idempotent scope guard that pops the <see cref="ILogger"/> scope and restores the prior <see cref="ScopeSnapshot"/>.
    /// </summary>
    private sealed class PopScope : IDisposable
    {
        private readonly ScopeSnapshot? _previous;
        private readonly IDisposable? _loggerScope;
        private int _disposed;

        /// <summary>
        /// Initializes a <see cref="PopScope"/> capturing the prior snapshot and inner logger scope handle.
        /// </summary>
        /// <param name="previous">Previous async-local snapshot to restore on disposal.</param>
        /// <param name="loggerScope">Underlying <see cref="ILogger.BeginScope{TState}"/> handle to dispose.</param>
        public PopScope(ScopeSnapshot? previous, IDisposable? loggerScope)
        {
            _previous = previous;
            _loggerScope = loggerScope;
        }

        /// <summary>
        /// Atomically disposes the logger scope once and restores <see cref="CurrentScope"/>.
        /// </summary>
        public void Dispose()
        {
            // Ensure single-shot restoration even if disposed multiple times.
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _loggerScope?.Dispose();
                CurrentScope.Value = _previous;
            }
        }
    }
}
