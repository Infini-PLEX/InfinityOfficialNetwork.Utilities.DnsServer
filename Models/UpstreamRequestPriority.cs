#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Models;

/// <summary>
/// Execution priority tier for an outgoing upstream DNS query exchange used to drive live preemption,
/// reserved concurrency slots, request-level RPM/pacing throttling, and client-health isolation.
/// </summary>
internal enum UpstreamRequestPriority
{
    /// <summary>Live client query (or recursive dependency triggered by a live client query); highest priority.</summary>
    LiveClient = 0,

    /// <summary>Background pre-expiry priority domain refresh loop; throttled cleanly below live traffic.</summary>
    BackgroundRefresh = 1,

    /// <summary>Background all-record-type domain scraping; lowest priority and subject to per-endpoint scrape RPM limits.</summary>
    BackgroundScrape = 2
}

/// <summary>
/// Ambient asynchronous execution context propagating the active <see cref="UpstreamRequestPriority"/>
/// across sub-queries (e.g., glueless nameserver resolution and DNSSEC chain fetches) within an async call flow.
/// </summary>
internal static class UpstreamRequestContext
{
    private static readonly AsyncLocal<UpstreamRequestPriority> CurrentPriority = new();

    /// <summary>
    /// Gets the active <see cref="UpstreamRequestPriority"/> for the current asynchronous flow
    /// (defaults to <see cref="UpstreamRequestPriority.LiveClient"/>).
    /// </summary>
    public static UpstreamRequestPriority Current => CurrentPriority.Value;

    /// <summary>
    /// Enters a priority scope that restores the prior <see cref="UpstreamRequestPriority"/> on disposal.
    /// </summary>
    /// <param name="priority">Priority tier to assign for the async scope lifetime.</param>
    /// <returns>An <see cref="IDisposable"/> token restoring the previous priority tier.</returns>
    public static IDisposable BeginScope(UpstreamRequestPriority priority)
    {
        UpstreamRequestPriority previous = CurrentPriority.Value;
        CurrentPriority.Value = priority;
        return new PriorityScope(previous);
    }

    private sealed class PriorityScope : IDisposable
    {
        private readonly UpstreamRequestPriority _previous;
        private int _disposed;

        public PriorityScope(UpstreamRequestPriority previous)
        {
            _previous = previous;
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                CurrentPriority.Value = _previous;
            }
        }
    }
}
