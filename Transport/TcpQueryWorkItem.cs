#nullable enable

using InfinityOfficialNetwork.Utilities.DnsServer.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Transport;

/// <summary>
/// Represents a queued or in-flight upstream DNS-over-TCP work unit dispatched through a <see cref="TcpServerWorker"/>.
/// Tracks caller-driven cancellation separately from query timeout expiration so dead-socket timeout tracking stays accurate.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Decouples upstream socket multiplexing and transaction ID assignment from client request tasks
/// while carrying the caller's <see cref="DnsLogScope"/> safely across channel boundaries.
/// </para>
/// <para>
/// <b>Contract:</b> <see cref="MarkCallerCancelled"/> suppresses consecutive-timeout socket penalties,
/// whereas <see cref="MarkTimedOut"/> records genuine upstream unresponsiveness so <see cref="TcpServerWorker"/>
/// can recycle hung TCP connections after 2 consecutive timeouts.
/// </para>
/// </remarks>
internal sealed class TcpQueryWorkItem
{
    private int _cancelled;
    private int _timedOut;

    /// <summary>Callback invoked on the worker with the allocated 16-bit upstream TxId to produce wire query bytes.</summary>
    public Func<ushort, byte[]> BuildPayload { get; }

    /// <summary>Remaining per-attempt timeout used to bound socket write operations.</summary>
    public TimeSpan Timeout { get; }

    /// <summary>Monotonic millisecond deadline (<c>Environment.TickCount64</c>) after which this item is expired.</summary>
    public long DeadlineTicks { get; }

    /// <summary>Captured cumulative client request scope snapshot (or <see langword="null"/> for internal keep-alive probes).</summary>
    public DnsLogScope? RequestScope { get; }

    /// <summary>Completion source resolved with raw DNS response bytes (excluding 2-byte length prefix) or failed on error.</summary>
    public TaskCompletionSource<byte[]> Completion { get; }

    /// <summary>Assigned 16-bit upstream DNS transaction ID registered in the worker's in-flight table.</summary>
    public ushort AssignedTxId { get; set; }

    /// <summary>Indicates whether this query was dispatched over an already-open pooled TCP socket.</summary>
    public bool WasReusedConnection { get; set; }

    /// <summary><see langword="true"/> for internal RFC 8490 DSO or dummy DNS keep-alive probes; <see langword="false"/> for client queries.</summary>
    public bool IsInternalProbe { get; set; }

    /// <summary><see langword="true"/> if aborted explicitly by the caller (e.g., hedging winner canceled runner-up or shutdown).</summary>
    public bool IsCancelled => Volatile.Read(ref _cancelled) != 0;

    /// <summary><see langword="true"/> if the query attempt exceeded its per-exchange timeout without an upstream response.</summary>
    public bool IsTimedOut => Volatile.Read(ref _timedOut) != 0;

    /// <summary>
    /// Initializes a new <see cref="TcpQueryWorkItem"/> ready for submission to <see cref="TcpServerWorker"/>.
    /// </summary>
    /// <param name="buildPayload">Wire frame serializer accepting the allocated transaction ID.</param>
    /// <param name="timeout">Attempt timeout duration.</param>
    /// <param name="deadlineTicks">Monotonic millisecond expiration timestamp.</param>
    /// <param name="requestScope">Captured client request log scope, or <see langword="null"/> for internal worker probes.</param>
    /// <param name="completion">TaskCompletionSource completed by the worker's frame reader loop.</param>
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

    /// <summary>
    /// Marks this item as explicitly canceled by the caller (not an upstream timeout), canceling <see cref="Completion"/>.
    /// </summary>
    public void MarkCallerCancelled()
    {
        // Only caller cancellations set _cancelled so healthy upstream sockets are not penalized for hedging cancellations.
        Interlocked.Exchange(ref _cancelled, 1);
        Completion.TrySetCanceled();
    }

    /// <summary>
    /// Marks this item as expired due to upstream unresponsiveness and fails <see cref="Completion"/> with <see cref="TimeoutException"/>.
    /// </summary>
    /// <param name="message">Timeout error message describing the upstream endpoint and elapsed limit.</param>
    public void MarkTimedOut(string message)
    {
        // Keep _cancelled clear and flag _timedOut so SweepExpiredInFlightItems counts genuine consecutive timeouts.
        Interlocked.Exchange(ref _timedOut, 1);
        Completion.TrySetException(new TimeoutException(message));
    }
}
