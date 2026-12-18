#nullable enable

using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Transport;

/// <summary>
/// Categorizes the completion outcome of a queued or in-flight upstream DNS-over-TCP exchange
/// dispatched through <see cref="TcpServerWorker"/> and <see cref="DnsTcpConnectionPool"/>.
/// </summary>
internal enum TcpWorkerExchangeStatus
{
    /// <summary>A valid complete DNS wire payload or parsed response was received.</summary>
    Success = 0,

    /// <summary>The remote peer explicitly refused the TCP handshake (<see cref="SocketError.ConnectionRefused"/> / reset).</summary>
    ConnectRefused,

    /// <summary>Opening the outbound TCP connection exceeded <c>ConnectTimeout</c>.</summary>
    ConnectTimedOut,

    /// <summary>Opening the outbound TCP connection failed for another socket/network error.</summary>
    ConnectFailed,

    /// <summary>An active or newly opened TCP socket closed cleanly (EOF), reset, or encountered an I/O fault.</summary>
    ConnectionBroken,

    /// <summary>The DNS exchange exceeded its remaining timeout budget waiting for upstream dispatch or response.</summary>
    TimedOut,

    /// <summary>The caller canceled the exchange (e.g., hedging winner canceled sibling attempt or shutdown).</summary>
    Canceled,

    /// <summary>The payload or framing violated wire protocol size or structural rules.</summary>
    ProtocolError,

    /// <summary>A replacement worker failed to accept queue submission cleanly.</summary>
    WorkerUnavailable,

    /// <summary>The connection pool is already disposed or shutting down.</summary>
    PoolDisposed
}

/// <summary>
/// Non-throwing completion result resolved onto <see cref="TcpQueryWorkItem.Completion"/> carrying raw payload bytes,
/// structured transport status, socket error details, reused-connection state, and socket lifetime age.
/// </summary>
/// <param name="Status">Outcome classification for retry, TCP rejection detection, and adaptive keep-alive shrinking.</param>
/// <param name="Payload">Raw DNS wire response bytes (excluding 2-byte TCP length prefix) on <see cref="TcpWorkerExchangeStatus.Success"/>.</param>
/// <param name="SocketErrorCode">Optional OS <see cref="SocketError"/> encountered during connect, write, or frame read.</param>
/// <param name="WasReusedConnection">Indicates whether this exchange reused an already-open pooled TCP socket.</param>
/// <param name="SocketAgeMs">Elapsed lifetime of the underlying TCP socket in milliseconds when closed or dropped.</param>
/// <param name="ErrorMessage">Concise diagnostic detail when <see cref="Status"/> is non-success.</param>
/// <param name="IsCleanPeerClose">Indicates that the remote server closed the TCP stream cleanly (EOF) or while idle and must not be penalized as a failure.</param>
internal readonly record struct TcpWorkerExchangeResult(
    TcpWorkerExchangeStatus Status,
    byte[]? Payload,
    SocketError? SocketErrorCode,
    bool WasReusedConnection,
    long SocketAgeMs,
    string? ErrorMessage,
    bool IsCleanPeerClose = false)
{
    /// <summary>Gets <see langword="true"/> when <see cref="Status"/> is <see cref="TcpWorkerExchangeStatus.Success"/> and <see cref="Payload"/> is non-null.</summary>
    public bool IsSuccess => Status == TcpWorkerExchangeStatus.Success && Payload is not null;

    /// <summary>Constructs a successful worker exchange result.</summary>
    /// <param name="payload">Raw DNS wire response bytes.</param>
    /// <param name="wasReusedConnection">Whether the socket was previously used for an earlier query.</param>
    /// <param name="socketAgeMs">Current socket lifetime in milliseconds.</param>
    /// <returns>Successful <see cref="TcpWorkerExchangeResult"/>.</returns>
    public static TcpWorkerExchangeResult Succeeded(byte[] payload, bool wasReusedConnection, long socketAgeMs) =>
        new(TcpWorkerExchangeStatus.Success, payload, null, wasReusedConnection, socketAgeMs, null, false);

    /// <summary>Constructs a typed failed worker exchange result without throwing exceptions.</summary>
    /// <param name="status">Structured failure classification.</param>
    /// <param name="errorMessage">Diagnostic error detail.</param>
    /// <param name="socketErrorCode">Optional OS socket error code.</param>
    /// <param name="wasReusedConnection">Whether the failure occurred on a reused socket.</param>
    /// <param name="socketAgeMs">Observed socket lifetime prior to failure.</param>
    /// <param name="isCleanPeerClose">Whether the disconnect was a graceful/idle close from the peer.</param>
    /// <returns>Failed <see cref="TcpWorkerExchangeResult"/>.</returns>
    public static TcpWorkerExchangeResult Failed(
        TcpWorkerExchangeStatus status,
        string errorMessage,
        SocketError? socketErrorCode = null,
        bool wasReusedConnection = false,
        long socketAgeMs = 0,
        bool isCleanPeerClose = false) =>
        new(status, null, socketErrorCode, wasReusedConnection, socketAgeMs, errorMessage, isCleanPeerClose);
}

/// <summary>
/// Represents a queued or in-flight upstream DNS-over-TCP work unit dispatched through a <see cref="TcpServerWorker"/>.
/// Tracks caller-driven cancellation separately from query timeout expiration via non-throwing result values.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Decouples upstream socket multiplexing and transaction ID assignment from client request tasks
/// while carrying the caller's <see cref="DnsLogScope"/> safely across channel boundaries.
/// </para>
/// <para>
/// <b>Contract:</b> <see cref="MarkCallerCancelled"/> resolves <see cref="Completion"/> with <see cref="TcpWorkerExchangeStatus.Canceled"/>
/// and suppresses consecutive-timeout socket penalties, whereas <see cref="MarkTimedOut"/> records genuine upstream unresponsiveness
/// so <see cref="TcpServerWorker"/> and <c>UpstreamServerHealthManager</c> can recycle and adaptively shorten hung connections.
/// </para>
/// </remarks>
internal sealed class TcpQueryWorkItem
{
    private int _cancelled;
    private int _timedOut;

    /// <summary>Callback invoked on the worker with the allocated 16-bit upstream TxId to produce wire query bytes (or <see langword="null"/> if invalid).</summary>
    public Func<ushort, byte[]?> BuildPayload { get; }

    /// <summary>Remaining per-attempt timeout used to bound socket write operations.</summary>
    public TimeSpan Timeout { get; }

    /// <summary>Monotonic millisecond deadline (<c>Environment.TickCount64</c>) after which this item is expired.</summary>
    public long DeadlineTicks { get; }

    /// <summary>Captured cumulative client request scope snapshot (or <see langword="null"/> for internal keep-alive probes).</summary>
    public DnsLogScope? RequestScope { get; }

    /// <summary>Completion source resolved non-throwingly with <see cref="TcpWorkerExchangeResult"/>.</summary>
    public TaskCompletionSource<TcpWorkerExchangeResult> Completion { get; }

    /// <summary>Assigned 16-bit upstream DNS transaction ID registered in the worker's in-flight table.</summary>
    public ushort AssignedTxId { get; set; }

    /// <summary>Indicates whether this query was dispatched over an already-open pooled TCP socket.</summary>
    public bool WasReusedConnection { get; set; }

    /// <summary><see langword="true"/> for internal RFC 8490 DSO keep-alive probes; <see langword="false"/> for client queries.</summary>
    public bool IsInternalProbe { get; set; }

    /// <summary><see langword="true"/> for live client queries prioritized ahead of background refresh/scrape items.</summary>
    public bool IsLivePriority { get; init; }

    /// <summary><see langword="true"/> if aborted explicitly by the caller (e.g., hedging winner canceled runner-up or shutdown).</summary>
    public bool IsCancelled => Volatile.Read(ref _cancelled) != 0;

    /// <summary><see langword="true"/> if the query attempt exceeded its per-exchange timeout without an upstream response.</summary>
    public bool IsTimedOut => Volatile.Read(ref _timedOut) != 0;

    /// <summary>
    /// Initializes a new <see cref="TcpQueryWorkItem"/> ready for submission to <see cref="TcpServerWorker"/>.
    /// </summary>
    /// <param name="buildPayload">Wire frame serializer accepting the allocated transaction ID (returning <see langword="null"/> if encoding failed).</param>
    /// <param name="timeout">Attempt timeout duration.</param>
    /// <param name="deadlineTicks">Monotonic millisecond expiration timestamp.</param>
    /// <param name="requestScope">Captured client request log scope, or <see langword="null"/> for internal worker probes.</param>
    /// <param name="completion">TaskCompletionSource completed with a structured <see cref="TcpWorkerExchangeResult"/>.</param>
    public TcpQueryWorkItem(
        Func<ushort, byte[]?> buildPayload,
        TimeSpan timeout,
        long deadlineTicks,
        DnsLogScope? requestScope,
        TaskCompletionSource<TcpWorkerExchangeResult> completion)
    {
        BuildPayload = buildPayload;
        Timeout = timeout;
        DeadlineTicks = deadlineTicks;
        RequestScope = requestScope;
        Completion = completion;
    }

    /// <summary>
    /// Marks this item as explicitly canceled by the caller (not an upstream timeout), resolving <see cref="Completion"/> with <see cref="TcpWorkerExchangeStatus.Canceled"/>.
    /// </summary>
    public void MarkCallerCancelled()
    {
        // Only caller cancellations set _cancelled so healthy upstream sockets are not penalized for hedging cancellations.
        Interlocked.Exchange(ref _cancelled, 1);
        Completion.TrySetResult(TcpWorkerExchangeResult.Failed(
            TcpWorkerExchangeStatus.Canceled,
            "Upstream TCP exchange canceled by caller.",
            wasReusedConnection: WasReusedConnection));
    }

    /// <summary>
    /// Marks this item as expired due to upstream unresponsiveness and resolves <see cref="Completion"/> with <see cref="TcpWorkerExchangeStatus.TimedOut"/>.
    /// </summary>
    /// <param name="message">Timeout error message describing the upstream endpoint and elapsed limit.</param>
    /// <param name="socketAgeMs">Observed age of the underlying socket in milliseconds when available.</param>
    public void MarkTimedOut(string message, long socketAgeMs = 0)
    {
        // Keep _cancelled clear and flag _timedOut so SweepExpiredInFlightItems counts genuine consecutive timeouts.
        Interlocked.Exchange(ref _timedOut, 1);
        Completion.TrySetResult(TcpWorkerExchangeResult.Failed(
            TcpWorkerExchangeStatus.TimedOut,
            message,
            SocketError.TimedOut,
            WasReusedConnection,
            socketAgeMs));
    }
}
