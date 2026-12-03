#nullable enable

using System.Net.Sockets;
using InfinityOfficialNetwork.Utilities.DnsServer.Transport;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Models;

/// <summary>
/// Non-throwing upstream transport exchange result wrapping either a parsed <see cref="DnsQueryResult"/>
/// or structured failure classification, socket error details, and connection lifetime diagnostics for health tracking.
/// </summary>
/// <param name="Status">Structured transport/wire status classifying success vs. refusal, drop, timeout, cancellation, or wire corruption.</param>
/// <param name="Result">Validated query result when <see cref="Status"/> is <see cref="TcpWorkerExchangeStatus.Success"/>; otherwise <see langword="null"/>.</param>
/// <param name="SocketErrorCode">Optional OS socket error code (e.g., <see cref="SocketError.ConnectionRefused"/>) captured on connect/read/write faults.</param>
/// <param name="WasReusedConnection">Indicates whether a pooled TCP connection was reused during the exchange.</param>
/// <param name="SocketAgeMs">Elapsed lifetime of the underlying TCP socket in milliseconds when closed or dropped.</param>
/// <param name="ErrorMessage">Concise human-readable diagnostic reason when <see cref="Status"/> is non-success.</param>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Eliminates exception throwing on normal upstream retry, timeout, connection refusal, and EOF paths
/// while giving <c>UpstreamServerHealthManager</c> and <c>UpstreamTransportExecutor</c> full failure telemetry.
/// </para>
/// <para>
/// <b>Contract:</b> Check <see cref="IsSuccess"/> before accessing <see cref="Result"/>.
/// </para>
/// </remarks>
internal sealed record UpstreamExchangeResult(
    TcpWorkerExchangeStatus Status,
    DnsQueryResult? Result,
    SocketError? SocketErrorCode,
    bool WasReusedConnection,
    long SocketAgeMs,
    string? ErrorMessage)
{
    /// <summary>Gets <see langword="true"/> when the upstream exchange produced a valid parsed <see cref="DnsQueryResult"/>.</summary>
    public bool IsSuccess => Status == TcpWorkerExchangeStatus.Success && Result is not null;

    /// <summary>Constructs a successful upstream exchange result.</summary>
    /// <param name="result">Validated query result.</param>
    /// <returns>Successful <see cref="UpstreamExchangeResult"/>.</returns>
    public static UpstreamExchangeResult Succeeded(DnsQueryResult result) =>
        new(TcpWorkerExchangeStatus.Success, result, null, result.ReusedConnection, 0, null);

    /// <summary>Constructs a typed failed upstream exchange result without throwing exceptions.</summary>
    /// <param name="status">Failure status code.</param>
    /// <param name="errorMessage">Diagnostic error description.</param>
    /// <param name="socketErrorCode">Optional OS socket error code.</param>
    /// <param name="wasReusedConnection">Whether the failure occurred over a reused pooled TCP connection.</param>
    /// <param name="socketAgeMs">Observed socket age in milliseconds prior to failure.</param>
    /// <returns>Failed <see cref="UpstreamExchangeResult"/>.</returns>
    public static UpstreamExchangeResult Failed(
        TcpWorkerExchangeStatus status,
        string errorMessage,
        SocketError? socketErrorCode = null,
        bool wasReusedConnection = false,
        long socketAgeMs = 0) =>
        new(status, null, socketErrorCode, wasReusedConnection, socketAgeMs, errorMessage);
}
