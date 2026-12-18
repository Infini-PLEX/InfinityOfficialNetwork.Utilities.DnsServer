#nullable enable

using System.Net;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Models;

/// <summary>
/// Thread-safe operational metrics container tracking query successes, communication failures,
/// timeouts, and server rejections for a single remote upstream nameserver endpoint.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Maintains request volume and health tickers for each upstream server to detect
/// failing, misconfigured, or unreachable nameservers and power periodic minute-by-minute telemetry.
/// </para>
/// <para>
/// <b>Contract:</b> All counter updates use lock-free atomic <see cref="Interlocked"/> operations,
/// guaranteeing safe concurrent reads and increments across high-concurrency worker threads.
/// </para>
/// </remarks>
internal sealed class UpstreamEndpointStats
{
    private long _successfulRequests;
    private long _failedRequests;

    /// <summary>Target remote upstream IP address and port.</summary>
    public IPEndPoint EndPoint { get; }

    /// <summary>Cumulative number of successfully processed queries returning valid DNS responses.</summary>
    public long SuccessfulRequests => Interlocked.Read(ref _successfulRequests);

    /// <summary>Cumulative count of failed queries (timeouts, connection drops, network unreachable, SERVFAIL/FORMERR/REFUSED).</summary>
    public long FailedRequests => Interlocked.Read(ref _failedRequests);

    /// <summary>Total number of queries dispatched to this upstream endpoint.</summary>
    public long TotalRequests => SuccessfulRequests + FailedRequests;

    /// <summary>Calculated query success percentage (<c>0.0 .. 100.0%</c>).</summary>
    public double SuccessRate => TotalRequests == 0 ? 100.0 : (SuccessfulRequests * 100.0) / TotalRequests;

    /// <summary>
    /// Initializes a new <see cref="UpstreamEndpointStats"/> instance for <paramref name="endPoint"/>.
    /// </summary>
    /// <param name="endPoint">Target upstream IP and port.</param>
    public UpstreamEndpointStats(IPEndPoint endPoint)
    {
        EndPoint = endPoint ?? throw new ArgumentNullException(nameof(endPoint));
    }

    /// <summary>Atomically increments the successful request counter.</summary>
    public void IncrementSuccess() => Interlocked.Increment(ref _successfulRequests);

    /// <summary>Atomically increments the failed/problem request counter.</summary>
    public void IncrementFailure() => Interlocked.Increment(ref _failedRequests);
}
