#nullable enable

using System.IO;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Transport;

/// <summary>
/// Exception thrown when an upstream DNS-over-TCP socket closes cleanly (EOF), resets mid-exchange,
/// fails to write, or terminates before a response frame arrives.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Signals to <see cref="DnsTcpConnectionPool"/> that a query failed due to transport
/// connection teardown rather than an upstream DNS protocol timeout, qualifying attempt #0 for a single
/// transparent reconnect retry within the remaining query timeout budget.
/// </para>
/// </remarks>
internal sealed class ConnectionBrokenException : IOException
{
    /// <summary>
    /// Initializes a new <see cref="ConnectionBrokenException"/> with a diagnostic failure message.
    /// </summary>
    /// <param name="message">Description of the TCP connection termination or write failure.</param>
    public ConnectionBrokenException(string message) : base(message) { }

    /// <summary>
    /// Initializes a new <see cref="ConnectionBrokenException"/> wrapping the underlying transport exception.
    /// </summary>
    /// <param name="message">Description of the TCP failure.</param>
    /// <param name="innerException">Underlying socket or stream exception.</param>
    public ConnectionBrokenException(string message, Exception innerException) : base(message, innerException) { }
}
