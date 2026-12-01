#nullable enable

using System.IO;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Transport;

/// <summary>
/// Low-level RFC 1035 §4.2.2 TCP DNS stream framing helpers guaranteeing exact fixed-length reads across chunked TCP segments.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Prevents short reads or partial length-prefix bugs when reading 2-byte frame headers
/// and DNS payloads over stream sockets.
/// </para>
/// <para>
/// <b>Contract:</b> Never returns partial buffers; either populates <c>buffer.Length</c> bytes completely
/// or returns <see langword="false"/> on clean zero-byte EOF / throws <see cref="IOException"/> on mid-frame truncation.
/// </para>
/// </remarks>
internal static class TcpStreamFraming
{
    /// <summary>
    /// Reads exactly <paramref name="buffer"/> length bytes or returns <see langword="false"/> on clean EOF before the first byte.
    /// </summary>
    /// <param name="stream">Connected stream to read from.</param>
    /// <param name="buffer">Destination buffer whose entire length must be populated.</param>
    /// <param name="cancellationToken">Cancellation token aborting blocked reads.</param>
    /// <returns><see langword="true"/> if the full buffer was read; <see langword="false"/> on clean EOF at byte 0.</returns>
    /// <exception cref="IOException">Thrown if the peer closes the stream mid-header after >= 1 byte was already read.</exception>
    public static async Task<bool> ReadExactOrCleanEofAsync(
        Stream stream,
        Memory<byte> buffer,
        CancellationToken cancellationToken)
    {
        // Loop until the full frame header is populated or clean EOF arrives on byte 0.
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

    /// <summary>
    /// Reads exactly <paramref name="buffer"/> length bytes, throwing <see cref="IOException"/> on any EOF prior to completion.
    /// </summary>
    /// <param name="stream">Connected stream to read from.</param>
    /// <param name="buffer">Destination buffer matching the advertised TCP DNS frame payload length.</param>
    /// <param name="cancellationToken">Cancellation token aborting blocked payload reads.</param>
    /// <exception cref="IOException">Thrown if the TCP stream reaches EOF before all <c>buffer.Length</c> bytes arrive.</exception>
    public static async Task ReadExactAsync(
        Stream stream,
        Memory<byte> buffer,
        CancellationToken cancellationToken)
    {
        // Accumulate segments until the exact DNS frame payload length is satisfied.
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
