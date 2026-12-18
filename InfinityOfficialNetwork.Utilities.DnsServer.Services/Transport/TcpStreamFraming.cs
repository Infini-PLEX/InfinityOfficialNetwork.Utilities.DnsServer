#nullable enable

using System.IO;
using System.Net.Sockets;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Transport;

/// <summary>
/// Explicit completion status returned by non-throwing TCP frame read operations in <see cref="TcpStreamFraming"/>.
/// </summary>
internal enum TcpFrameReadStatus
{
    /// <summary>The exact requested byte count was populated into the destination buffer.</summary>
    Success,

    /// <summary>The remote peer sent a clean TCP FIN before transmitting byte 0 of the next frame length prefix.</summary>
    CleanEof,

    /// <summary>The TCP stream reached EOF after partially reading a frame header or payload.</summary>
    UnexpectedEof,

    /// <summary>The operation was aborted via the supplied <see cref="CancellationToken"/>.</summary>
    Canceled,

    /// <summary>An underlying OS socket or I/O failure terminated the stream read.</summary>
    IoError
}

/// <summary>
/// Value result produced by <see cref="TcpStreamFraming"/> read helpers without throwing exceptions on EOF, timeouts, or resets.
/// </summary>
/// <param name="Status">Read outcome classification.</param>
/// <param name="SocketErrorCode">Optional underlying <see cref="SocketError"/> when <see cref="Status"/> is <see cref="TcpFrameReadStatus.IoError"/>.</param>
/// <param name="ErrorMessage">Concise failure summary when <see cref="Status"/> is not <see cref="TcpFrameReadStatus.Success"/> or <see cref="TcpFrameReadStatus.CleanEof"/>.</param>
internal readonly record struct TcpFrameReadResult(
    TcpFrameReadStatus Status,
    SocketError? SocketErrorCode,
    string? ErrorMessage);

/// <summary>
/// Low-level RFC 1035 §4.2.2 TCP DNS stream framing helpers guaranteeing exact fixed-length reads across chunked TCP segments
/// using explicit status returns instead of control-flow exceptions.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Prevents short reads or partial length-prefix bugs when reading 2-byte frame headers
/// and DNS payloads over stream sockets while eliminating hot-path <see cref="IOException"/> and
/// <see cref="OperationCanceledException"/> unwinding on clean/idle disconnects.
/// </para>
/// <para>
/// <b>Contract:</b> Never returns partial buffers as <see cref="TcpFrameReadStatus.Success"/>; distinguishes clean
/// byte-0 FIN (<see cref="TcpFrameReadStatus.CleanEof"/>) from mid-frame truncation (<see cref="TcpFrameReadStatus.UnexpectedEof"/>).
/// </para>
/// </remarks>
internal static class TcpStreamFraming
{
    /// <summary>
    /// Reads exactly <paramref name="buffer"/> length bytes or returns <see cref="TcpFrameReadStatus.CleanEof"/>
    /// on clean EOF before the first byte, catching OS stream faults locally.
    /// </summary>
    /// <param name="stream">Connected stream to read from.</param>
    /// <param name="buffer">Destination buffer whose entire length must be populated.</param>
    /// <param name="cancellationToken">Cancellation token aborting blocked reads.</param>
    /// <returns><see cref="TcpFrameReadResult"/> indicating exact completion, clean EOF, truncation, cancellation, or I/O error.</returns>
    public static async Task<TcpFrameReadResult> ReadExactOrCleanEofAsync(
        Stream stream,
        Memory<byte> buffer,
        CancellationToken cancellationToken)
    {
        int totalRead = 0;
        try
        {
            while (totalRead < buffer.Length)
            {
                int read = await stream.ReadAsync(buffer[totalRead..], cancellationToken);
                if (read == 0)
                {
                    if (totalRead == 0)
                    {
                        return new TcpFrameReadResult(TcpFrameReadStatus.CleanEof, null, null);
                    }

                    return new TcpFrameReadResult(
                        TcpFrameReadStatus.UnexpectedEof,
                        null,
                        $"Unexpected EOF inside TCP length frame ({totalRead}/{buffer.Length} bytes).");
                }
                totalRead += read;
            }

            return new TcpFrameReadResult(TcpFrameReadStatus.Success, null, null);
        }
        catch (OperationCanceledException)
        {
            return new TcpFrameReadResult(TcpFrameReadStatus.Canceled, null, "TCP frame header read canceled.");
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
        {
            SocketError? sockErr = (ex as SocketException)?.SocketErrorCode ??
                                   (ex.InnerException as SocketException)?.SocketErrorCode;
            return new TcpFrameReadResult(TcpFrameReadStatus.IoError, sockErr, ex.Message);
        }
    }

    /// <summary>
    /// Reads exactly <paramref name="buffer"/> length bytes, returning <see cref="TcpFrameReadStatus.UnexpectedEof"/>
    /// on any EOF prior to completion and catching OS stream faults locally.
    /// </summary>
    /// <param name="stream">Connected stream to read from.</param>
    /// <param name="buffer">Destination buffer matching the advertised TCP DNS frame payload length.</param>
    /// <param name="cancellationToken">Cancellation token aborting blocked payload reads.</param>
    /// <returns><see cref="TcpFrameReadResult"/> describing completion or exact read failure mode.</returns>
    public static async Task<TcpFrameReadResult> ReadExactAsync(
        Stream stream,
        Memory<byte> buffer,
        CancellationToken cancellationToken)
    {
        int totalRead = 0;
        try
        {
            while (totalRead < buffer.Length)
            {
                int read = await stream.ReadAsync(buffer[totalRead..], cancellationToken);
                if (read == 0)
                {
                    return new TcpFrameReadResult(
                        TcpFrameReadStatus.UnexpectedEof,
                        null,
                        $"Unexpected EOF reading TCP payload ({totalRead}/{buffer.Length} bytes).");
                }
                totalRead += read;
            }

            return new TcpFrameReadResult(TcpFrameReadStatus.Success, null, null);
        }
        catch (OperationCanceledException)
        {
            return new TcpFrameReadResult(TcpFrameReadStatus.Canceled, null, "TCP frame payload read canceled.");
        }
        catch (Exception ex) when (ex is IOException or SocketException or ObjectDisposedException)
        {
            SocketError? sockErr = (ex as SocketException)?.SocketErrorCode ??
                                   (ex.InnerException as SocketException)?.SocketErrorCode;
            return new TcpFrameReadResult(TcpFrameReadStatus.IoError, sockErr, ex.Message);
        }
    }
}
