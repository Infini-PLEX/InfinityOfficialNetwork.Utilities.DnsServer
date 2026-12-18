#nullable enable

namespace InfinityOfficialNetwork.Utilities.DnsServer.Models;

/// <summary>
/// Represents decoded RFC 6891 EDNS0 <c>OPT</c> pseudo-record metadata and EDNS0 options such as RFC 7828 TCP keepalive.
/// </summary>
/// <param name="ExtendedRcode">Upper 8 bits of the 12-bit extended RCODE decoded from OPT TTL bits 24..31.</param>
/// <param name="Version">EDNS version number (0 is standard EDNS0).</param>
/// <param name="UdpPayloadSize">Sender's advertised maximum UDP reassembly payload size carried in the OPT CLASS field.</param>
/// <param name="DnssecOk"><c>DO</c> flag (bit 15 of OPT TTL) indicating DNSSEC-awareness.</param>
/// <param name="KeepaliveTimeoutCs">Server-advertised RFC 7828 idle timeout in units of 100ms (centiseconds), or <see langword="null"/> if absent/empty.</param>
/// <param name="KeepaliveRequested"><see langword="true"/> when client sent a zero-length RFC 7828 <c>edns-tcp-keepalive</c> option (code 11).</param>
/// <param name="OptionsSummary">Formatted diagnostic list of EDNS0 options parsed for Trace logging and inspection.</param>
/// <remarks>
/// <para><b>Contract:</b> Extracted once per DNS packet; duplicate or misplaced OPT records cause wire parsing to throw <see cref="System.IO.InvalidDataException"/>.</para>
/// </remarks>
internal sealed record EdnsInfo(
    byte ExtendedRcode,
    byte Version,
    ushort UdpPayloadSize,
    bool DnssecOk,
    ushort? KeepaliveTimeoutCs,
    bool KeepaliveRequested,
    IReadOnlyList<string> OptionsSummary);
