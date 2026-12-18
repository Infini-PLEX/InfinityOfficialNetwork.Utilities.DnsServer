#nullable enable

using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Text;
using InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Protocol;

internal static partial class DnsWireProtocol
{
    /// <summary>
    /// Attempts to decode RDATA bytes into both a presentation display string and an optional structured <see cref="DnsRDataDetails"/> model.
    /// </summary>
    private static bool TryParseRData(
        ReadOnlySpan<byte> packet,
        int offset,
        ushort rdLength,
        ushort rrType,
        ushort rrClass,
        out string display,
        out DnsRDataDetails? structured,
        out WireParseStatus errorStatus,
        out string? errorMessage)
    {
        ReadOnlySpan<byte> rdata = packet.Slice(offset, rdLength);
        int end = offset + rdLength;

        // Per RFC 3597 §5, class-specific types in non-IN classes must be treated as opaque hexadecimal.
        if (rrClass != 1 && rrType is 1 or 28 or 33 or 64 or 65)
        {
            display = rdata.Length == 0 ? "\\# 0" : $"\\# {rdata.Length} {Convert.ToHexString(rdata)}";
            structured = null;
            errorStatus = WireParseStatus.Success;
            errorMessage = null;
            return true;
        }

        // Parse known types into display strings and structured records while validating exact lengths.
        switch (rrType)
        {
            case 1:
                if (rdLength != 4)
                {
                    display = string.Empty;
                    structured = null;
                    errorStatus = WireParseStatus.CorruptRData;
                    errorMessage = $"Invalid A length {rdLength}.";
                    return false;
                }
                var ipv4 = new IPAddress(rdata);
                display = ipv4.ToString();
                structured = new AddressRecordData(ipv4);
                break;

            case 28:
                if (rdLength != 16)
                {
                    display = string.Empty;
                    structured = null;
                    errorStatus = WireParseStatus.CorruptRData;
                    errorMessage = $"Invalid AAAA length {rdLength}.";
                    return false;
                }
                var ipv6 = new IPAddress(rdata);
                display = ipv6.ToString();
                structured = new AddressRecordData(ipv6);
                break;

            case 2:
            case 3:
            case 4:
            case 5:
            case 7:
            case 8:
            case 9:
            case 12:
            case 39:
                {
                    int pos = offset;
                    if (!TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string target, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    if (pos != end)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = $"Invalid {DnsTypes.FormatRecordType(rrType)} RDATA.";
                        return false;
                    }
                    display = target;
                    structured = new DomainTargetRecordData(target);
                    break;
                }

            case 6:
                {
                    int pos = offset;
                    if (!TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string mname, out errorStatus, out errorMessage) ||
                        !TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string rname, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    if (pos + 20 != end)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid SOA RDATA.";
                        return false;
                    }
                    uint serial = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos, 4));
                    uint refresh = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos + 4, 4));
                    uint retry = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos + 8, 4));
                    uint expire = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos + 12, 4));
                    uint minimum = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(pos + 16, 4));
                    display = $"{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}";
                    structured = new SoaRecordData(mname, rname, serial, refresh, retry, expire, minimum);
                    break;
                }

            case 14:
            case 17:
                {
                    int pos = offset;
                    if (!TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string first, out errorStatus, out errorMessage) ||
                        !TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string second, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    if (pos != end)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = $"Invalid {DnsTypes.FormatRecordType(rrType)} RDATA.";
                        return false;
                    }
                    display = $"{first} {second}";
                    structured = new TwoDomainRecordData(first, second);
                    break;
                }

            case 15:
            case 18:
            case 21:
            case 36:
                {
                    if (rdLength < 3)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = $"Invalid {DnsTypes.FormatRecordType(rrType)} RDATA.";
                        return false;
                    }
                    ushort pref = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    int pos = offset + 2;
                    if (!TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string host, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    if (pos != end)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = $"Invalid {DnsTypes.FormatRecordType(rrType)} RDATA.";
                        return false;
                    }
                    display = $"{pref} {host}";
                    structured = new PrefDomainRecordData(pref, host);
                    break;
                }

            case 16:
            case 99:
                {
                    var parts = new List<string>();
                    int pos = offset;
                    while (pos < end)
                    {
                        if (!TryReadCharacterString(packet, ref pos, end, out string text, out errorStatus, out errorMessage))
                        {
                            display = string.Empty;
                            structured = null;
                            return false;
                        }
                        parts.Add($"\"{text}\"");
                    }
                    display = parts.Count == 0 ? "\"\"" : string.Join(' ', parts);
                    structured = null;
                    break;
                }

            case 33:
                {
                    if (rdLength < 7)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid SRV RDATA.";
                        return false;
                    }
                    ushort priority = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    ushort weight = BinaryPrimitives.ReadUInt16BigEndian(rdata[2..4]);
                    ushort port = BinaryPrimitives.ReadUInt16BigEndian(rdata[4..6]);
                    int pos = offset + 6;
                    if (!TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string target, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    if (pos != end)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid SRV RDATA.";
                        return false;
                    }
                    display = $"{priority} {weight} {port} {target}";
                    structured = new SrvRecordData(priority, weight, port, target);
                    break;
                }

            case 35:
                {
                    if (rdLength < 8)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid NAPTR RDATA.";
                        return false;
                    }
                    ushort order = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    ushort pref = BinaryPrimitives.ReadUInt16BigEndian(rdata[2..4]);
                    int pos = offset + 4;
                    if (!TryReadRawCharString(packet, ref pos, end, out byte[] flags, out errorStatus, out errorMessage) ||
                        !TryReadRawCharString(packet, ref pos, end, out byte[] services, out errorStatus, out errorMessage) ||
                        !TryReadRawCharString(packet, ref pos, end, out byte[] regexp, out errorStatus, out errorMessage) ||
                        !TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string replacement, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    if (pos != end)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid NAPTR RDATA.";
                        return false;
                    }
                    display = $"{order} {pref} \"{Encoding.UTF8.GetString(flags)}\" \"{Encoding.UTF8.GetString(services)}\" \"{Encoding.UTF8.GetString(regexp)}\" {replacement}";
                    structured = new NaptrRecordData(order, pref, flags, services, regexp, replacement);
                    break;
                }

            case 46:
                {
                    if (rdLength < 19)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid RRSIG RDATA.";
                        return false;
                    }
                    byte[] header18 = rdata[0..18].ToArray();
                    ushort typeCovered = BinaryPrimitives.ReadUInt16BigEndian(header18.AsSpan(0, 2));
                    int pos = offset + 18;
                    if (!TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string signer, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    if (pos > end)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid RRSIG RDATA.";
                        return false;
                    }
                    byte[] sigBytes = packet[pos..end].ToArray();
                    display = $"{DnsTypes.FormatRecordType(typeCovered)} signer={signer} ({sigBytes.Length}B sig)";
                    structured = new RrsigRecordData(header18, signer, sigBytes);
                    break;
                }

            case 47:
                {
                    int pos = offset;
                    if (!TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string nextDomain, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    if (pos > end)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid NSEC RDATA: NextDomain exceeds RDLENGTH.";
                        return false;
                    }
                    byte[] bitmaps = packet[pos..end].ToArray();
                    if (!TryDecodeTypeBitMaps(bitmaps, out string types, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    display = string.IsNullOrEmpty(types) ? nextDomain : $"{nextDomain} {types}";
                    structured = new NsecRecordData(nextDomain, bitmaps);
                    break;
                }

            case 43:
            case 59:
            case 32769:
                {
                    if (rdLength < 5)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid DS/CDS/DLV RDATA.";
                        return false;
                    }
                    ushort keyTag = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    byte alg = rdata[2];
                    byte digestType = rdata[3];
                    byte[] digest = rdata[4..].ToArray();
                    display = $"{keyTag} {alg} {digestType} {Convert.ToHexString(digest)}";
                    structured = new DsRecordData(keyTag, alg, digestType, digest);
                    break;
                }

            case 48:
            case 60:
                {
                    if (rdLength < 5)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid DNSKEY RDATA.";
                        return false;
                    }
                    ushort keyFlags = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    byte protocol = rdata[2];
                    byte alg = rdata[3];
                    byte[] pubKey = rdata[4..].ToArray();
                    ushort keyTag = DnssecCryptoVerifier.ComputeKeyTag(rdata);
                    display = $"{keyFlags} {protocol} {alg} {Convert.ToBase64String(pubKey)}";
                    structured = new DnskeyRecordData(keyFlags, protocol, alg, pubKey, keyTag);
                    break;
                }

            case 50:
                {
                    if (rdLength < 6)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid NSEC3 RDATA.";
                        return false;
                    }
                    byte hashAlg = rdata[0];
                    byte nsec3Flags = rdata[1];
                    ushort iterations = BinaryPrimitives.ReadUInt16BigEndian(rdata[2..4]);
                    byte saltLen = rdata[4];
                    int pos = 5 + saltLen;
                    if (pos + 1 > rdLength)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid NSEC3 salt.";
                        return false;
                    }
                    byte[] salt = rdata.Slice(5, saltLen).ToArray();
                    byte hashLen = rdata[pos++];
                    if (pos + hashLen > rdLength)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid NSEC3 hash.";
                        return false;
                    }
                    byte[] nextHashBytes = rdata.Slice(pos, hashLen).ToArray();
                    string nextHash = ToBase32Hex(nextHashBytes);
                    pos += hashLen;
                    byte[] bitMaps = rdata[pos..].ToArray();
                    if (!TryDecodeTypeBitMaps(bitMaps, out string types, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    display = $"{hashAlg} {nsec3Flags} {iterations} {nextHash} {types}";
                    structured = new Nsec3RecordData(hashAlg, nsec3Flags, iterations, salt, nextHashBytes, bitMaps);
                    break;
                }

            case 64:
            case 65:
                {
                    if (rdLength < 3)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid SVCB/HTTPS RDATA.";
                        return false;
                    }
                    ushort prio = BinaryPrimitives.ReadUInt16BigEndian(rdata[0..2]);
                    int pos = offset + 2;
                    if (!TryReadDnsName(packet, ref pos, strictNoForwardPointers: false, out string target, out errorStatus, out errorMessage))
                    {
                        display = string.Empty;
                        structured = null;
                        return false;
                    }
                    if (pos > end)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid SVCB/HTTPS RDATA: TargetName exceeds RDLENGTH.";
                        return false;
                    }
                    byte[] svcParams = packet[pos..end].ToArray();
                    display = $"{prio} {target} ({svcParams.Length}B params)";
                    structured = new SvcbRecordData(prio, target, svcParams);
                    break;
                }

            case 257:
                {
                    if (rdLength < 2)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid CAA RDATA.";
                        return false;
                    }
                    byte tagLen = rdata[1];
                    if (2 + tagLen > rdLength)
                    {
                        display = string.Empty;
                        structured = null;
                        errorStatus = WireParseStatus.CorruptRData;
                        errorMessage = "Invalid CAA tag.";
                        return false;
                    }
                    display = $"{rdata[0]} {Encoding.ASCII.GetString(rdata.Slice(2, tagLen))} \"{Encoding.UTF8.GetString(rdata[(2 + tagLen)..])}\"";
                    structured = null;
                    break;
                }

            default:
                display = rdata.Length == 0 ? "\\# 0" : $"\\# {rdata.Length} {Convert.ToHexString(rdata)}";
                structured = null;
                break;
        }

        errorStatus = WireParseStatus.Success;
        errorMessage = null;
        return true;
    }

    /// <summary>
    /// Attempts to decode RFC 4034/5155 NSEC/NSEC3 Type Bit Maps windows into space-delimited RR type mnemonics.
    /// </summary>
    private static bool TryDecodeTypeBitMaps(
        ReadOnlySpan<byte> span,
        out string typesText,
        out WireParseStatus errorStatus,
        out string? errorMessage)
    {
        var types = new List<string>();
        int pos = 0;
        int prevWindow = -1;

        while (pos < span.Length)
        {
            if (pos + 2 > span.Length)
            {
                typesText = string.Empty;
                errorStatus = WireParseStatus.CorruptRData;
                errorMessage = "Truncated TypeBitMaps.";
                return false;
            }
            byte window = span[pos];
            byte mapLen = span[pos + 1];
            pos += 2;
            if (mapLen is 0 or > 32 || window <= prevWindow || pos + mapLen > span.Length)
            {
                typesText = string.Empty;
                errorStatus = WireParseStatus.CorruptRData;
                errorMessage = "Invalid TypeBitMaps.";
                return false;
            }
            prevWindow = window;

            for (int i = 0; i < mapLen; i++)
            {
                byte b = span[pos + i];
                if (b == 0) continue;
                for (int bit = 0; bit < 8; bit++)
                {
                    if ((b & (0x80 >> bit)) != 0)
                    {
                        types.Add(DnsTypes.FormatRecordType((ushort)((window * 256) + (i * 8) + bit)));
                    }
                }
            }
            pos += mapLen;
        }

        typesText = string.Join(' ', types);
        errorStatus = WireParseStatus.Success;
        errorMessage = null;
        return true;
    }

    /// <summary>Attempts to read one length-prefixed DNS character-string decoded as UTF-8.</summary>
    private static bool TryReadCharacterString(
        ReadOnlySpan<byte> packet,
        ref int pos,
        int end,
        out string text,
        out WireParseStatus errorStatus,
        out string? errorMessage)
    {
        if (!TryReadRawCharString(packet, ref pos, end, out byte[] raw, out errorStatus, out errorMessage))
        {
            text = string.Empty;
            return false;
        }

        text = Encoding.UTF8.GetString(raw);
        return true;
    }

    /// <summary>Attempts to read one raw length-prefixed DNS character-string octet array within <paramref name="end"/> bounds.</summary>
    private static bool TryReadRawCharString(
        ReadOnlySpan<byte> packet,
        ref int pos,
        int end,
        out byte[] bytes,
        out WireParseStatus errorStatus,
        out string? errorMessage)
    {
        if (pos >= end)
        {
            bytes = Array.Empty<byte>();
            errorStatus = WireParseStatus.CorruptRData;
            errorMessage = "Expected character-string length.";
            return false;
        }
        byte len = packet[pos++];
        if (pos + len > end)
        {
            bytes = Array.Empty<byte>();
            errorStatus = WireParseStatus.CorruptRData;
            errorMessage = "Character-string exceeds RDATA.";
            return false;
        }
        bytes = packet.Slice(pos, len).ToArray();
        pos += len;
        errorStatus = WireParseStatus.Success;
        errorMessage = null;
        return true;
    }

    /// <summary>
    /// Escapes raw wire label bytes into unambiguous RFC 4343 presentation text, escaping spaces (<c>0x20</c>),
    /// control bytes, dots, and backslashes so <c>Trim()</c> cannot strip label whitespace.
    /// </summary>
    private static string EscapeDnsLabel(ReadOnlySpan<byte> labelBytes)
    {
        var sb = new StringBuilder(labelBytes.Length);
        foreach (byte b in labelBytes)
        {
            if (b is (byte)'.' or (byte)'\\') sb.Append('\\').Append((char)b);
            else if (b <= 0x20 || b >= 0x7F) sb.Append('\\').Append(b.ToString("D3", CultureInfo.InvariantCulture));
            else sb.Append((char)b);
        }
        return sb.ToString();
    }

    /// <summary>Formats printable ASCII bytes verbatim or falls back to prefixed uppercase hex for binary bytes.</summary>
    private static string FormatAsciiOrHex(ReadOnlySpan<byte> data)
    {
        foreach (byte b in data)
        {
            if (b < 0x20 || b >= 0x7F) return $"0x{Convert.ToHexString(data)}";
        }
        return Encoding.ASCII.GetString(data);
    }

    /// <summary>Encodes binary hash bytes using RFC 4648 §7 Base32Hex encoding without padding for NSEC3 display.</summary>
    private static string ToBase32Hex(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return string.Empty;
        var sb = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0, bitsLeft = 0;
        foreach (byte b in data)
        {
            buffer = (buffer << 8) | b;
            bitsLeft += 8;
            while (bitsLeft >= 5)
            {
                sb.Append(Base32HexAlphabet[(buffer >> (bitsLeft - 5)) & 0x1F]);
                bitsLeft -= 5;
            }
        }
        if (bitsLeft > 0) sb.Append(Base32HexAlphabet[(buffer << (5 - bitsLeft)) & 0x1F]);
        return sb.ToString();
    }
}
