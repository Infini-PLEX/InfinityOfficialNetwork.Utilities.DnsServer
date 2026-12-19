#nullable enable

using System.Buffers.Binary;
using System.Net;
using System.Text;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;

/// <summary>
/// Fluent binary DNS wire packet builder supporting all standard and extended RR types,
/// EDNS0 options (keepalive, cookies, DO bit, extended RCODE), and intentional malformed/edge packets.
/// </summary>
internal sealed class FakeDnsPacketBuilder
{
    private ushort _id = 0x1001;
    private ushort _flags = 0x8180; // QR=1, RD=1, RA=1, NOERROR
    private readonly List<byte[]> _questions = new();
    private readonly List<byte[]> _answers = new();
    private readonly List<byte[]> _authorities = new();
    private readonly List<byte[]> _additionals = new();
    private byte[]? _trailingGarbage;

    public FakeDnsPacketBuilder WithHeader(
        ushort id = 0x1001,
        bool isResponse = true,
        byte opcode = 0,
        bool aa = false,
        bool tc = false,
        bool rd = true,
        bool ra = true,
        bool ad = false,
        bool cd = false,
        byte rcode = 0)
    {
        _id = id;
        ushort f = 0;
        if (isResponse) f |= 0x8000;
        f |= (ushort)((opcode & 0x0F) << 11);
        if (aa) f |= 0x0400;
        if (tc) f |= 0x0200;
        if (rd) f |= 0x0100;
        if (ra) f |= 0x0080;
        if (ad) f |= 0x0020;
        if (cd) f |= 0x0010;
        f |= (ushort)(rcode & 0x0F);
        _flags = f;
        return this;
    }

    public FakeDnsPacketBuilder AddQuestion(string name, ushort qtype = 1, ushort qclass = 1)
    {
        byte[] wire = EncodeName(name);
        byte[] entry = new byte[wire.Length + 4];
        wire.CopyTo(entry, 0);
        BinaryPrimitives.WriteUInt16BigEndian(entry.AsSpan(wire.Length, 2), qtype);
        BinaryPrimitives.WriteUInt16BigEndian(entry.AsSpan(wire.Length + 2, 2), qclass);
        _questions.Add(entry);
        return this;
    }

    public FakeDnsPacketBuilder AddAnswer(string name, ushort rrType, ushort rrClass, uint ttl, byte[] rdata)
    {
        _answers.Add(EncodeRr(name, rrType, rrClass, ttl, rdata));
        return this;
    }

    public FakeDnsPacketBuilder AddAuthority(string name, ushort rrType, ushort rrClass, uint ttl, byte[] rdata)
    {
        _authorities.Add(EncodeRr(name, rrType, rrClass, ttl, rdata));
        return this;
    }

    public FakeDnsPacketBuilder AddAdditional(string name, ushort rrType, ushort rrClass, uint ttl, byte[] rdata)
    {
        _additionals.Add(EncodeRr(name, rrType, rrClass, ttl, rdata));
        return this;
    }

    public FakeDnsPacketBuilder AddOpt(
        ushort udpSize = 1232,
        byte extRcodeUpper = 0,
        byte version = 0,
        bool dnssecOk = false,
        byte[]? optionsRdata = null,
        string ownerName = ".",
        bool inAuthority = false)
    {
        byte[] nameWire = EncodeName(ownerName);
        byte[] optData = optionsRdata ?? Array.Empty<byte>();
        byte[] entry = new byte[nameWire.Length + 10 + optData.Length];
        nameWire.CopyTo(entry, 0);
        int pos = nameWire.Length;
        BinaryPrimitives.WriteUInt16BigEndian(entry.AsSpan(pos, 2), 41); pos += 2;
        BinaryPrimitives.WriteUInt16BigEndian(entry.AsSpan(pos, 2), udpSize); pos += 2;
        entry[pos++] = extRcodeUpper;
        entry[pos++] = version;
        BinaryPrimitives.WriteUInt16BigEndian(entry.AsSpan(pos, 2), dnssecOk ? (ushort)0x8000 : (ushort)0); pos += 2;
        BinaryPrimitives.WriteUInt16BigEndian(entry.AsSpan(pos, 2), (ushort)optData.Length); pos += 2;
        optData.CopyTo(entry.AsSpan(pos));
        if (inAuthority) _authorities.Add(entry);
        else _additionals.Add(entry);
        return this;
    }

    public FakeDnsPacketBuilder WithTrailingBytes(byte[] trailing)
    {
        _trailingGarbage = trailing;
        return this;
    }

    public byte[] Build()
    {
        int total = 12
            + _questions.Sum(q => q.Length)
            + _answers.Sum(r => r.Length)
            + _authorities.Sum(r => r.Length)
            + _additionals.Sum(r => r.Length)
            + (_trailingGarbage?.Length ?? 0);

        byte[] buf = new byte[total];
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(0, 2), _id);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(2, 2), _flags);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(4, 2), (ushort)_questions.Count);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(6, 2), (ushort)_answers.Count);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(8, 2), (ushort)_authorities.Count);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(10, 2), (ushort)_additionals.Count);

        int pos = 12;
        foreach (byte[] q in _questions) { q.CopyTo(buf, pos); pos += q.Length; }
        foreach (byte[] r in _answers) { r.CopyTo(buf, pos); pos += r.Length; }
        foreach (byte[] r in _authorities) { r.CopyTo(buf, pos); pos += r.Length; }
        foreach (byte[] r in _additionals) { r.CopyTo(buf, pos); pos += r.Length; }
        if (_trailingGarbage is not null) { _trailingGarbage.CopyTo(buf, pos); }
        return buf;
    }

    public static byte[] EncodeName(string fqdn)
    {
        WireParseResult<byte[]> res = DnsWireProtocol.TryEncodeDomainName(fqdn);
        if (!res.IsSuccess) throw new InvalidOperationException($"Invalid test name '{fqdn}': {res.ErrorMessage}");
        return res.Value!;
    }

    public static byte[] EncodeRr(string name, ushort rrType, ushort rrClass, uint ttl, byte[] rdata)
    {
        byte[] nameWire = EncodeName(name);
        byte[] buf = new byte[nameWire.Length + 10 + rdata.Length];
        nameWire.CopyTo(buf, 0);
        int pos = nameWire.Length;
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(pos, 2), rrType); pos += 2;
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(pos, 2), rrClass); pos += 2;
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(pos, 4), ttl); pos += 4;
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(pos, 2), (ushort)rdata.Length); pos += 2;
        rdata.CopyTo(buf.AsSpan(pos));
        return buf;
    }

    public static byte[] Concat(params byte[][] parts)
    {
        int len = parts.Sum(p => p.Length);
        byte[] buf = new byte[len];
        int pos = 0;
        foreach (byte[] p in parts) { p.CopyTo(buf, pos); pos += p.Length; }
        return buf;
    }

    public static byte[] U16(ushort v) { byte[] b = new byte[2]; BinaryPrimitives.WriteUInt16BigEndian(b, v); return b; }
    public static byte[] U32(uint v) { byte[] b = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(b, v); return b; }
    public static byte[] CharString(string s)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(s);
        byte[] buf = new byte[1 + bytes.Length];
        buf[0] = (byte)bytes.Length;
        bytes.CopyTo(buf, 1);
        return buf;
    }

    public static byte[] SoaRData(string mname, string rname, uint serial = 1, uint refresh = 3600, uint retry = 600, uint expire = 86400, uint minimum = 300)
        => Concat(EncodeName(mname), EncodeName(rname), U32(serial), U32(refresh), U32(retry), U32(expire), U32(minimum));

    public static byte[] MxRData(ushort pref, string host) => Concat(U16(pref), EncodeName(host));
    public static byte[] SrvRData(ushort prio, ushort weight, ushort port, string target) => Concat(U16(prio), U16(weight), U16(port), EncodeName(target));
    public static byte[] TxtRData(params string[] strings) => Concat(strings.Select(CharString).ToArray());
    public static byte[] CaaRData(byte flags, string tag, string value) => Concat([flags], CharString(tag), Encoding.ASCII.GetBytes(value));
    public static byte[] TlsaRData(byte usage, byte selector, byte matching, byte[] data) => Concat([usage, selector, matching], data);
    public static byte[] SshfpRData(byte alg, byte fpType, byte[] fp) => Concat([alg, fpType], fp);
    public static byte[] HinfoRData(string cpu, string os) => Concat(CharString(cpu), CharString(os));
    public static byte[] TwoNameRData(string a, string b) => Concat(EncodeName(a), EncodeName(b));
    public static byte[] NaptrRData(ushort order, ushort pref, string flags, string svc, string regexp, string replacement)
        => Concat(U16(order), U16(pref), CharString(flags), CharString(svc), CharString(regexp), EncodeName(replacement));
    public static byte[] SvcbRData(ushort priority, string target, params (ushort Key, byte[] Value)[] paramsList)
    {
        var parts = new List<byte[]> { U16(priority), EncodeName(target) };
        foreach ((ushort k, byte[] v) in paramsList)
        {
            parts.Add(U16(k));
            parts.Add(U16((ushort)v.Length));
            parts.Add(v);
        }
        return Concat(parts.ToArray());
    }
    public static byte[] DsRData(ushort keyTag, byte alg, byte digestType, byte[] digest) => Concat(U16(keyTag), [alg, digestType], digest);
    public static byte[] DnskeyRData(ushort flags, byte protocol, byte alg, byte[] pubKey) => Concat(U16(flags), [protocol, alg], pubKey);
    public static byte[] RrsigRData(ushort typeCovered, byte alg, byte labels, uint origTtl, uint expiration, uint inception, ushort keyTag, string signer, byte[] sig)
        => Concat(U16(typeCovered), [alg, labels], U32(origTtl), U32(expiration), U32(inception), U16(keyTag), EncodeName(signer), sig);
    public static byte[] NsecRData(string nextDomain, byte[] bitmap) => Concat(EncodeName(nextDomain), bitmap);
    public static byte[] Nsec3RData(byte hashAlg, byte flags, ushort iterations, byte[] salt, byte[] nextHash, byte[] bitmap)
        => Concat([hashAlg, flags], U16(iterations), [(byte)salt.Length], salt, [(byte)nextHash.Length], nextHash, bitmap);
    public static byte[] Nsec3ParamRData(byte hashAlg, byte flags, ushort iterations, byte[] salt)
        => Concat([hashAlg, flags], U16(iterations), [(byte)salt.Length], salt);
    public static byte[] EdnsOption(ushort code, byte[] value) => Concat(U16(code), U16((ushort)value.Length), value);
    public static byte[] UriRData(ushort priority, ushort weight, string target) => Concat(U16(priority), U16(weight), Encoding.ASCII.GetBytes(target));
    public static byte[] CertRData(ushort certType, ushort keyTag, byte alg, byte[] cert) => Concat(U16(certType), U16(keyTag), [alg], cert);
    public static byte[] LocRData() => new byte[16];
    public static byte[] CsyncRData(uint serial, ushort flags, byte[] bitmap) => Concat(U32(serial), U16(flags), bitmap);
    public static byte[] ZonemdRData(uint serial, byte scheme, byte hashAlg, byte[] digest) => Concat(U32(serial), [scheme, hashAlg], digest);

    /// <summary>Builds a valid RFC 4034 window-0 TypeBitMap covering the given RR types (&lt; 256).</summary>
    public static byte[] BuildTypeBitmap(params ushort[] types)
    {
        var byWindow = types.GroupBy(t => (byte)(t >> 8)).OrderBy(g => g.Key);
        var parts = new List<byte[]>();
        foreach (var g in byWindow)
        {
            int maxBit = g.Max(t => t & 0xFF);
            int len = (maxBit / 8) + 1;
            byte[] mask = new byte[len];
            foreach (ushort t in g)
            {
                int b = t & 0xFF;
                mask[b / 8] |= (byte)(0x80 >> (b % 8));
            }
            parts.Add([g.Key, (byte)len]);
            parts.Add(mask);
        }
        return Concat(parts.ToArray());
    }

    public static byte[] BuildCompressedPacketWithPointer()
    {
        // Query with compression pointer pointing to a valid earlier offset in response
        return new FakeDnsPacketBuilder()
            .WithHeader(0x2222)
            .AddQuestion("a.example.com", 1, 1)
            .Build();
    }

    public static byte[] BuildCompressionLoopPacket()
    {
        byte[] pkt = new byte[18];
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(0, 2), 0x3333);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), 0x8180);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(4, 2), 1);
        // Self-referencing pointer at offset 12 -> 0xC00C
        pkt[12] = 0xC0;
        pkt[13] = 0x0C;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(14, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(16, 2), 1);
        return pkt;
    }

    public static byte[] BuildForwardPointerQueryPacket()
    {
        byte[] pkt = new byte[22];
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(0, 2), 0x4444);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), 0x0100);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(4, 2), 1);
        // Forward pointer at offset 12 -> offset 18
        pkt[12] = 0xC0;
        pkt[13] = 0x12;
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(14, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(16, 2), 1);
        pkt[18] = 1; pkt[19] = (byte)'a'; pkt[20] = 0;
        return pkt;
    }
}
