#nullable enable

using System.Buffers.Binary;
using System.Net;
using InfinityOfficialNetwork.Utilities.DnsServer.Configuration;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Protocol;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Tests.Mocks;

/// <summary>
/// Shared builders for valid DNS wire packets, TCP frames, and baseline test configuration options.
/// </summary>
internal static class FakeDnsFixtures
{
    public static DnsServerOptions CreateDefaultOptions() => new()
    {
        EnableIPv6 = false,
        Listener = new DnsListenerOptions { BindHost = "127.0.0.1", UdpPort = 5353, TcpPort = 5353 },
        Resolution = new DnsResolutionOptions
        {
            Mode = DnsResolutionMode.PredefinedUpstream,
            UpstreamForwarders = ["198.51.100.1:53", "198.51.100.2:53"],
            QueryBudget = TimeSpan.FromSeconds(5)
        },
        Upstream = new DnsUpstreamOptions
        {
            EnableUdp = true,
            TcpConnectTimeout = TimeSpan.FromMilliseconds(500),
            QueryTimeout = TimeSpan.FromMilliseconds(500),
            Retry = new DnsUpstreamRetryOptions { MaxRetries = 1, BaseDelay = TimeSpan.FromMilliseconds(10), MaxDelay = TimeSpan.FromMilliseconds(30) },
            Throttle = new DnsUpstreamThrottleOptions { MaxBackgroundRpm = 0, MaxConcurrentRequests = 64, SpreadOverMinute = false, StatisticalRateModelingEnabled = false },
            KeepAlive = new DnsUpstreamKeepAliveOptions { EnableSocketKeepAlive = true, EnableDsoProbe = true, ProbeInterval = TimeSpan.FromSeconds(10) }
        },
        Dnssec = new DnssecOptions { Enabled = false },
        Cache = new DnsCacheOptions
        {
            MinRecordTtlSeconds = 300,
            MaxPositiveTtlSeconds = 86400,
            MaxNegativeTtlSeconds = 3600,
            MaxRecordEntries = 5000,
            MaxDelegationEntries = 500,
            Priority = new DnsCachePriorityOptions { RequestThreshold = 2, PersistInterval = TimeSpan.Zero },
            Scraping = new DnsCacheScrapeOptions { StartupInitialDelay = TimeSpan.FromSeconds(30) }
        },
        Logging = new DnsLoggingOptions { TelemetryIntervalSeconds = 0, UpstreamStatsIntervalSeconds = 0 }
    };

    /// <summary>Builds a wire DNS query matching <paramref name="qname"/>/<paramref name="qtype"/>.</summary>
    public static byte[] BuildQuery(ushort id, string qname, ushort qtype = 1, bool recursionDesired = true, bool includeEdns = false, bool dnssecOk = false)
    {
        var spec = new DnsQuerySpec(qname, qtype, 1);
        WireParseResult<byte[]> res = DnsWireProtocol.TryBuildUdpDnsQuery(id, spec, recursionDesired, includeEdns, dnssecOk, false, 1232);
        return res.Value!;
    }

    /// <summary>Builds a wire DNS response echoing the query's ID and question with optional A answer, AA/TC flags, or RCODE.</summary>
    public static byte[] BuildResponse(
        ReadOnlySpan<byte> queryPacket,
        IPAddress? ipv4Answer = null,
        uint ttl = 300,
        byte rcode = 0,
        bool authoritative = true,
        bool truncated = false,
        bool addOpt = false,
        ushort optExtRcode = 0)
    {
        ushort txId = BinaryPrimitives.ReadUInt16BigEndian(queryPacket[0..2]);
        // Find end of QNAME in question section.
        int pos = 12;
        while (pos < queryPacket.Length && queryPacket[pos] != 0)
        {
            pos += 1 + queryPacket[pos];
        }
        int qEnd = Math.Min(queryPacket.Length, pos + 5);
        ReadOnlySpan<byte> qSection = queryPacket[12..qEnd];

        var list = new List<byte>(128);
        list.AddRange(new byte[12]);
        list.AddRange(qSection.ToArray());

        ushort anCount = 0;
        if (ipv4Answer is not null && rcode == 0 && !truncated)
        {
            // Pointer to QNAME at offset 12 (0xC00C)
            list.Add(0xC0); list.Add(0x0C);
            WriteU16(list, 1);   // A
            WriteU16(list, 1);   // IN
            WriteU32(list, ttl);
            WriteU16(list, 4);
            list.AddRange(ipv4Answer.GetAddressBytes());
            anCount = 1;
        }

        ushort arCount = 0;
        if (addOpt)
        {
            list.Add(0x00);      // root owner
            WriteU16(list, 41);  // OPT
            WriteU16(list, 1232);
            list.Add((byte)(optExtRcode >> 4)); // extended RCODE upper 8 bits
            list.Add(0);         // EDNS version 0
            WriteU16(list, 0);   // flags
            WriteU16(list, 0);   // RDLEN
            arCount = 1;
        }

        byte[] bytes = list.ToArray();
        Span<byte> span = bytes;
        BinaryPrimitives.WriteUInt16BigEndian(span[0..2], txId);
        ushort flags = 0x8180; // QR=1, RD=1, RA=1
        if (authoritative) flags |= 0x0400;
        if (truncated) flags |= 0x0200;
        flags = (ushort)((flags & 0xFFF0) | (rcode & 0x0F));
        BinaryPrimitives.WriteUInt16BigEndian(span[2..4], flags);
        BinaryPrimitives.WriteUInt16BigEndian(span[4..6], 1);
        BinaryPrimitives.WriteUInt16BigEndian(span[6..8], anCount);
        BinaryPrimitives.WriteUInt16BigEndian(span[8..10], 0);
        BinaryPrimitives.WriteUInt16BigEndian(span[10..12], arCount);
        return bytes;
    }

    /// <summary>Builds a wire DNS referral response delegating to a nameserver with optional A glue.</summary>
    public static byte[] BuildReferralResponse(
        ReadOnlySpan<byte> queryPacket,
        string zoneCut,
        string nsHost,
        IPAddress? glueIp = null,
        uint ttl = 3600)
    {
        ushort txId = BinaryPrimitives.ReadUInt16BigEndian(queryPacket[0..2]);
        int pos = 12;
        while (pos < queryPacket.Length && queryPacket[pos] != 0)
        {
            pos += 1 + queryPacket[pos];
        }
        int qEnd = Math.Min(queryPacket.Length, pos + 5);

        var list = new List<byte>(128);
        list.AddRange(new byte[12]);
        list.AddRange(queryPacket[12..qEnd].ToArray());

        // NS record in Authority
        byte[] zoneWire = DnsWireProtocol.TryEncodeDomainName(zoneCut).Value!;
        byte[] nsWire = DnsWireProtocol.TryEncodeDomainName(nsHost).Value!;
        list.AddRange(zoneWire);
        WriteU16(list, 2); // NS
        WriteU16(list, 1); // IN
        WriteU32(list, ttl);
        WriteU16(list, (ushort)nsWire.Length);
        list.AddRange(nsWire);

        ushort arCount = 0;
        if (glueIp is not null)
        {
            list.AddRange(nsWire);
            WriteU16(list, glueIp.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork ? (ushort)1 : (ushort)28);
            WriteU16(list, 1);
            WriteU32(list, ttl);
            byte[] ipBytes = glueIp.GetAddressBytes();
            WriteU16(list, (ushort)ipBytes.Length);
            list.AddRange(ipBytes);
            arCount = 1;
        }

        byte[] bytes = list.ToArray();
        Span<byte> span = bytes;
        BinaryPrimitives.WriteUInt16BigEndian(span[0..2], txId);
        BinaryPrimitives.WriteUInt16BigEndian(span[2..4], 0x8000); // QR=1, AA=0, NOERROR
        BinaryPrimitives.WriteUInt16BigEndian(span[4..6], 1);
        BinaryPrimitives.WriteUInt16BigEndian(span[6..8], 0);
        BinaryPrimitives.WriteUInt16BigEndian(span[8..10], 1);
        BinaryPrimitives.WriteUInt16BigEndian(span[10..12], arCount);
        return bytes;
    }

    /// <summary>Builds a wire DNS response containing a CNAME answer record.</summary>
    public static byte[] BuildCnameResponse(ReadOnlySpan<byte> queryPacket, string targetFqdn, uint ttl = 300)
    {
        ushort txId = BinaryPrimitives.ReadUInt16BigEndian(queryPacket[0..2]);
        int pos = 12;
        while (pos < queryPacket.Length && queryPacket[pos] != 0)
        {
            pos += 1 + queryPacket[pos];
        }
        int qEnd = Math.Min(queryPacket.Length, pos + 5);

        byte[] targetWire = DnsWireProtocol.TryEncodeDomainName(targetFqdn).Value!;
        var list = new List<byte>(128);
        list.AddRange(new byte[12]);
        list.AddRange(queryPacket[12..qEnd].ToArray());

        list.Add(0xC0); list.Add(0x0C);
        WriteU16(list, 5); // CNAME
        WriteU16(list, 1);
        WriteU32(list, ttl);
        WriteU16(list, (ushort)targetWire.Length);
        list.AddRange(targetWire);

        byte[] bytes = list.ToArray();
        Span<byte> span = bytes;
        BinaryPrimitives.WriteUInt16BigEndian(span[0..2], txId);
        BinaryPrimitives.WriteUInt16BigEndian(span[2..4], 0x8580); // QR=1, AA=1, RD=1, RA=1
        BinaryPrimitives.WriteUInt16BigEndian(span[4..6], 1);
        BinaryPrimitives.WriteUInt16BigEndian(span[6..8], 1);
        return bytes;
    }

    /// <summary>Builds a 24-byte RFC 8490 DSO KeepAlive acknowledgment frame matching <paramref name="txId"/>.</summary>
    public static byte[] BuildDsoKeepAliveAck(ushort txId, uint inactivityMs = 60_000, uint intervalMs = 15_000)
    {
        byte[] reply = new byte[24];
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(0, 2), txId);
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(2, 2), 0xB000); // QR=1, Opcode=6 (DSO), RCODE=0
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(12, 2), 0x0001); // TLV: KeepAlive
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(14, 2), 8);
        BinaryPrimitives.WriteUInt32BigEndian(reply.AsSpan(16, 4), inactivityMs);
        BinaryPrimitives.WriteUInt32BigEndian(reply.AsSpan(20, 4), intervalMs);
        return reply;
    }

    /// <summary>Builds a framed 2-byte length-prefixed TCP DNS message.</summary>
    public static byte[] FrameTcp(byte[] payload)
    {
        byte[] framed = new byte[2 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)payload.Length);
        payload.CopyTo(framed.AsSpan(2));
        return framed;
    }

    private static void WriteU16(List<byte> list, ushort val)
    {
        list.Add((byte)(val >> 8));
        list.Add((byte)(val & 0xFF));
    }

    private static void WriteU32(List<byte> list, uint val)
    {
        list.Add((byte)(val >> 24));
        list.Add((byte)((val >> 16) & 0xFF));
        list.Add((byte)((val >> 8) & 0xFF));
        list.Add((byte)(val & 0xFF));
    }
}
