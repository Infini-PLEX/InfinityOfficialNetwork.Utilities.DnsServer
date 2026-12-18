#nullable enable

using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Text;
using InfinityOfficialNetwork.Utilities.DnsServer.Models;
using InfinityOfficialNetwork.Utilities.DnsServer.Models.RData;
using InfinityOfficialNetwork.Utilities.DnsServer.Resolution;
using Microsoft.Extensions.Logging;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Protocol;

internal static partial class DnsWireProtocol
{
    private enum WriteRrOutcome
    {
        Written,
        Overflow,
        InvalidData
    }

    /// <summary>
    /// Stateful DNS wire serializer supporting RFC 1035 domain name compression and transactional
    /// checkpoint rollback for atomic RRSet packing.
    /// </summary>
    private sealed class DnsPacketWriter
    {
        private readonly MemoryStream _stream = new();
        private readonly Dictionary<string, ushort> _compressionOffsets = new(StringComparer.Ordinal);
        private readonly List<string> _compressionKeyOrder = new();

        /// <summary>Gets the current written packet byte count.</summary>
        public int Length => (int)_stream.Position;

        /// <summary>Snapshot of stream position and compression dictionary cardinality enabling atomic RRSet rollback.</summary>
        public readonly record struct WriterCheckpoint(long StreamPos, int CompressionKeyCount);

        /// <summary>Captures a rollback checkpoint at the current stream position.</summary>
        public WriterCheckpoint CreateCheckpoint() => new(_stream.Position, _compressionKeyOrder.Count);

        /// <summary>Rewinds stream position and removes any compression pointer offsets registered after <paramref name="checkpoint"/>.</summary>
        public void RollbackTo(WriterCheckpoint checkpoint)
        {
            _stream.Position = checkpoint.StreamPos;
            _stream.SetLength(checkpoint.StreamPos);
            while (_compressionKeyOrder.Count > checkpoint.CompressionKeyCount)
            {
                int lastIdx = _compressionKeyOrder.Count - 1;
                _compressionOffsets.Remove(_compressionKeyOrder[lastIdx]);
                _compressionKeyOrder.RemoveAt(lastIdx);
            }
        }

        /// <summary>Writes <paramref name="count"/> zero bytes (used to reserve the 12-byte DNS header).</summary>
        public void WriteZeros(int count)
        {
            for (int i = 0; i < count; i++) _stream.WriteByte(0);
        }

        /// <summary>Appends a single octet to the packet stream.</summary>
        public void WriteByte(byte b) => _stream.WriteByte(b);

        /// <summary>Writes an unsigned 16-bit integer in big-endian network byte order.</summary>
        public void WriteUInt16(ushort value)
        {
            Span<byte> buf = stackalloc byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(buf, value);
            _stream.Write(buf);
        }

        /// <summary>Writes an unsigned 32-bit integer in big-endian network byte order.</summary>
        public void WriteUInt32(uint value)
        {
            Span<byte> buf = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(buf, value);
            _stream.Write(buf);
        }

        /// <summary>Writes raw payload bytes verbatim to the packet stream.</summary>
        public void WriteBytes(ReadOnlySpan<byte> bytes) => _stream.Write(bytes);

        /// <summary>Attempts to write a domain name allowing RFC 1035 compression pointers.</summary>
        public bool TryWriteDomainNameCompressed(string domainName) =>
            TryWriteDomainNameInternal(domainName, allowCompression: true);

        /// <summary>Attempts to write a domain name without emitting compression pointers (per RFC 3597 / 4034 / 9460).</summary>
        public bool TryWriteDomainNameUncompressed(string domainName) =>
            TryWriteDomainNameInternal(domainName, allowCompression: false);

        /// <summary>
        /// Attempts to encode domain labels incrementally, emitting 2-byte compression pointers when suffixes match earlier offsets &lt; 16384.
        /// </summary>
        private bool TryWriteDomainNameInternal(string domainName, bool allowCompression)
        {
            if (!DnsNameUtil.TryParseWireLabels(domainName, out byte[][] labels, out _))
            {
                return false;
            }

            if (labels.Length == 0)
            {
                _stream.WriteByte(0x00);
                return true;
            }

            for (int i = 0; i < labels.Length; i++)
            {
                string suffixKey = DnsNameUtil.BuildCanonicalSuffixKey(labels, i);
                if (allowCompression && _compressionOffsets.TryGetValue(suffixKey, out ushort existingOffset))
                {
                    WriteUInt16((ushort)(0xC000 | existingOffset));
                    return true;
                }

                long pos = _stream.Position;
                if (allowCompression && pos is >= 12 and < 16384 && !_compressionOffsets.ContainsKey(suffixKey))
                {
                    _compressionOffsets[suffixKey] = (ushort)pos;
                    _compressionKeyOrder.Add(suffixKey);
                }

                byte[] labelBytes = labels[i];
                _stream.WriteByte((byte)labelBytes.Length);
                _stream.Write(labelBytes, 0, labelBytes.Length);
            }

            _stream.WriteByte(0x00);
            return true;
        }

        /// <summary>
        /// Attempts to append a resource record while keeping total packet length within <paramref name="maxLength"/>,
        /// rolling back cleanly if the record overflows or contains an unencodable domain name.
        /// </summary>
        public WriteRrOutcome TryWriteResourceRecord(DnsResourceRecord rr, int maxLength)
        {
            WriterCheckpoint checkpoint = CreateCheckpoint();

            if (!TryWriteDomainNameCompressed(rr.Name))
            {
                RollbackTo(checkpoint);
                return WriteRrOutcome.InvalidData;
            }
            WriteUInt16(rr.Type);
            WriteUInt16(rr.RawClass);
            WriteUInt32(rr.Ttl);

            long rdLenPos = _stream.Position;
            WriteUInt16(0);
            long rdataStart = _stream.Position;

            // Dispatch RDATA serialization using strict RFC 3597 / 4034 / 9460 compression eligibility rules.
            bool encodedOk = rr.ParsedData switch
            {
                DomainTargetRecordData d when rr.Type is 2 or 3 or 4 or 5 or 7 or 8 or 9 or 12 =>
                    TryWriteDomainNameCompressed(d.TargetDomain),

                DomainTargetRecordData d =>
                    TryWriteDomainNameUncompressed(d.TargetDomain),

                TwoDomainRecordData td when rr.Type == 14 =>
                    TryWriteDomainNameCompressed(td.First) && TryWriteDomainNameCompressed(td.Second),

                TwoDomainRecordData td =>
                    TryWriteDomainNameUncompressed(td.First) && TryWriteDomainNameUncompressed(td.Second),

                PrefDomainRecordData pd when rr.Type == 15 =>
                    WriteUInt16AndName(pd.Preference, pd.TargetDomain, compressed: true),

                PrefDomainRecordData pd =>
                    WriteUInt16AndName(pd.Preference, pd.TargetDomain, compressed: false),

                SoaRecordData soa =>
                    WriteSoa(soa),

                SrvRecordData srv =>
                    WriteSrv(srv),

                NaptrRecordData naptr =>
                    WriteNaptr(naptr),

                RrsigRecordData rrsig =>
                    WriteRrsig(rrsig),

                NsecRecordData nsec =>
                    WriteNsec(nsec),

                SvcbRecordData svcb =>
                    WriteSvcb(svcb),

                _ => WriteRawRData(rr.RawRData)
            };

            if (!encodedOk)
            {
                RollbackTo(checkpoint);
                return WriteRrOutcome.InvalidData;
            }

            // Roll back cleanly if total size or RDLENGTH bounds were exceeded.
            long endPos = _stream.Position;
            if (endPos > maxLength || (endPos - rdataStart) > ushort.MaxValue)
            {
                RollbackTo(checkpoint);
                return WriteRrOutcome.Overflow;
            }

            // Backfill actual RDLENGTH at rdLenPos and restore end cursor.
            ushort rdLen = (ushort)(endPos - rdataStart);
            _stream.Position = rdLenPos;
            WriteUInt16(rdLen);
            _stream.Position = endPos;
            return WriteRrOutcome.Written;
        }

        private bool WriteUInt16AndName(ushort value, string name, bool compressed)
        {
            WriteUInt16(value);
            return compressed ? TryWriteDomainNameCompressed(name) : TryWriteDomainNameUncompressed(name);
        }

        private bool WriteSoa(SoaRecordData soa)
        {
            if (!TryWriteDomainNameCompressed(soa.MName) || !TryWriteDomainNameCompressed(soa.RName))
            {
                return false;
            }
            WriteUInt32(soa.Serial);
            WriteUInt32(soa.Refresh);
            WriteUInt32(soa.Retry);
            WriteUInt32(soa.Expire);
            WriteUInt32(soa.Minimum);
            return true;
        }

        private bool WriteSrv(SrvRecordData srv)
        {
            WriteUInt16(srv.Priority);
            WriteUInt16(srv.Weight);
            WriteUInt16(srv.Port);
            return TryWriteDomainNameUncompressed(srv.Target);
        }

        private bool WriteNaptr(NaptrRecordData naptr)
        {
            if (naptr.Flags.Length > 255 || naptr.Services.Length > 255 || naptr.Regexp.Length > 255)
            {
                return false;
            }
            WriteUInt16(naptr.Order);
            WriteUInt16(naptr.Preference);
            WriteCharString(naptr.Flags);
            WriteCharString(naptr.Services);
            WriteCharString(naptr.Regexp);
            return TryWriteDomainNameUncompressed(naptr.Replacement);
        }

        private bool WriteRrsig(RrsigRecordData rrsig)
        {
            if (rrsig.Header18.Length != 18)
            {
                return false;
            }
            WriteBytes(rrsig.Header18);
            if (!TryWriteDomainNameUncompressed(rrsig.Signer))
            {
                return false;
            }
            WriteBytes(rrsig.Signature);
            return true;
        }

        private bool WriteNsec(NsecRecordData nsec)
        {
            if (!TryWriteDomainNameUncompressed(nsec.NextDomain))
            {
                return false;
            }
            WriteBytes(nsec.TypeBitMaps);
            return true;
        }

        private bool WriteSvcb(SvcbRecordData svcb)
        {
            WriteUInt16(svcb.Priority);
            if (!TryWriteDomainNameUncompressed(svcb.Target))
            {
                return false;
            }
            WriteBytes(svcb.SvcParams);
            return true;
        }

        private bool WriteRawRData(byte[] rawRData)
        {
            WriteBytes(rawRData);
            return true;
        }

        /// <summary>Writes a 1-byte length prefix followed by raw character-string bytes.</summary>
        private void WriteCharString(byte[] bytes)
        {
            _stream.WriteByte((byte)bytes.Length);
            _stream.Write(bytes, 0, bytes.Length);
        }

        /// <summary>Materializes the packet byte array and stamps the 12-byte big-endian DNS header.</summary>
        public byte[] ToPacketWithHeader(ushort id, ushort flags, ushort qd, ushort an, ushort ns, ushort ar)
        {
            byte[] packet = _stream.ToArray();
            Span<byte> span = packet.AsSpan();
            BinaryPrimitives.WriteUInt16BigEndian(span[0..2], id);
            BinaryPrimitives.WriteUInt16BigEndian(span[2..4], flags);
            BinaryPrimitives.WriteUInt16BigEndian(span[4..6], qd);
            BinaryPrimitives.WriteUInt16BigEndian(span[6..8], an);
            BinaryPrimitives.WriteUInt16BigEndian(span[8..10], ns);
            BinaryPrimitives.WriteUInt16BigEndian(span[10..12], ar);
            return packet;
        }
    }
}
