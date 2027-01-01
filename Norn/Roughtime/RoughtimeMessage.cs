/*
 * Copyright (c) 2010-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr Norn <https://www.github.com/Vanaheimr/Norn>
 *
 * Licensed under the Affero GPL license, Version 3.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.gnu.org/licenses/agpl.html
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Roughtime
{

    /// <summary>
    /// A Roughtime tag/value map message (RFC 10049 § 4).
    /// </summary>
    /// <remarks>
    /// Tags are uint32 in strictly ascending numerical order, offsets are multiples of four in
    /// non-decreasing order, and values may be empty or nested Roughtime messages.
    /// </remarks>
    public sealed class RoughtimeMessage
    {

        #region Data

        private readonly SortedDictionary<UInt32, Byte[]> entries;

        #endregion

        #region Properties

        /// <summary>
        /// The raw (tag, value) pairs in ascending uint32 tag order.
        /// </summary>
        public IReadOnlyDictionary<UInt32, Byte[]> Entries
            => entries;

        public Int32 Count
            => entries.Count;

        #endregion

        #region Constructor(s)

        public RoughtimeMessage(IEnumerable<KeyValuePair<UInt32, Byte[]>> Entries)
        {

            entries = new SortedDictionary<UInt32, Byte[]>();

            foreach (var (tag, value) in Entries)
            {
                if (!entries.TryAdd(tag, value ?? throw new ArgumentNullException(nameof(Entries))))
                    throw new ArgumentException($"Duplicate Roughtime tag {RoughtimeTags.ToAscii(tag)} (0x{tag:X8}).", nameof(Entries));
            }

            if (entries.Count == 0)
                throw new ArgumentException("A Roughtime message must contain at least one tag (RFC 10049 § 4).", nameof(Entries));

        }

        private RoughtimeMessage(SortedDictionary<UInt32, Byte[]> Entries)
            => entries = Entries;

        #endregion


        #region Accessors

        public Boolean TryGetBytes(UInt32 Tag, [NotNullWhen(true)] out Byte[]? Value)
            => entries.TryGetValue(Tag, out Value);

        public Boolean TryGetUInt32(UInt32 Tag, out UInt32 Value)
        {
            if (entries.TryGetValue(Tag, out var bytes) && bytes.Length == 4)
            {
                Value = BinaryPrimitives.ReadUInt32LittleEndian(bytes);
                return true;
            }
            Value = 0;
            return false;
        }

        public Boolean TryGetUInt64(UInt32 Tag, out UInt64 Value)
        {
            if (entries.TryGetValue(Tag, out var bytes) && bytes.Length == 8)
            {
                Value = BinaryPrimitives.ReadUInt64LittleEndian(bytes);
                return true;
            }
            Value = 0;
            return false;
        }

        /// <summary>
        /// Parse a <c>VER</c> or <c>VERS</c> tag: 1..32 strictly ascending uint32 version numbers
        /// (RFC 10049 § 5.1.1, § 5.2.5).
        /// </summary>
        public Boolean TryGetVersionList(UInt32 Tag, [NotNullWhen(true)] out UInt32[]? Versions)
        {

            Versions = null;

            if (!entries.TryGetValue(Tag, out var bytes) ||
                bytes.Length == 0 ||
                (bytes.Length & 3) != 0)
                return false;

            var count = bytes.Length / 4;

            if (count > RoughtimeProtocol.MaxVersions)
                return false;

            var result = new UInt32[count];

            for (var i = 0; i < count; i++)
            {
                result[i] = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(i * 4, 4));
                if (i > 0 && result[i] <= result[i - 1])
                    return false;
            }

            Versions = result;
            return true;

        }

        public Boolean TryGetNestedMessage(UInt32                                  Tag,
                                           [NotNullWhen(true)] out RoughtimeMessage? Message,
                                           [NotNullWhen(true)] out Byte[]?           RawBytes,
                                           [NotNullWhen(false)] out String?          Error)
        {

            Message  = null;
            RawBytes = null;

            if (!entries.TryGetValue(Tag, out var bytes))
            {
                Error = $"Missing required nested tag {RoughtimeTags.ToAscii(Tag)}.";
                return false;
            }

            if (!TryParse(bytes, out Message, out Error))
                return false;

            RawBytes = bytes;
            return true;

        }

        #endregion

        #region Encode() / TryParse(...)

        /// <summary>
        /// Encode this message into its RFC 10049 § 4 wire representation.
        /// Every value except the last must have a length divisible by 4 so all offsets are
        /// multiples of four; the message length itself is padded to a multiple of 4 when needed?
        /// No — RFC 10049 § 4.2 requires all offsets (and in practice every value) to be multiples
        /// of 4; non-4-aligned values are rejected here rather than silently corrupted.
        /// </summary>
        public Byte[] Encode()
        {

            var n            = entries.Count;
            var headerBytes  = 4 + 4 * (n - 1) + 4 * n;
            var valuesBytes  = 0;
            var index        = 0;

            foreach (var (tag, value) in entries)
            {
                // All offsets are multiples of 4 (RFC 10049 § 4.2), so every value before the last
                // MUST have length divisible by 4.
                if (index < n - 1 && (value.Length & 3) != 0)
                    throw new InvalidOperationException($"Value of tag {RoughtimeTags.ToAscii(tag)} has length {value.Length}, which is not a multiple of 4.");

                valuesBytes += value.Length;
                index++;
            }

            var output = new Byte[headerBytes + valuesBytes];
            BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(0, 4), (UInt32) n);

            var offsetPos = 4;
            var tagPos    = 4 + 4 * (n - 1);
            var valuePos  = headerBytes;
            var running   = 0;
            index         = 0;

            foreach (var (tag, value) in entries)
            {

                if (index > 0)
                {
                    BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(offsetPos, 4), (UInt32) running);
                    offsetPos += 4;
                }

                BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(tagPos, 4), tag);
                tagPos += 4;

                value.CopyTo(output.AsSpan(valuePos));
                valuePos += value.Length;
                running  += value.Length;
                index++;

            }

            return output;

        }


        /// <summary>
        /// Parse an RFC 10049 § 4 Roughtime message. Never throws on untrusted bytes.
        /// </summary>
        public static Boolean TryParse(ReadOnlySpan<Byte>                        Data,
                                       [NotNullWhen(true)]  out RoughtimeMessage? Message,
                                       [NotNullWhen(false)] out String?           Error)
        {

            Message = null;
            Error   = null;

            if (Data.Length < 8)
            {
                Error = $"Roughtime message is too short ({Data.Length} octets).";
                return false;
            }

            var countU32 = BinaryPrimitives.ReadUInt32LittleEndian(Data[..4]);

            if (countU32 == 0)
            {
                Error = "Roughtime message has zero tags.";
                return false;
            }

            // Header length = 4 + 4*(N-1) + 4*N = 8*N. Check overflow before casting.
            if (countU32 > (UInt32) (Data.Length / 8))
            {
                Error = $"Roughtime message declares {countU32} tags, exceeding message length ({Data.Length} octets).";
                return false;
            }

            var count       = (Int32) countU32;
            var headerBytes = 8 * count;
            var valuesSpan  = Data[headerBytes..];
            var valuesLen   = valuesSpan.Length;

            var offsets     = new Int32[count];
            offsets[0]      = 0;

            for (var i = 1; i < count; i++)
            {

                var offU32 = BinaryPrimitives.ReadUInt32LittleEndian(Data.Slice(4 * i, 4));

                if ((offU32 & 3) != 0)
                {
                    Error = $"Roughtime offset[{i}] ({offU32}) is not a multiple of 4 (RFC 10049 § 4.2).";
                    return false;
                }

                if (offU32 > (UInt32) valuesLen)
                {
                    Error = $"Roughtime offset[{i}] ({offU32}) exceeds values length ({valuesLen}).";
                    return false;
                }

                var off = (Int32) offU32;

                if (off < offsets[i - 1])
                {
                    Error = $"Roughtime offsets are not in non-decreasing order at index {i} ({off} < {offsets[i - 1]}).";
                    return false;
                }

                offsets[i] = off;

            }

            var map        = new SortedDictionary<UInt32, Byte[]>();
            var tagsStart  = 4 * count;
            UInt32 prevTag = 0;

            for (var i = 0; i < count; i++)
            {

                var tag = BinaryPrimitives.ReadUInt32LittleEndian(Data.Slice(tagsStart + 4 * i, 4));

                if (i > 0 && tag <= prevTag)
                {
                    Error = tag == prevTag
                                ? $"Duplicate Roughtime tag {RoughtimeTags.ToAscii(tag)} (0x{tag:X8}) (RFC 10049 § 4.2)."
                                : $"Roughtime tags are not strictly sorted in ascending uint32 order at index {i} (0x{tag:X8} <= 0x{prevTag:X8}).";
                    return false;
                }

                prevTag = tag;

                var start = offsets[i];
                var end   = i + 1 < count ? offsets[i + 1] : valuesLen;
                map[tag]  = valuesSpan[start..end].ToArray();

            }

            Message = new RoughtimeMessage(map);
            return true;

        }

        #endregion

        #region Encoding helpers

        public static Byte[] UInt32Bytes(UInt32 Value)
        {
            var bytes = new Byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(bytes, Value);
            return bytes;
        }

        public static Byte[] UInt64Bytes(UInt64 Value)
        {
            var bytes = new Byte[8];
            BinaryPrimitives.WriteUInt64LittleEndian(bytes, Value);
            return bytes;
        }

        public static Byte[] UInt32ListBytes(IEnumerable<UInt32> Values)
        {
            var sorted = Values.Distinct().Order().ToArray();
            var bytes  = new Byte[sorted.Length * 4];
            for (var i = 0; i < sorted.Length; i++)
                BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(i * 4, 4), sorted[i]);
            return bytes;
        }

        #endregion

    }


    /// <summary>
    /// Roughtime wire packet framing: <c>"ROUGHTIM"</c> magic + uint32 length + message
    /// (RFC 10049 § 5 Figure 2).
    /// </summary>
    public static class RoughtimePacket
    {

        /// <summary>
        /// Wrap an encoded Roughtime message into its 12-octet packet header.
        /// </summary>
        public static Byte[] Encode(RoughtimeMessage Message)
            => Encode(Message.Encode());

        /// <summary>
        /// Wrap raw encoded message bytes into the RFC 10049 § 5 packet header.
        /// </summary>
        public static Byte[] Encode(ReadOnlySpan<Byte> MessageBytes)
        {

            var packet = new Byte[RoughtimeProtocol.PacketHeaderLength + MessageBytes.Length];
            BinaryPrimitives.WriteUInt64LittleEndian(packet.AsSpan(0, 8), RoughtimeProtocol.MagicHeader);
            BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(8, 4), (UInt32) MessageBytes.Length);
            MessageBytes.CopyTo(packet.AsSpan(RoughtimeProtocol.PacketHeaderLength));
            return packet;

        }


        /// <summary>
        /// Parse a complete RFC 10049 § 5 packet (exact length match for datagrams).
        /// </summary>
        public static Boolean TryParse(ReadOnlySpan<Byte>                        Packet,
                                       [NotNullWhen(true)]  out RoughtimeMessage? Message,
                                       [NotNullWhen(false)] out String?           Error)
        {

            Message = null;
            Error   = null;

            if (Packet.Length < RoughtimeProtocol.PacketHeaderLength)
            {
                Error = $"Roughtime packet is shorter than the 12-octet header ({Packet.Length} octets).";
                return false;
            }

            if (Packet.Length > RoughtimeProtocol.MaxPacketSize)
            {
                Error = $"Roughtime packet exceeds maximum allowed size ({Packet.Length} > {RoughtimeProtocol.MaxPacketSize}).";
                return false;
            }

            var magic = BinaryPrimitives.ReadUInt64LittleEndian(Packet[..8]);

            if (magic != RoughtimeProtocol.MagicHeader)
            {
                Error = $"Invalid Roughtime packet header magic 0x{magic:X16} (expected 0x{RoughtimeProtocol.MagicHeader:X16} 'ROUGHTIM').";
                return false;
            }

            var length = BinaryPrimitives.ReadUInt32LittleEndian(Packet.Slice(8, 4));

            if (length != (UInt32) (Packet.Length - RoughtimeProtocol.PacketHeaderLength))
            {
                Error = $"Roughtime packet declares message length {length}, but carries {Packet.Length - RoughtimeProtocol.PacketHeaderLength} octets.";
                return false;
            }

            return RoughtimeMessage.TryParse(Packet[RoughtimeProtocol.PacketHeaderLength..], out Message, out Error);

        }


        /// <summary>
        /// Read one framed Roughtime packet from a TCP stream (RFC 10049 § 5).
        /// Returns null on clean EOF before the header begins.
        /// </summary>
        public static async Task<Byte[]?> ReadFromStreamAsync(Stream             Stream,
                                                              Int32              MaxPacketBytes     = RoughtimeProtocol.MaxPacketSize,
                                                              CancellationToken  CancellationToken  = default)
        {

            var header = new Byte[RoughtimeProtocol.PacketHeaderLength];
            var read   = 0;

            while (read < header.Length)
            {
                var n = await Stream.ReadAsync(header.AsMemory(read), CancellationToken).ConfigureAwait(false);
                if (n == 0)
                    return read == 0 ? null : throw new EndOfStreamException("Truncated Roughtime packet header on TCP stream.");
                read += n;
            }

            var magic = BinaryPrimitives.ReadUInt64LittleEndian(header.AsSpan(0, 8));
            if (magic != RoughtimeProtocol.MagicHeader)
                throw new InvalidDataException($"Invalid Roughtime TCP header magic 0x{magic:X16}.");

            var msgLen = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(8, 4));
            if (msgLen == 0 || msgLen > (UInt32) (MaxPacketBytes - RoughtimeProtocol.PacketHeaderLength))
                throw new InvalidDataException($"Roughtime TCP message length {msgLen} out of bounds.");

            var packet = new Byte[RoughtimeProtocol.PacketHeaderLength + (Int32) msgLen];
            header.CopyTo(packet, 0);

            var offset = RoughtimeProtocol.PacketHeaderLength;
            while (offset < packet.Length)
            {
                var n = await Stream.ReadAsync(packet.AsMemory(offset), CancellationToken).ConfigureAwait(false);
                if (n == 0)
                    throw new EndOfStreamException("Truncated Roughtime packet body on TCP stream.");
                offset += n;
            }

            return packet;

        }

    }


    /// <summary>
    /// RFC 10049 § 5.3 Merkle tree, § 5.1.4 <c>SRV</c> computation, and § 8.2 chained nonce
    /// derivation — all based on SHA-512 truncated to the first 32 octets.
    /// </summary>
    public static class RoughtimeMerkleTree
    {

        /// <summary>
        /// <c>H(x)</c> of RFC 10049 § 5.3.1: first 32 octets of SHA-512(x).
        /// </summary>
        public static Byte[] Hash(ReadOnlySpan<Byte> Data)
        {
            Span<Byte> digest = stackalloc Byte[64];
            SHA512.HashData(Data, digest);
            return digest[..RoughtimeProtocol.HashLength].ToArray();
        }

        /// <summary>
        /// <c>H(0x00 || request_packet)</c> (RFC 10049 § 5.3).
        /// </summary>
        public static Byte[] HashLeaf(ReadOnlySpan<Byte> RequestPacket)
        {
            var buffer = new Byte[1 + RequestPacket.Length];
            buffer[0]  = RoughtimeProtocol.LeafHashPrefix;
            RequestPacket.CopyTo(buffer.AsSpan(1));
            return Hash(buffer);
        }

        /// <summary>
        /// <c>H(0x01 || left || right)</c> (RFC 10049 § 5.3).
        /// </summary>
        public static Byte[] HashNode(ReadOnlySpan<Byte> Left, ReadOnlySpan<Byte> Right)
        {
            Span<Byte> buffer = stackalloc Byte[1 + RoughtimeProtocol.HashLength * 2];
            buffer[0] = RoughtimeProtocol.NodeHashPrefix;
            Left. CopyTo(buffer.Slice(1,                                RoughtimeProtocol.HashLength));
            Right.CopyTo(buffer.Slice(1 + RoughtimeProtocol.HashLength, RoughtimeProtocol.HashLength));
            return Hash(buffer);
        }

        /// <summary>
        /// <c>SRV = H(0xff || long_term_public_key)</c> (RFC 10049 § 5.1.4).
        /// </summary>
        public static Byte[] ComputeServerId(ReadOnlySpan<Byte> LongTermPublicKey)
        {
            var buffer = new Byte[1 + LongTermPublicKey.Length];
            buffer[0]  = RoughtimeProtocol.ServerIdPrefix;
            LongTermPublicKey.CopyTo(buffer.AsSpan(1));
            return Hash(buffer);
        }

        /// <summary>
        /// <c>nonce = H(previous_response_packet || rand)</c> (RFC 10049 § 8.2).
        /// </summary>
        public static Byte[] DeriveChainedNonce(ReadOnlySpan<Byte> PreviousResponsePacket,
                                                ReadOnlySpan<Byte> Rand)
        {
            if (Rand.Length != RoughtimeProtocol.NonceLength)
                throw new ArgumentException($"Chaining blind must be {RoughtimeProtocol.NonceLength} octets.", nameof(Rand));

            var buffer = new Byte[PreviousResponsePacket.Length + Rand.Length];
            PreviousResponsePacket.CopyTo(buffer);
            Rand.CopyTo(buffer.AsSpan(PreviousResponsePacket.Length));
            return Hash(buffer);
        }

        /// <summary>
        /// Build a binary Merkle tree over one or more full request packets, returning the root
        /// hash and each request's <c>(Index, Path)</c> inclusion proof.
        /// </summary>
        public static (Byte[] Root, IReadOnlyList<(UInt32 Index, Byte[] Path)> Proofs) Build(IReadOnlyList<Byte[]> RequestPackets)
        {

            if (RequestPackets.Count == 0)
                throw new ArgumentException("At least one request packet is required.", nameof(RequestPackets));

            var levels = new List<Byte[][]>();
            var leaves = new Byte[RequestPackets.Count][];

            for (var i = 0; i < RequestPackets.Count; i++)
                leaves[i] = HashLeaf(RequestPackets[i]);

            levels.Add(leaves);

            var current = leaves;

            while (current.Length > 1)
            {
                // Odd node count: duplicate the last node (standard binary Merkle padding so every
                // leaf has a sibling at every level and PATH verification matches RFC 10049 § 5.3.1).
                var nextLen = (current.Length + 1) / 2;
                var next    = new Byte[nextLen][];

                for (var i = 0; i < nextLen; i++)
                {
                    var left  = current[2 * i];
                    var right = 2 * i + 1 < current.Length ? current[2 * i + 1] : left;
                    next[i]   = HashNode(left, right);
                }

                levels.Add(next);
                current = next;
            }

            var root   = current[0];
            var depth  = levels.Count - 1;
            var proofs = new (UInt32 Index, Byte[] Path)[RequestPackets.Count];

            for (var leafIdx = 0; leafIdx < RequestPackets.Count; leafIdx++)
            {
                var path = new Byte[depth * RoughtimeProtocol.HashLength];
                var idx  = leafIdx;

                for (var level = 0; level < depth; level++)
                {
                    var layer      = levels[level];
                    var siblingIdx = idx ^ 1;
                    var sibling    = siblingIdx < layer.Length ? layer[siblingIdx] : layer[idx];
                    sibling.CopyTo(path, level * RoughtimeProtocol.HashLength);
                    idx >>= 1;
                }

                proofs[leafIdx] = ((UInt32) leafIdx, path);
            }

            return (root, proofs);

        }

        /// <summary>
        /// Verify a Merkle inclusion proof per RFC 10049 § 5.3.1.
        /// </summary>
        public static Boolean VerifyPath(ReadOnlySpan<Byte>  RequestPacket,
                                         UInt32              Index,
                                         ReadOnlySpan<Byte>  Path,
                                         ReadOnlySpan<Byte>  ExpectedRoot)
        {

            if (ExpectedRoot.Length != RoughtimeProtocol.HashLength)
                return false;

            if ((Path.Length % RoughtimeProtocol.HashLength) != 0)
                return false;

            var steps = Path.Length / RoughtimeProtocol.HashLength;

            if (steps > RoughtimeProtocol.MaxMerklePathEntries)
                return false;

            var h         = HashLeaf(RequestPacket);
            var remaining = Index;

            for (var step = 0; step < steps; step++)
            {
                var sibling = Path.Slice(step * RoughtimeProtocol.HashLength, RoughtimeProtocol.HashLength);
                h           = (remaining & 1) == 0
                                  ? HashNode(h, sibling)
                                  : HashNode(sibling, h);
                remaining >>= 1;
            }

            // RFC 10049 § 5.3.1: "or if any of the remaining bits of INDX is non-zero, the algorithm fails."
            if (remaining != 0)
                return false;

            return CryptographicOperations.FixedTimeEquals(h, ExpectedRoot);

        }

    }

}
