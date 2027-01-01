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

using System.Text;

using org.GraphDefined.Vanaheimr.Hermod;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Roughtime
{

    /// <summary>
    /// Wire-format constants of RFC 10049 (Roughtime: A Protocol for Rough Time Synchronization).
    /// </summary>
    public static class RoughtimeProtocol
    {

        /// <summary>
        /// IANA-assigned port for Roughtime over both UDP and TCP (RFC 10049 § 12.1).
        /// </summary>
        public static readonly IPPort  DefaultPort               = IPPort.Parse(5319);

        /// <summary>
        /// The 8-octet magic header prefixing every Roughtime packet: ASCII <c>"ROUGHTIM"</c>
        /// (little-endian uint64 <c>0x4d49544847554f52</c>, RFC 10049 § 5 Figure 2).
        /// </summary>
        public const           UInt64  MagicHeader               = 0x4D49544847554F52UL;

        /// <summary>
        /// Length of the packet header: 8-octet magic + 4-octet uint32 message length.
        /// </summary>
        public const           Int32   PacketHeaderLength        = 12;

        /// <summary>
        /// Minimum Roughtime request message length over UDP to prevent amplification attacks
        /// (RFC 10049 § 5.1, § 9.7).
        /// </summary>
        public const           Int32   MinUdpRequestMessageBytes = 1024;

        /// <summary>
        /// Length of a Roughtime nonce (<c>NONC</c>) and chaining blind (<c>rand</c>) in octets
        /// (RFC 10049 § 5.1.2, § 8.2).
        /// </summary>
        public const           Int32   NonceLength               = 32;

        /// <summary>
        /// Length of all SHA-512-truncated hashes in Roughtime (<c>ROOT</c>, <c>PATH</c> entries,
        /// <c>SRV</c>, chained nonces): first 32 octets of SHA-512 (RFC 10049 § 5.1.4, § 5.3).
        /// </summary>
        public const           Int32   HashLength                = 32;

        /// <summary>
        /// Maximum number of version entries allowed in <c>VER</c> or <c>VERS</c> (RFC 10049 § 5.1.1, § 5.2.5).
        /// </summary>
        public const           Int32   MaxVersions               = 32;

        /// <summary>
        /// Maximum number of sibling hashes allowed in <c>PATH</c> (RFC 10049 § 5.2.4).
        /// </summary>
        public const           Int32   MaxMerklePathEntries      = 32;

        /// <summary>
        /// <c>TYPE</c> tag value identifying a request (RFC 10049 § 5.1.3).
        /// </summary>
        public const           UInt32  RequestType               = 0U;

        /// <summary>
        /// <c>TYPE</c> tag value identifying a response (RFC 10049 § 5.2.3).
        /// </summary>
        public const           UInt32  ResponseType              = 1U;

        /// <summary>
        /// Domain-separation prefix for Merkle leaf nodes: <c>H(0x00 || request_packet)</c> (RFC 10049 § 5.3).
        /// </summary>
        public const           Byte    LeafHashPrefix            = 0x00;

        /// <summary>
        /// Domain-separation prefix for internal Merkle nodes: <c>H(0x01 || left || right)</c> (RFC 10049 § 5.3).
        /// </summary>
        public const           Byte    NodeHashPrefix            = 0x01;

        /// <summary>
        /// Domain-separation prefix for <c>SRV</c>: <c>H(0xff || long_term_public_key)</c> (RFC 10049 § 5.1.4).
        /// </summary>
        public const           Byte    ServerIdPrefix            = 0xFF;

        /// <summary>
        /// Default server radius in seconds when no leap-second table is loaded (RFC 10049 § 5.2.5: at least 3 s).
        /// </summary>
        public const           UInt32  DefaultRadiusSeconds      = 3U;

        /// <summary>
        /// IANA media type for Roughtime server lists (RFC 10049 § 12.4.1).
        /// </summary>
        public const           String  ServerListMediaType       = "application/roughtime-server+json";

        /// <summary>
        /// IANA media type for Roughtime malfeasance reports (RFC 10049 § 12.4.2).
        /// </summary>
        public const           String  MalfeasanceMediaType      = "application/roughtime-malfeasance+json";

        /// <summary>
        /// Maximum accepted packet size (64 KiB, ample for SLH-DSA / hybrid PQC responses while
        /// bounding allocations from untrusted network peers).
        /// </summary>
        public const           Int32   MaxPacketSize             = 65536;

    }


    /// <summary>
    /// Roughtime message tags registered in the IANA Roughtime Tags Registry (RFC 10049 § 12.3).
    /// Values are uint32 in little-endian ASCII order.
    /// </summary>
    public static class RoughtimeTags
    {

        public const UInt32 SIG   = 0x00474953U;  // "SIG\0"
        public const UInt32 VER   = 0x00524556U;  // "VER\0"
        public const UInt32 SRV   = 0x00565253U;  // "SRV\0"
        public const UInt32 NONC  = 0x434E4F4EU;  // "NONC"
        public const UInt32 DELE  = 0x454C4544U;  // "DELE"
        public const UInt32 TYPE  = 0x45505954U;  // "TYPE"
        public const UInt32 PATH  = 0x48544150U;  // "PATH"
        public const UInt32 RADI  = 0x49444152U;  // "RADI"
        public const UInt32 PUBK  = 0x4B425550U;  // "PUBK"
        public const UInt32 MIDP  = 0x5044494DU;  // "MIDP"
        public const UInt32 SREP  = 0x50455253U;  // "SREP"
        public const UInt32 VERS  = 0x53524556U;  // "VERS"
        public const UInt32 MINT  = 0x544E494DU;  // "MINT"
        public const UInt32 ROOT  = 0x544F4F52U;  // "ROOT"
        public const UInt32 CERT  = 0x54524543U;  // "CERT"
        public const UInt32 MAXT  = 0x5458414DU;  // "MAXT"
        public const UInt32 INDX  = 0x58444E49U;  // "INDX"
        public const UInt32 ZZZZ  = 0x5A5A5A5AU;  // "ZZZZ"


        /// <summary>
        /// Format a uint32 tag into its printable ASCII representation (omitting trailing zero bytes).
        /// </summary>
        public static String ToAscii(UInt32 Tag)
        {

            Span<Byte> bytes = [
                (Byte) (Tag        & 0xFF),
                (Byte) ((Tag >> 8)  & 0xFF),
                (Byte) ((Tag >> 16) & 0xFF),
                (Byte) ((Tag >> 24) & 0xFF)
            ];

            var length = 4;
            while (length > 0 && bytes[length - 1] == 0)
                length--;

            for (var i = 0; i < length; i++)
                if (bytes[i] is < 0x20 or > 0x7E)
                    return $"0x{Tag:X8}";

            return Encoding.ASCII.GetString(bytes[..length]);

        }

    }


    /// <summary>
    /// Roughtime protocol version identifiers (RFC 10049 § 12.2 IANA Roughtime Versions Registry).
    /// </summary>
    /// <remarks>
    /// RFC 10049 § 9.5 mandates using the version number itself as the cryptographic negotiation
    /// point to avoid algorithm-confusion bugs and fragmentation. Version <c>0x00000001</c> is
    /// standard RFC 10049 v1 (Ed25519). Crypto-agile and post-quantum suites live in the official
    /// Private Use range (<c>0xC0000000</c>–<c>0xFFFFFFFF</c>) under the Vanaheimr <c>0xC04E____</c>
    /// prefix, each binding signature algorithm, hash and domain-separation context unambiguously.
    /// </remarks>
    public static class RoughtimeVersions
    {

        /// <summary>
        /// Standard RFC 10049 Version 1: Ed25519 + SHA-512/256.
        /// </summary>
        public const UInt32 V1_Ed25519              = 0x00000001U;

        /// <summary>
        /// Private-use crypto-agile suite: Ed448 (RFC 8032) + SHA-512/256.
        /// </summary>
        public const UInt32 Ed448                   = 0xC04E0001U;

        /// <summary>
        /// Private-use PQC suite: ML-DSA-44 (FIPS 204, NIST Level 2) + SHA-512/256.
        /// </summary>
        public const UInt32 MLDsa44                 = 0xC04E0011U;

        /// <summary>
        /// Private-use PQC suite: ML-DSA-65 (FIPS 204, NIST Level 3) + SHA-512/256.
        /// </summary>
        public const UInt32 MLDsa65                 = 0xC04E0012U;

        /// <summary>
        /// Private-use PQC suite: ML-DSA-87 (FIPS 204, NIST Level 5) + SHA-512/256.
        /// </summary>
        public const UInt32 MLDsa87                 = 0xC04E0013U;

        /// <summary>
        /// Private-use hybrid PQC suite: Ed25519 + ML-DSA-65 (both signatures must verify).
        /// </summary>
        public const UInt32 Hybrid_Ed25519_MLDsa65  = 0xC04E0021U;

        /// <summary>
        /// Private-use hybrid PQC suite: Ed448 + ML-DSA-87 (both signatures must verify).
        /// </summary>
        public const UInt32 Hybrid_Ed448_MLDsa87    = 0xC04E0022U;

        /// <summary>
        /// Private-use stateless hash-based PQC suite: SLH-DSA-SHA2-128s (FIPS 205) + SHA-512/256.
        /// </summary>
        public const UInt32 SlhDsaSha2_128s         = 0xC04E0031U;

    }


    /// <summary>
    /// Transport protocol for a Roughtime exchange (RFC 10049 § 5, § 8.3).
    /// </summary>
    public enum RoughtimeTransport
    {

        /// <summary>
        /// UDP datagram transport (RFC 10049 § 5, § 9.7 amplification-bounded).
        /// </summary>
        Udp,

        /// <summary>
        /// TCP stream transport (RFC 10049 § 5; recommended for large PQC/hybrid suites).
        /// </summary>
        Tcp

    }

}
