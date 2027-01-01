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

using org.GraphDefined.Vanaheimr.Illias;
using System.Diagnostics.CodeAnalysis;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.NTS
{

    /// <summary>
    /// Network Time Security Key Establishment (NTS-KE) record extension methods.
    /// </summary>
    public static class NTSKERecordExtensions
    {

        /// <summary>
        /// Convert the given NTS-KE records to a byte array.
        /// </summary>
        /// <param name="NTSKERecords">An enumeration of NTS-KE records.</param>
        public static Byte[] ToByteArray(this IEnumerable<NTSKE_Record> NTSKERecords)
        {

            using var ms = new MemoryStream();

            foreach (var ntsKERecord in NTSKERecords)
            {
                var recordBytes = ntsKERecord.ToByteArray();
                ms.Write(recordBytes, 0, recordBytes.Length);
            }

            return ms.ToArray();

        }

    }


    /// <summary>
    /// The Network Time Security Key Establishment (NTS-KE) record (RFC 8915).
    /// </summary>
    /// <param name="IsCritical">Whether an unrecognized record must cause an error.</param>
    /// <param name="Type">The type of the record.</param>
    /// <param name="Body">The optional data of the record.</param>
    public class NTSKE_Record
    {

        #region Properties

        /// <summary>
        /// Whether an unrecognized record must cause an error.
        /// </summary>
        public Boolean            IsCritical    { get; }

        /// <summary>
        /// The type of the record.
        /// </summary>
        public NTSKE_RecordTypes  Type          { get; }

        /// <summary>
        /// The data of the record.
        /// </summary>
        public Byte[]             Body          { get; }

        /// <summary>
        /// Length of the record data.
        /// </summary>
        public UInt16             Length        { get; }

        #endregion

        #region Constructor(s)

        public NTSKE_Record(Boolean            IsCritical,
                            NTSKE_RecordTypes  Type,
                            Byte[]?            Body   = null)
        {

            if ((UInt16) Type > 0x7FFF)
                throw new ArgumentOutOfRangeException(nameof(Type), $"NTS-KE record type {(UInt16) Type} exceeds the 15-bit record type field (0..32767)!");

            var body = Body ?? [];

            if (body.Length > UInt16.MaxValue)
                throw new ArgumentOutOfRangeException(nameof(Body), $"NTS-KE record body length ({body.Length}) exceeds the 16-bit maximum of {UInt16.MaxValue} bytes!");

            this.IsCritical  = IsCritical;
            this.Type        = Type;
            this.Body        = body;
            this.Length      = (UInt16) body.Length;

        }

        #endregion


        #region TryParse(Buffer, out NTSKERecords, out ErrorResponse)

        // NTS-KE Client Request
        // 8001 0002 0000
        // 8004 0002 000f
        // 8000 0000

        // NTS-KE Server Response
        // 8001 0002 0000
        // 8004 0002 000f
        // 0005 0064 e157c67c54f94390fbb930a259d5438e5bd89c18c0e3c5e0d18c0c4a72741e7d634d1a06ae5539805515b03aa756462ca77f479fb368d026dcebf0af426b073936506ae693f169327c5a5eba8b7f4254c9dd382aea59fa1f7dd47a681d4105316ef63153
        // 0005 0064 e157c67c932d10869d717e0b9c864d07faa7478f55e64e3bfea56448dc8f72d57172db5428bb2a4b2f7aa9d32fe3b2c31134e3113aa36c5ce0b618a9634463653960fe672c78bf5846c6f16b34cc20246fd0a11625af9085a159b07851454f0241e3828a
        // 0005 0064 e157c67c6113c3776e098e743a8aecffce82e880496daccaaf9440a494157d82be894a03c59f5cd6bfc0b93145367400e00db6d334c912184a03eecbd1db14bf1f26e7fb12556dc7ff8e0dde49972de5db2c4825f323ba668e5c36419694771446654746
        // 0005 0064 e157c67c22aedc90c00997fbeb508f6e6923460fc5130036f13d807da55910fa8d9ad7b24d4636dd822b59e5df274c380536c5d0080561cca3758eda5015422b9857b89e3cf3f075242bc25ae6725c779ede7a006617f2959380da32b2b44ff32499db59
        // 0005 0064 e157c67c8cb8afc1a79c90a0bd88e7d3ea24fa8182cdc750e37ac4f6f515302b10cdfdf972845221fe86f409ac225841c5404f360c6f680fe50f7c91bc2dde900f0741cc198d6073963316ea9400f4881c6c359cf6524ed09d98829bc862dbfda137e1fc
        // 0005 0064 e157c67cac5362c0d8e4d8f043557871eed408ac4eb361f39ff6aa5c12f11563584e8103e1351cf2a4672845fc5bed6128e2ffb54a5bc402cb3f1f7c09b69ab35ffe096072d5767722d011c8a60ca9fe1963f68c5887f163b5430af96e22aa62943fe29d
        // 0005 0064 e157c67c8869d5681d34853d66b1f41147650aaf0d33c0979b7f0aa1a99259674035913ea10585923a7f468b4a1e7d1e0c300e6e476c09e2ff93a0fa4161696b32c6f7e84e58866be6aa8a42fbad4bb1d4af15d0dd6a04c4a43a2f31bc6f633e6140e528
        // 0005 0064 e157c67c6995cfd339caeca4c4deb45f8ffdbb6a10b56f62c5e34dc2a2868e05e1376b44b22904f0f23070cabcdf6d70b4d5a2170aef53acae00edb1ee37bb50368e140593022582ea50c8149afa4a64cf1451168700ba94b8a2722c45be3f72f18ff74e
        // 8000 0000

        /// <summary>
        /// Try to parse the NTS-KE response records.
        /// </summary>
        /// <param name="Buffer">The raw NTS-KE data from the server.</param>
        /// <param name="NTSKERecords">The parsed NTS-KE records.</param>
        /// <param name="ErrorResponse">An optional error message.</param>
        public static Boolean TryParse(Byte[]                                               Buffer,
                                       [NotNullWhen(true)]  out IEnumerable<NTSKE_Record>?  NTSKERecords,
                                       [NotNullWhen(false)] out String?                     ErrorResponse)
        {

            ErrorResponse  = null;
            NTSKERecords   = [];

            var records    = new List<NTSKE_Record>();
            var offset     = 0;

            while (offset + 4 <= Buffer.Length)
            {

                // 16 bits: [CriticalBit (1) + RecordType (15)]
                // 16 bits: BodyLength (big-endian)
                // Body:    [BodyLength bytes]

                var critical    =                       (Buffer[offset] & 0x80) != 0;
                var type        = (NTSKE_RecordTypes) (((Buffer[offset] & 0x7F) << 8) | Buffer[offset + 1]);
                var bodyLength  = (UInt16)             ((Buffer[offset +2 ]     << 8) | Buffer[offset + 3]);
                offset += 4;

                if (offset + bodyLength > Buffer.Length)
                {
                    ErrorResponse = "NTS-KE record claims more body bytes than available!";
                    return false;
                }

                var body = new Byte[bodyLength];
                Array.Copy(Buffer, offset, body, 0, bodyLength);
                offset += bodyLength;

                records.Add(
                    type switch
                    {

                        NTSKE_RecordTypes.EndOfMessage
                            => new NTSKERecords.EndOfMessage(
                                   critical,
                                   body
                               ),

                        NTSKE_RecordTypes.NTSNextProtocolNegotiation
                            => new NTSKERecords.NTSNextProtocolNegotiation(
                                   critical,
                                   body
                               ),

                        NTSKE_RecordTypes.Error
                            => new NTSKERecords.Error(
                                   critical,
                                   body
                               ),

                        NTSKE_RecordTypes.Warning
                            => new NTSKERecords.Warning(
                                   critical,
                                   body
                               ),

                        NTSKE_RecordTypes.AEADAlgorithmNegotiation
                            => new NTSKERecords.AEADAlgorithmNegotiation(
                                   critical,
                                   body
                               ),

                        NTSKE_RecordTypes.NewCookieForNTPv4
                            => new NTSKERecords.NewCookieForNTPv4(
                                   critical,
                                   body
                               ),

                        NTSKE_RecordTypes.NTPv4ServerNegotiation
                            => new NTSKERecords.NTPv4ServerNegotiation(
                                   critical,
                                   body
                               ),

                        NTSKE_RecordTypes.NTPv4PortNegotiation
                            => new NTSKERecords.NTPv4PortNegotiation(
                                   critical,
                                   body
                               ),


                        // Vendor Extensions
                        NTSKE_RecordTypes.NTSRequestPublicKey
                            => new NTSKERecords.NTSRequestPublicKey(
                                   critical,
                                   body
                               ),

                        NTSKE_RecordTypes.NTSPublicKey
                            => new NTSKERecords.NTSPublicKey(
                                   critical,
                                   body
                               ),

                        NTSKE_RecordTypes.SSHKeyBinding
                            => new NTSKERecords.SSHKeyBinding(
                                   critical,
                                   body
                               ),


                        _   => new NTSKE_Record(
                                   critical,
                                   type,
                                   body
                               )

                    }

                );

            }

            // One to three octets are the beginning of a record, and its header takes four.
            if (offset < Buffer.Length)
            {
                ErrorResponse = $"NTS-KE message ends {Buffer.Length - offset} octet(s) into the header of a record!";
                return false;
            }

            NTSKERecords = records;
            return true;

        }

        #endregion

        #region ToByteArray()

        public Byte[] ToByteArray()
        {

            var data = new Byte[4 + Body.Length];

            // 16 bits: [CriticalBit (1) + RecordType (15)]
            var typeField = (UInt16) ((IsCritical ? 0x8000 : 0x0000) | (UInt16) Type);
            data[0] = (Byte) (typeField >> 8);
            data[1] = (Byte) (typeField & 0xFF);

            // 16 bits: BodyLength (big-endian)
            data[2] = (Byte) (Body.Length >> 8);
            data[3] = (Byte) (Body.Length & 0xFF);

            // Copy body
            Buffer.BlockCopy(Body, 0, data, 4, Body.Length);

            return data;

        }

        #endregion


        #region Static methods

        /// <summary>
        /// The end of the message
        /// </summary>
        public static NTSKE_Record  EndOfMessage
            => new NTSKERecords.EndOfMessage(
                   true
               );

        /// <summary>
        /// NTS Next Protocol Negotiation
        /// </summary>
        public static NTSKE_Record  NTSNextProtocolNegotiation
            => new NTSKERecords.NTSNextProtocolNegotiation(
                   true,
                   [0x00, 0x00]
               );

        /// <summary>
        /// NTS Next Protocol Negotiation carrying the given protocol IDs.
        ///
        /// An empty list is how a server says it supports none of the protocols the client
        /// offered — RFC 8915 § 4.1.2 allows the response list to be empty, and requires that
        /// whatever it does contain be a subset of the request's.
        /// </summary>
        /// <param name="ProtocolIds">The protocol IDs, most preferred first.</param>
        public static NTSKE_Record  NextProtocolNegotiation(params UInt16[] ProtocolIds)

            => new NTSKERecords.NTSNextProtocolNegotiation(
                   true,
                   ToNetworkByteOrder(ProtocolIds)
               );

        /// <summary>
        /// NTS AEAD Algorithm Negotiation carrying the given algorithm IDs.
        ///
        /// An empty list is how a server says it supports none of the algorithms offered
        /// (RFC 8915 § 4.1.5).
        /// </summary>
        /// <param name="Algorithms">The AEAD algorithms, most preferred first.</param>
        public static NTSKE_Record  AEADAlgorithmNegotiation(IEnumerable<AEADAlgorithms> Algorithms)

            => new NTSKERecords.AEADAlgorithmNegotiation(
                   true,
                   ToNetworkByteOrder([.. Algorithms.Select(algorithm => (UInt16) algorithm)])
               );

        /// <summary>
        /// NTS Error carrying one of the RFC 8915 § 4.1.3 error codes.
        ///
        /// The body is a two-octet code, not text: a peer has to be able to act on it, and
        /// § 4.1.3 defines exactly three values.
        /// </summary>
        /// <param name="ErrorCode">The error code.</param>
        public static NTSKE_Record  Error(NTSKEErrorCodes ErrorCode)

            => new NTSKERecords.Error(
                   true,
                   ToNetworkByteOrder((UInt16) ErrorCode)
               );

        /// <summary>
        /// NTS Error carrying a free-text message.
        /// </summary>
        /// <param name="IsCritical">Whether an unrecognized record must cause an error.</param>
        /// <param name="ErrorMessage">The error message.</param>
        [Obsolete("RFC 8915 § 4.1.3 defines the Error body as a two-octet code; use Error(NTSKEErrorCodes).")]
        public static NTSKE_Record  Error(String   ErrorMessage,
                                          Boolean  IsCritical   = true)

            => new NTSKERecords.Error(
                   IsCritical,
                   ErrorMessage
               );


        private static Byte[] ToNetworkByteOrder(params UInt16[] Values)
        {

            var bytes = new Byte[Values.Length * 2];

            for (var i = 0; i < Values.Length; i++)
            {
                bytes[i * 2]     = (Byte) (Values[i] >> 8);
                bytes[i * 2 + 1] = (Byte)  Values[i];
            }

            return bytes;

        }

        /// <summary>
        /// NTS Warning
        /// </summary>
        /// <remarks>
        /// RFC 8915 § 4.1.4: "Its body is exactly two octets long, consisting of an unsigned
        /// 16-bit integer in network byte order, denoting a warning code. The Critical Bit
        /// MUST be set." The body is therefore a code and never a message — and the memo
        /// defines no codes, nor has IANA assigned any since, so a client receiving one of
        /// these has no option but to abandon the key exchange.
        /// </remarks>
        /// <param name="WarningCode">The warning code.</param>
        public static NTSKE_Record  Warning(UInt16 WarningCode)

            => new NTSKERecords.Warning(
                   true,
                   ToNetworkByteOrder(WarningCode)
               );

        /// <summary>
        /// NTS AEAD Algorithm Negotiation
        /// </summary>
        /// <param name="Algorithm">The optional AEAD algorithm to be negotiated (default: AES-SIV-CMAC-256).</param>
        public static NTSKE_Record  AEADAlgorithmNegotiation(AEADAlgorithms Algorithm = AEADAlgorithms.AES_SIV_CMAC_256)

            => new NTSKERecords.AEADAlgorithmNegotiation(
                   true,
                   Algorithm
               );

        /// <summary>
        /// Compliant AES-128-GCM-SIV Exporter Context (IANA record type 1024): this peer derives
        /// the § 5.1 keys for algorithm 30 the way the RFC says, rather than the way chrony does.
        /// </summary>
        /// <remarks>
        /// Empty-bodied and never critical. A peer that has not heard of the record must ignore
        /// it and carry on with chrony's context, which is the whole point — marking it critical
        /// would turn a negotiation into a demand and fail the key exchange outright against
        /// every implementation that predates it.
        /// </remarks>
        public static NTSKE_Record  CompliantAES128GCMSIVExporterContext()

            => new (
                   false,
                   NTSKE_RecordTypes.CompliantAES128GCMSIVExporterContext,
                   []
               );

        /// <summary>
        /// NTS New Cookie for NTPv4
        /// </summary>
        /// <param name="NTSCookie">The new NTS cookie.</param>
        /// <param name="IsCritical">Whether the record is critical.</param>
        public static NTSKE_Record  NewCookieForNTPv4(NTSCookie  NTSCookie,
                                                      Boolean    IsCritical   = false)

            => new NTSKERecords.NewCookieForNTPv4(
                   IsCritical,
                   NTSCookie
               );

        /// <summary>
        /// NTS NTPv4 Server Negotiation
        /// </summary>
        /// <param name="ServerInformation">The NTP server information.</param>
        public static NTSKE_Record  NTPv4ServerNegotiation(Byte[] ServerInformation)

            => new NTSKERecords.NTPv4ServerNegotiation(
                   true,
                   ServerInformation
               );

        /// <summary>
        /// NTS NTPv4 Port Negotiation
        /// </summary>
        /// <param name="PortInformation">The NTP port information.</param>
        public static NTSKE_Record  NTPv4PortNegotiation(Byte[] PortInformation)

            => new NTSKERecords.NTPv4PortNegotiation(
                   true,
                   PortInformation
               );


        // Vendor Extensions

        /// <summary>
        /// NTS Request Public Key
        /// </summary>
        public static NTSKE_Record  NTSRequestPublicKey()

            => new NTSKERecords.NTSRequestPublicKey(
                   false
               );

        /// <summary>
        /// NTS Public Key
        /// </summary>
        /// <param name="PublicKey">The public key.</param>
        public static NTSKE_Record  NTSPublicKey(PublicKey PublicKey)

            => new NTSKERecords.NTSPublicKey(
                   false,
                   PublicKey.ToByteArray()
               );

        /// <summary>
        /// SSH Key Binding of a request: the methods the client offers, most preferred first, each
        /// as an entry of its id and the data length 0 - neither method takes data from the client.
        /// </summary>
        /// <remarks>
        /// Critical, unlike the vendor extensions above: a server that does not know it has no
        /// keys to give, and must say so rather than carry on.
        /// </remarks>
        /// <param name="Methods">The offered methods, most preferred first.</param>
        public static NTSKE_Record  SSHKeyBindingRequest(params SSHKeyBindingMethods[] Methods)

            => new NTSKERecords.SSHKeyBinding(
                   true,
                   [.. Methods.SelectMany(method => (Byte[]) [ (Byte) ((UInt16) method >> 8), (Byte) method, 0x00, 0x00 ])]
               );

        /// <summary>
        /// SSH Key Binding of a response: the method the server selected, and its data.
        /// </summary>
        /// <param name="Method">The selected method.</param>
        /// <param name="MethodData">The nonce of <see cref="SSHKeyBindingMethods.Exporter"/>, or the secret of <see cref="SSHKeyBindingMethods.Transport"/>.</param>
        public static NTSKE_Record  SSHKeyBindingResponse(SSHKeyBindingMethods  Method,
                                                          Byte[]                MethodData)

            => new NTSKERecords.SSHKeyBinding(
                   true,
                   [.. ToNetworkByteOrder((UInt16) Method), .. MethodData]
               );

        #endregion


        #region (override) ToString()

        /// <summary>
        /// Return a text representation of this object.
        /// </summary>
        public override String ToString()

            => Type is NTSKE_RecordTypes.NewCookieForNTPv4 or NTSKE_RecordTypes.SSHKeyBinding
                   ? $"{Type.Description()} ({Type}, {(IsCritical ? "critical" : "non critical")}, Length={Body.Length}, Body=<redacted>)"
                   : $"{Type.Description()} ({Type}, {(IsCritical ? "critical" : "non critical")}, Length={Body.Length}, Body=[{BitConverter.ToString(Body)}])";

        #endregion

    }

}
