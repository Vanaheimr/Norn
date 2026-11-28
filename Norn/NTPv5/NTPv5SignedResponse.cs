/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

using Org.BouncyCastle.Asn1.Sec;

using org.GraphDefined.Vanaheimr.Norn.NTP;
using org.GraphDefined.Vanaheimr.Norn.NTS;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.NTPv5
{

    /// <summary>
    /// The signed responses of the white paper "Secure Time Synchronization" § 2.3 in NTPv5:
    /// the request, the announcement and the signature of NTPv4, under the same types, in the
    /// framing of draft-ietf-ntp-ntpv5-10 § 7.
    /// </summary>
    /// <remarks>
    /// <para>
    /// As in NTPv4 the client asks under the NTS authenticator, the server announces under it
    /// in the first response, which is the measurement and is never signed, and the second
    /// response repeats the first and carries the signature over everything before it.
    /// </para>
    /// <para>
    /// What NTPv5 adds is that a response is exactly as long as its request (§ 10), the
    /// second one as well. So the client reserves the room the signature needs with a Padding
    /// field in its request (<see cref="Room(PublicKey)"/>), and the server puts that room
    /// after the authenticator of the first response, as Padding. The second response is the
    /// first one up to the end of its authenticator, then the signature in place of that
    /// Padding, then Padding up to the length of the request. Everything the authenticator
    /// covers is the same in both, and it is what the signature is over. A Correction (§ 7.7),
    /// which devices on the way change, is in the first response only: the second is no
    /// measurement.
    /// </para>
    /// <para>
    /// A server that has no valid key to sign with, or no room, answers the request with an
    /// announcement that no second response follows, of the same length.
    /// </para>
    /// </remarks>
    public static class NTPv5SignedResponse
    {

        #region Data

        /// <summary>
        /// The octets of the Signed Response field around its signature: the 4-octet header,
        /// the key id and the length of the signature.
        /// </summary>
        public const Int32 SignatureOverhead   = 8;

        /// <summary>
        /// The curve whose signatures are the longest that Norn signs with: the room to reserve
        /// for a key the key exchange did not name.
        /// </summary>
        public const String LongestCurve       = "secp521r1";

        #endregion


        #region Request(KeyId)

        /// <summary>
        /// The Signed Response Request: the id of the key to sign with, or
        /// <see cref="NTSRequestSignedResponseExtension.AnyKey"/>, and two octets of zero.
        /// </summary>
        public static NTPv5ExtensionField Request(UInt16 KeyId)
        {

            var value = new Byte[4];
            BinaryPrimitives.WriteUInt16BigEndian(value, KeyId);

            return new (NTPv5ExtensionTypes.SignedResponseRequest, value);

        }

        /// <summary>
        /// The key id of a Signed Response Request.
        /// </summary>
        public static Boolean TryReadRequest(NTPv5ExtensionField  Field,
                                             out UInt16           KeyId)
        {

            KeyId = 0;

            if (Field.Type != NTPv5ExtensionTypes.SignedResponseRequest || Field.Value.Length < 2)
                return false;

            KeyId = BinaryPrimitives.ReadUInt16BigEndian(Field.Value);
            return true;

        }

        #endregion

        #region Announcement(IsScheduled)

        /// <summary>
        /// The Signed Response Announcement, as long as the request it answers: its first octet
        /// 0x80 where a signed second response follows, 0 where none does.
        /// </summary>
        public static NTPv5ExtensionField Announcement(Boolean IsScheduled)

            => new (NTPv5ExtensionTypes.SignedResponseAnnouncement,
                    [ (Byte) (IsScheduled ? 0x80 : 0x00), 0, 0, 0 ]);

        /// <summary>
        /// Whether the first response announces a signed second response under its NTS
        /// authenticator. One after the authenticator could have been added by anyone, and
        /// would have the client wait for a response the server never meant to send.
        /// </summary>
        public static Boolean IsAnnounced(NTPv5Packet Response)
        {

            var fields              = Response.ExtensionFields;
            var authenticatorIndex  = IndexOfAuthenticator(Response);

            for (var index = 0; index < authenticatorIndex; index++)
                if (fields[index].Type == NTPv5ExtensionTypes.SignedResponseAnnouncement)
                    return fields[index].Value.Length >= 1 && fields[index].Value[0] == 0x80;

            return false;

        }

        #endregion

        #region MaximumSignatureLength(EllipticCurve, SignatureAlgorithm) / Room(...)

        /// <summary>
        /// The longest a signature of a key on the given curve with the given algorithm can be:
        /// two integers of the order's length in DER, or both of them side by side for an
        /// algorithm of "PLAIN-ECDSA".
        /// </summary>
        public static Int32 MaximumSignatureLength(String  EllipticCurve,
                                                   String  SignatureAlgorithm)
        {

            var bits     = SecNamedCurves.GetByName(EllipticCurve)?.N.BitLength
                               ?? SecNamedCurves.GetByName(LongestCurve).N.BitLength;

            var octets   = (bits + 7) / 8;

            if (SignatureAlgorithm.Contains("PLAIN", StringComparison.OrdinalIgnoreCase))
                return 2 * octets;

            // An INTEGER: tag, length, and one octet more where the top bit is set.
            var integer  = 2 + octets + 1;
            var content  = 2 * integer;

            return content + (content < 128 ? 2 : 3);

        }

        /// <summary>
        /// The room a signature with the given key needs in the second response, which the
        /// client reserves in its request as a Padding field of this length.
        /// </summary>
        public static Int32 Room(PublicKey PublicKey)

            => Room(MaximumSignatureLength(PublicKey.EllipticCurve, PublicKey.SignatureAlgorithm));

        /// <summary>
        /// The room a signature with the given key needs in the second response.
        /// </summary>
        public static Int32 Room(KeyPair KeyPair)

            => Room(MaximumSignatureLength(KeyPair.EllipticCurve, KeyPair.SignatureAlgorithm));

        /// <summary>
        /// The room the longest of the given keys needs, or one of <see cref="LongestCurve"/>
        /// where none is given.
        /// </summary>
        public static Int32 Room(IEnumerable<PublicKey> PublicKeys)
        {

            var keys = PublicKeys.ToArray();

            return keys.Length > 0
                       ? keys.Max(Room)
                       : Room(MaximumSignatureLength(LongestCurve, "SHA-512withECDSA"));

        }

        private static Int32 Room(Int32 SignatureLength)

            => (SignatureOverhead + SignatureLength + 3) & ~3;

        #endregion

        #region PrefixLength(Response)

        /// <summary>
        /// The length of what the signature of the second response is over: the response up
        /// to the end of its NTS authenticator. Null for a response without exactly one.
        /// </summary>
        public static Int32? PrefixLength(NTPv5Packet Response)
        {

            var authenticatorIndex = IndexOfAuthenticator(Response);

            if (authenticatorIndex < 0)
                return null;

            return NTPv5Packet.HeaderLength +
                   Response.ExtensionFields.Take(authenticatorIndex + 1).Sum(field => field.PaddedLength);

        }

        private static Int32 IndexOfAuthenticator(NTPv5Packet Response)
        {

            var fields = Response.ExtensionFields;
            var found  = -1;

            for (var index = 0; index < fields.Count; index++)
            {
                if (fields[index].Type == NTPv5ExtensionTypes.NTSAuthenticator)
                {
                    if (found >= 0)
                        return -1;

                    found = index;
                }
            }

            return found;

        }

        #endregion

        #region SecondResponse(FirstResponse, PrefixLength, KeyPair, Length)

        /// <summary>
        /// The signed second response: the first one up to the end of its authenticator, the
        /// signature over that with the given key, and Padding up to the given length. Null
        /// where the signature does not fit, which the room reserved for the key rules out.
        /// </summary>
        /// <param name="FirstResponse">The first response as it was sent.</param>
        /// <param name="PrefixLength">Where its authenticator ends.</param>
        /// <param name="KeyPair">The key to sign with.</param>
        /// <param name="Length">The length of the request, which the second response has, too.</param>
        public static Byte[]? SecondResponse(ReadOnlySpan<Byte>  FirstResponse,
                                             Int32               PrefixLength,
                                             KeyPair             KeyPair,
                                             Int32               Length)
        {

            var prefix     = FirstResponse[..PrefixLength].ToArray();
            var signature  = NTSSignedResponseExtension.Sign(KeyPair, prefix);

            var value      = new Byte[4 + signature.Signature.Length];
            BinaryPrimitives.WriteUInt16BigEndian(value,          signature.KeyId);
            BinaryPrimitives.WriteUInt16BigEndian(value.AsSpan(2), (UInt16) signature.Signature.Length);
            signature.Signature.CopyTo(value, 4);

            var field      = new NTPv5ExtensionField(NTPv5ExtensionTypes.SignedResponse, value);
            var padding    = Length - PrefixLength - field.PaddedLength;

            if (padding < 0 || padding is > 0 and < 4)
                return null;

            var response   = new Byte[Length];

            prefix.CopyTo(response, 0);
            field.WriteTo(response.AsSpan(PrefixLength));

            if (padding > 0)
                NTPv5ExtensionField.Padding(padding).WriteTo(response.AsSpan(PrefixLength + field.PaddedLength));

            return response;

        }

        #endregion

        #region TryReadSecondResponse(Second, FirstResponse, PrefixLength, out KeyId, out Signature, out ErrorResponse)

        /// <summary>
        /// Read a second response: it begins with the first one up to the end of its
        /// authenticator, and the field right after is the signature.
        /// </summary>
        /// <param name="Second">The datagram that may be the second response.</param>
        /// <param name="FirstResponse">The first response.</param>
        /// <param name="PrefixLength">Where the authenticator of the first response ends.</param>
        /// <param name="KeyId">The id of the key the signature names.</param>
        /// <param name="Signature">The signature.</param>
        /// <param name="ErrorResponse">Why it is not a second response.</param>
        public static Boolean TryReadSecondResponse(ReadOnlySpan<Byte>                Second,
                                                    ReadOnlySpan<Byte>                FirstResponse,
                                                    Int32                             PrefixLength,
                                                    out UInt16                        KeyId,
                                                    [NotNullWhen(true)]  out Byte[]?  Signature,
                                                    [NotNullWhen(false)] out String?  ErrorResponse)
        {

            KeyId      = 0;
            Signature  = null;

            if (Second.Length < PrefixLength + SignatureOverhead ||
                !Second[..PrefixLength].SequenceEqual(FirstResponse[..PrefixLength]))
            {
                ErrorResponse = "It does not begin with the first response up to the end of its authenticator!";
                return false;
            }

            var type    = (NTPv5ExtensionTypes) BinaryPrimitives.ReadUInt16BigEndian(Second[PrefixLength..]);
            var length  = BinaryPrimitives.ReadUInt16BigEndian(Second[(PrefixLength + 2)..]);

            if (type != NTPv5ExtensionTypes.SignedResponse)
            {
                ErrorResponse = $"The field after the authenticator is of type 0x{(UInt16) type:x4}, not the signature!";
                return false;
            }

            if (length < SignatureOverhead || PrefixLength + length > Second.Length)
            {
                ErrorResponse = $"The signature field claims a length of {length} octets!";
                return false;
            }

            KeyId               = BinaryPrimitives.ReadUInt16BigEndian(Second[(PrefixLength + 4)..]);
            var signatureLength = BinaryPrimitives.ReadUInt16BigEndian(Second[(PrefixLength + 6)..]);

            if (signatureLength != length - SignatureOverhead)
            {
                ErrorResponse = $"The signature field of {length} octets says its signature is {signatureLength} long!";
                return false;
            }

            Signature      = Second.Slice(PrefixLength + SignatureOverhead, signatureLength).ToArray();
            ErrorResponse  = null;
            return true;

        }

        #endregion

    }

}
