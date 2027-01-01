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

using org.GraphDefined.Vanaheimr.Norn.NTP;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.NTS
{

    /// <summary>
    /// Semantic validation for parsed NTP/NTS responses.
    /// </summary>
    public static class NTSResponseValidator
    {

        public static readonly TimeSpan  DefaultMaxRootDelay       = TimeSpan.FromSeconds(10);

        public static readonly TimeSpan  DefaultMaxRootDispersion  = TimeSpan.FromSeconds(10);

        #region Validate(Response, Request = null, ExpectedUniqueId = null, NTSKey = null, RequireNTS = true, ...)

        /// <summary>
        /// Check a response that was parsed.
        /// </summary>
        /// <param name="Response">The response.</param>
        /// <param name="Request">The request it answers.</param>
        /// <param name="ExpectedUniqueId">The Unique Identifier of the request, by default the one in it.</param>
        /// <param name="NTSKey">The S2C key.</param>
        /// <param name="RequireNTS">Whether the response has to be authenticated.</param>
        /// <param name="IsReplay">Whether it was accepted before.</param>
        /// <param name="MaxRootDelay">The largest root delay to accept.</param>
        /// <param name="MaxRootDispersion">The largest root dispersion to accept.</param>
        /// <param name="Interleaved">Whether it is in the interleaved mode of RFC 9769.</param>
        /// <param name="Elapsed">How long the exchange took by the stopwatch, from before the request was sent. Without it nobody can tell whether the server claims to have held the request for longer.</param>
        /// <param name="Completed">The measurement of the previous exchange, which an interleaved response completes.</param>
        /// <param name="ContradictsCertificate">Whether the time in it is one at which the certificate of the key exchange was not valid.</param>

        public static NTSResponseValidationResult Validate(NTPResponse  Response,
                                                           NTPRequest?  Request           = null,
                                                           Byte[]?      ExpectedUniqueId  = null,
                                                           Byte[]?      NTSKey            = null,
                                                           Boolean      RequireNTS        = true,
                                                           Boolean      IsReplay          = false,
                                                           TimeSpan?    MaxRootDelay      = null,
                                                           TimeSpan?    MaxRootDispersion = null,
                                                           Boolean      Interleaved       = false,
                                                           TimeSpan?    Elapsed           = null,
                                                           InterleavedMeasurement?  Completed = null,
                                                           Boolean      ContradictsCertificate = false)
        {

            var errors        = new List<(NTSQueryErrorCategory Category, String Message)>();
            var expectedUid   = ExpectedUniqueId ?? Request?.UniqueIdentifier();
            var maxRootDelay  = MaxRootDelay      ?? DefaultMaxRootDelay;
            var maxRootDisp   = MaxRootDispersion ?? DefaultMaxRootDispersion;

            void Add(NTSQueryErrorCategory Category, String Message)
                => errors.Add((Category, Message));


            #region NTP sanity checks

            if (Response.Mode != 4)
                Add(NTSQueryErrorCategory.Protocol, $"NTP response mode must be server (4), but was {Response.Mode}.");

            if (Response.VN != 4)
                Add(NTSQueryErrorCategory.Protocol, $"NTP response version must be 4 for NTS/NTPv4, but was {Response.VN}.");

            if (Response.Stratum == 0)
                Add(NTSQueryErrorCategory.KissOfDeath,
                    $"NTP server returned Kiss-o'-Death '{Response.ReferenceIdentifier.ToString(Response.Stratum)}'.");

            else if (Response.Stratum >= 16)
                Add(NTSQueryErrorCategory.Protocol, $"NTP response stratum {Response.Stratum} is not usable for synchronization.");

            if (Response.LI == 3)
                Add(NTSQueryErrorCategory.Protocol, "NTP response leap indicator announces an unsynchronized clock.");

            if (IsReplay)
                Add(NTSQueryErrorCategory.Protocol, "NTP response transmit timestamp was already accepted before and looks like a duplicate/replay.");

            // RFC 5905's bogus-packet test, as modified by RFC 9769 § 2: "The check for bogus
            // packets compares the origin timestamp with both transmit and receive timestamps
            // from the request. If the origin timestamp is equal to the transmit timestamp, the
            // response is in the basic mode. If the origin timestamp is equal to the receive
            // timestamp, the response is in the interleaved mode."
            //
            // Which of the two it matched has already been decided by the caller; all that is
            // left here is to insist it matched one of them.
            if (Request?.TransmitTimestamp is not null &&
                Response.OriginateTimestamp != (Interleaved
                                                    ? Request.ReceiveTimestamp
                                                    : Request.TransmitTimestamp.Value))
                Add(NTSQueryErrorCategory.Protocol,
                    Interleaved
                        ? "NTP response originate timestamp does not match the request receive timestamp."
                        : "NTP response originate timestamp does not match the request transmit timestamp.");

            if (Response.Stratum > 0 &&
                Response.ReferenceTimestamp == 0)
                Add(NTSQueryErrorCategory.Protocol, "NTP response reference timestamp is zero.");

            if (Response.ReceiveTimestamp == 0)
                Add(NTSQueryErrorCategory.Protocol, "NTP response receive timestamp is zero.");

            if (!Response.TransmitTimestamp.HasValue ||
                Response.TransmitTimestamp.Value == 0)
                Add(NTSQueryErrorCategory.Protocol, "NTP response transmit timestamp is zero.");

            // Only in the basic mode. An interleaved response carries the transmit timestamp of
            // the *previous* response, which necessarily predates the receive timestamp beside
            // it — so this check, correct as it is for an ordinary response, rejects every
            // conformant interleaved one.
            //
            // By their difference as a signed number and not as the numbers they are: a server
            // that receives a request right before the rollover of 2036 and answers it right
            // after has a transmit timestamp that is next to nothing, and later all the same.
            if (!Interleaved &&
                Response.TransmitTimestamp.HasValue &&
                (Int64) unchecked(Response.TransmitTimestamp.Value - Response.ReceiveTimestamp) < 0)
                Add(NTSQueryErrorCategory.Protocol, "NTP response receive timestamp is later than its transmit timestamp.");

            // The same of an interleaved response is about the previous exchange, whose transmit
            // timestamp has only now arrived.
            var held     = Interleaved
                               ? Completed?.Held
                               : Plausibility.Between(Response.ReceiveTimestamp, Response.TransmitTimestamp ?? 0);
            var elapsed  = Interleaved
                               ? Completed?.Elapsed
                               : Elapsed;

            if (held is TimeSpan claimed &&
               (claimed > TimeSpan.Zero || Interleaved) &&
                Response.ReceiveTimestamp  != 0         &&
                Response.TransmitTimestamp is not (null or 0) &&
                Plausibility.IsImpossibleHold(claimed, elapsed))
                Add(NTSQueryErrorCategory.Protocol,
                    claimed > TimeSpan.Zero
                        ? $"NTP response claims that the server held the request for {claimed.TotalSeconds:0.######}s of an exchange that took {elapsed?.TotalSeconds:0.######}s, which is a round-trip delay below zero."
                        : $"NTP response claims that the server sent its previous response {-claimed.TotalSeconds:0.######}s before it received the request for it.");

            if (Response.Stratum > 0             &&
                Response.ReferenceTimestamp != 0 &&
                Plausibility.IsSetInTheFuture(Response.ReferenceTimestamp,
                                              Interleaved
                                                  ? Response.ReceiveTimestamp
                                                  : Response.TransmitTimestamp ?? 0))
                Add(NTSQueryErrorCategory.Protocol, "NTP response reference timestamp is later than its transmit timestamp.");

            if (ContradictsCertificate)
                Add(NTSQueryErrorCategory.Protocol, "NTP response gives a time outside the validity period of the server's certificate.");

            var rootDelaySeconds      = Response.RootDelay      / 65536.0;
            var rootDispersionSeconds = Response.RootDispersion / 65536.0;

            if (rootDelaySeconds > maxRootDelay.TotalSeconds)
                Add(NTSQueryErrorCategory.Protocol, $"NTP response root delay {rootDelaySeconds:0.######}s exceeds the accepted maximum {maxRootDelay.TotalSeconds:0.######}s.");

            if (rootDispersionSeconds > maxRootDisp.TotalSeconds)
                Add(NTSQueryErrorCategory.Protocol, $"NTP response root dispersion {rootDispersionSeconds:0.######}s exceeds the accepted maximum {maxRootDisp.TotalSeconds:0.######}s.");

            #endregion


            #region NTS checks

            if (RequireNTS)
            {

                if (NTSKey is null || NTSKey.Length == 0)
                    Add(NTSQueryErrorCategory.NTSAuthentication, "Missing S2C key for NTS response validation.");

                var uniqueIdentifiers = Response.Extensions.
                                            OfType<UniqueIdentifierExtension>().
                                            ToArray();

                if (uniqueIdentifiers.Length != 1)
                    Add(NTSQueryErrorCategory.NTSAuthentication, $"NTS response must contain exactly one Unique Identifier extension, but contained {uniqueIdentifiers.Length}.");

                else
                {

                    var uniqueIdentifier = uniqueIdentifiers[0];

                    if (expectedUid is not null &&
                        !uniqueIdentifier.Value.SequenceEqual(expectedUid))
                        Add(NTSQueryErrorCategory.NTSAuthentication, "NTS response Unique Identifier does not match the request.");

                    if (!uniqueIdentifier.Authenticated)
                        Add(NTSQueryErrorCategory.NTSAuthentication, "NTS response Unique Identifier was not authenticated.");

                    if (uniqueIdentifier.Encrypted)
                        Add(NTSQueryErrorCategory.NTSAuthentication, "NTS response Unique Identifier must not be encrypted.");

                }

                var authenticators = Response.Extensions.
                                         OfType<AuthenticatorAndEncryptedExtension>().
                                         ToArray();

                if (authenticators.Length != 1)
                    Add(NTSQueryErrorCategory.NTSAuthentication, $"NTS response must contain exactly one Authenticator and Encrypted extension, but contained {authenticators.Length}.");

                var cookies = Response.Extensions.
                                  OfType<NTSCookieExtension>().
                                  ToArray();

                if (cookies.Length == 0)
                    Add(NTSQueryErrorCategory.Protocol, "NTS response did not provide a replacement cookie.");

                if (cookies.Any(cookie => !cookie.Authenticated || !cookie.Encrypted))
                    Add(NTSQueryErrorCategory.NTSAuthentication, "NTS response contains a cookie that was not authenticated and encrypted.");

            }

            #endregion


            if (errors.Count == 0)
                return NTSResponseValidationResult.Valid(Response);

            var category = errors.Any(error => error.Category == NTSQueryErrorCategory.KissOfDeath)
                               ? NTSQueryErrorCategory.KissOfDeath
                               : errors.Any(error => error.Category == NTSQueryErrorCategory.NTSAuthentication)
                                     ? NTSQueryErrorCategory.NTSAuthentication
                                     : NTSQueryErrorCategory.Protocol;

            return NTSResponseValidationResult.Invalid(
                       Response,
                       category,
                       errors.Select(error => error.Message)
                   );

        }

        #endregion

    }

}
