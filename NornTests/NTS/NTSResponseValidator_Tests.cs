/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Norn <https://www.github.com/Vanaheimr/Norn>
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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Norn.NTP;
using org.GraphDefined.Vanaheimr.Norn.NTS;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Tests.NTS
{

    [TestFixture]
    public class NTSResponseValidator_Tests
    {

        #region Validate_AcceptsAuthenticatedNTSResponse()

        [Test]
        public void Validate_AcceptsAuthenticatedNTSResponse()
        {

            var key       = Enumerable.Range(0, 32).Select(value => (Byte) value).ToArray();
            var uniqueId  = Enumerable.Range(1, 32).Select(value => (Byte) value).ToArray();
            var request   = CreateRequest(uniqueId);
            var response  = CreateResponse(
                                request,
                                [
                                    new UniqueIdentifierExtension(uniqueId, Authenticated: true),
                                    new AuthenticatorAndEncryptedExtension(new Byte[16], new Byte[16]),
                                    new NTSCookieExtension(new Byte[100], Authenticated: true, Encrypted: true)
                                ]
                            );

            var result = NTSResponseValidator.Validate(response, request, uniqueId, key);

            Assert.That(result.IsValid,       Is.True, result.ErrorMessage);
            Assert.That(result.ErrorCategory, Is.EqualTo(NTSQueryErrorCategory.None));
            Assert.That(result.Response,      Is.SameAs(response));

        }

        #endregion

        #region Validate_RejectsMissingAuthenticator_ButKeepsResponse()

        [Test]
        public void Validate_RejectsMissingAuthenticator_ButKeepsResponse()
        {

            var key       = Enumerable.Range(0, 32).Select(value => (Byte) value).ToArray();
            var uniqueId  = Enumerable.Range(1, 32).Select(value => (Byte) value).ToArray();
            var request   = CreateRequest(uniqueId);
            var response  = CreateResponse(
                                request,
                                [
                                    new UniqueIdentifierExtension(uniqueId, Authenticated: false),
                                    new NTSCookieExtension(new Byte[100], Authenticated: true, Encrypted: true)
                                ]
                            );

            var result = NTSResponseValidator.Validate(response, request, uniqueId, key);

            Assert.That(result.IsValid,       Is.False);
            Assert.That(result.ErrorCategory, Is.EqualTo(NTSQueryErrorCategory.NTSAuthentication));
            Assert.That(result.Response,      Is.SameAs(response));
            Assert.That(result.ErrorMessage,  Does.Contain("Authenticator"));
            Assert.That(result.ErrorMessage,  Does.Contain("Unique Identifier was not authenticated"));

        }

        #endregion

        #region Validate_RejectsMissingUniqueIdentifier()

        [Test]
        public void Validate_RejectsMissingUniqueIdentifier()
        {

            var key       = Enumerable.Range(0, 32).Select(value => (Byte) value).ToArray();
            var uniqueId  = Enumerable.Range(1, 32).Select(value => (Byte) value).ToArray();
            var request   = CreateRequest(uniqueId);
            var response  = CreateResponse(
                                request,
                                [
                                    new AuthenticatorAndEncryptedExtension(new Byte[16], new Byte[16]),
                                    new NTSCookieExtension(new Byte[100], Authenticated: true, Encrypted: true)
                                ]
                            );

            var result = NTSResponseValidator.Validate(response, request, uniqueId, key);

            Assert.That(result.IsValid,       Is.False);
            Assert.That(result.ErrorCategory, Is.EqualTo(NTSQueryErrorCategory.NTSAuthentication));
            Assert.That(result.Response,      Is.SameAs(response));
            Assert.That(result.ErrorMessage,  Does.Contain("Unique Identifier"));

        }

        #endregion

        #region Validate_RejectsOriginateTimestampMismatch()

        [Test]
        public void Validate_RejectsOriginateTimestampMismatch()
        {

            var key       = Enumerable.Range(0, 32).Select(value => (Byte) value).ToArray();
            var uniqueId  = Enumerable.Range(1, 32).Select(value => (Byte) value).ToArray();
            var request   = CreateRequest(uniqueId);
            var response  = CreateResponse(
                                request,
                                [
                                    new UniqueIdentifierExtension(uniqueId, Authenticated: true),
                                    new AuthenticatorAndEncryptedExtension(new Byte[16], new Byte[16]),
                                    new NTSCookieExtension(new Byte[100], Authenticated: true, Encrypted: true)
                                ],
                                OriginateTimestamp: request.TransmitTimestamp!.Value + 1
                            );

            var result = NTSResponseValidator.Validate(response, request, uniqueId, key);

            Assert.That(result.IsValid,       Is.False);
            Assert.That(result.ErrorCategory, Is.EqualTo(NTSQueryErrorCategory.Protocol));
            Assert.That(result.Response,      Is.SameAs(response));
            Assert.That(result.ErrorMessage,  Does.Contain("originate timestamp"));

        }

        #endregion

        #region Validate_RejectsKissOfDeath_ButKeepsResponse()

        [Test]
        public void Validate_RejectsKissOfDeath_ButKeepsResponse()
        {

            var uniqueId  = Enumerable.Range(1, 32).Select(value => (Byte) value).ToArray();
            var request   = CreateRequest(uniqueId);
            var response  = CreateResponse(
                                request,
                                [],
                                Stratum: 0
                            );

            var result = NTSResponseValidator.Validate(response, request, RequireNTS: false);

            Assert.That(result.IsValid,       Is.False);
            Assert.That(result.ErrorCategory, Is.EqualTo(NTSQueryErrorCategory.KissOfDeath));
            Assert.That(result.Response,      Is.SameAs(response));

        }

        #endregion

        #region Validate_RejectsAnUnsynchronizedServer(LeapIndicator, Stratum, Why)

        /// <summary>
        /// A server that says its own clock is not synchronized - leap
        /// indicator 3, or a stratum of 16 and above - gives no time to take,
        /// however well its answer authenticates.
        /// </summary>
        /// <remarks>
        /// RFC 5905 does not let a client synchronize to such a server, and it
        /// is this check that keeps one out of the median of a round: the query
        /// fails, and TimeSyncVerdict counts only the queries that did not.
        /// </remarks>
        [TestCase(3, 2,  "leap indicator")]
        [TestCase(0, 16, "stratum 16")]
        [TestCase(3, 16, "leap indicator")]
        public void Validate_RejectsAnUnsynchronizedServer(Byte LeapIndicator, Byte Stratum, String Why)
        {

            var key       = Enumerable.Range(0, 32).Select(value => (Byte) value).ToArray();
            var uniqueId  = Enumerable.Range(1, 32).Select(value => (Byte) value).ToArray();
            var request   = CreateRequest(uniqueId);
            var response  = CreateResponse(
                                request,
                                [
                                    new UniqueIdentifierExtension(uniqueId, Authenticated: true),
                                    new AuthenticatorAndEncryptedExtension(new Byte[16], new Byte[16]),
                                    new NTSCookieExtension(new Byte[100], Authenticated: true, Encrypted: true)
                                ],
                                LeapIndicator:  LeapIndicator,
                                Stratum:        Stratum
                            );

            var result = NTSResponseValidator.Validate(response, request, uniqueId, key);

            Assert.That(result.IsValid,       Is.False,  "an unsynchronized server was believed");
            Assert.That(result.ErrorCategory, Is.EqualTo(NTSQueryErrorCategory.Protocol));
            Assert.That(result.Response,      Is.SameAs(response));
            Assert.That(result.ErrorMessage,  Does.Contain(Why));

        }

        #endregion

        #region Validate_AcceptsAnnouncedLeapSeconds(LeapIndicator)

        /// <summary>
        /// A leap second announced - leap indicator 1 or 2 - is a synchronized
        /// server telling what comes at midnight, not a reason to turn it away.
        /// </summary>
        [TestCase(1)]
        [TestCase(2)]
        public void Validate_AcceptsAnnouncedLeapSeconds(Byte LeapIndicator)
        {

            var key       = Enumerable.Range(0, 32).Select(value => (Byte) value).ToArray();
            var uniqueId  = Enumerable.Range(1, 32).Select(value => (Byte) value).ToArray();
            var request   = CreateRequest(uniqueId);
            var response  = CreateResponse(
                                request,
                                [
                                    new UniqueIdentifierExtension(uniqueId, Authenticated: true),
                                    new AuthenticatorAndEncryptedExtension(new Byte[16], new Byte[16]),
                                    new NTSCookieExtension(new Byte[100], Authenticated: true, Encrypted: true)
                                ],
                                LeapIndicator: LeapIndicator
                            );

            var result = NTSResponseValidator.Validate(response, request, uniqueId, key);

            Assert.That(result.IsValid,  Is.True,  result.ErrorMessage);

        }

        #endregion

        #region Validate_RejectsReplay()

        [Test]
        public void Validate_RejectsReplay()
        {

            var key       = Enumerable.Range(0, 32).Select(value => (Byte) value).ToArray();
            var uniqueId  = Enumerable.Range(1, 32).Select(value => (Byte) value).ToArray();
            var request   = CreateRequest(uniqueId);
            var response  = CreateResponse(
                                request,
                                [
                                    new UniqueIdentifierExtension(uniqueId, Authenticated: true),
                                    new AuthenticatorAndEncryptedExtension(new Byte[16], new Byte[16]),
                                    new NTSCookieExtension(new Byte[100], Authenticated: true, Encrypted: true)
                                ]
                            );

            var result = NTSResponseValidator.Validate(response, request, uniqueId, key, IsReplay: true);

            Assert.That(result.IsValid,       Is.False);
            Assert.That(result.ErrorCategory, Is.EqualTo(NTSQueryErrorCategory.Protocol));
            Assert.That(result.ErrorMessage,  Does.Contain("duplicate/replay"));

        }

        #endregion

        #region Validate_RejectsHugeRootDistanceFields()

        [Test]
        public void Validate_RejectsHugeRootDistanceFields()
        {

            var key       = Enumerable.Range(0, 32).Select(value => (Byte) value).ToArray();
            var uniqueId  = Enumerable.Range(1, 32).Select(value => (Byte) value).ToArray();
            var request   = CreateRequest(uniqueId);
            var response  = CreateResponse(
                                request,
                                [
                                    new UniqueIdentifierExtension(uniqueId, Authenticated: true),
                                    new AuthenticatorAndEncryptedExtension(new Byte[16], new Byte[16]),
                                    new NTSCookieExtension(new Byte[100], Authenticated: true, Encrypted: true)
                                ],
                                RootDelay:       20u * 65536u,
                                RootDispersion:  21u * 65536u
                            );

            var result = NTSResponseValidator.Validate(response, request, uniqueId, key);

            Assert.That(result.IsValid,       Is.False);
            Assert.That(result.ErrorCategory, Is.EqualTo(NTSQueryErrorCategory.Protocol));
            Assert.That(result.ErrorMessage,  Does.Contain("root delay"));
            Assert.That(result.ErrorMessage,  Does.Contain("root dispersion"));

        }

        #endregion


        #region Validate_RejectsWhatCannotBe()

        /// <summary>
        /// Two seconds of an exchange that took one; a clock last set after the answer was sent; a
        /// time outside the certificate. And none of it where the client cannot know.
        /// </summary>
        [Test]
        public void Validate_RejectsWhatCannotBe()
        {

            var uniqueId  = Enumerable.Range(1, 32).Select(value => (Byte) value).ToArray();
            var request   = CreateRequest(uniqueId);
            var response  = CreateResponse(request, []);
            var tomorrow  = CreateResponse(request, [], ReferenceTimestamp: NTPPacket.GetCurrentNTPTimestamp(new DateTime(2026, 01, 02, 00, 00, 00, DateTimeKind.Utc)));

            // The response of these tests is held for a second.
            var unknown   = NTSResponseValidator.Validate(response, request, RequireNTS: false);
            var plausible = NTSResponseValidator.Validate(response, request, RequireNTS: false, Elapsed: TimeSpan.FromSeconds(1.01));
            var held      = NTSResponseValidator.Validate(response, request, RequireNTS: false, Elapsed: TimeSpan.FromSeconds(0.01));
            var set       = NTSResponseValidator.Validate(tomorrow, request, RequireNTS: false);
            var expired   = NTSResponseValidator.Validate(response, request, RequireNTS: false, ContradictsCertificate: true);

            Assert.Multiple(() => {

                Assert.That(unknown.  IsValid,        Is.True, unknown.  ErrorMessage);
                Assert.That(plausible.IsValid,        Is.True, plausible.ErrorMessage);

                Assert.That(held.     IsValid,        Is.False);
                Assert.That(held.     ErrorCategory,  Is.EqualTo(NTSQueryErrorCategory.Protocol));
                Assert.That(held.     ErrorMessage,   Does.Contain("round-trip delay below zero"));

                Assert.That(set.      IsValid,        Is.False);
                Assert.That(set.      ErrorMessage,   Does.Contain("reference timestamp is later"));

                Assert.That(expired.  IsValid,        Is.False);
                Assert.That(expired.  ErrorMessage,   Does.Contain("validity period of the server's certificate"));

            });

        }

        #endregion

        #region Validate_KnowsWhatIsLater_AcrossTheRollover()

        /// <summary>
        /// The 32 bits of seconds begin again on 7 February 2036, 06:28:16 UTC. A request that
        /// arrives right before that and is answered right after has a transmit timestamp close to
        /// zero, which is later than its receive timestamp all the same - and the other way round
        /// it is earlier, although the larger number.
        /// </summary>
        [Test]
        public void Validate_KnowsWhatIsLater_AcrossTheRollover()
        {

            const UInt64 before    = 0xFFFFFFFF_FFF00000;
            const UInt64 after     = 0x00000000_00100000;

            var uniqueId  = Enumerable.Range(1, 32).Select(value => (Byte) value).ToArray();
            var request   = CreateRequest(uniqueId);

            NTSResponseValidationResult Judge(UInt64 Received, UInt64 Transmitted)
                => NTSResponseValidator.Validate(
                       new NTPResponse(
                           LI:                   0,
                           Mode:                 4,
                           Stratum:              2,
                           ReferenceTimestamp:   before - (60UL << 32),
                           OriginateTimestamp:   request.TransmitTimestamp!.Value,
                           ReceiveTimestamp:     Received,
                           TransmitTimestamp:    Transmitted,
                           Extensions:           [],
                           Request:              request
                       ),
                       request,
                       RequireNTS:  false,
                       Elapsed:     TimeSpan.FromMilliseconds(1)
                   );

            Assert.Multiple(() => {
                Assert.That(Judge(before, after).IsValid,       Is.True,  Judge(before, after).ErrorMessage);
                Assert.That(Judge(after,  before).IsValid,      Is.False, "answered before it was asked");
                Assert.That(Judge(after,  before).ErrorMessage, Does.Contain("receive timestamp is later than its transmit timestamp"));
            });

        }

        #endregion

        #region Validate_JudgesAnInterleavedResponse_ByTheExchangeItCompletes()

        /// <summary>
        /// The transmit timestamp of an interleaved response is that of the response before it, and
        /// is held against how long that exchange took: this one says nothing about it.
        /// </summary>
        [Test]
        public void Validate_JudgesAnInterleavedResponse_ByTheExchangeItCompletes()
        {

            static UInt64 At(Double seconds)
                => NTPPacket.GetCurrentNTPTimestamp(new DateTime(2026, 01, 01, 00, 00, 00, DateTimeKind.Utc).AddSeconds(seconds));

            var association  = new InterleavedAssociation();
            var request      = new NTPRequest(TransmitTimestamp: 1, ReceiveTimestamp: 2);

            NTPResponse Response(Double received, Double transmitted)
                => new (LI: 0, Mode: 4, Stratum: 2,
                        ReferenceTimestamp:  At(0),
                        OriginateTimestamp:  2,
                        ReceiveTimestamp:    At(received),
                        TransmitTimestamp:   At(transmitted),
                        Extensions:          [],
                        Request:             request);

            // The previous exchange: received at 10 s, over after 20 ms.
            association.RecordValidResponse(Response(10, 10.001), At(9.99), At(10.01), TimeSpan.FromMilliseconds(20));

            NTSResponseValidationResult Judge(Double transmitted)
            {

                var response = Response(74, transmitted);

                return NTSResponseValidator.Validate(response, request,
                                                     RequireNTS:   false,
                                                     Interleaved:  true,
                                                     Elapsed:      TimeSpan.FromMilliseconds(20),
                                                     Completed:    association.MeasurementFor(response));

            }

            Assert.Multiple(() => {
                Assert.That(Judge(10.002).IsValid,         Is.True, Judge(10.002).ErrorMessage);
                Assert.That(Judge(70).    IsValid,         Is.False, "sent a minute after the client had it");
                Assert.That(Judge(70).    ErrorMessage,    Does.Contain("round-trip delay below zero"));
                Assert.That(Judge(5).     IsValid,         Is.False, "sent before it was asked for");
                Assert.That(Judge(5).     ErrorMessage,    Does.Contain("before it received the request"));
            });

        }

        #endregion


        private static NTPRequest CreateRequest(Byte[] UniqueId)
        {

            return new NTPRequest(
                       TransmitTimestamp:  NTPPacket.GetCurrentNTPTimestamp(new DateTime(2026, 01, 01, 00, 00, 00, DateTimeKind.Utc)),
                       Extensions:         [ new UniqueIdentifierExtension(UniqueId) ]
                   );

        }

        private static NTPResponse CreateResponse(NTPRequest                Request,
                                                  IEnumerable<NTPExtension> Extensions,
                                                  UInt64?                   OriginateTimestamp = null,
                                                  Byte?                     LeapIndicator      = null,
                                                  Byte?                     Stratum            = null,
                                                  UInt32?                   RootDelay          = null,
                                                  UInt32?                   RootDispersion     = null,
                                                  UInt64?                   ReferenceTimestamp = null)
        {

            var transmitTimestamp = NTPPacket.GetCurrentNTPTimestamp(new DateTime(2026, 01, 01, 00, 00, 02, DateTimeKind.Utc));

            return new NTPResponse(
                       LI:                   LeapIndicator ?? 0,
                       Mode:                 4,
                       Stratum:              Stratum ?? 2,
                       RootDelay:            RootDelay      ?? 0,
                       RootDispersion:       RootDispersion ?? 0,
                       ReferenceTimestamp:   ReferenceTimestamp ?? transmitTimestamp,
                       OriginateTimestamp:   OriginateTimestamp ?? Request.TransmitTimestamp!.Value,
                       ReceiveTimestamp:     NTPPacket.GetCurrentNTPTimestamp(new DateTime(2026, 01, 01, 00, 00, 01, DateTimeKind.Utc)),
                       TransmitTimestamp:    transmitTimestamp,
                       Extensions:           Extensions,
                       Request:              Request
                   );

        }

    }

}
