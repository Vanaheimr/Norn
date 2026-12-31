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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Norn.NTP;
using org.GraphDefined.Vanaheimr.Norn.Monitoring;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Tests.NTPv5
{

    /// <summary>
    /// Signed responses in NTPv5 (white paper "Secure Time Synchronization" § 2.3,
    /// NTPv5SignedResponse): asked for under NTS, announced under the authenticator, and the
    /// second response as long as the request, signed over everything the authenticator covers.
    /// </summary>
    [TestFixture]
    public class NTPv5SignedResponse_Tests
    {

        #region Data

        private NTSServer?  withKey;
        private NTSServer?  withP521Key;
        private NTSServer?  withoutKey;

        #endregion

        #region Setup / TearDown

        [OneTimeSetUp]
        public async Task StartServers()
        {

            withKey      = await FreePorts.Start(() => new NTSServer(NTSKEHandshakeTimeout:  Patience.ForAnAnswer,
                                                                     NTSKERequestTimeout:    Patience.ForAnAnswer,
                                                                     NTSKEPort:           FreePorts.TCP(),
                                                                     NTSPort:             FreePorts.UDP(),
                                                                     KeyPair:             KeyPair.GenerateECKeys(7),
                                                                     MasterKeysFilePath:  null,
                                                                     NTPv5:               NTPv5Support.Draft));

            withP521Key  = await FreePorts.Start(() => new NTSServer(NTSKEHandshakeTimeout:  Patience.ForAnAnswer,
                                                                     NTSKERequestTimeout:    Patience.ForAnAnswer,
                                                                     NTSKEPort:           FreePorts.TCP(),
                                                                     NTSPort:             FreePorts.UDP(),
                                                                     KeyPair:             KeyPair.GenerateECKeys(9, "secp521r1"),
                                                                     MasterKeysFilePath:  null,
                                                                     NTPv5:               NTPv5Support.Draft));

            withoutKey   = await FreePorts.Start(() => new NTSServer(NTSKEHandshakeTimeout:  Patience.ForAnAnswer,
                                                                     NTSKERequestTimeout:    Patience.ForAnAnswer,
                                                                     NTSKEPort:           FreePorts.TCP(),
                                                                     NTSPort:             FreePorts.UDP(),
                                                                     MasterKeysFilePath:  null,
                                                                     NTPv5:               NTPv5Support.Draft));

        }

        [OneTimeTearDown]
        public async Task StopServers()
        {

            foreach (var running in new[] { withKey, withP521Key, withoutKey })
                if (running is not null)
                    await running.ShutdownAsync();

        }

        #endregion


        #region ASignedResponse_Verifies_AndIsAsLongAsTheRequest()

        /// <summary>
        /// Asked for under NTS with the key the key exchange named, the first response announces
        /// the second under its authenticator, both are as long as the request, and the
        /// signature of the second is the key's over what the authenticator covers.
        /// </summary>
        [Test]
        [Category("LocalIntegration")]
        public async Task ASignedResponse_Verifies_AndIsAsLongAsTheRequest()
        {

            using var client  = Client(withKey!);

            var ke            = await client.GetNTSKERecords(RequestNTSPublicKeys: true, Timeout: Patience.ForAnAnswer);
            Assert.That(ke.Success, Is.True, ke.ErrorMessage);

            var before        = withKey!.Metrics.NTPSignedResponsesSent;

            var result        = await client.QueryNTPv5(NTSKEResponse:        ke.Response,
                                                        SignedResponseMode:   SignedResponseMode.Scheduled,
                                                        SignedResponseKeyId:  7,
                                                        Timeout:              TimeSpan.FromSeconds(5));

            Assert.That(result.Success, Is.True, result.ErrorMessage);

            // Counted once the signed response has been sent: the client may have read it before.
            var signedSent    = await Settled.Until(() => withKey.Metrics.NTPSignedResponsesSent, sent => sent - before >= 1);

            Assert.Multiple(() => {

                Assert.That(result.IsAuthenticated,                             Is.True);
                Assert.That(result.SignatureVerification,                       Is.EqualTo(NTSSignatureVerification.Verified));
                Assert.That(result.SignatureKeyId,                              Is.EqualTo((UInt16) 7));
                Assert.That(NTPv5SignedResponse.IsAnnounced(result.Response!),  Is.True);

                Assert.That(result.Response!.Length,                            Is.EqualTo(result.Request!.Datagram.Length), "the first response");
                Assert.That(result.SignedResponse!.Length,                      Is.EqualTo(result.Request.Datagram.Length),  "the second response");

                Assert.That(result.Measurement,                                 Is.Not.Null, "the first response is the measurement");
                Assert.That(result.NewCookies,                                  Is.GreaterThanOrEqualTo(1), "the room of the signature costs no cookie");

                Assert.That(signedSent,                                         Is.EqualTo(before + 1));

            });

            // Not asked for, nothing is signed.
            var unsigned      = await client.QueryNTPv5(NTSKEResponse: ke.Response);

            Assert.Multiple(() => {
                Assert.That(unsigned.Success,                                   Is.True, unsigned.ErrorMessage);
                Assert.That(unsigned.SignatureVerification,                     Is.EqualTo(NTSSignatureVerification.NotRequested));
                Assert.That(unsigned.SignedResponse,                            Is.Null);
            });

        }

        #endregion

        #region AKeyOfP521_HasItsRoomReserved()

        /// <summary>
        /// The room is reserved for the key the key exchange named, here one of P-521, whose
        /// signatures are longer than the 128 octets a DER length of one octet holds.
        /// </summary>
        [Test]
        [Category("LocalIntegration")]
        public async Task AKeyOfP521_HasItsRoomReserved()
        {

            using var client  = Client(withP521Key!);

            var ke            = await client.GetNTSKERecords(RequestNTSPublicKeys: true, Timeout: Patience.ForAnAnswer);
            Assert.That(ke.Success, Is.True, ke.ErrorMessage);

            var result        = await client.QueryNTPv5(NTSKEResponse:       ke.Response,
                                                        SignedResponseMode:  SignedResponseMode.Scheduled,
                                                        Timeout:             TimeSpan.FromSeconds(5));

            Assert.That(result.Success, Is.True, result.ErrorMessage);

            Assert.Multiple(() => {
                Assert.That(result.SignatureVerification,                       Is.EqualTo(NTSSignatureVerification.Verified));
                Assert.That(result.SignatureKeyId,                              Is.EqualTo((UInt16) 9));
                Assert.That(result.SignedResponse!.Length,                      Is.EqualTo(result.Request!.Datagram.Length));
                Assert.That(NTPv5SignedResponse.MaximumSignatureLength("secp521r1", "SHA-512withECDSA"), Is.EqualTo(141));
                Assert.That(NTPv5SignedResponse.MaximumSignatureLength("secp256r1", "SHA-256withECDSA"), Is.EqualTo(72));
            });

        }

        #endregion

        #region AServerWithoutAKey_AnnouncesNone_AndTheQueryStands()

        /// <summary>
        /// A server with no key to sign with answers that no second response follows, and the
        /// client does not wait for one: the time is still the one the authenticator vouches for.
        /// </summary>
        [Test]
        [Category("LocalIntegration")]
        public async Task AServerWithoutAKey_AnnouncesNone_AndTheQueryStands()
        {

            using var client  = Client(withoutKey!);

            var ke            = await client.GetNTSKERecords(RequestNTSPublicKeys: true, Timeout: Patience.ForAnAnswer);
            Assert.That(ke.Success, Is.True, ke.ErrorMessage);

            var started       = System.Diagnostics.Stopwatch.GetTimestamp();

            var result        = await client.QueryNTPv5(NTSKEResponse:       ke.Response,
                                                        SignedResponseMode:  SignedResponseMode.Scheduled,
                                                        Timeout:             TimeSpan.FromSeconds(5));

            Assert.Multiple(() => {
                Assert.That(result.Success,                                         Is.True, result.ErrorMessage);
                Assert.That(result.SignatureVerification,                           Is.EqualTo(NTSSignatureVerification.NotSigned));
                Assert.That(result.SignedResponse,                                  Is.Null);
                Assert.That(result.Response!.Find(NTPv5ExtensionTypes.SignedResponseAnnouncement)?.Value[0], Is.EqualTo((Byte) 0));
                Assert.That(System.Diagnostics.Stopwatch.GetElapsedTime(started),   Is.LessThan(TimeSpan.FromSeconds(2)));
            });

        }

        #endregion

        #region ARequestWithoutRoom_GetsNoSignature()

        /// <summary>
        /// A request that asks for a signature without reserving the room for it is answered
        /// with an announcement that none follows, and with its cookies.
        /// </summary>
        [Test]
        [Category("LocalIntegration")]
        public async Task ARequestWithoutRoom_GetsNoSignature()
        {

            using var client  = Client(withKey!);

            var ke            = await client.GetNTSKERecords(RequestNTSPublicKeys: true, Timeout: Patience.ForAnAnswer);
            Assert.That(ke.Success, Is.True, ke.ErrorMessage);

            var before        = withKey!.Metrics.NTPSignedResponsesSent;

            var result        = await client.QueryNTPv5(NTSKEResponse:    ke.Response,
                                                        ExtensionFields:  [ NTPv5SignedResponse.Request(7) ]);

            Assert.Multiple(() => {
                Assert.That(result.Success,                                         Is.True, result.ErrorMessage);
                Assert.That(NTPv5SignedResponse.IsAnnounced(result.Response!),      Is.False);
                Assert.That(result.Response!.Find(NTPv5ExtensionTypes.SignedResponseAnnouncement), Is.Not.Null);
                Assert.That(result.NewCookies,                                      Is.GreaterThanOrEqualTo(1));
                Assert.That(withKey.Metrics.NTPSignedResponsesSent,                 Is.EqualTo(before));
            });

        }

        #endregion

        #region ASignatureThatIsNotTheNamedKeys_FailsTheQuery()

        /// <summary>
        /// The key exchange named key 7 and the response is signed "with key 7" by another key:
        /// the query has failed, as in NTPv4, and the second response is there to be looked at.
        /// </summary>
        [Test]
        [Category("LocalIntegration")]
        public async Task ASignatureThatIsNotTheNamedKeys_FailsTheQuery()
        {

            using var client  = Client(withKey!);

            var ke            = await client.GetNTSKERecords(RequestNTSPublicKeys: true, Timeout: Patience.ForAnAnswer);
            Assert.That(ke.Success, Is.True, ke.ErrorMessage);

            var keyExchange   = ke.Response!;
            var otherKey      = KeyPair.GenerateECKeys(7).ToPublicKey();

            var forged        = new NTSKE_Response(keyExchange.NTSKERecords.
                                                       Select(record => record.Type == NTSKE_RecordTypes.NTSPublicKey
                                                                            ? NTSKE_Record.NTSPublicKey(otherKey)
                                                                            : record).
                                                       ToArray(),
                                                   keyExchange.C2SKey,
                                                   keyExchange.S2CKey);

            var before        = withKey!.Metrics.NTPSignedResponsesSent;

            var result        = await client.QueryNTPv5(NTSKEResponse:        forged,
                                                        SignedResponseMode:   SignedResponseMode.Scheduled,
                                                        SignedResponseKeyId:  7,
                                                        Timeout:              TimeSpan.FromSeconds(5));

            // Counted before this test ends: a count that comes later is taken for that of the next one.
            await Settled.Until(() => withKey.Metrics.NTPSignedResponsesSent, sent => sent - before >= 1);

            Assert.Multiple(() => {
                Assert.That(result.Success,                                     Is.False);
                Assert.That(result.ErrorCategory,                               Is.EqualTo(NTSQueryErrorCategory.NTSAuthentication));
                Assert.That(result.SignatureVerification,                       Is.EqualTo(NTSSignatureVerification.Invalid));
                Assert.That(result.SignatureKeyId,                              Is.EqualTo((UInt16) 7));
                Assert.That(result.SignedResponse,                              Is.Not.Null);
            });

        }

        #endregion

        #region ASecondResponse_BeginsWithTheFirst()

        /// <summary>
        /// The second response begins with the first up to the end of its authenticator, and
        /// the field right after is the signature: anything else is not it.
        /// </summary>
        [TestCase("secp256r1")]
        [TestCase("secp384r1")]
        [TestCase("secp521r1")]
        public void ASecondResponse_BeginsWithTheFirst(String Curve)
        {

            var key        = KeyPair.GenerateECKeys(7, Curve);
            var first      = new Byte[96];
            Random.Shared.NextBytes(first.AsSpan(0, 64));

            var second     = NTPv5SignedResponse.SecondResponse(first, 64, key, 64 + NTPv5SignedResponse.Room(key));

            Assert.That(second, Is.Not.Null);

            Assert.Multiple(() => {

                Assert.That(NTPv5SignedResponse.TryReadSecondResponse(second!, first, 64, out var keyId, out var signature, out var error), Is.True, error);
                Assert.That(keyId,                                                                                           Is.EqualTo((UInt16) 7));
                Assert.That(NTSSignedResponseExtension.VerifySignature(second.AsSpan(0, 64), signature!, key.ToPublicKey()), Is.True);

                var otherFirst = (Byte[]) first.Clone();
                otherFirst[17] ^= 1;

                Assert.That(NTPv5SignedResponse.TryReadSecondResponse(second, otherFirst, 64, out _, out _, out _),       Is.False, "another first response");

                var tampered   = (Byte[]) second.Clone();
                tampered[3] ^= 1;

                Assert.That(NTPv5SignedResponse.TryReadSecondResponse(tampered, tampered, 64, out _, out var sig2, out _), Is.True);
                Assert.That(NTSSignedResponseExtension.VerifySignature(tampered.AsSpan(0, 64), sig2!, key.ToPublicKey()),  Is.False, "a changed prefix");

                Assert.That(NTPv5SignedResponse.SecondResponse(first, 64, key, 64 + 8),                                    Is.Null, "no room");

            });

        }

        #endregion

        #region TheEngine_GetsASignedResponse_InNTPv5()

        /// <summary>
        /// A server measured in NTPv5 with signed responses asked for gives them in NTPv5: the
        /// measurement and the signed response, which verifies.
        /// </summary>
        [Test]
        [Category("LocalIntegration")]
        public async Task TheEngine_GetsASignedResponse_InNTPv5()
        {

            using var dns           = new DNSClient(SearchForIPv4DNSServers: false,
                                                    SearchForIPv6DNSServers: false);

            await using var engine  = new MeasurementEngine(new MonitoringConfig {
                                                                DroneId       = "engine-ntpv5-signed-tests",
                                                                NTPTimeout    = TimeSpan.FromSeconds(3),
                                                                NTSKETimeout  = TimeSpan.FromSeconds(10)
                                                            });

            var endpoint            = new NTSServerEndpoint(DomainName.Parse("127.0.0.1"),
                                                            withKey!.TCPPort,
                                                            withKey.UDPPort,
                                                            RemoteCertificateValidator:  (sender, certificate, chain, client, errors) => TLSValidationResult.Success(),
                                                            SignedResponses:             true,
                                                            NTPVersions:                 [ 5, 4 ]);

            var result              = await engine.MeasureSingleServer(endpoint, Guid.NewGuid(), dns);

            Assert.That(result.Success, Is.True, result.ErrorMessage?.ToString());

            Assert.Multiple(() => {
                Assert.That(result.NTP?.NTPVersion,             Is.EqualTo((Byte) 5));
                Assert.That(result.SignedResponse?.Success,     Is.True, result.SignedResponse?.ErrorMessage);
                Assert.That(result.SignedResponse?.Verified,    Is.True, result.SignedResponse?.ErrorMessage);
                Assert.That(result.SignedResponse?.KeyId,       Is.EqualTo((UInt16) 7));
                Assert.That(result.SignedResponse?.Packet?[0] & 0x07, Is.EqualTo(4), "mode 4 of an NTPv5 response");
                Assert.That(result.SignedResponse?.Packet?[0] >> 3 & 0x07, Is.EqualTo(5), "version 5");
            });

        }

        #endregion


        #region (private static) Client(Server)

        private static NTSClient Client(NTSServer Server)

            => new (DomainName.Localhost,
                    NTSKE_Port:                  Server.TCPPort,
                    NTP_Port:                    Server.UDPPort,
                    IPVersionPreference:         IPVersionPreference.IPv4Only,
                    RemoteCertificateValidator:  (sender, serverCertificate, certificateChain, ntsKETLSClient, sslPolicyErrors) => TLSValidationResult.Success()) {
                   NTPv5 = NTPv5Support.Draft
               };

        #endregion

    }

}
