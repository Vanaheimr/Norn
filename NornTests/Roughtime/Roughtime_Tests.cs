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
using System.Net;
using System.Security.Cryptography;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Norn.Roughtime;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Tests.Roughtime
{

    /// <summary>
    /// Unit and loopback integration tests for Norn's RFC 10049 Roughtime implementation,
    /// including the published RFC 10049 Appendix A &amp; B test vectors, all eight
    /// crypto-agile signature suites (Ed25519, Ed448, ML-DSA, hybrids, SLH-DSA),
    /// Merkle batching, UDP/TCP transports, multi-server chaining, malfeasance proofs
    /// and cold-start bootstrap.
    /// </summary>
    [TestFixture]
    public class Roughtime_Tests
    {

        #region RFC 10049 Appendix B published test vector

        // Verbatim malfeasance report from RFC 10049 Appendix B (with RFC line wraps removed
        // from the base64 strings). The third server (lRhHag6fn2wZQ6idy10ChgpRgks3gvdMM2hWNeJNgXg=)
        // reported a midpoint earlier than server #1 despite the chained nonce proving its
        // request was constructed after server #1's response.
        private const String Rfc10049AppendixBReportJson = """
            {
              "responses": [
                {
                  "publicKey": "FnDyLV/68ephhLdFJbdEGCdkVvpXDaVe5PYvRDdlOOY=",
                  "request": "Uk9VR0hUSU0ABAAABQAAAAQAAAAkAAAARAAAAEgAAABWRVIAU1JWAE5PTkNUWVBFWlpaWgEAAACf4gKLPdPfiNTv93lrhNqYgyehDgMyHFmA1BrAhM1QEDBh9lBlN6LUye6zghiqSWMwyNm0IucxQxW3zTMrwj4dAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
                  "response": "Uk9VR0hUSU2UAQAABwAAAEAAAABgAAAAZAAAAGQAAADAAAAAWAEAAFNJRwBOT05DVFlQRVBBVEhTUkVQQ0VSVElORFhBWL64CToGs4v/4UtfN/80HLFiA09vGIDRP/zTjcTj8/1DlZWCsVja6RlfwaYnc1wfJqThfhcuSDonrTGyKngBMGH2UGU3otTJ7rOCGKpJYzDI2bQi5zFDFbfNMyvCPh0BAAAABQAAAAQAAAAIAAAAEAAAABQAAABWRVIAUkFESU1JRFBWRVJTUk9PVAEAAAADAAAAQ0u4aQAAAAABAAAAc86AWYB/O3Kxzsx4d5P5cbSOftJUA8bWVtVrQ3tc+b0CAAAAQAAAAFNJRwBERUxFI2B5tbj5ePjVKYE0PAL1NmgZOAsqh/E2from9Ol5BAnVcLje0C6exbXY8hE3dRvYV01Alru8Ocle+jOZT5r8AwMAAAAgAAAAKAAAAFBVQktNSU5UTUFYVKqljhhqi4A54vW20e+slwViPyxybNnqKXzimIiIUHQMaBCvaQAAAADYyd9pAAAAAAAAAAA="
                },
                {
                  "publicKey": "l9cdSuR8dFxtG9aJo9pWzUXaX8pftNG4UDC45Qk3znc=",
                  "rand": "v/DirVBRQLGtictYD7mN3px02UlMT4J3haTRomt1NNM=",
                  "request": "Uk9VR0hUSU0ABAAABQAAAAQAAAAkAAAARAAAAEgAAABWRVIAU1JWAE5PTkNUWVBFWlpaWgEAAABFCvadUKPN/U9OXqFalVFnv/EhsAuPPpBYfo5MDULZKv335kbNTZcsYLM96o77yLbvvRk1fm2TQB4yKxbP1jzeAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
                  "response": "Uk9VR0hUSU2UAQAABwAAAEAAAABgAAAAZAAAAGQAAADAAAAAWAEAAFNJRwBOT05DVFlQRVBBVEhTUkVQQ0VSVElORFj+2I02cCBAfDYzP+8znW6bICqVrAF23xNLfM+Qycmkpfp1+BQSb4l/6mRll66l2VIfPSQzigl2V5OJgQzGEBcG/ffmRs1Nlyxgsz3qjvvItu+9GTV+bZNAHjIrFs/WPN4BAAAABQAAAAQAAAAIAAAAEAAAABQAAABWRVIAUkFESU1JRFBWRVJTUk9PVAEAAAADAAAAw/m2aQAAAAABAAAAS8ROJoXIPSlO9yN+uREb+/UiOJJqCjx3VWZ/vD2FqBMCAAAAQAAAAFNJRwBERUxFw0MFQMiDoHySot8rlnV83Vqaa3qTrAY15W1TzqNuAurOvreNw08BfUwxF7BQ/b/JCwCQcqtD5uRYsvikvuyLCwMAAAAgAAAAKAAAAFBVQktNSU5UTUFYVCQs/eCxtWjVrXyse0SeojyZdNFkOwe3B3nLHtHJZK/9gRCvaQAAAADxyd9pAAAAAAAAAAA="
                },
                {
                  "publicKey": "lRhHag6fn2wZQ6idy10ChgpRgks3gvdMM2hWNeJNgXg=",
                  "rand": "lMvMVoLsakxc5ZmMzEFQ8hh1FaDo2gCXXIX/L4QPSxQ=",
                  "request": "Uk9VR0hUSU0ABAAABQAAAAQAAAAkAAAARAAAAEgAAABWRVIAU1JWAE5PTkNUWVBFWlpaWgEAAADmAab6GlTSr3xRmwwwvRjW6EKRhtyWYYWZHZIGnF8w2b4DuIICvoCWTwCaupBfcOEwV+RqBWB6L1JUGn+ot8+9AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
                  "response": "Uk9VR0hUSU2UAQAABwAAAEAAAABgAAAAZAAAAGQAAADAAAAAWAEAAFNJRwBOT05DVFlQRVBBVEhTUkVQQ0VSVElORFg8MlhdCJeQ2qzN6b9q646W9kB+XmAdSg7ToU1gj3AD8AP8eCHfduMBE0E8j4/LqWIr72zWQx8Y1U/1uxs97yMAvgO4ggK+gJZPAJq6kF9w4TBX5GoFYHovUlQaf6i3z70BAAAABQAAAAQAAAAIAAAAEAAAABQAAABWRVIAUkFESU1JRFBWRVJTUk9PVAEAAAADAAAAw/m2aQAAAAABAAAA6ho4+0Cml+VJbqU7hsF717uusV2HYvRbU9CdjJE/Zn0CAAAAQAAAAFNJRwBERUxFM9Fvq8T9kOrxcS7jviCPHe44HX/75Je1hafPJ0f8NoASy29EgD7C0c/LMxXiXxEwyuxYTPN9oseAr9XIt68uDwMAAAAgAAAAKAAAAFBVQktNSU5UTUFYVMxBDiNG247IO4onsGcjFHsA3vP+arl+s0lBLhXw0c1RlBCvaQAAAAAEyt9pAAAAAAAAAAA="
                }
              ]
            }
            """;

        [Test]
        public void Rfc10049_AppendixB_MalfeasanceReport_VerifiesCryptographically()
        {

            Assert.That(RoughtimeMalfeasanceReport.TryParseJson(Rfc10049AppendixBReportJson, out var report, out var parseError),
                        Is.True,
                        $"Failed to parse RFC 10049 Appendix B vector: {parseError}");

            Assert.That(report, Is.Not.Null);
            Assert.That(report!.Responses.Count, Is.EqualTo(3));

            var verified = report.Verify(out var summary);
            Assert.That(verified, Is.True, $"RFC 10049 Appendix B malfeasance proof should verify: {summary}");

            // Flipping a single bit in a response packet must invalidate the proof.
            var tamperedBytes = (Byte[]) report.Responses[1].Response.Clone();
            tamperedBytes[^1] ^= 0x01;
            var tamperedReport = new RoughtimeMalfeasanceReport([
                                     report.Responses[0],
                                     report.Responses[1] with { Response = tamperedBytes },
                                     report.Responses[2]
                                 ]);

            Assert.That(tamperedReport.Verify(out _), Is.False,
                        "Tampered Appendix B report must fail verification.");

        }

        #endregion

        #region RFC 10049 Appendix A server list JSON

        [Test]
        public void Rfc10049_AppendixA_ServerList_ParsesAndRoundTrips()
        {

            const String appendixA = """
                {
                  "servers": [
                    {
                      "name": "example.com Roughtime server",
                      "version": 1,
                      "publicKeyType": "ed25519",
                      "publicKey": "2O3mkkheDExCuhG+ZNIoWmO/IdCdLzADgUn8SnC4hME=",
                      "addresses": [
                        { "protocol": "udp", "address": "roughtime.example.com:5319" },
                        { "protocol": "tcp", "address": "roughtime.example.com:5319" }
                      ]
                    },
                    {
                      "name": "A UDP-only server specified with IP addresses",
                      "version": 1,
                      "publicKeyType": "ed25519",
                      "publicKey": "ZYfeGa94YuG1IZrV3kR9+8/nmZ2lX2XyHmiSb+wI0OY=",
                      "addresses": [
                        { "protocol": "udp", "address": "192.0.2.33:5319" },
                        { "protocol": "udp", "address": "[2001:db8::2:33]:5319" }
                      ]
                    }
                  ]
                }
                """;

            Assert.That(RoughtimeServerEndpoint.TryParseServerList(appendixA, out var servers, out var error),
                        Is.True,
                        error);

            Assert.That(servers, Is.Not.Null);
            Assert.That(servers!.Count, Is.EqualTo(2));
            Assert.That(servers[0].Suite.PublicKeyType, Is.EqualTo("ed25519"));
            Assert.That(servers[0].Addresses.Count, Is.EqualTo(2));
            Assert.That(servers[1].Addresses[1].Host, Is.EqualTo("2001:db8::2:33"));
            Assert.That(servers[1].Addresses[1].Port, Is.EqualTo(IPPort.Parse(5319)));

            var roundTripJson = RoughtimeServerEndpoint.ToServerListJson(servers);
            Assert.That(RoughtimeServerEndpoint.TryParseServerList(roundTripJson, out var reparsed, out var reparseError),
                        Is.True,
                        reparseError);
            Assert.That(reparsed, Is.Not.Null);
            Assert.That(reparsed!.Count, Is.EqualTo(2));
            Assert.That(reparsed[0].PublicKey, Is.EqualTo(servers[0].PublicKey));

        }

        #endregion

        #region Wire framing and strict parsing (RFC 10049 § 4 & § 5)

        [Test]
        public void MessageAndPacket_RoundTrip_AndRejectMalformedInputs()
        {

            var nonce     = RandomNumberGenerator.GetBytes(32);
            var typeBytes = new Byte[4];
            var verBytes  = new Byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(typeBytes, RoughtimeProtocol.RequestType);
            BinaryPrimitives.WriteUInt32LittleEndian(verBytes,  RoughtimeVersions.V1_Ed25519);

            var msg = new RoughtimeMessage([
                          new KeyValuePair<UInt32, Byte[]>(RoughtimeTags.TYPE, typeBytes),
                          new KeyValuePair<UInt32, Byte[]>(RoughtimeTags.NONC, nonce),
                          new KeyValuePair<UInt32, Byte[]>(RoughtimeTags.VER,  verBytes)
                      ]);

            // Tags MUST be sorted ascending by numeric uint32 value.
            var encoded = msg.Encode();
            Assert.That(RoughtimeMessage.TryParse(encoded, out var parsed, out var error), Is.True, error);
            Assert.That(parsed!.Count, Is.EqualTo(3));
            Assert.That(parsed.TryGetBytes(RoughtimeTags.NONC, out var parsedNonce), Is.True);
            Assert.That(parsedNonce, Is.EqualTo(nonce));

            // Wrap in ROUGHTIM packet header and parse back.
            var packet = RoughtimePacket.Encode(encoded);
            Assert.That(RoughtimePacket.TryParse(packet, out var payload, out var pktError), Is.True, pktError);
            Assert.That(payload!.Encode(), Is.EqualTo(encoded));

            // Bad magic must fail.
            var badMagic = (Byte[]) packet.Clone();
            badMagic[0] ^= 0xFF;
            Assert.That(RoughtimePacket.TryParse(badMagic, out _, out _), Is.False);

            // Trailing garbage beyond declared length must fail.
            var withTrailing = new Byte[packet.Length + 4];
            Buffer.BlockCopy(packet, 0, withTrailing, 0, packet.Length);
            Assert.That(RoughtimePacket.TryParse(withTrailing, out _, out _), Is.False);

            // Non-multiple-of-4 offset must fail (RFC 10049 § 4.2).
            var badOffset = (Byte[]) encoded.Clone();
            badOffset[4] |= 0x01; // offset[0] becomes odd
            Assert.That(RoughtimeMessage.TryParse(badOffset, out _, out _), Is.False);

        }

        #endregion

        #region Merkle tree batching (RFC 10049 § 5.3)

        [TestCase(1)]
        [TestCase(2)]
        [TestCase(3)]
        [TestCase(5)]
        [TestCase(8)]
        public void MerkleTree_Batching_VerifiesEveryLeafAndRejectsTampering(Int32 BatchSize)
        {

            var requests = new List<Byte[]>(BatchSize);
            for (var i = 0; i < BatchSize; i++)
                requests.Add(RandomNumberGenerator.GetBytes(1024));

            var (root, proofs) = RoughtimeMerkleTree.Build(requests);
            Assert.That(root.Length, Is.EqualTo(RoughtimeProtocol.HashLength));
            Assert.That(proofs.Count, Is.EqualTo(BatchSize));

            for (var i = 0; i < BatchSize; i++)
            {
                var (index, path) = proofs[i];
                Assert.That(index, Is.EqualTo((UInt32) i));

                Assert.That(RoughtimeMerkleTree.VerifyPath(requests[i], index, path, root),
                            Is.True,
                            $"Leaf {i}/{BatchSize} failed Merkle verification.");

                // RFC 10049 § 5.3: unused high bits in INDX MUST be zero.
                Assert.That(RoughtimeMerkleTree.VerifyPath(requests[i], index | 0x80000000u, path, root),
                            Is.False,
                            $"Leaf {i}/{BatchSize} accepted non-zero unused INDX bits.");

                // Mutating one byte of the request must break verification.
                var mutated = (Byte[]) requests[i].Clone();
                mutated[17] ^= 0x40;
                Assert.That(RoughtimeMerkleTree.VerifyPath(mutated, index, path, root),
                            Is.False,
                            $"Leaf {i}/{BatchSize} accepted mutated request.");
            }

        }

        #endregion

        #region All 8 crypto-agile suites (Ed25519, Ed448, ML-DSA, hybrids, SLH-DSA)

        [TestCase("ed25519")]
        [TestCase("ed448")]
        [TestCase("ml-dsa-44")]
        [TestCase("ml-dsa-65")]
        [TestCase("ml-dsa-87")]
        [TestCase("ed25519+ml-dsa-65")]
        [TestCase("ed448+ml-dsa-87")]
        [TestCase("slh-dsa-sha2-128s")]
        public void SignatureSuite_SignVerify_AndAlignmentPadding_WorkStrictly(String SuiteName)
        {

            Assert.That(RoughtimeSuites.TryGetByPublicKeyType(SuiteName, out var suite), Is.True);
            Assert.That(suite, Is.Not.Null);

            var keyPair = suite!.GenerateKeyPair();
            Assert.That(keyPair.PublicKey.Length, Is.EqualTo(suite.PublicKeySize));

            var payload = "test-payload"u8.ToArray();
            var sig     = suite.Sign(keyPair.PrivateKey, suite.ResponseContext, payload);
            Assert.That(sig.Length, Is.EqualTo(suite.SignatureSize));
            Assert.That(suite.Verify(keyPair.PublicKey, suite.ResponseContext, payload, sig), Is.True);

            // Wrong domain-separation context must fail.
            Assert.That(suite.Verify(keyPair.PublicKey, suite.DelegationContext, payload, sig), Is.False);

            // Tampering any byte of payload or signature must fail.
            var badPayload = (Byte[]) payload.Clone();
            badPayload[^1] ^= 0x01;
            Assert.That(suite.Verify(keyPair.PublicKey, suite.ResponseContext, badPayload, sig), Is.False);

            var badSig = (Byte[]) sig.Clone();
            badSig[0] ^= 0x80;
            Assert.That(suite.Verify(keyPair.PublicKey, suite.ResponseContext, payload, badSig), Is.False);

            // 4-byte wire alignment round-trip + strict zero-pad check.
            var padded = RoughtimeSuites.PadTo4(sig);
            Assert.That(padded.Length % 4, Is.EqualTo(0));
            Assert.That(RoughtimeSuites.TryUnpadFrom4(padded, sig.Length, out var unpadded), Is.True);
            Assert.That(unpadded.ToArray(), Is.EqualTo(sig));

            if (padded.Length > sig.Length)
            {
                var nonZeroPad = (Byte[]) padded.Clone();
                nonZeroPad[^1] = 0x01;
                Assert.That(RoughtimeSuites.TryUnpadFrom4(nonZeroPad, sig.Length, out _),
                            Is.False,
                            $"Suite {SuiteName} must reject non-zero 4-byte alignment padding.");
            }

        }

        [TestCase("ed25519+ml-dsa-65", 64)]
        [TestCase("ed448+ml-dsa-87",   114)]
        public void HybridSuite_RejectsTamperingInEitherClassicalOrPqcHalf(String SuiteName, Int32 ClassicalSigSize)
        {

            Assert.That(RoughtimeSuites.TryGetByPublicKeyType(SuiteName, out var suite), Is.True);
            var kp      = suite!.GenerateKeyPair();
            var payload = "hybrid-check"u8.ToArray();
            var sig     = suite.Sign(kp.PrivateKey, suite.ResponseContext, payload);

            Assert.That(suite.Verify(kp.PublicKey, suite.ResponseContext, payload, sig), Is.True);

            // Tamper classical half only.
            var badClassical = (Byte[]) sig.Clone();
            badClassical[ClassicalSigSize / 2] ^= 0x04;
            Assert.That(suite.Verify(kp.PublicKey, suite.ResponseContext, payload, badClassical), Is.False,
                        "Hybrid must fail if classical signature half is invalid.");

            // Tamper PQC half only.
            var badPqc = (Byte[]) sig.Clone();
            badPqc[ClassicalSigSize + 10] ^= 0x04;
            Assert.That(suite.Verify(kp.PublicKey, suite.ResponseContext, payload, badPqc), Is.False,
                        "Hybrid must fail if PQC signature half is invalid.");

        }

        #endregion

        #region Loopback Server <-> Client across all 8 suites, UDP/TCP, amplification & multi-key dispatch

        [Test]
        public async Task MultiSuiteServer_DispatchesAllEightSuitesOverTcp_AndUdpForCompactSuites()
        {

            var allKeys = RoughtimeSuites.All.Select(s => s.GenerateKeyPair()).ToArray();

            await using var server = new RoughtimeServer(
                                         RootKeys:       allKeys,
                                         Port:           IPPort.Zero,
                                         ListenAddress:  System.Net.IPAddress.Loopback,
                                         EnableUdp:      true,
                                         EnableTcp:      true
                                     );

            await server.StartAsync();

            var client = new RoughtimeClient(Timeout: TimeSpan.FromSeconds(10));

            foreach (var kp in allKeys)
            {
                var tcpEndpoint = new RoughtimeServerEndpoint(
                                      Name:       $"local-{kp.Suite.PublicKeyType}",
                                      Suite:      kp.Suite,
                                      PublicKey:  kp.PublicKey,
                                      Addresses:  [ new RoughtimeAddress(RoughtimeTransport.Tcp, "127.0.0.1", server.TcpPort!.Value) ]
                                  );

                var tcpResult = await client.QuerySingleAsync(tcpEndpoint);
                Assert.That(tcpResult.Success, Is.True,
                            $"TCP query failed for suite {kp.Suite.PublicKeyType}: {tcpResult.ErrorMessage}");
                Assert.That(tcpResult.NegotiatedVersion, Is.EqualTo(kp.Suite.VersionId));
                Assert.That(tcpResult.RadiusSeconds, Is.GreaterThanOrEqualTo(1u));
                Assert.That((tcpResult.Midpoint!.Value - DateTimeOffset.UtcNow).Duration(),
                            Is.LessThan(TimeSpan.FromSeconds(10)));

                // Classical Ed25519 and Ed448 fit comfortably in a single UDP datagram.
                if (kp.Suite.VersionId is RoughtimeVersions.V1_Ed25519 or RoughtimeVersions.Ed448)
                {
                    var udpEndpoint = new RoughtimeServerEndpoint(
                                          Name:       $"local-udp-{kp.Suite.PublicKeyType}",
                                          Suite:      kp.Suite,
                                          PublicKey:  kp.PublicKey,
                                          Addresses:  [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", server.UdpPort!.Value) ]
                                      );

                    var udpResult = await client.QuerySingleAsync(udpEndpoint);
                    Assert.That(udpResult.Success, Is.True,
                                $"UDP query failed for suite {kp.Suite.PublicKeyType}: {udpResult.ErrorMessage}");
                    Assert.That(udpResult.Transport, Is.EqualTo(RoughtimeTransport.Udp));
                }
            }

            Assert.That(server.Metrics.ResponsesSent, Is.GreaterThanOrEqualTo(allKeys.Length + 2));

        }

        [Test]
        public async Task Server_DropsShortUdpRequest_ForAmplificationGuard()
        {

            var key = RoughtimeSuites.Ed25519.GenerateKeyPair();

            await using var server = new RoughtimeServer(
                                         RootKeys:       [ key ],
                                         Port:           IPPort.Zero,
                                         ListenAddress:  System.Net.IPAddress.Loopback,
                                         EnableUdp:      true,
                                         EnableTcp:      false
                                     );
            await server.StartAsync();

            // Build an unpadded TCP-style request (< 1024 bytes) and feed it on the UDP path.
            var nonce        = RandomNumberGenerator.GetBytes(32);
            var shortRequest = RoughtimeClient.BuildRequestPacket(key.Suite, key.PublicKey, nonce, RoughtimeTransport.Tcp);
            Assert.That(shortRequest.Length, Is.LessThan(RoughtimeProtocol.MinUdpRequestMessageBytes));

            var reply = server.HandleRequestPacket(shortRequest, RoughtimeTransport.Udp);
            Assert.That(reply, Is.Null, "RFC 10049 § 9.7: UDP request shorter than 1024 bytes MUST NOT be answered.");
            Assert.That(server.Metrics.AmplificationRefused, Is.EqualTo(1));

        }

        #endregion

        #region Multi-server chaining, malfeasance proof & cold-start bootstrap (RFC 10049 § 6 & § 8)

        [Test]
        public async Task Chaining_HonestServers_Succeeds_AndBootstrapClockAdvancesMonotonically()
        {

            var key1 = RoughtimeSuites.Ed25519.GenerateKeyPair();
            var key2 = RoughtimeSuites.Ed448.GenerateKeyPair();
            var key3 = RoughtimeSuites.MLDsa65.GenerateKeyPair();

            await using var srv1 = new RoughtimeServer([ key1 ], Port: IPPort.Zero, ListenAddress: System.Net.IPAddress.Loopback, EnableUdp: true,  EnableTcp: true);
            await using var srv2 = new RoughtimeServer([ key2 ], Port: IPPort.Zero, ListenAddress: System.Net.IPAddress.Loopback, EnableUdp: true,  EnableTcp: true);
            await using var srv3 = new RoughtimeServer([ key3 ], Port: IPPort.Zero, ListenAddress: System.Net.IPAddress.Loopback, EnableUdp: false, EnableTcp: true);

            await srv1.StartAsync();
            await srv2.StartAsync();
            await srv3.StartAsync();

            var endpoints = new[]
            {
                new RoughtimeServerEndpoint("s1-ed25519", key1.Suite, key1.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", srv1.UdpPort!.Value) ]),
                new RoughtimeServerEndpoint("s2-ed448",   key2.Suite, key2.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", srv2.UdpPort!.Value) ]),
                new RoughtimeServerEndpoint("s3-mldsa65", key3.Suite, key3.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Tcp, "127.0.0.1", srv3.TcpPort!.Value) ])
            };

            var bootstrap = await RoughtimeBootstrap.EstablishAsync(endpoints, RepeatTwice: true, MinimumResponses: 3);

            Assert.That(bootstrap.Success, Is.True, bootstrap.ErrorMessage);
            Assert.That(bootstrap.TimeProvider, Is.Not.Null);
            Assert.That(bootstrap.Chain.MalfeasanceReport, Is.Null);
            Assert.That(bootstrap.Chain.Responses.Count, Is.EqualTo(6));

            var t0 = bootstrap.TimeProvider!.GetUtcNow();
            var u0 = bootstrap.TimeProvider.CurrentUncertainty;
            await Task.Delay(50);
            var t1 = bootstrap.TimeProvider.GetUtcNow();
            var u1 = bootstrap.TimeProvider.CurrentUncertainty;

            Assert.That(t1, Is.GreaterThan(t0));
            Assert.That(u1, Is.GreaterThanOrEqualTo(u0));
            Assert.That(bootstrap.TimeProvider.IsCertificateValidNow(t0 - TimeSpan.FromDays(1), t0 + TimeSpan.FromDays(1)), Is.True);
            Assert.That(bootstrap.TimeProvider.IsCertificateValidNow(t0 - TimeSpan.FromDays(30), t0 - TimeSpan.FromDays(10)), Is.False);
            Assert.That(bootstrap.TimeProvider.IsWithinRoughBound(DateTimeOffset.UtcNow, TimeSpan.FromSeconds(5)), Is.True);

        }

        [Test]
        public async Task Chaining_WithLyingServer_ProducesVerifiableMalfeasanceReport()
        {

            var key1 = RoughtimeSuites.Ed25519.GenerateKeyPair();
            var key2 = RoughtimeSuites.Ed25519.GenerateKeyPair();
            var key3 = RoughtimeSuites.Ed25519.GenerateKeyPair();

            var realNow  = DateTimeOffset.UtcNow;
            var fastNow  = realNow + TimeSpan.FromHours(2);

            await using var honest1 = new RoughtimeServer([ key1 ], Port: IPPort.Zero, ListenAddress: System.Net.IPAddress.Loopback, TimeProvider: new FixedTimeProvider(realNow));
            await using var liar2   = new RoughtimeServer([ key2 ], Port: IPPort.Zero, ListenAddress: System.Net.IPAddress.Loopback, TimeProvider: new FixedTimeProvider(fastNow));
            await using var honest3 = new RoughtimeServer([ key3 ], Port: IPPort.Zero, ListenAddress: System.Net.IPAddress.Loopback, TimeProvider: new FixedTimeProvider(realNow));

            await honest1.StartAsync();
            await liar2.StartAsync();
            await honest3.StartAsync();

            var endpoints = new[]
            {
                new RoughtimeServerEndpoint("honest-1", key1.Suite, key1.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", honest1.UdpPort!.Value) ]),
                new RoughtimeServerEndpoint("liar-2",   key2.Suite, key2.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", liar2.UdpPort!.Value) ]),
                new RoughtimeServerEndpoint("honest-3", key3.Suite, key3.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", honest3.UdpPort!.Value) ])
            };

            var client = new RoughtimeClient(Timeout: TimeSpan.FromSeconds(5));
            var chain  = await client.QueryChainAsync(endpoints, RepeatTwice: false, MinimumResponses: 3);

            Assert.That(chain.Success, Is.False);
            Assert.That(chain.MalfeasanceDetected, Is.True);
            Assert.That(chain.MalfeasanceReport, Is.Not.Null, "Causal contradiction must generate a malfeasance report.");

            var json = chain.MalfeasanceReport!.ToJson();
            Assert.That(RoughtimeMalfeasanceReport.TryParseJson(json, out var reparsed, out var parseErr), Is.True, parseErr);
            Assert.That(reparsed!.Verify(out var verifySummary), Is.True, $"Generated malfeasance report must verify: {verifySummary}");

        }

        private sealed class FixedTimeProvider(DateTimeOffset FixedUtcNow) : TimeProvider
        {
            public override DateTimeOffset GetUtcNow() => FixedUtcNow;
        }

        #endregion

    }

}
