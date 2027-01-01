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
using System.Diagnostics.Metrics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Norn.NTS;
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

        #region NobodyElseBindsAPortOfTheServer(TCP, IPv6)

        /// <summary>
        /// A server on every address has its ports for itself: Windows would let somebody else
        /// bind them on 127.0.0.1 and answer its clients there.
        /// </summary>
        [Test]
        public async Task NobodyElseBindsAPortOfTheServer([Values] Boolean  TCP,
                                                          [Values] Boolean  IPv6)
        {

            await using var server = new RoughtimeServer(
                                         Port:           IPPort.Zero,
                                         ListenAddress:  IPv6
                                                             ? System.Net.IPAddress.IPv6Any
                                                             : System.Net.IPAddress.Any
                                     );

            await server.StartAsync();

            using var somebodyElse = TCP
                                         ? new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)
                                         : new Socket(AddressFamily.InterNetwork, SocketType.Dgram,  ProtocolType.Udp);

            var port   = TCP ? server.TcpPort!.Value : server.UdpPort!.Value;

            var thrown = Assert.Catch<SocketException>(() => somebodyElse.Bind(new IPEndPoint(System.Net.IPAddress.Loopback, port.ToUInt16())),
                                                       $"somebody else has port {port} of a running server on 127.0.0.1");

            Assert.That(FreePorts.IsAPortTaken(thrown), Is.True, thrown?.ToString());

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

            // SLH-DSA-SHA2-128s signs both DELE and SREP in software and can take several seconds under parallel CI load.
            var client = new RoughtimeClient(Timeout: TimeSpan.FromSeconds(30));

            foreach (var kp in allKeys)
            {
                var tcpEndpoint = new RoughtimeServerEndpoint(
                                      Name:       $"local-{kp.Suite.PublicKeyType}",
                                      Suite:      kp.Suite,
                                      PublicKey:  kp.PublicKey,
                                      Addresses:  [ new RoughtimeAddress(RoughtimeTransport.Tcp, "127.0.0.1", server.TcpPort!.Value) ]
                                  );

                var before    = DateTimeOffset.UtcNow;
                var tcpResult = await client.QuerySingleAsync(tcpEndpoint);
                var after     = DateTimeOffset.UtcNow;
                Assert.That(tcpResult.Success, Is.True,
                            $"TCP query failed for suite {kp.Suite.PublicKeyType}: {tcpResult.ErrorMessage}");
                Assert.That(tcpResult.NegotiatedVersion, Is.EqualTo(kp.Suite.VersionId));
                Assert.That(tcpResult.RadiusSeconds, Is.GreaterThanOrEqualTo(1u));
                Assert.That(tcpResult.Midpoint, Is.Not.Null);
                if (tcpResult.Midpoint is DateTimeOffset midpoint)
                {
                    Assert.That(midpoint, Is.GreaterThanOrEqualTo(before - TimeSpan.FromSeconds(2)));
                    Assert.That(midpoint, Is.LessThanOrEqualTo(after + TimeSpan.FromSeconds(2)));
                }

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

            // Build an unpadded TCP-style request (~116 B, shorter than the ~416 B Ed25519 response)
            // and feed it on the UDP path. RFC 10049 § 5.1 / § 9.7 forbids sending a UDP response
            // larger than its request (while answering requests < 1024 B whose response still fits
            // without amplification is OPTIONAL).
            var nonce        = RandomNumberGenerator.GetBytes(32);
            var shortRequest = RoughtimeClient.BuildRequestPacket(key.Suite, key.PublicKey, nonce, RoughtimeTransport.Tcp);
            Assert.That(shortRequest.Length, Is.LessThan(400));

            var reply = server.HandleRequestPacket(shortRequest, RoughtimeTransport.Udp);
            Assert.That(reply, Is.Null, "RFC 10049 § 9.7: UDP response larger than the request MUST NOT be sent (amplification guard).");
            Assert.That(server.Metrics.AmplificationRefused, Is.EqualTo(1));

            // A 600-byte UDP request (< 1024 B, but larger than the 416 B Ed25519 response) causes
            // zero amplification and MAY be answered per RFC 10049 § 5.1 / § 9.7.
            var mediumMsg = new RoughtimeMessage([
                                new (RoughtimeTags.VER,  RoughtimeMessage.UInt32ListBytes([ RoughtimeVersions.V1_Ed25519 ])),
                                new (RoughtimeTags.SRV,  key.ServerId),
                                new (RoughtimeTags.NONC, nonce),
                                new (RoughtimeTags.TYPE, RoughtimeMessage.UInt32Bytes(RoughtimeProtocol.RequestType)),
                                new (RoughtimeTags.ZZZZ, new Byte[480])
                            ]);
            var mediumReq   = RoughtimePacket.Encode(mediumMsg);
            var mediumReply = server.HandleRequestPacket(mediumReq, RoughtimeTransport.Udp);
            Assert.That(mediumReply, Is.Not.Null, "Non-amplifying UDP request (< 1024 B, response <= request) is permitted by RFC 10049 § 5.1.");
            Assert.That(mediumReply!.Length, Is.LessThanOrEqualTo(mediumReq.Length));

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

        #region Persistent key store, System.Diagnostics.Metrics & systemd socket activation

        [Test]
        public void KeyStore_CreateLoad_PreservesIdentityAcrossRestarts_AndRejectsTamperedKeys()
        {

            var path = Path.Combine(Path.GetTempPath(), $"norn-rt-keys-{Guid.NewGuid():N}.json");

            try
            {

                var (createdKeys, wasCreated) = RoughtimeKeyStore.LoadOrCreate(
                                                    path,
                                                    [ RoughtimeSuites.Ed25519, RoughtimeSuites.Ed448, RoughtimeSuites.MLDsa65 ]
                                                );

                Assert.That(wasCreated, Is.True);
                Assert.That(createdKeys.Count, Is.EqualTo(3));

                var (reloadedKeys, wasCreatedAgain) = RoughtimeKeyStore.LoadOrCreate(path);
                Assert.That(wasCreatedAgain, Is.False);
                Assert.That(reloadedKeys.Count, Is.EqualTo(3));

                for (var i = 0; i < 3; i++)
                {
                    Assert.That(reloadedKeys[i].Suite.VersionId, Is.EqualTo(createdKeys[i].Suite.VersionId));
                    Assert.That(reloadedKeys[i].PublicKey,       Is.EqualTo(createdKeys[i].PublicKey));
                    Assert.That(reloadedKeys[i].PrivateKey,      Is.EqualTo(createdKeys[i].PrivateKey));
                }

                // Corrupt one character of the stored publicKey so privateKey != publicKey.
                var json = File.ReadAllText(path);
                var origPubB64 = Convert.ToBase64String(createdKeys[0].PublicKey);
                var flippedPub = (Byte[]) createdKeys[0].PublicKey.Clone();
                flippedPub[0] ^= 0xFF;
                var badPubB64  = Convert.ToBase64String(flippedPub);
                File.WriteAllText(path, json.Replace(origPubB64, badPubB64, StringComparison.Ordinal));

                var ex = Assert.Throws<InvalidDataException>(() => RoughtimeKeyStore.Load(path));
                Assert.That(ex!.Message, Does.Contain("does not match"));
                Assert.That(ex.Message,  Does.Not.Contain(Convert.ToBase64String(createdKeys[0].PrivateKey)));

            }
            finally
            {
                try { File.Delete(path); } catch { }
            }

        }


        [Test]
        public async Task Server_PublishesDiagnosticsMetrics_ThroughMeterListener()
        {

            var counters   = new Dictionary<String, Int64>(StringComparer.Ordinal);
            var durations  = new List<Double>();
            var key        = RoughtimeSuites.Ed25519.GenerateKeyPair();

            await using var server = new RoughtimeServer(
                                         RootKeys:       [ key ],
                                         Port:           IPPort.Zero,
                                         ListenAddress:  System.Net.IPAddress.Loopback,
                                         EnableUdp:      true,
                                         EnableTcp:      true
                                     );
            await server.StartAsync();

            var myPort = (Int32) server.UdpPort!.Value.ToUInt16();

            using var listener = new MeterListener();
            listener.InstrumentPublished = (instrument, l) => {
                if (instrument.Meter.Name == RoughtimeServerMeter.MeterName)
                    l.EnableMeasurementEvents(instrument);
            };
            listener.SetMeasurementEventCallback<Int64>((instrument, measurement, tags, _) => {
                var portMatches = false;
                String? qualifier = null;
                foreach (var tag in tags)
                {
                    if (tag.Key == "server.port" && tag.Value is Int32 p && p == myPort)
                        portMatches = true;
                    if (tag.Key is "norn.transport" or "norn.reason")
                        qualifier = tag.Value?.ToString();
                }
                if (portMatches)
                    counters[qualifier is null ? instrument.Name : $"{instrument.Name}:{qualifier}"] = measurement;
            });
            listener.SetMeasurementEventCallback<Double>((instrument, measurement, tags, _) => {
                foreach (var tag in tags)
                {
                    if (tag.Key == "server.port" && tag.Value is Int32 p && p == myPort)
                    {
                        durations.Add(measurement);
                        break;
                    }
                }
            });
            listener.Start();

            var client = new RoughtimeClient(Timeout: TimeSpan.FromSeconds(5));
            var udpEp  = new RoughtimeServerEndpoint("u", key.Suite, key.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", server.UdpPort.Value) ]);
            var tcpEp  = new RoughtimeServerEndpoint("t", key.Suite, key.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Tcp, "127.0.0.1", server.TcpPort!.Value) ]);

            Assert.That((await client.QuerySingleAsync(udpEp)).Success, Is.True);
            Assert.That((await client.QuerySingleAsync(tcpEp)).Success, Is.True);

            // Trigger amplification refusal directly.
            var shortReq = RoughtimeClient.BuildRequestPacket(key.Suite, key.PublicKey, RandomNumberGenerator.GetBytes(32), RoughtimeTransport.Tcp);
            Assert.That(server.HandleRequestPacket(shortReq, RoughtimeTransport.Udp), Is.Null);

            listener.RecordObservableInstruments();

            Assert.Multiple(() => {
                Assert.That(counters["norn.roughtime.server.requests:udp"],                    Is.GreaterThanOrEqualTo(1));
                Assert.That(counters["norn.roughtime.server.requests:tcp"],                    Is.GreaterThanOrEqualTo(1));
                Assert.That(counters["norn.roughtime.server.responses"],                       Is.GreaterThanOrEqualTo(2));
                Assert.That(counters["norn.roughtime.server.requests.refused:amplification"],  Is.EqualTo(1));
                Assert.That(counters["norn.roughtime.server.delegation_rotations"],            Is.EqualTo(1));
                Assert.That(durations.Count,                                                   Is.GreaterThanOrEqualTo(2));
            });

        }


        [Test]
        public async Task SystemdSockets_RoutesRoughtimeUdpAndTcp_AndServerLeavesInheritedSocketsOpen()
        {

            var udpSock = new Socket(AddressFamily.InterNetwork, SocketType.Dgram,  ProtocolType.Udp);
            var tcpSock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            udpSock.Bind(new IPEndPoint(System.Net.IPAddress.Loopback, 0));
            tcpSock.Bind(new IPEndPoint(System.Net.IPAddress.Loopback, 0));
            tcpSock.Listen(16);

            using var systemd = SystemdSockets.From(
                                    ListenPID:      "4242",
                                    ListenFDs:      "2",
                                    ListenFDNames:  "roughtime:roughtime",
                                    ProcessId:      4242,
                                    SocketOf:       fd => fd == 3 ? udpSock : tcpSock
                                );

            Assert.That(systemd, Is.Not.Null);
            Assert.That(systemd!.RoughtimeUDP.Count, Is.EqualTo(1));
            Assert.That(systemd.RoughtimeTCP.Count,  Is.EqualTo(1));

            var key    = RoughtimeSuites.Ed448.GenerateKeyPair();
            var client = new RoughtimeClient(Timeout: TimeSpan.FromSeconds(5));

            await using (var server1 = new RoughtimeServer(
                                           RootKeys:             [ key ],
                                           InheritedUdpSockets:  systemd.RoughtimeUDP,
                                           InheritedTcpSockets:  systemd.RoughtimeTCP
                                       ))
            {
                await server1.StartAsync();

                var udpRes = await client.QuerySingleAsync(new RoughtimeServerEndpoint(
                                 "sd-udp", key.Suite, key.PublicKey,
                                 [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", server1.UdpPort!.Value) ]));
                var tcpRes = await client.QuerySingleAsync(new RoughtimeServerEndpoint(
                                 "sd-tcp", key.Suite, key.PublicKey,
                                 [ new RoughtimeAddress(RoughtimeTransport.Tcp, "127.0.0.1", server1.TcpPort!.Value) ]));

                Assert.That(udpRes.Success, Is.True, udpRes.ErrorMessage);
                Assert.That(tcpRes.Success, Is.True, tcpRes.ErrorMessage);
            }

            // Inherited sockets must still be open after server1 shuts down (owned by SystemdSockets).
            Assert.That(udpSock.LocalEndPoint, Is.Not.Null);
            Assert.That(tcpSock.LocalEndPoint, Is.Not.Null);

        }

        [Test]
        public async Task TcpLimits_EnforcePerClientCap_GlobalCap_IdleTimeout_AndAbsoluteLifetime()
        {

            var key = RoughtimeSuites.Ed25519.GenerateKeyPair();

            // 1. Per-client cap (2) + global cap (3): a client on 127.0.0.1 holding 2 idle sockets
            //    has its 3rd rejected, while 127.0.0.2 still gets served; once all 3 global slots
            //    are held, another distinct IP (127.0.0.3) is also rejected until slots free up.
            await using (var server = new RoughtimeServer(
                                          RootKeys:                     [ key ],
                                          Port:                         IPPort.Zero,
                                          ListenAddress:                System.Net.IPAddress.Any,
                                          EnableUdp:                    false,
                                          EnableTcp:                    true,
                                          MaxConcurrentTcpConnections:  3,
                                          MaxTcpConnectionsPerClient:   2,
                                          TcpIdleTimeout:               TimeSpan.FromSeconds(10),
                                          MaxTcpConnectionLifetime:     TimeSpan.FromSeconds(30)
                                      ))
            {
                await server.StartAsync();
                var port = server.TcpPort!.Value.ToUInt16();

                using var hold1 = new TcpClient(new IPEndPoint(System.Net.IPAddress.Parse("127.0.0.1"), 0));
                using var hold2 = new TcpClient(new IPEndPoint(System.Net.IPAddress.Parse("127.0.0.1"), 0));
                await hold1.ConnectAsync(System.Net.IPAddress.Parse("127.0.0.1"), port);
                await hold2.ConnectAsync(System.Net.IPAddress.Parse("127.0.0.1"), port);

                // Wait until the accept loop has registered both slots.
                Assert.That(() => server.OpenTcpConnections, Is.EqualTo(2).After(5000, 20));

                // 3rd connection from 127.0.0.1 exceeds MaxTcpConnectionsPerClient=2 -> closed immediately.
                using (var excessSameIp = new TcpClient(new IPEndPoint(System.Net.IPAddress.Parse("127.0.0.1"), 0)))
                {
                    await excessSameIp.ConnectAsync(System.Net.IPAddress.Parse("127.0.0.1"), port);
                    var req = RoughtimeClient.BuildRequestPacket(key.Suite, key.PublicKey, RandomNumberGenerator.GetBytes(32), RoughtimeTransport.Tcp);
                    try
                    {
                        await excessSameIp.GetStream().WriteAsync(req);
                        var buf = new Byte[16];
                        var n   = await excessSameIp.GetStream().ReadAsync(buf);
                        Assert.That(n, Is.Zero, "Excess per-client TCP connection must be closed by server.");
                    }
                    catch (IOException) { /* RST/FIN from server */ }
                    catch (SocketException) { /* RST from server */ }
                }

                Assert.That(() => server.Metrics.TcpConnectionsRejected, Is.GreaterThanOrEqualTo(1).After(5000, 20));

                // Different client IP (127.0.0.2) still has a free global slot (2/3 used).
                using var hold3 = new TcpClient(new IPEndPoint(System.Net.IPAddress.Parse("127.0.0.2"), 0));
                await hold3.ConnectAsync(System.Net.IPAddress.Parse("127.0.0.2"), port);
                var reqOther = RoughtimeClient.BuildRequestPacket(key.Suite, key.PublicKey, RandomNumberGenerator.GetBytes(32), RoughtimeTransport.Tcp);
                await hold3.GetStream().WriteAsync(reqOther);
                var repOther = await RoughtimePacket.ReadFromStreamAsync(hold3.GetStream());
                Assert.That(repOther, Is.Not.Null, "A different client IP must still be served while slots remain.");
                Assert.That(() => server.OpenTcpConnections, Is.EqualTo(3).After(5000, 20));

                // Now all 3 global slots are occupied -> 127.0.0.3 must be rejected by global SemaphoreSlim.
                var rejectedBefore = server.Metrics.TcpConnectionsRejected;
                using (var excessGlobal = new TcpClient(new IPEndPoint(System.Net.IPAddress.Parse("127.0.0.3"), 0)))
                {
                    await excessGlobal.ConnectAsync(System.Net.IPAddress.Parse("127.0.0.3"), port);
                    try
                    {
                        await excessGlobal.GetStream().WriteAsync(reqOther);
                        var buf = new Byte[16];
                        var n   = await excessGlobal.GetStream().ReadAsync(buf);
                        Assert.That(n, Is.Zero, "Excess global TCP connection must be closed by server.");
                    }
                    catch (IOException) { }
                    catch (SocketException) { }
                }

                Assert.That(() => server.Metrics.TcpConnectionsRejected, Is.GreaterThan(rejectedBefore).After(5000, 20));

                hold1.Close();
                hold2.Close();
                hold3.Close();
                Assert.That(() => server.OpenTcpConnections, Is.EqualTo(0).After(5000, 20));
            }

            // 2. Absolute lifetime caps a trickle client that never goes idle.
            await using (var server = new RoughtimeServer(
                                          RootKeys:                     [ key ],
                                          Port:                         IPPort.Zero,
                                          ListenAddress:                System.Net.IPAddress.Loopback,
                                          EnableUdp:                    false,
                                          EnableTcp:                    true,
                                          TcpIdleTimeout:               TimeSpan.FromSeconds(5),
                                          MaxTcpConnectionLifetime:     TimeSpan.FromMilliseconds(300)
                                      ))
            {
                await server.StartAsync();
                using var trickle = new TcpClient();
                await trickle.ConnectAsync(System.Net.IPAddress.Loopback, server.TcpPort!.Value.ToUInt16());
                var stream = trickle.GetStream();

                var answers = 0;
                var closed  = false;
                var limit   = DateTime.UtcNow + TimeSpan.FromSeconds(5);

                while (DateTime.UtcNow < limit)
                {
                    try
                    {
                        var req = RoughtimeClient.BuildRequestPacket(key.Suite, key.PublicKey, RandomNumberGenerator.GetBytes(32), RoughtimeTransport.Tcp);
                        await stream.WriteAsync(req);
                        var resp = await RoughtimePacket.ReadFromStreamAsync(stream);
                        if (resp is null)
                        {
                            closed = true;
                            break;
                        }
                        answers++;
                        await Task.Delay(75);
                    }
                    catch (IOException)
                    {
                        closed = true;
                        break;
                    }
                    catch (SocketException)
                    {
                        closed = true;
                        break;
                    }
                }

                Assert.That(answers, Is.GreaterThanOrEqualTo(1), "Trickle client should receive at least one initial answer.");
                Assert.That(closed,  Is.True, "Server must terminate TCP connection once MaxTcpConnectionLifetime expires.");
                Assert.That(() => server.OpenTcpConnections, Is.EqualTo(0).After(5000, 20));
            }

            // 3. Idle timeout closes a half-open slowloris socket sending only partial header bytes.
            await using (var server = new RoughtimeServer(
                                          RootKeys:                     [ key ],
                                          Port:                         IPPort.Zero,
                                          ListenAddress:                System.Net.IPAddress.Loopback,
                                          EnableUdp:                    false,
                                          EnableTcp:                    true,
                                          TcpIdleTimeout:               TimeSpan.FromMilliseconds(200),
                                          MaxTcpConnectionLifetime:     TimeSpan.FromSeconds(10)
                                      ))
            {
                await server.StartAsync();
                using var slowloris = new TcpClient();
                await slowloris.ConnectAsync(System.Net.IPAddress.Loopback, server.TcpPort!.Value.ToUInt16());
                // Send only 4 bytes of "ROUG" and stall.
                await slowloris.GetStream().WriteAsync("ROUG"u8.ToArray());

                Assert.That(() => server.OpenTcpConnections, Is.EqualTo(0).After(5000, 25),
                            "Half-open TCP connection must be reaped after TcpIdleTimeout.");
            }

        }

        [Test]
        public async Task ClientBackoff_FollowsRfc10049Formula_DoesNotResetOnInvalidSignature_AndResetsOnValidSignedResponse()
        {

            // 1. Exact RFC 10049 § 5 formula: min(1.5^(n-1), 86400) seconds.
            var policy = RoughtimeBackoffPolicy.Default;
            Assert.Multiple(() => {
                Assert.That(policy.IntervalForFailure(0),     Is.EqualTo(TimeSpan.Zero));
                Assert.That(policy.IntervalForFailure(1),     Is.EqualTo(TimeSpan.FromSeconds(1.0)));
                Assert.That(policy.IntervalForFailure(2),     Is.EqualTo(TimeSpan.FromSeconds(1.5)));
                Assert.That(policy.IntervalForFailure(3),     Is.EqualTo(TimeSpan.FromSeconds(2.25)));
                Assert.That(policy.IntervalForFailure(4),     Is.EqualTo(TimeSpan.FromSeconds(3.375)));
                Assert.That(policy.IntervalForFailure(100),   Is.EqualTo(TimeSpan.FromHours(24)));
                Assert.That(policy.IntervalForFailure(10000), Is.EqualTo(TimeSpan.FromHours(24)));
            });

            // 2. Per-server backoff progression using an injectable clock:
            //    - Unreachable server -> failure 1 (1.0 s), immediate retry blocked without network I/O
            //    - Advance 1.0 s -> invalidly signed response (grease 100%) -> failure 2 (1.5 s), MUST NOT reset!
            //    - Honest second server on the same client is unaffected
            //    - Advance 1.5 s -> validly signed response -> resets ConsecutiveFailures to 0!
            var clock    = new SteppingTimeProvider(DateTimeOffset.UtcNow);
            var client   = new RoughtimeClient(Timeout: TimeSpan.FromMilliseconds(250), TimeProvider: clock);

            var keyA     = RoughtimeSuites.Ed25519.GenerateKeyPair();
            var keyB     = RoughtimeSuites.Ed25519.GenerateKeyPair();

            // Closed TCP port to trigger immediate failure #1.
            var deadPort = FreePorts.TCP();
            var epDead   = new RoughtimeServerEndpoint("server-a", keyA.Suite, keyA.PublicKey,
                                                       [ new RoughtimeAddress(RoughtimeTransport.Tcp, "127.0.0.1", deadPort) ]);

            var fail1 = await client.QuerySingleAsync(epDead);
            Assert.That(fail1.Success, Is.False);
            Assert.That(client.GetBackoffState(epDead).ConsecutiveFailures, Is.EqualTo(1));
            Assert.That(client.GetBackoffState(epDead).LastBackoffInterval, Is.EqualTo(TimeSpan.FromSeconds(1.0)));

            // Before 1.0 s has elapsed, client refuses immediately with BackoffRemaining > 0.
            clock.Advance(TimeSpan.FromMilliseconds(500));
            var blocked = await client.QuerySingleAsync(epDead);
            Assert.That(blocked.Success,          Is.False);
            Assert.That(blocked.BackoffRemaining, Is.EqualTo(TimeSpan.FromMilliseconds(500)));
            Assert.That(client.GetBackoffState(epDead).ConsecutiveFailures, Is.EqualTo(1),
                        "A locally gated attempt must not send packets or double-count failure.");

            // Another server (keyB) on the same client has its own independent state and succeeds immediately.
            await using var serverB = new RoughtimeServer([ keyB ], Port: IPPort.Zero, ListenAddress: System.Net.IPAddress.Loopback, EnableUdp: false, EnableTcp: true);
            await serverB.StartAsync();
            var epB = new RoughtimeServerEndpoint("server-b", keyB.Suite, keyB.PublicKey,
                                                  [ new RoughtimeAddress(RoughtimeTransport.Tcp, "127.0.0.1", serverB.TcpPort!.Value) ]);
            Assert.That((await client.QuerySingleAsync(epB)).Success, Is.True);

            // Advance past the 1.0 s window, and point server-a at an instance with 100% corrupted SIG (GreaseProbability=1.0).
            // RFC 10049 § 5: receiving an improperly signed response MUST NOT reset the retry interval!
            clock.Advance(TimeSpan.FromMilliseconds(500));
            await using (var badSigA = new RoughtimeServer([ keyA ], Port: IPPort.Zero, ListenAddress: System.Net.IPAddress.Loopback, EnableUdp: false, EnableTcp: true, GreaseProbability: 1.0))
            {
                await badSigA.StartAsync();
                var epBadA = new RoughtimeServerEndpoint("server-a", keyA.Suite, keyA.PublicKey,
                                                         [ new RoughtimeAddress(RoughtimeTransport.Tcp, "127.0.0.1", badSigA.TcpPort!.Value) ]);

                var fail2 = await client.QuerySingleAsync(epBadA);
                Assert.That(fail2.Success, Is.False);
                Assert.That(client.GetBackoffState(epBadA).ConsecutiveFailures, Is.EqualTo(2));
                Assert.That(client.GetBackoffState(epBadA).LastBackoffInterval, Is.EqualTo(TimeSpan.FromSeconds(1.5)));
            }

            // Advance past 1.5 s and now let server-a answer with a properly signed valid response -> resets backoff to 0!
            clock.Advance(TimeSpan.FromSeconds(1.5));
            await using (var goodA = new RoughtimeServer([ keyA ], Port: IPPort.Zero, ListenAddress: System.Net.IPAddress.Loopback, EnableUdp: false, EnableTcp: true))
            {
                await goodA.StartAsync();
                var epGoodA = new RoughtimeServerEndpoint("server-a", keyA.Suite, keyA.PublicKey,
                                                          [ new RoughtimeAddress(RoughtimeTransport.Tcp, "127.0.0.1", goodA.TcpPort!.Value) ]);

                var ok = await client.QuerySingleAsync(epGoodA);
                Assert.That(ok.Success, Is.True, ok.ErrorMessage);
                Assert.That(client.GetBackoffState(epGoodA).ConsecutiveFailures,  Is.EqualTo(0));
                Assert.That(client.GetBackoffState(epGoodA).NextAllowedAttemptAt, Is.Null);
            }

        }

        private sealed class SteppingTimeProvider(DateTimeOffset InitialUtcNow) : TimeProvider
        {
            private DateTimeOffset current = InitialUtcNow;
            public void Advance(TimeSpan Delta) => current += Delta;
            public override DateTimeOffset GetUtcNow() => current;
        }

        [Test]
        public void RoughtimeTimeProvider_IsCertificateValidNow_RequiresFullContainmentOfUncertaintyInterval()
        {

            var anchor   = new DateTimeOffset(2027, 1, 1, 12, 0, 0, TimeSpan.Zero);
            var provider = new RoughtimeTimeProvider(anchor, InitialUncertainty: TimeSpan.FromSeconds(10), FrequencyErrorBound: 0);
            var now      = provider.GetUtcNow();

            Assert.Multiple(() => {
                // Entire [now - 10s, now + 10s] lies inside [now - 30s, now + 30s] -> accepted.
                Assert.That(provider.IsCertificateValidNow(now - TimeSpan.FromSeconds(30), now + TimeSpan.FromSeconds(30)), Is.True);

                // Partial overlap at NotAfter: expired 2s ago (still inside [now - 10s, now + 10s]) -> MUST be rejected.
                Assert.That(provider.IsCertificateValidNow(now - TimeSpan.FromDays(1), now - TimeSpan.FromSeconds(2)), Is.False,
                            "Certificate that expired within the uncertainty radius must be rejected.");

                // Partial overlap at NotAfter: expires 5s from now while uncertainty is 10s -> MUST be rejected.
                Assert.That(provider.IsCertificateValidNow(now - TimeSpan.FromDays(1), now + TimeSpan.FromSeconds(5)), Is.False,
                            "Certificate expiring before (now + uncertainty) must be rejected.");

                // Partial overlap at NotBefore: became valid only 5s ago while uncertainty is 10s -> MUST be rejected.
                Assert.That(provider.IsCertificateValidNow(now - TimeSpan.FromSeconds(5), now + TimeSpan.FromDays(1)), Is.False,
                            "Certificate with NotBefore after (now - uncertainty) must be rejected.");

                // Partial overlap at NotBefore: not valid until 2s in the future -> MUST be rejected.
                Assert.That(provider.IsCertificateValidNow(now + TimeSpan.FromSeconds(2), now + TimeSpan.FromDays(1)), Is.False,
                            "Certificate not yet valid at now must be rejected.");
            });

        }

        [Test]
        public async Task ChainDefaults_RequireThreeServers_IncludeSpreadAndHalfRttInRadius_AndHandleExtremeMidpSafely()
        {

            // 1. Extreme valid uint64 MIDP (> DateTimeOffset.MaxValue) must return null from Midpoint
            //    instead of throwing ArgumentOutOfRangeException or wrapping negative.
            var extremeResult = new RoughtimeQueryResult(
                                    Success:          true,
                                    ServerName:       "extreme",
                                    Transport:        RoughtimeTransport.Udp,
                                    MidpointSeconds:  UInt64.MaxValue,
                                    RadiusSeconds:    3,
                                    RoundTripTime:    TimeSpan.FromMilliseconds(200)
                                );
            Assert.That(() => extremeResult.Midpoint, Throws.Nothing);
            Assert.That(extremeResult.Midpoint,        Is.Null);
            Assert.That(extremeResult.EffectiveRadius, Is.EqualTo(TimeSpan.FromMilliseconds(3100)));

            // 2. Default MinimumResponses is 3 (RFC 10049 § 8.1): only 2 servers must fail unless caller lowers it.
            var k1 = RoughtimeSuites.Ed25519.GenerateKeyPair();
            var k2 = RoughtimeSuites.Ed25519.GenerateKeyPair();
            var k3 = RoughtimeSuites.Ed25519.GenerateKeyPair();
            var t0 = DateTimeOffset.UtcNow;

            await using var s1 = new RoughtimeServer([ k1 ], Port: IPPort.Zero, ListenAddress: System.Net.IPAddress.Loopback, TimeProvider: new FixedTimeProvider(t0),                          RadiusSeconds: 3);
            await using var s2 = new RoughtimeServer([ k2 ], Port: IPPort.Zero, ListenAddress: System.Net.IPAddress.Loopback, TimeProvider: new FixedTimeProvider(t0 + TimeSpan.FromSeconds(2)), RadiusSeconds: 3);
            await using var s3 = new RoughtimeServer([ k3 ], Port: IPPort.Zero, ListenAddress: System.Net.IPAddress.Loopback, TimeProvider: new FixedTimeProvider(t0 + TimeSpan.FromSeconds(4)), RadiusSeconds: 3);

            await s1.StartAsync();
            await s2.StartAsync();
            await s3.StartAsync();

            var ep1 = new RoughtimeServerEndpoint("s1", k1.Suite, k1.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", s1.UdpPort!.Value) ]);
            var ep2 = new RoughtimeServerEndpoint("s2", k2.Suite, k2.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", s2.UdpPort!.Value) ]);
            var ep3 = new RoughtimeServerEndpoint("s3", k3.Suite, k3.PublicKey, [ new RoughtimeAddress(RoughtimeTransport.Udp, "127.0.0.1", s3.UdpPort!.Value) ]);

            var twoOnly = await new RoughtimeClient().QueryChainAsync([ ep1, ep2 ], RepeatTwice: false);
            Assert.That(twoOnly.Success,      Is.False, "Default MinimumResponses=3 (RFC 10049 § 8.1) must not succeed with only 2 servers.");
            Assert.That(twoOnly.ErrorMessage, Does.Contain("3 required"));

            // 3. Three servers spanning 4 seconds (causally consistent because 3+3=6 >= 4):
            //    reported Radius MUST include both inter-server spread (~4 s) and RADI (3 s) + RTT/2 => >= 6.9 s!
            var three = await new RoughtimeClient().QueryChainAsync([ ep1, ep2, ep3 ], RepeatTwice: false);
            Assert.That(three.Success, Is.True, three.ErrorMessage);
            Assert.That(three.Radius,  Is.GreaterThanOrEqualTo(TimeSpan.FromSeconds(6.5)),
                        $"Chain radius ({three.Radius}) must include server spread (~4 s) + RADI (3 s) + RTT/2.");

        }

        #endregion

    }

}
