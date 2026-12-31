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

using System.Net;
using System.Net.Sockets;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.NTPOverTLS;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Tests.NTS
{

    /// <summary>
    /// Sockets somebody else bound - systemd, for a .socket unit - and handed to the server:
    /// NTP, NTS-KE, NTP over TLS and SSH are answered on them, nothing of its own is bound, and
    /// a shutdown leaves them open, so that the next server made answers on them again.
    /// </summary>
    [TestFixture]
    [Category("LocalIntegration")]
    public class NTSServer_InheritedSockets_Tests
    {

        #region NTSKEAndNTP_AreAnsweredOnTheSocketsHanded_AndAgainByTheNextServer()

        [Test]
        public async Task NTSKEAndNTP_AreAnsweredOnTheSocketsHanded_AndAgainByTheNextServer()
        {

            using var udp  = BoundUDP(System.Net.IPAddress.Loopback);
            using var tcp  = ListeningTCP(System.Net.IPAddress.Loopback);

            var ntpPort    = IPPort.Parse(((IPEndPoint) udp.LocalEndPoint!).Port);
            var ntsKEPort  = IPPort.Parse(((IPEndPoint) tcp.LocalEndPoint!).Port);

            for (var generation = 1; generation <= 2; generation++)
            {

                var server = Made(udp, tcp, ntpPort, ntsKEPort);

                await server.Start();

                try
                {

                    var ntsClient      = new NTSClient(
                                             Hermod.DNS.DomainName.Localhost,
                                             NTSKE_Port:                  ntsKEPort,
                                             NTP_Port:                    ntpPort,
                                             IPVersionPreference:         IPVersionPreference.IPv4Only,
                                             RemoteCertificateValidator:  (sender,
                                                                           serverCertificate,
                                                                           certificateChain,
                                                                           ntsKETLSClient,
                                                                           sslPolicyErrors) => TLSValidationResult.Success()
                                         );

                    var ntsKEResult    = await ntsClient.GetNTSKERecords(RequestNTSPublicKeys: false, Timeout: Patience.ForAnAnswer);

                    Assert.That(ntsKEResult.Success, Is.True, $"server {generation}: {ntsKEResult.ErrorMessage}");

                    var ntsQueryResult = await ntsClient.QueryTime(NTSKEResponse:  ntsKEResult.Response!,
                                                                   Timeout:        TimeSpan.FromSeconds(10));

                    Assert.That(ntsQueryResult.Success, Is.True, $"server {generation}: {ntsQueryResult.ErrorMessage}");

                }
                finally
                {
                    await server.DisposeAsync();
                }

                // Still the caller's, and still open.
                Assert.That(udp.LocalEndPoint, Is.Not.Null, $"server {generation} closed the UDP socket it was handed");
                Assert.That(tcp.LocalEndPoint, Is.Not.Null, $"server {generation} closed the TCP socket it was handed");

            }

        }

        #endregion

        #region ThePortOfTheSocketHanded_IsNamed_AndAClientToldNoPortQueriesIt()

        /// <summary>
        /// Handed a UDP socket on another port than 123 and told no URL to advertise, the key
        /// exchange names that port and no host (RFC 8915 § 4.1.8: a client told nothing assumes
        /// 123) - and a client given no NTP port of its own queries it and is answered.
        /// </summary>
        [Test]
        public async Task ThePortOfTheSocketHanded_IsNamed_AndAClientToldNoPortQueriesIt()
        {

            using var udp      = BoundUDP(System.Net.IPAddress.Loopback);
            using var tcp      = ListeningTCP(System.Net.IPAddress.Loopback);

            var ntpPort        = IPPort.Parse(((IPEndPoint) udp.LocalEndPoint!).Port);
            var ntsKEPort      = IPPort.Parse(((IPEndPoint) tcp.LocalEndPoint!).Port);

            await using var server = new NTSServer(
                                         NTSKEHandshakeTimeout:  Patience.ForAnAnswer,
                                         NTSKERequestTimeout:    Patience.ForAnAnswer,
                                         MasterKeysFilePath:     null,
                                         InheritedNTPSockets:    [ udp ],
                                         InheritedNTSKESockets:  [ tcp ]
                                     );

            Assert.That(server.UDPPort, Is.EqualTo(ntpPort),   "the UDP port is that of the socket handed");
            Assert.That(server.TCPPort, Is.EqualTo(ntsKEPort), "the TCP port is that of the socket handed");

            await server.Start();

            var ntsClient      = new NTSClient(
                                     Hermod.DNS.DomainName.Localhost,
                                     NTSKE_Port:                  ntsKEPort,
                                     IPVersionPreference:         IPVersionPreference.IPv4Only,
                                     RemoteCertificateValidator:  (sender,
                                                                   serverCertificate,
                                                                   certificateChain,
                                                                   ntsKETLSClient,
                                                                   sslPolicyErrors) => TLSValidationResult.Success()
                                 );

            var ntsKEResult    = await ntsClient.GetNTSKERecords(RequestNTSPublicKeys: false, Timeout: Patience.ForAnAnswer);

            Assert.That(ntsKEResult.Success,                        Is.True, ntsKEResult.ErrorMessage);
            Assert.That(ntsKEResult.Response!.NTPv4Ports,           Is.EqualTo(new[] { ntpPort }), "the port named");
            Assert.That(ntsKEResult.Response!.NTPv4ServerNames,     Is.Empty,                      "no host named");

            var ntsQueryResult = await ntsClient.QueryTime(NTSKEResponse:  ntsKEResult.Response!,
                                                           Timeout:        TimeSpan.FromSeconds(10));

            Assert.That(ntsQueryResult.Success, Is.True, ntsQueryResult.ErrorMessage);

        }

        #endregion

        #region NTPOverTLSAndSSH_AreAnsweredOnTheSocketsHanded_AndAgainByTheNextServer()

        /// <summary>
        /// The listener of NTP over TLS and the SSH listener accept on sockets they were handed,
        /// as NTS-KE does: their ports are those of the sockets, a client is answered over each,
        /// and a server made after the first answers on them again.
        /// </summary>
        [Test]
        public async Task NTPOverTLSAndSSH_AreAnsweredOnTheSocketsHanded_AndAgainByTheNextServer()
        {

            using var udp      = BoundUDP(System.Net.IPAddress.Loopback);
            using var tls      = ListeningTCP(System.Net.IPAddress.Loopback);
            using var ssh      = ListeningTCP(System.Net.IPAddress.Loopback);

            var ntpPort        = IPPort.Parse(((IPEndPoint) udp.LocalEndPoint!).Port);
            var tlsPort        = IPPort.Parse(((IPEndPoint) tls.LocalEndPoint!).Port);
            var sshPort        = IPPort.Parse(((IPEndPoint) ssh.LocalEndPoint!).Port);

            // The host key a service keeps from one start to the next, as its clients pin it.
            var hostKey        = SshHostKey.GenerateEd25519();
            var clientKey      = SshHostKey.GenerateEd25519();

            for (var generation = 1; generation <= 2; generation++)
            {

                var server = new NTSServer(
                                 NTSKEHandshakeTimeout:       Patience.ForAnAnswer,
                                 NTSKERequestTimeout:         Patience.ForAnAnswer,
                                 NTSKEOverTLS:                false,
                                 MasterKeysFilePath:          null,
                                 SSHHostKeys:                 [ hostKey ],
                                 SSHAuthenticator:            SshUserAuthenticator.ForAuthorizedKeys(clientKey.PublicKeyBlob),
                                 InheritedNTPSockets:         [ udp ],
                                 InheritedNTPOverTLSSockets:  [ tls ],
                                 InheritedSSHSocket:          ssh
                             );

                Assert.That(server.NTPOverTLSPort, Is.EqualTo(tlsPort), "the NTP-over-TLS port is that of the socket handed");
                Assert.That(server.SSHPort,        Is.EqualTo(sshPort), "the SSH port is that of the socket handed");

                await server.Start();

                try
                {

                    var tlsResult      = await new NTPOverTLSClient(
                                                   "127.0.0.1",
                                                   tlsPort,
                                                   (sender, certificate, chain, client, policyErrors) => TLSValidationResult.Success(),
                                                   Timeout: Patience.ForAnAnswer
                                               ).QueryTime();

                    Assert.That(tlsResult.Success, Is.True, $"server {generation}, NTP over TLS: {tlsResult}");

                    await using var sshClient = await SSHClient.Connect(
                                                          "127.0.0.1",
                                                          sshPort,
                                                          new SSHClientOptions {
                                                              Username       = User_Id.Parse("ntske"),
                                                              Credentials    = [ clientKey ],
                                                              VerifyHostKey  = blob => blob.AsSpan().SequenceEqual(hostKey.PublicKeyBlob)
                                                          }
                                                      );

                    var ntsClient      = new NTSClient(
                                             Hermod.DNS.DomainName.Localhost,
                                             NTP_Port:             ntpPort,
                                             IPVersionPreference:  IPVersionPreference.IPv4Only
                                         );

                    var ntsKEResult    = await ntsClient.GetNTSKERecordsOverSSH(sshClient, Timeout: Patience.ForAnAnswer);

                    Assert.That(ntsKEResult.Success, Is.True, $"server {generation}, NTS-KE over SSH: {ntsKEResult.ErrorMessage}");

                    var ntsQueryResult = await ntsClient.QueryTime(NTSKEResponse:  ntsKEResult.Response!,
                                                                   Timeout:        TimeSpan.FromSeconds(10));

                    Assert.That(ntsQueryResult.Success, Is.True, $"server {generation}, NTS: {ntsQueryResult.ErrorMessage}");

                }
                finally
                {
                    await server.DisposeAsync();
                }

                Assert.That(tls.LocalEndPoint, Is.Not.Null, $"server {generation} closed the NTP-over-TLS socket it was handed");
                Assert.That(ssh.LocalEndPoint, Is.Not.Null, $"server {generation} closed the SSH socket it was handed");

            }

        }

        #endregion

        #region AnSSHSocketHanded_WithoutAnAuthenticator_IsRefused()

        /// <summary>
        /// A socket handed for SSH is an SSH listener as a port of its own is, and who may log in
        /// to it is never a default either.
        /// </summary>
        [Test]
        public void AnSSHSocketHanded_WithoutAnAuthenticator_IsRefused()
        {

            using var ssh = ListeningTCP(System.Net.IPAddress.Loopback);

            Assert.Throws<ArgumentException>(() => new NTSServer(MasterKeysFilePath: null, InheritedSSHSocket: ssh));

        }

        #endregion

        #region ASocketHandedToTwoListeners_IsRefused()

        /// <summary>
        /// One socket handed for two listeners would have each take the other's connections.
        /// </summary>
        [Test]
        public void ASocketHandedToTwoListeners_IsRefused()
        {

            using var tcp           = ListeningTCP(System.Net.IPAddress.Loopback);
            var       authenticator = SshUserAuthenticator.ForAuthorizedKeys(SshHostKey.GenerateEd25519().PublicKeyBlob);

            Assert.Throws<ArgumentException>(() => new NTSServer(MasterKeysFilePath: null, InheritedNTSKESockets: [ tcp ], InheritedNTPOverTLSSockets: [ tcp ]));
            Assert.Throws<ArgumentException>(() => new NTSServer(MasterKeysFilePath: null, InheritedNTSKESockets: [ tcp ], InheritedSSHSocket: tcp, SSHAuthenticator: authenticator));
            Assert.Throws<ArgumentException>(() => new NTSServer(MasterKeysFilePath: null, InheritedNTPOverTLSSockets: [ tcp ], InheritedSSHSocket: tcp, SSHAuthenticator: authenticator));

        }

        #endregion

        #region AnIPv4Client_OnASocketOfBothFamilies_IsAnswered()

        /// <summary>
        /// What systemd binds for "ListenDatagram=123": one socket on [::] for IPv6 and IPv4 at
        /// once - and a server made for an IPv4 address to listen on receives on it all the same.
        /// </summary>
        [Test]
        public async Task AnIPv4Client_OnASocketOfBothFamilies_IsAnswered()
        {

            if (!Socket.OSSupportsIPv6)
                Assert.Ignore("No IPv6 on this machine.");

            using var udp      = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp) { DualMode = true };
            udp.Bind(new IPEndPoint(System.Net.IPAddress.IPv6Any, 0));

            var ntpPort        = IPPort.Parse(((IPEndPoint) udp.LocalEndPoint!).Port);

            await using var server = new NTSServer(
                                         NTSKEHandshakeTimeout:  Patience.ForAnAnswer,
                                         NTSKERequestTimeout:    Patience.ForAnAnswer,
                                         NTSPort:              ntpPort,
                                         NTSKEOverTLS:         false,
                                         MasterKeysFilePath:   null,
                                         InheritedNTPSockets:  [ udp ]
                                     );

            await server.Start();

            var answer = await AskAsync(ntpPort, PlainRequest());

            Assert.That(answer,             Is.Not.Null, "no answer to 127.0.0.1 on a socket of both families");
            Assert.That(answer![0] & 0x07,  Is.EqualTo(4));

        }

        #endregion

        #region SocketsOfTheWrongKind_AreRefused()

        [Test]
        public void SocketsOfTheWrongKind_AreRefused()
        {

            using var udp = BoundUDP(System.Net.IPAddress.Loopback);
            using var tcp = ListeningTCP(System.Net.IPAddress.Loopback);

            Assert.Throws<ArgumentException>(() => new NTSServer(MasterKeysFilePath: null, InheritedNTPSockets:   [ tcp ]));
            Assert.Throws<ArgumentException>(() => new NTSServer(MasterKeysFilePath: null, InheritedNTSKESockets: [ udp ]));
            Assert.Throws<ArgumentException>(() => new NTSServer(MasterKeysFilePath: null, InheritedNTPOverTLSSockets: [ udp ]));
            Assert.Throws<ArgumentException>(() => new NTSServer(MasterKeysFilePath: null, InheritedSSHSocket: udp,
                                                                 SSHAuthenticator: SshUserAuthenticator.ForAuthorizedKeys(SshHostKey.GenerateEd25519().PublicKeyBlob)));

        }

        #endregion


        #region (private static) Made(UDP, TCP, NTPPort, NTSKEPort)

        private static NTSServer Made(Socket  UDP,
                                      Socket  TCP,
                                      IPPort  NTPPort,
                                      IPPort  NTSKEPort)

            => new (NTSKEPort:              NTSKEPort,
                    NTSPort:                NTPPort,
                    ExternalURLs:           [ URL.Parse($"udp://localhost:{NTPPort}") ],
                    MasterKeysFilePath:     null,
                    InheritedNTPSockets:    [ UDP ],
                    InheritedNTSKESockets:  [ TCP ]);

        #endregion

        #region (private static) BoundUDP(Address) / ListeningTCP(Address)

        private static Socket BoundUDP(System.Net.IPAddress Address)
        {
            var socket = new Socket(Address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            socket.Bind(new IPEndPoint(Address, 0));
            return socket;
        }

        private static Socket ListeningTCP(System.Net.IPAddress Address)
        {
            var socket = new Socket(Address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new IPEndPoint(Address, 0));
            socket.Listen(16);
            return socket;
        }

        #endregion

        #region (private static) PlainRequest()

        /// <summary>
        /// A plain NTPv4 client request: mode 3, a transmit timestamp of its own.
        /// </summary>
        private static Byte[] PlainRequest()
        {
            var request = new Byte[48];
            request[0]  = 0x23;
            Random.Shared.NextBytes(request.AsSpan(40, 8));
            return request;
        }

        #endregion

        #region (private static) AskAsync(NTPPort, Request)

        /// <summary>
        /// The request from 127.0.0.1, and the answer, or null when none came within two seconds.
        /// </summary>
        private static async Task<Byte[]?> AskAsync(IPPort  NTPPort,
                                                    Byte[]  Request)
        {

            using var udpClient = new UdpClient(new IPEndPoint(System.Net.IPAddress.Loopback, 0));

            await udpClient.SendAsync(Request, new IPEndPoint(System.Net.IPAddress.Loopback, NTPPort.ToUInt16()));

            try
            {
                return (await udpClient.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(2))).Buffer;
            }
            catch (TimeoutException)
            {
                return null;
            }

        }

        #endregion

    }

}
