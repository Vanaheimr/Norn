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
using org.GraphDefined.Vanaheimr.Norn.NTS;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Tests.NTS
{

    /// <summary>
    /// The ports a server binds itself are its own: nobody else answers on 127.0.0.1 beside its
    /// wildcard address. Windows allows that unless told otherwise, and the server's clients on
    /// the same machine then reached somebody else, without either of the two hearing of it.
    /// </summary>
    [TestFixture]
    [Category("LocalIntegration")]
    public class NTSServer_ExclusivePorts_Tests
    {

        #region Data

        /// <summary>
        /// The ports a server binds itself. That of SSH is not among them: Hermod's SSH server
        /// binds it.
        /// </summary>
        public enum Ports
        {
            NTP,
            NTSKE,
            NTPOverTLS
        }

        private static NTSServer NewServer(IPPort?            NTPPort           = null,
                                           IPPort?            NTSKEPort         = null,
                                           IPPort?            NTPOverTLSPort    = null,
                                           Hermod.IPAddress?  ListenIPAddress   = null)

            => new (NTSPort:                NTPPort        ?? FreePorts.UDP(),
                    NTSKEPort:              NTSKEPort      ?? FreePorts.TCP(),
                    NTPOverTLSPort:         NTPOverTLSPort ?? FreePorts.TCP(),
                    ListenIPAddress:        ListenIPAddress,
                    NTSKEHandshakeTimeout:  Patience.ForAnAnswer,
                    NTSKERequestTimeout:    Patience.ForAnAnswer,
                    MasterKeysFilePath:     null);

        private static IPPort PortOf(NTSServer  Server,
                                     Ports      Port)

            => Port switch {
                   Ports.NTP    => Server.UDPPort,
                   Ports.NTSKE  => Server.TCPPort,
                   _            => Server.NTPOverTLSPort!.Value
               };

        private static Socket SocketFor(Ports Port)

            => Port == Ports.NTP
                   ? new Socket(AddressFamily.InterNetwork, SocketType.Dgram,  ProtocolType.Udp)
                   : new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

        #endregion


        #region NobodyElseBindsAPortOfTheServer(Port, IPv6, ReuseAddress)

        /// <summary>
        /// While the server runs, nobody else gets one of its ports on 127.0.0.1 - not where the
        /// server listens on both address families, and not by asking to reuse the address.
        /// </summary>
        [Test]
        public async Task NobodyElseBindsAPortOfTheServer([Values] Ports    Port,
                                                          [Values] Boolean  IPv6,
                                                          [Values] Boolean  ReuseAddress)
        {

            var server = await FreePorts.Start(() => NewServer(ListenIPAddress: IPv6
                                                                                    ? IPvXAddress.Any
                                                                                    : IPv4Address.Any));

            try
            {

                using var somebodyElse = SocketFor(Port);

                if (ReuseAddress)
                    somebodyElse.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);

                var thrown = Assert.Catch<SocketException>(() => {

                                 somebodyElse.Bind(new IPEndPoint(System.Net.IPAddress.Loopback, PortOf(server, Port).ToUInt16()));

                                 // Linux lets an address be reused until somebody listens on it.
                                 if (Port != Ports.NTP)
                                     somebodyElse.Listen();

                             },
                             $"somebody else has the {Port} port of a running server on 127.0.0.1");

                Assert.That(FreePorts.IsAPortTaken(thrown), Is.True, thrown?.ToString());

            }
            finally
            {
                await server.ShutdownAsync();
            }

        }

        #endregion

        #region APortSomebodyElseHasOn127001_IsNotSharedWithThem(Port)

        /// <summary>
        /// Where somebody else was there first, the server does not start beside them and say
        /// nothing: it says that the port is taken.
        /// </summary>
        [Test]
        public async Task APortSomebodyElseHasOn127001_IsNotSharedWithThem([Values] Ports Port)
        {

            using var somebodyElse = SocketFor(Port);

            somebodyElse.Bind(new IPEndPoint(System.Net.IPAddress.Loopback, 0));

            if (Port != Ports.NTP)
                somebodyElse.Listen();

            var taken   = IPPort.Parse((UInt16) ((IPEndPoint) somebodyElse.LocalEndPoint!).Port);

            var server  = NewServer(NTPPort:         Port == Ports.NTP        ? taken : null,
                                    NTSKEPort:       Port == Ports.NTSKE      ? taken : null,
                                    NTPOverTLSPort:  Port == Ports.NTPOverTLS ? taken : null);

            try
            {

                var thrown = await Assert.CatchAsync(async () => await server.Start(),
                                                     $"the server started on port {taken}, which somebody else has on 127.0.0.1");

                Assert.That(FreePorts.IsAPortTaken(thrown), Is.True, thrown?.ToString());

            }
            finally
            {
                await server.ShutdownAsync();
            }

        }

        #endregion

        #region AServerStoppedWithConnectionsOpen_StartsAgainOnItsPorts()

        /// <summary>
        /// A port held for exclusive use is let go with the server, also where clients were still
        /// connected when it stopped: the next server starts on the same ports at once.
        /// </summary>
        /// <remarks>
        /// Three rounds, as somebody else on a busy machine may take a port in between. A port
        /// that stays held is held in every one of them.
        /// </remarks>
        [Test]
        public async Task AServerStoppedWithConnectionsOpen_StartsAgainOnItsPorts()
        {

            for (var round = 1; ; round++)
            {

                var first = await FreePorts.Start(() => NewServer());

                using var toNTSKE       = new TcpClient();
                using var toNTPOverTLS  = new TcpClient();

                try
                {

                    await toNTSKE.     ConnectAsync(System.Net.IPAddress.Loopback, first.TCPPort.              ToUInt16());
                    await toNTPOverTLS.ConnectAsync(System.Net.IPAddress.Loopback, first.NTPOverTLSPort!.Value.ToUInt16());

                    using var ntsClient  = new NTSClient(
                                               IPv4Address.Localhost,
                                               first.TCPPort,
                                               first.UDPPort,
                                               RemoteCertificateValidator: (sender, certificate, chain, tlsClient, policyErrors) => TLSValidationResult.Success()
                                           );

                    // One the server has served to the end, beside the two it has not.
                    var keyExchange      = await ntsClient.GetNTSKERecords(Timeout: Patience.ForAnAnswer);

                    Assert.That(keyExchange.Success, Is.True, keyExchange.ErrorMessage);

                }
                finally
                {
                    await first.ShutdownAsync();
                }

                var second = NewServer(first.UDPPort, first.TCPPort, first.NTPOverTLSPort);

                try
                {
                    await second.Start();
                    return;
                }
                catch (Exception e) when (round < 3 && FreePorts.IsAPortTaken(e))
                { }
                finally
                {
                    await second.ShutdownAsync();
                }

            }

        }

        #endregion

    }

}
