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
using org.GraphDefined.Vanaheimr.Norn.CLI;
using org.GraphDefined.Vanaheimr.Norn.CLI.Commands;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.NTPOverTLS;

using IPAddress = System.Net.IPAddress;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Tests.NTS
{

    /// <summary>
    /// The sockets of systemd's socket activation, read as sd_listen_fds_with_names(3) reads
    /// them: LISTEN_PID, LISTEN_FDS and LISTEN_FDNAMES, file descriptors from 3 on, and the
    /// names of FileDescriptorName= - sorted by what the server answers on them.
    /// </summary>
    /// <remarks>
    /// File descriptors handed over by number exist on Linux alone. Here each "descriptor" is
    /// the handle of a socket this test bound, and the socket made from it is made as
    /// <see cref="SystemdSockets.FromEnvironment"/> makes one: from the handle alone.
    /// </remarks>
    [TestFixture]
    public class SystemdSockets_Tests
    {

        private const Int32 ThisProcess = 4711;


        #region NothingHandedOver_IsNull(ListenPID, ListenFDs)

        /// <summary>
        /// No LISTEN_PID or LISTEN_FDS, LISTEN_FDS 0, or a LISTEN_PID of another process - the
        /// one systemd started, which started this one: nothing for this process, and no file
        /// descriptor is touched.
        /// </summary>
        [TestCase(null,   "2")]
        [TestCase("4711", null)]
        [TestCase("",     "2")]
        [TestCase("4711", "0")]
        [TestCase("4712", "2")]
        public void NothingHandedOver_IsNull(String? ListenPID, String? ListenFDs)
        {

            var touched = false;

            var handed  = SystemdSockets.From(ListenPID, ListenFDs, null, ThisProcess, fileDescriptor => { touched = true; throw new InvalidOperationException(); });

            Assert.That(handed,   Is.Null);
            Assert.That(touched,  Is.False, "a file descriptor was made a socket");

        }

        #endregion

        #region WhatCannotBeRead_IsRefused(ListenPID, ListenFDs, ListenFDNames)

        /// <summary>
        /// Values that cannot be read are refused, before any file descriptor is made a socket:
        /// a LISTEN_PID or LISTEN_FDS that is no number, a LISTEN_FDNAMES that names another
        /// number of sockets than LISTEN_FDS says, a name that says nothing here - a typo would
        /// otherwise be taken for NTS-KE - and a second socket for the one SSH listener.
        /// </summary>
        [TestCase("abc",  "2",  null,                  TestName = "WhatCannotBeRead_IsRefused(LISTEN_PID no number)")]
        [TestCase("-1",   "2",  null,                  TestName = "WhatCannotBeRead_IsRefused(LISTEN_PID negative)")]
        [TestCase("4711", "x",  null,                  TestName = "WhatCannotBeRead_IsRefused(LISTEN_FDS no number)")]
        [TestCase("4711", "2",  "ntp",                 TestName = "WhatCannotBeRead_IsRefused(one name for two sockets)")]
        [TestCase("4711", "2",  "ntp:nts-ke:ssh",      TestName = "WhatCannotBeRead_IsRefused(three names for two sockets)")]
        [TestCase("4711", "2",  "ntp:ntp-tls",         TestName = "WhatCannotBeRead_IsRefused(a name that says nothing here)")]
        [TestCase("4711", "2",  "ssh:ssh",             TestName = "WhatCannotBeRead_IsRefused(two sockets for SSH)")]
        public void WhatCannotBeRead_IsRefused(String ListenPID, String ListenFDs, String? ListenFDNames)
        {

            var touched = false;

            Assert.Throws<FormatException>(() => SystemdSockets.From(ListenPID, ListenFDs, ListenFDNames, ThisProcess, fileDescriptor => { touched = true; throw new InvalidOperationException(); }));

            Assert.That(touched, Is.False, "a file descriptor was made a socket");

        }

        #endregion

        #region SocketsNamed_GoWhereTheirNamesSay()

        /// <summary>
        /// FileDescriptorName=ntp, nts-ke, ntp-over-tls and ssh: each socket where its name says,
        /// in the order of the file descriptors, from 3 on.
        /// </summary>
        [Test]
        public void SocketsNamed_GoWhereTheirNamesSay()
        {

            using var bound   = new Bound(Udp: 1, Tcp: 3);
            using var handed  = SystemdSockets.From("4711", "4", "ntp-over-tls:ntp:ssh:nts-ke", ThisProcess, bound.SocketOf(Tcp(0), Udp(0), Tcp(1), Tcp(2)))!;

            Assert.That(handed.All.Select(socket => socket.FileDescriptor), Is.EqualTo(new[] { 3, 4, 5, 6 }));
            Assert.That(handed.All.Select(socket => socket.Name),           Is.EqualTo(new[] { "ntp-over-tls", "ntp", "ssh", "nts-ke" }));

            Assert.Multiple(() => {
                Assert.That(PortsOf(handed.NTP),         Is.EqualTo(new[] { bound.UdpPort(0) }), "NTP");
                Assert.That(PortsOf(handed.NTPOverTLS),  Is.EqualTo(new[] { bound.TcpPort(0) }), "NTP over TLS");
                Assert.That(PortOf(handed.SSH!),         Is.EqualTo(bound.TcpPort(1)),           "SSH");
                Assert.That(PortsOf(handed.NTSKE),       Is.EqualTo(new[] { bound.TcpPort(2) }), "NTS-KE");
            });

        }

        #endregion

        #region SocketsWithoutANameOfTheirOwn_GoByTheirKind(ListenFDNames)

        /// <summary>
        /// A unit with "ListenDatagram=123" and "ListenStream=4460" and nothing more: systemd
        /// names both sockets after the unit, or nothing at all is said of names. UDP goes to
        /// NTP and TCP to NTS-KE - and a name of its own still goes where it says beside them.
        /// </summary>
        [TestCase("norn.socket:norn.socket:norn.socket")]
        [TestCase("unknown:unknown:unknown")]
        [TestCase(null)]
        public void SocketsWithoutANameOfTheirOwn_GoByTheirKind(String? ListenFDNames)
        {

            using var bound   = new Bound(Udp: 2, Tcp: 1);
            using var handed  = SystemdSockets.From("4711", "3", ListenFDNames, ThisProcess, bound.SocketOf(Udp(0), Tcp(0), Udp(1)))!;

            Assert.Multiple(() => {
                Assert.That(PortsOf(handed.NTP),         Is.EqualTo(new[] { bound.UdpPort(0), bound.UdpPort(1) }), "NTP");
                Assert.That(PortsOf(handed.NTSKE),       Is.EqualTo(new[] { bound.TcpPort(0) }),                   "NTS-KE");
                Assert.That(handed.NTPOverTLS,           Is.Empty,                                                 "NTP over TLS");
                Assert.That(handed.SSH,                  Is.Null,                                                  "SSH");
            });

            using var bound2  = new Bound(Udp: 1, Tcp: 2);
            using var mixed   = SystemdSockets.From("4711", "3", "norn.socket:ntp-over-tls:norn.socket", ThisProcess, bound2.SocketOf(Udp(0), Tcp(0), Tcp(1)))!;

            Assert.Multiple(() => {
                Assert.That(PortsOf(mixed.NTP),          Is.EqualTo(new[] { bound2.UdpPort(0) }), "NTP, by its kind");
                Assert.That(PortsOf(mixed.NTPOverTLS),   Is.EqualTo(new[] { bound2.TcpPort(0) }), "NTP over TLS, by its name");
                Assert.That(PortsOf(mixed.NTSKE),        Is.EqualTo(new[] { bound2.TcpPort(1) }), "NTS-KE, by its kind");
            });

        }

        #endregion

        #region ASocketThatCannotBeMade_LeavesNoneOpen()

        /// <summary>
        /// Where the second file descriptor cannot be made a socket, the first one made is
        /// closed again, and the failure is the caller's to see.
        /// </summary>
        [Test]
        public void ASocketThatCannotBeMade_LeavesNoneOpen()
        {

            Socket? first = null;

            Assert.Throws<InvalidOperationException>(() => SystemdSockets.From("4711", "2", null, ThisProcess, fileDescriptor => {

                if (fileDescriptor == SystemdSockets.FirstFileDescriptor)
                    return first = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);

                throw new InvalidOperationException("not a socket");

            }));

            Assert.That(first,                       Is.Not.Null);
            Assert.That(() => first!.LocalEndPoint,  Throws.TypeOf<ObjectDisposedException>(), "the socket made first is still open");

        }

        #endregion

        #region FromEnvironment_ForAnotherProcess_IsNull_AndUnsetsTheEnvironment()

        /// <summary>
        /// Handed to another process, nothing is taken - and LISTEN_PID, LISTEN_FDS and
        /// LISTEN_FDNAMES are gone afterwards, so that no process started from this one takes
        /// them for its own.
        /// </summary>
        [Test]
        [NonParallelizable]
        public void FromEnvironment_ForAnotherProcess_IsNull_AndUnsetsTheEnvironment()
        {

            Environment.SetEnvironmentVariable("LISTEN_PID",     (Environment.ProcessId + 1).ToString());
            Environment.SetEnvironmentVariable("LISTEN_FDS",     "2");
            Environment.SetEnvironmentVariable("LISTEN_FDNAMES", "ntp:nts-ke");

            try
            {

                Assert.That(SystemdSockets.FromEnvironment(), Is.Null);

                Assert.Multiple(() => {
                    Assert.That(Environment.GetEnvironmentVariable("LISTEN_PID"),     Is.Null);
                    Assert.That(Environment.GetEnvironmentVariable("LISTEN_FDS"),     Is.Null);
                    Assert.That(Environment.GetEnvironmentVariable("LISTEN_FDNAMES"), Is.Null);
                });

            }
            finally
            {
                Environment.SetEnvironmentVariable("LISTEN_PID",     null);
                Environment.SetEnvironmentVariable("LISTEN_FDS",     null);
                Environment.SetEnvironmentVariable("LISTEN_FDNAMES", null);
            }

        }

        #endregion


        #region TheSocketsSorted_AreAnswered_ByOneServerAndTheNext()

        /// <summary>
        /// What a service does with them: hand them on to its server - NTP, NTS-KE and NTP over
        /// TLS answered on them - and to the next server it makes, while they stay open, until
        /// it disposes of them.
        /// </summary>
        [Test]
        [Category("LocalIntegration")]
        public async Task TheSocketsSorted_AreAnswered_ByOneServerAndTheNext()
        {

            using var bound   = new Bound(Udp: 1, Tcp: 2);
            var       handed  = SystemdSockets.From("4711", "3", "norn.socket:norn.socket:ntp-over-tls", ThisProcess, bound.SocketOf(Udp(0), Tcp(0), Tcp(1)))!;

            for (var generation = 1; generation <= 2; generation++)
            {

                var server = new NTSServer(NTSKEHandshakeTimeout:       Patience.ForAnAnswer,
                                           NTSKERequestTimeout:         Patience.ForAnAnswer,
                                           MasterKeysFilePath:          null,
                                           ExternalURLs:                [ URL.Parse($"udp://localhost:{bound.UdpPort(0)}") ],
                                           InheritedNTPSockets:         handed.NTP,
                                           InheritedNTSKESockets:       handed.NTSKE,
                                           InheritedNTPOverTLSSockets:  handed.NTPOverTLS);

                try
                {

                    await server.Start();

                    Assert.That(server.NTPOverTLSPort, Is.EqualTo(bound.TcpPort(1)), $"server {generation}: NTP over TLS on the socket named for it");

                    await AssertAnsweredAsync(bound.UdpPort(0), bound.TcpPort(0), bound.TcpPort(1), $"server {generation}");

                }
                finally
                {
                    await server.DisposeAsync();
                }

                Assert.That(handed.All.All(socket => socket.Socket.LocalEndPoint is not null), Is.True, $"server {generation} closed a socket it was handed");

            }

            handed.Dispose();

            Assert.That(() => handed.All[0].Socket.LocalEndPoint, Throws.TypeOf<ObjectDisposedException>(), "disposed of, the sockets are closed");

        }

        #endregion

        #region NornServe_AnswersOnTheSocketsHandedOver()

        /// <summary>
        /// <c>norn serve</c>, started by a socket unit: it answers on the sockets handed over
        /// rather than on --port and --ke-port, and a stop ends it with success.
        /// </summary>
        [Test]
        [Category("LocalIntegration")]
        [NonParallelizable]
        public async Task NornServe_AnswersOnTheSocketsHandedOver()
        {

            using var bound   = new Bound(Udp: 1, Tcp: 2);
            using var stop    = new CancellationTokenSource();

            // Ports given beside the sockets, which it must not bind: the sockets come first.
            var serving       = ServeCommand.Run(new CommandLine([ "--quiet", "--listen", "127.0.0.1",
                                                                   "--port",    FreePorts.UDP().ToString(),
                                                                   "--ke-port", FreePorts.TCP().ToString() ],
                                                                 ServeCommand.ValuedOptions),
                                                 new Output(AsJson: false),
                                                 stop.Token,
                                                 () => SystemdSockets.From("4711", "3", "ntp:nts-ke:ntp-over-tls", ThisProcess, bound.SocketOf(Udp(0), Tcp(0), Tcp(1))));

            try
            {
                await AssertAnsweredAsync(bound.UdpPort(0), bound.TcpPort(0), bound.TcpPort(1), "norn serve", WaitForTheStart: true);
            }
            finally
            {
                stop.Cancel();
            }

            Assert.That(await serving.WaitAsync(TimeSpan.FromSeconds(30)), Is.Zero, "the exit code of a server told to stop");

        }

        #endregion

        #region NornServe_RefusesASocketForSSH()

        /// <summary>
        /// <c>norn serve</c> has no SSH listener: a socket handed over for one is a unit that
        /// expects what it does not do, and it says so rather than leave the socket unanswered.
        /// </summary>
        [Test]
        public async Task NornServe_RefusesASocketForSSH()
        {

            using var bound   = new Bound(Udp: 0, Tcp: 1);

            var exitCode      = await ServeCommand.Run(new CommandLine([ "--quiet" ], ServeCommand.ValuedOptions),
                                                       new Output(AsJson: false),
                                                       CancellationToken.None,
                                                       () => SystemdSockets.From("4711", "1", "ssh", ThisProcess, bound.SocketOf(Tcp(0))));

            Assert.That(exitCode, Is.EqualTo(Program.ExitFailure));

        }

        #endregion


        #region Helpers

        private static (Boolean IsUdp, Int32 Index) Udp(Int32 Index) => (true,  Index);
        private static (Boolean IsUdp, Int32 Index) Tcp(Int32 Index) => (false, Index);

        private static IPPort PortOf(Socket Socket)
            => IPPort.Parse((UInt16) ((IPEndPoint) Socket.LocalEndPoint!).Port);

        private static IPPort[] PortsOf(IEnumerable<Socket> Sockets)
            => [ .. Sockets.Select(PortOf) ];


        /// <summary>
        /// The sockets a unit would bind, on loopback port 0: UDP, and TCP listening.
        /// </summary>
        private sealed class Bound : IDisposable
        {

            private readonly Socket[] udp;
            private readonly Socket[] tcp;

            public Bound(Int32 Udp, Int32 Tcp)
            {

                udp = [ .. Enumerable.Range(0, Udp).Select(_ => {
                          var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
                          socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                          return socket;
                      }) ];

                tcp = [ .. Enumerable.Range(0, Tcp).Select(_ => {
                          var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                          socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                          socket.Listen(16);
                          return socket;
                      }) ];

            }

            public IPPort UdpPort(Int32 Index) => PortOf(udp[Index]);
            public IPPort TcpPort(Int32 Index) => PortOf(tcp[Index]);

            /// <summary>
            /// File descriptors from 3 on for the given sockets, in this order: each made a
            /// socket again from its handle alone, which this test keeps.
            /// </summary>
            public Func<Int32, Socket> SocketOf(params (Boolean IsUdp, Int32 Index)[] Order)

                => fileDescriptor => {
                       var (isUdp, index) = Order[fileDescriptor - SystemdSockets.FirstFileDescriptor];
                       var socket         = isUdp ? udp[index] : tcp[index];
                       return new Socket(new SafeSocketHandle(socket.Handle, ownsHandle: false));
                   };

            public void Dispose()
            {
                foreach (var socket in udp.Concat(tcp))
                    socket.Dispose();
            }

        }


        /// <summary>
        /// Plain NTPv4 on the UDP port, NTS-KE over TLS and then NTS on the NTS-KE port, and
        /// NTP over TLS on its port: each answered.
        /// </summary>
        private static async Task AssertAnsweredAsync(IPPort   NTPPort,
                                                      IPPort   NTSKEPort,
                                                      IPPort   NTPOverTLSPort,
                                                      String   Who,
                                                      Boolean  WaitForTheStart = false)
        {

            // A server started on another task: asked until it answers, for a while.
            var plain = await AskAsync(NTPPort, WaitForTheStart ? 20 : 1);

            Assert.That(plain,              Is.Not.Null, $"{Who}: no answer to plain NTPv4");
            Assert.That(plain![0] & 0x07,   Is.EqualTo(4), $"{Who}: the mode of the answer");

            var ntsClient      = new NTSClient(Hermod.DNS.DomainName.Localhost,
                                               NTSKE_Port:                  NTSKEPort,
                                               NTP_Port:                    NTPPort,
                                               IPVersionPreference:         IPVersionPreference.IPv4Only,
                                               RemoteCertificateValidator:  (sender, certificate, chain, client, errors) => TLSValidationResult.Success());

            var ntsKEResult    = await ntsClient.GetNTSKERecords(RequestNTSPublicKeys: false, Timeout: Patience.ForAnAnswer);

            Assert.That(ntsKEResult.Success, Is.True, $"{Who}, NTS-KE: {ntsKEResult.ErrorMessage}");

            var ntsQueryResult = await ntsClient.QueryTime(NTSKEResponse:  ntsKEResult.Response!,
                                                           Timeout:        TimeSpan.FromSeconds(10));

            Assert.That(ntsQueryResult.Success, Is.True, $"{Who}, NTS: {ntsQueryResult.ErrorMessage}");

            var tlsResult      = await new NTPOverTLSClient("127.0.0.1",
                                                           NTPOverTLSPort,
                                                           (sender, certificate, chain, client, errors) => TLSValidationResult.Success(),
                                                           Timeout: Patience.ForAnAnswer).QueryTime();

            Assert.That(tlsResult.Success, Is.True, $"{Who}, NTP over TLS: {tlsResult}");

        }


        /// <summary>
        /// A plain NTPv4 request from 127.0.0.1, asked up to the given number of times a
        /// second apart; the answer, or null.
        /// </summary>
        private static async Task<Byte[]?> AskAsync(IPPort NTPPort, Int32 Attempts)
        {

            using var udpClient = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));

            // One receive for every attempt: the answer to any of them will do.
            var receiving = udpClient.ReceiveAsync();

            for (var attempt = 1; attempt <= Attempts; attempt++)
            {

                var request = new Byte[48];
                request[0]  = 0x23;
                Random.Shared.NextBytes(request.AsSpan(40, 8));

                await udpClient.SendAsync(request, new IPEndPoint(IPAddress.Loopback, NTPPort.ToUInt16()));

                if (await Task.WhenAny(receiving, Task.Delay(TimeSpan.FromSeconds(1))) == receiving)
                    return (await receiving).Buffer;

            }

            return null;

        }

        #endregion

    }

}
