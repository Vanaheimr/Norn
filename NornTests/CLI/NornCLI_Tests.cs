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
using org.GraphDefined.Vanaheimr.Norn.CLI;
using org.GraphDefined.Vanaheimr.Norn.NTS;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Tests.CLI
{

    /// <summary>
    /// The two things about the command line that can only be seen from inside the
    /// process: what an interruption returns, and what reaches the terminal of the
    /// text a server sent. Everything else about it is pinned from the outside, by
    /// the conformance tests that run the executable.
    /// </summary>
    [TestFixture]
    public class NornCLI_Tests
    {

        #region ControlCharactersAreMadeVisible()

        /// <summary>
        /// A certificate subject, a server name or a warning is whatever the server
        /// wrote. An escape sequence in it must be shown, and not carried out.
        /// </summary>
        [Test]
        public void ControlCharactersAreMadeVisible()
        {

            Assert.That(Output.Printable("CN=time.example.org"),                    Is.EqualTo("CN=time.example.org"));
            Assert.That(Output.Printable(""),                                       Is.EqualTo(""));
            Assert.That(Output.Printable("Zürich – 時間"),                           Is.EqualTo("Zürich – 時間"));

            // Clear the screen, then set the window title.
            Assert.That(Output.Printable("CN=evil\u001b[2J\u001b]0;owned\u0007"),   Is.EqualTo(@"CN=evil\x1b[2J\x1b]0;owned\x07"));

            // A line of its own, a carriage return over what was printed, a DEL, and
            // the single-character CSI of the C1 range.
            Assert.That(Output.Printable("a\nb\rc\td"),                             Is.EqualTo(@"a\x0ab\x0dc\x09d"));
            Assert.That(Output.Printable("a\u007fb\u009bc"),                        Is.EqualTo(@"a\x7fb\x9bc"));

        }

        #endregion

        #region WhatIsPrintedHasNoControlCharacters()

        /// <summary>
        /// Not the helper alone: every way a line leaves the program goes through it.
        /// </summary>
        [Test]
        public void WhatIsPrintedHasNoControlCharacters()
        {

            var hostile   = "evil\u001b[2J";
            var stdout    = Console.Out;
            var stderr    = Console.Error;
            var captured  = new StringWriter();

            try
            {

                Console.SetOut  (captured);
                Console.SetError(captured);

                var output = new Output(AsJson: false);

                output.Line (hostile);
                output.Field("Subject", hostile);
                output.Note (hostile);
                output.Error(hostile);

            }
            finally
            {
                Console.SetOut  (stdout);
                Console.SetError(stderr);
            }

            var printed = captured.ToString();

            // Looked for as a character: to a comparison of strings by the rules of a
            // language, an escape has no weight and is "contained" in everything.
            Assert.That(printed.Contains('\u001b'),                                 Is.False);
            Assert.That(printed.Split(@"evil\x1b[2J").Length - 1,                   Is.EqualTo(4));

        }

        #endregion


        #region AnInterruptedQueryIsNotASuccess()

        /// <summary>
        /// Ctrl-C while a query is waiting for its next round. Nothing was reported for
        /// the rounds still to come, so the exit code must not be the one for success.
        /// </summary>
        [Test]
        [Category("LocalIntegration")]
        [NonParallelizable]
        public async Task AnInterruptedQueryIsNotASuccess()
        {

            var ntsServer = await FreePorts.Start(() => new NTSServer(
                                                            NTSKEHandshakeTimeout:  Patience.ForAnAnswer,
                                                            NTSKERequestTimeout:    Patience.ForAnAnswer,
                                                            NTSKEPort:           FreePorts.TCP(),
                                                            NTSPort:             FreePorts.UDP(),
                                                            MasterKeysFilePath:  null
                                                        ));

            var ntsKEPort = ntsServer.TCPPort;
            var ntpPort   = ntsServer.UDPPort;

            try
            {

                using var ctrlC = new CancellationTokenSource(TimeSpan.FromSeconds(3));

                var started  = System.Diagnostics.Stopwatch.GetTimestamp();

                // Two queries, a minute apart: the interruption comes during the wait. On a
                // machine under load it can come during the key exchange or the first query
                // instead, which must end the same way; the two tests below make sure of it.
                var exitCode = await Program.Run(
                                         [ "query", "127.0.0.1",
                                           "--port",     ntpPort.  ToString(),
                                           "--ke-port",  ntsKEPort.ToString(),
                                           "--insecure",
                                           "--ipv4",
                                           "--count",    "2",
                                           "--interval", "60" ],
                                         ctrlC.Token
                                     );

                Assert.That(exitCode,                                               Is.EqualTo(Program.ExitInterrupted));
                Assert.That(exitCode,                                               Is.EqualTo(130));
                Assert.That(System.Diagnostics.Stopwatch.GetElapsedTime(started),   Is.LessThan(TimeSpan.FromSeconds(30)));

            }
            finally
            {
                await ntsServer.ShutdownAsync();
            }

        }

        #endregion

        #region AnInterruptedKeyExchangeIsNotAFailure(Command)

        /// <summary>
        /// Ctrl-C while the key exchange waits for a server that accepted the connection and
        /// says nothing. The client reports the interruption as a failed result, not as an
        /// exception, and the TLS handshake used to call it a timeout: the command must still
        /// exit as interrupted, and not as though the server had failed to answer.
        /// </summary>
        [TestCase("query")]
        [TestCase("ke")]
        [Category("LocalIntegration")]
        [NonParallelizable]
        public async Task AnInterruptedKeyExchangeIsNotAFailure(String Command)
        {

            var silent = new TcpListener(System.Net.IPAddress.Loopback, 0);
            silent.Start();

            var port     = ((IPEndPoint) silent.LocalEndpoint).Port;
            var accepted = new List<TcpClient>();
            var accept   = Task.Run(async () => {
                               try
                               {
                                   while (true)
                                       accepted.Add(await silent.AcceptTcpClientAsync());
                               }
                               catch (Exception)
                               { }
                           });

            try
            {

                using var ctrlC   = new CancellationTokenSource(TimeSpan.FromSeconds(1));

                var started       = System.Diagnostics.Stopwatch.GetTimestamp();

                var exitCode      = await Program.Run(
                                              [ Command, "127.0.0.1",
                                                "--ke-port",  port.ToString(),
                                                "--insecure",
                                                "--ipv4",
                                                "--timeout",  "60" ],
                                              ctrlC.Token
                                          );

                Assert.That(exitCode,                                               Is.EqualTo(Program.ExitInterrupted));
                Assert.That(System.Diagnostics.Stopwatch.GetElapsedTime(started),   Is.LessThan(TimeSpan.FromSeconds(30)));

            }
            finally
            {
                silent.Stop();
                await accept;
                foreach (var client in accepted)
                    client.Dispose();
            }

        }

        #endregion

        #region AnInterruptedQueryRoundIsNotAFailure()

        /// <summary>
        /// Ctrl-C while the only query waits for an answer that does not come. The client
        /// reports that as a failed query, which made the run one in which nothing was
        /// answered: it must exit as interrupted instead.
        /// </summary>
        [Test]
        [Category("LocalIntegration")]
        [NonParallelizable]
        public async Task AnInterruptedQueryRoundIsNotAFailure()
        {

            var ntsServer = await FreePorts.Start(() => new NTSServer(
                                                            NTSKEHandshakeTimeout:  Patience.ForAnAnswer,
                                                            NTSKERequestTimeout:    Patience.ForAnAnswer,
                                                            NTSKEPort:           FreePorts.TCP(),
                                                            NTSPort:             FreePorts.UDP(),
                                                            MasterKeysFilePath:  null
                                                        ));

            // The key exchange is answered; the queries go to a socket that reads nothing.
            using var silent = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            silent.Bind(new IPEndPoint(System.Net.IPAddress.Loopback, 0));

            try
            {

                using var ctrlC = new CancellationTokenSource();

                var started  = System.Diagnostics.Stopwatch.GetTimestamp();

                var run      = Program.Run(
                                   [ "query", "127.0.0.1",
                                     "--port",     ((IPEndPoint) silent.LocalEndPoint!).Port.ToString(),
                                     "--ke-port",  ntsServer.TCPPort.ToString(),
                                     "--insecure",
                                     "--ipv4",
                                     "--count",    "1",
                                     "--timeout",  "60" ],
                                   ctrlC.Token
                               );

                // Interrupted once the query is on its way, whatever the key exchange took.
                var request  = new Byte[2048];
                var received = await silent.ReceiveAsync(request, SocketFlags.None).WaitAsync(TimeSpan.FromSeconds(30));
                Assert.That(received, Is.GreaterThan(0), "no query reached the socket");

                ctrlC.Cancel();

                var exitCode = await run.WaitAsync(TimeSpan.FromSeconds(30));

                Assert.That(exitCode,                                               Is.EqualTo(Program.ExitInterrupted));
                Assert.That(System.Diagnostics.Stopwatch.GetElapsedTime(started),   Is.LessThan(TimeSpan.FromSeconds(45)));

            }
            finally
            {
                await ntsServer.ShutdownAsync();
            }

        }

        #endregion

        #region AServerToldToStopExitsWithSuccess()

        /// <summary>
        /// For a server, Ctrl-C is how it is meant to end.
        /// </summary>
        [Test]
        [Category("LocalIntegration")]
        [NonParallelizable]
        public async Task AServerToldToStopExitsWithSuccess()
        {

            // The ports are found free and let go again before serve binds them, and another
            // test assembly running at the same time may take one in between. serve answers
            // that with 1, the exit code of a start that failed, so 1 is tried again on new
            // ports; a server that cannot start at all still ends with 1 after the last try.
            var exitCode = 1;

            for (var attempt = 1; attempt <= 5 && exitCode == 1; attempt++)
            {

                using var ctrlC = new CancellationTokenSource(TimeSpan.FromSeconds(2));

                exitCode = await Program.Run(
                                     [ "serve",
                                       "--listen",   "127.0.0.1",
                                       "--port",     FreePorts.UDP().ToString(),
                                       "--ke-port",  FreePorts.TCP().ToString() ],
                                     ctrlC.Token
                                 );

            }

            Assert.That(exitCode,                                                   Is.EqualTo(0));

        }

        #endregion

    }

}
