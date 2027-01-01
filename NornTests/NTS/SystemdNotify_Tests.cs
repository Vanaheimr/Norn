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

using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Norn.CLI;
using org.GraphDefined.Vanaheimr.Norn.CLI.Commands;
using org.GraphDefined.Vanaheimr.Norn.NTS;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Tests.NTS
{

    /// <summary>
    /// systemd <c>sd_notify(3)</c> and <c>sd_watchdog_enabled(3)</c> support: <c>READY=1</c>,
    /// <c>STATUS=…</c>, <c>WATCHDOG=1</c> and <c>STOPPING=1</c>, plus integration with
    /// <see cref="ServeCommand"/>.
    /// </summary>
    [TestFixture]
    public class SystemdNotify_Tests
    {

        private const Int32 ThisProcess = 4711;


        #region InvalidOrMissingSocket_ReturnsNull(NotifySocket)

        [TestCase(null)]
        [TestCase("")]
        [TestCase("/")]
        [TestCase("@")]
        [TestCase("relative/path.sock")]
        public void InvalidOrMissingSocket_ReturnsNull(String? NotifySocket)
        {

            var sent   = false;
            var notify = SystemdNotify.From(NotifySocket, "30000000", "4711", ThisProcess, _ => { sent = true; return true; });

            Assert.That(notify, Is.Null);
            Assert.That(sent,   Is.False);

        }

        #endregion

        #region WatchdogParsing_FollowsSdWatchdogEnabledRules(WatchdogUsec, WatchdogPid, ExpectedSeconds)

        [TestCase("30000000", null,   30.0)]
        [TestCase("30000000", "4711", 30.0)]
        [TestCase("30000000", "9999", null)]
        [TestCase("0",        "4711", null)]
        [TestCase("-1000",    "4711", null)]
        [TestCase("not-a-num","4711", null)]
        [TestCase(null,       "4711", null)]
        public void WatchdogParsing_FollowsSdWatchdogEnabledRules(String?  WatchdogUsec,
                                                                  String?  WatchdogPid,
                                                                  Double?  ExpectedSeconds)
        {

            using var notify = SystemdNotify.From("/run/systemd/notify", WatchdogUsec, WatchdogPid, ThisProcess, _ => true)!;

            Assert.That(notify, Is.Not.Null);

            if (ExpectedSeconds is Double seconds)
            {
                Assert.That(notify.WatchdogInterval,     Is.EqualTo(TimeSpan.FromSeconds(seconds)));
                Assert.That(notify.WatchdogPingInterval, Is.EqualTo(TimeSpan.FromSeconds(seconds / 2)));
            }
            else
            {
                Assert.That(notify.WatchdogInterval,     Is.Null);
                Assert.That(notify.WatchdogPingInterval, Is.Null);
            }

        }

        #endregion

        #region ReadyStatusWatchdogAndStopping_EmitExpectedPayloads()

        [Test]
        public void ReadyStatusWatchdogAndStopping_EmitExpectedPayloads()
        {

            var sent = new List<String>();

            using var notify = SystemdNotify.From("@/org/freedesktop/systemd1/notify", "10000000", "4711", ThisProcess, payload => {
                sent.Add(payload);
                return true;
            })!;

            Assert.Multiple(() => {
                Assert.That(notify.Ready(),                                  Is.True);
                Assert.That(notify.Ready("Listening on 127.0.0.1:123"),      Is.True);
                Assert.That(notify.Status("Line1\nREADY=0\r\nLine2"),        Is.True);
                Assert.That(notify.Watchdog(),                               Is.True);
                Assert.That(notify.Stopping("Shutting down"),                Is.True);
            });

            Assert.That(sent, Is.EqualTo(new[] {
                "READY=1",
                "READY=1\nSTATUS=Listening on 127.0.0.1:123",
                "STATUS=Line1 READY=0  Line2",
                "WATCHDOG=1",
                "STOPPING=1\nSTATUS=Shutting down"
            }));

        }

        #endregion

        #region RunWatchdogAsync_PingsRepeatedlyUntilCancelled()

        [Test]
        public async Task RunWatchdogAsync_PingsRepeatedlyUntilCancelled()
        {

            var pings = 0;

            using var notify = SystemdNotify.From("/run/systemd/notify", "120000", "4711", ThisProcess, payload => {
                if (payload == "WATCHDOG=1")
                    Interlocked.Increment(ref pings);
                return true;
            })!;

            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(450));

            await notify.RunWatchdogAsync(cts.Token);

            Assert.That(pings, Is.GreaterThanOrEqualTo(2), "watchdog loop should send multiple WATCHDOG=1 pings at half interval");

        }

        #endregion

        #region TransportExceptions_AreSwallowedAndReturnFalse()

        [Test]
        public void TransportExceptions_AreSwallowedAndReturnFalse()
        {

            using var notify = SystemdNotify.From("/run/systemd/notify", null, null, ThisProcess, _ => throw new IOException("socket gone"))!;

            Assert.That(notify.Ready(), Is.False);

        }

        #endregion

        #region ServeCommand_SendsReadyWatchdogAndStopping()

        [Test]
        [Category("LocalIntegration")]
        [NonParallelizable]
        public async Task ServeCommand_SendsReadyWatchdogAndStopping()
        {

            var messages = new ConcurrentQueue<String>();
            var sawPing  = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

            using var notify = SystemdNotify.From("/run/systemd/notify", "150000", Environment.ProcessId.ToString(), Environment.ProcessId, payload => {
                messages.Enqueue(payload);
                if (payload == "WATCHDOG=1")
                    sawPing.TrySetResult();
                return true;
            })!;

            var ntpPort = FreePorts.UDP();
            var kePort  = FreePorts.TCP();

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));

            var args   = new CommandLine([ "--listen", "127.0.0.1", "--port", ntpPort.ToString(), "--ke-port", kePort.ToString(), "--quiet" ],
                                         ServeCommand.ValuedOptions);
            var output = new Output(AsJson: false);

            var runTask = ServeCommand.Run(args, output, cts.Token, Notify: () => notify);

            var completed = await Task.WhenAny(sawPing.Task, Task.Delay(TimeSpan.FromSeconds(5)));
            Assert.That(completed, Is.SameAs(sawPing.Task), "serve did not send a WATCHDOG=1 ping within 5 s");

            cts.Cancel();

            var exitCode = await runTask;
            var all      = messages.ToArray();

            Assert.Multiple(() => {
                Assert.That(exitCode, Is.EqualTo(0));
                Assert.That(all.First(), Does.StartWith("READY=1\nSTATUS="),
                            $"first notification should be READY=1 with status, got: {String.Join(" | ", all)}");
                Assert.That(all, Does.Contain("WATCHDOG=1"),
                            "serve should send WATCHDOG=1 when WATCHDOG_USEC is set");
                Assert.That(all.Last(), Does.StartWith("STOPPING=1"),
                            $"last notification should be STOPPING=1, got: {String.Join(" | ", all)}");
            });

        }

        #endregion

        #region LinuxUnixDatagramSocket_DeliversNotificationsOnTheWire()

        [Test]
        public void LinuxUnixDatagramSocket_DeliversNotificationsOnTheWire()
        {

            if (!OperatingSystem.IsLinux())
                Assert.Ignore("AF_UNIX SOCK_DGRAM notify sockets are Linux-only.");

            var socketPath = Path.Combine(Path.GetTempPath(), $"norn-sd-notify-{Guid.NewGuid():N}.sock");

            try
            {

                using var receiver = new Socket(AddressFamily.Unix, SocketType.Dgram, ProtocolType.Unspecified);
                receiver.Bind(new UnixDomainSocketEndPoint(socketPath));
                receiver.ReceiveTimeout = 2000;

                using var notify = SystemdNotify.FromUnixSocket(socketPath, "20000000", Environment.ProcessId.ToString(), Environment.ProcessId);

                Assert.That(notify, Is.Not.Null);
                Assert.That(notify!.Ready("Serving NTP"), Is.True);

                var buffer = new Byte[256];
                var count  = receiver.Receive(buffer);
                var text   = Encoding.UTF8.GetString(buffer, 0, count);

                Assert.That(text, Is.EqualTo("READY=1\nSTATUS=Serving NTP"));

            }
            finally
            {
                try { File.Delete(socketPath); } catch { }
            }

        }

        #endregion

    }

}
