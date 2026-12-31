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

using System.Globalization;
using System.Net.Sockets;
using System.Text;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.NTS
{

    /// <summary>
    /// Service readiness, status, shutdown and watchdog notifications to systemd, as
    /// <c>sd_notify(3)</c> and <c>sd_watchdog_enabled(3)</c> send them over the Unix-domain
    /// datagram socket named in <c>NOTIFY_SOCKET</c>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// For a <c>Type=notify</c> unit, systemd waits for <c>READY=1</c> before treating the
    /// service as started, displays <c>STATUS=…</c> in <c>systemctl status</c>, expects
    /// <c>WATCHDOG=1</c> before <c>WatchdogSec=</c> elapses (when <c>WATCHDOG_USEC</c> is set
    /// for this process), and reads <c>STOPPING=1</c> as graceful shutdown begins.
    /// </para>
    /// <para>
    /// Notifications are best-effort datagrams: a failure to send never aborts the time server.
    /// Supports both filesystem paths (<c>/run/systemd/notify</c>) and Linux abstract namespace
    /// sockets (<c>@/org/freedesktop/systemd1/notify</c>).
    /// </para>
    /// </remarks>
    public sealed class SystemdNotify : IDisposable
    {

        #region Data

        private readonly Func<String, Boolean>  send;
        private readonly Action?                dispose;
        private          Int32                  disposed;

        #endregion

        #region Properties

        /// <summary>
        /// The address from <c>NOTIFY_SOCKET</c>.
        /// </summary>
        public String     SocketAddress         { get; }

        /// <summary>
        /// The watchdog timeout from <c>WATCHDOG_USEC</c> when enabled for this process, or null.
        /// </summary>
        public TimeSpan?  WatchdogInterval      { get; }

        /// <summary>
        /// How often to send <c>WATCHDOG=1</c>: half of <see cref="WatchdogInterval"/>, as
        /// <c>sd_watchdog_enabled(3)</c> recommends, or null when the watchdog is not enabled.
        /// </summary>
        public TimeSpan?  WatchdogPingInterval
            => WatchdogInterval is TimeSpan interval
                   ? TimeSpan.FromTicks(Math.Max(TimeSpan.TicksPerMillisecond, interval.Ticks / 2))
                   : null;

        #endregion

        #region Constructor(s)

        private SystemdNotify(String                 SocketAddress,
                              TimeSpan?              WatchdogInterval,
                              Func<String, Boolean>  Send,
                              Action?                Dispose   = null)
        {
            this.SocketAddress     = SocketAddress;
            this.WatchdogInterval  = WatchdogInterval;
            this.send              = Send;
            this.dispose           = Dispose;
        }

        #endregion


        #region (static) FromEnvironment(UnsetEnvironment = true)

        /// <summary>
        /// Create a notifier from systemd's <c>NOTIFY_SOCKET</c>, <c>WATCHDOG_USEC</c> and
        /// <c>WATCHDOG_PID</c> environment variables, or return null when not running under
        /// systemd's notify protocol (including on non-Linux systems).
        /// </summary>
        /// <param name="UnsetEnvironment">
        /// Whether to unset <c>NOTIFY_SOCKET</c>, <c>WATCHDOG_USEC</c> and <c>WATCHDOG_PID</c>
        /// after reading them, as <c>sd_notify(1, …)</c> does so child processes do not inherit
        /// them (default: true).
        /// </param>
        public static SystemdNotify? FromEnvironment(Boolean UnsetEnvironment = true)
        {

            var notifySocket  = Environment.GetEnvironmentVariable("NOTIFY_SOCKET");
            var watchdogUsec  = Environment.GetEnvironmentVariable("WATCHDOG_USEC");
            var watchdogPid   = Environment.GetEnvironmentVariable("WATCHDOG_PID");

            if (UnsetEnvironment)
            {
                Environment.SetEnvironmentVariable("NOTIFY_SOCKET", null);
                Environment.SetEnvironmentVariable("WATCHDOG_USEC", null);
                Environment.SetEnvironmentVariable("WATCHDOG_PID",  null);
            }

            if (!OperatingSystem.IsLinux())
                return null;

            return FromUnixSocket(notifySocket, watchdogUsec, watchdogPid, Environment.ProcessId);

        }

        #endregion

        #region (static) FromUnixSocket(NotifySocket, WatchdogUsec, WatchdogPid, ProcessId)

        /// <summary>
        /// Create a notifier backed by a real <c>AF_UNIX</c> <c>SOCK_DGRAM</c> socket, or null
        /// when <paramref name="NotifySocket"/> is unset or unusable.
        /// </summary>
        public static SystemdNotify? FromUnixSocket(String?  NotifySocket,
                                                    String?  WatchdogUsec,
                                                    String?  WatchdogPid,
                                                    Int32    ProcessId)
        {

            if (!IsValidSocketAddress(NotifySocket))
                return null;

            var endpointPath = NotifySocket![0] == '@'
                                   ? "\0" + NotifySocket[1..]
                                   : NotifySocket;

            Socket? socket = null;

            try
            {
                var endpoint = new UnixDomainSocketEndPoint(endpointPath);
                socket       = new Socket(AddressFamily.Unix, SocketType.Dgram, ProtocolType.Unspecified);

                var watchdog = ParseWatchdogInterval(WatchdogUsec, WatchdogPid, ProcessId);
                var captured = socket;

                return new SystemdNotify(
                           NotifySocket,
                           watchdog,
                           payload => {
                               try
                               {
                                   var bytes = Encoding.UTF8.GetBytes(payload);
                                   return captured.SendTo(bytes, endpoint) == bytes.Length;
                               }
                               catch (Exception e) when (e is SocketException or ObjectDisposedException or IOException)
                               {
                                   return false;
                               }
                           },
                           () => {
                               try { captured.Dispose(); } catch { }
                           }
                       );
            }
            catch (Exception e) when (e is SocketException or PlatformNotSupportedException or ArgumentException)
            {
                try { socket?.Dispose(); } catch { }
                return null;
            }

        }

        #endregion

        #region (static) From(NotifySocket, WatchdogUsec, WatchdogPid, ProcessId, Send)

        /// <summary>
        /// Create a notifier with an injected transport, for testing <c>sd_notify</c> behaviour
        /// without systemd or Linux sockets.
        /// </summary>
        public static SystemdNotify? From(String?                NotifySocket,
                                          String?                WatchdogUsec,
                                          String?                WatchdogPid,
                                          Int32                  ProcessId,
                                          Func<String, Boolean>  Send)
        {

            ArgumentNullException.ThrowIfNull(Send);

            if (!IsValidSocketAddress(NotifySocket))
                return null;

            return new SystemdNotify(
                       NotifySocket!,
                       ParseWatchdogInterval(WatchdogUsec, WatchdogPid, ProcessId),
                       Send
                   );

        }

        #endregion


        #region Notifications: Notify / Ready / Status / Watchdog / Stopping

        /// <summary>
        /// Send a raw <c>sd_notify(3)</c> state payload.
        /// </summary>
        public Boolean Notify(String State)
        {

            if (String.IsNullOrEmpty(State) || Volatile.Read(ref disposed) != 0)
                return false;

            try
            {
                return send(State);
            }
            catch
            {
                return false;
            }

        }

        /// <summary>
        /// Announce that the service has finished starting up (<c>READY=1</c>), optionally with
        /// an initial <c>STATUS=…</c> line.
        /// </summary>
        public Boolean Ready(String? Status = null)
            => Status is { Length: > 0 }
                   ? Notify($"READY=1\nSTATUS={SanitizeStatus(Status)}")
                   : Notify("READY=1");

        /// <summary>
        /// Update the free-form status string shown by <c>systemctl status</c> (<c>STATUS=…</c>).
        /// </summary>
        public Boolean Status(String Text)
            => Notify($"STATUS={SanitizeStatus(Text)}");

        /// <summary>
        /// Reset systemd's service watchdog timer (<c>WATCHDOG=1</c>).
        /// </summary>
        public Boolean Watchdog()
            => Notify("WATCHDOG=1");

        /// <summary>
        /// Announce that the service is beginning its shutdown (<c>STOPPING=1</c>).
        /// </summary>
        public Boolean Stopping(String? Status = null)
            => Status is { Length: > 0 }
                   ? Notify($"STOPPING=1\nSTATUS={SanitizeStatus(Status)}")
                   : Notify("STOPPING=1");

        #endregion

        #region RunWatchdogAsync(CancellationToken)

        /// <summary>
        /// Periodically send <c>WATCHDOG=1</c> at <see cref="WatchdogPingInterval"/> until
        /// cancelled. Returns immediately when the watchdog is not enabled.
        /// </summary>
        public async Task RunWatchdogAsync(CancellationToken CancellationToken)
        {

            if (WatchdogPingInterval is not TimeSpan interval)
                return;

            using var timer = new PeriodicTimer(interval);

            try
            {
                while (await timer.WaitForNextTickAsync(CancellationToken).ConfigureAwait(false))
                    Watchdog();
            }
            catch (OperationCanceledException)
            { }

        }

        #endregion

        #region (private static) IsValidSocketAddress / ParseWatchdogInterval / SanitizeStatus

        /// <summary>
        /// Per <c>sd_notify(3)</c>, <c>NOTIFY_SOCKET</c> must be an absolute filesystem path
        /// starting with <c>/</c> or a Linux abstract namespace name starting with <c>@</c>.
        /// </summary>
        private static Boolean IsValidSocketAddress(String? Value)
            => Value is { Length: > 1 } && (Value[0] == '/' || Value[0] == '@');

        private static TimeSpan? ParseWatchdogInterval(String?  WatchdogUsec,
                                                       String?  WatchdogPid,
                                                       Int32    ProcessId)
        {

            if (String.IsNullOrEmpty(WatchdogUsec))
                return null;

            if (!String.IsNullOrEmpty(WatchdogPid))
            {
                if (!Int32.TryParse(WatchdogPid, NumberStyles.None, CultureInfo.InvariantCulture, out var pid) ||
                    pid != ProcessId)
                {
                    return null;
                }
            }

            if (!Int64.TryParse(WatchdogUsec, NumberStyles.None, CultureInfo.InvariantCulture, out var usec) ||
                usec <= 0)
            {
                return null;
            }

            // Clamp against TimeSpan overflow (TimeSpan.MaxValue is ~9.22e11 microseconds).
            var ticks = usec > Int64.MaxValue / 10
                            ? TimeSpan.MaxValue.Ticks
                            : usec * 10;

            return TimeSpan.FromTicks(ticks);

        }

        /// <summary>
        /// <c>sd_notify(3)</c> separates assignments by newline; replace line breaks and control
        /// characters in status text so a status update can never inject another field.
        /// </summary>
        private static String SanitizeStatus(String Text)
        {

            if (!Text.Any(Char.IsControl))
                return Text;

            var builder = new StringBuilder(Text.Length);

            foreach (var character in Text)
                builder.Append(Char.IsControl(character) ? ' ' : character);

            return builder.ToString();

        }

        #endregion

        #region Dispose()

        public void Dispose()
        {

            if (Interlocked.Exchange(ref disposed, 1) != 0)
                return;

            dispose?.Invoke();

        }

        #endregion

    }

}
