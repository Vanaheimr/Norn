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

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.NTS
{

    /// <summary>
    /// One socket systemd handed over: its file descriptor, the name its unit gave it, and the
    /// socket made from it.
    /// </summary>
    /// <param name="FileDescriptor">The file descriptor, 3 for the first.</param>
    /// <param name="Name">The name of <c>FileDescriptorName=</c>, or the default systemd gives - the name of the socket unit - or null where LISTEN_FDNAMES was not set.</param>
    /// <param name="Socket">The socket made from the file descriptor.</param>
    public sealed record SystemdSocket(Int32    FileDescriptor,
                                       String?  Name,
                                       Socket   Socket);


    /// <summary>
    /// The sockets systemd handed this process for a .socket unit - socket activation, as
    /// sd_listen_fds_with_names(3) reads them - sorted by what the server answers on them:
    /// <see cref="NTP"/>, <see cref="NTSKE"/>, <see cref="NTPOverTLS"/> and <see cref="SSH"/>,
    /// to be handed on to <see cref="NTSServer"/>'s <c>InheritedNTPSockets</c>,
    /// <c>InheritedNTSKESockets</c>, <c>InheritedNTPOverTLSSockets</c> and
    /// <c>InheritedSSHSocket</c>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// systemd passes the sockets as file descriptors from 3 on, says how many in LISTEN_FDS and
    /// for which process in LISTEN_PID, and names them in LISTEN_FDNAMES, separated by colons.
    /// A socket named <see cref="NTPName"/>, <see cref="NTSKEName"/>,
    /// <see cref="NTPOverTLSName"/> or <see cref="SSHName"/> with <c>FileDescriptorName=</c>
    /// goes where its name says. A socket left without a name of its own - systemd names it
    /// after its unit, "norn.socket", or "unknown" - goes by its kind: UDP to NTP, TCP to
    /// NTS-KE, so that a unit with "ListenDatagram=123" and "ListenStream=4460" and nothing more
    /// is served as it reads. NTP over TLS and SSH need their names.
    /// </para>
    /// <para>
    /// Any other name is refused rather than guessed at: "ntp-tls" for
    /// <see cref="NTPOverTLSName"/> is a typo, and a socket it named would otherwise be taken
    /// for NTS-KE, where a client of NTP over TLS would find a key exchange.
    /// </para>
    /// <para>
    /// The sockets are this object's: it closes them when disposed of, and a server it handed
    /// them to never does - so that one server after another answers on them. systemd keeps
    /// its own descriptors of them, and closing these does not close the unit's sockets.
    /// Unlike sd_listen_fds(3) this does not set FD_CLOEXEC on them: Norn starts no processes
    /// of its own that could inherit them.
    /// </para>
    /// </remarks>
    public sealed class SystemdSockets : IDisposable
    {

        #region Data

        /// <summary>
        /// The file descriptor of the first socket handed over: SD_LISTEN_FDS_START.
        /// </summary>
        public const Int32   FirstFileDescriptor  = 3;

        /// <summary>
        /// The name of a socket for NTP: <c>FileDescriptorName=ntp</c>.
        /// </summary>
        public const String  NTPName              = "ntp";

        /// <summary>
        /// The name of a socket for NTS-KE over TLS: <c>FileDescriptorName=nts-ke</c>.
        /// </summary>
        public const String  NTSKEName            = "nts-ke";

        /// <summary>
        /// The name of a socket for NTP over TLS after BSI TR-03109-5: <c>FileDescriptorName=ntp-over-tls</c>.
        /// </summary>
        public const String  NTPOverTLSName       = "ntp-over-tls";

        /// <summary>
        /// The name of the socket for the SSH listener: <c>FileDescriptorName=ssh</c>.
        /// </summary>
        public const String  SSHName              = "ssh";

        /// <summary>
        /// The name of a socket (UDP or TCP) for RFC 10049 Roughtime: <c>FileDescriptorName=roughtime</c>.
        /// </summary>
        public const String  RoughtimeName        = "roughtime";

        private Int32 disposed;

        #endregion

        #region Properties

        /// <summary>
        /// Every socket handed over, in the order of their file descriptors.
        /// </summary>
        public IReadOnlyList<SystemdSocket>  All          { get; }

        /// <summary>
        /// The sockets for NTP.
        /// </summary>
        public IReadOnlyList<Socket>         NTP          { get; }

        /// <summary>
        /// The sockets for NTS-KE over TLS.
        /// </summary>
        public IReadOnlyList<Socket>         NTSKE        { get; }

        /// <summary>
        /// The sockets for NTP over TLS.
        /// </summary>
        public IReadOnlyList<Socket>         NTPOverTLS   { get; }

        /// <summary>
        /// The socket for the SSH listener, or null: one at most, as <see cref="NTSServer.InheritedSSHSocket"/> takes one.
        /// </summary>
        public Socket?                       SSH          { get; }

        /// <summary>
        /// The UDP datagram sockets handed over for RFC 10049 Roughtime (<c>FileDescriptorName=roughtime</c>).
        /// </summary>
        public IReadOnlyList<Socket>         RoughtimeUDP { get; }

        /// <summary>
        /// The TCP stream sockets handed over for RFC 10049 Roughtime (<c>FileDescriptorName=roughtime</c>).
        /// </summary>
        public IReadOnlyList<Socket>         RoughtimeTCP { get; }

        #endregion

        #region Constructor(s)

        private SystemdSockets(IReadOnlyList<SystemdSocket>  All,
                               IReadOnlyList<Socket>         NTP,
                               IReadOnlyList<Socket>         NTSKE,
                               IReadOnlyList<Socket>         NTPOverTLS,
                               Socket?                       SSH,
                               IReadOnlyList<Socket>         RoughtimeUDP,
                               IReadOnlyList<Socket>         RoughtimeTCP)
        {
            this.All           = All;
            this.NTP           = NTP;
            this.NTSKE         = NTSKE;
            this.NTPOverTLS    = NTPOverTLS;
            this.SSH           = SSH;
            this.RoughtimeUDP  = RoughtimeUDP;
            this.RoughtimeTCP  = RoughtimeTCP;
        }

        #endregion


        #region (static) FromEnvironment(UnsetEnvironment = true)

        /// <summary>
        /// The sockets systemd handed this process, or null where it handed it none: not on
        /// Linux, without LISTEN_FDS, or with a LISTEN_PID of another process - the one systemd
        /// started, before it started this one.
        /// </summary>
        /// <param name="UnsetEnvironment">Whether to remove LISTEN_PID, LISTEN_FDS and LISTEN_FDNAMES from the environment, as sd_listen_fds(3) does when asked to, so that neither a second call nor a process started from this one takes the sockets for its own (default: yes).</param>
        /// <exception cref="FormatException">LISTEN_PID, LISTEN_FDS or LISTEN_FDNAMES cannot be read, or a socket has a name that says nothing here.</exception>
        public static SystemdSockets? FromEnvironment(Boolean UnsetEnvironment = true)
        {

            var listenPID      = Environment.GetEnvironmentVariable("LISTEN_PID");
            var listenFDs      = Environment.GetEnvironmentVariable("LISTEN_FDS");
            var listenFDNames  = Environment.GetEnvironmentVariable("LISTEN_FDNAMES");

            if (UnsetEnvironment)
            {
                Environment.SetEnvironmentVariable("LISTEN_PID",     null);
                Environment.SetEnvironmentVariable("LISTEN_FDS",     null);
                Environment.SetEnvironmentVariable("LISTEN_FDNAMES", null);
            }

            // File descriptors handed over by number are systemd's, and Linux's.
            if (!OperatingSystem.IsLinux())
                return null;

            return From(listenPID,
                        listenFDs,
                        listenFDNames,
                        Environment.ProcessId,
                        fileDescriptor => new Socket(new SafeSocketHandle(fileDescriptor, ownsHandle: true)));

        }

        #endregion

        #region (static) From(ListenPID, ListenFDs, ListenFDNames, ProcessId, SocketOf)

        /// <summary>
        /// The sockets the given values of LISTEN_PID, LISTEN_FDS and LISTEN_FDNAMES hand the
        /// given process, each made by the given function from its file descriptor; or null
        /// where they hand it none.
        /// </summary>
        /// <param name="ListenPID">The value of LISTEN_PID, or null where it is not set.</param>
        /// <param name="ListenFDs">The value of LISTEN_FDS, or null where it is not set.</param>
        /// <param name="ListenFDNames">The value of LISTEN_FDNAMES, or null where it is not set.</param>
        /// <param name="ProcessId">The id of the process the sockets are for.</param>
        /// <param name="SocketOf">Makes the socket of a file descriptor.</param>
        /// <exception cref="FormatException">The values cannot be read, or a socket has a name that says nothing here.</exception>
        public static SystemdSockets? From(String?             ListenPID,
                                           String?             ListenFDs,
                                           String?             ListenFDNames,
                                           Int32               ProcessId,
                                           Func<Int32, Socket> SocketOf)
        {

            ArgumentNullException.ThrowIfNull(SocketOf);

            if (String.IsNullOrEmpty(ListenPID) || String.IsNullOrEmpty(ListenFDs))
                return null;

            if (!Int32.TryParse(ListenPID, NumberStyles.None, CultureInfo.InvariantCulture, out var listenPID) || listenPID <= 0)
                throw new FormatException($"LISTEN_PID is no process id: '{ListenPID}'.");

            // Meant for the process systemd started, which started this one: not for us.
            if (listenPID != ProcessId)
                return null;

            if (!Int32.TryParse(ListenFDs, NumberStyles.None, CultureInfo.InvariantCulture, out var count))
                throw new FormatException($"LISTEN_FDS is no number of file descriptors: '{ListenFDs}'.");

            if (count == 0)
                return null;

            String?[] names = new String?[count];

            if (ListenFDNames is not null)
            {

                var given = ListenFDNames.Split(':');

                if (given.Length != count)
                    throw new FormatException($"LISTEN_FDNAMES names {given.Length} socket(s), and LISTEN_FDS says there are {count}.");

                names = given;

            }

            // Every name is checked before any socket is made: a name that says nothing here
            // leaves no socket behind that nobody closes.
            for (var i = 0; i < count; i++)
            {
                if (!IsKnown(names[i]) && !IsDefault(names[i]))
                    throw new FormatException($"The socket of file descriptor {FirstFileDescriptor + i} is named '{names[i]}', which is none of " +
                                              $"'{NTPName}', '{NTSKEName}', '{NTPOverTLSName}', '{SSHName}' and '{RoughtimeName}'.");
            }

            if (names.Count(name => name == SSHName) > 1)
                throw new FormatException($"More than one socket is named '{SSHName}', and the SSH listener accepts on one.");

            var all = new List<SystemdSocket>(count);

            try
            {

                for (var i = 0; i < count; i++)
                    all.Add(new SystemdSocket(FirstFileDescriptor + i,
                                              names[i],
                                              SocketOf(FirstFileDescriptor + i)));

            }
            catch
            {
                foreach (var made in all)
                {
                    try { made.Socket.Dispose(); } catch { }
                }
                throw;
            }

            var ntp           = new List<Socket>();
            var ntsKE         = new List<Socket>();
            var ntpOverTLS    = new List<Socket>();
            var roughtimeUDP  = new List<Socket>();
            var roughtimeTCP  = new List<Socket>();
            Socket? ssh       = null;

            foreach (var handed in all)
            {
                switch (handed.Name)
                {

                    case NTPName:         ntp.       Add(handed.Socket); break;
                    case NTSKEName:       ntsKE.     Add(handed.Socket); break;
                    case NTPOverTLSName:  ntpOverTLS.Add(handed.Socket); break;
                    case SSHName:         ssh = handed.Socket;           break;
                    case RoughtimeName:
                        (handed.Socket.SocketType == SocketType.Dgram ? roughtimeUDP : roughtimeTCP).Add(handed.Socket);
                        break;

                    // Without a name of its own: by its kind. A socket of another kind still
                    // goes somewhere, and the server refuses it there with a reason.
                    default:
                        (handed.Socket.SocketType == SocketType.Dgram ? ntp : ntsKE).Add(handed.Socket);
                        break;

                }
            }

            return new SystemdSockets(all, ntp, ntsKE, ntpOverTLS, ssh, roughtimeUDP, roughtimeTCP);

        }

        #endregion


        #region (private static) IsKnown(Name) / IsDefault(Name)

        private static Boolean IsKnown(String? Name)

            => Name is NTPName or NTSKEName or NTPOverTLSName or SSHName or RoughtimeName;

        /// <summary>
        /// A name systemd gives a socket that was given none of its own: that of its unit, or
        /// "unknown" - or none at all, where LISTEN_FDNAMES is not set.
        /// </summary>
        private static Boolean IsDefault(String? Name)

            => String.IsNullOrEmpty(Name) ||
               Name == "unknown"        ||
               Name.EndsWith(".socket", StringComparison.Ordinal);

        #endregion

        #region Dispose()

        /// <summary>
        /// Close the sockets. systemd keeps its own descriptors of them.
        /// </summary>
        public void Dispose()
        {

            if (Interlocked.Exchange(ref disposed, 1) != 0)
                return;

            foreach (var handed in All)
            {
                try { handed.Socket.Dispose(); } catch { }
            }

        }

        #endregion

    }

}
