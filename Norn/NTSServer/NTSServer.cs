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
using System.Text;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Collections.Concurrent;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.X509;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Server;

using org.GraphDefined.Vanaheimr.Norn.NTP;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;
using org.GraphDefined.Vanaheimr.Norn.NTPOverTLS;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.NTS
{

    /// <summary>
    /// A Network Time Secure (NTS) Server.
    /// It will serve a NTS-KeyEstablishment (NTS-KE) TLS Server and a NTP UDP Server.
    /// </summary>
    public partial class NTSServer : IDisposable,
                             IAsyncDisposable
    {

        #region Data

        /// <summary>
        /// The most NTS Cookie extension fields this server will put in one response.
        ///
        /// RFC 8915 §5.7 ties the count to the number of valid Cookie Placeholder fields in
        /// the request; capping it keeps a client from using placeholders to make responses
        /// arbitrarily larger than requests. Eight matches the pool size §5.7 suggests
        /// clients aim for.
        /// </summary>
        public  const            UInt16                                   MaxCookiesPerResponse  = 8;

        /// <summary>
        /// The granularity of the system clock, measured once on first use.
        ///
        /// Measured rather than assumed: <c>Stopwatch.Frequency</c> describes the high-resolution
        /// timer, not the wall clock the timestamps actually come from, and on Windows those can
        /// differ by five orders of magnitude. Reporting the timer's resolution as the clock's
        /// would be a more precise claim than the clock can support.
        /// </summary>
        public static TimeSpan SystemClockResolution
            => systemClockResolution.Value;

        private static readonly Lazy<TimeSpan> systemClockResolution =
            new(() => MeasureClockResolution(System.TimeProvider.System) ?? UnknownClockResolution);

        /// <summary>
        /// What to report when a clock's granularity cannot be observed at all — most likely a
        /// substituted <see cref="System.TimeProvider"/> that does not advance on its own.
        /// Deliberately coarse: a clock we cannot measure must not be described as a precise one.
        /// </summary>
        public static readonly TimeSpan UnknownClockResolution = TimeSpan.FromMilliseconds(1);

        /// <summary>
        /// Observe how finely the given clock advances, by reading it until it changes.
        ///
        /// Bounded by real elapsed time rather than by a read count, because both ends of the
        /// range have to terminate: a 15.6 ms clock needs a great many reads before it moves,
        /// and a frozen test clock never moves at all. Returns null in the latter case, so the
        /// caller can say "unknown" instead of inventing a resolution.
        /// </summary>
        private static TimeSpan? MeasureClockResolution(TimeProvider  TimeProvider,
                                                        TimeSpan?     MaxWait   = null)
        {

            var first     = TimeProvider.GetUtcNow();
            var watchdog  = System.Diagnostics.Stopwatch.StartNew();
            var deadline  = MaxWait ?? TimeSpan.FromMilliseconds(100);

            DateTimeOffset next;

            do
            {
                next = TimeProvider.GetUtcNow();
            }
            while (next == first && watchdog.Elapsed < deadline);

            var resolution = next - first;

            return resolution > TimeSpan.Zero
                       ? resolution
                       : null;

        }

        /// <summary>
        /// <see cref="ListenIPAddress"/> in the form the socket layer takes, converted once here
        /// so the conversion happens at the boundary and nowhere else.
        /// </summary>
        private readonly         System.Net.IPAddress                     listenIPAddress;

        private                  Socket[]                                 tcpSockets     = [];
        private                  Socket[]                                 udpSockets     = [];
        private                  CancellationTokenSource?                 cts;
        private                  Task[]                                   tcpLoopTasks   = [];
        private                  Task[]                                   udpLoopTasks   = [];
        private                  Socket[]                                 ntpOverTLSSockets   = [];
        private                  Task[]                                   ntpOverTLSLoopTasks = [];
        private readonly         SemaphoreSlim                            ntpOverTLSConnectionSemaphore;
        private readonly         ConcurrentDictionary<System.Net.IPAddress, Int32>  ntpOverTLSConnectionsPerClient = [];

        /// <summary>
        /// The NTP-over-TLS connections that are open, so that a shutdown can end them: they
        /// last as long as their clients keep asking, not a single exchange like NTS-KE.
        /// </summary>
        private readonly         ConcurrentDictionary<Socket, Byte>       ntpOverTLSConnections          = [];
        private readonly         RemoteTLSClientCertificateValidationHandler<NTSServer>?  ntpOverTLSClientCertificateValidator;

        private readonly         ConcurrentDictionary<UInt64, MasterKey>  masterKeys             = [];
        private        readonly  Lock                                     currentMasterKeyLock   = new();

        /// <summary>
        /// The master key new cookies are sealed under. MasterKey is a struct of several
        /// words, and a Nullable of it cannot be read while another thread writes it without
        /// the risk of seeing half of each. So the key is published as a reference to an
        /// immutable box: every packet reads one reference, without taking the lock.
        /// </summary>
        private volatile         CurrentMasterKey?                        currentMasterKey;

        private sealed class CurrentMasterKey(MasterKey Key)
        {

            public MasterKey Key { get; } = Key;

            public Boolean IsValidAt(DateTimeOffset Timestamp)
                => Key.NotBefore <= Timestamp &&
                   Key.NotAfter  >  Timestamp;

        }
        private readonly         String?                                  masterKeysFilePath;

        /// <summary>
        /// The highest master key id this server ever saw, in its key file or made itself: the
        /// next key is numbered above it.
        /// </summary>
        private                  UInt64                                   highestMasterKeyId;

        /// <summary>
        /// The key pairs responses are signed with, by their id. Which of them is the
        /// current one is not kept: it is read off their validity whenever it is asked,
        /// see <see cref="CurrentKeyPairAt"/>.
        /// </summary>
        private readonly         ConcurrentDictionary<UInt16, KeyPair>    keyPairs               = [];

        private readonly         SemaphoreSlim                            ntpRequestSemaphore;
        private readonly         SemaphoreSlim                            ntskeConnectionSemaphore;
        private readonly         SemaphoreSlim                            sshNtskeConnectionSemaphore;
        private readonly         Boolean                                  ownsDNSClient;
        private volatile         NTSServerMeter?                          meter;
        private                  Int32                                    disposed;
        private readonly         ConcurrentDictionary<System.Net.IPAddress, Int32>  ntskeConnectionsPerClient = [];
        private readonly         Boolean                                  advertiseExternalURLs;
        private readonly         Boolean                                  advertiseInheritedNTPPort;
        private volatile         TLSIdentity                              tlsIdentity;
        private readonly         ISshUserAuthenticator?                   sshAuthenticator;
        private                  SshServer?                               sshServer;

        private                  Int64                                    ntpRequestsReceived;
        private                  Int64                                    ntpOverTLSConnectionsAccepted;
        private                  Int64                                    ntpOverTLSConnectionsDenied;
        private                  Int64                                    ntpOverTLSConnectionsRejected;
        private                  Int64                                    ntpOverTLSHandshakeFailures;
        private                  Int64                                    ntpOverTLSRequestsReceived;
        private                  Int64                                    ntpOverTLSRequestsInvalid;
        private                  Int64                                    ntpOverTLSResponsesSent;
        private                  Int64                                    ntpRequestsDenied;
        private                  Int64                                    ntpPlainRequestsIgnored;
        private                  Int64                                    ntpRequestsRejected;
        private                  Int64                                    ntpRequestsRateLimited;
        private                  Int64                                    ntpKissesOfDeathSent;
        private                  Int64                                    ntpRequestsInvalid;
        private                  Int64                                    ntpResponsesSent;
        private                  Int64                                    ntpSignedResponsesSent;
        private                  Int64                                    ntpRequestFailures;
        private                  Int64                                    ntskeConnectionsAccepted;
        private                  Int64                                    ntskeConnectionsDenied;
        private                  Int64                                    ntskeConnectionsRejected;
        private                  Int64                                    ntskeHandshakeFailures;
        private                  Int64                                    ntskeRequestsInvalid;
        private                  Int64                                    ntskeResponsesSent;
        private                  Int64                                    ntpv5RequestsReceived;
        private                  Int64                                    ntpv5ResponsesSent;
        private                  Int64                                    ntpv5AuthenticatedResponsesSent;
        private                  Int64                                    ntpv5InterleavedResponsesSent;
        private                  Int64                                    ntpv5AuthenticationNAKsSent;
        private                  Int64                                    ntpOverSSHChannelsOpened;
        private                  Int64                                    ntpOverSSHChannelsRejected;
        private                  Int64                                    ntpOverSSHRequestsReceived;
        private                  Int64                                    ntpOverSSHProtocolErrors;

        /// <summary>
        /// The NTP channels open on each SSH connection: section 10.8 of the white paper has a
        /// server limit them, as a channel holds state for as long as it is open.
        /// </summary>
        private readonly         ConcurrentDictionary<SSHConnection, Int32> ntpOverSSHChannelsPerConnection = new ();

        #endregion

        #region Properties

        /// <summary>
        /// A description of the NTS server.
        /// </summary>
        public I18NString        Description     { get; set; } = I18NString.Empty;

        /// <summary>
        /// The NTP-KE TCP port: the one bound, or that of the first socket in
        /// <see cref="InheritedNTSKESockets"/> where it was handed sockets.
        /// </summary>
        public IPPort            TCPPort         { get; }      = IPPort.NTSKE;

        /// <summary>
        /// Whether NTS-KE is served over TLS on <see cref="TCPPort"/>, as RFC 8915 has it. A server
        /// whose key exchange goes over SSH alone - on somebody else's SSH server, see
        /// <see cref="ServeSSHSubsystemAsync"/> - says no, and binds no TCP port and needs no
        /// certificate at all.
        /// </summary>
        public Boolean           NTSKEOverTLS    { get; }

        /// <summary>
        /// Whether a plain NTP request - one without any NTS extension field - is answered
        /// (default: yes, as RFC 8915 § 5.7 has it for a server that serves both). A server that
        /// says no serves NTS alone: such a request gets no answer at all, as an address the
        /// access list refuses gets none, and is counted in
        /// <see cref="NTSServerMetrics.NTPPlainRequestsIgnored"/>. A client that tried NTS and
        /// failed is still told so, by an NTS NAK.
        /// </summary>
        public Boolean           PlainNTP        { get; }

        /// <summary>
        /// Whether NTPv5 is answered (default: no). With <see cref="NTPv5Support.Draft"/> a
        /// request of version 5 is answered as <see cref="NTPv5Draft.Identification"/> has it,
        /// in the basic mode and without authentication - so only by a server that answers
        /// <see cref="PlainNTP"/> - and an NTPv4 client asking whether NTPv5 is there is told
        /// so (§ 12). With <see cref="NTPv5Support.Disabled"/> nothing changes.
        /// </summary>
        public NTPv5Support      NTPv5           { get; }

        /// <summary>
        /// The NTP UDP port: the one bound, or that of the first socket in
        /// <see cref="InheritedNTPSockets"/> where it was handed sockets.
        /// </summary>
        /// <remarks>
        /// Where it was handed sockets and given no <see cref="ExternalURLs"/>, a port other than
        /// 123 is named in the key exchange, in an NTPv4 Port Negotiation record and without a
        /// Server Negotiation record (RFC 8915 § 4.1.8): a client told nothing assumes 123, and
        /// would ask where nothing answers. A port of its own is not named so: what is bound may
        /// well sit behind a port forwarded to it, and the port clients reach is then given in
        /// <see cref="ExternalURLs"/>.
        /// </remarks>
        public IPPort            UDPPort         { get; }      = IPPort.NTP;

        /// <summary>
        /// The TCP port of the SSH listener for NTS-KE over SSH, or null when this server has none:
        /// the one bound, or that of <see cref="InheritedSSHSocket"/> where it was handed one.
        /// </summary>
        /// <remarks>
        /// Without a listener of its own the server can still answer NTS-KE over SSH on somebody
        /// else's, see <see cref="ServeSSHSubsystemAsync"/>.
        /// </remarks>
        public IPPort?                     SSHPort       { get; }

        /// <summary>
        /// The host keys of the SSH listener, which clients pin. Empty when there is no listener.
        /// </summary>
        public IReadOnlyList<ISshHostKey>  SSHHostKeys   { get; }

        /// <summary>
        /// Whether the SSH listener offers NTP over SSH as well, the subsystem
        /// <see cref="NTPOverSSH.SubsystemName"/> of section 10 of the white paper "NTS Key
        /// Establishment over SSH", which carries NTPv4 and NTPv5 messages themselves.
        /// </summary>
        /// <remarks>
        /// Without a listener of its own the server can still serve it on somebody else's, see
        /// <see cref="ServeNTPOverSSHAsync"/>.
        /// </remarks>
        public Boolean                     NTPOverSSHEnabled                  { get; }

        /// <summary>
        /// How long an NTP channel may be idle before the server ends it: never less than
        /// <see cref="NTPOverSSH.MinIdleTimeout"/> (section 10.5).
        /// </summary>
        public TimeSpan                    NTPOverSSHIdleTimeout              { get; }

        /// <summary>
        /// How many NTP channels one SSH connection may have open at a time (section 10.8).
        /// </summary>
        public Int32                       MaxNTPOverSSHChannelsPerConnection { get; }

        /// <summary>
        /// The size of the buffer used for receiving NTP packets.
        /// </summary>
        public UInt32            BufferSize      { get; }      = 4096;


        public IEnumerable<URL>  ExternalURLs    { get; }


        public DNSClient         DNSClient       { get; }

        /// <summary>
        /// The local IP address used for the TCP and UDP listener sockets.
        ///
        /// <see cref="IPvXAddress.Any"/> asks for both address families at once; an
        /// <see cref="IPv4Address"/> or <see cref="IPv6Address"/> pins the listener to one.
        /// </summary>
        public Hermod.IPAddress     ListenIPAddress               { get; }

        /// <summary>
        /// Whether an IPv6 listener socket should also accept IPv4 traffic.
        /// </summary>
        public Boolean               EnableDualStack               { get; }

        /// <summary>
        /// The UDP sockets somebody else bound - systemd, for a .socket unit - that NTP is
        /// answered on instead of binding <see cref="UDPPort"/>; none where it binds its own.
        /// </summary>
        /// <remarks>
        /// They stay the caller's: a shutdown ends what waits on them and does not close them,
        /// so that a server made after this one answers on them again.
        /// </remarks>
        public IReadOnlyList<Socket>  InheritedNTPSockets          { get; }

        /// <summary>
        /// The listening TCP sockets somebody else bound - systemd, for a .socket unit - that
        /// NTS-KE over TLS is accepted on instead of binding <see cref="TCPPort"/>; none where
        /// it binds its own.
        /// </summary>
        /// <remarks>
        /// They stay the caller's, as <see cref="InheritedNTPSockets"/> do.
        /// </remarks>
        public IReadOnlyList<Socket>  InheritedNTSKESockets        { get; }

        /// <summary>
        /// The listening TCP sockets somebody else bound - systemd, for a .socket unit - that
        /// NTP over TLS is accepted on instead of binding <see cref="NTPOverTLSPort"/>; none
        /// where it binds its own.
        /// </summary>
        /// <remarks>
        /// They stay the caller's, as <see cref="InheritedNTPSockets"/> do.
        /// </remarks>
        public IReadOnlyList<Socket>  InheritedNTPOverTLSSockets   { get; }

        /// <summary>
        /// The listening TCP socket somebody else bound - systemd, for a .socket unit - that the
        /// SSH listener accepts on instead of binding <see cref="SSHPort"/>, or null where it
        /// binds its own.
        /// </summary>
        /// <remarks>
        /// One, and not a list: the limits of the SSH listener - how many connections, how many
        /// of them not logged in yet - are those of one SSH server, and a server for each socket
        /// would multiply them. A socket on [::] with IPv4 mapped takes both families, as
        /// systemd binds one for "ListenStream=22". It stays the caller's, as
        /// <see cref="InheritedNTPSockets"/> do.
        /// </remarks>
        public Socket?                InheritedSSHSocket           { get; }

        /// <summary>
        /// The clock this server reads and reports.
        ///
        /// Everything time-dependent goes through here — the response timestamps, master key
        /// rotation, cookie timestamps and certificate validity — so a test can substitute a
        /// clock for one server without the process-wide side effects of
        /// <see cref="Illias.Timestamp.TravelBackInTime"/>.
        /// </summary>
        public TimeProvider          TimeProvider                  { get; }

        #region Clock characteristics (RFC 5905 § 7.3)

        /// <summary>
        /// The stratum this server reports. Default 1: it serves the local clock directly.
        /// </summary>
        public Byte                  Stratum
            => clockDescription.Stratum;

        /// <summary>
        /// What this server's time comes from. At stratum 1 this is a four-character source
        /// identifier from RFC 5905 § 7.3 ("LOCL" for an uncalibrated local clock); at stratum 2
        /// or above it identifies the upstream server, so clients can detect a timing loop.
        /// </summary>
        public ReferenceIdentifier   ReferenceIdentifier
            => clockDescription.ReferenceIdentifier;

        /// <summary>
        /// Total round-trip delay to the reference clock. Zero when the reference *is* the local
        /// clock, since there is no network path to traverse.
        /// </summary>
        public TimeSpan              RootDelay
            => clockDescription.RootDelay;

        /// <summary>
        /// Maximum error relative to the reference clock. Never zero — that would claim a
        /// perfect clock, and a client's root-distance calculation (§ 11.3) would then
        /// understate its true uncertainty.
        /// </summary>
        public TimeSpan              RootDispersion
            => clockDescription.RootDispersion;

        /// <summary>
        /// The leap indicator to report. 3 announces that this server is not synchronized.
        /// </summary>
        public Byte                  LeapIndicator
            => clockDescription.LeapIndicator;

        /// <summary>
        /// The five values above, as one: <see cref="Redescribe"/> replaces them at once, so
        /// that a response never takes the stratum of one description and the reference of
        /// another.
        /// </summary>
        private sealed record ClockDescription(Byte                 Stratum,
                                               ReferenceIdentifier  ReferenceIdentifier,
                                               TimeSpan             RootDelay,
                                               TimeSpan             RootDispersion,
                                               Byte                 LeapIndicator,
                                               NTPv5ReferenceIds    NTPv5ReferenceIds,
                                               IReadOnlyList<NTPv5TimeSource>?  NTPv5TimeSources,
                                               IReadOnlyDictionary<NTPv5Timescale, TimeSpan?>  NTPv5Timescales);

        /// <summary>
        /// draft-ietf-ntp-ntpv5-10 § 10: this server's reference ID for NTPv5, random, non-zero
        /// and 56 bits, drawn once when the server is made. Not the NTPv4 reference identifier,
        /// which names the source rather than the server.
        /// </summary>
        public UInt64                NTPv5ReferenceId              { get; } = NTPv5ReferenceIds.NewReferenceId();

        /// <summary>
        /// draft-ietf-ntp-ntpv5-10 § 7.9: the epoch of the monotonic clock a Monotonic Receive
        /// Timestamp is read from. That clock is <see cref="TimeProvider"/>'s timestamp counter,
        /// which counts from when the server was made and is never stepped, so one epoch, drawn
        /// at random, lasts as long as the server.
        /// </summary>
        public UInt32                NTPv5MonotonicEpochId         { get; } = (UInt32) System.Security.Cryptography.RandomNumberGenerator.GetInt32(1, Int32.MaxValue);

        /// <summary>
        /// Where the monotonic clock of <see cref="NTPv5MonotonicEpochId"/> starts.
        /// </summary>
        private readonly Int64       ntpv5MonotonicStart;

        private volatile ClockDescription clockDescription;

        /// <summary>
        /// How finely <see cref="TimeProvider"/> advances, reported in the Precision field of
        /// § 7.3. Measured on construction unless given, and <see cref="UnknownClockResolution"/>
        /// when the clock cannot be observed to advance at all.
        /// </summary>
        public TimeSpan              ClockResolution               { get; }

        /// <summary>
        /// The RFC 9769 interleaved client/server mode, or null when it is switched off.
        /// </summary>
        /// <remarks>
        /// On by default, as it is in chrony, and safe to be: the mode is invisible to a client
        /// that does not ask for it, since an interleaved response is only ever sent to a
        /// request whose origin timestamp echoes one this server previously issued. What it
        /// costs is a bounded amount of memory per client address.
        /// </remarks>
        public InterleavedTimestamps? InterleavedTimestamps        { get; }

        /// <summary>
        /// Who this server will answer in the RFC 9769 interleaved mode.
        /// </summary>
        public InterleavedModePolicy  InterleavedMode
            => InterleavedTimestamps?.Policy ?? InterleavedModePolicy.Disabled;

        /// <summary>
        /// The RFC 8633 § 5.4 request rate limiter, or null when this server answers everything
        /// it can.
        /// </summary>
        /// <remarks>
        /// Off unless an operator asks for it, unlike the interleaved mode. The interleaved mode
        /// costs memory this server can cap on its own; a rate limit costs answers, and how many
        /// answers a client is entitled to is not something the protocol can decide.
        /// </remarks>
        public NTPRateLimiter?        RateLimiter                  { get; }

        /// <summary>
        /// Who may query this server at all, the access list of RFC 8633 § 5.1: over NTP, over
        /// NTS-KE and over this server's own SSH listener.
        /// </summary>
        /// <remarks>
        /// Everyone unless an operator says otherwise. A key exchange in the NTS-KE subsystem of an
        /// SSH listener that is not this server's - <see cref="ServeSSHSubsystemAsync"/> serving a
        /// shared one - is let in by whoever serves that listener, and this list is not asked.
        /// </remarks>
        public NTPAccessList          AccessList                   { get; }

        /// <summary>
        /// When this server's clock was last set or corrected — the Reference Timestamp of
        /// § 7.3, which tells a client how stale the synchronization is.
        ///
        /// Defaults to when the server started, which is when it began trusting this clock.
        /// Settable so a process that does observe a real synchronization can report it;
        /// reporting "now" on every reply, as this used to, makes the field meaningless.
        /// </summary>
        public DateTimeOffset        ClockLastSynchronized         { get; set; }

        #endregion

        /// <summary>
        /// How long before its first day the public key of a signing key is handed out
        /// in the NTS-KE: the time a client has to learn of a key before responses are
        /// signed with it.
        /// </summary>
        public TimeSpan              PublicKeyLeadTime             { get; }

        /// <summary>
        /// The id of the key a response is signed with now when the request asks for no
        /// key in particular, or none when there is no key that is valid now.
        /// </summary>
        public UInt16?               CurrentKeyId
            => CurrentKeyPairAt(TimeProvider.GetUtcNow())?.Id;

        /// <summary>
        /// The public halves of all the signing keys this server has, valid or not, by their id.
        /// </summary>
        public IReadOnlyList<PublicKey>  PublicKeys
            => [.. keyPairs.Values.
                            OrderBy(keyPair => keyPair.Id).
                            Select (keyPair => keyPair.ToPublicKey())];

        public TimeSpan              MasterKeyLifetime             { get; }

        /// <summary>
        /// The TCP port of NTP over TLS after chapter 7 of BSI TR-03109-5, or none, which is the
        /// default: NTPv4 requests of 48 octets, answered in the TLS connection they came in. The
        /// one bound, or that of the first socket in <see cref="InheritedNTPOverTLSSockets"/>
        /// where it was handed sockets.
        /// </summary>
        /// <remarks>
        /// The listener shows the certificate NTS-KE over TLS shows - see <see cref="RenewTLSIdentity"/>.
        /// It answers any number of requests on one connection, until the client closes it or
        /// says nothing for <see cref="NTPOverTLSIdleTimeout"/>. Neither the interleaved mode nor
        /// NTS is offered on it: § 7.1.1 has the client/server mode alone, and the TLS
        /// connection is what authenticates. <see cref="PlainNTP"/> does not concern it.
        /// </remarks>
        public IPPort?               NTPOverTLSPort                { get; }

        /// <summary>
        /// How long an NTP-over-TLS connection may stay silent before the server closes it.
        /// </summary>
        public TimeSpan              NTPOverTLSIdleTimeout         { get; }

        /// <summary>
        /// Whether an NTP-over-TLS client has to show a certificate, which it does where a
        /// validator for it was given.
        /// </summary>
        public Boolean               NTPOverTLSRequiresClientCertificate
            => ntpOverTLSClientCertificateValidator is not null;

        public TimeSpan              MasterKeyRotationGracePeriod  { get; }

        public TimeSpan              NTSKEHandshakeTimeout         { get; }

        public TimeSpan              NTSKERequestTimeout           { get; }

        public Int32                 MaxNTSKERequestSize           { get; }

        public Int32                 MaxConcurrentNTPRequests      { get; }

        public Int32                 MaxConcurrentNTSKEConnections { get; }

        /// <summary>
        /// How many NTS-KE connections one client may have open at the same time. A client
        /// is an IPv4 address or an IPv6 /64, as for the rate limiter.
        /// </summary>
        /// <remarks>
        /// Without it, whoever opens <see cref="MaxConcurrentNTSKEConnections"/> connections
        /// and then says nothing holds every slot for as long as the timeouts allow, and
        /// can do so again the moment they expire. A TCP connection cannot be opened under a
        /// forged address, so this limit is one an attacker has to pay for in real addresses.
        /// </remarks>
        public Int32                 MaxNTSKEConnectionsPerClient  { get; }

        /// <summary>
        /// The default of <see cref="MaxNTSKEConnectionsPerClient"/>. A key exchange is rare
        /// and short, so this leaves ample room for several clients behind one address.
        /// </summary>
        public const Int32           DefaultMaxNTSKEConnectionsPerClient = 8;

        /// <summary>
        /// The key id currently used for newly generated NTS cookies.
        /// </summary>
        public UInt64                CurrentMasterKeyId
            => GetCurrentMasterKey().Id;

        /// <summary>
        /// The master keys this server keeps, oldest first: their ids and when they are valid,
        /// never their values. The current one seals new cookies, the others still open the
        /// cookies they sealed until their grace period is over.
        /// </summary>
        public IReadOnlyList<MasterKeyInfo>  MasterKeys
        {
            get
            {

                var current = GetCurrentMasterKey().Id;

                return [.. masterKeys.Values.
                               OrderBy(masterKey => masterKey.Id).
                               Select (masterKey => new MasterKeyInfo(masterKey.Id,
                                                                      masterKey.NotBefore,
                                                                      masterKey.NotAfter,
                                                                      masterKey.Id == current))];

            }
        }

        /// <summary>
        /// A point-in-time snapshot of the NTS server counters. While the server runs they are
        /// published as metrics, too: see <see cref="NTSServerMeter"/>.
        /// </summary>
        public NTSServerMetrics      Metrics
            => new (
                   NTPRequestsReceived:       System.Threading.Interlocked.Read(ref ntpRequestsReceived),
                   NTPRequestsRejected:       System.Threading.Interlocked.Read(ref ntpRequestsRejected),
                   NTPRequestsRateLimited:    System.Threading.Interlocked.Read(ref ntpRequestsRateLimited),
                   NTPKissesOfDeathSent:      System.Threading.Interlocked.Read(ref ntpKissesOfDeathSent),
                   NTPRequestsInvalid:        System.Threading.Interlocked.Read(ref ntpRequestsInvalid),
                   NTPResponsesSent:          System.Threading.Interlocked.Read(ref ntpResponsesSent),
                   NTPSignedResponsesSent:    System.Threading.Interlocked.Read(ref ntpSignedResponsesSent),
                   NTPRequestFailures:        System.Threading.Interlocked.Read(ref ntpRequestFailures),
                   NTSKEConnectionsAccepted:  System.Threading.Interlocked.Read(ref ntskeConnectionsAccepted),
                   NTSKEConnectionsRejected:  System.Threading.Interlocked.Read(ref ntskeConnectionsRejected),
                   NTSKEHandshakeFailures:    System.Threading.Interlocked.Read(ref ntskeHandshakeFailures),
                   NTSKERequestsInvalid:      System.Threading.Interlocked.Read(ref ntskeRequestsInvalid),
                   NTSKEResponsesSent:        System.Threading.Interlocked.Read(ref ntskeResponsesSent),
                   NTPRequestsDenied:         System.Threading.Interlocked.Read(ref ntpRequestsDenied),
                   NTSKEConnectionsDenied:    System.Threading.Interlocked.Read(ref ntskeConnectionsDenied),
                   NTPPlainRequestsIgnored:   System.Threading.Interlocked.Read(ref ntpPlainRequestsIgnored),
                   NTPv5RequestsReceived:            System.Threading.Interlocked.Read(ref ntpv5RequestsReceived),
                   NTPv5ResponsesSent:               System.Threading.Interlocked.Read(ref ntpv5ResponsesSent),
                   NTPv5AuthenticatedResponsesSent:  System.Threading.Interlocked.Read(ref ntpv5AuthenticatedResponsesSent),
                   NTPv5InterleavedResponsesSent:    System.Threading.Interlocked.Read(ref ntpv5InterleavedResponsesSent),
                   NTPv5AuthenticationNAKsSent:      System.Threading.Interlocked.Read(ref ntpv5AuthenticationNAKsSent),
                   NTPOverTLSConnectionsAccepted:    System.Threading.Interlocked.Read(ref ntpOverTLSConnectionsAccepted),
                   NTPOverTLSConnectionsDenied:      System.Threading.Interlocked.Read(ref ntpOverTLSConnectionsDenied),
                   NTPOverTLSConnectionsRejected:    System.Threading.Interlocked.Read(ref ntpOverTLSConnectionsRejected),
                   NTPOverTLSHandshakeFailures:      System.Threading.Interlocked.Read(ref ntpOverTLSHandshakeFailures),
                   NTPOverTLSRequestsReceived:       System.Threading.Interlocked.Read(ref ntpOverTLSRequestsReceived),
                   NTPOverTLSRequestsInvalid:        System.Threading.Interlocked.Read(ref ntpOverTLSRequestsInvalid),
                   NTPOverTLSResponsesSent:          System.Threading.Interlocked.Read(ref ntpOverTLSResponsesSent),
                   NTPOverSSHChannelsOpened:         System.Threading.Interlocked.Read(ref ntpOverSSHChannelsOpened),
                   NTPOverSSHChannelsRejected:       System.Threading.Interlocked.Read(ref ntpOverSSHChannelsRejected),
                   NTPOverSSHRequestsReceived:       System.Threading.Interlocked.Read(ref ntpOverSSHRequestsReceived),
                   NTPOverSSHProtocolErrors:         System.Threading.Interlocked.Read(ref ntpOverSSHProtocolErrors)
               );

        #endregion

        #region Events

        /// <summary>
        /// A key exchange over SSH was answered - with cookies, or with an Error record - or failed.
        /// Raised after the answer went out; a handler that throws does not touch the exchange.
        /// </summary>
        public event Action<NTSKEOverSSHExchange>?  OnSSHKeyExchange;

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a new Network Time Secure (NTS) Server.
        /// </summary>
        /// <param name="Description">An optional description of the NTS server.</param>
        /// <param name="NTSKEPort">The optional TCP port for NTS-KE to listen on (default: 4460).</param>
        /// <param name="NTSPort">The optional UDP port for NTP to listen on (default: 123).</param>
        /// <param name="KeyPair">An optional key pair to be used for NTS response signing.</param>
        /// <param name="KeyPairs">Further key pairs for NTS response signing: the one in use is the valid one that began last, so that a successor takes over on its first day.</param>
        /// <param name="PublicKeyLeadTime">How long before its first day the public key of a signing key is handed out in the NTS-KE (default: one day).</param>
        /// <param name="ExternalURLs">An enumeration of external URLs to be used for NTP/NTS requests.</param>
        /// <param name="DNSClient">An optional DNS client to use.</param>
        /// <param name="ListenIPAddress">The optional local IP address to listen on (default: 0.0.0.0). Pass <see cref="IPvXAddress.Any"/> to serve IPv4 and IPv6 together.</param>
        /// <param name="ClockResolution">The optional granularity of the clock, when it is known better than it can be measured.</param>
        /// <param name="InterleavedMode">Who may be answered in the RFC 9769 interleaved mode (default: everyone).</param>
        /// <param name="RateLimiter">An optional RFC 8633 § 5.4 request rate limiter (default: none, so every request is answered).</param>
        /// <param name="SupportedAEADAlgorithms">The AEAD algorithms to agree to (default: <see cref="NTSAEAD.Supported"/>).</param>
        /// <param name="TimeProvider">The optional clock this server reads and reports (default: <see cref="System.TimeProvider.System"/>).</param>
        /// <param name="SSHPort">The optional TCP port of an SSH listener for NTS-KE over SSH (default: none).</param>
        /// <param name="SSHHostKeys">The host keys of that listener (default: a fresh Ed25519 key, which no client can have pinned yet).</param>
        /// <param name="SSHAuthenticator">Who may log in to that listener; required with <paramref name="SSHPort"/>.</param>
        /// <param name="AccessList">Who may query this server at all, RFC 8633 § 5.1 (default: everyone).</param>
        /// <param name="NTSKEOverTLS">Whether NTS-KE is served over TLS on <paramref name="NTSKEPort"/> (default: yes); no where the key exchange goes over SSH alone.</param>
        /// <param name="PlainNTP">Whether a plain NTP request without NTS is answered (default: yes); no for a server of NTS alone.</param>
        /// <param name="NTPv5">Whether NTPv5 is answered, after the draft of <see cref="NTPv5Draft.Identification"/> (default: no).</param>
        /// <param name="NTPOverTLSPort">The TCP port of NTP over TLS after BSI TR-03109-5 § 7 (default: none).</param>
        /// <param name="NTPOverTLSClientCertificateValidator">Where given, an NTP-over-TLS client has to show a certificate, and this decides whether it is answered (default: no client certificate asked for).</param>
        /// <param name="NTPOverTLSIdleTimeout">How long an NTP-over-TLS connection may stay silent (default: 30 seconds).</param>
        /// <param name="NTPOverSSH">Whether the SSH listener offers NTP over SSH as well, the subsystem <see cref="NTP.NTPOverSSH.SubsystemName"/> (default: no).</param>
        /// <param name="NTPOverSSHIdleTimeout">How long an NTP channel may be idle (default and least: <see cref="NTP.NTPOverSSH.MinIdleTimeout"/>).</param>
        /// <param name="MaxNTPOverSSHChannelsPerConnection">How many NTP channels one SSH connection may have open (default: 2).</param>
        /// <param name="InheritedNTPSockets">UDP sockets somebody else bound - systemd, for a .socket unit - to answer NTP on instead of binding <paramref name="NTSPort"/>; they are never closed here, and the port of the first is <see cref="UDPPort"/> (default: none).</param>
        /// <param name="InheritedNTSKESockets">Listening TCP sockets somebody else bound to accept NTS-KE over TLS on instead of binding <paramref name="NTSKEPort"/>; they are never closed here, and the port of the first is <see cref="TCPPort"/> (default: none).</param>
        /// <param name="InheritedNTPOverTLSSockets">Listening TCP sockets somebody else bound to accept NTP over TLS on instead of binding <paramref name="NTPOverTLSPort"/>; they are never closed here, the port of the first is <see cref="NTPOverTLSPort"/>, and NTP over TLS is served where there is one (default: none).</param>
        /// <param name="InheritedSSHSocket">A listening TCP socket somebody else bound for the SSH listener to accept on instead of binding <paramref name="SSHPort"/>; it is never closed here, its port is <see cref="SSHPort"/>, and it needs <paramref name="SSHAuthenticator"/> as <paramref name="SSHPort"/> does (default: none).</param>
        public NTSServer(I18NString?        Description    = null,
                         IPPort?            NTSKEPort      = null,
                         IPPort?            NTSPort        = null,
                         KeyPair?           KeyPair        = null,
                         IEnumerable<URL>?  ExternalURLs   = null,
                         DNSClient?         DNSClient      = null,
                         Hermod.IPAddress? ListenIPAddress               = null,
                         Boolean            EnableDualStack               = true,
                         String?            MasterKeysFilePath            = "masterKeys.json",
                         TimeSpan?          MasterKeyLifetime             = null,
                         TimeSpan?          MasterKeyRotationGracePeriod  = null,
                         TimeSpan?          NTSKEHandshakeTimeout         = null,
                         TimeSpan?          NTSKERequestTimeout           = null,
                         Int32?             MaxNTSKERequestSize           = null,
                         Int32?             MaxConcurrentNTPRequests      = null,
                         Int32?             MaxConcurrentNTSKEConnections = null,
                         X509Certificate?   TLSCertificate                = null,
                         AsymmetricKeyParameter? TLSPrivateKey            = null,
                         String?            TLSServerSubjectName          = null,
                         Byte?              Stratum                       = null,
                         ReferenceIdentifier? ReferenceIdentifier         = null,
                         TimeSpan?          RootDelay                     = null,
                         TimeSpan?          RootDispersion                = null,
                         Byte?              LeapIndicator                 = null,
                         TimeSpan?          ClockResolution               = null,
                         InterleavedModePolicy? InterleavedMode           = null,
                         NTPRateLimiter?    RateLimiter                   = null,
                         IEnumerable<AEADAlgorithms>? SupportedAEADAlgorithms = null,
                         TimeProvider?      TimeProvider                  = null,
                         IPPort?            SSHPort                       = null,
                         IEnumerable<ISshHostKey>? SSHHostKeys            = null,
                         ISshUserAuthenticator?    SSHAuthenticator       = null,
                         NTPAccessList?            AccessList             = null,
                         Int32?                    MaxNTSKEConnectionsPerClient = null,
                         IEnumerable<KeyPair>?     KeyPairs               = null,
                         TimeSpan?                 PublicKeyLeadTime      = null,
                         Boolean                   NTSKEOverTLS           = true,
                         IEnumerable<X509Certificate>? TLSCertificateChain = null,
                         Boolean                   PlainNTP               = true,
                         NTPv5Support              NTPv5                  = NTPv5Support.Disabled,
                         IPPort?                   NTPOverTLSPort         = null,
                         RemoteTLSClientCertificateValidationHandler<NTSServer>? NTPOverTLSClientCertificateValidator = null,
                         TimeSpan?                 NTPOverTLSIdleTimeout  = null,
                         Boolean                   NTPOverSSH             = false,
                         TimeSpan?                 NTPOverSSHIdleTimeout  = null,
                         Int32?                    MaxNTPOverSSHChannelsPerConnection = null,
                         IEnumerable<Socket>?      InheritedNTPSockets    = null,
                         IEnumerable<Socket>?      InheritedNTSKESockets  = null,
                         IEnumerable<Socket>?      InheritedNTPOverTLSSockets = null,
                         Socket?                   InheritedSSHSocket     = null)
        {

            var inheritedNTPSockets   = InheritedNTPSockets?.  Distinct().ToArray() ?? [];
            var inheritedNTSKESockets = InheritedNTSKESockets?.Distinct().ToArray() ?? [];
            var inheritedNTPOverTLSSockets = InheritedNTPOverTLSSockets?.Distinct().ToArray() ?? [];

            if (inheritedNTPSockets.Any(socket => socket.SocketType != SocketType.Dgram || socket.ProtocolType != ProtocolType.Udp))
                throw new ArgumentException("NTP is answered on UDP sockets alone.",
                                            nameof(InheritedNTPSockets));

            if (inheritedNTSKESockets.Any(socket => socket.SocketType != SocketType.Stream || socket.ProtocolType != ProtocolType.Tcp))
                throw new ArgumentException("NTS-KE is accepted on TCP sockets alone.",
                                            nameof(InheritedNTSKESockets));

            if (inheritedNTPOverTLSSockets.Any(socket => socket.SocketType != SocketType.Stream || socket.ProtocolType != ProtocolType.Tcp))
                throw new ArgumentException("NTP over TLS is accepted on TCP sockets alone.",
                                            nameof(InheritedNTPOverTLSSockets));

            if (InheritedSSHSocket is not null && (InheritedSSHSocket.SocketType != SocketType.Stream || InheritedSSHSocket.ProtocolType != ProtocolType.Tcp))
                throw new ArgumentException("SSH is accepted on a TCP socket alone.",
                                            nameof(InheritedSSHSocket));

            // A socket accepts for one listener: handed to two, each would take the other's
            // connections, and a client asking for NTS-KE could be answered with NTP over TLS.
            var inheritedTCPSockets = inheritedNTSKESockets.Concat(inheritedNTPOverTLSSockets).
                                                            Concat(InheritedSSHSocket is not null ? [ InheritedSSHSocket ] : Array.Empty<Socket>()).
                                                            ToArray();

            if (inheritedTCPSockets.Distinct().Count() != inheritedTCPSockets.Length)
                throw new ArgumentException("A socket handed accepts for one listener alone: NTS-KE over TLS, NTP over TLS or SSH.",
                                            nameof(InheritedSSHSocket));

            NTPOverTLSPort = PortOf(inheritedNTPOverTLSSockets) ?? NTPOverTLSPort;
            SSHPort        = PortOf(InheritedSSHSocket is not null ? [ InheritedSSHSocket ] : []) ?? SSHPort;

            if (NTPOverTLSClientCertificateValidator is not null && !NTPOverTLSPort.HasValue)
                throw new ArgumentException("A validator of NTP-over-TLS client certificates needs an NTP-over-TLS port to judge them on.",
                                            nameof(NTPOverTLSClientCertificateValidator));

            // An SSH listener hands out cookies to whoever logs in, so who that may be is never a
            // default: there is no SSH server here that lets everybody in by accident.
            if (SSHPort.HasValue && SSHAuthenticator is null)
                throw new ArgumentException("An SSH listener for NTS-KE needs an authenticator that says who may log in.",
                                            nameof(SSHAuthenticator));

            // Validate caller arguments before allocating owned disposable resources
            // (DNSClient, SemaphoreSlim) so failed construction cannot leak them.
            var resolvedSupportedAEADs = (SupportedAEADAlgorithms ?? NTSAEAD.Supported).
                                             Where(NTSAEAD.IsSupported).
                                             ToArray();

            if (resolvedSupportedAEADs.Length == 0)
                throw new ArgumentException("At least one of the given AEAD algorithms has to be one this server can perform.",
                                            nameof(SupportedAEADAlgorithms));

            var resolvedPublicKeyLeadTime = PublicKeyLeadTime ?? TimeSpan.FromDays(1);

            if (resolvedPublicKeyLeadTime < TimeSpan.Zero)
                throw new ArgumentOutOfRangeException(nameof(PublicKeyLeadTime),
                                                      "The lead time of a public key must not be negative.");

            this.PublicKeyLeadTime            = resolvedPublicKeyLeadTime;
            this.supportedAEADAlgorithms      = resolvedSupportedAEADs;

            foreach (var keyPair in (KeyPair is not null ? [ KeyPair ] : Array.Empty<KeyPair>()).Concat(KeyPairs ?? []))
            {
                if (!AddKeyPair(keyPair))
                    throw new ArgumentException($"There are two signing keys with the id {keyPair.Id}.",
                                                nameof(KeyPairs));
            }

            this.SSHPort                      = SSHPort;
            this.SSHHostKeys                  = SSHPort.HasValue
                                                    ? SSHHostKeys?.ToArray() is { Length: > 0 } hostKeys
                                                          ? hostKeys
                                                          : [ SshHostKey.GenerateEd25519() ]
                                                    : [];
            this.sshAuthenticator             = SSHAuthenticator;
            this.NTPOverSSHEnabled            = NTPOverSSH;
            this.NTPOverSSHIdleTimeout        = NTPOverSSHIdleTimeout is TimeSpan idleTimeout && idleTimeout > NTP.NTPOverSSH.MinIdleTimeout
                                                    ? idleTimeout
                                                    : NTP.NTPOverSSH.MinIdleTimeout;
            this.MaxNTPOverSSHChannelsPerConnection = Math.Max(1, MaxNTPOverSSHChannelsPerConnection ?? 2);

            this.TimeProvider                 = TimeProvider                 ?? System.TimeProvider.System;
            this.Description                  = Description                  ?? I18NString.Empty;
            this.TCPPort                      = PortOf(inheritedNTSKESockets) ?? NTSKEPort ?? IPPort.NTSKE;
            this.NTSKEOverTLS                 = NTSKEOverTLS;
            this.PlainNTP                     = PlainNTP;
            this.NTPv5                        = NTPv5;
            this.NTPOverTLSPort               = NTPOverTLSPort;
            this.NTPOverTLSIdleTimeout        = NTPOverTLSIdleTimeout        ?? TimeSpan.FromSeconds(30);
            this.ntpOverTLSClientCertificateValidator = NTPOverTLSClientCertificateValidator;
            this.UDPPort                      = PortOf(inheritedNTPSockets)   ?? NTSPort   ?? IPPort.NTP;
            this.ExternalURLs                 = ExternalURLs                 ?? [ URL.Parse($"udp://localhost:{this.UDPPort}") ];
            this.ownsDNSClient                = DNSClient is null;
            this.DNSClient                    = DNSClient                    ?? new DNSClient();
            // IPv4 0.0.0.0 unless asked otherwise. IPvXAddress.Any would listen on both families
            // at once, which is often what an operator wants, but it needs a working IPv6 stack
            // to bind at all — so it stays an explicit choice rather than a default.
            this.ListenIPAddress              = ListenIPAddress              ?? IPv4Address.Any;
            this.listenIPAddress              = this.ListenIPAddress.ToDotNet();
            this.EnableDualStack              = EnableDualStack;
            this.InheritedNTPSockets          = inheritedNTPSockets;
            this.InheritedNTSKESockets        = inheritedNTSKESockets;
            this.InheritedNTPOverTLSSockets   = inheritedNTPOverTLSSockets;
            this.InheritedSSHSocket           = InheritedSSHSocket;
            this.masterKeysFilePath           = MasterKeysFilePath;
            this.MasterKeyLifetime            = MasterKeyLifetime            ?? TimeSpan.FromDays(1);
            this.MasterKeyRotationGracePeriod = MasterKeyRotationGracePeriod ?? TimeSpan.FromDays(7);
            this.NTSKEHandshakeTimeout        = NTSKEHandshakeTimeout        ?? TimeSpan.FromSeconds(10);
            this.NTSKERequestTimeout          = NTSKERequestTimeout          ?? TimeSpan.FromSeconds(10);
            this.MaxNTSKERequestSize          = MaxNTSKERequestSize          ?? 64 * 1024;
            this.MaxConcurrentNTPRequests     = MaxConcurrentNTPRequests     ?? 1024;
            this.MaxConcurrentNTSKEConnections= MaxConcurrentNTSKEConnections?? 64;
            this.MaxNTSKEConnectionsPerClient = Math.Max(1, MaxNTSKEConnectionsPerClient ?? DefaultMaxNTSKEConnectionsPerClient);
            this.advertiseExternalURLs        = ExternalURLs is not null;
            this.advertiseInheritedNTPPort    = ExternalURLs is null && inheritedNTPSockets.Length > 0 && this.UDPPort != IPPort.NTP;
            this.ntpRequestSemaphore          = new SemaphoreSlim(this.MaxConcurrentNTPRequests);
            this.ntskeConnectionSemaphore     = new SemaphoreSlim(this.MaxConcurrentNTSKEConnections);
            this.sshNtskeConnectionSemaphore  = new SemaphoreSlim(this.MaxConcurrentNTSKEConnections);
            this.ntpOverTLSConnectionSemaphore= new SemaphoreSlim(this.MaxConcurrentNTSKEConnections);
            this.tlsIdentity                  = Identity(TLSCertificate,
                                                         TLSPrivateKey,
                                                         TLSServerSubjectName,
                                                         TLSCertificateChain);

            // What this server can honestly say about its own clock (RFC 5905 § 7.3).
            //
            // The defaults describe what Norn actually is when nothing is configured: a server
            // handing out the operating system's clock, with no upstream of its own. That makes
            // it a stratum-1 server whose reference is the local clock ("LOCL" in the § 7.3
            // reference identifier table), reachable over no network path, so a root delay of
            // zero is the truth rather than a placeholder.
            //
            // Root dispersion is the one value that cannot be zero: it is the maximum error
            // relative to the reference, and Norn cannot observe how well the OS clock is
            // actually synchronized. The default is therefore the measured clock resolution
            // plus a deliberately conservative allowance, and operators who know better should
            // say so.
            this.ClockResolution              = ClockResolution              ?? MeasureClockResolution(this.TimeProvider)
                                                                              ?? UnknownClockResolution;
            this.clockDescription             = Described(Stratum,
                                                          ReferenceIdentifier,
                                                          RootDelay,
                                                          RootDispersion,
                                                          LeapIndicator,
                                                          null);
            this.ntpv5MonotonicStart          = this.TimeProvider.GetTimestamp();
            this.ClockLastSynchronized        = this.TimeProvider.GetUtcNow();

            // Everyone by default, as in chrony: a client that does not ask for the mode cannot
            // be given it, since an interleaved response only ever answers a request echoing a
            // timestamp this server issued. Operators of public servers who would rather spend
            // the per-address state only on clients that completed a key exchange can say
            // AuthenticatedOnly, which RFC 9769 § 2 explicitly allows.
            var interleavedMode               = InterleavedMode              ?? InterleavedModePolicy.Everyone;

            this.InterleavedTimestamps        = interleavedMode != InterleavedModePolicy.Disabled
                                                    ? new InterleavedTimestamps(interleavedMode)
                                                    : null;

            this.RateLimiter                  = RateLimiter;
            this.AccessList                   = AccessList                   ?? NTPAccessList.Everyone;

            // The master keys an earlier run of this server wrote are taken up again, so that the
            // cookies its clients still hold stay good across a restart. A key is forgotten by the
            // same rule GetCurrentMasterKey() forgets keys by: once it ended longer ago than the
            // grace period. (This used to compare the end of a key against now *plus* the grace
            // period, which - with a lifetime of one day and a grace period of seven - passed over
            // every key that was ever written.)
            //
            // Every key of the file counts for the id of the next one, the forgotten ones as well:
            // the id is all a cookie says of the key it was sealed under, so it is never given to a
            // second key. Should an id stand in the file twice all the same - as in every file
            // written while no key was taken up again, each run having begun anew with 1 - the
            // later line, being the newer key, is the one kept.
            try
            {

                var forgetUpTo  = this.TimeProvider.GetUtcNow() - this.MasterKeyRotationGracePeriod;
                var lineNumber  = 0;

                foreach (var masterKeyText in MasterKeysFilePath.IsNotNullOrEmpty()
                                                  ? File.ReadAllLines(MasterKeysFilePath)
                                                  : [])
                {

                    lineNumber++;

                    if (String.IsNullOrWhiteSpace(masterKeyText))
                        continue;

                    if (MasterKey.TryParse(masterKeyText, out var masterKey, out var errorResponse))
                    {

                        if (masterKey.Id > highestMasterKeyId)
                            highestMasterKeyId = masterKey.Id;

                        if (masterKey.NotAfter <= forgetUpTo)
                            continue;

                        masterKeys[masterKey.Id] = masterKey;

                    }

                    // The line itself is not logged: it may well hold a key.
                    else
                        DebugX.Log($"Invalid master key in line {lineNumber} of '{MasterKeysFilePath}': {errorResponse}");

                }

            }
            catch (FileNotFoundException)
            { }
            catch (DirectoryNotFoundException)
            { }

        }


        #endregion


        #region (private) CreateSocket(SocketType, ProtocolType)

        private Socket CreateSocket(SocketType     SocketType,
                                    ProtocolType   ProtocolType)
        {

            var socket = new Socket(
                             listenIPAddress.AddressFamily,
                             SocketType,
                             ProtocolType
                         );

            if (listenIPAddress.AddressFamily == AddressFamily.InterNetworkV6 &&
                EnableDualStack)
            {
                socket.DualMode = true;
            }

            // Nobody else on the same port. Windows alone has to be told: there somebody else may
            // otherwise bind 127.0.0.1 beside this server's wildcard address, on the same port, and
            // gets what clients of 127.0.0.1 send - and neither of the two hears of the other.
            if (OperatingSystem.IsWindows())
                socket.ExclusiveAddressUse = true;

            return socket;

        }

        #endregion

        #region (private) AnyRemoteEndPoint(Socket)

        /// <summary>
        /// The wildcard endpoint used as the template for receiving a datagram.
        ///
        /// It has to match the listening socket's address family: the socket layer rejects a
        /// mismatch outright, so an IPv4 wildcard against an IPv6 listener breaks every receive.
        /// The socket's own family, and not that of the address to listen on: a socket somebody
        /// else bound may be of the other one.
        /// </summary>
        private static IPEndPoint AnyRemoteEndPoint(Socket Socket)

            => new (Socket.AddressFamily == AddressFamily.InterNetworkV6
                        ? System.Net.IPAddress.IPv6Any
                        : System.Net.IPAddress.Any,
                    0);

        #endregion

        #region (private) NTS-KE request validation and negotiation

        /// <summary>
        /// The next-protocol IDs this server implements (RFC 8915 § 4.1.2): NTPv4 always, NTPv5
        /// under the draft's protocol ID where it is switched on.
        /// </summary>
        private UInt16[] SupportedNextProtocols
            => NTPv5 != NTPv5Support.Disabled
                   ? [ NextProtocolNTPv4, NTPv5Draft.NTSNextProtocolId ]
                   : [ NextProtocolNTPv4 ];

        /// <summary>
        /// The AEAD algorithms this server implements (RFC 8915 § 4.1.5).
        /// </summary>
        private readonly AEADAlgorithms[] supportedAEADAlgorithms;

        /// <summary>
        /// Protocol ID 0, NTPv4 — the only next protocol that makes cookies meaningful.
        /// </summary>
        private const UInt16 NextProtocolNTPv4 = 0;


        /// <summary>
        /// What examining an NTS-KE request concluded: either an error code the request must be
        /// refused with, or the protocol and algorithm that were actually agreed.
        /// </summary>
        /// <param name="ErrorCode">Set when the request must be refused; null when it is acceptable.</param>
        /// <param name="NextProtocol">The agreed next protocol, or null when none could be agreed.</param>
        /// <param name="AEADAlgorithm">The agreed AEAD algorithm, or null when none could be agreed.</param>
        /// <param name="CompliantAES128GCMSIVExporterContext">
        /// Whether AES-128-GCM-SIV was agreed <em>and</em> the client asked for RFC 8915 § 5.1's
        /// exporter context by sending IANA record type 1024. Both halves matter: the record is
        /// meaningless under any other algorithm, and a client that did not send it is waiting
        /// for chrony's derivation.
        /// </param>
        private sealed record NTSKENegotiation(NTSKEErrorCodes?  ErrorCode,
                                               UInt16?           NextProtocol,
                                               AEADAlgorithms?   AEADAlgorithm,
                                               String?           Reason,
                                               Boolean           CompliantAES128GCMSIVExporterContext   = false)
        {

            public static NTSKENegotiation Refuse(NTSKEErrorCodes ErrorCode, String Reason)
                => new (ErrorCode, null, null, Reason);

            public static NTSKENegotiation Accept(UInt16?          NextProtocol,
                                                  AEADAlgorithms?  AEADAlgorithm,
                                                  Boolean          CompliantAES128GCMSIVExporterContext   = false)
                => new (null, NextProtocol, AEADAlgorithm, null, CompliantAES128GCMSIVExporterContext);

            /// <summary>
            /// True when NTPv4 or NTPv5 was agreed together with an algorithm, which is what
            /// makes cookies meaningful. NTPv5 takes the records of NTPv4 for its cookies and
            /// its server and port, draft-ietf-ntp-ntpv5-10 § 11.
            /// </summary>
            public Boolean CookiesNegotiated
                => NextProtocol is NextProtocolNTPv4 or NTPv5Draft.NTSNextProtocolId &&
                   AEADAlgorithm.HasValue;

        }


        /// <summary>
        /// Examine a parsed NTS-KE request: reject what RFC 8915 requires be rejected, and
        /// otherwise work out what was actually negotiated.
        ///
        /// Previously nothing inbound was examined at all — the response was a fixed set of
        /// records, so a malformed request was answered with a successful handshake and a
        /// client's offers were ignored in favour of this server's defaults.
        /// </summary>
        /// <param name="NTSKERequest">The records of the request.</param>
        /// <param name="OverSSH">
        /// Whether the request came over the SSH subsystem. Only there is the SSH Key Binding
        /// record known; over TLS its critical bit makes it an unrecognized critical record, as it
        /// would be for any server that follows RFC 8915.
        /// </param>
        private NTSKENegotiation NegotiateNTSKE(IEnumerable<NTSKE_Record>  NTSKERequest,
                                                Boolean                    OverSSH   = false)
        {

            var records = NTSKERequest.ToArray();

            // RFC 8915 § 4: "Implementations which receive a record with an unrecognized Record
            // Type MUST ignore the record if the Critical Bit is 0 and MUST treat it as an
            // error if the Critical Bit is 1", and § 4.1.3 code 0 covers exactly that case.
            var unknownCritical = records.FirstOrDefault(record => record.IsCritical &&
                                                                   !IsKnownRecordType(record.Type) &&
                                                                   !(OverSSH && record.Type == NTSKE_RecordTypes.SSHKeyBinding));

            if (unknownCritical is not null)
                return NTSKENegotiation.Refuse(
                           NTSKEErrorCodes.UnrecognizedCriticalRecord,
                           $"unrecognized critical record type {(UInt16) unknownCritical.Type}"
                       );

            #region What a request must not say about itself (§ 4.1.1 to 4.1.6)

            // § 4.1.1 and 4.1.2: for End of Message and NTS Next Protocol Negotiation "The
            // Critical Bit MUST be set". The client is held to it as this library's own
            // client holds a server to it: a request that marks as skippable the two records
            // nobody may skip is not one whose offers are to be taken at their word.
            var notCritical = records.FirstOrDefault(record => !record.IsCritical &&
                                                               record.Type is NTSKE_RecordTypes.EndOfMessage
                                                                           or NTSKE_RecordTypes.NTSNextProtocolNegotiation);

            if (notCritical is not null)
                return NTSKENegotiation.Refuse(
                           NTSKEErrorCodes.BadRequest,
                           $"the request carries a {notCritical.Type} record without its critical bit"
                       );

            // § 4.1.1: "The Record Body MUST be empty."
            var endOfMessage = records.FirstOrDefault(record => record.Type == NTSKE_RecordTypes.EndOfMessage &&
                                                                record.Body.Length != 0);

            if (endOfMessage is not null)
                return NTSKENegotiation.Refuse(
                           NTSKEErrorCodes.BadRequest,
                           $"the End of Message record of the request has a body of {endOfMessage.Body.Length} octets"
                       );

            // § 4.1.3: "Clients MUST NOT include Error records in their request", § 4.1.4
            // says the same of Warning records, § 4.1.6 of cookies, and NTSPublicKey is
            // likewise server-to-client only.
            //
            // Record 0x4001 is not among them: draft-ietf-ntp-ntpv5-10 § 11 has every client of
            // the draft name its draft in it, and NTSPublicKey moved to 0x4E01 to make room.
            var serversOnly = records.FirstOrDefault(record => record.Type is NTSKE_RecordTypes.Error
                                                                           or NTSKE_RecordTypes.Warning
                                                                           or NTSKE_RecordTypes.NewCookieForNTPv4
                                                                           or NTSKE_RecordTypes.NTSPublicKey);

            if (serversOnly is not null)
                return NTSKENegotiation.Refuse(
                           NTSKEErrorCodes.BadRequest,
                           $"the request carries a {serversOnly.Type} record, which only a server sends"
                       );

            #endregion

            #region Next Protocol Negotiation (§ 4.1.2)

            var nextProtocolRecords = records.Where(record => record.Type == NTSKE_RecordTypes.NTSNextProtocolNegotiation).ToArray();

            if (nextProtocolRecords.Length == 0)
                return NTSKENegotiation.Refuse(
                           NTSKEErrorCodes.BadRequest,
                           "the request carries no NTS Next Protocol Negotiation record"
                       );

            if (nextProtocolRecords.Length > 1)
                return NTSKENegotiation.Refuse(
                           NTSKEErrorCodes.BadRequest,
                           $"the request carries {nextProtocolRecords.Length} NTS Next Protocol Negotiation records"
                       );

            var nextProtocolRecord = nextProtocolRecords[0];

            if (nextProtocolRecord.Body.Length % 2 != 0)
                return NTSKENegotiation.Refuse(
                           NTSKEErrorCodes.BadRequest,
                           $"the NTS Next Protocol Negotiation body is {nextProtocolRecord.Body.Length} octets, " +
                            "which is not a whole number of 16-bit protocol IDs"
                       );

            var offeredProtocols = ParseUInt16Body(nextProtocolRecord.Body);

            // § 4.1.2: "The request MUST list at least one protocol".
            if (offeredProtocols.Length == 0)
                return NTSKENegotiation.Refuse(
                           NTSKEErrorCodes.BadRequest,
                           "the NTS Next Protocol Negotiation record offers no protocol"
                       );

            #endregion

            #region AEAD Algorithm Negotiation (§ 4.1.5)

            var aeadRecords = records.Where(record => record.Type == NTSKE_RecordTypes.AEADAlgorithmNegotiation).ToArray();

            // "If the NTS Next Protocol Negotiation record offers Protocol ID 0 (for NTPv4),
            // then this record MUST be included exactly once." And for NTPv5, which needs an
            // algorithm for the same NTS extension fields.
            if (aeadRecords.Length == 0 && offeredProtocols.Contains(NextProtocolNTPv4))
                return NTSKENegotiation.Refuse(
                           NTSKEErrorCodes.BadRequest,
                           "the request offers NTPv4 but carries no AEAD Algorithm Negotiation record"
                       );

            if (aeadRecords.Length == 0 && offeredProtocols.Contains(NTPv5Draft.NTSNextProtocolId) && NTPv5 != NTPv5Support.Disabled)
                return NTSKENegotiation.Refuse(
                           NTSKEErrorCodes.BadRequest,
                           "the request offers NTPv5 but carries no AEAD Algorithm Negotiation record"
                       );

            if (aeadRecords.Length > 1)
                return NTSKENegotiation.Refuse(
                           NTSKEErrorCodes.BadRequest,
                           $"the request carries {aeadRecords.Length} AEAD Algorithm Negotiation records"
                       );

            if (aeadRecords.Length == 1 && aeadRecords[0].Body.Length % 2 != 0)
                return NTSKENegotiation.Refuse(
                           NTSKEErrorCodes.BadRequest,
                           $"the AEAD Algorithm Negotiation body is {aeadRecords[0].Body.Length} octets, " +
                            "which is not a whole number of 16-bit algorithm IDs"
                       );

            var offeredAEADAlgorithms = aeadRecords.Length == 1
                                            ? ParseUInt16Body(aeadRecords[0].Body)
                                            : [];

            #endregion

            // draft-ietf-ntp-ntpv5-10 § 11: a server of a draft "MUST NOT accept NTPv5 unless" it
            // supports the draft the client names in record 0x4001 - so NTPv5 is not among what
            // this server supports for a client naming no draft, or another one.
            var supportedNextProtocols = SupportedNextProtocols;

            if (supportedNextProtocols.Contains(NTPv5Draft.NTSNextProtocolId) &&
                !records.Any(record => (UInt16) record.Type == NTPv5Draft.NTSKEDraftRecordType &&
                                       NTPv5Draft.IsThisDraft(record.Body)))
            {
                supportedNextProtocols = [ NextProtocolNTPv4 ];
            }

            // The response must be a subset of the request (§ 4.1.2), and the algorithm one the
            // client offered (§ 4.1.5). Both may end up empty, which is how the server says it
            // supports none of what was offered. The client's order is its preference.
            UInt16? negotiatedProtocol = offeredProtocols.
                                             Where(supportedNextProtocols.Contains).
                                             Select(protocol => (UInt16?) protocol).
                                             FirstOrDefault();

            AEADAlgorithms? negotiatedAEAD = offeredAEADAlgorithms.
                                                 Select(id => (AEADAlgorithms) id).
                                                 Where(supportedAEADAlgorithms.Contains).
                                                 Select(algorithm => (AEADAlgorithms?) algorithm).
                                                 FirstOrDefault();

            // § 5.1's exporter context for AES-128-GCM-SIV, but only if the client said it can
            // do it — chrony's clients cannot, and answering one of those with the compliant
            // derivation produces a session neither side can use. Under any other algorithm the
            // record has nothing to say, so it is not echoed and does not change the keys.
            //
            // Over SSH it has nothing to say either: the deviation it works around lives in the
            // TLS-based implementations, and NTS-KE over SSH always uses § 5.1's context.
            var compliantAES128GCMSIVExporterContext = !OverSSH &&
                                                       negotiatedAEAD == AEADAlgorithms.AES_128_GCM_SIV &&
                                                       records.Any(record => record.Type == NTSKE_RecordTypes.CompliantAES128GCMSIVExporterContext &&
                                                                             record.Body.Length == 0);

            return NTSKENegotiation.Accept(
                       negotiatedProtocol,
                       negotiatedAEAD,
                       compliantAES128GCMSIVExporterContext
                   );

        }


        /// <summary>
        /// Whether this server understands the given record type.
        /// </summary>
        private static Boolean IsKnownRecordType(NTSKE_RecordTypes RecordType)

            => RecordType is NTSKE_RecordTypes.EndOfMessage
                          or NTSKE_RecordTypes.NTSNextProtocolNegotiation
                          or NTSKE_RecordTypes.Error
                          or NTSKE_RecordTypes.Warning
                          or NTSKE_RecordTypes.AEADAlgorithmNegotiation
                          or NTSKE_RecordTypes.NewCookieForNTPv4
                          or NTSKE_RecordTypes.NTPv4ServerNegotiation
                          or NTSKE_RecordTypes.NTPv4PortNegotiation
                          or NTSKE_RecordTypes.NTSRequestPublicKey
                          or NTSKE_RecordTypes.NTSPublicKey
                          or NTSKE_RecordTypes.CompliantAES128GCMSIVExporterContext;


        private static UInt16[] ParseUInt16Body(Byte[] Body)
        {

            var values = new UInt16[Body.Length / 2];

            for (var i = 0; i < values.Length; i++)
                values[i] = (UInt16) ((Body[i * 2] << 8) | Body[i * 2 + 1]);

            return values;

        }

        #endregion

        #region (private) BuildNTSKEErrorRecords(ErrorCode)

        /// <summary>
        /// An NTS-KE error response: the Error record and the End of Message that RFC 8915
        /// § 4.1.1 requires as the final record of every message.
        /// </summary>
        private static IEnumerable<NTSKE_Record> BuildNTSKEErrorRecords(NTSKEErrorCodes ErrorCode)

            => [
                   NTSKE_Record.Error(ErrorCode),
                   NTSKE_Record.EndOfMessage
               ];

        #endregion

        #region (private) BuildNTSKEResponseRecords(Negotiation, NTSKERequest, C2SKey, S2CKey)

        /// <param name="Negotiation">What the request agreed.</param>
        /// <param name="NTSKERequest">The records of the request.</param>
        /// <param name="C2SKey">The client-to-server key the cookies carry.</param>
        /// <param name="S2CKey">The server-to-client key the cookies carry.</param>
        /// <param name="KeyBinding">The SSH Key Binding record of a response over SSH, which says where the two keys came from.</param>
        private IEnumerable<NTSKE_Record> BuildNTSKEResponseRecords(NTSKENegotiation           Negotiation,
                                                                    IEnumerable<NTSKE_Record>  NTSKERequest,
                                                                    Byte[]                    C2SKey,
                                                                    Byte[]                    S2CKey,
                                                                    NTSKE_Record?             KeyBinding   = null)
        {

            // Both lists carry what was actually agreed, and are empty when nothing was —
            // never this server's defaults.
            var ntsKERecords = new List<NTSKE_Record> {
                                   Negotiation.NextProtocol.HasValue
                                       ? NTSKE_Record.NextProtocolNegotiation(Negotiation.NextProtocol.Value)
                                       : NTSKE_Record.NextProtocolNegotiation(),
                                   Negotiation.AEADAlgorithm.HasValue
                                       ? NTSKE_Record.AEADAlgorithmNegotiation([ Negotiation.AEADAlgorithm.Value ])
                                       : NTSKE_Record.AEADAlgorithmNegotiation([])
                               };

            // Echoed only when the client asked and AES-128-GCM-SIV was agreed, because it is
            // what tells the client which of the two derivations the cookies below were built
            // with. Silence means chrony's, which is what silence has always meant.
            if (Negotiation.CompliantAES128GCMSIVExporterContext)
                ntsKERecords.Add(NTSKE_Record.CompliantAES128GCMSIVExporterContext());

            if (KeyBinding is not null)
                ntsKERecords.Add(KeyBinding);

            // Everything below concerns an NTPv4 or NTPv5 association. Without one there is
            // nothing to point the client at and nothing a cookie could authenticate.
            //
            // The Draft Identification of an NTPv5 client is not echoed: § 11 has the client name
            // its draft, not the server, which says that it supports it by agreeing to NTPv5.
            if (!Negotiation.CookiesNegotiated)
            {
                ntsKERecords.Add(NTSKE_Record.EndOfMessage);
                return ntsKERecords;
            }

            if (advertiseExternalURLs)
            {
                // RFC 8915 § 4.1.7 / § 4.1.8: a response MUST NOT contain more than one
                // NTPv4 Server Negotiation and more than one NTPv4 Port Negotiation record.
                foreach (var externalURL in ExternalURLs.Where(url => url.Scheme == URIScheme.udp).Take(1))
                {

                    // The record carries a bare ASCII host, so any brackets around an IPv6
                    // literal have to come off — URLHost keeps them for round-tripping.
                    var hostname = externalURL.Host.ToString().Trim('[', ']');

                    if (hostname.IsNotNullOrEmpty())
                        ntsKERecords.Add(
                            NTSKE_Record.NTPv4ServerNegotiation(
                                Encoding.ASCII.GetBytes(hostname)
                            )
                        );

                    if (externalURL.Port.HasValue)
                        ntsKERecords.Add(
                            NTSKE_Record.NTPv4PortNegotiation(
                                ToNetworkByteOrder(externalURL.Port.Value)
                            )
                        );

                }
            }

            // RFC 8915 § 4.1.8: "If no record of this type is sent, the client SHALL assume a
            // default of 123." Handed a socket on another port and told no URL, the port it
            // answers on is named, and no host: the client asks the address of the key exchange.
            else if (advertiseInheritedNTPPort)
                ntsKERecords.Add(
                    NTSKE_Record.NTPv4PortNegotiation(
                        ToNetworkByteOrder(UDPPort)
                    )
                );

            ntsKERecords.AddRange(
                GetCurrentMasterKey().
                    GenerateNTSKECookies(
                        NumberOfCookies:   MaxCookiesPerResponse,
                        C2SKey:            C2SKey,
                        S2CKey:            S2CKey,
                        AEADAlgorithm:     Negotiation.AEADAlgorithm!.Value,
                        IsCritical:        false,
                        TimeProvider:      TimeProvider,

                        // So that a cookie of one protocol is never taken for one of the other:
                        // their keys come from different exporter contexts.
                        NextProtocol:      Negotiation.NextProtocol!.Value
                    )
            );

            // A key that is past its last day is not handed out any more. One whose first
            // day is still to come is, once that day is near: that is how a client learns
            // of it in time. So a client is told of every key a response it gets under
            // these cookies may be signed with.
            if (NTSKERequest.Any(ntsKERecord => ntsKERecord.Type == NTSKE_RecordTypes.NTSRequestPublicKey))
            {
                foreach (var publicKey in PublishedPublicKeysAt(TimeProvider.GetUtcNow()))
                    ntsKERecords.Add(
                        NTSKE_Record.NTSPublicKey(publicKey)
                    );
            }

            ntsKERecords.Add(NTSKE_Record.EndOfMessage);

            return ntsKERecords;

        }

        #endregion

        #region ServeSSHSubsystemAsync(Context, CancellationToken)

        /// <summary>
        /// Serve one NTS-KE exchange over SSH: read the request from the channel of the subsystem
        /// <see cref="NTSKE_SSH.SubsystemName"/>, answer it, and end the channel.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Public, and shaped as the subsystem handler of Hermod's SSH server, so that it serves
        /// the SSH listener of this server as well as the shared SSH listener of a charging
        /// infrastructure node, which offers NTS-KE next to OCPP (section 8.3 of the white paper).
        /// Whoever serves it decides who may open the subsystem; this only answers.
        /// </para>
        /// <para>
        /// One exchange per channel, as RFC 8915 has one per TLS connection. A client may open the
        /// subsystem again on the same connection, and every exchange gets keys of its own: with
        /// option B from a secret of its own, with option A from the exporter of the connection
        /// and a nonce of its own, both of which the server sends in the SSH Key Binding record.
        /// </para>
        /// </remarks>
        /// <param name="Context">The session and the channel of the subsystem.</param>
        /// <param name="CancellationToken">Fires when the channel is closed or the SSH server stops.</param>
        public async ValueTask ServeSSHSubsystemAsync(SshSubsystemContext  Context,
                                                      CancellationToken    CancellationToken)
        {

            System.Threading.Interlocked.Increment(ref ntskeConnectionsAccepted);

            if (!await sshNtskeConnectionSemaphore.WaitAsync(0, CancellationToken).ConfigureAwait(false))
            {
                System.Threading.Interlocked.Increment(ref ntskeConnectionsRejected);
                DebugX.Log($"Closing NTS-KE over SSH from {Context.Session.Peer}: too many concurrent key exchanges.");
                await SendExitStatusAsync(Context.Channel, 1, CancellationToken).ConfigureAwait(false);
                ReportSSHKeyExchange(Context.Session, new SSHExchangeOutcome { Problem = "too many concurrent key exchanges" }, []);
                return;     // and the SSH server closes the channel
            }

            var outcome = new SSHExchangeOutcome();

            try
            {

                // The request is given NTSKERequestTimeout, and the answer a little more, so that a
                // request that never arrived complete can still be told why it was refused.
                using var requestCTS = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
                requestCTS.CancelAfter(NTSKERequestTimeout + TimeSpan.FromSeconds(5));

                var (requestBytes, errorMessage) = await NTSKEMessageReader.ReadAsync(
                                                             Context.Channel.Input,
                                                             NTSKERequestTimeout,
                                                             MaxNTSKERequestSize,
                                                             requestCTS.Token
                                                         ).ConfigureAwait(false);

                var ntsKERecords = AnswerNTSKERequestOverSSH(
                                       requestBytes,
                                       errorMessage,
                                       Context.Session,
                                       outcome
                                   ).ToArray();

                await Context.Channel.SendDataAsync(ntsKERecords.ToByteArray(), requestCTS.Token).ConfigureAwait(false);

                // Data, exit-status, EOF, and then the SSH server closes the channel: the order of
                // OpenSSH's sshd. Without an exit-status `ssh -s` reports the exchange as failed
                // (exit code 255), although every record arrived. 0 means cookies, 1 an Error record.
                //
                // With the data the exchange is done. A client has what it asked for once it has
                // read the End of Message record, and Norn's own client closes its channel then,
                // which may be before the exit-status and the EOF are out: its CLOSE cancels the
                // token they are sent with. So neither may fail the exchange. The EOF did, and a
                // key exchange that had been served was counted and reported as a failed one,
                // "A task was canceled."
                await SendExitStatusAsync(Context.Channel,
                                          ntsKERecords.Any(record => record.Type == NTSKE_RecordTypes.Error) ? 1U : 0U,
                                          requestCTS.Token).ConfigureAwait(false);

                await SendEofAsync(Context.Channel, requestCTS.Token).ConfigureAwait(false);

                System.Threading.Interlocked.Increment(ref ntskeResponsesSent);

                ReportSSHKeyExchange(Context.Session, outcome, ntsKERecords);

            }
            catch (Exception e)
            {
                System.Threading.Interlocked.Increment(ref ntskeHandshakeFailures);
                DebugX.Log($"NTS-KE over SSH from {Context.Session.Peer} failed: {e.Message}");
                await SendExitStatusAsync(Context.Channel, 1, CancellationToken.None).ConfigureAwait(false);
                ReportSSHKeyExchange(Context.Session, new SSHExchangeOutcome { Problem = e.Message }, []);
            }
            finally
            {
                try { sshNtskeConnectionSemaphore.Release(); } catch (ObjectDisposedException) { }
            }

        }

        #endregion

        #region ServeNTPOverSSHAsync(Context, CancellationToken)

        /// <summary>
        /// Serve NTP over SSH on the channel of the subsystem <see cref="NTP.NTPOverSSH.SubsystemName"/>:
        /// read one request after the other, each behind its two-octet length, and answer each
        /// as this server answers a datagram (section 10 of the white paper "NTS Key Establishment
        /// over SSH"), until the client ends the channel, it is idle for too long, or a length
        /// breaks the stream.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Public, and shaped as the subsystem handler of Hermod's SSH server, as
        /// <see cref="ServeSSHSubsystemAsync"/> is: it serves the SSH listener of this server, and
        /// the shared listener of a charging infrastructure node that offers NTP next to OCPP.
        /// Whoever serves it decides who may open it.
        /// </para>
        /// <para>
        /// The requests of one channel are answered one after another, in the order they arrived
        /// (section 10.4). T2 is read once the last octet of a request has been read, before it is
        /// looked at, as for a datagram.
        /// </para>
        /// <para>
        /// The channel is counted against <see cref="MaxNTPOverSSHChannelsPerConnection"/> once
        /// this runs, and the SSH server runs the handler of every channel on a task of its own:
        /// of two channels opened one right after the other, the later can be counted first, and
        /// the earlier be the one ended. A subsystem factory that counts as the subsystem is asked
        /// for, as this server's own SSH listener does, uses <see cref="NTPOverSSHHandlerFor"/>.
        /// </para>
        /// </remarks>
        /// <param name="Context">The session and the channel of the subsystem.</param>
        /// <param name="CancellationToken">Fires when the channel is closed or the SSH server stops.</param>
        public ValueTask ServeNTPOverSSHAsync(SshSubsystemContext  Context,
                                              CancellationToken    CancellationToken)

            => ServeNTPOverSSHAsync(Context,
                                    CancellationToken,
                                    TakeNTPOverSSHChannel(Context.Session));

        #endregion

        #region NTPOverSSHHandlerFor(Session, SessionEnds)

        /// <summary>
        /// The handler of one channel of the subsystem <see cref="NTP.NTPOverSSH.SubsystemName"/>,
        /// counted against <see cref="MaxNTPOverSSHChannelsPerConnection"/> now, while the subsystem
        /// is asked for and before the SSH server confirms it - for a subsystem factory of Hermod's
        /// SSH server, which asks it before it answers the request.
        /// </summary>
        /// <remarks>
        /// A client opens its channels one after the other, each once the last was confirmed, so
        /// counted here they are counted in the order they were opened: the one beyond the limit
        /// is the last, as OpenSSH's MaxSessions refuses the last. Counted in the handler, which
        /// the SSH server runs on a task of its own for every channel, the earlier of two channels
        /// opened one right after the other could be the one ended.
        /// A handler the SSH server never runs, because the confirmation could not be sent, gives
        /// its place back when the connection ends.
        /// </remarks>
        /// <param name="Session">The session that asks for the subsystem.</param>
        /// <param name="SessionEnds">Fires when the connection ends: the factory's token.</param>
        public SshSubsystemHandler NTPOverSSHHandlerFor(SshSessionInfo     Session,
                                                        CancellationToken  SessionEnds)
        {

            var channel = TakeNTPOverSSHChannel(Session);

            channel.UntilTheConnectionEnds = SessionEnds.Register(channel.Release);

            return (Context, CancellationToken) => {
                       channel.UntilTheConnectionEnds.Dispose();
                       return ServeNTPOverSSHAsync(Context, CancellationToken, channel);
                   };

        }

        #endregion

        #region (private) TakeNTPOverSSHChannel(Session) / ReleaseNTPOverSSHChannel(Connection)

        /// <summary>
        /// One SSH connection, as the NTP channels on it are counted: by its two ends and its id.
        /// </summary>
        /// <remarks>
        /// Not by its id alone. Hermod numbers the connections of each SSH server from one, and the
        /// handlers of this server may serve more than one - its own listener, and the shared one
        /// of a charging infrastructure node - whose connections of the same number would share
        /// one count, and a client lose channels it is entitled to. Two connections open at once
        /// differ in at least one of their ends.
        /// </remarks>
        private readonly record struct SSHConnection(IPSocket?  Local,
                                                     IPSocket?  Peer,
                                                     String     Id)
        {
            public static SSHConnection Of(SshSessionInfo Session)
                => new (Session.Local, Session.Peer, Session.ConnectionId);
        }

        /// <summary>
        /// The place of one NTP channel among those of its connection, given back once.
        /// </summary>
        private sealed class NTPOverSSHChannel(NTSServer      Server,
                                               SSHConnection  Connection,
                                               Int32          Number)
        {

            private Int32 released;

            /// <summary>
            /// The channels of the connection, this one included, when it was counted.
            /// </summary>
            public Int32                         Number                  { get; } = Number;

            /// <summary>
            /// Gives the place back when the connection ends before the handler runs.
            /// </summary>
            public CancellationTokenRegistration UntilTheConnectionEnds  { get; set; }

            public void Release()
            {
                if (System.Threading.Interlocked.Exchange(ref released, 1) == 0)
                    Server.ReleaseNTPOverSSHChannel(Connection);
            }

        }

        private NTPOverSSHChannel TakeNTPOverSSHChannel(SshSessionInfo Session)
        {

            var connection = SSHConnection.Of(Session);

            return new (this,
                        connection,
                        ntpOverSSHChannelsPerConnection.AddOrUpdate(connection, 1, (_, count) => count + 1));

        }

        private void ReleaseNTPOverSSHChannel(SSHConnection Connection)
        {

            // Removed only once it counts nothing, so a busy connection keeps its count.
            while (ntpOverSSHChannelsPerConnection.TryGetValue(Connection, out var count))
            {
                if (count <= 1
                        ? ntpOverSSHChannelsPerConnection.TryRemove(new KeyValuePair<SSHConnection, Int32>(Connection, count))
                        : ntpOverSSHChannelsPerConnection.TryUpdate(Connection, count - 1, count))
                    break;
            }

        }

        #endregion

        #region (private) ServeNTPOverSSHAsync(Context, CancellationToken, Channel)

        private async ValueTask ServeNTPOverSSHAsync(SshSubsystemContext  Context,
                                                     CancellationToken    CancellationToken,
                                                     NTPOverSSHChannel    Channel)
        {

            var channels        = Channel.Number;

            try
            {

                if (channels > MaxNTPOverSSHChannelsPerConnection)
                {
                    System.Threading.Interlocked.Increment(ref ntpOverSSHChannelsRejected);
                    DebugX.Log($"Closing NTP over SSH from {Context.Session.Peer}: {channels - 1} NTP channels are open on its connection already.");
                    await SendExitStatusAsync(Context.Channel, 1, CancellationToken).ConfigureAwait(false);
                    await SendEofAsync(Context.Channel, CancellationToken).ConfigureAwait(false);
                    return;
                }

                System.Threading.Interlocked.Increment(ref ntpOverSSHChannelsOpened);

                // The address of the SSH connection, as section 10.4 has it: the rate limiter and the
                // interleaved mode know a client by it, as they know one on UDP by its datagrams'.
                var peer            = Context.Session.Peer;
                var remoteEndPoint  = peer is IPSocket peerSocket
                                          ? new IPEndPoint(peerSocket.IPAddress.ToDotNet(), peerSocket.Port.ToUInt16())
                                          : new IPEndPoint(System.Net.IPAddress.IPv6None, 0);

                var maxLength       = (Int32) Math.Min(UInt16.MaxValue, Math.Max(BufferSize, NTP.NTPOverSSH.MinAcceptedMessageLength));
                var exitStatus      = 0U;

                // One writer at a time, and the length and the message in one write: Frame makes
                // them one buffer, and the requests are answered one after another.
                Task Send(Byte[] Datagram, CancellationToken SendToken)
                    => Context.Channel.SendDataAsync(NTP.NTPOverSSH.Frame(Datagram), SendToken).AsTask();

                while (true)
                {

                    NTPOverSSHReadStatus status;
                    Byte[]?              message;

                    using (var idleCTS = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken))
                    {

                        idleCTS.CancelAfter(NTPOverSSHIdleTimeout);

                        try
                        {
                            (status, message) = await NTP.NTPOverSSH.ReadMessageAsync(Context.Channel.Input,
                                                                                      maxLength,
                                                                                      idleCTS.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (!CancellationToken.IsCancellationRequested)
                        {
                            // Section 10.5: idle for too long, which is no error of the client's.
                            DebugX.Log($"Closing NTP over SSH from {Context.Session.Peer}: idle for {NTPOverSSHIdleTimeout.TotalSeconds} s.");
                            break;
                        }

                    }

                    // T2, as on UDP: read here and nowhere later.
                    var receivedAtTime  = TimeProvider.GetUtcNow().UtcDateTime;
                    var receivedAt      = NTPPacket.GetCurrentNTPTimestamp(receivedAtTime);
                    var receivedAtTicks = TimeProvider.GetTimestamp();

                    if (status == NTPOverSSHReadStatus.EndOfStream)
                        break;

                    if (status != NTPOverSSHReadStatus.Message || message is null)
                    {
                        // Section 10.5: a length that breaks the stream ends the channel, since
                        // nothing after it can be told apart any more.
                        System.Threading.Interlocked.Increment(ref ntpOverSSHProtocolErrors);
                        DebugX.Log($"Closing NTP over SSH from {Context.Session.Peer}: {status}.");
                        exitStatus = 1;
                        break;
                    }

                    System.Threading.Interlocked.Increment(ref ntpRequestsReceived);
                    System.Threading.Interlocked.Increment(ref ntpOverSSHRequestsReceived);

                    // As on UDP: a client request alone is answered (RFC 5905 § 9.2), of NTPv4
                    // and of NTPv5 alike; anything else is passed over, and the channel stays.
                    if ((message[0] & 0x07) != 3)
                    {
                        System.Threading.Interlocked.Increment(ref ntpRequestsInvalid);
                        continue;
                    }

                    if (RateLimiter is not null)
                    {

                        var decision = RateLimiter.Check(remoteEndPoint.Address);

                        if (decision != RateLimitDecision.Answer)
                        {

                            System.Threading.Interlocked.Increment(ref ntpRequestsRateLimited);

                            if (decision == RateLimitDecision.KissOfDeath &&
                                TryBuildRateKiss(message, message.Length, out var kissOfDeath))
                            {
                                await Send(kissOfDeath, CancellationToken).ConfigureAwait(false);
                                System.Threading.Interlocked.Increment(ref ntpKissesOfDeathSent);
                            }

                            continue;

                        }

                    }

                    try
                    {

                        await AnswerNTPRequestAsync(message,
                                                    receivedAt,
                                                    receivedAtTime,
                                                    receivedAtTicks,
                                                    remoteEndPoint,
                                                    Send,
                                                    OverSSH: true,
                                                    CancellationToken).ConfigureAwait(false);

                    }
                    catch (Exception e) when (e is not OperationCanceledException)
                    {
                        // One request that could not be answered, as on UDP; the next one may be.
                        System.Threading.Interlocked.Increment(ref ntpRequestFailures);
                        DebugX.Log($"Exception while answering an NTP request over SSH from {Context.Session.Peer}: {e}");
                    }

                }

                // Section 10.5: exit-status, EOF, and then the SSH server closes the channel.
                await SendExitStatusAsync(Context.Channel, exitStatus, CancellationToken).ConfigureAwait(false);
                await SendEofAsync(Context.Channel, CancellationToken).ConfigureAwait(false);

            }
            catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
            {
                // The client closed the channel, or the server stops: nobody to answer.
            }
            finally
            {
                Channel.Release();
            }

        }

        #endregion

        #region (private static) SendExitStatusAsync(Channel, ExitStatus, CancellationToken)

        /// <summary>
        /// Tell the client how the subsystem ended (RFC 4254, section 6.10), as an SSH server does
        /// when the program behind a subsystem exits. A channel that is already gone has nobody
        /// left to tell, so a failure here is not one of the exchange.
        /// </summary>
        private static async ValueTask SendExitStatusAsync(SshMuxChannel      Channel,
                                                           UInt32             ExitStatus,
                                                           CancellationToken  CancellationToken)
        {

            var payload = new Byte[4];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(payload, ExitStatus);

            try
            {
                await Channel.SendRequestAsync("exit-status", false, payload, CancellationToken).ConfigureAwait(false);
            }
            catch
            { }

        }

        #endregion

        #region (private static) SendEofAsync(Channel, CancellationToken)

        /// <summary>
        /// Tell the client that nothing more will come (RFC 4254, section 5.3), once the answer is
        /// out. Like the exit-status: a channel the client has closed already, having read the
        /// answer, has nobody left to tell, so a failure here is not one of the exchange.
        /// </summary>
        private static async ValueTask SendEofAsync(SshMuxChannel      Channel,
                                                    CancellationToken  CancellationToken)
        {
            try
            {
                await Channel.SendEofAsync(CancellationToken).ConfigureAwait(false);
            }
            catch
            { }
        }

        #endregion

        #region (private) SSHExchangeOutcome / ReportSSHKeyExchange(Session, Outcome, Response)

        /// <summary>
        /// What the answer to one key exchange over SSH made of it, for those who are told.
        /// </summary>
        private sealed class SSHExchangeOutcome
        {
            public SSHKeyBindingMethods?  Method;
            public AEADAlgorithms?        AEADAlgorithm;
            public NTSKEErrorCodes?       ErrorCode;
            public String?                Problem;
        }

        private void ReportSSHKeyExchange(SshSessionInfo             Session,
                                          SSHExchangeOutcome         Outcome,
                                          IEnumerable<NTSKE_Record>  Response)
        {

            if (OnSSHKeyExchange is not Action<NTSKEOverSSHExchange> handlers)
                return;

            var exchange = new NTSKEOverSSHExchange(
                               TimeProvider.GetUtcNow(),
                               Session,
                               Outcome.Method,
                               Outcome.AEADAlgorithm,
                               Response.Count(record => record.Type == NTSKE_RecordTypes.NewCookieForNTPv4),
                               Outcome.ErrorCode,
                               Outcome.Problem
                           );

            foreach (var handler in handlers.GetInvocationList().Cast<Action<NTSKEOverSSHExchange>>())
            {
                try
                {
                    handler(exchange);
                }
                catch (Exception e)
                {
                    DebugX.Log($"A handler of OnSSHKeyExchange failed: {e.Message}");
                }
            }

        }

        #endregion

        #region (private) AnswerNTSKERequestOverSSH(RequestBytes, ReadError, Session, Outcome)

        /// <summary>
        /// The response to an NTS-KE request over SSH: the records of RFC 8915 as over TLS, plus
        /// the SSH Key Binding record that says where the keys come from: the exporter of the
        /// connection, or the secret it carries.
        /// </summary>
        /// <param name="RequestBytes">The request, or null when none arrived complete.</param>
        /// <param name="ReadError">Why no request arrived complete.</param>
        /// <param name="Session">Who sent it.</param>
        /// <param name="Outcome">Filled with what the answer made of the request.</param>
        private IEnumerable<NTSKE_Record> AnswerNTSKERequestOverSSH(Byte[]?             RequestBytes,
                                                                    String?             ReadError,
                                                                    SshSessionInfo      Session,
                                                                    SSHExchangeOutcome  Outcome)
        {

            IEnumerable<NTSKE_Record> Refuse(NTSKEErrorCodes ErrorCode, String? Reason)
            {
                System.Threading.Interlocked.Increment(ref ntskeRequestsInvalid);
                DebugX.Log($"Refusing NTS-KE request over SSH from {Session.Username} ({Session.Peer}) with error {(UInt16) ErrorCode}: {Reason}");
                Outcome.ErrorCode  = ErrorCode;
                Outcome.Problem    = Reason ?? $"error {(UInt16) ErrorCode}";
                return BuildNTSKEErrorRecords(ErrorCode);
            }

            if (RequestBytes is null)
                return Refuse(NTSKEErrorCodes.BadRequest, ReadError);

            if (!NTSKE_Record.TryParse(RequestBytes, out var ntsKERequest, out var errorResponse))
                return Refuse(NTSKEErrorCodes.BadRequest, errorResponse);

            var negotiation = NegotiateNTSKE(ntsKERequest, OverSSH: true);

            if (negotiation.ErrorCode.HasValue)
                return Refuse(negotiation.ErrorCode.Value, negotiation.Reason);

            #region SSH Key Binding (section 5 of the white paper)

            // Exactly one: the record is how the client says which sources of keys it can use,
            // and the server cannot pick from two lists.
            var keyBindings = ntsKERequest.OfType<NTSKERecords.SSHKeyBinding>().ToArray();

            if (keyBindings.Length != 1)
                return Refuse(NTSKEErrorCodes.BadRequest,
                              $"the request carries {keyBindings.Length} SSH Key Binding records instead of one");

            if (!keyBindings[0].TryGetOfferedMethods(out var offeredMethods, out var methodError))
                return Refuse(NTSKEErrorCodes.BadRequest, methodError);

            // The first method of the client's list that this server can use: the exporter of
            // option A where the SSH stack hands it out, the transport of option B always, which is
            // why every client offers it. Either way with data of its own for every exchange, so
            // that every exchange on one connection gets keys of its own.
            NTSKE_Exporter?  exporter      = null;
            NTSKE_Record?    keyBinding    = null;

            foreach (var method in offeredMethods)
            {

                if (method == (UInt16) SSHKeyBindingMethods.Exporter &&
                    Session.Exporter is SshExporter sshExporter)
                {

                    // The keys come from the connection; the nonce, which need not be secret, only
                    // keeps them apart from those of every other exchange on it.
                    var exporterNonce = RandomNumberGenerator.GetBytes(NTSKE_ExportedKeys.ExporterNonceLength);

                    exporter        = NTSKE_ExportedKeys.SSHExporter(sshExporter, exporterNonce);
                    keyBinding      = NTSKE_Record.SSHKeyBindingResponse(SSHKeyBindingMethods.Exporter, exporterNonce);
                    Outcome.Method  = SSHKeyBindingMethods.Exporter;
                    break;

                }

                if (method == (UInt16) SSHKeyBindingMethods.Transport)
                {

                    // A secret of its own for every exchange. It travels inside the SSH channel,
                    // whose far end the client authenticated by its host key, and leaves this
                    // method only there.
                    var ntsKESecret = RandomNumberGenerator.GetBytes(NTSKE_ExportedKeys.TransportedSecretLength);

                    exporter        = NTSKE_ExportedKeys.TransportedSecretExporter(ntsKESecret);
                    keyBinding      = NTSKE_Record.SSHKeyBindingResponse(SSHKeyBindingMethods.Transport, ntsKESecret);
                    Outcome.Method  = SSHKeyBindingMethods.Transport;
                    break;

                }

            }

            if (exporter is null || keyBinding is null)
                return Refuse(NTSKEErrorCodes.BadRequest,
                              $"the SSH Key Binding record offers {String.Join(", ", offeredMethods.Select(method => $"0x{method:x4}"))}, " +
                              $"none of which this server can use");

            #endregion

            Outcome.AEADAlgorithm = negotiation.AEADAlgorithm ?? NTSAEAD.Default;

            // Always § 5.1's context: see NegotiateNTSKE on why record 1024 means nothing here.
            var (c2sKey, s2cKey)  = NTSKE_ExportedKeys.ExportAll(exporter).
                                                       For(Outcome.AEADAlgorithm.Value,
                                                           CompliantExporterContext: true,
                                                           NextProtocol:             negotiation.NextProtocol ?? NextProtocolNTPv4);

            return BuildNTSKEResponseRecords(
                       negotiation,
                       ntsKERequest,
                       c2sKey,
                       s2cKey,
                       keyBinding
                   );

        }

        #endregion

        #region (private static) ToNetworkByteOrder(Port)

        private static Byte[] ToNetworkByteOrder(IPPort Port)
        {

            var port = Port.ToUInt16();

            return [
                (Byte) (port >> 8),
                (Byte) (port & 0xFF)
            ];

        }

        #endregion


        #region (private) ReleaseNTSKEClient(Client)

        /// <summary>
        /// One NTS-KE connection of this client has ended.
        /// </summary>
        private void ReleaseNTSKEClient(System.Net.IPAddress? Client)
        {

            if (Client is null)
                return;

            // The entry is removed when its last connection ends, and only if it still says
            // so: comparing the pair makes the removal lose against a connection that was
            // counted in between, instead of deleting that connection's count.
            while (ntskeConnectionsPerClient.TryGetValue(Client, out var open))
            {

                if (open <= 1
                        ? ntskeConnectionsPerClient.TryRemove(new KeyValuePair<System.Net.IPAddress, Int32>(Client, open))
                        : ntskeConnectionsPerClient.TryUpdate(Client, open - 1, open))
                {
                    return;
                }

            }

        }

        #endregion

        #region (private) GetCurrentMasterKey()

        private MasterKey GetCurrentMasterKey()
        {

            // https://datatracker.ietf.org/doc/html/rfc8915#name-suggested-format-for-nts-co
            // Servers should periodically(e.g., once daily) generate a new pair '(I,K)' and immediately
            // switch to using these values for all newly-generated cookies. Following each such key
            // rotation, servers should securely erase any previously generated keys that should now be
            // expired.
            // Servers should continue to accept any cookie generated using keys that they have not yet
            // erased, even if those keys are no longer current. Erasing old keys provides for forward
            // secrecy, limiting the scope of what old information can be stolen if a master key is
            // somehow compromised. Holding on to a limited number of old keys allows clients to
            // seamlessly transition from one generation to the next without having to perform a new
            // NTS-KE handshake.

            var now     = TimeProvider.GetUtcNow();

            // Read once, and only this copy is looked at: the field may be replaced by
            // another thread at any moment, the box it pointed to never changes.
            var current = currentMasterKey;

            if (current?.IsValidAt(now) == true)
                return current.Key;

            lock (currentMasterKeyLock)
            {

                now = TimeProvider.GetUtcNow();

                var prunedExpiredKeys = false;

                foreach (var masterKey in masterKeys.Values)
                {
                    if (masterKey.NotAfter <= now - MasterKeyRotationGracePeriod &&
                        masterKeys.TryRemove(masterKey.Id, out _))
                    {
                        prunedExpiredKeys = true;
                    }
                }

                // Another thread may have replaced the key while this one waited for the lock.
                current = currentMasterKey;

                if (current?.IsValidAt(now) == true)
                {
                    if (prunedExpiredKeys)
                        WriteMasterKeys();
                    return current.Key;
                }

                current = null;

                foreach (var masterKey in masterKeys.Values.OrderByDescending(masterKey => masterKey.NotAfter))
                {
                    if (masterKey.NotBefore <= now &&
                        masterKey.NotAfter  >  now)
                    {
                        current = new CurrentMasterKey(masterKey);
                        break;
                    }
                }

                if (current is null)
                {

                    // Above every id ever seen, not only above those still kept: see the
                    // constructor.
                    highestMasterKeyId = Math.Max(highestMasterKeyId,
                                                  masterKeys.IsEmpty
                                                      ? 0UL
                                                      : masterKeys.Keys.Max()) + 1;

                    current            = new CurrentMasterKey(
                                             new MasterKey(
                                                 Id:         highestMasterKeyId,
                                                 Value:      RandomNumberGenerator.GetBytes(32),
                                                 NotBefore:  now,
                                                 NotAfter:   now + MasterKeyLifetime
                                             )
                                         );

                    masterKeys.TryAdd(
                        current.Key.Id,
                        current.Key
                    );

                    // Published before it is written, and never as null in between: the
                    // field goes from one valid key straight to the next.
                    currentMasterKey   = current;

                    WriteMasterKeys();

                }

                else
                {
                    currentMasterKey   = current;

                    if (prunedExpiredKeys)
                        WriteMasterKeys();
                }

                return current.Key;

            }

        }

        #endregion

        #region RotateMasterKey(ForgetTheOthers = false)

        /// <summary>
        /// Make a new master key the current one now, rather than when the current one ends: the
        /// "rotate the cookie master key" of section 8.2 of the white paper "NTS Key Establishment
        /// over SSH".
        /// </summary>
        /// <remarks>
        /// <para>
        /// New cookies are sealed with the new key from now on. The earlier keys still open the
        /// cookies they sealed, each until its grace period after its end is over, so that clients
        /// move to the new key with the cookies NTP hands them, without a key exchange of their own.
        /// </para>
        /// <para>
        /// <paramref name="ForgetTheOthers"/> is for a key that may have been read by somebody: the
        /// earlier keys are forgotten at once, here and in the key file, and every cookie they sealed
        /// is refused from now on. Every client has to make a key exchange again.
        /// </para>
        /// </remarks>
        /// <param name="ForgetTheOthers">Whether to forget every earlier key at once.</param>
        /// <returns>The new key, without its value.</returns>
        public MasterKeyInfo RotateMasterKey(Boolean ForgetTheOthers = false)
        {

            lock (currentMasterKeyLock)
            {

                var now = TimeProvider.GetUtcNow();

                if (ForgetTheOthers)
                    masterKeys.Clear();
                else
                {
                    foreach (var masterKey in masterKeys.Values)
                    {
                        if (masterKey.NotAfter <= now - MasterKeyRotationGracePeriod)
                            masterKeys.TryRemove(masterKey.Id, out _);
                    }
                }

                // Above every id ever seen, not only above those still kept: see the constructor.
                highestMasterKeyId = Math.Max(highestMasterKeyId,
                                              masterKeys.IsEmpty
                                                  ? 0UL
                                                  : masterKeys.Keys.Max()) + 1;

                var rotated        = new MasterKey(
                                         Id:         highestMasterKeyId,
                                         Value:      RandomNumberGenerator.GetBytes(32),
                                         NotBefore:  now,
                                         NotAfter:   now + MasterKeyLifetime
                                     );

                masterKeys.TryAdd(rotated.Id, rotated);
                currentMasterKey   = new CurrentMasterKey(rotated);

                WriteMasterKeys();

                return new MasterKeyInfo(rotated.Id, rotated.NotBefore, rotated.NotAfter, IsCurrent: true);

            }

        }

        #endregion

        #region (private) WriteMasterKeys()

        /// <summary>
        /// Write the master keys this server keeps - and only those - into its key file.
        ///
        /// The file is written anew rather than appended to: a key this server forgot is gone from
        /// the file as well, as RFC 8915 § 6 asks of keys that should now be expired. (That is no
        /// secure erasure of the disk below it, which no file API can promise.) It is written next
        /// to the file and moved over it, so that a crash leaves the old file or the new one, never
        /// half of one; and it is the owner's alone before the first key is written into it, for
        /// whoever reads the master keys can open every cookie and with it the keys its client
        /// authenticates time with.
        ///
        /// Called within the master key lock. A file that cannot be written leaves the keys in
        /// memory, which is what a server without a key file has as well.
        /// </summary>
        private void WriteMasterKeys()
        {

            if (masterKeysFilePath.IsNullOrEmpty())
                return;

            try
            {

                var masterKeysDirectory = Path.GetDirectoryName(masterKeysFilePath);

                if (masterKeysDirectory.IsNotNullOrEmpty())
                    Directory.CreateDirectory(masterKeysDirectory);

                var next    = masterKeysFilePath + ".next";

                // Made anew, so that it is made with the mode below: a file of that name left by
                // a run that died before its move would keep whatever mode it had.
                File.Delete(next);

                var options = new FileStreamOptions {
                                  Mode    = FileMode.CreateNew,
                                  Access  = FileAccess.Write,
                                  Share   = FileShare.None
                              };

                // Not even null on Windows, which refuses the property itself; there the access
                // list is narrowed right after, while the file is still empty.
                if (!OperatingSystem.IsWindows())
                    options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;

                using (new FileStream(next, options)) { }

                if (OperatingSystem.IsWindows())
                    SshPrivateKeyFile.RestrictToOwner(next);

                File.WriteAllLines(
                    next,
                    masterKeys.Values.
                               OrderBy(masterKey => masterKey.Id).
                               Select (masterKey => masterKey.ToJSON().ToString(Newtonsoft.Json.Formatting.None))
                );

                File.Move(next, masterKeysFilePath, overwrite: true);

            }
            catch (Exception e)
            {
                DebugX.LogException(e, $"Failed to write the master keys to '{masterKeysFilePath}'!");
            }

        }

        #endregion


        #region (private) GenerateNTSKEServerInfos    (MasterKey, NumberOfCookies, C2SKey, S2CKey, AEADAlgorithm = AEADAlgorithms.AES_SIV_CMAC_256, IsCritical = false)

        public NTSKE_ServerInfo

            GenerateNTSKEServerInfo(MasterKey       MasterKey,
                                    UInt16          NumberOfCookies,
                                    Byte[]          C2SKey,
                                    Byte[]          S2CKey,
                                    AEADAlgorithms  AEADAlgorithm   = AEADAlgorithms.AES_SIV_CMAC_256)

        {

            #region Initial checks

            if (NumberOfCookies == 0)
                throw new ArgumentException("The number of cookies must be greater than 0!", nameof(NumberOfCookies));

            if (C2SKey.Length == 0)
                throw new ArgumentException("The C2SKey must not be empty!", nameof(C2SKey));

            if (S2CKey.Length == 0)
                throw new ArgumentException("The S2CKey must not be empty!", nameof(S2CKey));

            if (C2SKey.Length != S2CKey.Length)
                throw new ArgumentException("The C2SKey and S2CKey must be of the same length!");

            #endregion

            return new NTSKE_ServerInfo(
                       C2SKey,
                       S2CKey,
                       // Never more than a key exchange hands out, whoever asks and by
                       // which way: each cookie is an encryption, and whoever may name
                       // the number may name 65535.
                       Enumerable.Range(0, Math.Min(NumberOfCookies, MaxCookiesPerResponse)).
                                  Select(_ => NTSCookie.Create (MasterKey, C2SKey, S2CKey, AEADAlgorithm, TimeProvider).
                                                        Encrypt(MasterKey)),
                       ExternalURLs,
                       PublishedPublicKeysAt(TimeProvider.GetUtcNow()) is { Count: > 0 } publishedPublicKeys
                           ? publishedPublicKeys.Select(publicKey => publicKey.ToByteArray())
                           : null,
                       AEADAlgorithm,
                       null,
                       null
                   );

        }

        #endregion

        #region GetServerInfos(NumberOfCookies = 7)

        /// <summary>
        /// What a key exchange hands out, made without one: fresh keys, and cookies for them.
        /// </summary>
        /// <param name="NumberOfCookies">
        /// How many cookies are wanted. At least one is given and never more than
        /// <see cref="MaxCookiesPerResponse"/>, whatever is asked for: the number comes
        /// from whoever asks - the "n" of GET ~/serverInfos - and each cookie is an
        /// encryption.
        /// </param>
        public IEnumerable<NTSKE_ServerInfo> GetServerInfos(UInt16 NumberOfCookies = 7)
        {

            NumberOfCookies = Math.Clamp(NumberOfCookies, (UInt16) 1, MaxCookiesPerResponse);

            var serverInfos = new List<NTSKE_ServerInfo>();

            // Might include other NTS-KE servers in the future...
            serverInfos.Add(
                GenerateNTSKEServerInfo(
                    MasterKey:         GetCurrentMasterKey(),
                    NumberOfCookies:   NumberOfCookies,
                    C2SKey:            RandomNumberGenerator.GetBytes(32),
                    S2CKey:            RandomNumberGenerator.GetBytes(32),
                    AEADAlgorithm:     AEADAlgorithms.AES_SIV_CMAC_256
                )
            );

            return serverInfos;

        }

        #endregion


        #region Start(CancellationToken = default)

        /// <summary>
        /// Start the NTP server.
        /// </summary>
        public async Task Start(CancellationToken CancellationToken = default)
        {

            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);

            if (cts is not null)
                return;

            cts        = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);

            var token  = cts.Token;

            #region Start NTP/NTS UDP server

            // The sockets somebody else bound - systemd, for a .socket unit - where there are
            // any, answered on as they are; otherwise one of its own.
            udpSockets    = InheritedNTPSockets.Count > 0
                                ? [ .. InheritedNTPSockets ]
                                : [ Bound(SocketType.Dgram, ProtocolType.Udp, UDPPort) ];

            DebugX.Log(InheritedNTPSockets.Count > 0
                           ? $"NTP Server answers on {udpSockets.Length} socket(s) it was handed: {String.Join(", ", udpSockets.Select(socket => socket.LocalEndPoint))}/UDP"
                           : $"NTP Server started on port {UDPPort}/UDP");

            // Fire-and-forget tasks that handle incoming NTP in a loop, one for each socket
            udpLoopTasks  = [ .. udpSockets.Select(socket => Task.Run(() => ReceiveNTPRequests(socket, token), token)) ];

            #endregion

            #region Start NTS-KE TCP server

            // Not where the key exchange goes over SSH alone: no port, no certificate.
            if (NTSKEOverTLS)
            {

                tcpSockets    = InheritedNTSKESockets.Count > 0
                                    ? [ .. InheritedNTSKESockets ]
                                    : [ Bound(SocketType.Stream, ProtocolType.Tcp, TCPPort) ];

                DebugX.Log(InheritedNTSKESockets.Count > 0
                               ? $"NTP/NTS-KE Server accepts on {tcpSockets.Length} socket(s) it was handed: {String.Join(", ", tcpSockets.Select(socket => socket.LocalEndPoint))}/TCP"
                               : $"NTP/NTS-KE Server started on port {TCPPort}/TCP");

                // telnet 127.0.0.1:4460
                // openssl s_client -connect 127.0.0.1:4460
                // openssl s_client -connect 127.0.0.1:4460 -showcerts
                // openssl s_client -connect 127.0.0.1:4460 -verify 0

                // Fire-and-forget loops that accept new sockets, one for each socket listened on
                tcpLoopTasks  = [ .. tcpSockets.Select(socket => Task.Run(() => AcceptNTSKEConnections(socket, token), token)) ];

            }

            #endregion

            #region Start NTP-over-TLS server

            if (NTPOverTLSPort.HasValue)
            {

                ntpOverTLSSockets   = InheritedNTPOverTLSSockets.Count > 0
                                          ? [ .. InheritedNTPOverTLSSockets ]
                                          : [ Bound(SocketType.Stream, ProtocolType.Tcp, NTPOverTLSPort.Value) ];

                DebugX.Log(InheritedNTPOverTLSSockets.Count > 0
                               ? $"NTP-over-TLS Server accepts on {ntpOverTLSSockets.Length} socket(s) it was handed: {String.Join(", ", ntpOverTLSSockets.Select(socket => socket.LocalEndPoint))}/TCP"
                               : $"NTP-over-TLS Server started on port {NTPOverTLSPort}/TCP");

                ntpOverTLSLoopTasks = [ .. ntpOverTLSSockets.Select(AcceptNTPOverTLSConnections) ];

            }

            #endregion

            #region Start NTS-KE SSH server

            // A special-purpose SSH server, section 8.1 of the white paper: the NTS-KE subsystem
            // and nothing else. No shell, no exec, no SFTP and no forwarding are configured, and
            // Hermod's SSH server offers nothing it was not told to.
            if (SSHPort.HasValue)
            {

                                sshServer = new SshServer(
                                new SshServerOptions {
                                    HostKeys             = SSHHostKeys,
                                    Authenticator        = sshAuthenticator!,
                                    // A connection whose NTP channel waits for the next poll is
                                    // not idle to the channel's client: it outlasts the channel.
                                    Limits               = new SshServerLimits {
                                                               IdleTimeout = NTPOverSSHEnabled && NTPOverSSHIdleTimeout + TimeSpan.FromMinutes(1) > TimeSpan.FromMinutes(15)
                                                                                 ? NTPOverSSHIdleTimeout + TimeSpan.FromMinutes(1)
                                                                                 : TimeSpan.FromMinutes(15)
                                                           },

                                    // RFC 8633 § 5.1, as soon as the connection is accepted: a denied
                                    // address is closed before the version exchange, so it learns as
                                    // little of this server as it does over UDP and TLS - neither its
                                    // version nor its host key.
                                    AuthorizeConnection  = (peer, local) => {

                                                               if (AccessList.Allows(peer?.IPAddress.ToDotNet()))
                                                                   return null;

                                                               System.Threading.Interlocked.Increment(ref ntskeConnectionsDenied);

                                                               return $"{peer?.IPAddress.ToString() ?? "an unknown address"} is not on the access list";

                                                           },

                                    Subsystems           = (session, name, ct) => ValueTask.FromResult<SshSubsystemHandler?>(
                                                                                      name == NTSKE_SSH.SubsystemName
                                                                                          ? ServeSSHSubsystemAsync
                                                                                          : name == NTP.NTPOverSSH.SubsystemName && NTPOverSSHEnabled
                                                                                                ? NTPOverSSHHandlerFor(session, ct)
                                                                                                : null
                                                                                  )
                                }
                            );

                // A socket it was handed stays the caller's: Hermod's SSH server stops accepting
                // on it, and leaves it open.
                if (InheritedSSHSocket is not null)
                    await sshServer.StartAsync(
                              InheritedSSHSocket,
                              CancellationToken
                          ).ConfigureAwait(false);

                else
                    await sshServer.StartAsync(
                              new IPSocket(
                                  ListenIPAddress,
                                  SSHPort.Value
                              ),
                              CancellationToken
                          ).ConfigureAwait(false);

                DebugX.Log(InheritedSSHSocket is not null
                               ? $"NTS-KE over SSH accepts on the socket it was handed: {InheritedSSHSocket.LocalEndPoint}/TCP"
                               : $"NTS-KE over SSH started on port {SSHPort}/TCP");

            }

            #endregion

            // Last, so that a server that could not start, its port being taken, publishes nothing.
            meter = new NTSServerMeter(this,
                                       OpenKeyExchanges:  () => MaxConcurrentNTSKEConnections - ntskeConnectionSemaphore.CurrentCount,
                                       OpenNTPRequests:   () => MaxConcurrentNTPRequests      - ntpRequestSemaphore.     CurrentCount);

        }

        #endregion


        #region (private) Bound(SocketType, ProtocolType, Port)

        /// <summary>
        /// A socket of its own on the given port, bound to the address to listen on - and
        /// listening, for TCP.
        /// </summary>
        private Socket Bound(SocketType    SocketType,
                             ProtocolType  ProtocolType,
                             IPPort        Port)
        {

            var socket = CreateSocket(SocketType, ProtocolType);

            try
            {

                socket.Bind(
                    new IPEndPoint(
                        listenIPAddress,
                        Port.ToUInt16()
                    )
                );

                if (SocketType == SocketType.Stream)
                    socket.Listen(backlog: Math.Max(64, MaxConcurrentNTSKEConnections));

                return socket;

            }
            catch
            {
                socket.Dispose();
                throw;
            }

        }

        #endregion

        #region (private static) PortOf(Sockets)

        /// <summary>
        /// The port of the first of the given sockets, or null for none or one not bound.
        /// </summary>
        private static IPPort? PortOf(IReadOnlyList<Socket> Sockets)

            => Sockets.Count > 0 && Sockets[0].LocalEndPoint is System.Net.IPEndPoint endPoint
                   ? IPPort.Parse((UInt16) endPoint.Port)
                   : null;

        #endregion

        #region (private) IsInherited(Socket)

        /// <summary>
        /// Whether the given socket is one somebody else bound and handed to this server: never
        /// closed here, so that the next server made answers on it again.
        /// </summary>
        private Boolean IsInherited(Socket Socket)

            => InheritedNTPSockets.       Contains(Socket) ||
               InheritedNTSKESockets.     Contains(Socket) ||
               InheritedNTPOverTLSSockets.Contains(Socket);

        #endregion

        #region (private) ReceiveNTPRequests(Socket, Token)

        /// <summary>
        /// Receive the NTP requests of the given UDP socket and answer them, until the token
        /// is cancelled.
        /// </summary>
        private async Task ReceiveNTPRequests(Socket             Socket,
                                              CancellationToken  Token)
        {

            try
            {

                // One buffer to receive into, for as long as the loop runs: a datagram
                // is received, looked at and - if it is to be answered - copied out in
                // its own length before the next one is received. There used to be a
                // new buffer of this size for every datagram, cut down to the datagram
                // by a second allocation and a copy.
                var buffer = new Byte[BufferSize];

                while (!Token.IsCancellationRequested)
                {

                    var remoteEP        = AnyRemoteEndPoint(Socket);

                    SocketReceiveFromResult udpPacket;

                    try
                    {
                        udpPacket       = await Socket.ReceiveFromAsync(
                                                    new ArraySegment<Byte>(buffer),
                                                    SocketFlags.None,
                                                    remoteEP,
                                                    Token
                                                );
                    }
                    catch (SocketException e) when (!Token.IsCancellationRequested)
                    {
                        // A datagram socket reports the fate of an earlier answer here: an
                        // ICMP "port unreachable" for a client that has already closed its
                        // socket arrives as ConnectionReset on Windows. That is news about
                        // one client and must not end the service for all the others.
                        System.Threading.Interlocked.Increment(ref ntpRequestFailures);
                        DebugX.Log($"Receiving an NTP request failed: {e.SocketErrorCode}");
                        continue;
                    }

                    // Read here and nowhere later. Everything after this point — parsing,
                    // unsealing the cookie, verifying the authenticator, queueing onto a
                    // worker — happens after the packet arrived, and a receive timestamp
                    // taken at the end of all that reports this server as slower than it is.
                    // RFC 5905 § 8 wants the timestamp at the end of reception; this is as
                    // close as a user-space socket gets.
                    // One reading, twice: NTPv5 also says which era it is, and an era read
                    // from the clock a moment later can be the next one.
                    var receivedAtTime  = TimeProvider.GetUtcNow().UtcDateTime;
                    var receivedAt      = NTPPacket.GetCurrentNTPTimestamp(receivedAtTime);
                    var receivedAtTicks = TimeProvider.GetTimestamp();

                    System.Threading.Interlocked.Increment(ref ntpRequestsReceived);

                    // Local copy to pass into the Task
                    var udpPacketLocal  = udpPacket;


                    // RFC 8633 § 5.1: an address that may not query this server learns
                    // nothing from it, not even that it is there - so no kiss, only silence.
                    // Before the rate limiter, which would otherwise keep state for it.
                    if (!AccessList.IsEveryone &&
                        !AccessList.Allows((udpPacketLocal.RemoteEndPoint as IPEndPoint)?.Address))
                    {
                        System.Threading.Interlocked.Increment(ref ntpRequestsDenied);
                        continue;
                    }


                    // Only a client request (mode 3) is answered (RFC 5905 § 9.2). Answering
                    // anything else lets a single forged datagram bounce between two servers
                    // forever: a server's answer (mode 4) arriving here would be answered,
                    // and that answer answered in turn.
                    if (udpPacketLocal.ReceivedBytes < 48 ||
                        (buffer[0] & 0x07) != 3)
                    {
                        System.Threading.Interlocked.Increment(ref ntpRequestsInvalid);
                        continue;
                    }

                    // RFC 8633 § 5.4, and deliberately the first thing done with an allowed
                    // datagram: the point of a rate limit is to not spend work on the traffic
                    // it refuses, and the expensive work here — unsealing a cookie, verifying
                    // an authenticator — is all downstream of the parse below.
                    if (RateLimiter is not null &&
                        udpPacketLocal.RemoteEndPoint is IPEndPoint limitedEndPoint)
                    {

                        var decision = RateLimiter.Check(limitedEndPoint.Address);

                        if (decision != RateLimitDecision.Answer)
                        {

                            System.Threading.Interlocked.Increment(ref ntpRequestsRateLimited);

                            if (decision == RateLimitDecision.KissOfDeath &&
                                TryBuildRateKiss(buffer,
                                                 udpPacketLocal.ReceivedBytes,
                                                 out var kissOfDeath))
                            {

                                try
                                {

                                    await Socket.SendToAsync(
                                              new ArraySegment<Byte>(kissOfDeath),
                                              SocketFlags.None,
                                              udpPacketLocal.RemoteEndPoint,
                                              Token
                                          );

                                    System.Threading.Interlocked.Increment(ref ntpKissesOfDeathSent);

                                }
                                catch (SocketException e) when (!Token.IsCancellationRequested)
                                {
                                    // An address that cannot be reached is that client's
                                    // problem, and must not end the receive loop.
                                    DebugX.Log($"Sending a kiss-o'-death to {udpPacketLocal.RemoteEndPoint} failed: {e.SocketErrorCode}");
                                }

                            }

                            continue;

                        }

                    }


                    if (!await ntpRequestSemaphore.WaitAsync(0, Token).ConfigureAwait(false))
                    {
                        System.Threading.Interlocked.Increment(ref ntpRequestsRejected);
                        DebugX.Log($"Dropping NTP request from {udpPacketLocal.RemoteEndPoint}: too many concurrent requests.");
                        continue;
                    }

                    // The datagram itself, and no more: the worker keeps it, and the
                    // buffer is about to receive the next one. Capture the socket locally
                    // so shutdown clearing the field cannot cause a NullReferenceException
                    // in an in-flight worker, and do not pass Token to Task.Run so the
                    // finally block always releases the semaphore permit.
                    var datagram       = buffer.AsSpan(0, udpPacketLocal.ReceivedBytes).ToArray();
                    var activeSocket   = Socket;

                    _ = Task.Run(async () => {

                        try
                        {

                            if (activeSocket is null)
                                return;

                            // The answers go where the request came from.
                            var remoteEndPoint = udpPacketLocal.RemoteEndPoint;

                            await AnswerNTPRequestAsync(datagram,
                                                        receivedAt,
                                                        receivedAtTime,
                                                        receivedAtTicks,
                                                        remoteEndPoint,
                                                        (response, ct) => activeSocket.SendToAsync(new ArraySegment<Byte>(response),
                                                                                                   SocketFlags.None,
                                                                                                   remoteEndPoint,
                                                                                                   ct).AsTask(),
                                                        OverSSH: false,
                                                        Token).ConfigureAwait(false);
                        }
                        catch (Exception e)
                        {
                            System.Threading.Interlocked.Increment(ref ntpRequestFailures);
                            DebugX.Log($"Exception while processing a NTP request: {e}");
                        }
                        finally
                        {
                            try { ntpRequestSemaphore.Release(); } catch (ObjectDisposedException) { }
                        }

                    });

                }
            }
            catch (OperationCanceledException) when (Token.IsCancellationRequested)
            {
                // How a socket somebody else owns is left: it is not closed to end the loop.
            }
            catch (ObjectDisposedException)
            {
                // Will be thrown when the UDP client is closed during shutdown.
            }
            catch (Exception ex)
            {
                DebugX.Log($"Exception: {ex}");
            }

            if (!IsInherited(Socket))
            {
                try { Socket.Close(); } catch { }
            }

        }

        #endregion

        #region (private) AcceptNTSKEConnections(Socket, Token)

        /// <summary>
        /// Accept the NTS-KE connections of the given TCP socket and answer each, until the
        /// token is cancelled.
        /// </summary>
        private async Task AcceptNTSKEConnections(Socket             Socket,
                                                  CancellationToken  Token)
        {

            try
            {
                while (!Token.IsCancellationRequested)
                {

                    Socket clientSocket;

                    try
                    {
                        clientSocket = await Socket.AcceptAsync(Token);
                    }
                    catch (SocketException e) when (!Token.IsCancellationRequested)
                    {
                        // A connection that was reset while it waited in the backlog is
                        // reported here, and is no reason to stop accepting the next one.
                        DebugX.Log($"Accepting an NTS-KE connection failed: {e.SocketErrorCode}");
                        continue;
                    }

                    if (clientSocket == null)
                        continue;

                    System.Threading.Interlocked.Increment(ref ntskeConnectionsAccepted);

                    var acceptedAtTicks = TimeProvider.GetTimestamp();

                    // RFC 8633 § 5.1, before the TLS handshake: an address that may not query
                    // this server is not shown its certificate either.
                    if (!AccessList.IsEveryone &&
                        !AccessList.Allows((clientSocket.RemoteEndPoint as IPEndPoint)?.Address))
                    {
                        System.Threading.Interlocked.Increment(ref ntskeConnectionsDenied);
                        clientSocket.Close();
                        continue;
                    }

                    // Before the shared limit, so that one client at its own limit
                    // does not take a slot from everybody else on top of it.
                    var ntskeClient = (clientSocket.RemoteEndPoint as IPEndPoint)?.Address is System.Net.IPAddress remoteAddress
                                          ? NTPRateLimiter.ClientOf(remoteAddress, NTPRateLimiter.DefaultIPv6PrefixLength)
                                          : null;

                    if (ntskeClient is not null &&
                        ntskeConnectionsPerClient.AddOrUpdate(ntskeClient, 1, (_, open) => open + 1) > MaxNTSKEConnectionsPerClient)
                    {
                        ReleaseNTSKEClient(ntskeClient);
                        System.Threading.Interlocked.Increment(ref ntskeConnectionsRejected);
                        DebugX.Log($"Closing NTS-KE connection from {clientSocket.RemoteEndPoint}: too many concurrent connections from this client.");
                        clientSocket.Close();
                        continue;
                    }

                    if (!await ntskeConnectionSemaphore.WaitAsync(0, Token).ConfigureAwait(false))
                    {
                        ReleaseNTSKEClient(ntskeClient);
                        System.Threading.Interlocked.Increment(ref ntskeConnectionsRejected);
                        DebugX.Log($"Closing NTS-KE connection from {clientSocket.RemoteEndPoint}: too many concurrent connections.");
                        clientSocket.Close();
                        continue;
                    }

                    _ = Task.Run(async () => {

                        try
                        {

                            using var networkStream  = new NetworkStream    (clientSocket, ownsSocket: false);
                            using var requestCTS     = CancellationTokenSource.CreateLinkedTokenSource(Token);
                            requestCTS.CancelAfter(NTSKEHandshakeTimeout + NTSKERequestTimeout);
                            var tlsServerProtocol    = new TlsServerProtocol(networkStream);
                            // Read once: a RenewTLSIdentity in between must not hand this
                            // connection the certificate of one identity and the key of another.
                            var identity             = tlsIdentity;
                            var tlsServer            = new NTSKE_TLSService (
                                                           identity.ShownCertificate,
                                                           identity.ShownPrivateKey,
                                                           identity.SubjectName,
                                                           TimeProvider,
                                                           identity.CertificateChain
                                                       );

                            // The handshake of this TLS library blocks its thread until the
                            // client has said everything it has to say. On a thread of its
                            // own, then, and not on one borrowed from the pool: the pool is
                            // what answers NTP requests, and it grows by a thread or two a
                            // second, so a few dozen clients stalling here would otherwise
                            // delay every NTP answer, and with it the timestamps in them.
                            await Task.Factory.StartNew(
                                      () => tlsServerProtocol.Accept(tlsServer),
                                      requestCTS.Token,
                                      TaskCreationOptions.LongRunning,
                                      TaskScheduler.Default
                                  ).WaitAsync(NTSKEHandshakeTimeout, requestCTS.Token).
                                    ConfigureAwait(false);



                            // A generous socket-level backstop, so a client that stalls
                            // mid-TLS-record cannot hold this connection and its semaphore
                            // slot indefinitely. Passing the socket to the reader means the
                            // normal case never reaches it: the reader waits for the socket
                            // to become readable and only then descends into the TLS stream,
                            // so a truncated request expires with the TLS connection still
                            // healthy and the Error record below can actually be written.
                            // Bound blocking writes (e.g. a peer advertising a zero TCP window)
                            // as well as reads, so a stalled peer cannot hold a worker thread
                            // and a semaphore slot past the request budget.
                            clientSocket.ReceiveTimeout = (Int32) Math.Min(Int32.MaxValue, (NTSKERequestTimeout + TimeSpan.FromSeconds(5)).TotalMilliseconds);
                            clientSocket.SendTimeout    = (Int32) Math.Min(Int32.MaxValue, Math.Max(1000, NTSKERequestTimeout.TotalMilliseconds));

                            var (requestBytes, errorMessage) = await NTSKEMessageReader.ReadAsync(
                                                                    tlsServerProtocol.Stream,
                                                                    NTSKERequestTimeout,
                                                                    MaxNTSKERequestSize,
                                                                    requestCTS.Token,
                                                                    clientSocket,
                                                                    BlockingReadsOnOwnThread: true
                                                                ).ConfigureAwait(false);

                            // Whatever happens from here, the client is told why. RFC 8915
                            // § 4.1.3 requires an Error record; closing the connection in
                            // silence leaves a client unable to tell a rejected request
                            // from a network fault, and unable to learn what to change.
                            IEnumerable<NTSKE_Record> ntsKERecords;

                            if (requestBytes is null)
                            {
                                // § 4.1.3 code 1 covers both a malformed request and one
                                // that never arrived complete before the timeout.
                                System.Threading.Interlocked.Increment(ref ntskeRequestsInvalid);
                                DebugX.Log($"Invalid NTS-KE request: {errorMessage}");
                                ntsKERecords = BuildNTSKEErrorRecords(NTSKEErrorCodes.BadRequest);
                            }

                            else if (!NTSKE_Record.TryParse(requestBytes, out var ntsKERequest, out var errorResponse))
                            {
                                System.Threading.Interlocked.Increment(ref ntskeRequestsInvalid);
                                DebugX.Log($"Invalid NTS-KE request: {errorResponse}");
                                ntsKERecords = BuildNTSKEErrorRecords(NTSKEErrorCodes.BadRequest);
                            }

                            else
                            {

                                var negotiation = NegotiateNTSKE(ntsKERequest);

                                if (negotiation.ErrorCode.HasValue)
                                {
                                    System.Threading.Interlocked.Increment(ref ntskeRequestsInvalid);
                                    DebugX.Log($"Refusing NTS-KE request with error {(UInt16) negotiation.ErrorCode.Value}: {negotiation.Reason}");
                                    ntsKERecords = BuildNTSKEErrorRecords(negotiation.ErrorCode.Value);
                                }

                                else
                                {

                                    // Derived here rather than at handshake time, because
                                    // RFC 8915 § 5.1 puts the negotiated algorithm into the
                                    // exporter context and its key length decides how much
                                    // to ask for — neither is known until the line above.
                                    var (c2sKey, s2cKey) = tlsServer.KeysFor(
                                                               negotiation.AEADAlgorithm ?? NTSAEAD.Default,
                                                               negotiation.CompliantAES128GCMSIVExporterContext,
                                                               negotiation.NextProtocol ?? NextProtocolNTPv4
                                                           );

                                    ntsKERecords = BuildNTSKEResponseRecords(
                                                       negotiation,
                                                       ntsKERequest,
                                                       c2sKey,
                                                       s2cKey
                                                   );

                                }

                            }

                            await tlsServerProtocol.Stream.WriteAsync(ntsKERecords.ToByteArray(), requestCTS.Token).
                                                              ConfigureAwait(false);
                            await tlsServerProtocol.Stream.FlushAsync(requestCTS.Token).
                                                              ConfigureAwait(false);
                            System.Threading.Interlocked.Increment(ref ntskeResponsesSent);
                            meter?.KeysExchanged(TimeProvider.GetElapsedTime(acceptedAtTicks));

                            tlsServerProtocol.Close();

                        }
                        catch (Exception ex)
                        {
                            System.Threading.Interlocked.Increment(ref ntskeHandshakeFailures);
                            DebugX.Log($"TLS handshake/IO failed: {ex.Message}");
                        }
                        finally
                        {
                            try { clientSocket.Shutdown(SocketShutdown.Both); } catch { }
                            clientSocket.Close();
                            try { ntskeConnectionSemaphore.Release(); } catch (ObjectDisposedException) { }
                            ReleaseNTSKEClient(ntskeClient);
                        }

                    });

                }
            }
            catch (OperationCanceledException) when (Token.IsCancellationRequested)
            {
                // How a socket somebody else owns is left: it is not closed to end the loop.
            }
            catch (ObjectDisposedException)
            {
                // normal on shutdown
            }
            catch (Exception ex)
            {
                DebugX.Log($"Exception in TLS Accept loop: {ex}");
            }

            if (!IsInherited(Socket))
            {
                try { Socket.Close(); } catch { }
            }

        }

        #endregion


        #region Shutdown()

        /// <summary>
        /// Stop the server.
        /// </summary>
        public void Shutdown()
            => ShutdownAsync().GetAwaiter().GetResult();

        /// <summary>
        /// Stop the server and wait for the listener loops to exit.
        /// </summary>
        public async Task ShutdownAsync()
        {

            cts?.Cancel();

            meter?.Dispose();
            meter = null;

            // Its own sockets are closed. Those it was handed are not: the cancellation ends
            // what waits on them, and they stay open for the next server made.
            foreach (var socket in udpSockets.Concat(tcpSockets).Concat(ntpOverTLSSockets).Where(socket => !IsInherited(socket)))
            {
                try { socket.Close(); } catch { }
            }

            foreach (var connection in ntpOverTLSConnections.Keys)
            {
                try { connection.Close(); } catch { }
            }

            if (sshServer is not null)
            {
                try { await sshServer.DisposeAsync().ConfigureAwait(false); } catch { }
                sshServer = null;
            }

            var listenerTasks = udpLoopTasks.
                                Concat(tcpLoopTasks).
                                Concat(ntpOverTLSLoopTasks).
                                ToArray();

            if (listenerTasks.Length > 0)
            {
                try
                {
                    await Task.WhenAll(listenerTasks).
                               WaitAsync(TimeSpan.FromSeconds(5)).
                               ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                    DebugX.Log("Timed out while waiting for NTS server listener loops to stop.");
                }
                catch (OperationCanceledException)
                {
                    // A loop that had not begun yet when it was stopped: Task.Run never runs
                    // a delegate whose token is cancelled first, and the task ends as
                    // cancelled - which is what was asked for here. On a busy machine a
                    // server stopped right after its start did that, and its shutdown threw.
                    // A loop that failed otherwise still throws: WhenAll reports a fault
                    // before a cancellation.
                }
            }

            cts?.Dispose();
            cts          = null;
            foreach (var socket in udpSockets.Concat(tcpSockets).Concat(ntpOverTLSSockets).Where(socket => !IsInherited(socket)))
            {
                try { socket.Dispose(); } catch { }
            }

            udpSockets          = [];
            tcpSockets          = [];
            ntpOverTLSSockets   = [];
            udpLoopTasks        = [];
            tcpLoopTasks        = [];
            ntpOverTLSLoopTasks = [];

        }

        #endregion

        #region Dispose() / DisposeAsync()

        /// <summary>
        /// Stop the server and release all owned resources (sockets, semaphores, and an internally created <see cref="DNSClient"/>).
        /// A caller-supplied <see cref="DNSClient"/> is not disposed.
        /// </summary>
        public void Dispose()
        {
            Dispose(Disposing: true);
            GC.SuppressFinalize(this);
        }

        /// <summary>
        /// Release managed resources owned by this server.
        /// </summary>
        protected virtual void Dispose(Boolean Disposing)
        {

            if (System.Threading.Interlocked.Exchange(ref disposed, 1) != 0)
                return;

            if (Disposing)
            {

                Shutdown();

                ntpRequestSemaphore.        Dispose();
                ntskeConnectionSemaphore.   Dispose();
                sshNtskeConnectionSemaphore.Dispose();
                ntpOverTLSConnectionSemaphore.Dispose();

                if (ownsDNSClient)
                    DNSClient.Dispose();

            }

        }

        /// <summary>
        /// Stop the server asynchronously and release all owned resources (sockets, semaphores, and an internally created <see cref="DNSClient"/>).
        /// A caller-supplied <see cref="DNSClient"/> is not disposed.
        /// </summary>
        public async ValueTask DisposeAsync()
        {

            if (System.Threading.Interlocked.Exchange(ref disposed, 1) != 0)
                return;

            await ShutdownAsync().ConfigureAwait(false);

            ntpRequestSemaphore.        Dispose();
            ntskeConnectionSemaphore.   Dispose();
            sshNtskeConnectionSemaphore.Dispose();
            ntpOverTLSConnectionSemaphore.Dispose();

            if (ownsDNSClient)
                await DNSClient.DisposeAsync().ConfigureAwait(false);

            GC.SuppressFinalize(this);

        }

        #endregion


        #region (private) AnswerNTPRequestAsync(Datagram, ReceivedAt, ReceivedAtTime, ReceivedAtTicks, RemoteEndPoint, Send, OverSSH, CancellationToken)

        /// <summary>
        /// Answer one NTP request, of NTPv4 or NTPv5, with whatever it is to be answered with:
        /// nothing, one response, or a response and its signed second one, each handed to
        /// <paramref name="Send"/> as one datagram.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The datagram of the UDP listener and the message of NTP over SSH alike: section 10.4
        /// of the white paper "NTS Key Establishment over SSH" has the server treat every message
        /// of its channel as a datagram from the address of the SSH connection, and answer it
        /// with what it would send back on UDP. So both come here, after the checks of their own
        /// transport: the access list, the mode, the rate limiter.
        /// </para>
        /// <para>
        /// One difference: over SSH a server of NTS alone answers plain requests as well, since
        /// the channel authenticates and protects them as NTS would.
        /// </para>
        /// </remarks>
        /// <param name="Datagram">The request, as it arrived.</param>
        /// <param name="ReceivedAt">T2, read as it arrived.</param>
        /// <param name="ReceivedAtTime">T2 as a date, which NTPv5 resolves its era against.</param>
        /// <param name="ReceivedAtTicks">The monotonic clock as it arrived.</param>
        /// <param name="RemoteEndPoint">Where it came from: the client's address, or that of its SSH connection.</param>
        /// <param name="Send">Sends one datagram of the answer.</param>
        /// <param name="OverSSH">Whether it came over SSH.</param>
        /// <param name="CancellationToken">A cancellation token.</param>
        private async Task AnswerNTPRequestAsync(Byte[]                                 Datagram,
                                                 UInt64                                 ReceivedAt,
                                                 DateTime                               ReceivedAtTime,
                                                 Int64                                  ReceivedAtTicks,
                                                 EndPoint                               RemoteEndPoint,
                                                 Func<Byte[], CancellationToken, Task>  Send,
                                                 Boolean                                OverSSH,
                                                 CancellationToken                      CancellationToken)
        {

            // NTPv5 has a header of its own: read by the NTPv4 code below,
            // its client cookie would pass for a reference timestamp.
            if (NTPv5 != NTPv5Support.Disabled &&
                NTPv5Packet.IsNTPv5(Datagram))
            {

                await AnswerNTPv5Async(Send,
                                   Datagram,
                                   ReceivedAt,
                                   ReceivedAtTime,
                                   ReceivedAtTicks,
                                   RemoteEndPoint,
                                   OverSSH,
                                   CancellationToken).ConfigureAwait(false);

                return;

            }

            if (NTPRequest.TryParse(Datagram,
                                    out var requestPacket,
                                    out var errorResponse,
                                    MasterKeys: masterKeys))
            {

                var isNtsRequest       = requestPacket.Extensions.Any(
                                             extension => extension.Type is ExtensionTypes.UniqueIdentifier
                                                                         or ExtensionTypes.NTSCookie
                                                                         or ExtensionTypes.NTSCookiePlaceholder
                                                                         or ExtensionTypes.AuthenticatorAndEncrypted);

                // A server of NTS alone says nothing to a client that does
                // not even try it: no time, and no kiss either, which would
                // be an unauthenticated answer of the request's size to an
                // address nobody checked.
                if (!PlainNTP && !isNtsRequest && !OverSSH)
                {
                    System.Threading.Interlocked.Increment(ref ntpPlainRequestsIgnored);
                    return;
                }

                var uniqueId           = requestPacket.UniqueIdentifier();

                var isAuthenticatedNts = requestPacket.Extensions.Any(
                                             extension => extension is AuthenticatorAndEncryptedExtension) &&
                                         requestPacket.Extensions.Count(
                                             extension => extension.Type == ExtensionTypes.UniqueIdentifier &&
                                                          !extension.Encrypted) == 1 &&
                                         uniqueId is { Length: >= 32 } &&
                                         requestPacket.Extensions.Count(
                                             extension => extension.Type == ExtensionTypes.NTSCookie &&
                                                          !extension.Encrypted) == 1 &&
                                         requestPacket.NTSCookieExtension()?.Cookie is not null;

                // Only a request the authenticator covers may ask for a
                // second, signed Datagram: honouring the extension outside
                // of it would let anyone double the traffic sent to an
                // address of their choosing.
                //
                // And only a server that has a key to sign with says yes.
                // The announcement goes into the first response; made
                // without a key, it had the client wait out its timeout
                // for a second response that was never sent.
                //
                // And only with the key that was asked for, while it is
                // valid. Signed with another, or with one that is past its
                // last day, the response would carry a signature the client
                // has to refuse; better none, which it can see at once.
                var signingKeyPair   = isAuthenticatedNts &&
                                       requestPacket.NTSRequestSignedResponse() is { Authenticated: true } signatureRequest
                                           ? SigningKeyFor(signatureRequest.KeyId)
                                           : null;

                var toBeSigned       = signingKeyPair is not null;

                // RFC 9769 § 2 decides here which of this server's earlier
                // timestamps the answer carries, before anything is built:
                // the header has to be final before the NTS authenticator
                // is computed over it. A failed NTS request that will draw
                // an NTS NAK (RFC 8915 § 5.7) must neither pollute the
                // interleaved store nor receive an interleaved-mode NAK.
                var isNtsFailure     = isNtsRequest && !isAuthenticatedNts;

                var exchange         = !isNtsFailure &&
                                       InterleavedTimestamps is not null &&
                                       RemoteEndPoint is IPEndPoint remoteIPEndPoint

                                           ? InterleavedTimestamps.BeginExchange(
                                                 remoteIPEndPoint.Address,
                                                 ReceivedAt,
                                                 requestPacket,
                                                 TimeProvider,
                                                 Authenticated: isAuthenticatedNts
                                             )

                                           : InterleavedExchange.Basic(
                                                 requestPacket,
                                                 ReceivedAt,
                                                 TimeProvider
                                             );

                var responsePacket1  = BuildResponse(
                                           requestPacket,
                                           exchange,
                                           toBeSigned,
                                           OverSSH
                                       );

                var responseData     = responsePacket1.ToByteArray();
                var beforeSend       = TimeProvider.GetUtcNow().UtcDateTime;

                await Send(responseData, CancellationToken).ConfigureAwait(false);

                // The whole point of RFC 9769: the transmit timestamp worth
                // reporting is the one taken once the packet is built and
                // sealed, which cannot travel in this response, so it travels
                // in the next one. Over SSH it is the reading right before the
                // write (section 10.6 of the white paper "NTS Key Establishment
                // over SSH"): a write returns when SSH and the other channels
                // let it, and a T3 read then can lie after the client's T4.
                // On UDP the reading before the send as well: the server sends
                // on a socket it keeps, without the cost of a first datagram
                // that the client's T1 counts (UDPSendTime), and its send of
                // 30 to 45 µs on loopback comes once the datagram has left -
                // counted to T3, it put the offset of the interleaved mode off
                // by half of it, +0.01 to +0.04 ms.
                if (!isNtsFailure)
                    exchange.RecordTransmission(NTPPacket.GetCurrentNTPTimestamp(beforeSend));

                System.Threading.Interlocked.Increment(ref ntpResponsesSent);

                if (meter is { MeasuresResponses: true } listenedTo)
                    listenedTo.Answered(TimeProvider.GetElapsedTime(ReceivedAtTicks));

                if (toBeSigned && signingKeyPair is not null)
                {

                    // The unsigned response is intentionally sent first so clients can
                    // measure RTT with minimal signing latency. The signed response follows
                    // as a scheduled security confirmation once the digital signature is ready.
                    var responsePacket2 = SignResponse(responsePacket1, signingKeyPair);

                    await Send(responsePacket2.ToByteArray(), CancellationToken).ConfigureAwait(false);
                    System.Threading.Interlocked.Increment(ref ntpSignedResponsesSent);

                }

            }
            else
            {
                System.Threading.Interlocked.Increment(ref ntpRequestsInvalid);
                DebugX.Log($"Invalid NTP request from {RemoteEndPoint}: {errorResponse}");
            }

        }

        #endregion

        #region (private) AnswerNTPv5Async(Send, Datagram, ReceivedAt, ReceivedAtTime, ReceivedAtTicks, RemoteEndPoint, OverChannel, CancellationToken)

        /// <summary>
        /// Answer an NTPv5 request as <see cref="NTPv5Responder"/> has it, or not at all.
        /// </summary>
        /// <param name="OverChannel">Whether it came over SSH or TLS, whose channel authenticates and protects it: then a server of NTS alone answers it in plain as well.</param>
        private async Task AnswerNTPv5Async(Func<Byte[], CancellationToken, Task>  Send,
                                            Byte[]                                 Datagram,
                                            UInt64                                 ReceivedAt,
                                            DateTime                               ReceivedAtTime,
                                            Int64                                  ReceivedAtTicks,
                                            EndPoint                               RemoteEndPoint,
                                            Boolean                                OverChannel,
                                            CancellationToken                      CancellationToken)
        {

            // Read once, as for NTPv4: a Redescribe in between must not mix two descriptions.
            var described     = clockDescription;

            // The store, where the mode is served at all: to everyone, or under AuthenticatedOnly
            // to requests of NTS alone - which the exchange below decides per request.
            var interleaving  = InterleavedTimestamps is { Policy: not InterleavedModePolicy.Disabled } store
                                    ? store
                                    : null;

            // § 7.9: the monotonic clock as it read at reception, counted from its epoch.
            var monotonic     = NTPv5Packet.ToTimestamp64(TimeProvider.GetElapsedTime(ntpv5MonotonicStart, ReceivedAtTicks));

            InterleavedExchange? interleavedExchange = null;

            var authenticatedRequest = false;

            System.Threading.Interlocked.Increment(ref ntpv5RequestsReceived);

            var outcome       = NTPv5Responder.TryRespond(
                                    Datagram,
                                    ReceivedAtTime,
                                    new NTPv5ServerClock(
                                        Stratum:         described.Stratum,
                                        RootDelay:       described.RootDelay,
                                        RootDispersion:  described.RootDispersion,
                                        Synchronized:    IsSynchronized(described),
                                        Precision:       ClockPrecisionExponent,

                                        // § 10: the Poll of a response is the shortest interval
                                        // this server allows, the same for every client - which
                                        // is the rate limiter's, where there is one, and no limit
                                        // at all where there is none.
                                        MinimumPoll:     (SByte) (RateLimiter?.KissPollExponent ?? 0)
                                    ) {
                                        SupportedFlags       = NTPv5Flags.Unsynchronized    |
                                                               NTPv5Flags.AuthenticationNAK |
                                                               (interleaving is not null ? NTPv5Flags.InterleavedMode : NTPv5Flags.None),
                                        ReferenceIds         = described.NTPv5ReferenceIds,
                                        TimeSources          = described.NTPv5TimeSources,
                                        SecondaryTimescales  = described.NTPv5Timescales,
                                        ReferenceTimestamp   = NTPPacket.GetCurrentNTPTimestamp(ClockLastSynchronized.UtcDateTime),
                                        MonotonicEpochId     = NTPv5MonotonicEpochId,
                                        AnswersPlain         = PlainNTP || OverChannel
                                    },
                                    new NTPv5NTSService(masterKeys,
                                                        GetCurrentMasterKey,
                                                        TimeProvider,
                                                        MaxCookiesPerResponse),
                                    (request, authenticated) => {

                                        authenticatedRequest = authenticated;

                                        // § 10: the store is touched only by a client that asked
                                        // for the mode, so a basic client costs nothing here; and
                                        // under AuthenticatedOnly only by one whose NTS verified.
                                        if (interleaving is not null &&
                                            request.Flags.HasFlag(NTPv5Flags.InterleavedMode) &&
                                            RemoteEndPoint is IPEndPoint remoteIPEndPoint)
                                        {

                                            interleavedExchange = interleaving.BeginNTPv5Exchange(remoteIPEndPoint.Address,
                                                                                                  ReceivedAt,
                                                                                                  request.ServerCookie,
                                                                                                  TimeProvider,
                                                                                                  Authenticated: authenticated);

                                            if (interleavedExchange is not null)
                                                return new NTPv5Exchange(ReceiveTimestamp:           interleavedExchange.ReceiveTimestamp,
                                                                         TransmitTimestamp:          interleavedExchange.TransmitTimestamp,
                                                                         ServerCookie:               interleavedExchange.ReceiveTimestamp,
                                                                         Interleaved:                interleavedExchange.IsInterleaved,
                                                                         MonotonicReceiveTimestamp:  monotonic);

                                        }

                                        return new NTPv5Exchange(ReceiveTimestamp:           ReceivedAt,
                                                                 TransmitTimestamp:          NTPPacket.GetCurrentNTPTimestamp(TimeProvider),
                                                                 MonotonicReceiveTimestamp:  monotonic);

                                    },
                                    // White paper "Secure Time Synchronization" § 2.3, as for
                                    // NTPv4: with the key asked for while it is valid, or none.
                                    SigningKeyFor,
                                    out var response,
                                    out var secondResponse,
                                    out var errorResponse
                                );

            if (outcome is not NTPv5RequestOutcome.Answered
                       and not NTPv5RequestOutcome.AuthenticationNAK || response is null)
            {

                // Only what the client got wrong is an invalid request; an unsynchronized clock
                // is this server's own state, and a server of NTS alone ignores plain requests.
                if (outcome is NTPv5RequestOutcome.Invalid
                            or NTPv5RequestOutcome.NotARequest
                            or NTPv5RequestOutcome.OtherDraft
                            or NTPv5RequestOutcome.NotAuthenticated)
                    System.Threading.Interlocked.Increment(ref ntpRequestsInvalid);

                if (outcome is NTPv5RequestOutcome.PlainNotServed)
                    System.Threading.Interlocked.Increment(ref ntpPlainRequestsIgnored);

                DebugX.Log($"NTPv5 request from {RemoteEndPoint} not answered ({outcome}): {errorResponse}");
                return;

            }

            if (outcome is NTPv5RequestOutcome.AuthenticationNAK)
                DebugX.Log($"NTPv5 request from {RemoteEndPoint} answered with an Authentication NAK: {errorResponse}");

            var beforeSend = TimeProvider.GetUtcNow().UtcDateTime;

            await Send(response, CancellationToken).ConfigureAwait(false);

            // What the next interleaved response to this client will carry: when this one left.
            // The reading right before the send or the write: in a channel, SSH or TLS, as
            // section 10.6 of the white paper "NTS Key Establishment over SSH" has it, and on UDP
            // as for NTPv4 above.
            interleavedExchange?.RecordTransmission(NTPPacket.GetCurrentNTPTimestamp(beforeSend));

            System.Threading.Interlocked.Increment(ref ntpResponsesSent);
            System.Threading.Interlocked.Increment(ref ntpv5ResponsesSent);

            if (meter is { MeasuresResponses: true } listenedTo)
                listenedTo.Answered(TimeProvider.GetElapsedTime(ReceivedAtTicks));

            // The flags of the header as sent (§ 6: octets 14 and 15), which say what this
            // response was, rather than what was asked for.
            var sentFlags = (NTPv5Flags) System.Buffers.Binary.BinaryPrimitives.ReadUInt16BigEndian(response.AsSpan(14, 2));

            if (outcome is NTPv5RequestOutcome.AuthenticationNAK)
                System.Threading.Interlocked.Increment(ref ntpv5AuthenticationNAKsSent);

            else if (authenticatedRequest)
                System.Threading.Interlocked.Increment(ref ntpv5AuthenticatedResponsesSent);

            if (sentFlags.HasFlag(NTPv5Flags.InterleavedMode))
                System.Threading.Interlocked.Increment(ref ntpv5InterleavedResponsesSent);

            // As for NTPv4: signed once the first response, the measurement, has gone.
            if (secondResponse?.Invoke() is Byte[] signed)
            {
                await Send(signed, CancellationToken).ConfigureAwait(false);
                System.Threading.Interlocked.Increment(ref ntpSignedResponsesSent);
            }

        }


        #endregion

        #region (private static) IsSynchronized(Description)

        /// <summary>
        /// Whether the described clock is fit to synchronize to, in the terms of NTPv4: a leap
        /// indicator other than 3, the alarm condition, and a stratum from 1 to 15, since 0 is
        /// a kiss and 16 unsynchronized (RFC 5905 § 7.3). NTPv5 says the same in its
        /// Unsynchronized flag.
        /// </summary>
        private static Boolean IsSynchronized(ClockDescription Description)

            => Description.LeapIndicator != 3 &&
               Description.Stratum is >= 1 and <= 15;

        #endregion

        #region (private) AdvertisesNTPv5To(RequestPacket, OverChannel)

        /// <summary>
        /// draft-ietf-ntp-ntpv5-10 § 12: whether the response to this NTPv4 request echoes the
        /// reference timestamp that asks whether the server speaks NTPv5 - a plain client
        /// request carrying the draft's magic, to a server that answers NTPv5 in plain: on UDP
        /// where it answers plain requests at all, and over SSH or TLS always, where it does.
        /// </summary>
        /// <remarks>
        /// Not to a request of NTS: § 12 has the magic used only where no other negotiation is,
        /// and for NTS the key exchange is it. Nor to one of the final magic, which asks for the
        /// RFC this draft is not.
        /// </remarks>
        private Boolean AdvertisesNTPv5To(NTPPacket  RequestPacket,
                                          Boolean    OverChannel)

            => NTPv5 != NTPv5Support.Disabled &&
               (PlainNTP || OverChannel) &&
               RequestPacket.VN                 == 4 &&
               RequestPacket.Mode               == 3 &&
               RequestPacket.ReferenceTimestamp == NTPv5Draft.NegotiationMagic &&
              !RequestPacket.Extensions.Any(extension => extension.Type is ExtensionTypes.UniqueIdentifier
                                                                        or ExtensionTypes.NTSCookie
                                                                        or ExtensionTypes.NTSCookiePlaceholder
                                                                        or ExtensionTypes.AuthenticatorAndEncrypted);

        #endregion


        #region (private) BuildResponseHeader(RequestPacket, Extensions, ...)

        /// <summary>
        /// The RFC 5905 § 7.3 header common to every response, plain or NTS-protected, so both
        /// describe this server's clock the same way.
        /// </summary>
        private NTPPacket BuildResponseHeader(NTPPacket                  RequestPacket,
                                              IEnumerable<NTPExtension>  Extensions,
                                              InterleavedExchange        Exchange,
                                              Boolean                    OverChannel   = false)
        {

            // Read once: a Redescribe in between must not leave this response with the stratum
            // of one description and the reference of the next.
            var described = clockDescription;

            return new (

                   LI:                   described.LeapIndicator,
                   // RFC 5905 § 9.2: the answer carries the version of the request, so an
                   // NTPv3 client is not handed a version it did not ask for.
                   VN:                   RequestPacket.VN is >= 1 and <= 4
                                             ? RequestPacket.VN
                                             : (Byte) 4,
                   Mode:                 4, // Server
                   Stratum:              described.Stratum,
                   Poll:                 RequestPacket.Poll,

                   // This server's own clock resolution, not the client's. Echoing the
                   // request's precision reported the client's clock back to it as though it
                   // described the server's.
                   Precision:            ClockPrecisionExponent,

                   RootDelay:            ToShortFormat(described.RootDelay),
                   RootDispersion:       ToShortFormat(described.RootDispersion),
                   ReferenceIdentifier:  described.ReferenceIdentifier,

                   // When the clock was last set, per § 7.3 — not the moment of this reply,
                   // which said nothing about synchronization at all. Except where the client
                   // asked in it whether NTPv5 is spoken here, and the echo is the answer.
                   ReferenceTimestamp:   AdvertisesNTPv5To(RequestPacket, OverChannel)
                                             ? NTPv5Draft.NegotiationMagic
                                             : NTPPacket.GetCurrentNTPTimestamp(ClockLastSynchronized.UtcDateTime),

                   // All three come from the exchange, because RFC 9769 makes them a set: which
                   // timestamp is echoed as the origin is the only signal telling the client
                   // whether the transmit timestamp beside it belongs to this response or to
                   // the one before it.
                   OriginateTimestamp:   Exchange.OriginTimestamp,
                   ReceiveTimestamp:     Exchange.ReceiveTimestamp,
                   TransmitTimestamp:    Exchange.TransmitTimestamp,
                   Extensions:           Extensions,

                   Request:              RequestPacket

               );

        }

        #endregion

        #region Redescribe(Stratum = null, ReferenceIdentifier = null, RootDelay = null, RootDispersion = null, LeapIndicator = null)

        /// <summary>
        /// Describe this server's clock anew, while it runs: every response from now on reports
        /// the values given. A value left out is its default, as in the constructor - not the
        /// value it had - so that a call says the whole description and nothing of the one
        /// before it lingers.
        /// </summary>
        /// <remarks>
        /// A process that follows upstream servers learns a better stratum, reference, root
        /// delay and dispersion with every round, and a leap second to announce. Before this, a
        /// server took them only when it was made, and such a process made it anew for every
        /// change, and its listeners went down for a moment each time. The cookies a client
        /// holds stay valid either way, since they are sealed by the master keys, not by the
        /// description of the clock.
        /// </remarks>
        /// <param name="Stratum">The stratum, 1 by default.</param>
        /// <param name="ReferenceIdentifier">The reference, "LOCL" by default.</param>
        /// <param name="RootDelay">The round trip to the reference, zero by default.</param>
        /// <param name="RootDispersion">The largest error relative to the reference, by default the clock resolution and a millisecond.</param>
        /// <param name="LeapIndicator">The leap indicator, 0 by default.</param>
        /// <param name="NTPv5Sources">
        /// The sources this server takes its time from, with the reference IDs each reported
        /// in NTPv5, for the list of draft-ietf-ntp-ntpv5-10 § 7.4 that lets a client see a
        /// loop before it closes - none by default, so that the list holds this server alone.
        /// </param>
        /// <param name="NTPv5TimeSources">
        /// The time sources this server tells a client of who asks with a Time Sources Request
        /// (draft-ietf-ntp-ntpv5-10 § 7.5), for monitoring and debugging - by default none, and
        /// then the request is not answered at all: where a server gets its time from is not
        /// everybody's business unless its operator says so. An empty list answers it, with
        /// no source.
        /// </param>
        /// <param name="NTPv5Timescales">
        /// The timescales this server gives a Secondary Receive Timestamp in (draft-ietf-ntp-ntpv5-10
        /// § 7.10), each with its offset from UTC - for TAI 37 seconds since 2017 - or null for one
        /// it supports but cannot convert to now. UTC alone by default, and always: the server
        /// knows of no leap second table it could take the offset to TAI from by itself.
        /// </param>
        public void Redescribe(Byte?                                 Stratum              = null,
                               ReferenceIdentifier?                  ReferenceIdentifier  = null,
                               TimeSpan?                             RootDelay            = null,
                               TimeSpan?                             RootDispersion       = null,
                               Byte?                                 LeapIndicator        = null,
                               IEnumerable<NTPv5ReferenceIdSource>?  NTPv5Sources         = null,
                               IEnumerable<NTPv5TimeSource>?         NTPv5TimeSources     = null,
                               IReadOnlyDictionary<NTPv5Timescale, TimeSpan?>? NTPv5Timescales = null)
        {

            clockDescription = Described(Stratum,
                                         ReferenceIdentifier,
                                         RootDelay,
                                         RootDispersion,
                                         LeapIndicator,
                                         NTPv5Sources,
                                         NTPv5TimeSources,
                                         NTPv5Timescales);

        }

        #endregion

        #region NTPv5ReferenceIds

        /// <summary>
        /// draft-ietf-ntp-ntpv5-10 § 7.4: the list of reference IDs this server answers a
        /// Reference IDs Request with, its own <see cref="NTPv5ReferenceId"/> first.
        /// </summary>
        public NTPv5ReferenceIds NTPv5ReferenceIds
            => clockDescription.NTPv5ReferenceIds;

        #endregion

        #region NTPv5TimeSources

        /// <summary>
        /// draft-ietf-ntp-ntpv5-10 § 7.5: the time sources this server answers a Time Sources
        /// Request with, or null where it answers none - see <see cref="Redescribe"/>.
        /// </summary>
        public IReadOnlyList<NTPv5TimeSource>? NTPv5TimeSources
            => clockDescription.NTPv5TimeSources;

        #endregion

        #region (private) Described(Stratum, ReferenceIdentifier, RootDelay, RootDispersion, LeapIndicator, NTPv5Sources, NTPv5TimeSources)

        /// <summary>
        /// The description of the clock with the given values, and the defaults for those not
        /// given: what Norn is when nothing else is said - a server handing out the clock of its
        /// own machine, with no upstream of its own (see the constructor).
        /// </summary>
        private ClockDescription Described(Byte?                 Stratum,
                                           ReferenceIdentifier?  ReferenceIdentifier,
                                           TimeSpan?             RootDelay,
                                           TimeSpan?             RootDispersion,
                                           Byte?                 LeapIndicator,
                                           IEnumerable<NTPv5ReferenceIdSource>? NTPv5Sources,
                                           IEnumerable<NTPv5TimeSource>?        NTPv5TimeSources = null,
                                           IReadOnlyDictionary<NTPv5Timescale, TimeSpan?>? NTPv5Timescales = null)
        {

            // Two bits in the header: a larger value would not be reported as given, but as
            // whatever its lower bits are next to the version number.
            if (LeapIndicator > 3)
                throw new ArgumentOutOfRangeException(nameof(LeapIndicator), LeapIndicator, "A leap indicator is 0, 1, 2 or 3.");

            return new (Stratum              ?? 1,
                        ReferenceIdentifier  ?? NTP.ReferenceIdentifier.From("LOCL"),
                        RootDelay            ?? TimeSpan.Zero,
                        RootDispersion       ?? ClockResolution + TimeSpan.FromMilliseconds(1),
                        LeapIndicator        ?? 0,

                        // Combined here, once per description, rather than for every request.
                        Norn.NTPv5.NTPv5ReferenceIds.Of(NTPv5ReferenceId, NTPv5Sources),

                        // A copy, so that the list the caller keeps changing is not the one
                        // being answered from.
                        NTPv5TimeSources?.ToArray(),

                        // UTC is always one, at no offset: it is the timescale of the header.
                        NTPv5Timescales is null
                            ? NTPv5ServerClock.UTCOnly
                            : new Dictionary<NTPv5Timescale, TimeSpan?>(NTPv5Timescales) { [NTPv5Timescale.UTC] = TimeSpan.Zero });

        }

        #endregion


        #region TLSCertificate / TLSServerSubjectName

        /// <summary>
        /// The certificate NTS-KE over TLS shows, or null where it shows one it made itself,
        /// self-signed.
        /// </summary>
        public X509Certificate?  TLSCertificate
            => tlsIdentity.Certificate;

        /// <summary>
        /// The intermediate CA certificates presented after <see cref="TLSCertificate"/>, if any.
        /// </summary>
        public IReadOnlyList<X509Certificate>  TLSCertificateChain
            => tlsIdentity.CertificateChain;

        /// <summary>
        /// The name NTS-KE over TLS goes by, or null.
        /// </summary>
        public String?           TLSServerSubjectName
            => tlsIdentity.SubjectName;

        #endregion

        #region RenewTLSIdentity(Certificate, PrivateKey, SubjectName = null, CertificateChain = null)

        /// <summary>
        /// Show another certificate in NTS-KE over TLS, while the server runs: every key
        /// exchange that begins from now on is made under it, one under way ends under the
        /// one it began with. Null for both is a certificate the server makes itself,
        /// self-signed, once for this call, as in the constructor.
        /// </summary>
        /// <remarks>
        /// A certificate is renewed before it expires - every 60 days, where it comes from an
        /// ACME CA - and a server had to be made anew for it before: its listeners went down
        /// for a moment, and a key exchange under way with them. The cookies a client holds
        /// stay valid either way: they are sealed by the master keys, not by the certificate.
        /// </remarks>
        /// <param name="Certificate">The leaf certificate to show.</param>
        /// <param name="PrivateKey">Its private key (ECDSA P-256/P-384/P-521, RSA, Ed25519, or Ed448).</param>
        /// <param name="SubjectName">The name the server goes by.</param>
        /// <param name="CertificateChain">Optional intermediate CA certificates presented after the leaf certificate.</param>
        /// <exception cref="ArgumentException">Only one of certificate and key given, or a key that is not the certificate's: no handshake could succeed under them, and the identity before stays.</exception>
        public void RenewTLSIdentity(X509Certificate?               Certificate,
                                     AsymmetricKeyParameter?        PrivateKey,
                                     String?                        SubjectName        = null,
                                     IEnumerable<X509Certificate>?  CertificateChain   = null)
        {

            tlsIdentity = Identity(Certificate,
                                   PrivateKey,
                                   SubjectName,
                                   CertificateChain);

        }

        #endregion

        #region (private) Identity(Certificate, PrivateKey, SubjectName, CertificateChain)

        /// <summary>
        /// The TLS identity of the given values - a certificate with the key that belongs to it,
        /// or neither.
        /// </summary>
        private TLSIdentity Identity(X509Certificate?               Certificate,
                                     AsymmetricKeyParameter?        PrivateKey,
                                     String?                        SubjectName,
                                     IEnumerable<X509Certificate>?  CertificateChain)
        {

            if ((Certificate is null) != (PrivateKey is null))
                throw new ArgumentException("A TLS certificate and its private key are given together, or neither of them.");

            if (Certificate is not null &&
                PrivateKey  is not null)
            {

                NTSKE_TLSService.ValidatePrivateKey(PrivateKey);

                // The certificate's public key has to match this private key.
                // Otherwise the server signs its handshake with a key the certificate does not
                // name, and every client - rightly - breaks the handshake off.
                if (!PrivateKeyMatchesCertificate(Certificate, PrivateKey))
                    throw new ArgumentException("The private key given is not the one of the TLS certificate given.",
                                                nameof(PrivateKey));

                var chain = CertificateChain?.ToArray() ?? [];

                if (chain.Any(cert => cert is null))
                    throw new ArgumentException("TLS certificate chain must not contain null entries.",
                                                nameof(CertificateChain));

                return new (Certificate, PrivateKey, SubjectName, Certificate, PrivateKey, chain);

            }

            if (CertificateChain is not null && CertificateChain.Any())
                throw new ArgumentException("A TLS certificate chain cannot be provided without a leaf certificate and private key.",
                                            nameof(CertificateChain));

            if (!NTSKEOverTLS && !NTPOverTLSPort.HasValue)
                return new (null, null, SubjectName, null, null, []);

            // Without a certificate of its own, the server shows one made self-signed here,
            // once for this identity rather than on every accepted TCP connection: no ECDSA
            // key generation per connection for anybody to make it do, and the same
            // certificate in every handshake.
            var (selfSigned, selfSignedKey) = NTSKE_TLSService.GenerateSelfSignedServerCertificate(
                                                  SubjectName.IsNotNullOrEmpty()
                                                      ? $"CN={SubjectName}"
                                                      : "CN=ntpKE.example.org",
                                                  SubjectName.IsNotNullOrEmpty()
                                                      ? [ SubjectName ]
                                                      : [ "ntpKE1.example.org", "ntpKE2.example.org" ],
                                                  TimeProvider
                                              );

            return new (null, null, SubjectName, selfSigned, selfSignedKey, []);

        }

        private static Boolean PrivateKeyMatchesCertificate(X509Certificate         Certificate,
                                                            AsymmetricKeyParameter  PrivateKey)
        {

            var publicKey = Certificate.GetPublicKey();

            return (PrivateKey, publicKey) switch {
                (ECPrivateKeyParameters      ecPriv,      ECPublicKeyParameters      ecPub)
                    => ecPub.Q.Normalize().Equals(ecPriv.Parameters.G.Multiply(ecPriv.D).Normalize()),

                (RsaPrivateCrtKeyParameters  rsaCrt,      RsaKeyParameters           rsaPub) when !rsaPub.IsPrivate
                    => rsaPub.Modulus.Equals(rsaCrt.Modulus) &&
                       rsaPub.Exponent.Equals(rsaCrt.PublicExponent),

                (RsaKeyParameters            rsaPriv,     RsaKeyParameters           rsaPub) when !rsaPub.IsPrivate
                    => rsaPub.Modulus.Equals(rsaPriv.Modulus) &&
                       Org.BouncyCastle.Math.BigInteger.Two.
                           ModPow(rsaPub.Exponent.Multiply(rsaPriv.Exponent), rsaPub.Modulus).
                           Equals(Org.BouncyCastle.Math.BigInteger.Two),

                (Ed25519PrivateKeyParameters ed25519Priv, Ed25519PublicKeyParameters ed25519Pub)
                    => ed25519Priv.GeneratePublicKey().GetEncoded().AsSpan().SequenceEqual(ed25519Pub.GetEncoded()),

                (Ed448PrivateKeyParameters   ed448Priv,   Ed448PublicKeyParameters   ed448Pub)
                    => ed448Priv.GeneratePublicKey().GetEncoded().AsSpan().SequenceEqual(ed448Pub.GetEncoded()),

                _   => false
            };

        }

        /// <summary>
        /// The certificate NTS-KE over TLS shows, its key and its name, as one: a connection
        /// reads them at once, so that none is of one identity and another of the next.
        /// Certificate and PrivateKey are the ones given, or null; ShownCertificate and
        /// ShownPrivateKey what a handshake is made under - the ones given, or the
        /// self-signed ones made for this identity.
        /// </summary>
        private sealed record TLSIdentity(X509Certificate?                Certificate,
                                          AsymmetricKeyParameter?         PrivateKey,
                                          String?                         SubjectName,
                                          X509Certificate?                ShownCertificate,
                                          AsymmetricKeyParameter?         ShownPrivateKey,
                                          IReadOnlyList<X509Certificate>  CertificateChain);

        #endregion

        #region (private) Clock reporting helpers

        /// <summary>
        /// The Precision field of RFC 5905 § 7.3: a signed exponent, so that 2^Precision is the
        /// clock's resolution in seconds.
        /// </summary>
        private SByte ClockPrecisionExponent
            => ToPrecisionExponent(ClockResolution);

        internal static SByte ToPrecisionExponent(TimeSpan ClockResolution)
        {

            var seconds  = ClockResolution.TotalSeconds;
            var exponent = Math.Floor(Math.Log2(seconds));

            // Clamped to the range the field can express; a resolution outside it says the
            // measurement went wrong, not that the clock is extraordinary.
            return (SByte) Math.Clamp(exponent, -32, 0);

        }


        /// <summary>
        /// Convert to the 32-bit 16.16 fixed-point "short format" of RFC 5905 § 6, used by the
        /// Root Delay and Root Dispersion fields. Rounded up, never down: both go into the root
        /// distance, a bound of the error a client may expect, and a bound made smaller on the
        /// way is no bound - 30 ms are 1967 of 65536, not 1966, and 100 ns are 1, not none.
        /// Counted in ticks, so that a value of whole units stays exactly that. Saturates rather
        /// than wrapping: a value too large to express should read as "very uncertain", not as
        /// a small one.
        /// </summary>
        internal static UInt32 ToShortFormat(TimeSpan Value)
        {

            if (Value <= TimeSpan.Zero)
                return 0;

            // 65536 s are 2^32 units, one more than the field holds. Checked first so that the
            // product below stays far from the end of an Int64, not because it is the bound.
            if (Value.Ticks >= 65536L * TimeSpan.TicksPerSecond)
                return UInt32.MaxValue;

            // The bound is the rounded value: the last 152 ticks under 65536 s round up to 2^32
            // as well, and cast as they are they would wrap round to 0 - a perfect clock.
            var units = (Value.Ticks * 65536L + TimeSpan.TicksPerSecond - 1) / TimeSpan.TicksPerSecond;

            return units > UInt32.MaxValue
                       ? UInt32.MaxValue
                       : (UInt32) units;

        }

        #endregion

        #region (private) TryBuildRateKiss(Datagram, Length, out Response)

        /// <summary>
        /// Build the "RATE" Kiss-o'-Death of RFC 5905 § 7.4 for a request the rate limiter
        /// refused, straight from the unparsed datagram.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Straight from the datagram because the parse is what the limiter is saving. Only four
        /// things are read out of it, and all four are needed for the kiss to be usable rather
        /// than merely well-formed.
        /// </para>
        /// <para>
        /// The origin timestamp is the load-bearing one. RFC 8633 § 5.4: "a client MUST only
        /// accept a KoD packet if it has a valid origin timestamp" — the same test that protects
        /// an ordinary response from being spoofed protects the client from a forged demand to
        /// back off, so a kiss that does not echo the request is a kiss a conformant client is
        /// right to ignore.
        /// </para>
        /// <para>
        /// The Unique Identifier is the same argument one layer up. An NTS client discards
        /// anything that does not echo its identifier, so without it the kiss reaches exactly the
        /// clients that authenticate nothing. Finding it costs a walk over the extension fields
        /// and no cryptography, and only happens on the rare packet that is actually answered
        /// with a kiss.
        /// </para>
        /// <para>
        /// What this cannot do is authenticate the kiss: the S2C key lives inside the cookie, and
        /// unsealing that is precisely the work being declined. So the kiss is unauthenticated,
        /// like RFC 8915 § 5.7's NTS NAK, and a client should treat it the way § 5.4 says to
        /// treat any KoD — as a hint to back off within limits it sets itself, never as an
        /// instruction it follows to the letter.
        /// </para>
        /// </remarks>
        private Boolean TryBuildRateKiss(Byte[]                          Datagram,
                                         Int32                           Length,
                                         [NotNullWhen(true)] out Byte[]? Response)
        {

            Response = null;

            if (RateLimiter is null || Length < 48)
                return false;

            var version  = (Byte) ((Datagram[0] >> 3) & 0x07);
            var mode     = (Byte)  (Datagram[0]       & 0x07);

            // Only a client request draws a kiss. Answering a mode this server does not serve —
            // or a broadcast — would be a packet sent for no reason at all.
            if (mode != 3 || version is < 1 or > 4)
                return false;

            var clientTransmit = 0UL;

            for (var i = 0; i < 8; i++)
                clientTransmit = (clientTransmit << 8) | Datagram[40 + i];

            var extensions = new List<NTPExtension>();
            var uniqueId   = FindUniqueIdentifier(Datagram, Length);

            if (uniqueId is not null)
                extensions.Add(new UniqueIdentifierExtension(uniqueId));

            var now = NTPPacket.GetCurrentNTPTimestamp(TimeProvider);

            Response = new NTPPacket(

                           LI:                   0,
                           VN:                   version,
                           Mode:                 4, // Server
                           Stratum:              0, // Kiss-o'-Death

                           // The rate this server is willing to serve, as the poll exponent a
                           // client should move to. § 7.4 leaves the value to the server and
                           // RFC 8633 § 5.4 leaves the response to the client; this is the
                           // honest number, which is the most either can ask for.
                           Poll:                 RateLimiter.KissPollExponent,

                           Precision:            ClockPrecisionExponent,
                           RootDelay:            0,
                           RootDispersion:       0,
                           ReferenceIdentifier:  NTP.ReferenceIdentifier.From("RATE"),
                           ReferenceTimestamp:   0,
                           OriginateTimestamp:   clientTransmit,
                           ReceiveTimestamp:     now,
                           TransmitTimestamp:    now,
                           Extensions:           extensions

                       ).ToByteArray();

            return true;

        }

        #endregion

        #region (private static) FindUniqueIdentifier(Datagram, Length)

        /// <summary>
        /// Find the RFC 8915 § 5.3 Unique Identifier in an unparsed datagram, or null if there
        /// is nothing there that convincingly is one.
        /// </summary>
        /// <remarks>
        /// A deliberately incurious walk over the RFC 7822 extension field chain. Anything that
        /// does not add up — a length that is not a positive multiple of four, a field running
        /// past the end of the datagram, an identifier shorter than the 32 octets § 5.3 requires
        /// — ends the walk rather than raising anything, because the caller has already decided
        /// this packet is not worth work and an absent identifier is a perfectly good answer.
        /// </remarks>
        private static Byte[]? FindUniqueIdentifier(Byte[]  Datagram,
                                                    Int32   Length)
        {

            var offset = 48;

            while (offset + 4 <= Length)
            {

                var type          = (UInt16) ((Datagram[offset]     << 8) | Datagram[offset + 1]);
                var fieldLength   = (UInt16) ((Datagram[offset + 2] << 8) | Datagram[offset + 3]);

                if (fieldLength < 4 ||
                    fieldLength % 4 != 0 ||
                    offset + fieldLength > Length)
                {
                    return null;
                }

                if (type == (UInt16) ExtensionTypes.UniqueIdentifier)
                {

                    var bodyLength = fieldLength - 4;

                    if (bodyLength < 32 || bodyLength > 64)
                        return null;

                    return Datagram[(offset + 4)..(offset + fieldLength)];

                }

                offset += fieldLength;

            }

            return null;

        }

        #endregion

        /// <summary>
        /// Build an NTS NAK, as RFC 8915 §5.7 prescribes for a request whose cookie cannot be
        /// validated or whose authenticator does not verify: a Kiss-o'-Death packet (RFC 5905
        /// §7.4, stratum 0) carrying the kiss code "NTSN".
        ///
        /// The client's Unique Identifier is echoed so the client can match the NAK to the
        /// request that caused it. No NTS Cookie and no NTS Authenticator extension field may
        /// appear — the server has no validated key with which to produce one.
        /// </summary>
        private NTPPacket BuildNTSNAK(NTPPacket            RequestPacket,
                                      InterleavedExchange  Exchange,
                                      String               ErrorMessage)
        {

            var extensions  = new List<NTPExtension>();
            var uniqueId    = RequestPacket.UniqueIdentifier();

            // Echo only plausible RFC 8915 § 5.3 Unique Identifiers (32–64 octets) so an
            // unauthenticated caller cannot inflate a NAK with an oversized Unique Identifier.
            if (uniqueId is { Length: >= 32 and <= 64 })
                extensions.Add(new UniqueIdentifierExtension(uniqueId));

            return new NTPPacket(

                       LI:                     0,
                       VN:                     4,
                       Mode:                   4, // Server
                       Stratum:                0, // Kiss-o'-Death
                       Poll:                   RequestPacket.Poll,
                       Precision:              RequestPacket.Precision,
                       RootDelay:              0,
                       RootDispersion:         0,
                       ReferenceIdentifier:    ReferenceIdentifier.From("NTSN"),
                       ReferenceTimestamp:     0,
                       // A refusal still has to keep the RFC 9769 bookkeeping honest: the
                       // receive timestamp saved for this exchange is the one the client was
                       // actually shown, or a later interleaved request echoing it would be
                       // answered from a timestamp that never went out.
                       OriginateTimestamp:     Exchange.OriginTimestamp,
                       ReceiveTimestamp:       Exchange.ReceiveTimestamp,
                       TransmitTimestamp:      Exchange.TransmitTimestamp,
                       Extensions:             extensions,

                       Request:                RequestPacket,
                       ResponseBytes:          null,
                       ErrorMessage:           ErrorMessage

                   );

        }


        private NTPPacket BuildResponse(NTPPacket            RequestPacket,
                                        InterleavedExchange  Exchange,
                                        Boolean              SignedResponseRequested = false,
                                        Boolean              OverSSH                 = false)
        {

            // Single pass over the request extensions instead of repeated LINQ traversals.
            var hasNtsExtension        = false;
            var clearUniqueIdCount     = 0;
            Byte[]? firstUniqueId      = null;
            var clearCookieCount       = 0;
            NTSCookieExtension? n1     = null;
            var hasAuthenticator       = false;

            foreach (var extension in RequestPacket.Extensions)
            {

                if (extension.Type is ExtensionTypes.UniqueIdentifier
                                   or ExtensionTypes.NTSCookie
                                   or ExtensionTypes.NTSCookiePlaceholder
                                   or ExtensionTypes.AuthenticatorAndEncrypted)
                {
                    hasNtsExtension = true;
                }

                if (extension.Type == ExtensionTypes.UniqueIdentifier)
                {
                    firstUniqueId ??= extension.Value;
                    if (!extension.Encrypted)
                        clearUniqueIdCount++;
                }
                else if (extension.Type == ExtensionTypes.NTSCookie)
                {
                    n1 ??= extension as NTSCookieExtension;
                    if (!extension.Encrypted)
                        clearCookieCount++;
                }

                if (extension is AuthenticatorAndEncryptedExtension)
                    hasAuthenticator = true;

            }

            // A request carrying no NTS extension field at all is a plain NTPv4 request and
            // must be answered as one. RFC 8915 § 5.7's NTS NAK is for a request that *tried*
            // to use NTS and failed; returning a Kiss-o'-Death to a client that never asked for
            // NTS tells it this server is unusable, and a plain NTP client — chronyd without
            // the "nts" option, for one — will drop the server entirely.
            if (!hasNtsExtension)
                return BuildResponseHeader(RequestPacket, [], Exchange, OverSSH);

            // RFC 8915 § 5.3 / § 5.7: every NTS-protected request MUST carry a Unique Identifier
            // extension field of at least 32 octets in the clear.
            if (clearUniqueIdCount != 1 ||
                firstUniqueId is null   ||
                firstUniqueId.Length < 32)
            {
                return BuildNTSNAK(RequestPacket, Exchange, "The request must carry a valid Unique Identifier (>= 32 octets)!");
            }

            if (n1 is null)
                return BuildNTSNAK(RequestPacket, Exchange, "Invalid NTS cookie!");

            // Unsealing authenticates the cookie under this server's master key and checks
            // it against that key's validity window, so a forged or expired cookie fails here.
            // NTPRequest.TryParse has done that already, to find the key the authenticator
            // was made with, and left the result on the extension. Unsealing it a second
            // time was the most expensive thing done per request, done twice. Only a cookie
            // that did not unseal there is looked at again, for the reason to put in the log.
            var ntsCookie = n1.Cookie;

            if (ntsCookie is null &&
                !NTSCookie.TryParse(n1.Value, masterKeys, out ntsCookie, out var errorResponse))
            {
                return BuildNTSNAK(RequestPacket, Exchange, "Invalid NTS cookie: " + errorResponse);
            }

            // A cookie of NTPv5 holds keys of another exporter context: none for NTPv4.
            if (ntsCookie.NextProtocol != NextProtocolNTPv4)
                return BuildNTSNAK(RequestPacket, Exchange, $"The NTS cookie was issued for next protocol {ntsCookie.NextProtocol}, not for NTPv4!");

            // RFC 8915 §5.7: a request carries exactly one cookie in the clear. With two, the
            // one the authenticator was checked under and the one answered here could differ.
            if (clearCookieCount != 1)
                return BuildNTSNAK(RequestPacket, Exchange, "The request must carry exactly one NTS cookie!");

            // RFC 8915 §5.7: the cookie alone proves nothing, as it crosses the network in the
            // clear and anyone who saw it can send it again. Only the authenticator shows that
            // the sender holds the C2S key. NTPRequest.TryParse yields the typed extension
            // only when it verified under this cookie's key; a missing one, or one that did
            // not verify, is answered with an NTS NAK and nothing else.
            if (!hasAuthenticator)
                return BuildNTSNAK(RequestPacket, Exchange, "The request is not authenticated!");


            // RFC 8915 §5.7: "The number of NTS Cookie extension fields included SHOULD be
            // equal to, and MUST NOT exceed, one plus the number of valid NTS Cookie
            // Placeholder extension fields included in the request." Replacing the cookie the
            // client just spent, plus one per placeholder, is what keeps its pool from draining.
            //
            // §5.5 makes a placeholder valid only when its body is the same length as a cookie,
            // so a client cannot inflate the response by sending oversized placeholders.
            // Matched on the wire type rather than the CLR type: placeholders arrive as the
            // NTSCookiePlaceholderExtension subclass when parsed here, but the client builds
            // them from the NTPExtension.NTSCookiePlaceholder factory, which returns the base
            // type. The type field is the same either way.
            var validPlaceholders = 0;
            foreach (var extension in RequestPacket.Extensions)
            {
                if (extension.Type == ExtensionTypes.NTSCookiePlaceholder &&
                    extension.Authenticated                               &&
                    extension.Value.Length == n1.Value.Length)
                {
                    validPlaceholders++;
                }
            }

            var numberOfCookies   = (UInt16) Math.Min(1 + validPlaceholders, MaxCookiesPerResponse);

            var extensions        = new List<NTPExtension>(SignedResponseRequested ? 3 : 2) {
                                        new UniqueIdentifierExtension(firstUniqueId)
                                    };

            if (SignedResponseRequested)
                extensions.Add(
                    new NTSSignedResponseAnnouncementExtension(IsScheduled: true)
                );

            var encryptedExtensions = GetCurrentMasterKey().
                                          GenerateNTSCookieExtensions(
                                              NumberOfCookies:  numberOfCookies,
                                              C2SKey:           ntsCookie.C2SKey,
                                              S2CKey:           ntsCookie.S2CKey,
                                              AEADAlgorithm:    ntsCookie.AEADAlgorithm,
                                              TimeProvider:     TimeProvider
                                          );

            var response1 = BuildResponseHeader(RequestPacket, extensions, Exchange, OverSSH);

            var adLength  = 48;
            for (var i = 0; i < extensions.Count; i++)
                adLength += extensions[i].Length;

            var ptLength  = 0;
            foreach (var ext in encryptedExtensions)
                ptLength += ext.Length;

            Byte[]? rentedAd = null;
            Byte[]? rentedPt = null;

            Span<Byte> adSpan = adLength <= 512
                                    ? stackalloc Byte[adLength]
                                    : (rentedAd = System.Buffers.ArrayPool<Byte>.Shared.Rent(adLength)).AsSpan(0, adLength);

            Span<Byte> ptSpan = ptLength <= 512
                                    ? stackalloc Byte[ptLength]
                                    : (rentedPt = System.Buffers.ArrayPool<Byte>.Shared.Rent(ptLength)).AsSpan(0, ptLength);

            try
            {

                response1.WriteHeaderTo(adSpan);
                var adOffset = 48;
                for (var i = 0; i < extensions.Count; i++)
                {
                    var ext = extensions[i];
                    ext.WriteTo(adSpan.Slice(adOffset, ext.Length));
                    adOffset += ext.Length;
                }

                var ptOffset = 0;
                foreach (var ext in encryptedExtensions)
                {
                    ext.WriteTo(ptSpan.Slice(ptOffset, ext.Length));
                    ptOffset += ext.Length;
                }

                extensions.Add(
                    AuthenticatorAndEncryptedExtension.Create(
                        NTSKey:          ntsCookie.S2CKey,
                        AssociatedData:  adSpan,
                        Plaintext:       ptSpan,
                        Nonce:           null,
                        // The cookie says which algorithm this session agreed on, and it is the only
                        // thing that does: the key exchange that decided it may have been days ago
                        // and on another machine.
                        AEADAlgorithm:   ntsCookie.AEADAlgorithm
                    )
                );

            }
            finally
            {
                CryptographicOperations.ZeroMemory(ptSpan);
                if (rentedAd is not null)
                    System.Buffers.ArrayPool<Byte>.Shared.Return(rentedAd);
                if (rentedPt is not null)
                    System.Buffers.ArrayPool<Byte>.Shared.Return(rentedPt);
            }

            return new NTPPacket(
                       response1,
                       Extensions: extensions
                   );

        }


        #region AddKeyPair   (KeyPair)

        /// <summary>
        /// Give this server another key pair to sign responses with, while it runs.
        /// </summary>
        /// <remarks>
        /// Nothing is switched by this, and nothing has to be: the key in use is the
        /// valid one that began last. A successor is added with its first day still to
        /// come - by <see cref="PublicKeyLeadTime"/> or more, so that clients learn of
        /// it in an NTS-KE before a response is signed with it - and takes over on that
        /// day. Several servers given the same keys change on the same day, and nobody
        /// has to tell them.
        /// </remarks>
        /// <param name="KeyPair">The key pair. Its id must not be 0, which is how a request asks for no key in particular.</param>
        /// <returns>False, when this server has a key pair of that id already.</returns>
        public Boolean AddKeyPair(KeyPair KeyPair)
        {

            if (KeyPair.Id == NTSRequestSignedResponseExtension.AnyKey)
                throw new ArgumentException($"A signing key must not have the id {NTSRequestSignedResponseExtension.AnyKey}: a request asks for no key in particular by it.",
                                            nameof(KeyPair));

            return keyPairs.TryAdd(KeyPair.Id, KeyPair);

        }

        #endregion

        #region RemoveKeyPair(KeyId)

        /// <summary>
        /// Take a key pair from this server: no response is signed with it any more, and
        /// its public key is not handed out any more.
        /// </summary>
        /// <remarks>
        /// A key that is past its last day needs no removing for that: it is neither
        /// signed with nor handed out. Removing is for the key that must go before its
        /// time, and for not keeping a private key longer than it is of use.
        /// </remarks>
        /// <param name="KeyId">The id of the key pair.</param>
        /// <returns>False, when this server has no key pair of that id.</returns>
        public Boolean RemoveKeyPair(UInt16 KeyId)

            => keyPairs.TryRemove(KeyId, out _);

        #endregion

        #region (private) CurrentKeyPairAt     (Timestamp)

        /// <summary>
        /// The key pair in use at the given time: of those valid then, the one that began
        /// last. A key without a first day counts as the oldest there is, so that any key
        /// with one succeeds it; between two that began together the higher id decides,
        /// so that it is the same key on every server and at every call.
        /// </summary>
        /// <param name="Timestamp">The time in question.</param>
        private KeyPair? CurrentKeyPairAt(DateTimeOffset Timestamp)

            => keyPairs.Values.
                        Where            (keyPair => keyPair.IsValidAt(Timestamp)).
                        OrderByDescending(keyPair => keyPair.NotBefore ?? DateTimeOffset.MinValue).
                        ThenByDescending (keyPair => keyPair.Id).
                        FirstOrDefault();

        #endregion

        #region (private) PublishedPublicKeysAt(Timestamp)

        /// <summary>
        /// The public keys an NTS-KE hands out at the given time: those of the keys that
        /// are valid then, and of those that will be within <see cref="PublicKeyLeadTime"/>.
        /// The key in use comes first.
        /// </summary>
        /// <param name="Timestamp">The time in question.</param>
        private IReadOnlyList<PublicKey> PublishedPublicKeysAt(DateTimeOffset Timestamp)
        {

            var current = CurrentKeyPairAt(Timestamp);

            return [.. keyPairs.Values.
                                Where            (keyPair => !(keyPair.NotAfter  < Timestamp) &&
                                                             !(keyPair.NotBefore > Timestamp + PublicKeyLeadTime)).
                                OrderByDescending(keyPair => keyPair.Id == current?.Id).
                                ThenBy           (keyPair => keyPair.NotBefore ?? DateTimeOffset.MinValue).
                                ThenBy           (keyPair => keyPair.Id).
                                Select           (keyPair => keyPair.ToPublicKey())];

        }

        #endregion

        #region (protected virtual) SigningKeyFor(KeyId)

        /// <summary>
        /// The key pair a response is signed with when the request asks for the given key:
        /// that key, if this server has it and it is valid now. Asked for no key in
        /// particular, it is the one in use now.
        /// </summary>
        /// <remarks>
        /// To be overridden by a server that keeps its keys elsewhere - and by a test
        /// that needs a server which signs with a key it was not asked for, which this
        /// one never does.
        /// </remarks>
        /// <param name="KeyId">The id of the key the request asks for.</param>
        protected virtual KeyPair? SigningKeyFor(UInt16 KeyId)
        {

            var now = TimeProvider.GetUtcNow();

            if (KeyId == NTSRequestSignedResponseExtension.AnyKey)
                return CurrentKeyPairAt(now);

            return keyPairs.TryGetValue(KeyId, out var keyPair) && keyPair.IsValidAt(now)
                       ? keyPair
                       : null;

        }

        #endregion


        private NTPPacket SignResponse(NTPPacket  NTPResponse,
                                       KeyPair    KeyPair)
        {

            var extensions = new List<NTPExtension>();
            extensions.AddRange(NTPResponse.Extensions);


            var response2 = new NTPPacket(
                                NTPResponse,
                                Extensions: extensions
                            ).ToByteArray();

            extensions.Add(
                NTSSignedResponseExtension.Sign(
                    KeyPair,
                    response2
                )
            );

            return new NTPPacket(
                       NTPResponse,
                       Extensions: extensions
                   );

        }

    }

}
