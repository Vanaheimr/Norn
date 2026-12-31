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

using System.Net.Sockets;
using System.Runtime.InteropServices;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.X509;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.Roughtime;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.CLI.Commands
{

    /// <summary>
    /// <c>norn serve</c> — run an NTS-protected NTP server until interrupted.
    /// </summary>
    public static class ServeCommand
    {

        public const String Usage = """
            Usage: norn serve [options]

              Run an NTS-KE and NTP server until interrupted.

            Options:
              --port <n>            NTP port to listen on (default: 123)
              --ke-port <n>         NTS-KE port to listen on (default: 4460)
              --tls-port <n>            Also serve NTP over TLS (BSI TR-03109-5) on this TCP port.
              --roughtime-port <n>      Also serve RFC 10049 Roughtime (UDP + TCP) on this port.
              --roughtime-keys <file>   Where to load/persist Roughtime long-term root keys (JSON,
                                        created on first start with 0600 permissions on Unix).
              --roughtime-suites <list> Comma-separated Roughtime suites (default: ed25519; e.g.
                                        ed25519,ed448,ml-dsa-65,ed25519+ml-dsa-65).
              --ntpv5                   Also answer NTPv5 (draft-ietf-ntp-ntpv5-10) over UDP,
                                    NTS-KE and NTP over TLS.
              --no-plain            Refuse plain NTP on UDP; answer authenticated NTS only.
              --listen <address>    Address to bind (default: 0.0.0.0; use :: for both families)
              --cert <file>         TLS certificate, PEM. Without one a fresh self-signed
                                    certificate is generated per connection, which no client
                                    can be told to trust in advance.
              --key <file>          The certificate's private key, PEM. Required with --cert.
              --signing-key <file>  ECDSA private key (P-256, P-384 or P-521, PEM) for signed
                                    responses (Secure Time Sync § 2.3).
              --signing-key-id <n>  Numeric key id for --signing-key (default: 1).
              --advertise <host>    Host name to put in the NTPv4 Server Negotiation record,
                                    for clients that reach this server under another name.
              --master-keys <f>     Where to persist the cookie master keys (default: none, so
                                    every restart invalidates every cookie in the field).
              --rate-limit <s>      Average seconds between answers per client address. Without
                                    this the server answers everything it can.
              --burst <n>           Requests one address may fire back to back (default: 8).
              --deny <networks>     Networks not to answer at all, separated by commas: an
                                    address, a network such as 10.0.0.0/8, or 'all'.
                                    Without --deny every address is answered.
              --allow <networks>    Networks to answer inside the denied ones; the most
                                    specific network decides. To serve only your own:
                                    --deny all --allow 10.0.0.0/8,2001:db8::/32
              --no-interleaved      Refuse the RFC 9769 interleaved mode.
              --auth-interleaved    Offer the interleaved mode only to authenticated clients.
              --stratum <n>         Stratum to report (default: 1).
              --refid <text>        Reference identifier to report (default: LOCL).
              --quiet               Do not print per-request logging.

            Under systemd:
              Started by a .socket unit, it answers on the sockets the unit hands over
              (LISTEN_FDS) instead of binding --port and --ke-port. A socket named with
              FileDescriptorName=ntp, nts-ke, ntp-over-tls or roughtime goes where its name
              says (roughtime accepts UDP and/or TCP sockets); one without a name of its own
              goes by its kind, UDP to NTP and TCP to NTS-KE.
              When NOTIFY_SOCKET is set (Type=notify), it sends READY=1 and STATUS=... once
              listening, keeps STATUS=... up to date, pings WATCHDOG=1 when WatchdogSec= is
              configured, and sends STOPPING=1 on shutdown. SIGTERM shuts it down as Ctrl-C does.

            Exit codes:
              0  the server ran and was shut down cleanly
              1  it could not start
              2  the command line could not be understood
            """;


        public static IEnumerable<String> ValuedOptions
            => [ "--port", "--ke-port", "--tls-port", "--roughtime-port", "--roughtime-keys", "--roughtime-suites",
                 "--listen", "--cert", "--key",
                 "--signing-key", "--signing-key-id", "--advertise", "--master-keys",
                 "--rate-limit", "--burst", "--allow", "--deny", "--stratum", "--refid" ];


        /// <summary>
        /// Run the server until the token is cancelled, Ctrl-C is pressed or SIGTERM arrives.
        /// </summary>
        /// <param name="Arguments">The command line.</param>
        /// <param name="Output">Where to say what it does.</param>
        /// <param name="CancellationToken">Stops the server.</param>
        /// <param name="SocketsHandedOver">Where the sockets systemd handed over come from (default: <see cref="SystemdSockets.FromEnvironment"/>).</param>
        /// <param name="Notify">Where systemd's <c>sd_notify</c> notifier comes from (default: <see cref="SystemdNotify.FromEnvironment"/>).</param>
        public static async Task<Int32> Run(CommandLine                 Arguments,
                                            Output                      Output,
                                            CancellationToken           CancellationToken,
                                            Func<SystemdSockets?>?      SocketsHandedOver   = null,
                                            Func<SystemdNotify?>?       Notify              = null)
        {

            #region Read the command line

            var quiet            = Arguments.Flag("--quiet");
            var noInterleaved    = Arguments.Flag("--no-interleaved");
            var authInterleaved  = Arguments.Flag("--auth-interleaved");
            var ntpv5            = Arguments.Flag("--ntpv5");
            var noPlain          = Arguments.Flag("--no-plain");
            var ntpPort          = Arguments.PortValue("--port");
            var kePort           = Arguments.PortValue("--ke-port");
            var tlsPort            = Arguments.PortValue("--tls-port");
            var roughtimePort      = Arguments.PortValue("--roughtime-port");
            var roughtimeKeysPath  = Arguments.Value("--roughtime-keys");
            var roughtimeSuitesArg = Arguments.Value("--roughtime-suites");
            var listen           = Arguments.Value("--listen");
            var certificatePath  = Arguments.Value("--cert");
            var keyPath          = Arguments.Value("--key");
            var signingKeyPath   = Arguments.Value("--signing-key");
            var signingKeyIdArg  = Arguments.Value("--signing-key-id");
            var advertise        = Arguments.Value("--advertise");
            var masterKeys       = Arguments.Value("--master-keys");
            var rateLimit        = Arguments.SecondsValue("--rate-limit");
            var burst            = Arguments.CountValue("--burst", 8);
            var allow            = Arguments.Value("--allow");
            var deny             = Arguments.Value("--deny");
            var stratum          = Arguments.CountValue("--stratum", 1);
            var refid            = Arguments.Value("--refid", "LOCL")!;

            Arguments.ThrowOnUnknownOptions();

            if (Arguments.Positionals.Count != 0)
                throw new UsageException($"'serve' takes no positional arguments, but got '{Arguments.Positionals[0]}'.");

            if (noInterleaved && authInterleaved)
                throw new UsageException("--no-interleaved and --auth-interleaved contradict each other.");

            if (certificatePath is not null != (keyPath is not null))
                throw new UsageException("--cert and --key go together; neither works without the other.");

            if (signingKeyIdArg is not null && signingKeyPath is null)
                throw new UsageException("--signing-key-id requires --signing-key.");

            var roughtimeSuites = new List<IRoughtimeSignatureSuite>();
            if (roughtimeSuitesArg is not null)
            {
                var names = roughtimeSuitesArg.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                if (names.Length == 0)
                    throw new UsageException("--roughtime-suites must name at least one suite.");

                foreach (var name in names)
                {
                    if (!RoughtimeSuites.TryGetByPublicKeyType(name, out var s))
                        throw new UsageException($"Unknown Roughtime suite '{name}'. Try 'norn roughtime --list-suites'.");
                    if (!roughtimeSuites.Contains(s))
                        roughtimeSuites.Add(s);
                }
            }
            else
            {
                roughtimeSuites.Add(RoughtimeSuites.Ed25519);
            }

            UInt16 signingKeyId = 1;

            if (signingKeyIdArg is not null &&
                (!UInt16.TryParse(signingKeyIdArg, out signingKeyId) || signingKeyId == 0))
            {
                throw new UsageException($"--signing-key-id must be between 1 and 65535, but was '{signingKeyIdArg}'.");
            }

            if (stratum is < 1 or > 15)
                throw new UsageException($"--stratum must be between 1 and 15, but was {stratum}.");

            if (refid.Length is 0 or > 4)
                throw new UsageException($"--refid is at most four characters, but was '{refid}'.");

            IPAddress? listenAddress = null;

            if (listen is not null &&
                (listenAddress = IPAddress.TryParse(listen)) is null)
            {
                throw new UsageException($"--listen needs an IP address, but was '{listen}'.");
            }

            if (allow is not null && deny is null)
                throw new UsageException($"--allow only matters inside networks that --deny denies, and every address is answered without one. " +
                                         $"To serve only {allow}: --deny all --allow {allow}");

            NTPAccessList accessList;

            try
            {
                accessList = new NTPAccessList(
                                 Allow:  allow is not null ? NTPAccessList.ParseNetworks(allow) : null,
                                 Deny:   deny  is not null ? NTPAccessList.ParseNetworks(deny)  : null
                             );
            }
            catch (Exception e) when (e is FormatException or ArgumentException)
            {
                throw new UsageException($"--allow/--deny: {e.Message}");
            }

            #endregion

            #region Take the sockets and notify channel systemd handed over, if it did

            SystemdSockets? systemd;

            try
            {
                systemd = SocketsHandedOver is not null
                              ? SocketsHandedOver()
                              : SystemdSockets.FromEnvironment();
            }
            catch (FormatException e)
            {
                Output.Error($"the sockets systemd handed over could not be taken: {e.Message}");
                return 1;
            }

            using var handedOver    = systemd;
            using var systemdNotify = Notify is not null
                                          ? Notify()
                                          : SystemdNotify.FromEnvironment();

            if (systemd?.SSH is not null)
            {
                Output.Error($"systemd handed over a socket named '{SystemdSockets.SSHName}', and 'serve' has no SSH listener to accept on it.");
                return 1;
            }

            #endregion

            #region Load the certificate and signing key, if named

            X509Certificate?               certificate       = null;
            IReadOnlyList<X509Certificate> certificateChain  = [];
            Org.BouncyCastle.Crypto.AsymmetricKeyParameter? privateKey = null;

            if (certificatePath is not null && keyPath is not null)
            {

                try
                {
                    (certificate, certificateChain) = ReadCertificateChain(certificatePath);
                    privateKey                      = ReadPrivateKey(keyPath);
                }
                catch (Exception e)
                {
                    Output.Error($"the certificate could not be loaded: {e.Message}");
                    return 1;
                }

            }

            else
                Output.Note("norn: no --cert given, so a fresh self-signed certificate is made " +
                            "for every connection. Usable for a first look; no client can be " +
                            "told to trust it in advance.");

            KeyPair? signingKeyPair = null;

            if (signingKeyPath is not null)
            {
                try
                {
                    signingKeyPair = ReadSigningKeyPair(signingKeyPath, signingKeyId);
                }
                catch (Exception e)
                {
                    Output.Error($"the signing key could not be loaded: {e.Message}");
                    return 1;
                }
            }

            #endregion

            await using var server = new NTSServer(

                             NTSKEPort:            kePort,
                             NTSPort:              ntpPort,
                             NTPOverTLSPort:       tlsPort,
                             KeyPair:              signingKeyPair,
                             ListenIPAddress:      listenAddress,
                             PlainNTP:             !noPlain,
                             NTPv5:                ntpv5 ? NTPv5Support.Draft : NTPv5Support.Disabled,

                             // Null unless asked for. The default writes rotating cookie master
                             // keys into masterKeys.json in whatever directory the tool happened
                             // to be run from, which is a surprising place for a secret to
                             // appear.
                             MasterKeysFilePath:   masterKeys,

                             ExternalURLs:         advertise is not null
                                                       ? [ URL.Parse($"udp://{advertise}:{PortOf(systemd?.NTP) ?? ntpPort ?? IPPort.NTP}") ]
                                                       : null,

                             TLSCertificate:       certificate,
                             TLSPrivateKey:        privateKey,
                             TLSCertificateChain:  certificateChain,

                             Stratum:              (Byte) stratum,
                             ReferenceIdentifier:  NTP.ReferenceIdentifier.From(refid),

                             InterleavedMode:      noInterleaved   ? InterleavedModePolicy.Disabled
                                                 : authInterleaved ? InterleavedModePolicy.AuthenticatedOnly
                                                                   : InterleavedModePolicy.Everyone,

                             RateLimiter:          rateLimit is not null
                                                       ? new NTPRateLimiter(
                                                             MinimumInterval:  rateLimit,
                                                             Burst:            burst
                                                         )
                                                       : null,

                             AccessList:           accessList,

                             InheritedNTPSockets:         systemd?.NTP,
                             InheritedNTSKESockets:       systemd?.NTSKE,
                             InheritedNTPOverTLSSockets:  systemd?.NTPOverTLS

                         );

            RoughtimeServer? roughtimeServer        = null;
            Boolean          roughtimeKeysCreated   = false;
            var              hasInheritedRoughtime  = (systemd?.RoughtimeUDP.Count ?? 0) > 0 ||
                                                      (systemd?.RoughtimeTCP.Count ?? 0) > 0;

            if (!hasInheritedRoughtime && roughtimePort is null && (roughtimeSuitesArg is not null || roughtimeKeysPath is not null))
                throw new UsageException("--roughtime-keys and --roughtime-suites require --roughtime-port (or systemd sockets named 'roughtime').");

            if (roughtimePort is not null || hasInheritedRoughtime)
            {

                IReadOnlyList<RoughtimeKeyPair> rtKeys;

                if (roughtimeKeysPath is not null)
                {
                    try
                    {
                        (rtKeys, roughtimeKeysCreated) = RoughtimeKeyStore.LoadOrCreate(roughtimeKeysPath, roughtimeSuites);
                    }
                    catch (Exception e)
                    {
                        Output.Error($"Roughtime key store '{roughtimeKeysPath}' could not be loaded: {e.Message}");
                        return 1;
                    }
                }
                else
                {
                    rtKeys = roughtimeSuites.Select(s => s.GenerateKeyPair()).ToArray();
                }

                roughtimeServer = new RoughtimeServer(
                                      RootKeys:             rtKeys,
                                      Port:                 roughtimePort,
                                      ListenAddress:        listenAddress?.ToString() is { Length: > 0 } ipText
                                                                ? System.Net.IPAddress.Parse(ipText)
                                                                : System.Net.IPAddress.Any,
                                      InheritedUdpSockets:  systemd?.RoughtimeUDP,
                                      InheritedTcpSockets:  systemd?.RoughtimeTCP
                                  );

            }

            await using var ownedRoughtime = roughtimeServer;

            try
            {
                await server.Start(CancellationToken);
                if (roughtimeServer is not null)
                    await roughtimeServer.StartAsync(CancellationToken);
            }
            catch (Exception e)
            {
                Output.Error($"the server could not start: {e.Message}");
                return 1;
            }

            Output.Line(server.InheritedNTSKESockets.Count > 0
                            ? $"NTS-KE  listening on {Endpoints(server.InheritedNTSKESockets)}/tcp, handed over by systemd"
                            : $"NTS-KE  listening on {server.ListenIPAddress}:{server.TCPPort}/tcp");
            Output.Line(server.InheritedNTPSockets.Count > 0
                            ? $"NTP     listening on {Endpoints(server.InheritedNTPSockets)}/udp, handed over by systemd"
                            : $"NTP     listening on {server.ListenIPAddress}:{server.UDPPort}/udp{(noPlain ? " (NTS only)" : "")}");

            if (server.InheritedNTPOverTLSSockets.Count > 0)
                Output.Line($"NTP over TLS listening on {Endpoints(server.InheritedNTPOverTLSSockets)}/tcp, handed over by systemd");
            else if (server.NTPOverTLSPort is not null)
                Output.Line($"NTP over TLS listening on {server.ListenIPAddress}:{server.NTPOverTLSPort}/tcp");

            if (roughtimeServer is not null)
            {
                if (roughtimeServer.InheritedUdpSockets.Count > 0 || roughtimeServer.InheritedTcpSockets.Count > 0)
                {
                    if (roughtimeServer.InheritedUdpSockets.Count > 0)
                        Output.Line($"Roughtime listening on {Endpoints(roughtimeServer.InheritedUdpSockets)}/udp, handed over by systemd");
                    if (roughtimeServer.InheritedTcpSockets.Count > 0)
                        Output.Line($"Roughtime listening on {Endpoints(roughtimeServer.InheritedTcpSockets)}/tcp, handed over by systemd");
                }
                else
                {
                    Output.Line($"Roughtime listening on {server.ListenIPAddress}:{roughtimeServer.UdpPort}/udp+tcp");
                }

                if (roughtimeKeysPath is not null)
                    Output.Line($"  Roughtime keys {(roughtimeKeysCreated ? "generated and saved to" : "loaded from")} {roughtimeKeysPath}");

                foreach (var key in roughtimeServer.RootKeys)
                    Output.Line($"  Roughtime key ({key.Suite.PublicKeyType}, 0x{key.Suite.VersionId:X8}): {key.PublicKeyBase64}");
            }

            if (ntpv5)
                Output.Line($"NTPv5: {NTPv5Draft.Identification}");

            if (signingKeyPair is not null)
                Output.Line($"Signed responses: key {signingKeyPair.Id} ({signingKeyPair.EllipticCurve}, {signingKeyPair.SignatureAlgorithm})");

            Output.Line($"Stratum {server.Stratum}, reference {server.ReferenceIdentifier.ToString(server.Stratum)}, " +
                        $"precision 2^{NTSServerPrecision(server)} s");
            Output.Line($"Interleaved mode: {server.InterleavedMode}");
            Output.Line($"Rate limiting: {(server.RateLimiter is not null
                                               ? $"one answer per {server.RateLimiter.MinimumInterval.TotalSeconds:0.###} s per address, burst {server.RateLimiter.Burst}, one in {1 << server.RateLimiter.Leak} over the limit answered"
                                               : "off")}");
            Output.Line($"Access: {server.AccessList}");
            Output.Line();
            Output.Line("Ctrl-C to stop.");
            Output.Line();

            systemdNotify?.Ready(StartupStatus(server, roughtimeServer));

            #region Run until interrupted

            var stopping = new TaskCompletionSource();

            using var registration = CancellationToken.Register(() => stopping.TrySetResult());

            // Handled rather than left to the runtime so that the sockets are closed and the
            // final counters printed. A time server killed mid-flight is not a disaster, but a
            // server that cannot say what it did is harder to operate than one that can.
            void OnCancel(Object? sender, ConsoleCancelEventArgs e)
            {
                e.Cancel = true;
                stopping.TrySetResult();
            }

            Console.CancelKeyPress += OnCancel;

            // How systemd stops a service, and how most else does as well. Not every platform
            // can be told of it; there Ctrl-C remains.
            PosixSignalRegistration? onTerminate = null;

            try
            {
                onTerminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, context => {
                                  context.Cancel = true;
                                  stopping.TrySetResult();
                              });
            }
            catch (PlatformNotSupportedException)
            { }

            using var watchdogCts = new CancellationTokenSource();
            var watchdogTask      = systemdNotify is not null
                                        ? systemdNotify.RunWatchdogAsync(watchdogCts.Token)
                                        : Task.CompletedTask;

            try
            {

                if (!quiet || systemdNotify is not null)
                {

                    var reporting = ReportMetrics(server, roughtimeServer, quiet ? null : Output, systemdNotify, stopping.Task);

                    await stopping.Task.ConfigureAwait(false);
                    await reporting.ConfigureAwait(false);

                }

                else
                    await stopping.Task.ConfigureAwait(false);

            }
            finally
            {
                watchdogCts.Cancel();
                await watchdogTask.ConfigureAwait(false);
                Console.CancelKeyPress -= OnCancel;
                onTerminate?.Dispose();
            }

            #endregion

            systemdNotify?.Stopping("Shutting down");

            Output.Line();
            Output.Line("Shutting down.");

            if (roughtimeServer is not null)
                await roughtimeServer.ShutdownAsync();

            await server.ShutdownAsync();

            Output.Line($"  {server.Metrics}");
            if (roughtimeServer is not null)
                Output.Line($"  {roughtimeServer.Metrics}");

            return 0;

        }


        #region (private static) StartupStatus / PortOf / Endpoints

        private static String StartupStatus(NTSServer Server, RoughtimeServer? Roughtime = null)
        {

            var ke   = Server.InheritedNTSKESockets.Count > 0
                           ? Endpoints(Server.InheritedNTSKESockets)
                           : $"{Server.ListenIPAddress}:{Server.TCPPort}";
            var ntp  = Server.InheritedNTPSockets.Count > 0
                           ? Endpoints(Server.InheritedNTPSockets)
                           : $"{Server.ListenIPAddress}:{Server.UDPPort}";
            var tls  = Server.InheritedNTPOverTLSSockets.Count > 0
                           ? $", NTP-over-TLS {Endpoints(Server.InheritedNTPOverTLSSockets)}/tcp"
                           : Server.NTPOverTLSPort is not null
                                 ? $", NTP-over-TLS {Server.ListenIPAddress}:{Server.NTPOverTLSPort}/tcp"
                                 : "";
            var rt   = Roughtime is null
                           ? ""
                           : Roughtime.InheritedUdpSockets.Count > 0 || Roughtime.InheritedTcpSockets.Count > 0
                                 ? $", Roughtime {Endpoints([ .. Roughtime.InheritedUdpSockets, .. Roughtime.InheritedTcpSockets ])}"
                                 : $", Roughtime {Server.ListenIPAddress}:{Roughtime.UdpPort}/udp+tcp";

            return $"Serving NTS-KE {ke}/tcp, NTP {ntp}/udp{tls}{rt}";

        }

        /// <summary>
        /// The port of the first of the given sockets, or null for none.
        /// </summary>
        private static IPPort? PortOf(IReadOnlyList<Socket>? Sockets)

            => Sockets is { Count: > 0 } && Sockets[0].LocalEndPoint is System.Net.IPEndPoint endPoint
                   ? IPPort.Parse((UInt16) endPoint.Port)
                   : null;

        private static String Endpoints(IReadOnlyList<Socket> Sockets)

            => String.Join(", ", Sockets.Select(socket => socket.LocalEndPoint));

        #endregion

        #region (private) ReportMetrics(Server, Output, Notify, Stopping)

        /// <summary>
        /// Print the counters (and update systemd <c>STATUS=</c>) whenever they change, so that a
        /// server left running says what it is doing without being asked.
        /// </summary>
        /// <remarks>
        /// On a change rather than on a timer: a quiet server should print nothing at all rather
        /// than a line a second saying so, and a busy one should not print a line per request
        /// either. What an operator wants to see is that the numbers are moving.
        /// </remarks>
        private static async Task ReportMetrics(NTSServer         Server,
                                                RoughtimeServer?  Roughtime,
                                                Output?           Output,
                                                SystemdNotify?    Notify,
                                                Task              Stopping)
        {

            String Format()
                => Roughtime is not null
                       ? $"{Server.Metrics} | {Roughtime.Metrics}"
                       : Server.Metrics.ToString();

            var previous = Format();

            while (!Stopping.IsCompleted)
            {

                await Task.WhenAny(Stopping, Task.Delay(TimeSpan.FromSeconds(1))).ConfigureAwait(false);

                var current = Format();

                if (current != previous)
                {
                    Output?.Line($"  {current}");
                    Notify?.Status(current);
                    previous = current;
                }

            }

        }

        #endregion

        #region (private) ReadCertificateChain / ReadPrivateKey / ReadSigningKeyPair / NTSServerPrecision

        private static (X509Certificate Leaf, IReadOnlyList<X509Certificate> Intermediates) ReadCertificateChain(String Path)
        {

            using var reader = new StreamReader(Path);
            var pemReader    = new PemReader(reader);
            var certificates = new List<X509Certificate>();

            while (pemReader.ReadObject() is { } content)
            {
                if (content is X509Certificate cert)
                    certificates.Add(cert);
                else if (certificates.Count == 0)
                    throw new InvalidDataException($"'{Path}' holds a {content.GetType().Name}, not an X509Certificate.");
            }

            if (certificates.Count == 0)
                throw new InvalidDataException($"'{Path}' holds no PEM certificate.");

            return (certificates[0], certificates.Skip(1).ToArray());

        }


        /// <summary>
        /// Read a PEM private key (ECDSA P-256/P-384/P-521, RSA, Ed25519, or Ed448), whether
        /// wrapped in a key pair or standing alone (PKCS#8).
        /// </summary>
        private static Org.BouncyCastle.Crypto.AsymmetricKeyParameter ReadPrivateKey(String Path)
        {

            using var reader = new StreamReader(Path);

            var content = new PemReader(reader).ReadObject()
                              ?? throw new InvalidDataException($"'{Path}' holds no PEM object.");

            var key = content switch {
                          Org.BouncyCastle.Crypto.AsymmetricKeyParameter                  single when single.IsPrivate => single,
                          Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair { Private: var p } when p.IsPrivate          => p,
                          _ => throw new InvalidDataException(
                                   $"'{Path}' holds a {content.GetType().Name}; a supported private key " +
                                   "(ECDSA P-256/P-384/P-521, RSA, Ed25519, or Ed448) is needed.")
                      };

            return key;

        }


        private static KeyPair ReadSigningKeyPair(String Path, UInt16 KeyId)
        {

            var privateKey = ReadPrivateKey(Path);

            if (privateKey is not ECPrivateKeyParameters ecPrivate)
                throw new InvalidDataException($"'{Path}' holds a {privateKey.GetType().Name}; signed responses require an ECDSA key (P-256, P-384 or P-521).");

            var domain = ecPrivate.Parameters;
            var bits   = domain.N.BitLength;

            var (curveName, algorithm) = bits switch {
                                             <= 256 => ("secp256r1", "SHA-256withECDSA"),
                                             <= 384 => ("secp384r1", "SHA-384withECDSA"),
                                             _      => ("secp521r1", "SHA-512withECDSA")
                                         };

            var publicPoint = domain.G.Multiply(ecPrivate.D).Normalize();
            var ecPublic    = new ECPublicKeyParameters(publicPoint, domain);

            return new KeyPair(
                       KeyId,
                       KeyPair.SerializePrivateKey(ecPrivate),
                       KeyPair.SerializePublicKey (ecPublic),
                       EllipticCurve:       curveName,
                       SignatureAlgorithm:  algorithm
                   );

        }


        private static Int32 NTSServerPrecision(NTSServer Server)

            => (Int32) Math.Floor(Math.Log2(Server.ClockResolution.TotalSeconds));

        #endregion

    }

}
