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

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Norn.NTP;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;
using org.GraphDefined.Vanaheimr.Norn.NTPOverTLS;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.Roughtime;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.CLI.Commands
{

    /// <summary>
    /// <c>norn query</c> — ask a server (or a group of servers) what time it is, and say how much
    /// to believe the answer.
    /// </summary>
    public static class QueryCommand
    {

        public const String Usage = """
            Usage: norn query <host> [options]

              Measure the clock offset against an NTS, plain NTP, NTP-over-TLS or NTP-over-SSH
              server. To judge several servers together, use 'norn group'.

            Options:
              --port <n>                  NTP port (default: 123; with --tls: 443)
              --ke-port <n>               NTS-KE TLS port (default: 4460)
              --plain                     Plain NTP over UDP, without NTS.
              --tls                       NTP over TLS (BSI TR-03109-5, chapter 7).
              --ssh                       NTP over SSH (subsystem ntp@open.charging.cloud).
              --ke-ssh                    Run NTS-KE over SSH (ntske/1@open.charging.cloud),
                                          then query NTP with NTS over UDP.
              --ntpv5                     Use NTPv5 (draft-ietf-ntp-ntpv5-10).
              --negotiate                 Negotiate NTPv5 from NTPv4 (draft § 12; with --plain,
                                          --tls or --ssh).
              --signed                    Ask for a digitally signed second response (NTS only).
              --signing-key-id <n>        Require this specific signing key id (default: 0, any).
              --count <n>                 How many queries to send (default: 1)
              --interval <s>              Seconds between queries (default: 1)
              --timeout <s>               How long to wait for each leg (default: 5)
              --interleaved               Use the interleaved mode (RFC 9769 / NTPv5 § 8). Needs
                                          --count 2 or more.
              --ipv4, --ipv6              Force an address family (default: prefer IPv6)
              --insecure                  Do not validate the server's TLS certificate or SSH host key.
              --ssh-port <n>              SSH port (default: 22; with --ssh or --ke-ssh)
              --ssh-user <name>           SSH user name (default: current user)
              --ssh-key <file>            SSH private key file (OpenSSH or PEM)
              --ssh-key-passphrase <pw>   Passphrase for an encrypted --ssh-key.
              --ssh-password <pw>         SSH password authentication.
              --ssh-host-key <fp>         Pinned SSH host key SHA-256 fingerprint (SHA256:...).
              --bootstrap-roughtime <f>   Bootstrap rough time from an RFC 10049 server list JSON
                                          file before NTS-KE (for cold-start clocks).
              --json                      Emit one JSON object instead of text.

            Exit codes:
              0  a usable measurement came back
              1  the query failed, or the server refused it
              2  the command line could not be understood
            """;


        public static IEnumerable<String> ValuedOptions
            => [ "--port", "--ke-port", "--count", "--interval", "--timeout",
                 "--signing-key-id", "--bootstrap-roughtime",
                 .. SshConnectionConfig.ValuedOptionNames ];


        public static async Task<Int32> Run(CommandLine        Arguments,
                                            Output             Output,
                                            CancellationToken  CancellationToken)
        {

            #region Read the command line

            var plain        = Arguments.Flag("--plain");
            var overTls      = Arguments.Flag("--tls");
            var overSsh      = Arguments.Flag("--ssh");
            var keOverSsh    = Arguments.Flag("--ke-ssh");
            var ntpv5        = Arguments.Flag("--ntpv5");
            var negotiate    = Arguments.Flag("--negotiate");
            var signed       = Arguments.Flag("--signed");
            var interleaved  = Arguments.Flag("--interleaved");
            var insecure     = Arguments.Flag("--insecure");
            var ipv4         = Arguments.Flag("--ipv4");
            var ipv6         = Arguments.Flag("--ipv6");
            var ntpPort      = Arguments.PortValue("--port");
            var kePort       = Arguments.PortValue("--ke-port");
            var signingKeyIdArg = Arguments.Value("--signing-key-id");
            var bootstrapFile   = Arguments.Value("--bootstrap-roughtime");
            var count           = Arguments.CountValue("--count", 1);
            var interval     = Arguments.SecondsValue("--interval") ?? TimeSpan.FromSeconds(1);
            var timeout      = Arguments.SecondsValue("--timeout")  ?? TimeSpan.FromSeconds(5);
            var sshConfig    = SshConnectionConfig.Read(Arguments, overSsh || keOverSsh, insecure, Output);

            Arguments.ThrowOnUnknownOptions();

            if (Arguments.Positionals.Count != 1)
                throw new UsageException(Arguments.Positionals.Count > 1
                                             ? "Expected exactly one host name (use 'norn group' to query several servers together)."
                                             : "Expected exactly one host name.");

            if (ipv4 && ipv6)
                throw new UsageException("--ipv4 and --ipv6 contradict each other.");

            var modeCount = (plain ? 1 : 0) + (overTls ? 1 : 0) + (overSsh ? 1 : 0) + (keOverSsh ? 1 : 0);
            if (modeCount > 1)
                throw new UsageException("--plain, --tls, --ssh and --ke-ssh are mutually exclusive.");

            if (ntpv5 && negotiate)
                throw new UsageException("--ntpv5 and --negotiate contradict each other.");

            var usesNts = !plain && !overTls && !overSsh;

            if (negotiate && usesNts)
                throw new UsageException("--negotiate (draft § 12) applies to --plain, --tls or --ssh; with NTS use --ntpv5 to negotiate NTPv5 in NTS-KE.");

            if (signed && !usesNts)
                throw new UsageException("--signed requires NTS (cannot be combined with --plain, --tls or --ssh).");

            if (signingKeyIdArg is not null && !signed)
                throw new UsageException("--signing-key-id requires --signed.");

            UInt16 signingKeyId = NTSRequestSignedResponseExtension.AnyKey;
            if (signingKeyIdArg is not null &&
                !UInt16.TryParse(signingKeyIdArg, out signingKeyId))
            {
                throw new UsageException($"--signing-key-id must be between 0 and 65535, but was '{signingKeyIdArg}'.");
            }

            if (overTls && interleaved)
                throw new UsageException("--interleaved is not supported over --tls (BSI TR-03109-5 § 7.1.1).");

            if (overTls && kePort is not null)
                throw new UsageException("--ke-port does not apply to --tls; use --port instead.");

            if ((overSsh || keOverSsh) && kePort is not null)
                throw new UsageException("--ke-port applies to TLS; use --ssh-port with --ssh / --ke-ssh.");

            if (overSsh && ntpPort is not null)
                throw new UsageException("--port applies to UDP/TLS; use --ssh-port with --ssh.");

            if (!DomainName.TryParse(Arguments.Positionals[0], out var hostname, out var hostnameError))
                throw new UsageException($"'{Arguments.Positionals[0]}' is not a host name: {hostnameError}");

            if (interleaved && count < 2)
                Output.Note("norn: --interleaved with a single query can only measure in the basic " +
                            "mode; RFC 9769 section 2 makes the first request of an association basic. " +
                            "Pass --count 2 or more.");

            if (insecure && (usesNts && !keOverSsh || overTls))
                Output.Note("norn: --insecure: the server's certificate is not being checked, so " +
                            "nothing here shows you are talking to the server you named.");

            #endregion

            if (overTls)
                return await RunOverTls(hostname, ntpPort, ntpv5, negotiate, insecure, ipv4, ipv6, count, interval, timeout, Output, CancellationToken);

            if (overSsh)
                return await RunOverSsh(hostname, sshConfig!, ntpv5, negotiate, interleaved, ipv4, count, interval, timeout, Output, CancellationToken);

            #region UDP (NTS over TLS, NTS-KE over SSH, or plain NTP)

            #region Optional Roughtime cold-start bootstrap (RFC 10049 § 6)

            RoughtimeTimeProvider? bootstrapClock = null;

            if (bootstrapFile is not null)
            {
                String rtJson;
                try
                {
                    rtJson = await File.ReadAllTextAsync(bootstrapFile, CancellationToken);
                }
                catch (Exception e)
                {
                    Output.Error($"--bootstrap-roughtime '{bootstrapFile}' could not be read: {e.Message}");
                    return 1;
                }

                if (!RoughtimeServerEndpoint.TryParseServerList(rtJson, out var rtServers, out var rtListErr))
                    throw new UsageException($"--bootstrap-roughtime: {rtListErr}");

                var bootstrap = await RoughtimeBootstrap.EstablishAsync(
                                          rtServers,
                                          Timeout:            timeout,
                                          MinimumResponses:   Math.Min(2, rtServers.Count),
                                          CancellationToken:  CancellationToken
                                      );

                if (!bootstrap.Success || bootstrap.TimeProvider is null)
                {
                    Output.Error($"Roughtime bootstrap failed: {bootstrap.ErrorMessage}");
                    Output.Json(new JObject(
                        new JProperty("host",     hostname.Trimmed),
                        new JProperty("success",  false),
                        new JProperty("stage",    "roughtime-bootstrap"),
                        new JProperty("error",    bootstrap.ErrorMessage)
                    ));
                    return 1;
                }

                bootstrapClock = bootstrap.TimeProvider;
                Output.Note($"norn: Roughtime bootstrap established {bootstrapClock.AnchorTime:u} (± {bootstrapClock.InitialUncertainty.TotalSeconds:0} s).");
            }

            #endregion

            await using var client = new NTSClient(
                                         hostname,
                                         NTSKE_Port:                  kePort,
                                         NTP_Port:                    ntpPort,
                                         IPVersionPreference:         ipv4 ? IPVersionPreference.IPv4Only
                                                                          : ipv6 ? IPVersionPreference.IPv6Only
                                                                                 : null,
                                         Timeout:                     timeout,
                                         RemoteCertificateValidator:  insecure
                                                                          ? (sender, certificate, chain, tlsClient, policyErrors)
                                                                                => TLSValidationResult.Success()
                                                                          : null,
                                         InterleavedMode:             interleaved,
                                         TimeProvider:                bootstrapClock
                                     ) {
                                         NTPv5 = ntpv5 ? NTPv5Support.Draft : NTPv5Support.Disabled
                                     };

            NTSKE_Response? keyExchange = null;
            NTSKEResult?    keResult    = null;

            if (keOverSsh)
            {
                try
                {
                    var (sshClient, _) = await sshConfig!.ConnectAsync(hostname.Trimmed, timeout, ipv4, CancellationToken);
                    await using (sshClient)
                        keResult = await client.GetNTSKERecordsOverSSH(
                                             sshClient,
                                             RequestNTSPublicKeys:  signed,
                                             Timeout:               timeout,
                                             CancellationToken:     CancellationToken
                                         );
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception e)
                {
                    Output.Error($"the SSH connection to {hostname.Trimmed} failed: {e.Message}");
                    Output.Json(new JObject(
                        new JProperty("host",      hostname.Trimmed),
                        new JProperty("transport", "ke-ssh"),
                        new JProperty("success",   false),
                        new JProperty("stage",     "ssh"),
                        new JProperty("error",     e.Message),
                        new JProperty("category",  "SSH")
                    ));
                    return 1;
                }
            }
            else if (!plain)
            {
                keResult = await client.GetNTSKERecords(
                                     RequestNTSPublicKeys:  signed,
                                     CancellationToken:     CancellationToken
                                 );
            }

            using var ownedKeResult = keResult;

            // The client reports an interruption as a failed result rather than throwing, and a
            // key exchange cut short by Ctrl-C is no answer from the server: the exit code is the
            // one for an interruption, as it is when Ctrl-C comes between two queries.
            CancellationToken.ThrowIfCancellationRequested();

            if (!plain)
            {

                if (keResult is null || !keResult.Success || keResult.Response is null)
                {

                    Output.Error($"the key exchange with {hostname.Trimmed} failed: {keResult?.ErrorMessage}");
                    Output.Json(new JObject(
                        new JProperty("host",     hostname.Trimmed),
                        new JProperty("success",  false),
                        new JProperty("stage",    "nts-ke"),
                        new JProperty("error",    keResult?.ErrorMessage),
                        new JProperty("category", (keResult?.ErrorCategory ?? NTSKEErrorCategory.Unknown).ToString())
                    ));

                    return 1;

                }

                keyExchange = keResult.Response;

                foreach (var warning in keyExchange.WarningMessages)
                    Output.Note($"norn: the server sent a warning: {warning}");

            }

            var useV5 = ntpv5 && (plain || keyExchange?.NextProtocol == NTPv5Draft.NTSNextProtocolId);

            if (ntpv5 && !plain && !useV5)
                Output.Note("norn: the server did not agree to NTPv5 in NTS-KE; querying in NTPv4.");

            var signedMode   = signed ? SignedResponseMode.Scheduled : SignedResponseMode.None;
            var negotiation  = negotiate ? new NTPv5VersionNegotiation() : null;
            var measurements = new List<JObject>();
            var succeeded    = 0;

            var label = plain      ? (negotiate ? "NTP (negotiate)" : useV5 ? "NTPv5" : "NTP")
                      : keOverSsh  ? (useV5 ? "NTSv5 (KE over SSH)" : "NTS (KE over SSH)")
                                   : (useV5 ? "NTSv5" : "NTS");

            Output.Line($"{label} query to {hostname.Trimmed}");
            Output.Line();

            for (var i = 0; i < count; i++)
            {

                if (i > 0)
                    await Task.Delay(interval, CancellationToken).ConfigureAwait(false);

                var index = count > 1 ? i + 1 : (Int32?) null;

                if (negotiation is not null)
                {

                    var neg = await client.QueryNegotiated(negotiation, timeout, CancellationToken: CancellationToken);
                    CancellationToken.ThrowIfCancellationRequested();

                    if (neg.NTPv5 is not null)
                    {
                        measurements.Add(DescribeV5(neg.NTPv5, Output, index));
                        if (neg.NTPv5.IsUsable) succeeded++;
                    }
                    else if (neg.NTPv4 is not null)
                    {
                        measurements.Add(Describe(neg.NTPv4, Output, index));
                        if (neg.NTPv4.Success) succeeded++;
                    }

                }
                else if (useV5)
                {

                    var v5 = await client.QueryNTPv5(
                                       Timeout:              timeout,
                                       NTSKEResponse:        keyExchange,
                                       SignedResponseMode:   signedMode,
                                       SignedResponseKeyId:  signingKeyId,
                                       CancellationToken:    CancellationToken
                                   );

                    CancellationToken.ThrowIfCancellationRequested();

                    measurements.Add(DescribeV5(v5, Output, index));

                    if (v5.IsUsable)
                        succeeded++;

                }
                else
                {

                    var result = await client.QueryTime(
                                           NTSKEResponse:        keyExchange,
                                           SignedResponseMode:   signedMode,
                                           SignedResponseKeyId:  signingKeyId,
                                           CancellationToken:    CancellationToken
                                       );

                    CancellationToken.ThrowIfCancellationRequested();

                    measurements.Add(Describe(result, Output, index));

                    if (result.Success)
                        succeeded++;

                }

            }

            return FinishReport(hostname.Trimmed,
                                !plain,
                                keOverSsh ? "ke-ssh" : "udp",
                                useV5 ? 5 : 4,
                                count,
                                succeeded,
                                measurements,
                                Output);

            #endregion

        }


        #region (private) RunOverTls(...)

        private static async Task<Int32> RunOverTls(DomainName         Hostname,
                                                    IPPort?            Port,
                                                    Boolean            NTPv5,
                                                    Boolean            Negotiate,
                                                    Boolean            Insecure,
                                                    Boolean            IPv4Only,
                                                    Boolean            IPv6Only,
                                                    Int32              Count,
                                                    TimeSpan           Interval,
                                                    TimeSpan           Timeout,
                                                    Output             Output,
                                                    CancellationToken  CancellationToken)
        {

            // Resolve explicit addresses when IPv4/IPv6 preference was requested.
            System.Net.IPAddress[]? connectTo = null;

            if (IPv4Only || IPv6Only)
            {
                if (System.Net.IPAddress.TryParse(Hostname.Trimmed, out var literal))
                {
                    connectTo = [ literal ];
                }
                else
                {
                    var addresses = await System.Net.Dns.GetHostAddressesAsync(Hostname.Trimmed, CancellationToken);
                    var family    = IPv4Only
                                        ? System.Net.Sockets.AddressFamily.InterNetwork
                                        : System.Net.Sockets.AddressFamily.InterNetworkV6;
                    connectTo     = [ .. addresses.Where(address => address.AddressFamily == family) ];
                }
            }

            var client = new NTPOverTLSClient(
                             Hostname.Trimmed,
                             Port:                        Port,
                             RemoteCertificateValidator:  Insecure
                                                              ? (sender, certificate, chain, tlsClient, policyErrors)
                                                                    => TLSValidationResult.Success()
                                                              : null,
                             Timeout:                     Timeout,
                             ConnectTo:                   connectTo
                         );

            var negotiation  = Negotiate ? new NTPv5VersionNegotiation() : null;
            var measurements = new List<JObject>();
            var succeeded    = 0;

            Output.Line($"NTP over TLS{(NTPv5 ? " (NTPv5)" : Negotiate ? " (negotiate)" : "")} query to {Hostname.Trimmed}:{client.Port}");
            Output.Line();

            for (var i = 0; i < Count; i++)
            {

                if (i > 0)
                    await Task.Delay(Interval, CancellationToken).ConfigureAwait(false);

                var result = negotiation is not null
                                 ? await client.QueryNegotiated(negotiation, CancellationToken: CancellationToken)
                                 : NTPv5
                                       ? await client.QueryNTPv5(CancellationToken: CancellationToken)
                                       : await client.QueryTime (CancellationToken: CancellationToken);

                CancellationToken.ThrowIfCancellationRequested();

                measurements.Add(DescribeTls(result, Output, Count > 1 ? i + 1 : null));

                if (result.Success)
                    succeeded++;

            }

            return FinishReport(Hostname.Trimmed,
                                Nts:           false,
                                Transport:     "tls",
                                Version:       NTPv5 ? 5 : 4,
                                Count:         Count,
                                Succeeded:     succeeded,
                                Measurements:  measurements,
                                Output:        Output);

        }

        #endregion

        #region (private) RunOverSsh(...)

        private static async Task<Int32> RunOverSsh(DomainName           Hostname,
                                                    SshConnectionConfig  SshConfig,
                                                    Boolean              NTPv5,
                                                    Boolean              Negotiate,
                                                    Boolean              Interleaved,
                                                    Boolean              IPv4Only,
                                                    Int32                Count,
                                                    TimeSpan             Interval,
                                                    TimeSpan             Timeout,
                                                    Output               Output,
                                                    CancellationToken    CancellationToken)
        {

            Hermod.SSH.Client.SSHClient sshClient;
            String?                     hostKeyFingerprint;

            try
            {
                (sshClient, hostKeyFingerprint) = await SshConfig.ConnectAsync(Hostname.Trimmed, Timeout, IPv4Only, CancellationToken);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception e)
            {
                Output.Error($"the SSH connection to {Hostname.Trimmed} failed: {e.Message}");
                Output.Json(new JObject(
                    new JProperty("host",      Hostname.Trimmed),
                    new JProperty("transport", "ssh"),
                    new JProperty("success",   false),
                    new JProperty("stage",     "ssh"),
                    new JProperty("error",     e.Message),
                    new JProperty("category",  "SSH")
                ));
                return 1;
            }

            await using (sshClient)
            {

                NTPOverSSHChannel channel;

                try
                {
                    channel = await NTPOverSSHChannel.OpenAsync(sshClient, CancellationToken);
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception e)
                {
                    Output.Error($"opening subsystem '{NTPOverSSH.SubsystemName}' failed: {e.Message}");
                    Output.Json(new JObject(
                        new JProperty("host",       Hostname.Trimmed),
                        new JProperty("transport",  "ssh"),
                        new JProperty("sshHostKey", hostKeyFingerprint),
                        new JProperty("success",    false),
                        new JProperty("stage",      "subsystem"),
                        new JProperty("error",      e.Message),
                        new JProperty("category",   "SSH")
                    ));
                    return 1;
                }

                await using (channel)
                await using (var client = new NTSClient(Hostname,
                                                        Timeout:          Timeout,
                                                        InterleavedMode:  Interleaved) {
                                              NTPv5 = NTPv5 || Negotiate ? NTPv5Support.Draft : NTPv5Support.Disabled
                                          })
                {

                    var negotiation  = Negotiate ? new NTPv5VersionNegotiation() : null;
                    var measurements = new List<JObject>();
                    var succeeded    = 0;

                    Output.Line($"NTP over SSH{(NTPv5 ? " (NTPv5)" : Negotiate ? " (negotiate)" : "")} query to {Hostname.Trimmed}:{SshConfig.Port}");
                    Output.Field("SSH host key", hostKeyFingerprint);
                    Output.Line();

                    for (var i = 0; i < Count; i++)
                    {

                        if (i > 0)
                            await Task.Delay(Interval, CancellationToken).ConfigureAwait(false);

                        var index = Count > 1 ? i + 1 : (Int32?) null;

                        if (negotiation is not null)
                        {
                            var neg = await client.QueryNegotiatedOverSSH(channel, negotiation, Timeout, CancellationToken: CancellationToken);
                            CancellationToken.ThrowIfCancellationRequested();

                            if (neg.NTPv5 is not null)
                            {
                                measurements.Add(DescribeV5(neg.NTPv5, Output, index));
                                if (neg.NTPv5.IsUsable) succeeded++;
                            }
                            else if (neg.NTPv4 is not null)
                            {
                                measurements.Add(Describe(neg.NTPv4, Output, index));
                                if (neg.NTPv4.Success) succeeded++;
                            }
                        }
                        else if (NTPv5)
                        {
                            var v5 = await client.QueryNTPv5OverSSH(channel, Timeout, CancellationToken: CancellationToken);
                            CancellationToken.ThrowIfCancellationRequested();

                            measurements.Add(DescribeV5(v5, Output, index));
                            if (v5.IsUsable) succeeded++;
                        }
                        else
                        {
                            var v4 = await client.QueryTimeOverSSH(channel, Timeout, CancellationToken: CancellationToken);
                            CancellationToken.ThrowIfCancellationRequested();

                            measurements.Add(Describe(v4, Output, index));
                            if (v4.Success) succeeded++;
                        }

                    }

                    return FinishReport(Hostname.Trimmed,
                                        Nts:                 false,
                                        Transport:           "ssh",
                                        Version:             NTPv5 ? 5 : 4,
                                        Count:               Count,
                                        Succeeded:           succeeded,
                                        Measurements:        measurements,
                                        Output:              Output,
                                        SshHostKey:          hostKeyFingerprint);

                }

            }

        }

        #endregion

        #region (private) FinishReport(...)

        private static Int32 FinishReport(String         Host,
                                          Boolean        Nts,
                                          String         Transport,
                                          Int32          Version,
                                          Int32          Count,
                                          Int32          Succeeded,
                                          List<JObject>  Measurements,
                                          Output         Output,
                                          String?        SshHostKey   = null)
        {

            if (Count > 1)
            {

                var offsets = Measurements.
                                  Where (measurement => measurement["offsetMilliseconds"]?.Type == JTokenType.Float ||
                                                        measurement["offsetMilliseconds"]?.Type == JTokenType.Integer).
                                  Select(measurement => measurement["offsetMilliseconds"]!.Value<Double>()).
                                  ToArray();

                Output.Line();
                Output.Field("Answered",  $"{Succeeded} of {Count}");

                if (offsets.Length > 1)
                {
                    Output.Field("Offset, median", $"{Median(offsets):+0.000000;-0.000000;0.000000} ms");
                    Output.Field("Offset, spread", $"{offsets.Max() - offsets.Min():0.000000} ms");
                }

            }

            var doc = new JObject(
                          new JProperty("host",          Host),
                          new JProperty("transport",     Transport),
                          new JProperty("version",       Version),
                          new JProperty("nts",           Nts),
                          new JProperty("success",       Succeeded > 0),
                          new JProperty("answered",      Succeeded),
                          new JProperty("sent",          Count),
                          new JProperty("measurements",  new JArray(Measurements))
                      );

            if (SshHostKey is not null)
                doc.Add(new JProperty("sshHostKey", SshHostKey));

            Output.Json(doc);

            // On stderr as well as in the report above, because a run that learned nothing has
            // to say so where a caller is listening. Everything printed so far went to stdout,
            // which a script redirects away — and a command that exits non-zero in silence
            // leaves whoever reads the log guessing.
            if (Succeeded == 0)
                Output.Error(Count > 1
                                 ? $"none of the {Count} queries to {Host} was answered."
                                 : $"the query to {Host} failed: {Measurements[0]["error"]?.Value<String>()}");

            // Any answer at all is a success: a client that asks four times and is heard once
            // has still learned the time, and a script polling a flaky link should not be told
            // its server is down because one datagram went missing.
            return Succeeded > 0 ? 0 : 1;

        }

        #endregion


        #region (private) Describe(Result, Output, Index)

        /// <summary>
        /// Print one NTPv4 measurement, and return the same thing as JSON.
        /// </summary>
        private static JObject Describe(NTSQueryResult  Result,
                                        Output          Output,
                                        Int32?          Index)
        {

            var json = new JObject();

            if (Index is not null)
            {
                Output.Line($"  #{Index}");
                json.Add(new JProperty("index", Index.Value));
            }

            json.Add(new JProperty("version", 4));
            json.Add(new JProperty("success", Result.Success));

            if (Result.RemoteEndPoint is not null)
            {
                Output.Field("Server",     Result.RemoteEndPoint.ToString());
                json.Add(new JProperty("server", Result.RemoteEndPoint.ToString()));
            }

            // A Kiss-o'-Death first, and on its own. It is the one answer that is not a
            // measurement but an instruction, and burying it under a row of empty fields is how
            // an operator misses that they are being rate-limited.
            if (Result.KissOfDeath is not null)
            {

                var kiss = Result.KissOfDeath.Value;

                Output.Field("Kiss-o'-Death", $"{kiss.Code} -- {Explain(kiss)}");

                json.Add(new JProperty("kissOfDeath", new JObject(
                    new JProperty("code",         kiss.Code),
                    new JProperty("pollExponent", kiss.PollExponent),
                    new JProperty("action",       kiss.Action.ToString())
                )));

            }

            if (!Result.Success)
            {

                // Not when a kiss was already reported. A Kiss-o'-Death fails every NTS check
                // there is — no authenticator, no cookie, an unauthenticated identifier — and
                // printing all of them buries the one line that says what happened under four
                // that follow from it inevitably.
                if (Result.KissOfDeath is null)
                    Output.Field("Failed", Result.ErrorMessage);

                if (Result.SignatureVerification != NTSSignatureVerification.NotRequested)
                {
                    Output.Field("Signature", Result.SignatureVerification.ToString());
                    json.Add(new JProperty("signature", Result.SignatureVerification.ToString()));
                }

                json.Add(new JProperty("error",    Result.ErrorMessage));
                json.Add(new JProperty("category", Result.ErrorCategory.ToString()));

                Output.Line();

                return json;

            }

            var response  = Result.Response!;

            // An interleaved measurement is not the packet's own arithmetic: three of its four
            // timestamps belong to the previous exchange. Reporting the packet's numbers beside
            // it would be reporting the basic-mode answer the interleaved mode exists to improve
            // on.
            var offset    = Result.InterleavedMeasurement?.ClockOffset    ?? response.ClockOffset;
            var delay     = Result.InterleavedMeasurement?.RoundtripDelay ?? response.RoundTripDelay;

            Output.Field("Offset",        Output.Offset(offset));
            Output.Field("Delay",         Output.Duration(delay));
            Output.Field("Network RTT",   Output.Duration(Result.StopwatchRoundTripTime));
            Output.Field("Stratum",       response.Stratum.ToString());
            Output.Field("Reference",     response.ReferenceIdentifier.ToString(response.Stratum));
            Output.Field("Leap",          response.LI switch { 0 => "none",
                                                               1 => "last minute has 61 seconds",
                                                               2 => "last minute has 59 seconds",
                                                               _ => "unsynchronized" });
            Output.Field("Precision",     $"2^{response.Precision} s");
            Output.Field("Root delay",    Output.Duration(TimeSpan.FromSeconds(response.RootDelay      / 65536.0)));
            Output.Field("Root disp.",    Output.Duration(TimeSpan.FromSeconds(response.RootDispersion / 65536.0)));
            Output.Field("Mode",          Result.InterleavedMeasurement is not null ? "interleaved (RFC 9769)" : "basic");

            if (Result.SignatureVerification != NTSSignatureVerification.NotRequested)
            {
                Output.Field("Signature", Result.SignatureKeyId is UInt16 keyId
                                              ? $"{Result.SignatureVerification} (key {keyId})"
                                              : Result.SignatureVerification.ToString());
                json.Add(new JProperty("signature",    Result.SignatureVerification.ToString()));
                json.Add(new JProperty("signingKeyId", Result.SignatureKeyId));
            }

            if (Result.UsedCookie is not null)
                Output.Field("Cookies left", Result.RemainingCookiesAfterQuery.ToString());

            Output.Line();

            json.Add(new JProperty("offsetMilliseconds",         offset?.TotalMilliseconds));
            json.Add(new JProperty("delayMilliseconds",          delay?.TotalMilliseconds));
            json.Add(new JProperty("networkRTTMilliseconds",     Result.StopwatchRoundTripTime?.TotalMilliseconds));
            json.Add(new JProperty("stratum",                    response.Stratum));
            json.Add(new JProperty("referenceIdentifier",        response.ReferenceIdentifier.ToString(response.Stratum)));
            json.Add(new JProperty("leapIndicator",              response.LI));
            json.Add(new JProperty("precision",                  response.Precision));
            json.Add(new JProperty("rootDelaySeconds",           response.RootDelay      / 65536.0));
            json.Add(new JProperty("rootDispersionSeconds",      response.RootDispersion / 65536.0));
            json.Add(new JProperty("interleaved",                Result.InterleavedMeasurement is not null));
            json.Add(new JProperty("remainingCookies",           Result.RemainingCookiesAfterQuery));

            return json;

        }

        #endregion

        #region (private) DescribeV5(Result, Output, Index)

        /// <summary>
        /// Print one NTPv5 measurement, and return the same thing as JSON.
        /// </summary>
        private static JObject DescribeV5(NTPv5QueryResult  Result,
                                          Output            Output,
                                          Int32?            Index)
        {

            var json = new JObject();

            if (Index is not null)
            {
                Output.Line($"  #{Index}");
                json.Add(new JProperty("index", Index.Value));
            }

            json.Add(new JProperty("version", 5));
            json.Add(new JProperty("success", Result.IsUsable));

            if (Result.RemoteEndPoint is not null)
            {
                Output.Field("Server", Result.RemoteEndPoint.ToString());
                json.Add(new JProperty("server", Result.RemoteEndPoint.ToString()));
            }

            if (!Result.IsUsable)
            {

                var reason = Result.Success
                                 ? (Result.IsLoop ? "synchronization loop detected" : $"unusable: {Result.Unusable}")
                                 : Result.ErrorMessage;

                Output.Field("Failed", reason);

                if (Result.SignatureVerification != NTSSignatureVerification.NotRequested)
                {
                    Output.Field("Signature", Result.SignatureVerification.ToString());
                    json.Add(new JProperty("signature", Result.SignatureVerification.ToString()));
                }

                json.Add(new JProperty("error",    reason));
                json.Add(new JProperty("category", Result.ErrorCategory.ToString()));

                Output.Line();

                return json;

            }

            var response    = Result.Response!;
            var measurement = Result.Measurement!;

            Output.Field("Version",       $"NTPv5 ({NTPv5Draft.Identification})");
            Output.Field("Offset",        Output.Offset(measurement.BestOffset));
            Output.Field("Delay",         Output.Duration(measurement.BestDelay));
            Output.Field("Network RTT",   Output.Duration(Result.RoundTripTime));
            Output.Field("Stratum",       response.Stratum.ToString());
            Output.Field("Timescale",     response.Timescale.ToString());
            Output.Field("Era",           response.Era.ToString());
            Output.Field("Precision",     $"2^{response.Precision} s");
            Output.Field("Root delay",    Output.Duration(response.RootDelayTime));
            Output.Field("Root disp.",    Output.Duration(response.RootDispersionTime));
            Output.Field("Mode",          measurement.Interleaved ? "interleaved (NTPv5 § 8)" : "basic");

            if (Result.SignatureVerification != NTSSignatureVerification.NotRequested)
            {
                Output.Field("Signature", Result.SignatureKeyId is UInt16 keyId
                                              ? $"{Result.SignatureVerification} (key {keyId})"
                                              : Result.SignatureVerification.ToString());
                json.Add(new JProperty("signature",    Result.SignatureVerification.ToString()));
                json.Add(new JProperty("signingKeyId", Result.SignatureKeyId));
            }

            if (Result.IsAuthenticated)
                Output.Field("Cookies left", Result.RemainingCookies.ToString());

            Output.Line();

            json.Add(new JProperty("offsetMilliseconds",       measurement.BestOffset.TotalMilliseconds));
            json.Add(new JProperty("delayMilliseconds",        measurement.BestDelay.TotalMilliseconds));
            json.Add(new JProperty("networkRTTMilliseconds",   Result.RoundTripTime?.TotalMilliseconds));
            json.Add(new JProperty("stratum",                  response.Stratum));
            json.Add(new JProperty("timescale",                response.Timescale.ToString()));
            json.Add(new JProperty("era",                      response.Era));
            json.Add(new JProperty("precision",                response.Precision));
            json.Add(new JProperty("rootDelaySeconds",         response.RootDelayTime?.TotalSeconds));
            json.Add(new JProperty("rootDispersionSeconds",    response.RootDispersionTime?.TotalSeconds));
            json.Add(new JProperty("interleaved",              measurement.Interleaved));
            json.Add(new JProperty("authenticated",            Result.IsAuthenticated));
            json.Add(new JProperty("remainingCookies",         Result.RemainingCookies));

            return json;

        }

        #endregion

        #region (private) DescribeTls(Result, Output, Index)

        /// <summary>
        /// Print one NTP-over-TLS measurement, and return the same thing as JSON.
        /// </summary>
        private static JObject DescribeTls(NTPOverTLSResult  Result,
                                           Output            Output,
                                           Int32?            Index)
        {

            var json = new JObject();

            if (Index is not null)
            {
                Output.Line($"  #{Index}");
                json.Add(new JProperty("index", Index.Value));
            }

            json.Add(new JProperty("version", Result.Version));
            json.Add(new JProperty("success", Result.Success));

            if (Result.TLSVersion is not null)
            {
                Output.Field("TLS version",  Result.TLSVersion);
                Output.Field("Cipher suite", Result.CipherSuite);
                json.Add(new JProperty("tlsVersion",  Result.TLSVersion));
                json.Add(new JProperty("cipherSuite", Result.CipherSuite));
            }

            if (!Result.Success)
            {

                Output.Field("Failed", Result.ErrorMessage);
                if (Result.IgnoredBy is not null)
                {
                    Output.Field("Ignored by", Result.IgnoredBy);
                    json.Add(new JProperty("ignoredBy", Result.IgnoredBy));
                }

                json.Add(new JProperty("error", Result.ErrorMessage));
                Output.Line();

                return json;

            }

            Output.Field("Version",     $"NTPv{Result.Version}");
            Output.Field("Offset",      Output.Offset(Result.ClockOffset));
            Output.Field("Delay",       Output.Duration(Result.RoundTripDelay));
            Output.Field("Max error",   Output.Duration(Result.MaximumError));

            if (Result.NTPv5Response is not null)
            {
                Output.Field("Stratum",    Result.NTPv5Response.Stratum.ToString());
                Output.Field("Timescale",  Result.NTPv5Response.Timescale.ToString());
                json.Add(new JProperty("stratum",   Result.NTPv5Response.Stratum));
                json.Add(new JProperty("timescale", Result.NTPv5Response.Timescale.ToString()));
            }
            else if (Result.Response is not null)
            {
                Output.Field("Stratum",    Result.Response.Stratum.ToString());
                Output.Field("Reference",  Result.Response.ReferenceIdentifier.ToString(Result.Response.Stratum));
                json.Add(new JProperty("stratum",             Result.Response.Stratum));
                json.Add(new JProperty("referenceIdentifier", Result.Response.ReferenceIdentifier.ToString(Result.Response.Stratum)));
            }

            Output.Line();

            json.Add(new JProperty("offsetMilliseconds",    Result.ClockOffset?.TotalMilliseconds));
            json.Add(new JProperty("delayMilliseconds",     Result.RoundTripDelay?.TotalMilliseconds));
            json.Add(new JProperty("maxErrorMilliseconds",  Result.MaximumError?.TotalMilliseconds));

            return json;

        }

        #endregion

        #region (private) Explain(Kiss) / Median(Values)

        private static String Explain(NTPKissOfDeath Kiss)

            => Kiss.Action switch {
                   NTPKissAction.Demobilize         => "the server has refused this client access; it should not be queried again",
                   NTPKissAction.ReducePollingRate  => $"the server is rate-limiting this client and asks for a poll interval of 2^{Kiss.PollExponent} s",
                   NTPKissAction.RenegotiateNTS     => "the server could not use the NTS cookie; a new key exchange is needed",
                   _                                => "no protocol significance (RFC 5905 section 7.4 d)"
               };


        private static Double Median(Double[] Values)
        {

            var sorted = Values.Order().ToArray();

            return sorted.Length % 2 == 1
                       ? sorted[sorted.Length / 2]
                       : (sorted[sorted.Length / 2 - 1] + sorted[sorted.Length / 2]) / 2;

        }

        #endregion

    }

}
