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

using System.Globalization;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Norn.Monitoring;
using org.GraphDefined.Vanaheimr.Norn.NTPOverTLS;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.TimeSync;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.CLI.Commands
{

    /// <summary>
    /// <c>norn group</c> — ask several time servers together via <see cref="TimeSourceGroup"/>
    /// and report the consensus offset, spread and any falsetickers set aside.
    /// </summary>
    public static class GroupCommand
    {

        public const String Usage = """
            Usage: norn group <host1> [host2 ...] [options]

              Query several time servers in parallel and judge them together with TimeSourceGroup
              (RFC 5905 § 11.2.1 root-distance selection by default, or --max-deviation).

              Each host may carry per-server ports:
                host                    uses --ke-port and --port (or defaults)
                host:port               NTP/TLS port for --plain/--tls, or NTS-KE port for NTS
                host:kePort/ntpPort     explicit NTS-KE and NTP ports for that server

            Options:
              --port <n>              Default NTP port (default: 123; with --tls: 443)
              --ke-port <n>           Default NTS-KE port (default: 4460)
              --plain                 Plain NTP over UDP, without NTS.
              --tls                   NTP over TLS (BSI TR-03109-5).
              --ntpv5                 Prefer NTPv5 (draft-ietf-ntp-ntpv5-10), falling back to NTPv4.
              --signed                Require verified signed responses (NTS only).
              --min-servers <n>       Quorum of agreeing servers required (default: 2 for 2+ hosts, else 1)
              --max-deviation <s>     Use WithinMaxDeviation with this gap in seconds instead of
                                      WithinRootDistance (RFC 5905 § 11.2.1).
              --timeout <s>           How long to wait for each server (default: 10)
              --ipv4, --ipv6          Force an address family (default: prefer IPv6)
              --insecure              Do not validate server TLS certificates.
              --json                  Emit one JSON object instead of text.

            Exit codes:
              0  the group reached a usable consensus
              1  no usable consensus (too few servers, disagreement or failures)
              2  the command line could not be understood
            """;


        public static IEnumerable<String> ValuedOptions
            => [ "--port", "--ke-port", "--min-servers", "--max-deviation", "--timeout" ];


        public static async Task<Int32> Run(CommandLine        Arguments,
                                            Output             Output,
                                            CancellationToken  CancellationToken)
        {

            #region Read the command line

            var plain         = Arguments.Flag("--plain");
            var overTls       = Arguments.Flag("--tls");
            var ntpv5         = Arguments.Flag("--ntpv5");
            var signed        = Arguments.Flag("--signed");
            var insecure      = Arguments.Flag("--insecure");
            var ipv4          = Arguments.Flag("--ipv4");
            var ipv6          = Arguments.Flag("--ipv6");
            var defaultNtp    = Arguments.PortValue("--port");
            var defaultKe     = Arguments.PortValue("--ke-port");
            var minServersArg = Arguments.Value("--min-servers");
            var maxDeviation  = Arguments.SecondsValue("--max-deviation");
            var timeout       = Arguments.SecondsValue("--timeout") ?? TimeSpan.FromSeconds(10);

            Arguments.ThrowOnUnknownOptions();

            if (Arguments.Positionals.Count == 0)
                throw new UsageException("Expected at least one host name.");

            if (ipv4 && ipv6)
                throw new UsageException("--ipv4 and --ipv6 contradict each other.");

            if (plain && overTls)
                throw new UsageException("--plain and --tls contradict each other.");

            if (signed && (plain || overTls))
                throw new UsageException("--signed requires NTS (cannot be combined with --plain or --tls).");

            if (overTls && defaultKe is not null)
                throw new UsageException("--ke-port does not apply to --tls; use --port instead.");

            var minServers = (Byte) Math.Min(2, Arguments.Positionals.Count);

            if (minServersArg is not null)
            {
                if (!Byte.TryParse(minServersArg, NumberStyles.None, CultureInfo.InvariantCulture, out minServers) ||
                    minServers == 0)
                {
                    throw new UsageException($"--min-servers must be between 1 and 255, but was '{minServersArg}'.");
                }
            }

            if (insecure && !plain)
                Output.Note("norn: --insecure: server certificates are not being checked, so " +
                            "nothing here shows you are talking to the servers you named.");

            var protection  = overTls ? NTPProtection.NTPOverTLS
                            : plain   ? NTPProtection.None
                                      : NTPProtection.NTS;

            var ntpVersions = ntpv5 ? new Byte[] { 5, 4 } : new Byte[] { 4 };

            var endpoints   = new List<NTSServerEndpoint>(Arguments.Positionals.Count);

            foreach (var spec in Arguments.Positionals)
            {

                var (hostname, kePort, ntpPort) = ParseEndpointSpec(spec, protection, defaultKe, defaultNtp);

                var endpoint = new NTSServerEndpoint(
                                   hostname,
                                   NTSKEPort:        kePort,
                                   NTPPort:          ntpPort,
                                   SignedResponses:  signed,
                                   NTPVersions:      ntpVersions,
                                   Protection:       protection
                               );

                if (insecure)
                {
                    endpoint.RemoteCertificateValidator     = (_, _, _, _, _) => TLSValidationResult.Success();
                    endpoint.NTPOverTLSCertificateValidator = (_, _, _, _, _) => TLSValidationResult.Success();
                }

                endpoints.Add(endpoint);

            }

            #endregion

            var agreement = maxDeviation is not null
                                ? TimeSourceAgreement.WithinMaxDeviation
                                : TimeSourceAgreement.WithinRootDistance;

            var group     = new TimeSourceGroup(
                                "cli",
                                endpoints,
                                MinServers:    minServers,
                                MaxDeviation:  maxDeviation,
                                Agreement:     agreement
                            );

            var engine    = new MeasurementEngine(new MonitoringConfig {
                                NTPTimeout    = timeout,
                                NTSKETimeout  = timeout
                            });

            using var dnsClient = new DNSClient(SearchForIPv4DNSServers: !ipv6,
                                                SearchForIPv6DNSServers: !ipv4);

            var verdict = await group.Measure(engine, dnsClient, CancellationToken);

            CancellationToken.ThrowIfCancellationRequested();

            #region Output

            Output.Line($"TimeSourceGroup ({endpoints.Count} server(s), {agreement}, quorum {verdict.Required})");
            Output.Line();

            Output.Field("Outcome",    verdict.Outcome.ToString());
            Output.Field("Usable",     verdict.IsUsable ? "yes" : "no");

            if (verdict.Offset is TimeSpan offset)
                Output.Field("Offset", Output.Offset(offset));

            if (verdict.Spread is TimeSpan spread)
                Output.Field("Spread", Output.Duration(spread));

            Output.Field("Answered",   $"{verdict.Answered} of {endpoints.Count} (agreeing: {verdict.Agreeing}, required: {verdict.Required})");

            if (verdict.SetAside.Count > 0)
                Output.Field("Set aside", String.Join(", ", verdict.SetAside.Select(result => result.ServerHostname.Trimmed)));

            Output.Line();

            var serverJson = new JArray();

            foreach (var result in verdict.Results)
            {

                var isSetAside = verdict.SetAside.Contains(result);
                var entry      = new JObject(
                                     new JProperty("host",      result.ServerHostname.Trimmed),
                                     new JProperty("success",   result.Success && result.NTP?.Success == true),
                                     new JProperty("setAside",  isSetAside)
                                 );

                if (result.Success && result.NTP is { Success: true } ntp)
                {

                    var suffix = isSetAside ? " [set aside]" : "";
                    Output.Field(result.ServerHostname.Trimmed,
                                 $"{Output.Offset(ntp.Offset)}, delay {Output.Duration(ntp.RoundTripDelay)}, " +
                                 $"root dist. {ntp.RootDistanceSeconds * 1000:0.000} ms (NTPv{ntp.NTPVersion}){suffix}");

                    entry.Add(new JProperty("version",              ntp.NTPVersion));
                    entry.Add(new JProperty("offsetMilliseconds",   ntp.Offset.TotalMilliseconds));
                    entry.Add(new JProperty("delayMilliseconds",    ntp.RoundTripDelay.TotalMilliseconds));
                    entry.Add(new JProperty("rootDistanceSeconds",  ntp.RootDistanceSeconds));

                    if (result.SignedResponse is not null)
                        entry.Add(new JProperty("signatureVerified", result.SignedResponse.Verified));

                }
                else
                {
                    var err = result.ErrorMessage?.ToString() ?? result.NTP?.ErrorMessage?.ToString() ?? "no answer";
                    Output.Field(result.ServerHostname.Trimmed, $"FAILED ({err})");
                    entry.Add(new JProperty("error", err));
                }

                serverJson.Add(entry);

            }

            Output.Json(new JObject(
                new JProperty("outcome",            verdict.Outcome.ToString()),
                new JProperty("usable",             verdict.IsUsable),
                new JProperty("agreement",          verdict.Agreement.ToString()),
                new JProperty("offsetMilliseconds", verdict.Offset?.TotalMilliseconds),
                new JProperty("spreadMilliseconds", verdict.Spread?.TotalMilliseconds),
                new JProperty("answered",           verdict.Answered),
                new JProperty("agreeing",           verdict.Agreeing),
                new JProperty("required",           verdict.Required),
                new JProperty("deviationExceeded",  verdict.DeviationExceeded),
                new JProperty("setAside",           new JArray(verdict.SetAside.Select(result => result.ServerHostname.Trimmed))),
                new JProperty("servers",            serverJson)
            ));

            if (!verdict.IsUsable)
                Output.Error($"group consensus failed: {verdict}");

            #endregion

            return verdict.IsUsable ? 0 : 1;

        }


        #region (private static) ParseEndpointSpec(...)

        private static (DomainName Hostname, IPPort? KePort, IPPort? NtpPort) ParseEndpointSpec(String         Spec,
                                                                                                NTPProtection  Protection,
                                                                                                IPPort?        DefaultKe,
                                                                                                IPPort?        DefaultNtp)
        {

            var text    = Spec;
            var kePort  = DefaultKe;
            var ntpPort = DefaultNtp ?? (Protection == NTPProtection.NTPOverTLS ? NTPOverTLSProtocol.DefaultPort : null);

            // Split optional "/ntpPort" first (only valid for NTS, e.g. "127.0.0.1:14460/12123").
            var slash = text.LastIndexOf('/');
            if (slash > 0)
            {
                var portText = text[(slash + 1)..];
                if (!UInt16.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedNtp) || parsedNtp == 0)
                    throw new UsageException($"'{Spec}' has an invalid NTP port '{portText}'.");
                ntpPort = IPPort.Parse(parsedNtp);
                text    = text[..slash];
            }

            // Split optional ":port" unless bare IPv6 literal without brackets.
            var isBareIPv6 = System.Net.IPAddress.TryParse(text, out var literal) &&
                             literal.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 &&
                             !text.StartsWith('[');

            if (!isBareIPv6)
            {
                var colon = text.LastIndexOf(':');
                if (colon > text.LastIndexOf(']'))
                {
                    var portText = text[(colon + 1)..];
                    if (!UInt16.TryParse(portText, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedPort) || parsedPort == 0)
                        throw new UsageException($"'{Spec}' has an invalid port '{portText}'.");

                    if (Protection == NTPProtection.NTS)
                        kePort  = IPPort.Parse(parsedPort);
                    else
                        ntpPort = IPPort.Parse(parsedPort);

                    text = text[..colon];
                }

                text = text.Trim('[', ']');
            }

            if (!DomainName.TryParse(text, out var hostname, out var hostnameError))
                throw new UsageException($"'{Spec}' is not a valid host name: {hostnameError}");

            return (hostname, kePort, ntpPort);

        }

        #endregion

    }

}
