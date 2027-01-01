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

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Norn.Roughtime;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.CLI.Commands
{

    /// <summary>
    /// <c>norn roughtime</c> — query RFC 10049 Roughtime servers (single or chained), inspect
    /// crypto-agile suites (Ed25519, Ed448, ML-DSA, hybrids, SLH-DSA) and verify malfeasance reports.
    /// </summary>
    public static class RoughtimeCommand
    {

        public const String Usage = """
            Usage:
              norn roughtime <host> --public-key <base64> [options]
              norn roughtime --servers <file.json> [options]
              norn roughtime --verify-malfeasance <file.json> [--json]
              norn roughtime --list-suites

              Query RFC 10049 Roughtime servers (over UDP or TCP) for rough time bootstrapping
              and cryptographic malfeasance detection.

            Options:
              --port <n>                    Server port (default: 5319)
              --public-key <base64>         Server's pinned long-term public key (single-server mode)
              --suite <name>                Signature suite (default: ed25519; see --list-suites)
              --udp, --tcp                  Force UDP or TCP transport (default: UDP for classical, TCP for PQC)
              --servers <file.json>         RFC 10049 § 8.3 server list JSON for chained queries
              --min-servers <n>             Minimum distinct servers required in chain (default: 3, RFC 10049 § 8.1)
              --no-repeat                   Query each server once instead of twice in the chain
              --malfeasance-out <file>      Write application/roughtime-malfeasance+json if detected
              --verify-malfeasance <file>   Cryptographically verify a malfeasance report JSON file
              --list-suites                 List all supported Roughtime signature suites and version IDs
              --timeout <s>                 Timeout per server exchange (default: 5)
              --json                        Emit one JSON object instead of text.

            Exit codes:
              0  valid time obtained (or malfeasance proved with --verify-malfeasance)
              1  query failed, malfeasance detected, or report invalid
              2  the command line could not be understood
            """;


        public static IEnumerable<String> ValuedOptions
            => [ "--port", "--public-key", "--suite", "--servers", "--min-servers",
                 "--malfeasance-out", "--verify-malfeasance", "--timeout" ];


        public static async Task<Int32> Run(CommandLine        Arguments,
                                            Output             Output,
                                            CancellationToken  CancellationToken)
        {

            var listSuites          = Arguments.Flag("--list-suites");
            var forceUdp            = Arguments.Flag("--udp");
            var forceTcp            = Arguments.Flag("--tcp");
            var noRepeat            = Arguments.Flag("--no-repeat");
            var port                = Arguments.PortValue("--port") ?? RoughtimeProtocol.DefaultPort;
            var publicKeyB64        = Arguments.Value("--public-key");
            var suiteName           = Arguments.Value("--suite", "ed25519")!;
            var serversFile         = Arguments.Value("--servers");
            var minServers          = Arguments.CountValue("--min-servers", 3);
            var malfeasanceOut      = Arguments.Value("--malfeasance-out");
            var verifyMalfeasance   = Arguments.Value("--verify-malfeasance");
            var timeout             = Arguments.SecondsValue("--timeout") ?? TimeSpan.FromSeconds(5);

            Arguments.ThrowOnUnknownOptions();

            if (forceUdp && forceTcp)
                throw new UsageException("--udp and --tcp contradict each other.");

            if (listSuites)
            {
                var suitesArr = new JArray();
                Output.Line("Supported Roughtime signature suites (RFC 10049 § 12.2):");
                Output.Line();
                foreach (var s in RoughtimeSuites.All)
                {
                    Output.Field(s.PublicKeyType, $"version 0x{s.VersionId:X8}, pubkey {s.PublicKeySize} B, sig {s.SignatureSize} B{(s.IsPostQuantum ? " [PQC]" : "")}");
                    suitesArr.Add(new JObject(
                        new JProperty("publicKeyType",  s.PublicKeyType),
                        new JProperty("versionId",      s.VersionId),
                        new JProperty("versionHex",     $"0x{s.VersionId:X8}"),
                        new JProperty("publicKeySize",  s.PublicKeySize),
                        new JProperty("signatureSize",  s.SignatureSize),
                        new JProperty("postQuantum",    s.IsPostQuantum)
                    ));
                }
                Output.Json(new JObject(new JProperty("suites", suitesArr)));
                return 0;
            }

            if (verifyMalfeasance is not null)
            {
                String jsonText;
                try
                {
                    jsonText = await File.ReadAllTextAsync(verifyMalfeasance, CancellationToken);
                }
                catch (Exception e)
                {
                    Output.Error($"could not read '{verifyMalfeasance}': {e.Message}");
                    return 1;
                }

                if (!RoughtimeMalfeasanceReport.TryParseJson(jsonText, out var report, out var parseErr))
                {
                    Output.Error(parseErr);
                    Output.Json(new JObject(new JProperty("validProof", false), new JProperty("error", parseErr)));
                    return 1;
                }

                var proved = report.Verify(out var summary);
                Output.Line(summary);
                Output.Json(new JObject(
                    new JProperty("validProof", proved),
                    new JProperty("responses",  report.Responses.Count),
                    new JProperty("summary",    summary)
                ));
                return proved ? 0 : 1;
            }

            if (serversFile is not null)
            {

                if (Arguments.Positionals.Count != 0)
                    throw new UsageException("Do not pass a positional host alongside --servers.");

                String listJson;
                try
                {
                    listJson = await File.ReadAllTextAsync(serversFile, CancellationToken);
                }
                catch (Exception e)
                {
                    Output.Error($"could not read '{serversFile}': {e.Message}");
                    return 1;
                }

                if (!RoughtimeServerEndpoint.TryParseServerList(listJson, out var servers, out var listErr))
                    throw new UsageException(listErr);

                var client = new RoughtimeClient(timeout);
                var chain  = await client.QueryChainAsync(servers, !noRepeat, minServers, CancellationToken);

                CancellationToken.ThrowIfCancellationRequested();

                if (chain.MalfeasanceDetected && chain.MalfeasanceReport is not null && malfeasanceOut is not null)
                    await File.WriteAllTextAsync(malfeasanceOut, chain.MalfeasanceReport.ToJson(), CancellationToken);

                Output.Line($"Roughtime chain ({servers.Count} server(s))");
                Output.Line();
                Output.Field("Success",     chain.Success ? "yes" : "no");
                Output.Field("Malfeasance", chain.MalfeasanceDetected ? "DETECTED" : "none");

                if (chain.Midpoint is DateTimeOffset mid)
                    Output.Field("Midpoint", mid.ToString("u"));

                if (chain.Radius is TimeSpan rad)
                    Output.Field("Radius", $"{rad.TotalSeconds:0} s");

                if (chain.ErrorMessage is not null)
                    Output.Field("Error", chain.ErrorMessage);

                Output.Json(new JObject(
                    new JProperty("success",              chain.Success),
                    new JProperty("malfeasanceDetected",  chain.MalfeasanceDetected),
                    new JProperty("midpoint",             chain.Midpoint?.ToString("O")),
                    new JProperty("radiusSeconds",        chain.Radius?.TotalSeconds),
                    new JProperty("error",                chain.ErrorMessage),
                    new JProperty("responses",            new JArray(chain.Responses.Select(r => new JObject(
                        new JProperty("server",          r.ServerName),
                        new JProperty("success",         r.Success),
                        new JProperty("transport",       r.Transport.ToString().ToLowerInvariant()),
                        new JProperty("version",         $"0x{r.NegotiatedVersion:X8}"),
                        new JProperty("midpointSeconds", r.MidpointSeconds),
                        new JProperty("radiusSeconds",   r.RadiusSeconds),
                        new JProperty("error",           r.ErrorMessage)
                    ))))
                ));

                if (!chain.Success)
                    Output.Error(chain.ErrorMessage ?? "Roughtime chain failed.");

                return chain.Success ? 0 : 1;

            }

            if (Arguments.Positionals.Count != 1)
                throw new UsageException("Expected one host name (or --servers <file.json>).");

            if (String.IsNullOrWhiteSpace(publicKeyB64))
                throw new UsageException("--public-key <base64> is required for single-server Roughtime queries.");

            if (!RoughtimeSuites.TryGetByPublicKeyType(suiteName, out var suite))
                throw new UsageException($"Unknown Roughtime suite '{suiteName}'. Try 'norn roughtime --list-suites'.");

            Byte[] pubKey;
            try
            {
                pubKey = Convert.FromBase64String(publicKeyB64);
            }
            catch (FormatException)
            {
                throw new UsageException("--public-key is not valid base64.");
            }

            if (pubKey.Length != suite.PublicKeySize)
                throw new UsageException($"--public-key has {pubKey.Length} octets; {suite.PublicKeyType} requires {suite.PublicKeySize}.");

            var host       = Arguments.Positionals[0];
            var transport  = forceTcp ? RoughtimeTransport.Tcp
                           : forceUdp ? RoughtimeTransport.Udp
                                      : suite.IsPostQuantum
                                            ? RoughtimeTransport.Tcp
                                            : RoughtimeTransport.Udp;

            var endpoint   = new RoughtimeServerEndpoint(host, suite, pubKey, [ new RoughtimeAddress(transport, host, port) ]);
            var rtClient   = new RoughtimeClient(timeout);
            var result     = await rtClient.QuerySingleAsync(endpoint, PreferredTransport: transport, CancellationToken: CancellationToken);

            CancellationToken.ThrowIfCancellationRequested();

            Output.Line($"Roughtime query to {host}:{port} ({transport.ToString().ToLowerInvariant()}, {suite.PublicKeyType})");
            Output.Line();

            if (!result.Success)
            {
                Output.Field("Failed", result.ErrorMessage);
                Output.Error($"Roughtime query failed: {result.ErrorMessage}");
                Output.Json(new JObject(
                    new JProperty("host",      host),
                    new JProperty("transport", transport.ToString().ToLowerInvariant()),
                    new JProperty("suite",     suite.PublicKeyType),
                    new JProperty("success",   false),
                    new JProperty("error",     result.ErrorMessage)
                ));
                return 1;
            }

            Output.Field("Version",   $"0x{result.NegotiatedVersion:X8} ({suite.PublicKeyType})");
            Output.Field("Midpoint",  result.Midpoint!.Value.ToString("u"));
            Output.Field("Radius",    $"{result.RadiusSeconds} s");
            Output.Field("RTT",       Output.Duration(result.RoundTripTime));

            Output.Json(new JObject(
                new JProperty("host",              host),
                new JProperty("transport",         result.Transport.ToString().ToLowerInvariant()),
                new JProperty("suite",             suite.PublicKeyType),
                new JProperty("version",           result.NegotiatedVersion),
                new JProperty("versionHex",        $"0x{result.NegotiatedVersion:X8}"),
                new JProperty("success",           true),
                new JProperty("midpoint",          result.Midpoint!.Value.ToString("O")),
                new JProperty("midpointSeconds",   result.MidpointSeconds),
                new JProperty("radiusSeconds",     result.RadiusSeconds),
                new JProperty("rttMilliseconds",   result.RoundTripTime?.TotalMilliseconds)
            ));

            return 0;

        }

    }

}
