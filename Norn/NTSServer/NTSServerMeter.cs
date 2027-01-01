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

using System.Diagnostics.Metrics;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.NTS
{

    /// <summary>
    /// The counters of a running <see cref="NTSServer"/>, published through
    /// <see cref="System.Diagnostics.Metrics"/>: for <c>dotnet-counters</c>, an OpenTelemetry
    /// exporter or a <see cref="MeterListener"/>.
    /// </summary>
    /// <remarks>
    /// The counters are those of <see cref="NTSServer.Metrics"/>, read when somebody asks for
    /// them. So counting costs a request nothing it did not cost before, and the two cannot
    /// contradict each other. What takes time is measured only while somebody listens.
    ///
    /// Every server has a meter of its own, of the same name, for as long as it runs; its
    /// measurements carry the port it answers NTP on, by which two servers of one process are
    /// told apart.
    /// </remarks>
    public sealed class NTSServerMeter : IDisposable
    {

        #region Data

        /// <summary>
        /// The meter to subscribe to.
        /// </summary>
        public const String MeterName  = "Vanaheimr.Norn.NTS.Server";

        private readonly Meter                          meter;
        private readonly KeyValuePair<String, Object?>  serverPort;
        private readonly Histogram<Double>              responseDuration;
        private readonly Histogram<Double>              keyExchangeDuration;

        #endregion

        #region Constructor(s)

        internal NTSServerMeter(NTSServer    Server,
                                Func<Int64>  OpenKeyExchanges,
                                Func<Int64>  OpenNTPRequests)
        {

            meter       = new Meter(MeterName, "1.0.0");
            serverPort  = new KeyValuePair<String, Object?>("server.port", (Int32) Server.UDPPort.ToUInt16());

            #region NTP

            CountBy("norn.ntp.server.requests", "{request}",
                    "NTP requests received.",
                    "norn.transport",
                    metrics => [
                        (metrics.NTPRequestsReceived - metrics.NTPOverSSHRequestsReceived,  "udp"),
                        (metrics.NTPOverTLSRequestsReceived,                                "tls"),
                        (metrics.NTPOverSSHRequestsReceived,                                "ssh")
                    ]);

            CountBy("norn.ntp.server.requests.refused", "{request}",
                    "NTP requests that got no time.",
                    "norn.reason",
                    metrics => [
                        (metrics.NTPRequestsDenied,                                      "access_list"),
                        (metrics.NTPRequestsRateLimited,                                 "rate_limit"),
                        (metrics.NTPRequestsRejected,                                    "too_many"),
                        (metrics.NTPPlainRequestsIgnored,                                "without_nts"),
                        (metrics.NTPRequestsInvalid + metrics.NTPOverTLSRequestsInvalid, "invalid"),
                        (metrics.NTPRequestFailures,                                     "failed")
                    ]);

            CountBy("norn.ntp.server.responses", "{response}",
                    "NTP responses sent, NTS NAKs among them.",
                    "norn.transport",
                    metrics => [
                        (metrics.NTPResponsesSent,         "udp_or_ssh"),
                        (metrics.NTPOverTLSResponsesSent,  "tls")
                    ]);

            Count("norn.ntp.server.responses.signed", "{response}",
                  "Signed second responses sent.",
                  metrics => metrics.NTPSignedResponsesSent);

            Count("norn.ntp.server.kisses", "{response}",
                  "Kisses of death sent to those that ask too often.",
                  metrics => metrics.NTPKissesOfDeathSent);

            Count("norn.ntp.server.ntpv5.requests", "{request}",
                  "Those of the requests that were NTPv5.",
                  metrics => metrics.NTPv5RequestsReceived);

            Count("norn.ntp.server.ntpv5.responses", "{response}",
                  "Those of the responses that were NTPv5.",
                  metrics => metrics.NTPv5ResponsesSent);

            Count("norn.ntp.server.ntpv5.naks", "{response}",
                  "Authentication NAKs sent in NTPv5.",
                  metrics => metrics.NTPv5AuthenticationNAKsSent);

            meter.CreateObservableUpDownCounter("norn.ntp.server.requests.active",
                                                () => new Measurement<Int64>(OpenNTPRequests(), serverPort),
                                                "{request}",
                                                "NTP requests being answered right now.");

            responseDuration     = meter.CreateHistogram<Double>("norn.ntp.server.response.duration",
                                                                 "s",
                                                                 "From the reception of an NTP request until its response was sent.",
                                                                 advice: new InstrumentAdvice<Double> {
                                                                             HistogramBucketBoundaries = [ 0.00001, 0.000025, 0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 1 ]
                                                                         });

            #endregion

            #region NTS-KE

            Count("norn.ntske.server.connections", "{connection}",
                  "Key exchanges begun, over TLS and over SSH.",
                  metrics => metrics.NTSKEConnectionsAccepted);

            CountBy("norn.ntske.server.connections.refused", "{connection}",
                    "Key exchanges that established nothing.",
                    "norn.reason",
                    metrics => [
                        (metrics.NTSKEConnectionsDenied,    "access_list"),
                        (metrics.NTSKEConnectionsRejected,  "too_many"),
                        (metrics.NTSKERequestsInvalid,      "invalid"),
                        (metrics.NTSKEHandshakeFailures,    "failed")
                    ]);

            Count("norn.ntske.server.responses", "{response}",
                  "Responses of the key exchange sent, errors among them.",
                  metrics => metrics.NTSKEResponsesSent);

            meter.CreateObservableUpDownCounter("norn.ntske.server.connections.active",
                                                () => new Measurement<Int64>(OpenKeyExchanges(), serverPort),
                                                "{connection}",
                                                "Key exchanges over TLS open right now.");

            keyExchangeDuration  = meter.CreateHistogram<Double>("norn.ntske.server.duration",
                                                                 "s",
                                                                 "From the acceptance of a connection until the response of its key exchange over TLS was sent.",
                                                                 advice: new InstrumentAdvice<Double> {
                                                                             HistogramBucketBoundaries = [ 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10 ]
                                                                         });

            #endregion

            #region NTP over TLS and over SSH

            Count("norn.ntp_over_tls.server.connections", "{connection}",
                  "Connections of NTP over TLS accepted.",
                  metrics => metrics.NTPOverTLSConnectionsAccepted);

            CountBy("norn.ntp_over_tls.server.connections.refused", "{connection}",
                    "Connections of NTP over TLS that were turned away.",
                    "norn.reason",
                    metrics => [
                        (metrics.NTPOverTLSConnectionsDenied,    "access_list"),
                        (metrics.NTPOverTLSConnectionsRejected,  "too_many"),
                        (metrics.NTPOverTLSHandshakeFailures,    "failed")
                    ]);

            Count("norn.ntp_over_ssh.server.channels", "{channel}",
                  "Channels of NTP over SSH opened and served.",
                  metrics => metrics.NTPOverSSHChannelsOpened);

            CountBy("norn.ntp_over_ssh.server.channels.refused", "{channel}",
                    "Channels of NTP over SSH that were ended by the server.",
                    "norn.reason",
                    metrics => [
                        (metrics.NTPOverSSHChannelsRejected,  "too_many"),
                        (metrics.NTPOverSSHProtocolErrors,    "invalid")
                    ]);

            #endregion


            void CountBy(String                                     Name,
                         String                                     Unit,
                         String                                     Description,
                         String                                     Tag,
                         Func<NTSServerMetrics, (Int64, String)[]>  Values)

                => meter.CreateObservableCounter(
                       Name,
                       () => Values(Server.Metrics).Select(value => new Measurement<Int64>(value.Item1, serverPort, new (Tag, value.Item2))),
                       Unit,
                       Description
                   );

            void Count(String                         Name,
                       String                         Unit,
                       String                         Description,
                       Func<NTSServerMetrics, Int64>  Value)

                => meter.CreateObservableCounter(
                       Name,
                       () => new Measurement<Int64>(Value(Server.Metrics), serverPort),
                       Unit,
                       Description
                   );

        }

        #endregion


        #region (internal) Answered(Duration) / KeysExchanged(Duration)

        /// <summary>
        /// Whether somebody wants to know how long the responses take.
        /// </summary>
        internal Boolean MeasuresResponses
            => responseDuration.Enabled;

        internal void Answered(TimeSpan Duration)
            => responseDuration.Record(Duration.TotalSeconds, serverPort);

        internal void KeysExchanged(TimeSpan Duration)
            => keyExchangeDuration.Record(Duration.TotalSeconds, serverPort);

        #endregion

        #region Dispose()

        /// <summary>
        /// No longer publish the metrics.
        /// </summary>
        public void Dispose()
            => meter.Dispose();

        #endregion

    }

}
