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

namespace org.GraphDefined.Vanaheimr.Norn.Roughtime
{

    /// <summary>
    /// The counters and timing histogram of a running <see cref="RoughtimeServer"/>, published
    /// through <see cref="System.Diagnostics.Metrics"/> under <see cref="MeterName"/>: for
    /// <c>dotnet-counters</c>, an OpenTelemetry exporter, or a <see cref="MeterListener"/>.
    /// </summary>
    public sealed class RoughtimeServerMeter : IDisposable
    {

        #region Data

        /// <summary>
        /// The meter name to subscribe to (parallels <c>Vanaheimr.Norn.NTS.Server</c>).
        /// </summary>
        public const String MeterName = "Vanaheimr.Norn.Roughtime.Server";

        private readonly Meter                          meter;
        private readonly KeyValuePair<String, Object?>  serverPort;
        private readonly Histogram<Double>              responseDuration;

        #endregion

        #region Constructor(s)

        internal RoughtimeServerMeter(RoughtimeServer Server)
        {

            var port = (Int32) (Server.UdpPort?.ToUInt16()
                                ?? Server.TcpPort?.ToUInt16()
                                ?? RoughtimeProtocol.DefaultPort.ToUInt16());

            meter      = new Meter(MeterName, "1.0.0");
            serverPort = new KeyValuePair<String, Object?>("server.port", port);

            meter.CreateObservableCounter(
                "norn.roughtime.server.requests",
                () => {
                    var m = Server.Metrics;
                    return new[] {
                        new Measurement<Int64>(m.UdpRequestsReceived, serverPort, new KeyValuePair<String, Object?>("norn.transport", "udp")),
                        new Measurement<Int64>(m.TcpRequestsReceived, serverPort, new KeyValuePair<String, Object?>("norn.transport", "tcp"))
                    };
                },
                "{request}",
                "Roughtime requests received."
            );

            meter.CreateObservableCounter(
                "norn.roughtime.server.responses",
                () => new Measurement<Int64>(Server.Metrics.ResponsesSent, serverPort),
                "{response}",
                "Roughtime signed responses sent."
            );

            meter.CreateObservableCounter(
                "norn.roughtime.server.requests.refused",
                () => {
                    var m = Server.Metrics;
                    return new[] {
                        new Measurement<Int64>(m.RequestsIgnored,      serverPort, new KeyValuePair<String, Object?>("norn.reason", "invalid")),
                        new Measurement<Int64>(m.AmplificationRefused, serverPort, new KeyValuePair<String, Object?>("norn.reason", "amplification"))
                    };
                },
                "{request}",
                "Roughtime requests ignored or refused for amplification protection."
            );

            meter.CreateObservableCounter(
                "norn.roughtime.server.delegation_rotations",
                () => new Measurement<Int64>(Server.Metrics.DelegationRotations, serverPort),
                "{rotation}",
                "Online delegated key rotations performed."
            );

            meter.CreateObservableUpDownCounter(
                "norn.roughtime.server.connections.active",
                () => new Measurement<Int64>(Server.OpenTcpConnections, serverPort),
                "{connection}",
                "Roughtime TCP connections currently open."
            );

            meter.CreateObservableCounter(
                "norn.roughtime.server.connections.refused",
                () => new Measurement<Int64>(
                    Server.Metrics.TcpConnectionsRejected,
                    serverPort,
                    new KeyValuePair<String, Object?>("norn.reason", "too_many")
                ),
                "{connection}",
                "Roughtime TCP connections closed because per-client or global concurrency limits were reached."
            );

            responseDuration = meter.CreateHistogram<Double>(
                                   "norn.roughtime.server.response.duration",
                                   "s",
                                   "From receiving a Roughtime request until its response was built.",
                                   advice: new InstrumentAdvice<Double> {
                                       HistogramBucketBoundaries = [ 0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 1 ]
                                   }
                               );

        }

        #endregion


        internal void RecordResponseDuration(TimeSpan Duration, RoughtimeTransport Transport)
        {
            if (responseDuration.Enabled)
                responseDuration.Record(
                    Duration.TotalSeconds,
                    serverPort,
                    new KeyValuePair<String, Object?>("norn.transport", Transport == RoughtimeTransport.Tcp ? "tcp" : "udp")
                );
        }

        public void Dispose()
            => meter.Dispose();

    }

}
