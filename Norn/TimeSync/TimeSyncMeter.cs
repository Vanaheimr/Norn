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

using System.Diagnostics.Metrics;

using org.GraphDefined.Vanaheimr.Norn.Monitoring;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.TimeSync
{

    /// <summary>
    /// What the rounds of the <see cref="TimeSourceGroup"/>s of this process come to, published
    /// through <see cref="System.Diagnostics.Metrics"/>: for <c>dotnet-counters</c>, an
    /// OpenTelemetry exporter or a <see cref="MeterListener"/>.
    /// </summary>
    /// <remarks>
    /// What somebody who runs clocks has to be told: that there is no time any more, how far off
    /// the clock is, and which server is not believed - before enough of them are wrong.
    /// </remarks>
    public static class TimeSyncMeter
    {

        #region Data

        /// <summary>
        /// The meter to subscribe to.
        /// </summary>
        public const String MeterName  = "Vanaheimr.Norn.TimeSync";

        private static readonly Meter            meter         = new (MeterName, "1.0.0");

        private static readonly Counter<Int64>   rounds        = meter.CreateCounter<Int64>("norn.timesync.rounds",
                                                                     "{round}",
                                                                     "Rounds of a group, by what came of them.");

        private static readonly Gauge<Double>    offset        = meter.CreateGauge<Double> ("norn.timesync.offset",
                                                                     "s",
                                                                     "How far the time of the last round of the group that had one is ahead of the clock of this machine.");

        private static readonly Gauge<Double>    spread        = meter.CreateGauge<Double> ("norn.timesync.spread",
                                                                     "s",
                                                                     "How far apart the answers of the last round were.");

        private static readonly Counter<Int64>   answers       = meter.CreateCounter<Int64>("norn.timesync.server.answers",
                                                                     "{answer}",
                                                                     "Answers of a server, by what was made of them.");

        private static readonly Gauge<Double>    serverOffset  = meter.CreateGauge<Double> ("norn.timesync.server.offset",
                                                                     "s",
                                                                     "How far the time of a server is ahead of the clock of this machine.");

        private static readonly Gauge<Double>    rootDistance  = meter.CreateGauge<Double> ("norn.timesync.server.root_distance",
                                                                     "s",
                                                                     "How wrong the last answer of a server can be, by its own account and its delay.");

        #endregion


        #region (internal) Record(Group, Verdict)

        /// <summary>
        /// Record what became of a round.
        /// </summary>
        internal static void Record(String Group, TimeSyncVerdict Verdict)
        {

            var group = new KeyValuePair<String, Object?>("norn.group", Group);

            rounds.Add(1, group, new ("norn.outcome", Verdict.Outcome switch {
                                                          TimeSyncOutcome.Usable           => "usable",
                                                          TimeSyncOutcome.ServersDisagree  => "servers_disagree",
                                                          TimeSyncOutcome.TooFewServers    => "too_few_servers",
                                                          _                                => "nothing_answered"
                                                      }));

            if (Verdict.Offset is TimeSpan ahead)
                offset.Record(ahead.TotalSeconds, group);

            if (Verdict.Spread is TimeSpan apart)
                spread.Record(apart.TotalSeconds, group);

            foreach (var result in Verdict.Results)
            {

                var server  = new KeyValuePair<String, Object?>("server.address", result.ServerHostname.Trimmed);
                var trusted = TimeSyncVerdict.CanBeTrusted(result);

                answers.Add(1, group, server, new ("norn.result", !trusted                            ? "failed"
                                                                : Verdict.SetAside.Contains(result)   ? "set_aside"
                                                                : Verdict.IsUsable                    ? "agreed"
                                                                                                      : "undecided"));

                // Of an answer that is not authentic it is not known whose it is.
                if (!trusted || result.NTP is null)
                    continue;

                serverOffset.Record(result.NTP.Offset.TotalSeconds, group, server);

                // An NTPv5 server may leave its dispersion open: that is infinity, and no gauge.
                if (Double.IsFinite(result.NTP.RootDistanceSeconds))
                    rootDistance.Record(result.NTP.RootDistanceSeconds, group, server);

            }

        }

        #endregion

    }

}
