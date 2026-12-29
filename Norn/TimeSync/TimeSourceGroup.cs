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

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Norn.Monitoring;
using org.GraphDefined.Vanaheimr.Norn.NTS;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.TimeSync
{

    /// <summary>
    /// A set of time sources asked together, and the rules for believing them.
    /// </summary>
    /// <remarks>
    /// The arrangement described by the Secure Time Synchronization white paper:
    /// servers carry a priority, the lowest priority is asked first, servers
    /// sharing a priority are asked at the same time, and a group needs a
    /// minimum number of trustworthy answers before it has a time at all.
    ///
    /// The white paper names two groups, and the names are worth keeping: a
    /// "legal" group for billing and tariffs, which is asked rarely and held to
    /// a quorum, and a "local" group for load balancing, which is asked often
    /// and may be a single server on the same site. They differ in how often
    /// they are asked and in how much they have to agree, not in mechanism.
    ///
    /// The measuring itself is Norn's existing engine. This adds the part the
    /// engine has no opinion about: which servers to ask first, when to stop
    /// asking, and whether what came back is a time or merely data.
    /// </remarks>
    public class TimeSourceGroup
    {

        #region Data

        private readonly List<NTSServerEndpoint> sources;

        #endregion

        #region Properties

        /// <summary>
        /// What this group is for. "legal" and "local" are the well-known ones.
        /// </summary>
        public String                          Name          { get; }

        /// <summary>
        /// The servers of this group, in no particular order - the priorities
        /// decide the order, not the list.
        /// </summary>
        public IEnumerable<NTSServerEndpoint>  Sources
            => sources;

        /// <summary>
        /// How many servers must answer trustworthily for this group to have a
        /// time.
        /// </summary>
        /// <remarks>
        /// One is a group that believes whoever answers. Two is the smallest
        /// number that can notice a server disagreeing with the world, and the
        /// white paper's recommended value for a legal group. Two that disagree
        /// have no time, though, and nothing to choose between them by: three is
        /// the smallest number in which one that is wrong is outvoted.
        ///
        /// The default is one. A group left at it steers its clock by a single
        /// server whenever only one answers, and that server can move the time
        /// by as much as it likes: this is what asking one server means, and
        /// not an oversight. Whoever needs more than one server's word says so
        /// here.
        /// </remarks>
        public Byte                            MinServers    { get; }

        /// <summary>
        /// The gap between answers at which the disagreement must be written
        /// into the secure metrological log book - and beyond which answers no
        /// longer count as agreeing: a round has a time only if a majority of
        /// them lies within it.
        /// </summary>
        public TimeSpan                        MaxDeviation  { get; }

        /// <summary>
        /// When the answers count as agreeing: within <see cref="MaxDeviation"/>, or where
        /// they can all be right at once.
        /// </summary>
        /// <remarks>
        /// The latter needs servers that say honestly how good they are, and finds one that is
        /// wrong by seconds where the former waits for a minute. MaxDeviation then only says
        /// from where on the disagreement is written down.
        /// </remarks>
        public TimeSourceAgreement             Agreement     { get; }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a new group of time sources.
        /// </summary>
        /// <param name="Name">What this group is for, e.g. "legal" or "local".</param>
        /// <param name="Sources">Its servers.</param>
        /// <param name="MinServers">How many must answer for the group to have a time (default: 1, which believes a single server - see <see cref="MinServers"/>).</param>
        /// <param name="MaxDeviation">The gap at which their disagreement is recorded, and within which a majority must agree (default: 60 seconds).</param>
        /// <param name="Agreement">When the answers count as agreeing (default: within MaxDeviation, as the white paper has it).</param>
        public TimeSourceGroup(String                          Name,
                               IEnumerable<NTSServerEndpoint>  Sources,
                               Byte?                           MinServers     = null,
                               TimeSpan?                       MaxDeviation   = null,
                               TimeSourceAgreement             Agreement      = TimeSourceAgreement.WithinMaxDeviation)
        {

            this.Name          = Name;
            this.sources       = [.. Sources];
            this.MinServers    = MinServers   ?? 1;
            this.MaxDeviation  = MaxDeviation ?? TimeSpan.FromSeconds(60);
            this.Agreement     = Agreement;

        }

        #endregion


        #region Bands()

        /// <summary>
        /// The enabled servers, gathered into the bands they will be asked in.
        /// </summary>
        /// <remarks>
        /// Public because it is worth being able to see what a group would do
        /// before it does it - a configuration whose second band can never meet
        /// the quorum is a thing to discover while reading it, not at three in
        /// the morning when the first band goes away.
        /// </remarks>
        public IReadOnlyList<IReadOnlyList<NTSServerEndpoint>> Bands()

            => [.. sources.
                       Where  (source => source.Enabled).
                       GroupBy(source => source.Priority).
                       OrderBy(band   => band.Key).
                       Select (band   => (IReadOnlyList<NTSServerEndpoint>) [.. band])];

        #endregion

        #region Measure(Engine, DNSClient, CancellationToken)

        /// <summary>
        /// Ask this group for the time.
        /// </summary>
        /// <remarks>
        /// Band by band, stopping at the first one that produces a usable time.
        /// A band that cannot reach the quorum - because it holds fewer servers
        /// than MinServers, because too few of them answered, or because those
        /// that answered disagree - is not a failure of the group; it is a reason to ask the next one. The group
        /// has failed only when the last band has been asked.
        ///
        /// What comes back when every band failed is the verdict of the last
        /// band asked, not an empty one, because "the fallback answered once
        /// and I needed two" is a different thing to debug than "nothing
        /// answered at all", and both are worth telling apart in a log book.
        /// </remarks>
        /// <param name="Engine">The measurement engine doing the asking.</param>
        /// <param name="DNSClient">How names are resolved.</param>
        /// <param name="Preflight">Whether every server asked is first sent a packet whose answer is ignored - see MeasurementEngine.MeasureSingleServer.</param>
        public async Task<TimeSyncVerdict> Measure(MeasurementEngine  Engine,
                                                   DNSClient          DNSClient,
                                                   CancellationToken  CancellationToken  = default,
                                                   Boolean            Preflight          = false)
        {

            TimeSyncVerdict? lastVerdict = null;

            foreach (var band in Bands())
            {

                var round    = await Engine.MeasureServersParallel(band, DNSClient, CancellationToken, Preflight);
                var verdict  = TimeSyncVerdict.From(round.ServerResults, MinServers, MaxDeviation, Agreement);

                if (verdict.IsUsable)
                    return verdict;

                lastVerdict = verdict;

            }

            return lastVerdict ?? TimeSyncVerdict.From([], MinServers, MaxDeviation, Agreement);

        }

        #endregion


        #region Describe()

        /// <summary>
        /// A group of time servers as a log line names it: every server in the
        /// order configured, with whatever about it is not the usual.
        /// </summary>
        /// <remarks>
        /// All of them, and all of that, because this is also what a change is
        /// found by. It used to be the names of the servers switched on, in the
        /// order they are asked: a server given another priority or a port of
        /// its own was a change the log book never heard of, and one switched
        /// off simply went missing from the line.
        /// </remarks>
        public String Describe()

            => String.Join(", ", Sources.Select(source => {

                   var unusual = new List<String>();

                   if (source.Priority  != 0)                            unusual.Add($"priority {source.Priority}");
                   if (source.NTSKEPort != NTSClient.DefaultNTSKE_Port)  unusual.Add($"NTS-KE port {source.NTSKEPort}");
                   if (source.NTPPort   != NTSClient.DefaultNTP_Port)    unusual.Add($"NTP port {source.NTPPort}");
                   if (!source.Enabled)                                  unusual.Add("switched off");

                   return unusual.Count == 0
                              ? source.Hostname.Trimmed
                              : $"{source.Hostname.Trimmed} ({String.Join(", ", unusual)})";

               }));

        #endregion


        #region (override) ToString()

        public override String ToString()

            => $"'{Name}': {sources.Count(source => source.Enabled)} source(s) in {Bands().Count} band(s), at least {MinServers} must answer";

        #endregion

    }

}
