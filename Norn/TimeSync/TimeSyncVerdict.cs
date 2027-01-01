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

using org.GraphDefined.Vanaheimr.Norn.Monitoring;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.TimeSync
{

    /// <summary>
    /// Whether a group of time sources produced a time that may be used.
    /// </summary>
    public enum TimeSyncOutcome
    {

        /// <summary>
        /// Nobody answered in a way that could be trusted.
        /// </summary>
        NothingAnswered,

        /// <summary>
        /// Somebody answered, but fewer than the group insists on.
        /// </summary>
        TooFewServers,

        /// <summary>
        /// Enough servers answered, and they do not agree: no majority of them can be
        /// right at once - or, where the group asks for that, lies within its
        /// MaxDeviation of one another -, or that majority is
        /// smaller than the number the group insists on. There is no time here -
        /// only several, and nothing to choose between them by.
        /// </summary>
        ServersDisagree,

        /// <summary>
        /// Enough servers answered and agreed well enough to steer a clock by.
        /// </summary>
        Usable

    }


    /// <summary>
    /// What a group of time sources concluded from one round of measurements.
    /// </summary>
    /// <remarks>
    /// Carries both halves on purpose: the answer a clock needs - may I use
    /// this, and by how much am I off - and the individual measurements that
    /// produced it, because a metrological log book records what was asked and
    /// what each one said, not merely the conclusion.
    /// </remarks>
    public class TimeSyncVerdict
    {

        #region Data

        /// <summary>
        /// The root distance from which on a server says too little about the time to
        /// be counted, in seconds: MAXDIST of RFC 5905, App. A.5.5.3.
        /// </summary>
        /// <remarks>
        /// An answer that may be wrong by anything agrees with everybody. Counted, it
        /// would make a majority of any one other server.
        /// </remarks>
        public const Double MaxRootDistance = 1.0;

        #endregion

        #region Properties

        /// <summary>
        /// Whether this round produced a usable time.
        /// </summary>
        public TimeSyncOutcome                      Outcome            { get; }

        /// <summary>
        /// The offset to apply, or none when there is nothing to apply.
        /// </summary>
        /// <remarks>
        /// The median of the answers rather than their mean. One server that is
        /// wrong - broken, lying, or merely far away through a congested link -
        /// moves a mean by as much as it is wrong, and moves a median by nothing
        /// at all as long as it is outnumbered. That is the entire reason for
        /// asking several servers.
        ///
        /// It is the median of those that agree, and there is one only if they are the
        /// majority. Where they have to agree within their root distance it is no
        /// further than where all of them can be right.
        /// </remarks>
        public TimeSpan?                            Offset             { get; }

        /// <summary>
        /// How far apart the answers were: the widest gap between any two.
        /// </summary>
        public TimeSpan?                            Spread             { get; }

        /// <summary>
        /// Whether that gap reached the group's MaxDeviation and must therefore
        /// be recorded in the secure metrological log book.
        /// </summary>
        /// <remarks>
        /// The white paper asks for it to be recorded, and it is recorded whatever
        /// the outcome. Whether there is still a time is another question, and
        /// <see cref="Agreeing"/> answers it: a majority that agrees outvotes the
        /// rest, and the round is usable with this flag set. Without such a
        /// majority the outcome is <see cref="TimeSyncOutcome.ServersDisagree"/>.
        ///
        /// Nor does this flag say that they agree where it is not set: by the
        /// "Agreement" rule of section 3.2.3 of the white paper servers that are
        /// seconds apart disagree, where each claims to be right to milliseconds.
        /// </remarks>
        public Boolean                              DeviationExceeded  { get; }

        /// <summary>
        /// How many of the answers agree: the size of the largest set of them that
        /// can be right at once. Under <see cref="TimeSourceAgreement.WithinMaxDeviation"/>
        /// that of the largest set within MaxDeviation of one another, which is all of
        /// them where the spread stayed below it.
        /// </summary>
        public Int32                                Agreeing           { get; }

        /// <summary>
        /// By which rule they had to agree.
        /// </summary>
        public TimeSourceAgreement                  Agreement          { get; }

        /// <summary>
        /// The servers that answered in a way that could be trusted, and were not
        /// believed: outvoted by those that agree - the falsetickers of RFC 5905 - or,
        /// under <see cref="TimeSourceAgreement.WithinRootDistance"/>, unable to say
        /// what the time is to within <see cref="MaxRootDistance"/>.
        /// </summary>
        /// <remarks>
        /// Where the servers disagree without a majority nobody was outvoted, and it is
        /// not known who is wrong: then those that contradict each other are not in here.
        /// </remarks>
        public IReadOnlyList<NTSMeasurementResult>  SetAside           { get; }

        /// <summary>
        /// How many servers answered in a way that could be trusted.
        /// </summary>
        public Int32                                Answered           { get; }

        /// <summary>
        /// How many the group insisted on.
        /// </summary>
        public Int32                                Required           { get; }

        /// <summary>
        /// Every measurement of this round, trusted or not.
        /// </summary>
        public IReadOnlyList<NTSMeasurementResult>  Results            { get; }


        /// <summary>
        /// Whether a clock may be steered by this.
        /// </summary>
        public Boolean IsUsable
            => Outcome == TimeSyncOutcome.Usable;

        #endregion

        #region Constructor(s)

        private TimeSyncVerdict(TimeSyncOutcome                      Outcome,
                                TimeSpan?                            Offset,
                                TimeSpan?                            Spread,
                                Boolean                              DeviationExceeded,
                                Int32                                Answered,
                                Int32                                Required,
                                IReadOnlyList<NTSMeasurementResult>  Results,
                                Int32?                               Agreeing   = null,
                                TimeSourceAgreement                  Agreement  = TimeSourceAgreement.WithinMaxDeviation,
                                IReadOnlyList<NTSMeasurementResult>? SetAside   = null)
        {

            this.Outcome            = Outcome;
            this.Offset             = Offset;
            this.Spread             = Spread;
            this.DeviationExceeded  = DeviationExceeded;
            this.Answered           = Answered;
            this.Agreeing           = Agreeing ?? Answered;
            this.Required           = Required;
            this.Results            = Results;
            this.Agreement          = Agreement;
            this.SetAside           = SetAside ?? [];

        }

        #endregion


        #region (static) CanBeTrusted(Result)

        /// <summary>
        /// Whether one measurement may take part in deciding the time.
        /// </summary>
        /// <remarks>
        /// The authentication check is not a formality here. An NTP answer that
        /// did not authenticate is an answer from nobody in particular, and the
        /// whole point of NTS is that such an answer never reaches the clock -
        /// so it does not reach the median either, however plausible it looks.
        ///
        /// Nor does the answer of a server that says its own clock is not
        /// synchronized - leap indicator 3, or a stratum of 0 or of 16 and
        /// above - although nothing here asks: NTSResponseValidator turns it
        /// into a failed query long before it is a measurement.
        ///
        /// Nor does the answer of a server that was asked for a signed response
        /// - its endpoint says SignedResponses - and gave none whose signature
        /// checked: none at all, one whose signature is not the one of its key,
        /// or one by a key its key exchange did not name. A server that is
        /// known to sign and does not is either not the server, or one whose
        /// signing keys somebody else has; and where it was asked, its signed
        /// word is what the time handed out on its strength is to rest on.
        ///
        /// A server configured for another protection than NTS has no NTS to
        /// authenticate: NTP over TLS and NTP over SSH are protected by their
        /// connection, which a measurement came through or did not, and NTP
        /// without authentication was chosen as such by whoever configured it -
        /// for a group no time of calibration law rests on.
        /// </remarks>
        public static Boolean CanBeTrusted(NTSMeasurementResult Result)

            => Result.Success                          &&
               Result.NTP is not null                  &&
               Result.NTP.Success                      &&
               (Result.NTP.NTSAuthenticationValid || Result.NTP.Protection != NTPProtection.NTS) &&
               Result.SignedResponse is not { Verified: not true };

        #endregion

        #region (static) SignatureProblem(Result)

        /// <summary>
        /// Why the signed response a server was asked for does not count - or
        /// null where it was not asked for one, or its signature checked.
        /// </summary>
        public static String? SignatureProblem(NTSMeasurementResult Result)

            => Result.SignedResponse switch {
                   null                     => null,
                   { Verified: true }       => null,
                   { Success: false } none  => $"asked for a signed response, and got none: {none.ErrorMessage ?? "no answer"}",
                   { Verified: false } bad  => $"its signed response is not signed by its key {bad.KeyId}: {bad.ErrorMessage ?? "the signature does not check"}",
                   var notChecked           => $"its signed response could not be checked: {notChecked.ErrorMessage ?? $"its key exchange named no key {notChecked.KeyId}"}"
               };

        #endregion

        #region (static) From(Results, MinServers, MaxDeviation, Agreement = WithinRootDistance)

        /// <summary>
        /// Decide what a round of measurements amounts to.
        /// </summary>
        /// <param name="Results">The measurements of one round.</param>
        /// <param name="MinServers">How many trustworthy answers the group insists on.</param>
        /// <param name="MaxDeviation">The gap at which the spread must be written down.</param>
        /// <param name="Agreement">When the answers count as agreeing (default: where they can all be right at once, as the white paper has it).</param>
        public static TimeSyncVerdict From(IReadOnlyList<NTSMeasurementResult>  Results,
                                           Byte                                 MinServers,
                                           TimeSpan                             MaxDeviation,
                                           TimeSourceAgreement                  Agreement   = TimeSourceAgreement.WithinRootDistance)
        {

            var required  = Math.Max((Int32) MinServers, 1);
            var trusted   = Results.Where  (CanBeTrusted).
                                    OrderBy(result => result.NTP!.Offset).
                                    ToArray();

            if (Agreement == TimeSourceAgreement.WithinRootDistance)
                return FromRootDistances(Results, trusted, required, MaxDeviation);

            var offsets   = trusted.Select(result => result.NTP!.Offset).ToArray();

            if (offsets.Length == 0)
                return new TimeSyncVerdict(
                           TimeSyncOutcome.NothingAnswered,
                           null,
                           null,
                           false,
                           0,
                           required,
                           Results
                       );

            var spread             = offsets[^1] - offsets[0];
            var deviationExceeded  = spread >= MaxDeviation;

            if (offsets.Length < required)
                return new TimeSyncVerdict(
                           TimeSyncOutcome.TooFewServers,
                           null,
                           spread,
                           deviationExceeded,
                           offsets.Length,
                           required,
                           Results
                       );

            // Those that agree: the longest run of the sorted answers that stays within
            // MaxDeviation from its first to its last. Everything, as a rule.
            var agreeingFrom   = 0;
            var agreeingCount  = offsets.Length;

            if (deviationExceeded)
            {

                agreeingCount       = 1;
                var agreeingSpread  = TimeSpan.MaxValue;
                var ambiguousTie    = false;

                for (Int32 first = 0, last = 0; last < offsets.Length; last++)
                {

                    while (offsets[last] - offsets[first] >= MaxDeviation && first < last)
                        first++;

                    var count        = last - first + 1;
                    var windowSpread = offsets[last] - offsets[first];

                    if (count > agreeingCount)
                    {
                        agreeingFrom   = first;
                        agreeingCount  = count;
                        agreeingSpread = windowSpread;
                        ambiguousTie   = false;
                    }
                    else if (count == agreeingCount)
                    {
                        if (windowSpread < agreeingSpread)
                        {
                            agreeingFrom   = first;
                            agreeingSpread = windowSpread;
                            ambiguousTie   = false;
                        }
                        else if (windowSpread == agreeingSpread && first != agreeingFrom)
                        {
                            ambiguousTie   = true;
                        }
                    }

                }

                // They have to be more than half, unambiguously tighter than any equal-size
                // competing cluster, and as many as the group insists on, because the others
                // have said nothing that could be used.
                if (ambiguousTie                      ||
                    agreeingCount * 2 <= offsets.Length ||
                    agreeingCount     <  required)
                {
                    return new TimeSyncVerdict(
                               TimeSyncOutcome.ServersDisagree,
                               null,
                               spread,
                               deviationExceeded,
                               offsets.Length,
                               required,
                               Results,
                               agreeingCount
                           );
                }

            }

            // Sorted above, so the middle one is the median. With an even count
            // there is no middle one and the two either side are averaged, which
            // is the usual reading of a median and keeps two servers from having
            // to agree exactly before their answer can be used.
            return new TimeSyncVerdict(
                       TimeSyncOutcome.Usable,
                       Median(offsets.AsSpan(agreeingFrom, agreeingCount)),
                       spread,
                       deviationExceeded,
                       offsets.Length,
                       required,
                       Results,
                       agreeingCount,
                       SetAside: [ .. trusted[..agreeingFrom], .. trusted[(agreeingFrom + agreeingCount)..] ]
                   );

        }

        #endregion

        #region (private static) Median(Sorted)

        private static TimeSpan Median(ReadOnlySpan<TimeSpan> Sorted)

            => Sorted.Length % 2 == 1
                   ?  Sorted[Sorted.Length / 2]
                   : (Sorted[Sorted.Length / 2 - 1] + Sorted[Sorted.Length / 2]) / 2;

        #endregion

        #region (private static) FromRootDistances(Results, Trusted, Required, MaxDeviation)

        /// <summary>
        /// The selection of RFC 5905 § 11.2.1: what the time is by the servers that can
        /// all be right at once, where they are the majority.
        /// </summary>
        /// <param name="Results">The measurements of the round.</param>
        /// <param name="Trusted">Those that can be trusted, by their offset.</param>
        /// <param name="Required">How many have to agree at least.</param>
        /// <param name="MaxDeviation">The gap at which the spread must be written down.</param>
        private static TimeSyncVerdict FromRootDistances(IReadOnlyList<NTSMeasurementResult>  Results,
                                                         NTSMeasurementResult[]               Trusted,
                                                         Int32                                Required,
                                                         TimeSpan                             MaxDeviation)
        {

            var fit                = Trusted.Where(result => result.NTP!.RootDistanceSeconds <  MaxRootDistance).ToArray();
            var setAside           = Trusted.Except(fit).ToList();
            var spread             = fit.Length > 0
                                         ? fit[^1].NTP!.Offset - fit[0].NTP!.Offset
                                         : (TimeSpan?) null;
            var deviationExceeded  = spread >= MaxDeviation;

            TimeSyncVerdict Verdict(TimeSyncOutcome Outcome, Int32 Agreeing, TimeSpan? Offset = null)
                => new (Outcome,
                        Offset,
                        spread,
                        deviationExceeded,
                        fit.Length,
                        Required,
                        Results,
                        Agreeing,
                        TimeSourceAgreement.WithinRootDistance,
                        setAside);

            if (fit.Length == 0)
                return Verdict(TimeSyncOutcome.NothingAnswered, 0);

            if (fit.Length < Required)
                return Verdict(TimeSyncOutcome.TooFewServers, fit.Length);

            // Where the true time is by each of them. Around what was measured and not around
            // what is known about the path made of it: the delay bounds the error of the former.
            var intervals          = fit.Select(result => {

                                         var measured  = (result.NTP!.Offset - result.NTP.OffsetCorrection).TotalSeconds;
                                         var distance  =  result.NTP.RootDistanceSeconds;

                                         return (Result: result, From: measured - distance, To: measured + distance);

                                     }).ToArray();

            // Along all their ends, and those that begin at a time before those that end at it:
            // where most of them are, from the first such place to the last.
            var ends               = intervals.Select(interval => (At: interval.From, Begins: true)).
                                               Concat(intervals.Select(interval => (At: interval.To, Begins: false))).
                                               OrderBy(end => end.At).
                                               ThenBy (end => !end.Begins).
                                               ToArray();

            var open               = 0;
            var most               = 0;
            var from               = 0.0;
            var to                 = 0.0;

            for (var i = 0; i < ends.Length; i++)
            {

                if (!ends[i].Begins)
                {
                    open--;
                    continue;
                }

                if (++open < most)
                    continue;

                if (open > most)
                {
                    most  = open;
                    from  = ends[i].At;
                }

                to = ends[i + 1].At;

            }

            // As a rule that is one place, at which all who agree can be right. It is more than one
            // where two that are precise contradict each other by little, and others that are less
            // so can be right with either: who has all of it in his interval, or his interval in
            // it, agrees. An error is then no larger than what those others admit of themselves.
            // Who has only one end of it is of one opinion and not of the other, which is how a
            // server between two that contradict each other makes no majority of either.
            var agreeing           = intervals.Where (interval => (interval.From <= from && interval.To >= to) ||
                                                                  (interval.From >= from && interval.To <= to)).
                                               Select(interval => interval.Result).
                                               ToArray();

            var agree              = Math.Min(most, agreeing.Length);

            if (agree * 2 <= fit.Length ||
                agree     <  Required)
                return Verdict(TimeSyncOutcome.ServersDisagree, most);

            setAside.AddRange(fit.Except(agreeing));

            // Their median, and not beyond where all of them can be right: one that is far away,
            // and says so, agrees with the others and shall not move the time for that.
            return Verdict(TimeSyncOutcome.Usable,
                           agreeing.Length,
                           TimeSpan.FromSeconds(
                               Math.Clamp(
                                   Median([ .. agreeing.Select(result => result.NTP!.Offset) ]).TotalSeconds,
                                   from,
                                   to
                               )
                           ));

        }

        #endregion


        #region (override) ToString()

        /// <summary>
        /// The verdict as the half sentence a log line ends with.
        /// </summary>
        /// <remarks>
        /// Invariant, because the sentence is English and ends up in log books:
        /// under a German culture it read "+702,4 ms from 4 server(s), spread
        /// 0,5 ms", a decimal comma in the middle of an English sentence, and a
        /// log whose numbers change their punctuation with the machine that
        /// wrote them.
        /// </remarks>
        public override String ToString()
        {

            var without = SetAside.Count > 0
                              ? $", without {String.Join(", ", SetAside.Select(result => result.ServerHostname.Trimmed))}"
                              : "";

            return Outcome switch {
                   TimeSyncOutcome.Usable           => String.Create(CultureInfo.InvariantCulture, $"{Offset!.Value.TotalMilliseconds:+0.0;-0.0} ms from {Answered} server(s), spread {Spread!.Value.TotalMilliseconds:0.0} ms{(DeviationExceeded ? $" - beyond the agreed deviation, {Agreeing} agree" : "")}{without}"),
                   TimeSyncOutcome.ServersDisagree
                       when Agreement == TimeSourceAgreement.WithinRootDistance
                                                    => String.Create(CultureInfo.InvariantCulture, $"{Answered} server(s) answered and disagree: spread {Spread!.Value.TotalMilliseconds:0.0} ms, {Agreeing} can be right at once"),
                   TimeSyncOutcome.ServersDisagree  => String.Create(CultureInfo.InvariantCulture, $"{Answered} server(s) answered and disagree: spread {Spread!.Value.TotalMilliseconds:0.0} ms, {Agreeing} within the agreed deviation"),
                   TimeSyncOutcome.TooFewServers    => $"only {Answered} of {Required} server(s) answered{(SetAside.Count > 0 ? $" to within {MaxRootDistance:0} s" : "")}{without}",
                   _ when SetAside.Count > 0        => $"no server answered to within {MaxRootDistance:0} s{without}",
                   _                                => "no server answered"
               };

        }

        #endregion

    }

}
