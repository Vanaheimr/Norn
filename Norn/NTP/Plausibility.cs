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

using org.GraphDefined.Vanaheimr.Norn.NTPv5;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.NTP
{

    /// <summary>
    /// What a server says that cannot be, whoever says it: an answer that contradicts itself, the
    /// time its exchange took, or the certificate the server has just shown.
    /// </summary>
    /// <remarks>
    /// NTS does not help here. It says who speaks, and not that it is true.
    /// </remarks>
    internal static class Plausibility
    {

        #region Data

        /// <summary>
        /// How far the timestamps of a server may be off without saying anything against it: 50 ms.
        /// </summary>
        /// <remarks>
        /// A clock that advances in ticks, 15.6 ms on some systems, makes the time between two of
        /// its readings longer by up to one of them, and one that is being slewed runs faster than
        /// ours. RFC 5905 § 8 has the same in mind where it lets a delay that comes out below the
        /// precision of the clock be that precision. What is beyond that is no matter of precision.
        /// </remarks>
        public static readonly TimeSpan Tolerance = TimeSpan.FromMilliseconds(50);

        #endregion


        #region IsImpossibleHold(Held, Elapsed)

        /// <summary>
        /// Whether a server cannot have held a request for as long as it says, T3 - T2: for less
        /// than no time, or for longer than the whole exchange took.
        /// </summary>
        /// <remarks>
        /// The latter is a round-trip delay below zero, RFC 5905 § 8. Clamped to zero it would be
        /// the best sample there can be, with an offset as wrong as the server likes. It is held
        /// against a stopwatch started before the send and not against T1 and T4: those are off
        /// where this machine is busy or its clock is set in between, and no request takes longer
        /// than from before it was sent until its answer was there.
        /// </remarks>
        /// <param name="Held">T3 - T2.</param>
        /// <param name="Elapsed">How long the exchange took by the stopwatch, or null where that is not known.</param>
        public static Boolean IsImpossibleHold(TimeSpan   Held,
                                               TimeSpan?  Elapsed)

            => Held < -Tolerance ||
              (Elapsed is TimeSpan elapsed && Held > elapsed + Tolerance);

        #endregion

        #region IsSetInTheFuture(ReferenceTimestamp, Timestamp)

        /// <summary>
        /// Whether a server says that its clock was last set after the time it gives
        /// (RFC 5905 § 9.2, App. A.5.1.1: "reftime &gt; xmt").
        /// </summary>
        /// <remarks>
        /// The difference of the two as a signed number, which is right across the rollover of
        /// 2036: a clock set before it is not one set 136 years ahead. The magic numbers by which
        /// a server says in this field that it speaks NTPv5 are no time.
        /// </remarks>
        /// <param name="ReferenceTimestamp">The reference timestamp.</param>
        /// <param name="Timestamp">When the server answered: its transmit timestamp, or in the interleaved mode its receive timestamp.</param>
        public static Boolean IsSetInTheFuture(UInt64  ReferenceTimestamp,
                                               UInt64  Timestamp)

            => ReferenceTimestamp != NTPv5Draft.NegotiationMagic      &&
               ReferenceTimestamp != NTPv5Draft.FinalNegotiationMagic &&
               Between(Timestamp, ReferenceTimestamp) > Tolerance;

        #endregion

        #region Between(From, To)

        /// <summary>
        /// The time from one NTP timestamp to another, negative where that is the earlier one.
        /// </summary>
        public static TimeSpan Between(UInt64  From,
                                       UInt64  To)

            => TimeSpan.FromSeconds((Int64) unchecked(To - From) / 4294967296.0);

        #endregion

        #region ContradictsCertificate(NotBefore, NotAfter, ServerTime, OwnTime)

        /// <summary>
        /// Whether a server gives a time at which the certificate it was accepted with is not
        /// valid. RFC 8915 § 8.5: "time replies received immediately after an NTS-KE handshake are
        /// expected to lie within the certificate validity period. Implementations are recommended
        /// to check that this is the case."
        /// </summary>
        /// <remarks>
        /// Not where this client's own clock says the same of the certificate. Then it was accepted
        /// for what it is, by somebody who pins it or has a validator of their own, and the answer
        /// says nothing that was not known. A clock that is wrong is no such case: one that starts
        /// in 1970 finds the certificate not valid yet, and takes the true time, at which it is, but
        /// not one at which it has expired.
        /// </remarks>
        /// <param name="NotBefore">From when the certificate is valid.</param>
        /// <param name="NotAfter">Until when the certificate is valid.</param>
        /// <param name="ServerTime">What the time was when the certificate was shown, by the server.</param>
        /// <param name="OwnTime">What the time was when the certificate was shown, by this client.</param>
        public static Boolean ContradictsCertificate(DateTime  NotBefore,
                                                     DateTime  NotAfter,
                                                     DateTime  ServerTime,
                                                     DateTime  OwnTime)
        {

            Int32 SideOf(DateTime time)
                => time < NotBefore ? -1
                 : time > NotAfter  ?  1
                 :                     0;

            return SideOf(ServerTime) is not 0 and var side &&
                   side != SideOf(OwnTime);

        }

        #endregion

    }

}
