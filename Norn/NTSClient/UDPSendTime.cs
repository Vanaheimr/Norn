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

namespace org.GraphDefined.Vanaheimr.Norn.NTS
{

    /// <summary>
    /// T1 of a request sent on UDP: the reading right before the send, plus as much of the
    /// time the send took as a send may take - at most the median of the recent sends.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A send on a socket of its own for every query (RFC 9109) pays for its first datagram,
    /// 100 to 250 µs on Windows, before the datagram leaves. Read before the send, T1 charges
    /// that to the way there and puts the offset half of it off, in every sample.
    /// </para>
    /// <para>
    /// Read after the send, T1 is late whenever the thread stalls once the datagram has left:
    /// on loopback the server can answer inside the send, and on any network the response can
    /// arrive during the stall. T4 is then read late as well, the delay comes out short, and
    /// the clock filter of RFC 5905, section 10, which keeps the sample with the shortest
    /// delay, keeps exactly the sample whose offset is off by the stall - 1 to 3 ms on loopback,
    /// in 1 to 2 of 100 queries.
    /// </para>
    /// <para>
    /// Capped at the median of the last sends, T1 lies between the two readings: a send of
    /// the usual cost counts in full, and what a send takes beyond that counts as delay, where
    /// the clock filter discards it. A clock that went back during the send, or did not move,
    /// gives the reading before it and is not counted as a send.
    /// </para>
    /// <para>
    /// Not twice the shortest send ever seen: that cap only ever falls. One send far quicker
    /// than the usual - 45 µs among sends of 205 to 246 µs on Windows, 16 µs among sends of
    /// about 105 µs on Linux - cut what a send counts for to 90 and 32 µs for the rest of the
    /// process, and the offset of every later sample came out larger by half the difference:
    /// +0.05 to +0.07 ms on Windows where it had been +0.01, +0.04 on Linux where it had been
    /// +0.015. The median follows the sends as they are, up and down, and a stall moves it
    /// only once stalls are the usual.
    /// </para>
    /// <para>
    /// Not twice the median either: a send that stalled once its datagram had left then
    /// counted in full up to twice the usual cost, and on loopback T1 came after the server's
    /// T2 in 2 to 16 of 400 queries on Windows and up to 38 on Linux, the clock filter kept
    /// such samples in up to 108 of 393 windows, and its error went up to 0.24 ms. With the
    /// median, T1 came after T2 in at most 2 of 400, the filter kept at most 2 such samples,
    /// its error stayed below 0.06 ms, and the median offset was -0.013 to +0.002 ms.
    /// </para>
    /// <para>
    /// A server in the interleaved mode of RFC 9769 does not count its send to T3 of a
    /// response: it sends on a socket it keeps, without the cost of a first datagram, and
    /// its send of 30 to 45 µs on loopback comes once the datagram has left. Counted, it put
    /// the offset off by half of it, +0.01 to +0.04 ms; T3 is the reading before the send.
    /// </para>
    /// </remarks>
    internal sealed class UDPSendTime
    {

        #region Data

        /// <summary>
        /// How many of the last sends the median is taken of.
        /// </summary>
        public const Int32 Window = 63;

        /// <summary>
        /// The last sends, in ticks of 100 ns, oldest overwritten first.
        /// </summary>
        private readonly Int64[] lastSends  = new Int64[Window];
        private readonly Int64[] sorted     = new Int64[Window];
        private          Int32   count;
        private          Int32   next;
        private readonly Lock    sendsLock  = new();

        /// <summary>
        /// The sends of all clients of this process.
        /// </summary>
        public static UDPSendTime Shared { get; } = new();

        #endregion


        #region T1(BeforeSend, AfterSend)

        /// <summary>
        /// T1 of a request: the reading before its send and as much of the send as counts.
        /// </summary>
        /// <param name="BeforeSend">The clock read right before the send.</param>
        /// <param name="AfterSend">The clock read right after the send.</param>
        public DateTime T1(DateTime  BeforeSend,
                           DateTime  AfterSend)
        {

            var took = (AfterSend - BeforeSend).Ticks;

            if (took <= 0)
                return BeforeSend;

            Int64 counts;

            lock (sendsLock)
            {

                // The cap comes from the sends before this one: the first send counts in full.
                counts = count == 0
                             ? took
                             : Math.Min(took, Median());

                lastSends[next] = took;
                next            = (next + 1) % Window;

                if (count < Window)
                    count++;

            }

            return BeforeSend + TimeSpan.FromTicks(counts);

        }

        #endregion

        #region (private) Median()

        /// <summary>
        /// The median of the last sends, the lower of the two middle ones of an even count.
        /// </summary>
        private Int64 Median()
        {

            Array.Copy(lastSends, sorted, count);
            Array.Sort(sorted, 0, count);

            return sorted[(count - 1) / 2];

        }

        #endregion

    }

}
