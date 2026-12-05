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
    /// time the send took as a send may take - at most twice the shortest send seen. And the
    /// same for T3 of a server in the interleaved mode of RFC 9769, which tells the client
    /// when its previous response left.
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
    /// Capped at twice the shortest send, T1 lies between the two readings: a send of the
    /// usual cost counts in full, and a stall counts as delay, where the clock filter
    /// discards it. A clock that went back during the send, or did not move, gives the
    /// reading before it.
    /// </para>
    /// <para>
    /// A server in the interleaved mode has the same choice for T3 of a response, with the
    /// sides exchanged: read after the send, T3 is late whenever the server's thread stalls
    /// once the response has left, and lies after the client's T4 when the response arrived
    /// during the stall; the delay comes out short and the offset too large by half the stall,
    /// and the clock filter keeps just that sample. Each server has an instance of its own, as
    /// its sends are not those of the clients.
    /// </para>
    /// </remarks>
    internal sealed class UDPSendTime
    {

        #region Data

        /// <summary>
        /// The shortest send seen, in ticks of 100 ns.
        /// </summary>
        private Int64 shortestSend = Int64.MaxValue;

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

            => SentAt(BeforeSend, AfterSend);

        #endregion

        #region T3(BeforeSend, AfterSend)

        /// <summary>
        /// T3 of a response in the interleaved mode: the reading before its send and as much of
        /// the send as counts.
        /// </summary>
        /// <param name="BeforeSend">The clock read right before the send.</param>
        /// <param name="AfterSend">The clock read right after the send.</param>
        public DateTime T3(DateTime  BeforeSend,
                           DateTime  AfterSend)

            => SentAt(BeforeSend, AfterSend);

        #endregion

        #region (private) SentAt(BeforeSend, AfterSend)

        private DateTime SentAt(DateTime  BeforeSend,
                                DateTime  AfterSend)
        {

            var took = (AfterSend - BeforeSend).Ticks;

            if (took <= 0)
                return BeforeSend;

            var shortest = Interlocked.Read(ref shortestSend);

            while (took < shortest)
            {

                var seen = Interlocked.CompareExchange(ref shortestSend, took, shortest);

                if (seen == shortest)
                    shortest = took;
                else
                    shortest = seen;

            }

            return BeforeSend + TimeSpan.FromTicks(Math.Min(took, 2 * shortest));

        }

        #endregion

    }

}
