/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of Vanaheimr Norn <https://www.github.com/Vanaheimr/Norn>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Norn.NTS;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Tests.NTS
{

    /// <summary>
    /// T1 of a request sent on UDP: the reading right before the send, plus the send up to
    /// the median of the recent sends.
    /// </summary>
    /// <remarks>
    /// Read after the send, T1 was late by however long the thread stalled once the datagram
    /// had left. T4 was then late as well, the delay short, and the clock filter kept just the
    /// sample whose offset was off by the stall: 1 to 3 ms on loopback, in 1 to 2 of 100 queries.
    /// Capped at twice the shortest send ever seen, one quick send lowered what every later send
    /// counted for, and the offset grew by half the difference: up to +0.07 ms on Windows.
    /// Capped at twice the median, a send that stalled after its datagram had left counted up
    /// to twice the usual cost, T1 came after the server's T2, and the clock filter kept those
    /// samples.
    /// </remarks>
    [TestFixture]
    public class UDPSendTime_Tests
    {

        private static readonly DateTime BeforeSend = new (2026, 12, 5, 12, 0, 0, DateTimeKind.Utc);

        private static DateTime After(Int32 Microseconds)
            => BeforeSend + TimeSpan.FromTicks(Microseconds * 10L);


        [Test]
        public void TheFirstSend_CountsInFull()
        {
            Assert.That(new UDPSendTime().T1(BeforeSend, After(200)), Is.EqualTo(After(200)));
        }

        [Test]
        public void ASendUpToTheMedian_CountsInFull()
        {

            var sendTime = new UDPSendTime();

            for (var i = 0; i < 5; i++)
                sendTime.T1(BeforeSend, After(200));

            Assert.That(sendTime.T1(BeforeSend, After(150)), Is.EqualTo(After(150)));
            Assert.That(sendTime.T1(BeforeSend, After(200)), Is.EqualTo(After(200)));

        }

        [Test]
        public void AStall_CountsOnlyTheMedianSend()
        {

            var sendTime = new UDPSendTime();

            sendTime.T1(BeforeSend, After(100));

            Assert.That(sendTime.T1(BeforeSend, After(3000)), Is.EqualTo(After(100)), "the rest of the stall is delay, which the clock filter discards");

        }

        [Test]
        public void OneQuickSend_DoesNotLowerTheCap()
        {

            // On Windows one send of 45 µs among sends of 205 to 246 µs cut, with the cap of
            // twice the shortest send ever seen, what every later send counted for to 90 µs.
            var sendTime = new UDPSendTime();

            for (var i = 0; i < 10; i++)
                sendTime.T1(BeforeSend, After(220));

            Assert.That(sendTime.T1(BeforeSend, After(45)),  Is.EqualTo(After(45)));
            Assert.That(sendTime.T1(BeforeSend, After(220)), Is.EqualTo(After(220)), "counts in full, as before the quick send");

        }

        [Test]
        public void TheCap_FollowsTheSends_DownAndUp()
        {

            var sendTime = new UDPSendTime();

            for (var i = 0; i < UDPSendTime.Window; i++)
                sendTime.T1(BeforeSend, After(50));

            Assert.That(sendTime.T1(BeforeSend, After(250)), Is.EqualTo(After(50)), "sends of 50 µs: at most 50 µs count");

            for (var i = 0; i < UDPSendTime.Window; i++)
                sendTime.T1(BeforeSend, After(250));

            Assert.That(sendTime.T1(BeforeSend, After(250)), Is.EqualTo(After(250)), "sends of 250 µs now: they count in full");

            for (var i = 0; i < UDPSendTime.Window; i++)
                sendTime.T1(BeforeSend, After(50));

            Assert.That(sendTime.T1(BeforeSend, After(250)), Is.EqualTo(After(50)), "and down again");

        }

        [Test]
        public void Stalls_DoNotRaiseTheCap_AsLongAsTheyAreNotTheUsual()
        {

            var sendTime = new UDPSendTime();

            // Just under half the window stalls, the rest sends of the usual cost.
            for (var i = 0; i < UDPSendTime.Window; i++)
                sendTime.T1(BeforeSend, After(i % 2 == 0 ? 100 : 3000));

            Assert.That(sendTime.T1(BeforeSend, After(3000)), Is.EqualTo(After(100)));

        }

        [Test]
        public void AClockThatWentBackOrDidNotMove_GivesTheReadingBeforeTheSend_AndLeavesTheCapAlone()
        {

            var sendTime = new UDPSendTime();

            Assert.That(sendTime.T1(BeforeSend, After(-1000)), Is.EqualTo(BeforeSend));
            Assert.That(sendTime.T1(BeforeSend, BeforeSend),   Is.EqualTo(BeforeSend));
            Assert.That(sendTime.T1(BeforeSend, After(300)),   Is.EqualTo(After(300)), "still the first send that counts");

        }

    }

}
