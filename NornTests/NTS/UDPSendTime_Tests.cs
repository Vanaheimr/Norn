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
    /// twice the shortest send seen.
    /// </summary>
    /// <remarks>
    /// Read after the send, T1 was late by however long the thread stalled once the datagram
    /// had left. T4 was then late as well, the delay short, and the clock filter kept just the
    /// sample whose offset was off by the stall: 1 to 3 ms on loopback, in 1 to 2 of 100 queries.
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
        public void ASendOfTheUsualCost_CountsInFull()
        {

            var sendTime = new UDPSendTime();

            sendTime.T1(BeforeSend, After(100));

            Assert.That(sendTime.T1(BeforeSend, After(150)), Is.EqualTo(After(150)));
            Assert.That(sendTime.T1(BeforeSend, After(200)), Is.EqualTo(After(200)));

        }

        [Test]
        public void AStall_CountsOnlyTwiceTheShortestSend()
        {

            var sendTime = new UDPSendTime();

            sendTime.T1(BeforeSend, After(100));

            Assert.That(sendTime.T1(BeforeSend, After(3000)), Is.EqualTo(After(200)), "the rest of the stall is delay, which the clock filter discards");

        }

        [Test]
        public void AShorterSend_LowersTheCap()
        {

            var sendTime = new UDPSendTime();

            sendTime.T1(BeforeSend, After(200));
            Assert.That(sendTime.T1(BeforeSend, After(50)),  Is.EqualTo(After(50)));
            Assert.That(sendTime.T1(BeforeSend, After(150)), Is.EqualTo(After(100)));

        }

        [Test]
        public void AClockThatWentBackOrDidNotMove_GivesTheReadingBeforeTheSend_AndLeavesTheCapAlone()
        {

            var sendTime = new UDPSendTime();

            Assert.That(sendTime.T1(BeforeSend, After(-1000)), Is.EqualTo(BeforeSend));
            Assert.That(sendTime.T1(BeforeSend, BeforeSend),   Is.EqualTo(BeforeSend));
            Assert.That(sendTime.T1(BeforeSend, After(300)),   Is.EqualTo(After(300)), "still the first send that counts");

        }

        [Test]
        public void T3OfAServer_IsCappedAsT1Is()
        {

            // A server in the interleaved mode reads T3 of a response the same way: a stall
            // once the response has left is delay, not a later T3.
            var sendTime = new UDPSendTime();

            Assert.That(sendTime.T3(BeforeSend, After(40)),   Is.EqualTo(After(40)));
            Assert.That(sendTime.T3(BeforeSend, After(60)),   Is.EqualTo(After(60)));
            Assert.That(sendTime.T3(BeforeSend, After(2000)), Is.EqualTo(After(80)), "the rest of the stall is delay");

        }

    }

}
