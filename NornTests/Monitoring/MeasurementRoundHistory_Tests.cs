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

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Norn.Monitoring;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Tests.Monitoring
{

    /// <summary>
    /// The measurement rounds an API keeps: the latest, and no more than it is told to.
    /// </summary>
    [TestFixture]
    public class MeasurementRoundHistory_Tests
    {

        #region (private) Round(Number)

        private static MeasurementRound Round(Int32 Number)
            => new ($"drone-{Number}", []);

        private static IEnumerable<String> DronesOf(MeasurementRoundHistory History)
            => History.Rounds.Select(round => round.DroneId);

        #endregion


        [Test]
        public void TheOldestRound_IsDroppedForANewOne()
        {

            var history = new MeasurementRoundHistory(3);

            for (var i = 1; i <= 5; i++)
                Assert.That(history.Add(Round(i)), Is.True);

            Assert.That(DronesOf(history), Is.EqualTo(new[] { "drone-3", "drone-4", "drone-5" }));

        }

        [Test]
        public void ByDefault_ThereIsABoundToo()
        {

            var history = new MeasurementRoundHistory();

            for (var i = 0; i < MeasurementRoundHistory.DefaultMaxNumberOfRounds + 10; i++)
                history.Add(Round(i));

            Assert.That(history.Rounds.Count, Is.EqualTo(MeasurementRoundHistory.DefaultMaxNumberOfRounds));

        }

        [Test]
        public void ALowerMaximum_DropsTheOldestAtOnce()
        {

            var history = new MeasurementRoundHistory(5);

            for (var i = 1; i <= 5; i++)
                history.Add(Round(i));

            history.MaxNumberOfRounds = 2;

            Assert.That(DronesOf(history), Is.EqualTo(new[] { "drone-4", "drone-5" }));

        }

        /// <summary>
        /// Two drones may well start a round in the same instant, and neither round is to be lost.
        /// </summary>
        [Test]
        public void TwoRoundsOfTheSameInstant_AreBothKept()
        {

            var now     = DateTimeOffset.UtcNow;
            var history = new MeasurementRoundHistory();

            Assert.That(history.Add(new MeasurementRound("drone-1", [], Timestamp: now)), Is.True);
            Assert.That(history.Add(new MeasurementRound("drone-2", [], Timestamp: now)), Is.True);

            Assert.That(DronesOf(history), Is.EqualTo(new[] { "drone-1", "drone-2" }));

        }

        [Test]
        public void TheSameRoundTwice_IsKeptOnce()
        {

            var round    = Round(1);
            var history  = new MeasurementRoundHistory();

            Assert.That(history.Add(round),    Is.True);
            Assert.That(history.Add(round),    Is.False);
            Assert.That(history.Rounds.Count,  Is.EqualTo(1));

        }

        [Test]
        public void TheRoundsRead_AreNotChangedByLaterOnes()
        {

            var history = new MeasurementRoundHistory(1);
            history.Add(Round(1));

            var before  = history.Rounds;
            history.Add(Round(2));

            Assert.That(before.Single().DroneId, Is.EqualTo("drone-1"));

        }

        [Test]
        public void ManyThreadsAtOnce_StayWithinTheMaximum()
        {

            var history = new MeasurementRoundHistory(50);

            Parallel.For(0, 5000, i => {
                history.Add(Round(i));
                Assert.That(history.Rounds.Count, Is.LessThanOrEqualTo(50));
            });

            Assert.That(history.Rounds.Count, Is.EqualTo(50));

        }

        [TestCase( 0)]
        [TestCase(-1)]
        public void AMaximumBelowOne_IsRefused(Int32 Maximum)
        {

            Assert.That(() => new MeasurementRoundHistory(Maximum),                          Throws.InstanceOf<ArgumentOutOfRangeException>());
            Assert.That(() => new MeasurementRoundHistory { MaxNumberOfRounds = Maximum },   Throws.InstanceOf<ArgumentOutOfRangeException>());

        }

    }

}
