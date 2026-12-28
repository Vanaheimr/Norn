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

namespace org.GraphDefined.Vanaheimr.Norn.Monitoring
{

    /// <summary>
    /// The latest measurement rounds: once there are more than <see cref="MaxNumberOfRounds"/>,
    /// the one added first is dropped, so that a process measuring for months keeps no more of
    /// them than one measuring for a day.
    /// </summary>
    /// <remarks>
    /// Rounds may be added and read from any number of threads.
    /// </remarks>
    public class MeasurementRoundHistory
    {

        #region Data

        /// <summary>
        /// The default maximum number of rounds: at one a minute the last 16 hours.
        /// </summary>
        public const Int32 DefaultMaxNumberOfRounds = 1000;

        private readonly Lock                     historyLock  = new();
        private readonly Queue<MeasurementRound>  rounds       = new();
        private readonly HashSet<Guid>            roundIds     = [];
        private          Int32                    maxNumberOfRounds;

        #endregion

        #region Properties

        /// <summary>
        /// The maximum number of rounds, at least one. Lowering it drops the oldest at once.
        /// </summary>
        public Int32 MaxNumberOfRounds
        {

            get
            {
                lock (historyLock)
                    return maxNumberOfRounds;
            }

            set
            {

                ArgumentOutOfRangeException.ThrowIfLessThan(value, 1);

                lock (historyLock)
                {
                    maxNumberOfRounds = value;
                    DropTheOldest();
                }

            }

        }

        /// <summary>
        /// The rounds there are now, the oldest first: a copy, which later rounds do not change.
        /// </summary>
        public IReadOnlyList<MeasurementRound> Rounds
        {
            get
            {
                lock (historyLock)
                    return [.. rounds];
            }
        }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a new history of measurement rounds.
        /// </summary>
        /// <param name="MaxNumberOfRounds">The maximum number of rounds, at least one.</param>
        public MeasurementRoundHistory(Int32 MaxNumberOfRounds = DefaultMaxNumberOfRounds)
        {

            ArgumentOutOfRangeException.ThrowIfLessThan(MaxNumberOfRounds, 1);

            this.maxNumberOfRounds = MaxNumberOfRounds;

        }

        #endregion


        #region Add(MeasurementRound)

        /// <summary>
        /// Add the given round, and drop the oldest if there are too many now.
        /// </summary>
        /// <param name="MeasurementRound">A measurement round.</param>
        /// <returns>False for a round that is in the history already.</returns>
        public Boolean Add(MeasurementRound MeasurementRound)
        {
            lock (historyLock)
            {

                if (!roundIds.Add(MeasurementRound.RoundId))
                    return false;

                rounds.Enqueue(MeasurementRound);
                DropTheOldest();

                return true;

            }
        }

        #endregion

        #region (private) DropTheOldest()

        private void DropTheOldest()
        {
            while (rounds.Count > maxNumberOfRounds)
                roundIds.Remove(rounds.Dequeue().RoundId);
        }

        #endregion

    }

}
