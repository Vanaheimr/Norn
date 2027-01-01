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

namespace org.GraphDefined.Vanaheimr.Norn.Roughtime
{

    /// <summary>
    /// Exponential backoff parameters for <see cref="RoughtimeClient"/> as mandated by RFC 10049 § 5:
    /// minimum retry interval after <c>n</c> failures is
    /// <c>min(InitialInterval * Base^(n - 1), MaxInterval)</c>, defaulting to 1 s initial,
    /// base 1.5 and 24 h (86,400 s) maximum.
    /// </summary>
    public sealed class RoughtimeBackoffPolicy
    {

        /// <summary>
        /// RFC 10049 § 5 recommended defaults: initial interval 1 s, base 1.5, maximum 24 h (86,400 s).
        /// </summary>
        public static RoughtimeBackoffPolicy Default { get; } = new ();

        /// <summary>
        /// Retry interval after the first failure (<c>n = 1</c>); RFC 10049 § 5 recommends 1 second.
        /// </summary>
        public TimeSpan  InitialInterval  { get; }

        /// <summary>
        /// Upper bound on retry intervals; RFC 10049 § 5 recommends 24 hours (86,400 seconds).
        /// </summary>
        public TimeSpan  MaxInterval      { get; }

        /// <summary>
        /// Exponential growth base; RFC 10049 § 5 recommends 1.5.
        /// </summary>
        public Double    Base             { get; }


        public RoughtimeBackoffPolicy(TimeSpan?  InitialInterval  = null,
                                      TimeSpan?  MaxInterval      = null,
                                      Double     Base             = 1.5)
        {

            var initial = InitialInterval ?? TimeSpan.FromSeconds(1);
            var max     = MaxInterval     ?? TimeSpan.FromHours(24);

            if (initial <= TimeSpan.Zero)
                throw new ArgumentOutOfRangeException(nameof(InitialInterval), "Initial backoff interval must be positive.");

            if (max < initial)
                throw new ArgumentOutOfRangeException(nameof(MaxInterval), "Maximum backoff interval must be at least InitialInterval.");

            if (Double.IsNaN(Base) || Double.IsInfinity(Base) || Base <= 1.0)
                throw new ArgumentOutOfRangeException(nameof(Base), "Backoff base must be greater than 1.0.");

            this.InitialInterval = initial;
            this.MaxInterval     = max;
            this.Base            = Base;

        }


        /// <summary>
        /// Compute the RFC 10049 § 5 minimum interval before retrying after <paramref name="FailureCount"/>
        /// consecutive failures: <c>min(InitialInterval * Base^(n - 1), MaxInterval)</c>.
        /// </summary>
        public TimeSpan IntervalForFailure(Int32 FailureCount)
        {

            if (FailureCount <= 0)
                return TimeSpan.Zero;

            var maxSeconds = MaxInterval.TotalSeconds;
            var factor     = Math.Pow(Base, FailureCount - 1);

            if (Double.IsNaN(factor) || Double.IsInfinity(factor))
                return MaxInterval;

            var seconds = InitialInterval.TotalSeconds * factor;

            if (Double.IsNaN(seconds) || Double.IsInfinity(seconds) || seconds >= maxSeconds)
                return MaxInterval;

            return TimeSpan.FromSeconds(seconds);

        }

    }


    /// <summary>
    /// Immutable snapshot of one Roughtime server's current RFC 10049 § 5 backoff state.
    /// </summary>
    public sealed record RoughtimeBackoffSnapshot(Int32            ConsecutiveFailures,
                                                  TimeSpan         LastBackoffInterval,
                                                  DateTimeOffset?  NextAllowedAttemptAt)
    {

        public TimeSpan RemainingDelay(DateTimeOffset Now)
        {
            if (NextAllowedAttemptAt is not DateTimeOffset next || Now >= next)
                return TimeSpan.Zero;
            return next - Now;
        }

        public Boolean MayAttempt(DateTimeOffset Now)
            => RemainingDelay(Now) == TimeSpan.Zero;

    }


    /// <summary>
    /// Thread-safe per-server RFC 10049 § 5 exponential backoff tracker.
    /// Only <see cref="RecordValidSignedResponse"/> resets the retry interval; network errors,
    /// timeouts, malformed frames and improperly signed responses all advance the backoff.
    /// </summary>
    internal sealed class RoughtimeServerBackoffState(RoughtimeBackoffPolicy Policy)
    {

        private readonly Lock            padlock              = new ();
        private          Int32           consecutiveFailures;
        private          TimeSpan        lastBackoffInterval  = TimeSpan.Zero;
        private          DateTimeOffset? nextAllowedAttemptAt;


        public RoughtimeBackoffSnapshot Snapshot()
        {
            lock (padlock)
                return new RoughtimeBackoffSnapshot(consecutiveFailures, lastBackoffInterval, nextAllowedAttemptAt);
        }

        public TimeSpan RemainingDelay(DateTimeOffset Now)
        {
            lock (padlock)
            {
                if (nextAllowedAttemptAt is not DateTimeOffset next || Now >= next)
                    return TimeSpan.Zero;
                return next - Now;
            }
        }

        /// <summary>
        /// Record any failed exchange (unreachable, timeout, malformed, or invalid signature) and
        /// advance the retry interval according to <see cref="RoughtimeBackoffPolicy"/>.
        /// </summary>
        public RoughtimeBackoffSnapshot RecordFailure(DateTimeOffset Now)
        {
            lock (padlock)
            {
                if (consecutiveFailures < Int32.MaxValue)
                    consecutiveFailures++;

                lastBackoffInterval  = Policy.IntervalForFailure(consecutiveFailures);
                nextAllowedAttemptAt = Now + lastBackoffInterval;

                return new RoughtimeBackoffSnapshot(consecutiveFailures, lastBackoffInterval, nextAllowedAttemptAt);
            }
        }

        /// <summary>
        /// RFC 10049 § 5: reset the retry interval ONLY after receiving a properly signed and
        /// cryptographically verified response from this server.
        /// </summary>
        public void RecordValidSignedResponse()
        {
            lock (padlock)
            {
                consecutiveFailures  = 0;
                lastBackoffInterval  = TimeSpan.Zero;
                nextAllowedAttemptAt = null;
            }
        }

    }

}
