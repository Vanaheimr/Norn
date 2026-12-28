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

namespace org.GraphDefined.Vanaheimr.Norn.Tests
{

    /// <summary>
    /// What a client may measure of a server that reads the same clock.
    /// </summary>
    public static class OneClock
    {

        /// <summary>
        /// The largest offset that says nothing against the measurement: 50 ms, and half of the
        /// delay measured with it.
        /// </summary>
        /// <remarks>
        /// The offset is right to half the delay and no better: it takes both ways for equally
        /// long, and is out by half of their difference. Where a thread waits for its turn between
        /// an arrival and the reading of the clock, that wait is on one of the two ways. On a busy
        /// machine that alone has measured offsets of 70 to 180 ms, which a bound without the delay
        /// takes for a defect.
        ///
        /// The 50 ms are for what the delay does not contain, as T1 over UDP is read after the send
        /// and can lie after the arrival at the server.
        /// </remarks>
        /// <param name="Delay">The delay measured together with the offset.</param>
        public static TimeSpan MaxOffset(TimeSpan Delay)
            => TimeSpan.FromMilliseconds(50) + Delay / 2;

    }

}
