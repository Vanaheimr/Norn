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

namespace org.GraphDefined.Vanaheimr.Norn.TimeSync
{

    /// <summary>
    /// When the answers of several time servers count as agreeing.
    /// </summary>
    public enum TimeSourceAgreement
    {

        /// <summary>
        /// Where they can all be right at once: the "Agreement" rule of section 3.2.3 of the
        /// Secure Time Synchronization white paper, which is the selection of RFC 5905 § 11.2.1.
        /// The default.
        /// </summary>
        /// <remarks>
        /// Every answer comes with how wrong it can be, its root distance, and so names an
        /// interval in which the true time must be. Servers whose intervals have no time in
        /// common contradict each other, however close they are, and one of them is wrong.
        /// There is a time where more than half of them have one in common, and it is in there.
        ///
        /// This notices a lie as soon as it is larger than the error the servers admit: some ten
        /// milliseconds over the Internet, and not a minute. It is as strict with a server that is
        /// honest and claims to be better than it is, for example one that smears a leap second:
        /// such servers do not belong into one group with those that do not smear. A server
        /// that may be wrong by a second or more is not counted.
        /// </remarks>
        WithinRootDistance,

        /// <summary>
        /// Where they lie within the group's MaxDeviation of one another, whatever they say of
        /// their own error: the rule of earlier versions of the white paper, for servers whose
        /// root distance cannot be relied on. Not for a legal group.
        /// </summary>
        /// <remarks>
        /// A server that is wrong by less than MaxDeviation, a minute by default, is not noticed.
        /// It does not move the time as long as it is outnumbered. Where it is not - two servers,
        /// or two against two - the time is in the middle between the truth and the lie.
        /// </remarks>
        WithinMaxDeviation

    }

}
