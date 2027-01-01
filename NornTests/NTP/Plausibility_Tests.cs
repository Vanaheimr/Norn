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

using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Norn.NTP;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;
using org.GraphDefined.Vanaheimr.Norn.NTS;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Tests.NTP
{

    /// <summary>
    /// What a server says that cannot be - and, as much, what it may say all the same: an honest
    /// server that is refused is worse than a lie that is taken from one asked beside others.
    /// </summary>
    [TestFixture]
    public class Plausibility_Tests
    {

        #region IsImpossibleHold(...)

        /// <summary>
        /// Longer than the exchange took, or less than no time, and beyond what the ticks of a
        /// clock explain.
        /// </summary>
        [TestCase(     0,    1, false, TestName = "Held for no time")]
        [TestCase(     5,   10, false, TestName = "Held for half of the exchange")]
        [TestCase(    16,    1, false, TestName = "A clock that advances in ticks of 16 ms")]
        [TestCase(   -16,    1, false, TestName = "The same, the other way round")]
        [TestCase(  7000, 7010, false, TestName = "Held for seven seconds of seven")]
        [TestCase(    70,   10, true,  TestName = "Held for longer than the exchange took")]
        [TestCase( 7200000, 1,  true,  TestName = "Held for two hours of a millisecond")]
        [TestCase(-7200000, 1,  true,  TestName = "Answered two hours before it was asked")]
        public void AnImpossibleHold(Int32 Held, Int32 Elapsed, Boolean Impossible)

            => Assert.That(Plausibility.IsImpossibleHold(TimeSpan.FromMilliseconds(Held), TimeSpan.FromMilliseconds(Elapsed)),
                           Is.EqualTo(Impossible));

        /// <summary>
        /// Without a stopwatch nobody knows what is too long; less than no time is so in any case.
        /// </summary>
        [Test]
        public void WithoutAStopwatch_OnlyLessThanNoTimeIsImpossible()
        {
            Assert.That(Plausibility.IsImpossibleHold(TimeSpan.FromHours( 2), null), Is.False);
            Assert.That(Plausibility.IsImpossibleHold(TimeSpan.FromHours(-2), null), Is.True);
        }

        #endregion

        #region IsSetInTheFuture(...)

        [Test]
        public void AClockSetInTheFuture()
        {

            static UInt64 At(DateTime time)
                => NTPPacket.GetCurrentNTPTimestamp(time);

            var now       = new DateTime(2026, 12, 29, 12, 0, 0, DateTimeKind.Utc);
            var rollover  = new DateTime(2036,  2,  7,  6, 28, 16, DateTimeKind.Utc);

            Assert.Multiple(() => {

                Assert.That(Plausibility.IsSetInTheFuture(At(now.AddDays(1)),            At(now)), Is.True,  "tomorrow");
                Assert.That(Plausibility.IsSetInTheFuture(At(now.AddSeconds(1)),         At(now)), Is.True,  "in a second");

                Assert.That(Plausibility.IsSetInTheFuture(At(now),                       At(now)), Is.False, "now");
                Assert.That(Plausibility.IsSetInTheFuture(At(now.AddMilliseconds(16)),   At(now)), Is.False, "a tick later");
                Assert.That(Plausibility.IsSetInTheFuture(At(now.AddYears(-40)),         At(now)), Is.False, "forty years ago");

                Assert.That(Plausibility.IsSetInTheFuture(At(rollover.AddMinutes(-10)),  At(rollover.AddMinutes(10))),  Is.False, "set before the rollover of 2036, answered after it");
                Assert.That(Plausibility.IsSetInTheFuture(At(rollover.AddMinutes(10)),   At(rollover.AddMinutes(-10))), Is.True,  "and the other way round");

                Assert.That(Plausibility.IsSetInTheFuture(NTPv5Draft.NegotiationMagic,      At(rollover.AddYears(1))), Is.False, "no time, but an offer of NTPv5");
                Assert.That(Plausibility.IsSetInTheFuture(NTPv5Draft.FinalNegotiationMagic, At(rollover.AddYears(1))), Is.False, "no time, but an offer of NTPv5");

            });

        }

        #endregion

        #region ContradictsCertificate(...)

        /// <summary>
        /// By the year the server gives and the one this client's clock shows, for a certificate
        /// that is valid in 2026.
        /// </summary>
        [TestCase(2026, 2026, false, TestName = "Both within")]
        [TestCase(2026, 1970, false, TestName = "A client without a clock gets the time")]
        [TestCase(2026, 2040, false, TestName = "A client that is ahead gets it as well")]
        [TestCase(2028, 2026, true,  TestName = "A time after the certificate has expired")]
        [TestCase(2020, 2026, true,  TestName = "A time before it was issued")]
        [TestCase(2028, 1970, true,  TestName = "A client without a clock is not sent past the certificate")]
        [TestCase(2028, 2028, false, TestName = "An expired certificate that was accepted as such")]
        [TestCase(2020, 2020, false, TestName = "A certificate accepted before it was valid")]
        public void ATimeOutsideTheCertificate(Int32 Server, Int32 Own, Boolean Contradicts)

            => Assert.That(Plausibility.ContradictsCertificate(new DateTime(2026,   1, 1, 0, 0, 0, DateTimeKind.Utc),
                                                               new DateTime(2027,   1, 1, 0, 0, 0, DateTimeKind.Utc),
                                                               new DateTime(Server, 6, 1, 0, 0, 0, DateTimeKind.Utc),
                                                               new DateTime(Own,    6, 1, 0, 0, 0, DateTimeKind.Utc)),
                           Is.EqualTo(Contradicts));

        #endregion

        #region AnAssociation_MayOutliveTheCertificateItBeganWith()

        /// <summary>
        /// Cookies are renewed with every answer, and an association goes on for longer than the
        /// certificate of its key exchange. RFC 8915 § 8.5 finds a new key exchange for that
        /// "normally not necessary": what counts is the time at which the certificate was shown.
        /// </summary>
        [Test]
        public void AnAssociation_MayOutliveTheCertificateItBeganWith()
        {

            using var key          = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var       now          = DateTime.UtcNow;

            using var keyExchange  = new NTSKE_Response(
                                         [],
                                         [],
                                         [],
                                         TLSInfo: new NTSKE_TLSInfo(
                                                      new CertificateRequest("CN=short-lived", key, HashAlgorithmName.SHA256).
                                                          CreateSelfSigned(now.AddDays(-1), now.AddDays(6))
                                                  )
                                     );

            var       tenDaysOn    = Stopwatch.GetTimestamp() + 10 * 24 * 3600 * Stopwatch.Frequency;

            Assert.Multiple(() => {

                Assert.That(keyExchange.ContradictsCertificate(now,              now,              Stopwatch.GetTimestamp()), Is.False, "the time, at once");
                Assert.That(keyExchange.ContradictsCertificate(now.AddDays(10),  now,              Stopwatch.GetTimestamp()), Is.True,  "ten days ahead, at once");

                Assert.That(keyExchange.ContradictsCertificate(now.AddDays(10),  now.AddDays(10),  tenDaysOn),                Is.False, "the time, ten days later");
                Assert.That(keyExchange.ContradictsCertificate(now.AddDays(10),  now.AddYears(-9), tenDaysOn),                Is.False, "and for a client whose clock is wrong");
                Assert.That(keyExchange.ContradictsCertificate(now.AddDays(100), now.AddDays(10),  tenDaysOn),                Is.True,  "ninety days ahead, ten days later");

            });

            // The connection's certificates are given back long before the last answer.
            keyExchange.Dispose();
            Assert.That(keyExchange.ContradictsCertificate(now.AddDays(10), now, Stopwatch.GetTimestamp()), Is.True, "once the certificate is disposed");

        }

        /// <summary>
        /// Over SSH there is no certificate to contradict.
        /// </summary>
        [Test]
        public void WithoutACertificate_NothingIsContradicted()
        {
            using var keyExchange = new NTSKE_Response([], [], []);
            Assert.That(keyExchange.ContradictsCertificate(DateTime.UtcNow.AddYears(50), DateTime.UtcNow, Stopwatch.GetTimestamp()), Is.False);
        }

        #endregion

    }

}
