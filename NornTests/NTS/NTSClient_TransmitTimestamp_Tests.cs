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

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Norn.NTP;
using org.GraphDefined.Vanaheimr.Norn.NTS;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Tests.NTS
{

    /// <summary>
    /// T1 of an NTPv4 query over UDP is the client's clock once the request was sent, not the
    /// reading the request carries.
    /// </summary>
    /// <remarks>
    /// A client asks from a socket of its own for every query (RFC 9109), and the first datagram
    /// of a socket costs 150 µs and more on Windows, against some 20 µs for the next. Charged to
    /// the way there, half of it went to the offset: +75 µs on loopback, every time, where the
    /// clock filter cannot take it out. The request still carries the reading from before the
    /// send, which the server echoes and which matches its response to the request.
    /// </remarks>
    [TestFixture]
    public class NTSClient_TransmitTimestamp_Tests
    {

        #region Data

        private NTSServer? server;

        #endregion

        #region Start/stop the NTS server

        [OneTimeSetUp]
        public async Task StartNTSServer()
        {

            server = await FreePorts.Start(() => new NTSServer(
                                                     NTSPort:             FreePorts.UDP(),
                                                     MasterKeysFilePath:  null,
                                                     NTSKEOverTLS:        false
                                                 ));

        }

        [OneTimeTearDown]
        public async Task StopNTSServer()
        {
            if (server is not null)
                await server.ShutdownAsync();
        }

        #endregion


        #region (private) SteppingClock

        /// <summary>
        /// A clock one millisecond further at every reading, so that two readings are never the
        /// same and the later one is always the larger.
        /// </summary>
        private sealed class SteppingClock : TimeProvider
        {

            private readonly DateTimeOffset start = DateTimeOffset.UtcNow;
            private          Int64          readings;

            public override DateTimeOffset GetUtcNow()
                => start.AddMilliseconds(Interlocked.Increment(ref readings));

        }

        #endregion


        #region T1_IsReadAfterTheSend_AndTheRequestCarriesTheReadingBefore()

        [Test]
        public async Task T1_IsReadAfterTheSend_AndTheRequestCarriesTheReadingBefore()
        {

            var client   = new NTSClient(DomainName.Localhost,
                                         NTP_Port:             server!.UDPPort,
                                         IPVersionPreference:  IPVersionPreference.IPv4Only,
                                         Timeout:              TimeSpan.FromSeconds(5),
                                         TimeProvider:         new SteppingClock());

            var result   = await client.QueryTime();

            Assert.That(result.Success, Is.True, result.ErrorMessage);

            var response = result.Response!;

            Assert.That(response.RequestTransmitTimestamp, Is.Not.Null, "T1 as the client recorded it");

            var t1       = NTPPacket.NTPTimestampToDateTime(response.RequestTransmitTimestamp!.Value, response.DestinationTime);
            var echo     = NTPPacket.NTPTimestampToDateTime(response.OriginateTimestamp,              response.DestinationTime);
            var t2       = NTPPacket.NTPTimestampToDateTime(response.ReceiveTimestamp,                response.DestinationTime);
            var t3       = NTPPacket.NTPTimestampToDateTime(response.TransmitTimestamp!.Value,        response.DestinationTime);
            var t4       = NTPPacket.NTPTimestampToDateTime(response.DestinationTimestamp!.Value,     response.DestinationTime);

            Assert.Multiple(() => {

                Assert.That(t1,                        Is.GreaterThan(echo), "T1 is read after the reading the request carries");
                Assert.That(t1,                        Is.LessThan(t4),      "and before T4");

                Assert.That(response.ClockOffset,      Is.EqualTo(TimeSpan.FromTicks(((t2 - t1).Ticks + (t3 - t4).Ticks) / 2)),
                                                       "the offset is computed with it");

                Assert.That(response.RoundTripDelay,   Is.EqualTo((t4 - t1) - (t3 - t2)),
                                                       "and so is the delay");

            });

        }

        #endregion

    }

}
