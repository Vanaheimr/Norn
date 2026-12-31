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

#region Usings

using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Net.Sockets;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.TLS;
using org.GraphDefined.Vanaheimr.Norn.Monitoring;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.TimeSync;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Tests.NTS
{

    /// <summary>
    /// What an NTS server and a group of time sources publish through System.Diagnostics.Metrics.
    /// </summary>
    [TestFixture]
    [Category("LocalIntegration")]
    public class NTSServerMeter_Tests
    {

        #region (private class) Listener

        /// <summary>
        /// Everything measured for one tag, by instrument and by the other tags. Of that tag alone:
        /// the servers of other tests run in this process as well.
        /// </summary>
        private sealed class Listener : IDisposable
        {

            private readonly MeterListener                         listener  = new ();
            private readonly ConcurrentDictionary<String, Double>  sums      = [];

            public Listener(String MeterName, String Tag, Object Value)
            {

                listener.InstrumentPublished = (instrument, me) => {
                                                   if (instrument.Meter.Name == MeterName)
                                                       me.EnableMeasurementEvents(instrument);
                                               };

                void Take(Instrument instrument, Double value, ReadOnlySpan<KeyValuePair<String, Object?>> tags)
                {

                    var all = tags.ToArray();

                    if (!all.Any(tag => tag.Key == Tag && Equals(tag.Value, Value)))
                        return;

                    var key = String.Join(" ", all.Where(tag => tag.Key != Tag).Select(tag => $"{tag.Value}").Prepend(instrument.Name));

                    // An observable counter says how many there are, a counter that there is one more.
                    sums.AddOrUpdate(key, value, (_, sum) => instrument.IsObservable || instrument is Gauge<Double> ? value : sum + value);

                }

                listener.SetMeasurementEventCallback<Int64> ((instrument, value, tags, _) => Take(instrument, value, tags));
                listener.SetMeasurementEventCallback<Double>((instrument, value, tags, _) => Take(instrument, value, tags));
                listener.Start();

            }

            public IReadOnlyDictionary<String, Double> Read()
            {
                listener.RecordObservableInstruments();
                return sums;
            }

            public void Forget()
                => sums.Clear();

            public void Dispose()
                => listener.Dispose();

        }

        #endregion

        #region (private) Server() / Ask(Server, FirstOctet)

        private static Task<NTSServer> Server()

            => FreePorts.Start(() => new NTSServer(
                                         NTSKEHandshakeTimeout:  Patience.ForAnAnswer,
                                         NTSKERequestTimeout:    Patience.ForAnAnswer,
                                         NTSKEPort:           FreePorts.TCP(),
                                         NTSPort:             FreePorts.UDP(),
                                         MasterKeysFilePath:  null
                                     ));

        private static async Task Ask(NTSServer Server, Byte FirstOctet)
        {

            using var udpClient  = new UdpClient(new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, 0));
            var       request    = new Byte[48];

            request[0] = FirstOctet;
            Random.Shared.NextBytes(request.AsSpan(40, 8));

            await udpClient.SendAsync(request, new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, Server.UDPPort.ToUInt16()));

            if ((FirstOctet & 0x07) == 3)
                await udpClient.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(10));

        }

        #endregion


        #region AServerPublishesWhatItCounts_AndEndsWithIt()

        [Test]
        public async Task AServerPublishesWhatItCounts_AndEndsWithIt()
        {

            await using var server  = await Server();
            using var listener      = new Listener(NTSServerMeter.MeterName, "server.port", (Int32) server.UDPPort.ToUInt16());

            await Ask(server, 0x23);    // a request of NTPv4
            await Ask(server, 0x23);
            await Ask(server, 0x24);    // a response, which is none of a server's business

            using var client        = new NTSClient(
                                          DomainName.Parse("127.0.0.1"),
                                          server.TCPPort,
                                          RemoteCertificateValidator: (sender, certificate, chain, tlsClient, errors) => TLSValidationResult.Success()
                                      );

            Assert.That((await client.GetNTSKERecords(Timeout: Patience.ForAnAnswer)).Response?.Cookies, Is.Not.Empty);

            var seen = await Settled.Until(listener.Read,
                                           values => values.GetValueOrDefault("norn.ntp.server.requests.refused invalid") == 1 &&
                                                     values.GetValueOrDefault("norn.ntp.server.responses udp_or_ssh")     == 2 &&
                                                     values.ContainsKey      ("norn.ntp.server.response.duration")             &&
                                                     values.GetValueOrDefault("norn.ntske.server.responses")          == 1 &&
                                                     values.ContainsKey      ("norn.ntske.server.duration"));

            var all  = String.Join(", ", seen.Where(value => value.Value != 0).Select(value => $"{value.Key}: {value.Value}"));

            Assert.Multiple(() => {
                Assert.That(seen["norn.ntp.server.requests udp"],              Is.EqualTo(3), all);
                Assert.That(seen["norn.ntp.server.requests tls"],              Is.Zero,       all);
                Assert.That(seen["norn.ntp.server.requests.refused invalid"],  Is.EqualTo(1), all);
                Assert.That(seen["norn.ntp.server.responses udp_or_ssh"],      Is.EqualTo(2), all);
                Assert.That(seen["norn.ntske.server.connections"],             Is.EqualTo(1), all);
                Assert.That(seen["norn.ntske.server.responses"],               Is.EqualTo(1), all);
                Assert.That(seen["norn.ntp.server.response.duration"],         Is.GreaterThan(0).And.LessThan(20), all);
                Assert.That(seen["norn.ntske.server.duration"],                Is.GreaterThan(0).And.LessThan(20), all);
            });

            // Nobody shall take a server that was stopped for one that has nothing to do.
            await server.ShutdownAsync();
            listener.Forget();

            Assert.That(listener.Read(), Is.Empty);

        }

        #endregion

        #region AGroupPublishesWhatBecameOfItsRounds()

        /// <summary>
        /// Two servers, of which nobody answers for one: there is a time where one suffices, and
        /// none where both have to agree.
        /// </summary>
        [Test]
        public async Task AGroupPublishesWhatBecameOfItsRounds()
        {

            await using var server  = await Server();

            var name                = $"metrics-{Guid.NewGuid()}";
            using var listener      = new Listener(TimeSyncMeter.MeterName, "norn.group", name);

            var sources             = new[] {
                                          new NTSServerEndpoint(DomainName.Parse("127.0.0.1"), server.TCPPort,  server.UDPPort, RemoteCertificateValidator: (sender, certificate, chain, tlsClient, errors) => TLSValidationResult.Success()),
                                          new NTSServerEndpoint(DomainName.Parse("127.0.0.2"), FreePorts.TCP(), server.UDPPort)
                                      };

            var engine              = new MeasurementEngine(new MonitoringConfig {
                                                                NTPTimeout    = TimeSpan.FromSeconds(10),
                                                                NTSKETimeout  = TimeSpan.FromSeconds(10)
                                                            });

            using var noNameServers = new DNSClient(SearchForIPv4DNSServers: false, SearchForIPv6DNSServers: false);

            var one                 = await new TimeSourceGroup(name, sources, MinServers: 1).Measure(engine, noNameServers);
            var two                 = await new TimeSourceGroup(name, sources, MinServers: 2).Measure(engine, noNameServers);

            var seen                = listener.Read();
            var all                 = $"{one}; {two}; {String.Join(", ", seen.Select(value => $"{value.Key}: {value.Value}"))}";

            Assert.Multiple(() => {
                Assert.That(seen.GetValueOrDefault("norn.timesync.rounds usable"),                         Is.EqualTo(1), all);
                Assert.That(seen.GetValueOrDefault("norn.timesync.rounds too_few_servers"),                Is.EqualTo(1), all);
                Assert.That(seen.GetValueOrDefault("norn.timesync.server.answers 127.0.0.1 agreed"),       Is.EqualTo(1), all);
                Assert.That(seen.GetValueOrDefault("norn.timesync.server.answers 127.0.0.1 undecided"),    Is.EqualTo(1), all);
                Assert.That(seen.GetValueOrDefault("norn.timesync.server.answers 127.0.0.2 failed"),       Is.EqualTo(2), all);
                Assert.That(seen.GetValueOrDefault("norn.timesync.offset", 99),                            Is.EqualTo(one.Offset?.TotalSeconds), all);
                Assert.That(seen.GetValueOrDefault("norn.timesync.server.root_distance 127.0.0.1"),        Is.GreaterThan(0).And.LessThan(1), all);
                Assert.That(seen.Keys, Has.None.EqualTo("norn.timesync.server.offset 127.0.0.2"),          "a server that did not answer has no offset");
            });

        }

        #endregion

    }

}
