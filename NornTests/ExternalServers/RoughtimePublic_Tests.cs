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

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Norn.Roughtime;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Tests.Roughtime
{

    /// <summary>
    /// Live RFC 10049 Roughtime tests against public Stratum-1/community v1 servers.
    /// Marked <c>[Explicit]</c> so offline CI never depends on datacenter UDP egress; run
    /// explicitly by class name in <c>nightly.yml</c> or locally.
    /// </summary>
    [TestFixture]
    [Category("External")]
    [Category("LiveNetwork")]
    [Explicit("Live public RFC 10049 Roughtime server test; run explicitly when network reachability should be verified.")]
    public class RoughtimePublic_Tests
    {

        private static readonly RoughtimeServerEndpoint[] PublicServers = [
            new ("roughtime.se",
                 RoughtimeSuites.Ed25519,
                 Convert.FromBase64String("S3AzfZJ5CjSdkJ21ZJGbxqdYP/SoE8fXKY0+aicsehI="),
                 [ new RoughtimeAddress(RoughtimeTransport.Udp, "roughtime.se", IPPort.Parse(5319)) ]),

            new ("time.txryan.com",
                 RoughtimeSuites.Ed25519,
                 Convert.FromBase64String("iBVjxg/1j7y1+kQUTBYdTabxCppesU/07D4PMDJk2WA="),
                 [ new RoughtimeAddress(RoughtimeTransport.Udp, "time.txryan.com", IPPort.Parse(2002)) ]),

            new ("time.corvaglianetworks.com",
                 RoughtimeSuites.Ed25519,
                 Convert.FromBase64String("bIlVqn9yKTvIwA82hs+7DZkb9nE95uEUSKAV2Iegab4="),
                 [ new RoughtimeAddress(RoughtimeTransport.Udp, "time.corvaglianetworks.com", IPPort.Parse(2002)) ])
        ];


        [TestCase(0, TestName = "QueryPublicServer_roughtime_se")]
        [TestCase(1, TestName = "QueryPublicServer_time_txryan_com")]
        [TestCase(2, TestName = "QueryPublicServer_time_corvaglianetworks_com")]
        public async Task QueryPublicServer(Int32 Index)
        {

            var endpoint = PublicServers[Index];
            var client   = new RoughtimeClient(Timeout: TimeSpan.FromSeconds(10));
            var result   = await client.QuerySingleAsync(endpoint);

            if (!result.Success && result.ResponsePacket is null)
                Assert.Ignore($"{endpoint.Name} did not answer within timeout: {result.ErrorMessage}");

            Assert.That(result.Success,           Is.True,  $"{endpoint.Name}: {result.ErrorMessage}");
            Assert.That(result.NegotiatedVersion, Is.EqualTo(RoughtimeVersions.V1_Ed25519));
            Assert.That(result.RadiusSeconds,     Is.GreaterThan(0U));
            Assert.That(result.Midpoint,          Is.Not.Null);
            if (result.Midpoint is DateTimeOffset midpoint)
                Assert.That((midpoint - DateTimeOffset.UtcNow).Duration(),
                            Is.LessThan(TimeSpan.FromMinutes(2)));

        }


        [Test]
        public async Task ChainedBootstrap_AcrossThreePublicServers()
        {

            var bootstrap = await RoughtimeBootstrap.EstablishAsync(
                                      PublicServers,
                                      Timeout:           TimeSpan.FromSeconds(10),
                                      RepeatTwice:       false,
                                      MinimumResponses:  3
                                  );

            if (!bootstrap.Success && bootstrap.Chain.Responses.Count(r => r.Success) < 3)
                Assert.Ignore($"Not all 3 public RFC 10049 servers answered: {bootstrap.ErrorMessage}");

            Assert.That(bootstrap.Success,                   Is.True,  bootstrap.ErrorMessage);
            Assert.That(bootstrap.Chain.MalfeasanceDetected, Is.False);
            Assert.That(bootstrap.TimeProvider,              Is.Not.Null);

        }

    }

}
