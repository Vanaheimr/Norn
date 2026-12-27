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

using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Logging;
using org.GraphDefined.Vanaheimr.Norn.HTTPAPI;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.NTS.WebAPI;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Tests.Web
{

    /// <summary>
    /// GET ~/serverInfos gives out what a key exchange does, session keys and
    /// cookies for them: over TLS only, to whom the access list allows, to no
    /// cache and into no log.
    /// </summary>
    [TestFixture]
    public class NTSWebAPI_ServerInfos_Tests
    {

        #region (class) RunningWebAPI

        /// <summary>
        /// A web API on an HTTP or HTTPS server of its own, which writes into a directory of its own.
        /// </summary>
        private sealed class RunningWebAPI : IAsyncDisposable
        {

            private readonly HTTPServer         httpServer;
            private readonly X509Certificate2?  certificate;

            public DirectoryInfo                Directory    { get; }
            public NTSWebAPI                    WebAPI       { get; }
            public System.Net.Http.HttpClient   Client       { get; }

            private RunningWebAPI(HTTPServer         HTTPServer,
                                  X509Certificate2?  Certificate,
                                  DirectoryInfo      Directory,
                                  NTSWebAPI          WebAPI)
            {

                this.httpServer   = HTTPServer;
                this.certificate  = Certificate;
                this.Directory    = Directory;
                this.WebAPI       = WebAPI;
                this.Client       = new System.Net.Http.HttpClient(
                                        new HttpClientHandler {
                                            ServerCertificateCustomValidationCallback = (request, shown, chain, errors)
                                                => shown?.Thumbprint == Certificate?.Thumbprint
                                        }
                                    ) {
                                        BaseAddress  = new Uri($"{(Certificate is null ? "http" : "https")}://127.0.0.1:{HTTPServer.TCPPort}"),
                                        Timeout      = TimeSpan.FromSeconds(20)
                                    };

            }

            public static async Task<RunningWebAPI> Start(Boolean         TLS,
                                                          NTPAccessList?  AccessList   = null)
            {

                var directory    = System.IO.Directory.CreateTempSubdirectory("norn-webapi-");
                var certificate  = TLS ? NewCertificate() : null;
                var httpServer   = await HTTPServer.StartNew(
                                             ServerCertificateSelector:  certificate is null
                                                                             ? null
                                                                             : (tcpServer, tcpClient) => certificate
                                         );

                // The time server is not started: it makes keys and cookies without.
                var webAPI       = new NTSWebAPI(
                                       new NornHTTPAPI(
                                           new NTSServer(
                                               NTSKEPort:           FreePorts.TCP(),
                                               NTSPort:             FreePorts.UDP(),
                                               MasterKeysFilePath:  null,
                                               AccessList:          AccessList
                                           ),
                                           new HTTPExtAPI(
                                               httpServer,
                                               LoggingPath:         directory.FullName
                                           ),
                                           LoggingPath:             directory.FullName
                                       ),
                                       LoggingPath:                 directory.FullName
                                   );

                return new RunningWebAPI(httpServer, certificate, directory, webAPI);

            }

            private static X509Certificate2 NewCertificate()
            {

                using var key         = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                var       request     = new CertificateRequest("CN=127.0.0.1", key, HashAlgorithmName.SHA256);
                var       names       = new SubjectAlternativeNameBuilder();

                names.  AddIpAddress(System.Net.IPAddress.Loopback);
                request.CertificateExtensions.Add(names.Build());

                using var selfSigned  = request.CreateSelfSigned(
                                            DateTimeOffset.UtcNow.AddMinutes(-5),
                                            DateTimeOffset.UtcNow.AddHours(1)
                                        );

                // SChannel serves no certificate whose key is in memory alone.
                return X509CertificateLoader.LoadPkcs12(selfSigned.Export(X509ContentType.Pkcs12), null);

            }

            public Task<HttpResponseMessage> GetServerInfos(String? ForwardedProto = null)
            {

                var request = new HttpRequestMessage(System.Net.Http.HttpMethod.Get, "/serverInfos");
                request.Headers.Accept.ParseAdd("application/json");

                if (ForwardedProto is not null)
                    request.Headers.Add("X-Forwarded-Proto", ForwardedProto);

                return Client.SendAsync(request);

            }

            public async ValueTask DisposeAsync()
            {
                Client.Dispose();
                await httpServer.DisposeAsync();
                certificate?.Dispose();
                Directory.Delete(recursive: true);
            }

        }

        #endregion

        #region (private static) AssertRefused(Response)

        /// <summary>
        /// The answer is a refusal which has no key and no cookie in it.
        /// </summary>
        private static async Task AssertRefused(HttpResponseMessage Response)
        {

            var json = JObject.Parse(await Response.Content.ReadAsStringAsync());

            Assert.That(Response.StatusCode,                             Is.EqualTo(HttpStatusCode.Forbidden));
            Assert.That(Response.Headers.CacheControl?.NoStore,          Is.True);
            Assert.That(json.Properties().Select(member => member.Name), Is.EqualTo(new[] { "description" }));

        }

        #endregion


        #region OverTLS_TheKeysAreGiven_ToNoCache()

        /// <summary>
        /// Over TLS the client gets both keys and the
        /// cookies, and no cache on the way keeps them.
        /// </summary>
        [Test]
        public async Task OverTLS_TheKeysAreGiven_ToNoCache()
        {

            await using var running  = await RunningWebAPI.Start(TLS: true);

            using var response       = await running.GetServerInfos();
            var       json           = JObject.Parse(await response.Content.ReadAsStringAsync());

            Assert.That(response.StatusCode,                                        Is.EqualTo(HttpStatusCode.OK));
            Assert.That(response.Headers.CacheControl?.NoStore,                     Is.True);
            Assert.That(Convert.FromBase64String(json["c2sKey"]!.Value<String>()!), Has.Length.EqualTo(32));
            Assert.That(Convert.FromBase64String(json["s2cKey"]!.Value<String>()!), Has.Length.EqualTo(32));
            Assert.That(json["cookies"]!.Count(),                                   Is.EqualTo(7));

        }

        #endregion

        #region WithoutTLS_NoKeysAreGiven()

        /// <summary>
        /// Over plain HTTP anybody on the way could read the keys, so there are none -
        /// also not for a client that says a proxy had it come by HTTPS.
        /// </summary>
        [Test]
        public async Task WithoutTLS_NoKeysAreGiven()
        {

            await using var running  = await RunningWebAPI.Start(TLS: false);

            using var plain          = await running.GetServerInfos();
            using var claimed        = await running.GetServerInfos(ForwardedProto: "https");

            await AssertRefused(plain);
            await AssertRefused(claimed);

        }

        #endregion

        #region BehindAProxy_ItsWordIsTakenWhereAsked()

        /// <summary>
        /// Behind a reverse proxy that terminates TLS, whoever runs the API
        /// says how to tell which requests came by HTTPS.
        /// </summary>
        [Test]
        public async Task BehindAProxy_ItsWordIsTakenWhereAsked()
        {

            await using var running        = await RunningWebAPI.Start(TLS: false);

            running.WebAPI.IsConfidential  = request => request.GetHeaderField("X-Forwarded-Proto") == "https";

            using var http                 = await running.GetServerInfos(ForwardedProto: "http");
            using var https                = await running.GetServerInfos(ForwardedProto: "https");

            await AssertRefused(http);
            Assert.That(https.StatusCode,  Is.EqualTo(HttpStatusCode.OK));

        }

        #endregion

        #region AnAddressTheAccessListDenies_GetsNoKeys()

        /// <summary>
        /// Whom the NTS server does not answer gets no keys from the web API either.
        /// </summary>
        [Test]
        public async Task AnAddressTheAccessListDenies_GetsNoKeys()
        {

            await using var running  = await RunningWebAPI.Start(
                                                 TLS:         true,
                                                 AccessList:  new NTPAccessList(Deny: NTPAccessList.ParseNetworks("127.0.0.0/8"))
                                             );

            using var response       = await running.GetServerInfos();

            await AssertRefused(response);

        }

        #endregion

        #region TheLogHasTheRequest_AndNotTheKeys()

        /// <summary>
        /// The log on disc says that keys were given out, but not which.
        /// </summary>
        [Test]
        public async Task TheLogHasTheRequest_AndNotTheKeys()
        {

            await using var running  = await RunningWebAPI.Start(TLS: true);

            var logger               = new NTSWebAPI.WebAPILogger(
                                           running.WebAPI,
                                           running.Directory.FullName + Path.DirectorySeparatorChar
                                       );

            Assert.That(logger.Debug("GETServerInfos", LogTargets.Disc),  Is.True);

            using var response       = await running.GetServerInfos();
            var       json           = JObject.Parse(await response.Content.ReadAsStringAsync());

            Assert.That(response.StatusCode,                              Is.EqualTo(HttpStatusCode.OK));

            // The log is written by a task of its own, after the response was sent.
            var log                  = "";
            var giveUpAt             = DateTimeOffset.UtcNow.AddSeconds(15);

            while (!log.Contains("are not logged") && DateTimeOffset.UtcNow < giveUpAt)
            {
                await Task.Delay(50);
                log = AllFilesOf(running.Directory);
            }

            Assert.That(log,  Does.Contain("GET /serverInfos"));
            Assert.That(log,  Does.Contain("200 OK"));
            Assert.That(log,  Does.Contain("are not logged"));

            Assert.That(log,  Does.Not.Contain(json["c2sKey"]!.Value<String>()!));
            Assert.That(log,  Does.Not.Contain(json["s2cKey"]!.Value<String>()!));

            foreach (var cookie in json["cookies"]!)
                Assert.That(log,  Does.Not.Contain(cookie.Value<String>()!));

        }

        private static String AllFilesOf(DirectoryInfo Directory)
        {

            var text = new System.Text.StringBuilder();

            foreach (var file in Directory.EnumerateFiles("*", SearchOption.AllDirectories))
            {
                // It may be written to while it is read here.
                using var stream  = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader  = new StreamReader(stream);
                text.Append(reader.ReadToEnd());
            }

            return text.ToString();

        }

        #endregion

    }

}
