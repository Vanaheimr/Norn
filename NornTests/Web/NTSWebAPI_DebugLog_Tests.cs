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

using Newtonsoft.Json.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Norn.HTTPAPI;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.NTS.WebAPI;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Tests.Web
{

    /// <summary>
    /// The debug log of the web API: an event source to submit events to, which
    /// can be read via HTTP Server Sent Events when - and only when - this was
    /// asked for.
    /// </summary>
    [TestFixture]
    public class NTSWebAPI_DebugLog_Tests
    {

        #region (class) RunningWebAPI

        /// <summary>
        /// A web API on an HTTP server of its own, which writes into a directory of its own.
        /// </summary>
        private sealed class RunningWebAPI : IAsyncDisposable
        {

            private readonly HTTPServer     httpServer;
            private readonly DirectoryInfo  directory;

            public NTSWebAPI                  WebAPI    { get; }
            public System.Net.Http.HttpClient Client    { get; }

            private RunningWebAPI(HTTPServer HTTPServer, DirectoryInfo Directory, NTSWebAPI WebAPI)
            {

                this.httpServer  = HTTPServer;
                this.directory   = Directory;
                this.WebAPI      = WebAPI;
                this.Client      = new System.Net.Http.HttpClient {
                                       BaseAddress  = new Uri($"http://127.0.0.1:{HTTPServer.TCPPort}"),
                                       Timeout      = TimeSpan.FromSeconds(20)
                                   };

            }

            public static async Task<RunningWebAPI> Start(ServiceSettings? UseHTTPSSE)
            {

                var directory   = Directory.CreateTempSubdirectory("norn-webapi-");
                var httpServer  = await HTTPServer.StartNew();

                // The time server is not started: nothing here asks it for anything.
                var webAPI      = new NTSWebAPI(
                                      new NornHTTPAPI(
                                          new NTSServer(
                                              NTSKEPort:           FreePorts.TCP(),
                                              NTSPort:             FreePorts.UDP(),
                                              MasterKeysFilePath:  null
                                          ),
                                          new HTTPExtAPI(
                                              httpServer,
                                              LoggingPath:         directory.FullName
                                          ),
                                          LoggingPath:             directory.FullName
                                      ),
                                      UseHTTPSSE:                  UseHTTPSSE,
                                      LoggingPath:                 directory.FullName
                                  );

                return new RunningWebAPI(httpServer, directory, webAPI);

            }

            public Task<HttpResponseMessage> Get(String Path, String Accept)
            {

                var request = new HttpRequestMessage(System.Net.Http.HttpMethod.Get, Path);
                request.Headers.Accept.ParseAdd(Accept);

                return Client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead);

            }

            public async ValueTask DisposeAsync()
            {
                Client.Dispose();
                await httpServer.DisposeAsync();
                directory.Delete(recursive: true);
            }

        }

        #endregion


        #region WhatIsSubmitted_IsRead()

        /// <summary>
        /// An event submitted before the client came, and one submitted while it
        /// listens: both arrive, in this order, each with its name and its data.
        /// </summary>
        [Test]
        public async Task WhatIsSubmitted_IsRead()
        {

            await using var running  = await RunningWebAPI.Start(ServiceSettings.Open);

            await running.WebAPI.DebugLog.SubmitEvent("before", new JObject(new JProperty("n", 1)));

            using var response       = await running.Get("/debugLog", "text/event-stream");

            Assert.That(response.StatusCode,                             Is.EqualTo(HttpStatusCode.OK));
            Assert.That(response.Content.Headers.ContentType?.MediaType, Is.EqualTo("text/event-stream"));

            using var timeout        = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            using var reader         = new StreamReader(await response.Content.ReadAsStreamAsync(timeout.Token));

            Assert.That(await reader.ReadLineAsync(timeout.Token),       Is.EqualTo("retry: 5000"));
            Assert.That(await NextEvent(reader, timeout.Token),          Is.EqualTo(("before", """{"n":1}""")));

            await running.WebAPI.DebugLog.SubmitEvent("while", new JObject(new JProperty("n", 2)));

            Assert.That(await NextEvent(reader, timeout.Token),          Is.EqualTo(("while",  """{"n":2}""")));

        }

        private static async Task<(String?, String)> NextEvent(StreamReader Reader, CancellationToken CancellationToken)
        {

            String? name = null;

            while (await Reader.ReadLineAsync(CancellationToken) is String line)
            {

                if (line.StartsWith("event: "))
                    name = line["event: ".Length..];

                if (line.StartsWith("data: "))
                    return (name, line["data: ".Length..]);

            }

            throw new EndOfStreamException("The event stream ended before the next event!");

        }

        #endregion

        #region NotAskedFor_ItCannotBeRead()

        /// <summary>
        /// By default nobody reads the debug log via HTTP - and events
        /// can be submitted to it nevertheless.
        /// </summary>
        [Test]
        public async Task NotAskedFor_ItCannotBeRead()
        {

            await using var running  = await RunningWebAPI.Start(null);

            await running.WebAPI.DebugLog.SubmitEvent("unread", new JObject(new JProperty("n", 1)));

            using var debugLog       = await running.Get("/debugLog", "text/event-stream");
            using var debug          = await running.Get("/debug",    "text/html");

            Assert.That(running.WebAPI.UseHTTPSSE,            Is.EqualTo(ServiceSettings.Disabled));
            Assert.That(running.WebAPI.DebugLog.LastEventId,  Is.EqualTo(1));
            Assert.That(debugLog.StatusCode,                  Is.EqualTo(HttpStatusCode.NotFound));
            Assert.That(debug.   StatusCode,                  Is.EqualTo(HttpStatusCode.NotFound));

        }

        #endregion

        #region WithAuthentication_AStrangerIsRefused()

        /// <summary>
        /// Where authentication is required, a request without
        /// any gets neither the events nor the page.
        /// </summary>
        [Test]
        public async Task WithAuthentication_AStrangerIsRefused()
        {

            await using var running  = await RunningWebAPI.Start(ServiceSettings.RequiresAuthentication);

            using var debugLog       = await running.Get("/debugLog", "text/event-stream");
            using var debug          = await running.Get("/debug",    "text/html");

            Assert.That(debugLog.StatusCode,  Is.EqualTo(HttpStatusCode.Unauthorized));
            Assert.That(debug.   StatusCode,  Is.EqualTo(HttpStatusCode.Unauthorized));

        }

        #endregion

    }

}
