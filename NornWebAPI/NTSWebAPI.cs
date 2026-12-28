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

using System.Reflection;
using System.Security.Authentication;

using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.TCP;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.Logging;
using org.GraphDefined.Vanaheimr.Hermod.Sockets;

using org.GraphDefined.Vanaheimr.Norn.HTTPAPI;
using org.GraphDefined.Vanaheimr.Norn.Monitoring;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.NTS.WebAPI
{


    /// <summary>
    /// A HTTP API to configure and access the NTS-KE/NTS UDP server.
    /// </summary>
    public partial class NTSWebAPI : AHTTPExtAPIExtension2<NornHTTPAPI, HTTPExtAPI>
    {

        #region Data

        /// <summary>
        /// The default HTTP URI prefix.
        /// </summary>
        public     static readonly  HTTPPath            DefaultURLPathPrefix      = HTTPPath.Parse("webapi");

        /// <summary>
        /// The default HTTP service name.
        /// </summary>
        public new const            String              DefaultHTTPServiceName    = $"Norn {Version.String} WebAPI {Norn.WebAPI.Version.String}";

        /// <summary>
        /// The HTTP root for embedded ressources.
        /// </summary>
        public     const            String              HTTPRoot                  = "org.graphdefined.vanaheimr.norn.WebAPI.HTTPRoot.";


        public static readonly      HTTPEventSource_Id  DefaultDebugLogId         = HTTPEventSource_Id.Parse($"Norn{Version.String}_debugLog");


        private readonly MeasurementRoundHistory  measurementRounds = new();

        #endregion

        #region Properties


        /// <summary>
        /// The HTTP URI prefix of the web pages.
        /// </summary>
        public HTTPPath                                     OverlayURLPathPrefix    { get; }

        /// <summary>
        /// Make use of HTTP Server Sent Events for debug information.
        /// </summary>
        public ServiceSettings                              UseHTTPSSE              { get; }

        /// <summary>
        /// Debug information via HTTP Server Sent Events.
        /// </summary>
        /// <remarks>
        /// It is always there to submit events to, but can be read
        /// via HTTP only when <see cref="UseHTTPSSE"/> is not disabled.
        /// </remarks>
        public HTTPEventSource<JObject>                     DebugLog                { get; }


        public NornHTTPAPI                                  HTTPAPI                 { get; }

        public WebAPILogger?                                Logger                  { get; set; }


        /// <summary>
        /// Whether the answer to the given request can be read by nobody but the client. Only
        /// then GET ~/serverInfos gives out what a key exchange does: session keys, and cookies
        /// for them. By default this is a request that came in over TLS on the HTTP server of
        /// this API.
        /// </summary>
        /// <remarks>
        /// For a server behind a reverse proxy that terminates TLS: every request reaches it over
        /// plain HTTP, and whether the leg of the client was HTTPS is what the proxy says. What a
        /// header says about it is to be believed of a request from that proxy only, as anyone
        /// can send the header.
        /// </remarks>
        public Func<HTTPRequest, Boolean>                   IsConfidential          { get; set; }
            = request => request.ServerCertificate is not null;


        /// <summary>
        /// The latest measurement rounds, the oldest first: no more than <see cref="MaxMeasurementRounds"/>.
        /// </summary>
        public IEnumerable<MeasurementRound>               MeasurementRounds
            => measurementRounds.Rounds;

        /// <summary>
        /// How many measurement rounds are kept, at least one. The oldest is dropped for a new one.
        /// </summary>
        public Int32                                       MaxMeasurementRounds
        {
            get => measurementRounds.MaxNumberOfRounds;
            set => measurementRounds.MaxNumberOfRounds = value;
        }

        #endregion

        #region Events


        #region (protected internal) GETServerInfosHTTPRequest  (Request)

        /// <summary>
        /// An event sent whenever a GETServerInfos request was received.
        /// </summary>
        public HTTPRequestLogEvent OnGETServerInfosHTTPRequest = new ();

        /// <summary>
        /// An event sent whenever a GETServerInfos request was received.
        /// </summary>
        /// <param name="Timestamp">The timestamp of the request.</param>
        /// <param name="API">The HTTP API.</param>
        /// <param name="Request">A HTTP request.</param>
        protected internal Task GETServerInfosHTTPRequest(DateTimeOffset       Timestamp,
                                                          Hermod.HTTP.HTTPAPI  API,
                                                          HTTPRequest          Request,
                                                          CancellationToken    CancellationToken)

            => OnGETServerInfosHTTPRequest.WhenAll(
                   Timestamp,
                   API,
                   Request,
                   CancellationToken
               );

        #endregion

        #region (protected internal) GETServerInfosHTTPResponse (Response)

        /// <summary>
        /// An event sent whenever a GETServerInfos response was sent. Its response is the one
        /// sent without the keys and the cookies: whoever listens here writes a log.
        /// </summary>
        public HTTPResponseLogEvent OnGETServerInfosHTTPResponse = new ();

        /// <summary>
        /// An event sent whenever a GETServerInfos response was sent.
        /// </summary>
        /// <param name="Timestamp">The timestamp of the request.</param>
        /// <param name="API">The HTTP API.</param>
        /// <param name="Request">A HTTP request.</param>
        /// <param name="Response">A HTTP response.</param>
        protected internal Task GETServerInfosHTTPResponse(DateTimeOffset       Timestamp,
                                                           Hermod.HTTP.HTTPAPI  API,
                                                           HTTPRequest          Request,
                                                           HTTPResponse         Response,
                                                           CancellationToken    CancellationToken)

            => OnGETServerInfosHTTPResponse.WhenAll(
                   Timestamp,
                   API,
                   Request,
                   WithoutKeys(Request, Response),
                   CancellationToken
               );

        #endregion

        #region (private) WithoutKeys(Request, Response)

        /// <summary>
        /// The given response to GET ~/serverInfos, as it may be written into a log.
        /// </summary>
        /// <param name="Request">A HTTP request.</param>
        /// <param name="Response">The HTTP response to it.</param>
        private HTTPResponse WithoutKeys(HTTPRequest   Request,
                                         HTTPResponse  Response)
        {

            // A refusal has no keys in it.
            if (Response.HTTPStatusCode != HTTPStatusCode.OK)
                return Response;

            return new HTTPResponse.Builder(Request, Response.Timestamp, Response.Runtime) {
                       HTTPStatusCode  = Response.HTTPStatusCode,
                       Server          = HTTPServiceName,
                       ContentType     = HTTPContentType.Application.JSON_UTF8,
                       CacheControl    = "no-store",
                       Content         = JSONObject.Create(
                                             new JProperty("description",  "The keys and the cookies sent are not logged.")
                                         ).ToUTF8Bytes(),
                       Connection      = ConnectionType.Close
                   }.AsImmutable;

        }

        #endregion

        #region (private) RefuseServerInfos(Request, Description)

        /// <summary>
        /// The answer to a GET ~/serverInfos that gets no keys.
        /// </summary>
        /// <param name="Request">A HTTP request.</param>
        /// <param name="Description">Why it gets none.</param>
        private HTTPResponse RefuseServerInfos(HTTPRequest  Request,
                                               String       Description)

            => new HTTPResponse.Builder(Request) {
                   HTTPStatusCode             = HTTPStatusCode.Forbidden,
                   Server                     = HTTPServiceName,
                   Date                       = Timestamp.Now,
                   AccessControlAllowOrigin   = "*",
                   AccessControlAllowMethods  = [ HTTPMethod.OPTIONS, HTTPMethod.GET ],
                   ContentType                = HTTPContentType.Application.JSON_UTF8,
                   CacheControl               = "no-store",
                   Content                    = JSONObject.Create(
                                                    new JProperty("description",  Description)
                                                ).ToUTF8Bytes(),
                   Connection                 = ConnectionType.Close,
                   Vary                       = "Accept"
               }.AsImmutable;

        #endregion

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Attach the Norn WebAPI to the given HTTP server.
        /// </summary>
        /// <param name="HTTPAPI">The Norn HTTP API.</param>
        /// <param name="OverlayURLPathPrefix">The HTTP URI prefix of the debug log, below the prefix of the HTTP API.</param>
        /// <param name="UseHTTPSSE">Whether the debug log can be read via HTTP Server Sent Events, and whether only by authenticated users. Disabled by default.</param>
        /// <param name="DebugLogId">The identification of the debug log.</param>
        public NTSWebAPI(NornHTTPAPI              HTTPAPI,

                         HTTPPath?                OverlayURLPathPrefix   = null,
                         HTTPPath?                APIURLPathPrefix       = null,
                         HTTPPath?                WebAPIURLPathPrefix    = null,
                         HTTPPath?                BasePath               = null,  // For URL prefixes in HTML!

                         I18NString?              Description            = null,

                         ServiceSettings?         UseHTTPSSE             = null,
                         HTTPEventSource_Id?      DebugLogId             = null,

                         String?                  ExternalDNSName        = null,
                         String?                  HTTPServerName         = DefaultHTTPServerName,
                         String?                  HTTPServiceName        = DefaultHTTPServiceName,
                         String?                  APIVersionHash         = null,
                         JObject?                 APIVersionHashes       = null,

                         Boolean?                 IsDevelopment          = null,
                         IEnumerable<String>?     DevelopmentServers     = null,
                         Boolean?                 DisableNotifications   = null,
                         Boolean?                 DisableLogging         = null,
                         String?                  LoggingPath            = null,
                         String?                  LogfileName            = null,
                         LogfileCreatorDelegate?  LogfileCreator         = null)

            : base(HTTPAPI,
                   HTTPAPI.URLPathPrefix + WebAPIURLPathPrefix,
                   HTTPAPI.URLPathPrefix + BasePath,

                   Description     ?? I18NString.Create("Norn Web API"),

                   ExternalDNSName,
                   HTTPServerName  ?? DefaultHTTPServerName,
                   HTTPServiceName ?? DefaultHTTPServiceName,
                   APIVersionHash,
                   APIVersionHashes,

                   IsDevelopment,
                   DevelopmentServers,
                   DisableLogging,
                   LoggingPath,
                   LogfileName,//     ?? DefaultLogfileName,
                   LogfileCreator)

        {

            this.HTTPAPI               = HTTPAPI;
            this.OverlayURLPathPrefix  = HTTPAPI.URLPathPrefix + OverlayURLPathPrefix;

            this.UseHTTPSSE            = UseHTTPSSE ?? ServiceSettings.Disabled;

            this.DebugLog              = HTTPBaseAPI.HTTPBaseAPI.AddJSONEventSource(
                                             EventSourceId:            DebugLogId ?? DefaultDebugLogId,
                                             MaxNumberOfCachedEvents:  1000,
                                             RetryInterval:            TimeSpan.FromSeconds(5),
                                             EnableLogging:            true,
                                             LogfilePrefix:            this.LoggingPath + "HTTPSSEs" + Path.DirectorySeparatorChar
                                         );


            RegisterURLTemplates();


        }

        #endregion


        public Task AddMeasurementRound(MeasurementRound MeasurementRound)
        {

            measurementRounds.Add(MeasurementRound);

            return Task.CompletedTask;

        }


        #region (private) RegisterURLTemplates()

        #region Manage HTTP Resources

        private readonly Tuple<String, Assembly>[] resourceAssemblies = [
            new Tuple<String, Assembly>(NTSWebAPI. HTTPRoot, typeof(NTSWebAPI). Assembly),
            new Tuple<String, Assembly>(HTTPExtAPI.HTTPRoot, typeof(HTTPExtAPI).Assembly)
        ];

        #region (protected override) GetResourceStream       (ResourceName)

        protected override Stream? GetResourceStream(String ResourceName)

            => GetResourceStream(
                   ResourceName,
                   resourceAssemblies
               );

        #endregion

        #region (protected override) GetResourceMemoryStream (ResourceName)

        protected override MemoryStream? GetResourceMemoryStream(String ResourceName)

            => GetResourceMemoryStream(
                   ResourceName,
                   resourceAssemblies
               );

        #endregion

        #region (protected override) GetResourceString       (ResourceName)

        protected override String GetResourceString(String ResourceName)

            => GetResourceString(
                   ResourceName,
                   resourceAssemblies
               );

        #endregion

        #region (protected override) GetResourceBytes        (ResourceName)

        protected override Byte[] GetResourceBytes(String ResourceName)

            => GetResourceBytes(
                   ResourceName,
                   resourceAssemblies
               );

        #endregion

        #region (protected override) MixWithHTMLTemplate     (ResourceName)

        protected override String MixWithHTMLTemplate(String ResourceName)

            => MixWithHTMLTemplate(
                   ResourceName,
                   resourceAssemblies
               );

        #endregion

        #region (protected override) MixWithHTMLTemplate     (ResourceName, HTMLConverter)

        protected override String MixWithHTMLTemplate(String ResourceName, Func<String, String> HTMLConverter)

            => MixWithHTMLTemplate(
                   ResourceName,
                   HTMLConverter,
                   resourceAssemblies
               );

        #endregion

        #endregion


        /// <summary>
        /// The following will register HTTP overlays for text/html
        /// showing a html representation of the Norn common API!
        /// </summary>
        private void RegisterURLTemplates()
        {


            #region GET ~/

            HTTPAPI.HTTPBaseAPI.AddHandler(

                HTTPMethod.GET,
                HTTPPath.Root,
                HTTPContentType.Text.HTML_UTF8,
                HTTPDelegate: request =>

                    Task.FromResult(
                        new HTTPResponse.Builder(request) {
                            HTTPStatusCode             = HTTPStatusCode.OK,
                            Server                     = HTTPServiceName,
                            Date                       = Timestamp.Now,
                            AccessControlAllowOrigin   = "*",
                            AccessControlAllowMethods  = [ HTTPMethod.OPTIONS, HTTPMethod.GET ],
                            AccessControlAllowHeaders  = [ "Authorization" ],
                            ContentType                = HTTPContentType.Text.HTML_UTF8,
                            Content                    = MixWithHTMLTemplate(
                                                             "index.shtml"
                                                         ).ToUTF8Bytes(),
                            Connection                 = ConnectionType.Close,
                            Vary                       = "Accept"
                        }.AsImmutable)

            );

            #endregion


            #region GET ~/debugLog

            if (UseHTTPSSE != ServiceSettings.Disabled)
            {

                HTTPAPI.HTTPBaseAPI.MapJSONEventSource(
                    DebugLog,
                    OverlayURLPathPrefix + "debugLog",
                    RequireAuthentication:  UseHTTPSSE == ServiceSettings.RequiresAuthentication
                );

                HTTPAPI.HTTPBaseAPI.AddHandler(

                    HTTPMethod.GET,
                    OverlayURLPathPrefix + "debug",
                    HTTPContentType.Text.HTML_UTF8,
                    HTTPDelegate: request => {

                        #region Check authentication

                        if (request.User is null &&
                            UseHTTPSSE == ServiceSettings.RequiresAuthentication)
                        {

                            return Task.FromResult(
                                       new HTTPResponse.Builder(request) {
                                           HTTPStatusCode             = HTTPStatusCode.Unauthorized,
                                           Server                     = HTTPServiceName,
                                           Date                       = Timestamp.Now,
                                           AccessControlAllowOrigin   = "*",
                                           AccessControlAllowMethods  = [ HTTPMethod.GET ],
                                           AccessControlAllowHeaders  = [ "Content-Type", "Accept", "Authorization" ],
                                           Connection                 = ConnectionType.Close,
                                           Vary                       = "Accept"
                                       }.AsImmutable
                                   );

                        }

                        #endregion

                        return Task.FromResult(
                                   new HTTPResponse.Builder(request) {
                                       HTTPStatusCode             = HTTPStatusCode.OK,
                                       Server                     = HTTPServiceName,
                                       Date                       = Timestamp.Now,
                                       AccessControlAllowOrigin   = "*",
                                       AccessControlAllowMethods  = [ HTTPMethod.GET ],
                                       AccessControlAllowHeaders  = [ "Content-Type", "Accept", "Authorization" ],
                                       ContentType                = HTTPContentType.Text.HTML_UTF8,
                                       Content                    = MixWithHTMLTemplate("debugLog.debugLog.shtml").ToUTF8Bytes(),
                                       Connection                 = ConnectionType.KeepAlive,
                                       Vary                       = "Accept"
                                   }.AsImmutable
                               );

                    }

                );

            }

            #endregion


            #region ~/serverInfos

            #region OPTIONS  ~/serverInfos

            HTTPAPI.HTTPBaseAPI.AddHandler(

                HTTPMethod.OPTIONS,
                URLPathPrefix + "serverInfos",
                HTTPDelegate: request =>

                    Task.FromResult(
                        new HTTPResponse.Builder(request) {
                            HTTPStatusCode             = HTTPStatusCode.OK,
                            Allow                      = [ HTTPMethod.OPTIONS, HTTPMethod.GET ],
                            AccessControlAllowMethods  = [ HTTPMethod.OPTIONS, HTTPMethod.GET ],
                            AccessControlAllowHeaders  = [ "Authorization" ]
                        }.AsImmutable
                    )

            );

            #endregion

            #region GET      ~/serverInfos

            // What a key exchange hands out, without one: whoever reads the answer has the
            // session keys. So it is given to whom the NTS server would give it as well, over
            // TLS as RFC 8915 has it, and to no cache.

            HTTPAPI.HTTPBaseAPI.AddHandler(

                HTTPMethod.GET,
                URLPathPrefix + "serverInfos",
                HTTPContentType.Application.JSON_UTF8,
                HTTPRequestLogger:   GETServerInfosHTTPRequest,
                HTTPResponseLogger:  GETServerInfosHTTPResponse,
                HTTPDelegate:        request => {

                    #region Check the access list of the NTS server

                    // The address the connection came from, not one a header names. Behind a
                    // reverse proxy this is the proxy, and who may ask is for the proxy to say.
                    if (!HTTPAPI.NTSServer.AccessList.Allows(request.HTTPSource.IPAddress.ToDotNet()))
                        return Task.FromResult(
                                   RefuseServerInfos(request, "This address may not query the time server.")
                               );

                    #endregion

                    #region Check that nobody else can read the answer

                    if (!IsConfidential(request))
                        return Task.FromResult(
                                   RefuseServerInfos(request, "Session keys are given out via HTTPS only.")
                               );

                    #endregion

                    #region numberOfRequestedNTSCookies

                    var numberOfRequestedNTSCookies = request.QueryString.GetUInt16("n") ?? 7;


                    #endregion

                    return Task.FromResult(
                               new HTTPResponse.Builder(request) {
                                   HTTPStatusCode             = HTTPStatusCode.OK,
                                   Server                     = HTTPServiceName,
                                   Date                       = Timestamp.Now,
                                   AccessControlAllowOrigin   = "*",
                                   AccessControlAllowMethods  = [ HTTPMethod.OPTIONS, HTTPMethod.GET ],
                                   ContentType                = HTTPContentType.Application.JSON_UTF8,
                                   CacheControl               = "no-store",
                                   Content                    = HTTPAPI.NTSServer.GetServerInfos(numberOfRequestedNTSCookies).First().ToJSON().ToUTF8Bytes(),
                                   Connection                 = ConnectionType.Close,
                                   Vary                       = "Accept"
                               }.AsImmutable
                           );

                }

            );

            #endregion

            #endregion


        }

        #endregion


    }

}
