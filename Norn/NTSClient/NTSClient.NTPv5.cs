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

using System.Diagnostics;
using System.Net.Sockets;

using org.GraphDefined.Vanaheimr.Norn.NTP;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.NTS
{

    #region NTPNegotiatedQueryResult

    /// <summary>
    /// One query of a § 12 negotiation: in NTPv4 or in NTPv5, whichever the negotiation
    /// chose, and where it stands afterwards.
    /// </summary>
    /// <param name="NTPv4">The NTPv4 query, where it was one.</param>
    /// <param name="NTPv5">The NTPv5 query, where it was one.</param>
    /// <param name="NextVersion">The version the next query will go out in.</param>
    public sealed record NTPNegotiatedQueryResult(NTSQueryResult?         NTPv4,
                                                  NTPv5QueryResult?       NTPv5,
                                                  NTPv5NegotiatedVersion  NextVersion)
    {

        /// <summary>
        /// Whether the query, in whichever version, got a valid response.
        /// </summary>
        public Boolean Success
            => NTPv4?.Success ?? NTPv5?.Success ?? false;

    }

    #endregion


    public partial class NTSClient
    {

        #region Properties

        /// <summary>
        /// The NTPv5 interleaved association of this client with its server, where it is to
        /// use the interleaved mode of draft-ietf-ntp-ntpv5-10 § 8; null for the basic mode.
        /// </summary>
        public NTPv5InterleavedAssociation?  NTPv5Interleaved      { get; init; }

        /// <summary>
        /// The reference ID this client serves time under, where it does: then § 9 has every
        /// NTPv5 request ask for the server's reference IDs, and a server that lists this one
        /// is reported as a loop.
        /// </summary>
        public UInt64?                       NTPv5OwnReferenceId   { get; init; }

        #endregion


        #region QueryNTPv5(Timeout = null, NTSKEResponse = null, Timescale = UTC, ...)

        /// <summary>
        /// Sends a single NTPv5 request (draft-ietf-ntp-ntpv5-10 § 9) and returns what came of
        /// it: plain, or under NTS where a key exchange that negotiated NTPv5 is given.
        /// </summary>
        /// <param name="Timeout">How long to wait for a valid response.</param>
        /// <param name="NTSKEResponse">A key exchange that negotiated NTPv5 (0x8001), or null for a plain request.</param>
        /// <param name="Timescale">The timescale to operate in.</param>
        /// <param name="AcceptUnsynchronized">Ask for a response even from an unsynchronized server (flag 0x1).</param>
        /// <param name="RequestCorrection">Add a Correction field for the network to fill in (§ 7.7).</param>
        /// <param name="ExtensionFields">Further fields to send, such as a Server Information request.</param>
        /// <param name="AccessState">The access state of the server, which its poll field is applied to and which may forbid the query.</param>
        /// <param name="Limits">The maximums of § 9.5.</param>
        /// <param name="CorrectionParameters">What § 8 needs besides the corrections.</param>
        /// <param name="NTPServer">Which of the servers the key exchange named to send this request to.</param>
        /// <param name="SignedResponseMode">
        /// Whether to ask for a signed second response (white paper "Secure Time
        /// Synchronization" § 2.3, in NTPv5 as <see cref="NTPv5SignedResponse"/> has it), under
        /// NTS only. Its signature is checked against the public keys of the key exchange, as
        /// for NTPv4.
        /// </param>
        /// <param name="SignedResponseKeyId">The id of the key the response is to be signed with, or AnyKey.</param>
        /// <param name="CancellationToken">A cancellation token.</param>
        /// <remarks>
        /// <para>
        /// What § 9.4 calls invalid is passed over, and the client keeps waiting for the first
        /// valid response within the timeout, as RFC 8915 § 5.7 has an NTS client do: one
        /// forged datagram must not end the query. An Authentication NAK takes effect only
        /// when nothing valid followed it, and then retires the cookies.
        /// </para>
        /// <para>
        /// Where a signed second response was asked for and announced, the wait for it comes out
        /// of the same timeout, and a query whose second response does not come, or whose
        /// signature fails, fails as one of NTPv4 does.
        /// </para>
        /// <para>
        /// Unlike an NTPv4 client, an NTPv5 one does not put T1 in the request (§ 4.1), so it
        /// is read once the request is built and sealed: on UDP right before the send, plus the
        /// send up to the median of the recent sends; over SSH right before the write.
        /// Read after the send or the write, T1 is late by any stall once the request has left,
        /// the delay short and the offset off by the stall, in just the samples the clock filter
        /// keeps.
        /// </para>
        /// </remarks>
        public Task<NTPv5QueryResult> QueryNTPv5(TimeSpan?                         Timeout                = null,
                                                 NTSKE_Response?                   NTSKEResponse          = null,
                                                 NTPv5Timescale                    Timescale              = NTPv5Timescale.UTC,
                                                 Boolean                           AcceptUnsynchronized   = false,
                                                 Boolean                           RequestCorrection      = false,
                                                 IEnumerable<NTPv5ExtensionField>? ExtensionFields        = null,
                                                 NTPServerAccessState?             AccessState            = null,
                                                 NTPv5UsabilityLimits?             Limits                 = null,
                                                 NTPv5CorrectionParameters?        CorrectionParameters   = null,
                                                 String?                           NTPServer              = null,
                                                 SignedResponseMode                SignedResponseMode     = SignedResponseMode.None,
                                                 UInt16                            SignedResponseKeyId    = NTSRequestSignedResponseExtension.AnyKey,
                                                 CancellationToken                 CancellationToken      = default)

            => QueryNTPv5Core(Timeout,
                              NTSKEResponse,
                              Timescale,
                              AcceptUnsynchronized,
                              RequestCorrection,
                              ExtensionFields,
                              AccessState,
                              Limits,
                              CorrectionParameters,
                              NTPServer,
                              SignedResponseMode,
                              SignedResponseKeyId,
                              OverSSH: null,
                              CancellationToken);


        /// <summary>
        /// Sends a single NTPv5 request over SSH instead of UDP, on a channel of NTP over SSH
        /// (section 10 of the white paper "NTS Key Establishment over SSH"), and returns what
        /// came of it, exactly as <see cref="QueryNTPv5"/> does on UDP: without NTS, which the
        /// channel makes unnecessary, and matched by the client cookie (section 10.4).
        /// </summary>
        /// <param name="Channel">An open channel of NTP over SSH to the server.</param>
        /// <param name="Timeout">How long to wait for a valid response.</param>
        /// <param name="Timescale">The timescale to operate in.</param>
        /// <param name="AcceptUnsynchronized">Ask for a response even from an unsynchronized server (flag 0x1).</param>
        /// <param name="RequestCorrection">Add a Correction field for the network to fill in (§ 7.7).</param>
        /// <param name="ExtensionFields">Further fields to send, such as a Server Information request.</param>
        /// <param name="AccessState">The access state of the server, which its poll field is applied to and which may forbid the query.</param>
        /// <param name="Limits">The maximums of § 9.5.</param>
        /// <param name="CorrectionParameters">What § 8 needs besides the corrections.</param>
        /// <param name="CancellationToken">A cancellation token.</param>
        public Task<NTPv5QueryResult> QueryNTPv5OverSSH(NTPOverSSHChannel                 Channel,
                                                        TimeSpan?                         Timeout                = null,
                                                        NTPv5Timescale                    Timescale              = NTPv5Timescale.UTC,
                                                        Boolean                           AcceptUnsynchronized   = false,
                                                        Boolean                           RequestCorrection      = false,
                                                        IEnumerable<NTPv5ExtensionField>? ExtensionFields        = null,
                                                        NTPServerAccessState?             AccessState            = null,
                                                        NTPv5UsabilityLimits?             Limits                 = null,
                                                        NTPv5CorrectionParameters?        CorrectionParameters   = null,
                                                        CancellationToken                 CancellationToken      = default)

            => QueryNTPv5Core(Timeout,
                              NTSKEResponse:  null,
                              Timescale,
                              AcceptUnsynchronized,
                              RequestCorrection,
                              ExtensionFields,
                              AccessState,
                              Limits,
                              CorrectionParameters,
                              NTPServer:            null,
                              SignedResponseMode:   SignedResponseMode.None,
                              SignedResponseKeyId:  NTSRequestSignedResponseExtension.AnyKey,
                              OverSSH:              Channel,
                              CancellationToken);


        /// <summary>
        /// The query of <see cref="QueryNTPv5"/>, on UDP, or over SSH where a channel is given.
        /// </summary>
        private async Task<NTPv5QueryResult> QueryNTPv5Core(TimeSpan?                         Timeout,
                                                            NTSKE_Response?                   NTSKEResponse,
                                                            NTPv5Timescale                    Timescale,
                                                            Boolean                           AcceptUnsynchronized,
                                                            Boolean                           RequestCorrection,
                                                            IEnumerable<NTPv5ExtensionField>? ExtensionFields,
                                                            NTPServerAccessState?             AccessState,
                                                            NTPv5UsabilityLimits?             Limits,
                                                            NTPv5CorrectionParameters?        CorrectionParameters,
                                                            String?                           NTPServer,
                                                            SignedResponseMode                SignedResponseMode,
                                                            UInt16                            SignedResponseKeyId,
                                                            NTPOverSSHChannel?                OverSSH,
                                                            CancellationToken                 CancellationToken)
        {

            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);

            var timeout = Timeout ?? this.Timeout ?? DefaultTimeout;

            NTPv5QueryResult Fail(String                        Message,
                                  NTSQueryErrorCategory         Category,
                                  System.Net.IPEndPoint?        EndPoint     = null,
                                  String?                       Description  = null,
                                  NTPv5ClientRequest?           Request      = null,
                                  NTPv5ResponseValidation?      Validation   = null)

                => new (false, Message, Category, EndPoint, Description ?? EndPoint?.ToString() ?? HostText,
                        Request, Validation, RemainingCookies: AvailableCookieCount);

            if (NTSKEResponse?.ErrorMessage is not null)
                return Fail(NTSKEResponse.ErrorMessage, NTSQueryErrorCategory.NTSKE);

            if (NTSKEResponse is not null && NTSKEResponse.NextProtocol != NTPv5Draft.NTSNextProtocolId)
                return Fail($"The key exchange negotiated next protocol {NTSKEResponse.NextProtocol}, not NTPv5 ({NTPv5Draft.NTSNextProtocolId})!",
                            NTSQueryErrorCategory.NTSKE);

            if (AccessState is not null && !AccessState.MayQuery(TimeProvider.GetUtcNow()))
                return Fail(AccessState.Demobilized
                                ? "The server does not want to hear from this client again."
                                : $"The server allows no query before {AccessState.NextQueryNotBefore:o}.",
                            NTSQueryErrorCategory.KissOfDeath);

            #region Take a cookie

            var cookie              = default(Byte[]?);
            var activePoolResponse  = default(NTSKE_Response?);

            if (NTSKEResponse is not null)
            {

                if (TryTakeCookieWithGeneration(NTSKEResponse, out cookie, out activePoolResponse))
                {
                    if (activePoolResponse is not null)
                        NTSKEResponse = activePoolResponse;
                }
                else
                {

                    var renegotiated = await RenegotiateExhaustedPool(NTSKEResponse.PublicKeys.Any(), CancellationToken).ConfigureAwait(false);

                    if (renegotiated is null ||
                        !TryTakeCookieWithGeneration(renegotiated, out cookie, out activePoolResponse))
                        return Fail("No NTS cookie available!", NTSQueryErrorCategory.Cookie);

                    NTSKEResponse = activePoolResponse ?? renegotiated;

                    // A key exchange that fell back to NTPv4 left cookies and keys for NTPv4,
                    // which an NTPv5 request cannot use.
                    if (NTSKEResponse.NextProtocol != NTPv5Draft.NTSNextProtocolId)
                    {
                        ReturnUnusedCookie(activePoolResponse, cookie);
                        return Fail($"The renewed key exchange negotiated next protocol {NTSKEResponse.NextProtocol}, not NTPv5!",
                                    NTSQueryErrorCategory.NTSKE);
                    }

                }

            }

            #endregion

            #region Resolve the server

            // Over SSH the channel is the server: there is nothing to resolve.
            var remoteEndPoint     = OverSSH is not null ? OverSSH.RemoteEndPoint : await NTPRemoteEndPointResolver.ResolveAsync(NTSKEResponse,
                                                                                  HostText,
                                                                                  NTP_Port,
                                                                                  DNSClient,
                                                                                  IPVersionPreference,
                                                                                  timeout,
                                                                                  CancellationToken,
                                                                                  NTPServer).ConfigureAwait(false);

            var remoteDescription  = OverSSH?.Description
                                         ?? remoteEndPoint?.ToString()
                                         ?? NTPServer
                                         ?? NTPRemoteEndPointResolver.GetRemoteDescription(NTSKEResponse, HostText, NTP_Port);

            // As for NTPv4: a server the key exchange named is the one that accepts its
            // cookies, and no other is asked in its place.
            if (remoteEndPoint is null && NTSKEResponse?.NTPv4ServerNames.Any() == true)
            {
                ReturnUnusedCookie(activePoolResponse, cookie);
                return Fail($"The NTS-KE server directed this client to {remoteDescription}, which could not be resolved.",
                            NTSQueryErrorCategory.DNS, Description: remoteDescription);
            }

            System.Net.IPEndPoint destination;

            try
            {
                destination = remoteEndPoint ?? await ResolveBySystemAsync(HostText,
                                                                           NTP_Port,
                                                                           IPVersionPreference,
                                                                           CancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                ReturnUnusedCookie(activePoolResponse, cookie);
                return Fail("NTPv5 query operation canceled.", NTSQueryErrorCategory.Canceled, remoteEndPoint, remoteDescription);
            }
            catch (Exception e)
            {
                ReturnUnusedCookie(activePoolResponse, cookie);
                return Fail($"NTPv5 request to {remoteDescription} could not be sent: {e.Message}",
                            NTSQueryErrorCategory.Exception, remoteEndPoint, remoteDescription);
            }

            #endregion

            #region Build the request

            var interleaved  = NTPv5Interleaved;

            var flags        = (AcceptUnsynchronized ? NTPv5Flags.Unsynchronized  : NTPv5Flags.None) |
                               (interleaved is not null ? NTPv5Flags.InterleavedMode : NTPv5Flags.None);

            // White paper "Secure Time Synchronization" § 2.3, in NTPv5: the request under the
            // authenticator, and the room the signature takes in the second response, which is
            // as long as this request. For the key asked for, or the longest the key exchange
            // named where any of them will do.
            var signed       = SignedResponseMode != SignedResponseMode.None && NTSKEResponse is not null && cookie is not null;

            var fields       = new List<NTPv5ExtensionField>(ExtensionFields ?? []);

            if (signed)
            {

                var keys = NTSKEResponse!.PublicKeys.Where(key => SignedResponseKeyId == NTSRequestSignedResponseExtension.AnyKey ||
                                                                  key.Id               == SignedResponseKeyId);

                fields.Add(NTPv5SignedResponse.Request(SignedResponseKeyId));
                fields.Add(NTPv5ExtensionField.Padding(NTPv5SignedResponse.Room(keys)));

            }

            NTPv5ClientRequest request;

            try
            {
                request = NTPv5Client.BuildRequest(Timescale:            Timescale,
                                                   Flags:                flags,
                                                   ServerCookie:         interleaved?.NextServerCookie ?? 0,
                                                   RequestCorrection:    RequestCorrection,
                                                   RequestReferenceIds:  NTPv5OwnReferenceId is not null,
                                                   ExtensionFields:      fields,
                                                   NTS:                  NTSKEResponse is not null && cookie is not null
                                                                             ? new NTPv5ClientNTS(NTSKEResponse.C2SKey,
                                                                                                  NTSKEResponse.S2CKey,
                                                                                                  NTSKEResponse.AEADAlgorithm,
                                                                                                  cookie,
                                                                                                  CalculateCookiePlaceholderCount())
                                                                             : null);
            }
            catch (Exception e)
            {
                ReturnUnusedCookie(activePoolResponse, cookie);
                return Fail($"The NTPv5 request could not be built: {e.Message}", NTSQueryErrorCategory.Exception, remoteEndPoint, remoteDescription);
            }

            #endregion

            var requestSent = false;

            using var receiveBuffer = new ReceiveBuffer();
            using var udpSocket     = OverSSH is not null ? null : new Socket(destination.AddressFamily, SocketType.Dgram, ProtocolType.Udp);

            try
            {

                udpSocket?.Bind(udpSocket.AddressFamily == AddressFamily.InterNetworkV6
                                   ? anyIPv6EndPoint
                                   : anyIPv4EndPoint);

                AccessState?.RecordQuery(TimeProvider.GetUtcNow());

                var beforeSend             = TimeProvider.GetUtcNow().UtcDateTime;
                var sendStopwatchTimestamp = Stopwatch.GetTimestamp();

                if (OverSSH is not null)
                {
                    // Section 10.4: what came too late for an earlier request is no answer to this one.
                    OverSSH.DiscardPending();
                    await OverSSH.SendAsync(request.Datagram, CancellationToken).ConfigureAwait(false);
                }
                else
                    await udpSocket!.SendToAsync(request.Datagram, SocketFlags.None, destination, CancellationToken).ConfigureAwait(false);

                requestSent = true;

                // T1, which NTPv5 does not carry in the request: on UDP the reading right
                // before the send plus the send, up to the median of the recent sends, so
                // neither the first datagram of a fresh socket nor a stall once it has left
                // goes into the offset (UDPSendTime); over SSH the reading right before the
                // write (section 10.6 of the white paper "NTS Key Establishment over SSH"),
                // as a write returns when SSH and the other channels let it, which can be
                // long after the request has left.
                var t1 = OverSSH is null
                             ? UDPSendTime.Shared.T1(beforeSend, TimeProvider.GetUtcNow().UtcDateTime)
                             : beforeSend;

                NTPv5ResponseValidation? rejected = null;

                while (true)
                {

                    var remaining = timeout - Stopwatch.GetElapsedTime(sendStopwatchTimestamp);

                    var received  = remaining > TimeSpan.Zero
                                        ? await ReceiveResponseAsync(udpSocket, receiveBuffer.Bytes, remaining, OverSSH, CancellationToken).ConfigureAwait(false)
                                        : (Result: (UdpReceiveResult?) null, TimedOut: true);

                    if (received.TimedOut || received.Result is not UdpReceiveResult datagram)
                    {

                        interleaved?.RecordUnansweredRequest();

                        if (rejected is not null)
                        {

                            // RFC 8915 § 5.7, as for NTPv4: a NAK takes effect when nothing
                            // valid followed it - and a NAK is what retires the cookies.
                            if (rejected.Status == NTPv5ResponseStatus.AuthenticationNAK)
                                lock (cookieLock)
                                    RetirePoolLocked();

                            return Fail(rejected.ErrorMessage ?? rejected.Status.ToString(),
                                        rejected.Status is NTPv5ResponseStatus.NotAuthenticated or NTPv5ResponseStatus.AuthenticationNAK
                                            ? NTSQueryErrorCategory.NTSAuthentication
                                            : NTSQueryErrorCategory.Protocol,
                                        remoteEndPoint, remoteDescription, request, rejected);

                        }

                        return Fail($"No NTPv5 response from {remoteDescription} within {Math.Round(timeout.TotalSeconds, 2)} seconds timeout!",
                                    NTSQueryErrorCategory.NTPTimeout, remoteEndPoint, remoteDescription, request);

                    }

                    if (!EndpointsMatch(datagram.RemoteEndPoint, destination))
                        continue;

                    var t4                       = TimeProvider.GetUtcNow().UtcDateTime;
                    var receiveStopwatchTimestamp = Stopwatch.GetTimestamp();

                    var validation               = NTPv5Client.Validate(datagram.Buffer, request);

                    if (!validation.IsValid)
                    {

                        // § 9.4: "The client MUST ignore all invalid responses". The first is
                        // kept to report, unless a NAK comes later, which says more.
                        if (rejected is null ||
                            (validation.Status == NTPv5ResponseStatus.AuthenticationNAK &&
                             rejected.Status   != NTPv5ResponseStatus.AuthenticationNAK))
                            rejected = validation;

                        continue;

                    }

                    // § 9.4: "accept only the first valid response" - which this is.
                    var response     = validation.Packet;

                    if (validation.Cookies.Count > 0)
                        AddReceivedCookies(validation.Cookies);

                    var elapsed      = Stopwatch.GetElapsedTime(sendStopwatchTimestamp, receiveStopwatchTimestamp);

                    var measurement  = interleaved is not null
                                           ? interleaved.RecordValidResponse(request, response, t1, t4, CorrectionParameters, elapsed)
                                           : NTPv5Client.Measure(t1, response, t4, request, CorrectionParameters) is NTPv5Measurement measured
                                                 ? measured with { Elapsed = elapsed }
                                                 : null;

                    var unusable     = NTPv5Client.CheckUsable(response, request, Limits);

                    // What § 9.5 leaves out, as it takes more than the response to see it.
                    if (unusable == NTPv5Unusable.None && measurement?.IsImpossible == true)
                        unusable = NTPv5Unusable.HoldTime;

                    if (unusable == NTPv5Unusable.None &&
                        NTPv5Client.ReceiveTime(response) is DateTime serverTime &&
                        NTSKEResponse?.ContradictsCertificate(serverTime, beforeSend, sendStopwatchTimestamp) == true)
                        unusable = NTPv5Unusable.Certificate;

                    var referenceIds = request.ReferenceIdsRequested
                                           ? NTPv5Client.ReferenceIdsOf(response)
                                           : null;

                    var isLoop       = referenceIds is not null &&
                                       NTPv5OwnReferenceId is UInt64 own &&
                                       NTPv5Client.IsLoop(referenceIds, own);

                    var mayQuery     = true;

                    if (AccessState is not null)
                    {
                        AccessState.RecordAnswer();
                        mayQuery = AccessState.ApplyNTPv5Poll(response.Poll,
                                                              TimeProvider.GetUtcNow(),
                                                              request.IsNTS ? NTPKissTrust.Authenticated : NTPKissTrust.Unprotected);
                    }

                    var result       = new NTPv5QueryResult(true,
                                                            null,
                                                            NTSQueryErrorCategory.None,
                                                            remoteEndPoint,
                                                            remoteDescription,
                                                            request,
                                                            validation,
                                                            unusable,
                                                            measurement,
                                                            referenceIds,
                                                            isLoop,
                                                            mayQuery,
                                                            validation.Cookies.Count,
                                                            AvailableCookieCount,
                                                            elapsed);

                    if (!signed)
                        return result;

                    #region A signed second response, where one was announced

                    // Only an announcement the authenticator covers; without one the response
                    // is not signed, which fails the query no more than in NTPv4.
                    if (!NTPv5SignedResponse.IsAnnounced(response) ||
                        NTPv5SignedResponse.PrefixLength(response) is not Int32 prefixLength)
                        return result with { SignatureVerification = NTSSignatureVerification.NotSigned };

                    var first             = datagram.Buffer;
                    var passedOver        = (String?) null;

                    while (true)
                    {

                        var remaining2 = timeout - Stopwatch.GetElapsedTime(sendStopwatchTimestamp);

                        var received2  = remaining2 > TimeSpan.Zero
                                             ? await ReceiveResponseAsync(udpSocket, receiveBuffer.Bytes, remaining2, OverSSH, CancellationToken).ConfigureAwait(false)
                                             : (Result: (UdpReceiveResult?) null, TimedOut: true);

                        if (received2.TimedOut || received2.Result is not UdpReceiveResult candidate)
                            return Fail(passedOver is not null
                                            ? $"The 2nd NTPv5 response of {remoteDescription} is none: {passedOver}"
                                            : $"No 2nd NTPv5 response from {remoteDescription} within {Math.Round(timeout.TotalSeconds, 2)} seconds timeout!",
                                        passedOver is not null ? NTSQueryErrorCategory.Protocol : NTSQueryErrorCategory.NTPTimeout,
                                        remoteEndPoint, remoteDescription, request, validation);

                        if (!EndpointsMatch(candidate.RemoteEndPoint, destination))
                            continue;

                        // It begins with the first response up to the end of its authenticator,
                        // or it is passed over: whatever else it is, it is not this one.
                        if (!NTPv5SignedResponse.TryReadSecondResponse(candidate.Buffer,
                                                                       first,
                                                                       prefixLength,
                                                                       out var keyId,
                                                                       out var signature,
                                                                       out var notSecond))
                        {
                            passedOver = notSecond;
                            continue;
                        }

                        var verification = VerifyNTPv5Signature(candidate.Buffer.AsSpan(0, prefixLength),
                                                                keyId,
                                                                signature,
                                                                response,
                                                                NTSKEResponse,
                                                                SignedResponseKeyId);

                        var signedResult = result with {
                                               SignatureVerification  = verification,
                                               SignatureKeyId         = keyId,
                                               SignedResponse         = candidate.Buffer.ToArray()
                                           };

                        return SignatureFailure(verification, keyId, SignedResponseKeyId, "2nd NTPv5 response") is String failure
                                   ? signedResult with {
                                         Success        = false,
                                         ErrorMessage   = failure,
                                         ErrorCategory  = NTSQueryErrorCategory.NTSAuthentication
                                     }
                                   : signedResult;

                    }

                    #endregion

                }

            }
            catch (OperationCanceledException)
            {
                if (!requestSent)
                    ReturnUnusedCookie(activePoolResponse, cookie);

                return Fail("NTPv5 query operation canceled.", NTSQueryErrorCategory.Canceled, remoteEndPoint, remoteDescription, request);
            }
            catch (Exception e)
            {
                if (!requestSent)
                    ReturnUnusedCookie(activePoolResponse, cookie);

                return Fail(requestSent
                                ? $"NTPv5 receive exception from {remoteDescription}: {e.Message}"
                                : $"NTPv5 request to {remoteDescription} could not be sent: {e.Message}",
                            NTSQueryErrorCategory.Exception, remoteEndPoint, remoteDescription, request);
            }

        }

        #endregion

        #region (private static) VerifyNTPv5Signature(SignedData, KeyId, Signature, Response, NTSKEResponse, RequestedKeyId)

        /// <summary>
        /// What becomes of the signature of a second NTPv5 response, as of one of NTPv4: checked
        /// against the public keys of the key exchange and no others, and against a key that was
        /// valid at the transmit time of the response, which the authenticator vouches for.
        /// </summary>
        private static NTSSignatureVerification VerifyNTPv5Signature(ReadOnlySpan<Byte>  SignedData,
                                                                     UInt16              KeyId,
                                                                     Byte[]              Signature,
                                                                     NTPv5Packet         Response,
                                                                     NTSKE_Response?     NTSKEResponse,
                                                                     UInt16              RequestedKeyId)
        {

            if (RequestedKeyId != NTSRequestSignedResponseExtension.AnyKey &&
                RequestedKeyId != KeyId)
                return NTSSignatureVerification.WrongKey;

            PublicKey? publicKey = null;

            try
            {
                publicKey = NTSKEResponse?.PublicKeys.FirstOrDefault(key => key.Id == KeyId);
            }
            catch
            {
                // A public key record that cannot be read names no key.
            }

            if (publicKey is null)
                return NTSSignatureVerification.UnknownKey;

            if (!NTSSignedResponseExtension.VerifySignature(SignedData, Signature, publicKey))
                return NTSSignatureVerification.Invalid;

            return NTPv5Client.TransmitTime(Response) is DateTime signedAt &&
                   publicKey.IsValidAt(new DateTimeOffset(signedAt, TimeSpan.Zero))
                       ? NTSSignatureVerification.Verified
                       : NTSSignatureVerification.KeyNotValid;

        }

        #endregion

        #region QueryNegotiated(Negotiation, Timeout = null, ...)

        /// <summary>
        /// One unauthenticated query in whichever version the § 12 negotiation chose: NTPv4
        /// advertising NTPv5 in the reference timestamp, NTPv4 alone for a while after NTPv5
        /// failed, or NTPv5 once the server echoed the magic.
        /// </summary>
        /// <param name="Negotiation">The negotiation with this client's server, which this query advances.</param>
        /// <param name="Timeout">How long to wait for a valid response.</param>
        /// <param name="AccessState">The access state of the server.</param>
        /// <param name="CancellationToken">A cancellation token.</param>
        public Task<NTPNegotiatedQueryResult> QueryNegotiated(NTPv5VersionNegotiation  Negotiation,
                                                              TimeSpan?                Timeout             = null,
                                                              NTPServerAccessState?    AccessState         = null,
                                                              CancellationToken        CancellationToken   = default)

            => QueryNegotiatedCore(Negotiation, Timeout, AccessState, OverSSH: null, CancellationToken);


        /// <summary>
        /// One query over SSH in whichever version the § 12 negotiation chose, on a channel of NTP
        /// over SSH (section 10 of the white paper "NTS Key Establishment over SSH"). Inside the
        /// channel the offer and the echo are as well protected as the time: nobody on the way
        /// can remove the offer and keep this client on NTPv4 (section 10.4).
        /// </summary>
        /// <param name="Channel">An open channel of NTP over SSH to the server.</param>
        /// <param name="Negotiation">The negotiation with this client's server, which this query advances.</param>
        /// <param name="Timeout">How long to wait for a valid response.</param>
        /// <param name="AccessState">The access state of the server.</param>
        /// <param name="CancellationToken">A cancellation token.</param>
        public Task<NTPNegotiatedQueryResult> QueryNegotiatedOverSSH(NTPOverSSHChannel        Channel,
                                                                     NTPv5VersionNegotiation  Negotiation,
                                                                     TimeSpan?                Timeout             = null,
                                                                     NTPServerAccessState?    AccessState         = null,
                                                                     CancellationToken        CancellationToken   = default)

            => QueryNegotiatedCore(Negotiation, Timeout, AccessState, Channel, CancellationToken);


        private async Task<NTPNegotiatedQueryResult> QueryNegotiatedCore(NTPv5VersionNegotiation  Negotiation,
                                                                         TimeSpan?                Timeout,
                                                                         NTPServerAccessState?    AccessState,
                                                                         NTPOverSSHChannel?       OverSSH,
                                                                         CancellationToken        CancellationToken)
        {

            if (Negotiation.Version == NTPv5NegotiatedVersion.NTPv5)
            {

                var v5 = await QueryNTPv5Core(Timeout:               Timeout,
                                              NTSKEResponse:         null,
                                              Timescale:             NTPv5Timescale.UTC,
                                              AcceptUnsynchronized:  false,
                                              RequestCorrection:     false,
                                              ExtensionFields:       null,
                                              AccessState:           AccessState,
                                              Limits:                null,
                                              CorrectionParameters:  null,
                                              NTPServer:             null,
                                              SignedResponseMode:    SignedResponseMode.None,
                                              SignedResponseKeyId:   NTSRequestSignedResponseExtension.AnyKey,
                                              OverSSH:               OverSSH,
                                              CancellationToken:     CancellationToken).ConfigureAwait(false);

                // § 12: what counts is whether a valid response came. A canceled query says
                // nothing about the server either way.
                var next = v5.ErrorCategory == NTSQueryErrorCategory.Canceled
                               ? Negotiation.Version
                               : Negotiation.RecordNTPv5Result(v5.Success);

                return new (null, v5, next);

            }

            var advertise = Negotiation.Version == NTPv5NegotiatedVersion.NTPv4Advertising;

            var v4 = await QueryTimeCore(Timeout:              Timeout,
                                         NTSKEResponse:        null,
                                         SignedResponseMode:   SignedResponseMode.None,
                                         SignedResponseKeyId:  NTSRequestSignedResponseExtension.AnyKey,
                                         NTPServer:            null,
                                         AdvertiseNTPv5:       advertise,
                                         OverSSH:              OverSSH,
                                         CancellationToken:    CancellationToken).ConfigureAwait(false);

            // The echo first, while the version is still the one the request went out in.
            if (advertise && v4.Success && v4.Response is not null)
                Negotiation.RecordNTPv4Response(v4.Response.ReferenceTimestamp);

            Negotiation.RecordNTPv4Request();

            return new (v4, null, Negotiation.Version);

        }

        #endregion

    }

}
