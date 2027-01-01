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

using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Roughtime
{

    /// <summary>
    /// RFC 10049 Roughtime client with UDP and TCP transport, crypto-agile suite negotiation
    /// (Ed25519, Ed448, ML-DSA-44/65/87, hybrid and SLH-DSA), multi-server chaining (§ 8.2)
    /// and automatic <c>application/roughtime-malfeasance+json</c> proof generation (§ 8.4).
    /// </summary>
    public sealed class RoughtimeClient
    {

        #region Data

        private readonly ConcurrentDictionary<String, RoughtimeServerBackoffState>  backoffByServer = new (StringComparer.Ordinal);

        #endregion

        #region Properties

        /// <summary>
        /// Timeout for each individual server exchange (default: 5 seconds).
        /// </summary>
        public TimeSpan                Timeout         { get; }

        /// <summary>
        /// RFC 10049 § 5 exponential backoff parameters (default: 1 s initial, base 1.5, 24 h max).
        /// </summary>
        public RoughtimeBackoffPolicy  BackoffPolicy   { get; }

        /// <summary>
        /// Clock source used to evaluate per-server backoff windows (injectable for deterministic tests).
        /// </summary>
        public TimeProvider            TimeProvider    { get; }

        /// <summary>
        /// When <c>true</c>, <see cref="QuerySingleAsync"/> waits out an active per-server backoff
        /// window before transmitting instead of failing immediately with <c>BackoffRemaining</c>.
        /// Default is <c>false</c> (non-blocking, matching <c>NTSClient</c>).
        /// </summary>
        public Boolean                 WaitForBackoff  { get; }

        /// <summary>
        /// Additional retry attempts performed inside a single <see cref="QuerySingleAsync"/> call
        /// when <see cref="WaitForBackoff"/> is <c>true</c> (default: 0). Each failed attempt
        /// advances the server's RFC 10049 § 5 exponential backoff before the next retry.
        /// </summary>
        public Int32                   MaxRetries      { get; }

        #endregion

        #region Constructor(s)

        public RoughtimeClient(TimeSpan?                Timeout         = null,
                               RoughtimeBackoffPolicy?  BackoffPolicy   = null,
                               TimeProvider?            TimeProvider    = null,
                               Boolean                  WaitForBackoff  = false,
                               Int32                    MaxRetries      = 0)
        {

            if (MaxRetries < 0)
                throw new ArgumentOutOfRangeException(nameof(MaxRetries), "MaxRetries must be non-negative.");

            this.Timeout         = Timeout       ?? TimeSpan.FromSeconds(5);
            this.BackoffPolicy   = BackoffPolicy ?? RoughtimeBackoffPolicy.Default;
            this.TimeProvider    = TimeProvider  ?? System.TimeProvider.System;
            this.WaitForBackoff  = WaitForBackoff;
            this.MaxRetries      = MaxRetries;

        }

        #endregion

        #region Backoff state inspection

        /// <summary>
        /// Inspect the current RFC 10049 § 5 exponential backoff state for <paramref name="Endpoint"/>.
        /// </summary>
        public RoughtimeBackoffSnapshot GetBackoffState(RoughtimeServerEndpoint Endpoint)
        {
            ArgumentNullException.ThrowIfNull(Endpoint);
            return GetBackoffState(Endpoint.ServerId);
        }

        /// <summary>
        /// Inspect the current RFC 10049 § 5 exponential backoff state for a server identified by its
        /// 32-octet <c>SRV</c> hash.
        /// </summary>
        public RoughtimeBackoffSnapshot GetBackoffState(ReadOnlySpan<Byte> ServerId)
        {
            var key = Convert.ToHexString(ServerId);
            return backoffByServer.TryGetValue(key, out var state)
                       ? state.Snapshot()
                       : new RoughtimeBackoffSnapshot(0, TimeSpan.Zero, null);
        }

        private RoughtimeServerBackoffState StateFor(RoughtimeServerEndpoint Endpoint)
            => backoffByServer.GetOrAdd(Convert.ToHexString(Endpoint.ServerId), _ => new RoughtimeServerBackoffState(BackoffPolicy));

        #endregion


        #region BuildRequestPacket(Suite, ServerPublicKey, Nonce, Transport, OfferedVersions = null)

        /// <summary>
        /// Build a strict RFC 10049 § 5.1 request packet.
        /// Over UDP, <c>ZZZZ</c> padding expands the message to at least 1024 octets (or enough to
        /// exceed the expected response size for larger suites, § 9.7).
        /// </summary>
        public static Byte[] BuildRequestPacket(IRoughtimeSignatureSuite  Suite,
                                                ReadOnlySpan<Byte>        ServerPublicKey,
                                                ReadOnlySpan<Byte>        Nonce,
                                                RoughtimeTransport        Transport,
                                                IEnumerable<UInt32>?      OfferedVersions   = null,
                                                Boolean                   IncludeSrv        = true)
        {

            ArgumentNullException.ThrowIfNull(Suite);

            if (Nonce.Length != RoughtimeProtocol.NonceLength)
                throw new ArgumentException($"Roughtime nonce must be {RoughtimeProtocol.NonceLength} octets (RFC 10049 § 5.1.2).", nameof(Nonce));

            var versions = (OfferedVersions ?? [ Suite.VersionId ]).Distinct().Order().ToArray();

            if (versions.Length is 0 or > RoughtimeProtocol.MaxVersions)
                throw new ArgumentException($"VER must list 1..{RoughtimeProtocol.MaxVersions} unique versions.", nameof(OfferedVersions));

            var entries = new List<KeyValuePair<UInt32, Byte[]>> {
                new (RoughtimeTags.VER,  RoughtimeMessage.UInt32ListBytes(versions)),
                new (RoughtimeTags.NONC, Nonce.ToArray()),
                new (RoughtimeTags.TYPE, RoughtimeMessage.UInt32Bytes(RoughtimeProtocol.RequestType))
            };

            if (IncludeSrv)
                entries.Add(new (RoughtimeTags.SRV, RoughtimeMerkleTree.ComputeServerId(ServerPublicKey)));

            if (Transport == RoughtimeTransport.Udp)
            {

                // Compute minimum message size so the response is never larger than the request (§ 9.7).
                var expectedResponse = 512 + Suite.WirePublicKeySize + 2 * Suite.WireSignatureSize;
                var targetMsgBytes   = Math.Max(RoughtimeProtocol.MinUdpRequestMessageBytes, (expectedResponse + 3) & ~3);

                // Adding ZZZZ adds 8 header octets (1 offset + 1 tag) plus its value bytes.
                var baseMessageLen   = new RoughtimeMessage(entries).Encode().Length;
                var withZzzzHeader   = baseMessageLen + 8;
                var padBytes         = targetMsgBytes > withZzzzHeader
                                           ? ((targetMsgBytes - withZzzzHeader + 3) & ~3)
                                           : 0;

                entries.Add(new (RoughtimeTags.ZZZZ, new Byte[padBytes]));

            }

            return RoughtimePacket.Encode(new RoughtimeMessage(entries));

        }

        #endregion

        #region ValidateResponsePacket(...)

        /// <summary>
        /// Strictly validate an RFC 10049 § 5.2 / § 5.4 response packet against the sent request,
        /// expected nonce, offered versions and pinned server long-term public key.
        /// </summary>
        public static RoughtimeQueryResult ValidateResponsePacket(Byte[]              ResponsePacket,
                                                                  Byte[]              RequestPacket,
                                                                  ReadOnlySpan<Byte>  ExpectedNonce,
                                                                  UInt32[]            OfferedVersions,
                                                                  Byte[]              ServerPublicKey,
                                                                  String              ServerName,
                                                                  RoughtimeTransport  Transport,
                                                                  Byte[]?             ChainingRand,
                                                                  TimeSpan?           RoundTripTime)
        {

            RoughtimeQueryResult Fail(String Reason)
                => new (false, ServerName, Transport,
                        RoundTripTime:   RoundTripTime,
                        ServerPublicKey: ServerPublicKey,
                        ChainingRand:    ChainingRand,
                        RequestPacket:   RequestPacket,
                        ResponsePacket:  ResponsePacket,
                        ErrorMessage:    Reason);

            if (!RoughtimePacket.TryParse(ResponsePacket, out var msg, out var parseErr))
                return Fail($"Invalid response packet: {parseErr}");

            // § 5.2.3: TYPE must be 1.
            if (!msg.TryGetUInt32(RoughtimeTags.TYPE, out var type) || type != RoughtimeProtocol.ResponseType)
                return Fail($"Expected response TYPE=1, got {type}.");

            // § 5.2.2: NONC must match request nonce.
            if (!msg.TryGetBytes(RoughtimeTags.NONC, out var echoedNonce) ||
                !echoedNonce.AsSpan().SequenceEqual(ExpectedNonce))
                return Fail("Response NONC does not match request nonce.");

            // § 5.2.5: SREP nested message.
            if (!msg.TryGetNestedMessage(RoughtimeTags.SREP, out var srep, out var srepRaw, out var srepErr))
                return Fail($"Invalid SREP: {srepErr}");

            if (!srep.TryGetUInt32(RoughtimeTags.VER, out var negotiatedVersion))
                return Fail("SREP is missing uint32 VER.");

            if (!OfferedVersions.Contains(negotiatedVersion))
                return Fail($"Server selected version 0x{negotiatedVersion:X8}, which was not offered.");

            if (!RoughtimeSuites.TryGetByVersion(negotiatedVersion, out var suite))
                return Fail($"Negotiated Roughtime version 0x{negotiatedVersion:X8} has no registered signature suite.");

            if (ServerPublicKey.Length != suite.PublicKeySize)
                return Fail($"Pinned server key length ({ServerPublicKey.Length}) does not match suite {suite.PublicKeyType} ({suite.PublicKeySize}).");

            if (!srep.TryGetVersionList(RoughtimeTags.VERS, out var supportedVersions))
                return Fail("SREP is missing valid ascending VERS list.");

            if (!supportedVersions.Contains(negotiatedVersion))
                return Fail($"SREP VERS does not include negotiated VER 0x{negotiatedVersion:X8} (RFC 10049 § 5.2.5).");

            if (!srep.TryGetUInt32(RoughtimeTags.RADI, out var radius) || radius == 0)
                return Fail("SREP RADI must be non-zero (RFC 10049 § 5.2.5).");

            if (!srep.TryGetUInt64(RoughtimeTags.MIDP, out var midpoint))
                return Fail("SREP is missing uint64 MIDP.");

            if (!srep.TryGetBytes(RoughtimeTags.ROOT, out var root) || root.Length != RoughtimeProtocol.HashLength)
                return Fail("SREP ROOT must be 32 octets.");

            // § 5.2.6: CERT nested message (SIG + DELE).
            if (!msg.TryGetNestedMessage(RoughtimeTags.CERT, out var cert, out _, out var certErr))
                return Fail($"Invalid CERT: {certErr}");

            if (!cert.TryGetBytes(RoughtimeTags.SIG, out var certSigWire))
                return Fail("CERT is missing SIG.");

            if (!RoughtimeSuites.TryUnpadFrom4(certSigWire, suite.SignatureSize, out var certSig))
                return Fail($"CERT SIG has invalid length or non-zero alignment padding for {suite.PublicKeyType}.");

            if (!cert.TryGetNestedMessage(RoughtimeTags.DELE, out var dele, out var deleRaw, out var deleErr))
                return Fail($"Invalid DELE: {deleErr}");

            // § 5.4 check 1: CERT.SIG over DELE under server's long-term public key.
            var certSigValid = suite.Verify(ServerPublicKey, suite.DelegationContext, deleRaw, certSig) ||
                               (suite.AlternateDelegationContext is { } altDeleCtx &&
                                suite.Verify(ServerPublicKey, altDeleCtx, deleRaw, certSig));
            if (!certSigValid)
                return Fail($"CERT delegation signature failed verification under {suite.PublicKeyType}.");

            if (!dele.TryGetBytes(RoughtimeTags.PUBK, out var onlineKeyWire))
                return Fail("DELE is missing PUBK.");

            if (!RoughtimeSuites.TryUnpadFrom4(onlineKeyWire, suite.PublicKeySize, out var onlineKey))
                return Fail($"DELE PUBK has invalid length or non-zero alignment padding for {suite.PublicKeyType}.");

            if (!dele.TryGetUInt64(RoughtimeTags.MINT, out var mint) ||
                !dele.TryGetUInt64(RoughtimeTags.MAXT, out var maxt))
                return Fail("DELE is missing MINT or MAXT.");

            // § 5.4 check 2: MINT <= MIDP <= MAXT.
            if (midpoint < mint || midpoint > maxt)
                return Fail($"MIDP ({midpoint}) is outside delegation window [{mint}, {maxt}] (RFC 10049 § 5.2.6).");

            // § 5.4 check 3: Merkle tree inclusion proof (INDX + PATH -> ROOT).
            if (!msg.TryGetUInt32(RoughtimeTags.INDX, out var indx))
                return Fail("Response is missing uint32 INDX.");

            if (!msg.TryGetBytes(RoughtimeTags.PATH, out var path))
                return Fail("Response is missing PATH.");

            if (!RoughtimeMerkleTree.VerifyPath(RequestPacket, indx, path, root))
                return Fail("Merkle tree inclusion proof (INDX/PATH/ROOT) failed verification (RFC 10049 § 5.3.1).");

            // § 5.4 check 4: Root SIG over SREP under DELE.PUBK.
            if (!msg.TryGetBytes(RoughtimeTags.SIG, out var respSigWire))
                return Fail("Response is missing SIG.");

            if (!RoughtimeSuites.TryUnpadFrom4(respSigWire, suite.SignatureSize, out var respSig))
                return Fail($"Response SIG has invalid length or non-zero alignment padding for {suite.PublicKeyType}.");

            var respSigValid = suite.Verify(onlineKey, suite.ResponseContext, srepRaw, respSig) ||
                               (suite.AlternateResponseContext is { } altRespCtx &&
                                suite.Verify(onlineKey, altRespCtx, srepRaw, respSig));
            if (!respSigValid)
                return Fail($"SREP response signature failed verification under {suite.PublicKeyType}.");

            return new RoughtimeQueryResult(
                       Success:            true,
                       ServerName:         ServerName,
                       Transport:          Transport,
                       NegotiatedVersion:  negotiatedVersion,
                       SupportedVersions:  supportedVersions,
                       MidpointSeconds:    midpoint,
                       RadiusSeconds:      radius,
                       RoundTripTime:      RoundTripTime,
                       ServerPublicKey:    ServerPublicKey,
                       ChainingRand:       ChainingRand,
                       RequestPacket:      RequestPacket,
                       ResponsePacket:     ResponsePacket
                   );

        }

        #endregion

        #region QuerySingleAsync(Endpoint, Nonce = null, ChainingRand = null, PreferredTransport = null, CancellationToken = default)

        /// <summary>
        /// Query one Roughtime server, enforcing per-server RFC 10049 § 5 exponential backoff
        /// across UDP and TCP attempts. The retry interval is reset ONLY after a properly signed
        /// response is cryptographically verified.
        /// </summary>
        public async Task<RoughtimeQueryResult> QuerySingleAsync(RoughtimeServerEndpoint  Endpoint,
                                                                 Byte[]?                  Nonce               = null,
                                                                 Byte[]?                  ChainingRand        = null,
                                                                 RoughtimeTransport?      PreferredTransport  = null,
                                                                 CancellationToken        CancellationToken   = default)
        {

            ArgumentNullException.ThrowIfNull(Endpoint);

            var state   = StateFor(Endpoint);
            var nonce   = Nonce ?? RandomNumberGenerator.GetBytes(RoughtimeProtocol.NonceLength);
            var ordered = PreferredTransport is RoughtimeTransport pref
                              ? Endpoint.Addresses.OrderBy(a => a.Protocol == pref ? 0 : 1).ToArray()
                              : Endpoint.Suite.IsPostQuantum
                                    // Large PQC responses avoid UDP fragmentation by preferring TCP when available.
                                    ? Endpoint.Addresses.OrderBy(a => a.Protocol == RoughtimeTransport.Tcp ? 0 : 1).ToArray()
                                    : Endpoint.Addresses.ToArray();

            var maxAttempts = WaitForBackoff ? 1 + MaxRetries : 1;
            RoughtimeQueryResult? lastFailure = null;

            for (var attempt = 0; attempt < maxAttempts; attempt++)
            {

                var now       = TimeProvider.GetUtcNow();
                var remaining = state.RemainingDelay(now);

                if (remaining > TimeSpan.Zero)
                {
                    if (!WaitForBackoff)
                    {
                        var snap = state.Snapshot();
                        return new RoughtimeQueryResult(
                                   false,
                                   Endpoint.Name,
                                   ordered[0].Protocol,
                                   ServerPublicKey:   Endpoint.PublicKey,
                                   ChainingRand:      ChainingRand,
                                   ErrorMessage:      $"RFC 10049 § 5 backoff active for {Endpoint.Name}: retry allowed after {remaining.TotalSeconds:0.###} s (consecutive failures: {snap.ConsecutiveFailures}).",
                                   BackoffRemaining:  remaining
                               );
                    }

                    await Task.Delay(remaining, TimeProvider, CancellationToken).ConfigureAwait(false);
                }

                foreach (var address in ordered)
                {

                    var requestPacket = BuildRequestPacket(Endpoint.Suite, Endpoint.PublicKey, nonce, address.Protocol);
                    var started       = Stopwatch.GetTimestamp();

                    try
                    {

                        var responsePacket = address.Protocol == RoughtimeTransport.Tcp
                                                 ? await ExchangeTcpAsync(address.Host, address.Port.ToUInt16(), requestPacket, CancellationToken).ConfigureAwait(false)
                                                 : await ExchangeUdpAsync(address.Host, address.Port.ToUInt16(), requestPacket, CancellationToken).ConfigureAwait(false);

                        var rtt = Stopwatch.GetElapsedTime(started);

                        var validated = ValidateResponsePacket(
                                            responsePacket,
                                            requestPacket,
                                            nonce,
                                            [ Endpoint.Suite.VersionId ],
                                            Endpoint.PublicKey,
                                            Endpoint.Name,
                                            address.Protocol,
                                            ChainingRand,
                                            rtt
                                        );

                        if (validated.Success)
                        {
                            // RFC 10049 § 5: reset backoff ONLY after receiving a properly signed response.
                            state.RecordValidSignedResponse();
                            return validated;
                        }

                        lastFailure = validated;

                    }
                    catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception e)
                    {
                        lastFailure = new RoughtimeQueryResult(
                                          false,
                                          Endpoint.Name,
                                          address.Protocol,
                                          RoundTripTime:    Stopwatch.GetElapsedTime(started),
                                          ServerPublicKey:  Endpoint.PublicKey,
                                          ChainingRand:     ChainingRand,
                                          RequestPacket:    requestPacket,
                                          ErrorMessage:     e.Message
                                      );
                    }

                }

                // Every failed attempt (unreachable, timeout, malformed, OR invalid signature)
                // advances this server's exponential backoff without resetting it.
                var afterFailure = state.RecordFailure(TimeProvider.GetUtcNow());
                if (lastFailure is not null)
                    lastFailure = lastFailure with { BackoffRemaining = afterFailure.LastBackoffInterval };

            }

            return lastFailure ?? new RoughtimeQueryResult(false, Endpoint.Name, RoughtimeTransport.Udp, ErrorMessage: "No addresses configured.");

        }

        #endregion

        #region QueryChainAsync(Servers, RepeatTwice = true, CancellationToken = default)

        /// <summary>
        /// Execute the RFC 10049 § 8.2 chained multi-server measurement sequence:
        /// queries servers in order (twice by default per § 8.2), chains each request's nonce via
        /// <c>H(previous_response || rand)</c>, checks causal ordering across every pair
        /// <c>(i, j)</c> (<c>MIDP_i - RADI_i &lt;= MIDP_j + RADI_j</c>), and produces an
        /// <c>application/roughtime-malfeasance+json</c> proof whenever causal ordering is violated.
        /// </summary>
        /// <param name="Servers">Configured trusted Roughtime servers (RFC 10049 § 8.1 recommends at least 3).</param>
        /// <param name="RepeatTwice">Whether to query the server list twice in sequence (RFC 10049 § 8.2).</param>
        /// <param name="MinimumResponses">Minimum number of distinct servers that must answer validly (default: 3 per RFC 10049 § 8.1).</param>
        public async Task<RoughtimeChainResult> QueryChainAsync(IReadOnlyList<RoughtimeServerEndpoint>  Servers,
                                                                Boolean                                 RepeatTwice        = true,
                                                                Int32                                   MinimumResponses   = 3,
                                                                CancellationToken                       CancellationToken  = default)
        {

            ArgumentNullException.ThrowIfNull(Servers);

            if (Servers.Count == 0)
                throw new ArgumentException("At least one Roughtime server is required.", nameof(Servers));

            if (MinimumResponses < 1)
                throw new ArgumentOutOfRangeException(nameof(MinimumResponses), "MinimumResponses must be at least 1.");

            var sequence = RepeatTwice && Servers.Count > 1
                               ? Servers.Concat(Servers).ToArray()
                               : Servers.ToArray();

            var responses          = new List<RoughtimeQueryResult>(sequence.Length);
            var receivedTimestamps = new List<(RoughtimeQueryResult Result, Int64 ReceivedAt)>(sequence.Length);
            Byte[]? prevResponsePacket = null;

            foreach (var server in sequence)
            {

                Byte[]  nonce;
                Byte[]? rand = null;

                if (prevResponsePacket is null)
                {
                    nonce = RandomNumberGenerator.GetBytes(RoughtimeProtocol.NonceLength);
                }
                else
                {
                    rand  = RandomNumberGenerator.GetBytes(RoughtimeProtocol.NonceLength);
                    nonce = RoughtimeMerkleTree.DeriveChainedNonce(prevResponsePacket, rand);
                }

                var result = await QuerySingleAsync(server, nonce, rand, CancellationToken: CancellationToken).ConfigureAwait(false);
                var nowTs  = Stopwatch.GetTimestamp();
                responses.Add(result);

                if (result.Success && result.RequestPacket is not null && result.ResponsePacket is not null)
                {
                    prevResponsePacket = result.ResponsePacket;
                    receivedTimestamps.Add((result, nowTs));
                }

            }

            if (receivedTimestamps.Count == 0)
                return new RoughtimeChainResult(false, null, null, responses, false, null, "No Roughtime server answered validly.");

            var valid = receivedTimestamps.Select(x => x.Result).ToArray();

            // Check causal ordering across all pairs (i, j) with i < j (RFC 10049 § 8.2),
            // using raw uint64 seconds so extreme MIDP lies still yield verifiable malfeasance proofs.
            for (var i = 0; i < valid.Length; i++)
            {
                for (var j = i + 1; j < valid.Length; j++)
                {
                    if (valid[i].LowerBoundSeconds > valid[j].UpperBoundSeconds)
                    {

                        var report = new RoughtimeMalfeasanceReport(
                                         valid.Select((r, idx) => new RoughtimeMalfeasanceEntry(
                                                                      r.ServerPublicKey!,
                                                                      idx == 0 ? null : r.ChainingRand,
                                                                      r.RequestPacket!,
                                                                      r.ResponsePacket!
                                                                  ))
                                     );

                        return new RoughtimeChainResult(
                                   Success:              false,
                                   Midpoint:             null,
                                   Radius:               null,
                                   Responses:            responses,
                                   MalfeasanceDetected:  true,
                                   MalfeasanceReport:    report,
                                   ErrorMessage:         $"Causal ordering violated between '{valid[i].ServerName}' ({valid[i].MidpointSeconds} ± {valid[i].RadiusSeconds} s) " +
                                                         $"and '{valid[j].ServerName}' ({valid[j].MidpointSeconds} ± {valid[j].RadiusSeconds} s)."
                               );

                    }
                }
            }

            var distinctServers = valid.Select(r => Convert.ToBase64String(r.ServerPublicKey!)).Distinct().Count();

            if (distinctServers < MinimumResponses)
                return new RoughtimeChainResult(
                           false, null, null, responses, false, null,
                           $"Only {distinctServers} distinct Roughtime server(s) answered validly; {MinimumResponses} required (RFC 10049 § 8.1)."
                       );

            // Reject unrepresentable extreme MIDP timestamps cleanly instead of throwing.
            if (receivedTimestamps.Any(x => x.Result.Midpoint is null))
                return new RoughtimeChainResult(
                           false, null, null, responses, false, null,
                           "One or more Roughtime responses reported a MIDP outside the representable DateTimeOffset range."
                       );

            // Anchor to the final valid reading and compute a conservative radius that covers:
            //   1. each server's reported RADI,
            //   2. half of each server's observed RoundTripTime (network uncertainty), and
            //   3. inter-server spread (projected forward monotonically to the anchor instant).
            var (latest, anchorTs) = receivedTimestamps[^1];
            var anchorMidpoint     = latest.Midpoint!.Value;
            var conservativeRadius = TimeSpan.Zero;

            foreach (var (reading, receivedAt) in receivedTimestamps)
            {
                var elapsedSinceReading = Stopwatch.GetElapsedTime(receivedAt, anchorTs);
                var projectedMidpoint   = reading.Midpoint!.Value + elapsedSinceReading;
                var spread              = (projectedMidpoint - anchorMidpoint).Duration();
                var halfRtt             = reading.RoundTripTime is TimeSpan rtt && rtt > TimeSpan.Zero
                                              ? rtt / 2
                                              : TimeSpan.Zero;
                var candidateRadius     = spread + TimeSpan.FromSeconds(reading.RadiusSeconds) + halfRtt;

                if (candidateRadius > conservativeRadius)
                    conservativeRadius = candidateRadius;
            }

            return new RoughtimeChainResult(
                       Success:              true,
                       Midpoint:             anchorMidpoint,
                       Radius:               conservativeRadius,
                       Responses:            responses,
                       MalfeasanceDetected:  false,
                       MalfeasanceReport:    null,
                       ErrorMessage:         null
                   );

        }

        #endregion


        #region (private) ExchangeUdpAsync / ExchangeTcpAsync

        private async Task<Byte[]> ExchangeUdpAsync(String             Host,
                                                    UInt16             Port,
                                                    Byte[]             RequestPacket,
                                                    CancellationToken  CancellationToken)
        {

            var endpoint = await ResolveEndPointAsync(Host, Port, CancellationToken).ConfigureAwait(false);

            using var udp = new Socket(endpoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            udp.Connect(endpoint);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            timeoutCts.CancelAfter(Timeout);

            await udp.SendAsync(RequestPacket, SocketFlags.None, timeoutCts.Token).ConfigureAwait(false);

            var buffer   = new Byte[RoughtimeProtocol.MaxPacketSize];
            var received = await udp.ReceiveAsync(buffer, SocketFlags.None, timeoutCts.Token).ConfigureAwait(false);

            return buffer[..received];

        }

        private async Task<Byte[]> ExchangeTcpAsync(String             Host,
                                                    UInt16             Port,
                                                    Byte[]             RequestPacket,
                                                    CancellationToken  CancellationToken)
        {

            var endpoint = await ResolveEndPointAsync(Host, Port, CancellationToken).ConfigureAwait(false);

            using var tcp        = new Socket(endpoint.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            timeoutCts.CancelAfter(Timeout);

            await tcp.ConnectAsync(endpoint, timeoutCts.Token).ConfigureAwait(false);

            await using var stream = new NetworkStream(tcp, ownsSocket: false);
            await stream.WriteAsync(RequestPacket, timeoutCts.Token).ConfigureAwait(false);
            await stream.FlushAsync(timeoutCts.Token).ConfigureAwait(false);

            return await RoughtimePacket.ReadFromStreamAsync(stream, CancellationToken: timeoutCts.Token).ConfigureAwait(false)
                       ?? throw new EndOfStreamException("Roughtime TCP server closed the connection without replying.");

        }

        private static async Task<IPEndPoint> ResolveEndPointAsync(String             Host,
                                                                   UInt16             Port,
                                                                   CancellationToken  CancellationToken)
        {
            if (System.Net.IPAddress.TryParse(Host, out var literal))
                return new IPEndPoint(literal, Port);

            var addresses = await Dns.GetHostAddressesAsync(Host, CancellationToken).ConfigureAwait(false);
            if (addresses.Length == 0)
                throw new SocketException((Int32) SocketError.HostNotFound);

            return new IPEndPoint(addresses[0], Port);
        }

        #endregion

    }

}
