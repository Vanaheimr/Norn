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
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Norn.NTS;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Roughtime
{

    /// <summary>
    /// Counters exposed by a running <see cref="RoughtimeServer"/>.
    /// </summary>
    public sealed record RoughtimeServerMetrics(Int64  UdpRequestsReceived,
                                                Int64  TcpRequestsReceived,
                                                Int64  ResponsesSent,
                                                Int64  RequestsIgnored,
                                                Int64  AmplificationRefused,
                                                Int64  DelegationRotations    = 0,
                                                Int64  TcpConnectionsRejected = 0)
    {

        public override String ToString()
            => $"roughtime udp={UdpRequestsReceived} tcp={TcpRequestsReceived} sent={ResponsesSent} ignored={RequestsIgnored} amp_refused={AmplificationRefused} tcp_rejected={TcpConnectionsRejected}";

    }


    /// <summary>
    /// RFC 10049 Roughtime server supporting UDP and TCP (port 5319 by default), multi-suite
    /// crypto-agility via <c>SRV</c> + <c>VER</c> dispatch (Ed25519, Ed448, ML-DSA-44/65/87,
    /// hybrids, SLH-DSA), automatic online delegation key rotation, Merkle-tree batch signing
    /// and RFC 10049 § 9.7 amplification enforcement.
    /// </summary>
    public sealed class RoughtimeServer : IAsyncDisposable, IDisposable
    {

        #region Data

        private sealed class KeySlot
        {
            public RoughtimeKeyPair  RootKey               { get; }
            public Lock              DelegationLock        { get; } = new ();
            public RoughtimeKeyPair? OnlineKey             { get; set; }
            public Byte[]?           CertBytes             { get; set; }
            public UInt64            DelegationNotBefore   { get; set; }
            public UInt64            DelegationNotAfter    { get; set; }

            public KeySlot(RoughtimeKeyPair RootKey)
                => this.RootKey = RootKey;
        }

        public const Int32             DefaultMaxConcurrentTcpConnections   = 64;
        public const Int32             DefaultMaxTcpConnectionsPerClient    = 8;
        public static readonly TimeSpan DefaultTcpIdleTimeout               = TimeSpan.FromSeconds(15);
        public static readonly TimeSpan DefaultMaxTcpConnectionLifetime     = TimeSpan.FromSeconds(60);

        private readonly Dictionary<String, KeySlot>                             slotsByServerId         = new (StringComparer.Ordinal);
        private readonly KeySlot[]                                               allSlots;
        private readonly UInt32[]                                                supportedVersions;
        private readonly System.Net.IPAddress                                    listenAddress;
        private readonly Boolean                                                 enableUdp;
        private readonly Boolean                                                 enableTcp;
        private readonly UInt16                                                  configuredPort;
        private readonly IReadOnlyList<Socket>                                   inheritedUdpSockets;
        private readonly IReadOnlyList<Socket>                                   inheritedTcpSockets;
        private readonly SemaphoreSlim                                           tcpConnectionSemaphore;
        private readonly ConcurrentDictionary<System.Net.IPAddress, Int32>       tcpConnectionsPerClient = new ();
        private readonly ConcurrentDictionary<Int64, Task>                       activeTcpHandlers       = new ();

        private readonly List<Socket>                 ownedSockets = [];
        private readonly List<Task>                   loopTasks    = [];
        private RoughtimeServerMeter?                 meter;
        private CancellationTokenSource?              cts;
        private Int32                                 disposed;
        private Int64                                 nextTcpHandlerId;

        private Int64                     udpRequestsReceived;
        private Int64                     tcpRequestsReceived;
        private Int64                     responsesSent;
        private Int64                     requestsIgnored;
        private Int64                     amplificationRefused;
        private Int64                     delegationRotations;
        private Int64                     tcpConnectionsRejected;

        #endregion

        #region Properties

        /// <summary>
        /// Long-term root key pairs served by this instance.
        /// </summary>
        public IReadOnlyList<RoughtimeKeyPair>  RootKeys
            => [ .. allSlots.Select(slot => slot.RootKey) ];

        /// <summary>
        /// Sorted list of all Roughtime version IDs advertised in <c>SREP.VERS</c>.
        /// </summary>
        public IReadOnlyList<UInt32>            SupportedVersions
            => supportedVersions;

        /// <summary>
        /// Bound UDP port (when UDP is enabled and the server has started).
        /// </summary>
        public IPPort?                          UdpPort            { get; private set; }

        /// <summary>
        /// Bound TCP port (when TCP is enabled and the server has started).
        /// </summary>
        public IPPort?                          TcpPort            { get; private set; }

        /// <summary>
        /// Uncertainty radius advertised in <c>SREP.RADI</c> (in seconds; RFC 10049 § 5.2.5: non-zero,
        /// at least 3 s without leap-second awareness).
        /// </summary>
        public UInt32                           RadiusSeconds      { get; }

        /// <summary>
        /// Validity lifetime of each ephemeral delegated online key pair (<c>DELE.MINT..MAXT</c>).
        /// </summary>
        public TimeSpan                         DelegationLifetime { get; }

        /// <summary>
        /// Clock source used to stamp <c>SREP.MIDP</c> and online key delegations.
        /// </summary>
        public TimeProvider                     TimeProvider       { get; }

        /// <summary>
        /// Optional RFC 10049 § 7 grease probability (0.0 by default for deterministic behaviour).
        /// </summary>
        public Double                           GreaseProbability  { get; }

        /// <summary>
        /// UDP sockets handed over by systemd (<c>FileDescriptorName=roughtime</c>), if any.
        /// Owned by the caller; never disposed by this server.
        /// </summary>
        public IReadOnlyList<Socket>            InheritedUdpSockets  => inheritedUdpSockets;

        /// <summary>
        /// TCP sockets handed over by systemd (<c>FileDescriptorName=roughtime</c>), if any.
        /// Owned by the caller; never disposed by this server.
        /// </summary>
        public IReadOnlyList<Socket>            InheritedTcpSockets  => inheritedTcpSockets;

        /// <summary>
        /// Maximum number of concurrent TCP connections served across all clients.
        /// Excess connections are immediately closed before spawning a handler task.
        /// </summary>
        public Int32                            MaxConcurrentTcpConnections   { get; }

        /// <summary>
        /// Maximum number of concurrent TCP connections from one client (IPv4 address or IPv6 /64,
        /// matching <see cref="NTSServer.MaxNTSKEConnectionsPerClient"/>).
        /// </summary>
        public Int32                            MaxTcpConnectionsPerClient    { get; }

        /// <summary>
        /// Maximum time a TCP connection may remain idle waiting for the next request.
        /// </summary>
        public TimeSpan                         TcpIdleTimeout                { get; }

        /// <summary>
        /// Absolute wall-clock lifetime of any single TCP connection, preventing slowloris or
        /// trickle clients from pinning slots indefinitely.
        /// </summary>
        public TimeSpan                         MaxTcpConnectionLifetime      { get; }

        /// <summary>
        /// Number of TCP connections currently open.
        /// </summary>
        public Int64                            OpenTcpConnections
            => MaxConcurrentTcpConnections - tcpConnectionSemaphore.CurrentCount;

        public RoughtimeServerMetrics           Metrics
            => new (Interlocked.Read(ref udpRequestsReceived),
                    Interlocked.Read(ref tcpRequestsReceived),
                    Interlocked.Read(ref responsesSent),
                    Interlocked.Read(ref requestsIgnored),
                    Interlocked.Read(ref amplificationRefused),
                    Interlocked.Read(ref delegationRotations),
                    Interlocked.Read(ref tcpConnectionsRejected));

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a Roughtime server serving one or more long-term root keys (each bound to its
        /// signature suite). If <paramref name="RootKeys"/> is empty/null, generates a fresh
        /// RFC 10049 v1 Ed25519 root key pair.
        /// </summary>
        public RoughtimeServer(IEnumerable<RoughtimeKeyPair>?  RootKeys                     = null,
                               IPPort?                         Port                         = null,
                               System.Net.IPAddress?           ListenAddress                = null,
                               Boolean                         EnableUdp                    = true,
                               Boolean                         EnableTcp                    = true,
                               UInt32                          RadiusSeconds                = RoughtimeProtocol.DefaultRadiusSeconds,
                               TimeSpan?                       DelegationLifetime           = null,
                               TimeProvider?                   TimeProvider                 = null,
                               Double                          GreaseProbability            = 0.0,
                               IEnumerable<Socket>?            InheritedUdpSockets          = null,
                               IEnumerable<Socket>?            InheritedTcpSockets          = null,
                               Int32?                          MaxConcurrentTcpConnections  = null,
                               Int32?                          MaxTcpConnectionsPerClient   = null,
                               TimeSpan?                       TcpIdleTimeout               = null,
                               TimeSpan?                       MaxTcpConnectionLifetime     = null)
        {

            inheritedUdpSockets = InheritedUdpSockets?.ToArray() ?? [];
            inheritedTcpSockets = InheritedTcpSockets?.ToArray() ?? [];

            var hasInherited = inheritedUdpSockets.Count > 0 || inheritedTcpSockets.Count > 0;

            if (!hasInherited && !EnableUdp && !EnableTcp)
                throw new ArgumentException("At least one transport (UDP or TCP) must be enabled.");

            if (RadiusSeconds == 0)
                throw new ArgumentOutOfRangeException(nameof(RadiusSeconds), "RFC 10049 § 5.2.5 forbids RADI=0.");

            var maxConcurrent = MaxConcurrentTcpConnections ?? DefaultMaxConcurrentTcpConnections;
            var maxPerClient  = MaxTcpConnectionsPerClient  ?? DefaultMaxTcpConnectionsPerClient;
            var idleTimeout   = TcpIdleTimeout              ?? DefaultTcpIdleTimeout;
            var maxLifetime   = MaxTcpConnectionLifetime    ?? DefaultMaxTcpConnectionLifetime;

            if (maxConcurrent < 1)
                throw new ArgumentOutOfRangeException(nameof(MaxConcurrentTcpConnections), "Must be at least 1.");

            if (maxPerClient < 1)
                throw new ArgumentOutOfRangeException(nameof(MaxTcpConnectionsPerClient), "Must be at least 1.");

            if (idleTimeout <= TimeSpan.Zero)
                throw new ArgumentOutOfRangeException(nameof(TcpIdleTimeout), "Must be positive.");

            if (maxLifetime <= TimeSpan.Zero)
                throw new ArgumentOutOfRangeException(nameof(MaxTcpConnectionLifetime), "Must be positive.");

            var keys = RootKeys?.ToArray() ?? [];
            if (keys.Length == 0)
                keys = [ RoughtimeSuites.Ed25519.GenerateKeyPair() ];

            allSlots = new KeySlot[keys.Length];
            for (var i = 0; i < keys.Length; i++)
            {
                var slot   = new KeySlot(keys[i]);
                var idHex  = Convert.ToHexString(keys[i].ServerId);
                if (!slotsByServerId.TryAdd(idHex, slot))
                    throw new ArgumentException($"Duplicate Roughtime root key ServerId {idHex}.", nameof(RootKeys));
                allSlots[i] = slot;
            }

            supportedVersions                = keys.Select(k => k.Suite.VersionId).Distinct().Order().ToArray();
            listenAddress                    = ListenAddress ?? System.Net.IPAddress.Loopback;
            enableUdp                        = EnableUdp;
            enableTcp                        = EnableTcp;
            configuredPort                   = Port?.ToUInt16() ?? RoughtimeProtocol.DefaultPort.ToUInt16();
            this.RadiusSeconds               = RadiusSeconds;
            this.DelegationLifetime          = DelegationLifetime ?? TimeSpan.FromHours(24);
            this.TimeProvider                = TimeProvider ?? System.TimeProvider.System;
            this.GreaseProbability           = Math.Clamp(GreaseProbability, 0.0, 1.0);
            this.MaxConcurrentTcpConnections = maxConcurrent;
            this.MaxTcpConnectionsPerClient  = maxPerClient;
            this.TcpIdleTimeout              = idleTimeout;
            this.MaxTcpConnectionLifetime    = maxLifetime;
            this.tcpConnectionSemaphore      = new SemaphoreSlim(maxConcurrent, maxConcurrent);

        }

        #endregion


        #region StartAsync() / ShutdownAsync()

        public Task StartAsync(CancellationToken CancellationToken = default)
        {

            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);

            if (cts is not null)
                return Task.CompletedTask;

            cts = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);

            try
            {

                if (inheritedUdpSockets.Count > 0 || inheritedTcpSockets.Count > 0)
                {

                    foreach (var sock in inheritedUdpSockets)
                    {
                        if (UdpPort is null && sock.LocalEndPoint is IPEndPoint ep)
                            UdpPort = IPPort.Parse((UInt16) ep.Port);
                        loopTasks.Add(Task.Run(() => RunUdpLoopAsync(sock, cts.Token)));
                    }

                    foreach (var sock in inheritedTcpSockets)
                    {
                        if (TcpPort is null && sock.LocalEndPoint is IPEndPoint ep)
                            TcpPort = IPPort.Parse((UInt16) ep.Port);
                        loopTasks.Add(Task.Run(() => RunTcpLoopAsync(sock, cts.Token)));
                    }

                }
                else
                {

                    if (enableUdp)
                    {
                        var udpSocket = new Socket(listenAddress.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                        if (listenAddress.Equals(System.Net.IPAddress.IPv6Any))
                            udpSocket.DualMode = true;
                        // Nobody else on the same port, as Windows has to be told: see NTSServer.
                        if (OperatingSystem.IsWindows())
                            udpSocket.ExclusiveAddressUse = true;
                        udpSocket.Bind(new IPEndPoint(listenAddress, configuredPort));
                        ownedSockets.Add(udpSocket);
                        UdpPort = IPPort.Parse((UInt16) ((IPEndPoint) udpSocket.LocalEndPoint!).Port);
                        loopTasks.Add(Task.Run(() => RunUdpLoopAsync(udpSocket, cts.Token)));
                    }

                    if (enableTcp)
                    {
                        var tcpSocket = new Socket(listenAddress.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
                        if (listenAddress.Equals(System.Net.IPAddress.IPv6Any))
                            tcpSocket.DualMode = true;
                        if (OperatingSystem.IsWindows())
                            tcpSocket.ExclusiveAddressUse = true;
                        tcpSocket.Bind(new IPEndPoint(listenAddress, configuredPort));
                        tcpSocket.Listen(Math.Max(64, MaxConcurrentTcpConnections));
                        ownedSockets.Add(tcpSocket);
                        TcpPort = IPPort.Parse((UInt16) ((IPEndPoint) tcpSocket.LocalEndPoint!).Port);
                        loopTasks.Add(Task.Run(() => RunTcpLoopAsync(tcpSocket, cts.Token)));
                    }

                }

                meter = new RoughtimeServerMeter(this);

            }
            catch
            {
                cts.Cancel();
                foreach (var sock in ownedSockets)
                    try { sock.Dispose(); } catch { }
                ownedSockets.Clear();
                loopTasks.Clear();
                meter?.Dispose();
                meter = null;
                cts.Dispose();
                cts = null;
                throw;
            }

            return Task.CompletedTask;

        }

        public async Task ShutdownAsync()
        {

            var source = Interlocked.Exchange(ref cts, null);
            if (source is null)
                return;

            try { source.Cancel(); } catch { }

            foreach (var sock in ownedSockets)
                try { sock.Close(); sock.Dispose(); } catch { }
            ownedSockets.Clear();

            foreach (var task in loopTasks)
                try { await task.ConfigureAwait(false); } catch { }
            loopTasks.Clear();

            var handlers = activeTcpHandlers.Values.ToArray();
            if (handlers.Length > 0)
                try { await Task.WhenAll(handlers).ConfigureAwait(false); } catch { }

            Interlocked.Exchange(ref meter, null)?.Dispose();
            source.Dispose();

        }

        #endregion

        #region HandleRequestPacket(RequestPacket, Transport) / BuildResponseBatch(...)

        /// <summary>
        /// Process a single raw Roughtime request packet and build the response packet, or return
        /// null when RFC 10049 requires the request to be silently ignored (§ 5.1, § 5.2, § 9.7).
        /// </summary>
        public Byte[]? HandleRequestPacket(Byte[] RequestPacket, RoughtimeTransport Transport)
        {

            var started = Stopwatch.GetTimestamp();

            if (!TryValidateRequest(RequestPacket, out var slot, out var nonce))
            {
                Interlocked.Increment(ref requestsIgnored);
                return null;
            }

            var responses = BuildResponseBatch(slot!, [ (RequestPacket, nonce!) ]);
            var response  = responses[0];

            // RFC 10049 § 9.7: "servers MUST NOT send response packets larger than the request packets".
            if (Transport == RoughtimeTransport.Udp && response.Length > RequestPacket.Length)
            {
                Interlocked.Increment(ref amplificationRefused);
                return null;
            }

            Interlocked.Increment(ref responsesSent);
            meter?.RecordResponseDuration(Stopwatch.GetElapsedTime(started), Transport);
            return response;

        }


        /// <summary>
        /// Sign a batch of validated requests for one <see cref="RoughtimeKeyPair"/> in a single
        /// Merkle tree (RFC 10049 § 5.3) — amortizing the asymmetric signature across the entire batch.
        /// </summary>
        public IReadOnlyList<Byte[]> BuildBatchForKey(RoughtimeKeyPair                            RootKey,
                                                      IReadOnlyList<(Byte[] RequestPacket, Byte[] Nonce)> Requests)
        {

            var idHex = Convert.ToHexString(RootKey.ServerId);
            if (!slotsByServerId.TryGetValue(idHex, out var slot))
                throw new ArgumentException("Root key is not registered on this RoughtimeServer.", nameof(RootKey));

            return BuildResponseBatch(slot, Requests);

        }


        private Boolean TryValidateRequest(Byte[]        RequestPacket,
                                           out KeySlot?  SelectedSlot,
                                           out Byte[]?   Nonce)
        {

            SelectedSlot = null;
            Nonce        = null;

            if (!RoughtimePacket.TryParse(RequestPacket, out var msg, out _))
                return false;

            // § 5.1.3: TYPE must be 0.
            if (!msg.TryGetUInt32(RoughtimeTags.TYPE, out var type) || type != RoughtimeProtocol.RequestType)
                return false;

            // § 5.1.2: NONC must be 32 bytes.
            if (!msg.TryGetBytes(RoughtimeTags.NONC, out var nonce) || nonce.Length != RoughtimeProtocol.NonceLength)
                return false;

            // § 5.1.1: VER must be 1..32 ascending unique uint32s.
            if (!msg.TryGetVersionList(RoughtimeTags.VER, out var clientVersions))
                return false;

            // § 5.2 key resolution via SRV.
            KeySlot? slot;
            if (msg.TryGetBytes(RoughtimeTags.SRV, out var srv))
            {
                if (srv.Length != RoughtimeProtocol.HashLength)
                    return false;
                if (!slotsByServerId.TryGetValue(Convert.ToHexString(srv), out slot))
                    return false;
            }
            else if (allSlots.Length == 1)
            {
                slot = allSlots[0];
            }
            else
            {
                // § 5.2 rule 2: multiple long-term keys and no SRV -> MUST ignore.
                return false;
            }

            // Selected key's suite version must be offered by client.
            if (!clientVersions.Contains(slot.RootKey.Suite.VersionId))
                return false;

            SelectedSlot = slot;
            Nonce        = nonce;
            return true;

        }


        private Byte[][] BuildResponseBatch(KeySlot                                              Slot,
                                            IReadOnlyList<(Byte[] RequestPacket, Byte[] Nonce)>  Batch)
        {

            var suite     = Slot.RootKey.Suite;
            var nowUnix   = (UInt64) Math.Max(0L, TimeProvider.GetUtcNow().ToUnixTimeSeconds());

            var (onlineKey, certBytes) = GetOrRotateDelegation(Slot, nowUnix);

            var (root, proofs) = RoughtimeMerkleTree.Build([ .. Batch.Select(b => b.RequestPacket) ]);

            // SREP: VER, RADI, MIDP, VERS, ROOT (RFC 10049 § 5.2.5).
            var srepMsg = new RoughtimeMessage([
                new (RoughtimeTags.VER,  RoughtimeMessage.UInt32Bytes(suite.VersionId)),
                new (RoughtimeTags.RADI, RoughtimeMessage.UInt32Bytes(RadiusSeconds)),
                new (RoughtimeTags.MIDP, RoughtimeMessage.UInt64Bytes(nowUnix)),
                new (RoughtimeTags.VERS, RoughtimeMessage.UInt32ListBytes(supportedVersions)),
                new (RoughtimeTags.ROOT, root)
            ]);

            var srepRaw = srepMsg.Encode();
            var srepSig = RoughtimeSuites.PadTo4(suite.Sign(onlineKey.PrivateKey, suite.ResponseContext, srepRaw));

            // Optional RFC 10049 § 7 grease: flip a bit in SIG if enabled and triggered.
            if (GreaseProbability > 0.0 && Random.Shared.NextDouble() < GreaseProbability)
                srepSig[0] ^= 0xFF;

            var results = new Byte[Batch.Count][];

            for (var i = 0; i < Batch.Count; i++)
            {
                var (index, path) = proofs[i];

                var respMsg = new RoughtimeMessage([
                    new (RoughtimeTags.SIG,  srepSig),
                    new (RoughtimeTags.NONC, Batch[i].Nonce),
                    new (RoughtimeTags.TYPE, RoughtimeMessage.UInt32Bytes(RoughtimeProtocol.ResponseType)),
                    new (RoughtimeTags.PATH, path),
                    new (RoughtimeTags.SREP, srepRaw),
                    new (RoughtimeTags.CERT, certBytes),
                    new (RoughtimeTags.INDX, RoughtimeMessage.UInt32Bytes(index))
                ]);

                results[i] = RoughtimePacket.Encode(respMsg);
            }

            return results;

        }


        private (RoughtimeKeyPair OnlineKey, Byte[] CertBytes) GetOrRotateDelegation(KeySlot Slot, UInt64 NowUnix)
        {

            lock (Slot.DelegationLock)
            {

                if (Slot.OnlineKey is not null &&
                    Slot.CertBytes is not null &&
                    NowUnix >= Slot.DelegationNotBefore &&
                    NowUnix <= Slot.DelegationNotAfter)
                {
                    return (Slot.OnlineKey, Slot.CertBytes);
                }

                var suite    = Slot.RootKey.Suite;
                var online   = suite.GenerateKeyPair();
                var lifetime = (UInt64) Math.Max(60, (Int64) DelegationLifetime.TotalSeconds);
                var notBefore = NowUnix >= 60 ? NowUnix - 60 : 0UL;
                var notAfter  = UInt64.MaxValue - NowUnix < lifetime ? UInt64.MaxValue : NowUnix + lifetime;

                var deleMsg = new RoughtimeMessage([
                    new (RoughtimeTags.PUBK, RoughtimeSuites.PadTo4(online.PublicKey)),
                    new (RoughtimeTags.MINT, RoughtimeMessage.UInt64Bytes(notBefore)),
                    new (RoughtimeTags.MAXT, RoughtimeMessage.UInt64Bytes(notAfter))
                ]);

                var deleRaw  = deleMsg.Encode();
                var certSig  = RoughtimeSuites.PadTo4(suite.Sign(Slot.RootKey.PrivateKey, suite.DelegationContext, deleRaw));

                var certMsg  = new RoughtimeMessage([
                    new (RoughtimeTags.SIG,  certSig),
                    new (RoughtimeTags.DELE, deleRaw)
                ]);

                Slot.OnlineKey           = online;
                Slot.CertBytes           = certMsg.Encode();
                Slot.DelegationNotBefore = notBefore;
                Slot.DelegationNotAfter  = notAfter;
                Interlocked.Increment(ref delegationRotations);

                return (online, Slot.CertBytes);

            }

        }

        #endregion


        #region (private) Network Loops (UDP + TCP)

        private async Task RunUdpLoopAsync(Socket Socket, CancellationToken CancellationToken)
        {

            var buffer     = new Byte[RoughtimeProtocol.MaxPacketSize];
            var anyRemote  = new IPEndPoint(Socket.AddressFamily == AddressFamily.InterNetworkV6
                                                ? System.Net.IPAddress.IPv6Any
                                                : System.Net.IPAddress.Any,
                                            0);

            while (!CancellationToken.IsCancellationRequested)
            {
                try
                {
                    var result = await Socket.ReceiveFromAsync(buffer, SocketFlags.None, anyRemote, CancellationToken).ConfigureAwait(false);
                    Interlocked.Increment(ref udpRequestsReceived);

                    var request  = buffer[..result.ReceivedBytes];
                    var response = HandleRequestPacket(request, RoughtimeTransport.Udp);

                    if (response is not null)
                        await Socket.SendToAsync(response, SocketFlags.None, result.RemoteEndPoint, CancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (SocketException) when (CancellationToken.IsCancellationRequested)
                {
                    break;
                }
                catch
                {
                    // Ignore transient datagram errors (e.g. ICMP port unreachable) and keep serving.
                }
            }

        }

        private async Task RunTcpLoopAsync(Socket Listener, CancellationToken CancellationToken)
        {

            while (!CancellationToken.IsCancellationRequested)
            {
                try
                {
                    var client = await Listener.AcceptAsync(CancellationToken).ConfigureAwait(false);

                    // Enforce per-client limit first so a single attacker at its own limit cannot
                    // temporarily consume a global slot from honest clients (mirrors NTSServer).
                    var clientKey = (client.RemoteEndPoint as IPEndPoint)?.Address is System.Net.IPAddress remoteAddress
                                        ? NTPRateLimiter.ClientOf(remoteAddress, NTPRateLimiter.DefaultIPv6PrefixLength)
                                        : null;

                    if (clientKey is not null &&
                        tcpConnectionsPerClient.AddOrUpdate(clientKey, 1, (_, open) => open + 1) > MaxTcpConnectionsPerClient)
                    {
                        ReleaseTcpClient(clientKey);
                        Interlocked.Increment(ref tcpConnectionsRejected);
                        try { client.Close(); client.Dispose(); } catch { }
                        continue;
                    }

                    // Enforce global concurrency cap without blocking the accept loop.
                    if (!tcpConnectionSemaphore.Wait(0))
                    {
                        ReleaseTcpClient(clientKey);
                        Interlocked.Increment(ref tcpConnectionsRejected);
                        try { client.Close(); client.Dispose(); } catch { }
                        continue;
                    }

                    var handlerId = Interlocked.Increment(ref nextTcpHandlerId);
                    var done      = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    activeTcpHandlers[handlerId] = done.Task;

                    _ = Task.Run(async () => {
                            try
                            {
                                await HandleTcpConnectionAsync(client, CancellationToken).ConfigureAwait(false);
                            }
                            finally
                            {
                                tcpConnectionSemaphore.Release();
                                ReleaseTcpClient(clientKey);
                                activeTcpHandlers.TryRemove(handlerId, out _);
                                done.TrySetResult();
                            }
                        });
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (SocketException) when (CancellationToken.IsCancellationRequested)
                {
                    break;
                }
                catch
                { }
            }

        }

        private void ReleaseTcpClient(System.Net.IPAddress? Client)
        {

            if (Client is null)
                return;

            // Lock-free CAS decrement/removal so idle client keys are never leaked and concurrent
            // increments cannot be lost.
            while (tcpConnectionsPerClient.TryGetValue(Client, out var open))
            {
                if (open <= 1
                        ? tcpConnectionsPerClient.TryRemove(new KeyValuePair<System.Net.IPAddress, Int32>(Client, open))
                        : tcpConnectionsPerClient.TryUpdate(Client, open - 1, open))
                {
                    return;
                }
            }

        }

        private async Task HandleTcpConnectionAsync(Socket Client, CancellationToken CancellationToken)
        {

            using (Client)
            using (var lifetimeCts = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken))
            {
                // Absolute ceiling on connection duration so slowloris or trickle peers cannot pin
                // a TCP slot indefinitely even by sending periodic traffic.
                lifetimeCts.CancelAfter(MaxTcpConnectionLifetime);

                try
                {

                    await using var stream = new NetworkStream(Client, ownsSocket: false);

                    // RFC 10049 § 5: multiple requests and responses may be exchanged over one TCP connection.
                    while (!lifetimeCts.IsCancellationRequested)
                    {

                        using var idleCts = CancellationTokenSource.CreateLinkedTokenSource(lifetimeCts.Token);
                        idleCts.CancelAfter(TcpIdleTimeout);

                        var request = await RoughtimePacket.ReadFromStreamAsync(stream, CancellationToken: idleCts.Token).ConfigureAwait(false);
                        if (request is null)
                            break;

                        Interlocked.Increment(ref tcpRequestsReceived);

                        var response = HandleRequestPacket(request, RoughtimeTransport.Tcp);
                        if (response is null)
                            break;

                        await stream.WriteAsync(response, idleCts.Token).ConfigureAwait(false);
                        await stream.FlushAsync(idleCts.Token).ConfigureAwait(false);

                    }

                }
                catch
                {
                    // RFC 10049 § 5: close the connection on format/idle/lifetime errors.
                }
            }

        }

        #endregion


        #region Dispose() / DisposeAsync()

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0)
                return;
            ShutdownAsync().GetAwaiter().GetResult();
            tcpConnectionSemaphore.Dispose();
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0)
                return;
            await ShutdownAsync().ConfigureAwait(false);
            tcpConnectionSemaphore.Dispose();
        }

        #endregion

    }

}
