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

using System.Buffers;
using System.Diagnostics;
using System.Net.Sockets;
using System.Security.Cryptography;

using Org.BouncyCastle.Tls;

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;

using org.GraphDefined.Vanaheimr.Norn.NTP;
using org.GraphDefined.Vanaheimr.Norn.NTPv5;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.NTS
{

    /// <summary>
    /// The Network Time Security (NTS) client.
    /// </summary>
    /// 
    public partial class NTSClient : IDisposable,
                             IAsyncDisposable
    {

        #region Data

        public static readonly IPPort                   DefaultNTSKE_Port      = IPPort.          Parse      (4460);
        public static readonly IPPort                   DefaultNTP_Port        = IPPort.          Parse      ( 123);
        public        readonly TimeSpan                 DefaultTimeout         = TimeSpan.        FromSeconds(   3);
        public        readonly Int32                    MaxNTSKEResponseSize   = 64 * 1024;
        public        readonly Int32                    MaxRecentResponses     = 1024;

        public static readonly PercentageDouble         DefaultJitter          = PercentageDouble.Parse      (0.25);

        private       readonly Lock                     cookieLock             = new();
        private       readonly Queue<Byte[]>            cookieQueue            = new();
        private       readonly HashSet<String>          knownCookies           = [];
        private       readonly HashSet<NTSKE_Response>  seededNTSKEResponses   = [];
        private                NTSKE_Response?          activeCookiePoolResponse;
        private       readonly Lock                     responseHistoryLock    = new();
        private       readonly Lock                     renegotiationLock      = new();
        private                Task<NTSKE_Response?>?   inFlightRenegotiation;
        private                DateTimeOffset?          lastAutomaticKeyExchange;
        private                Int64                    automaticKeyExchanges  = 0;
        private       readonly Queue<String>            recentResponseQueue    = new();
        private       readonly HashSet<String>          recentResponses        = [];
        private                Int64                    seededCookieCount      = 0;
        private                Int64                    cookiesReceived        = 0;
        private                Int64                    cookiesConsumed        = 0;
        private                Int64                    droppedCookieCount     = 0;
        private       readonly Boolean                  ownsDNSClient;
        private                Int32                    disposed;

        #endregion

        #region Properties
        public UInt16                                                         Id                            { get; }
        public DomainName                                                     Hostname                      { get; }

        /// <summary>
        /// An explicit literal IP address (IPv4 or IPv6) when the client was constructed to
        /// connect directly by IP rather than DNS name (e.g. <c>::1</c>).
        /// </summary>
        public IPAddress?                                                     HostIPAddress                 { get; }

        /// <summary>
        /// The host string this client connects to (IP literal or domain name without trailing dot).
        /// </summary>
        public String                                                         HostText
            => HostIPAddress?.ToString() ?? Hostname.ToString().TrimEnd('.');
        public IPPort                                                         NTSKE_Port                    { get; }
        public IPPort                                                         NTP_Port                      { get; }
        public RemoteTLSServerCertificateValidationHandler<NTSKE_TLSClient>?  RemoteCertificateValidator    { get; }
        public IPVersionPreference                                            IPVersionPreference           { get; }
        public TimeSpan?                                                      Timeout                       { get; set; }
        public Byte[]                                                         C2S_Key                       { get; set; } = [];
        public Byte[]                                                         S2C_Key                       { get; set; } = [];
        public DNSClient                                                      DNSClient                     { get; }
        public NTSCookiePoolPolicy                                            CookiePoolPolicy              { get; }

        /// <summary>
        /// The clock this client stamps its requests from and reads its own arrival times with —
        /// T1 and T4 of the RFC 5905 § 8 offset calculation.
        ///
        /// This is the wall clock only. The high-resolution timestamps captured around the UDP
        /// exchange stay on <see cref="System.Diagnostics.Stopwatch"/> deliberately: they measure
        /// how long the network took, which is a physical quantity, not a reading of the clock
        /// under correction. Substituting them would fabricate round-trip times rather than
        /// control the clock.
        /// </summary>
        public TimeProvider                                                   TimeProvider                  { get; }

        /// <summary>
        /// The number of currently queued NTS cookies available for future NTP/NTS requests.
        /// </summary>
        public Int32 AvailableCookieCount
        {
            get
            {
                lock (cookieLock)
                    return cookieQueue.Count;
            }
        }

        /// <summary>
        /// A snapshot of the current NTS cookie pool diagnostics.
        /// </summary>
        public NTSCookiePoolDiagnostics CookiePoolDiagnostics
        {
            get
            {
                lock (cookieLock)
                    return CreateCookiePoolDiagnosticsLocked();
            }
        }

        /// <summary>
        /// The RFC 9769 interleaved association, or null when the interleaved mode is off.
        /// </summary>
        /// <remarks>
        /// State that outlives a single query, which is what makes the mode possible at all: the
        /// server's accurate transmit timestamp arrives one exchange after the transmission it
        /// describes, so a client that forgets the previous exchange can never use it.
        ///
        /// It follows that the interleaved mode belongs to a client <em>instance</em>, and that
        /// a program creating a fresh client for every query gets nothing from switching it on.
        /// </remarks>
        public InterleavedAssociation? InterleavedAssociation { get; }

        /// <summary>
        /// The AEAD algorithms this client offers, in the order it prefers them.
        /// </summary>
        /// <remarks>
        /// Everything it can perform, unless an operator narrows it. RFC 8915 § 4.1.5 has the
        /// server choose from this list, so narrowing it is how a client pins an algorithm —
        /// worth having for a deployment with a policy about which primitives it will use, and
        /// the only way to exercise a given one against a server that prefers another.
        /// </remarks>
        public IReadOnlyList<AEADAlgorithms> OfferedAEADAlgorithms { get; }

        /// <summary>
        /// The NTP server this client asks its key exchange server for, or none where the key
        /// exchange server is to name it, or be it.
        /// </summary>
        /// <remarks>
        /// Sent as an NTPv4 Server Negotiation record in every key exchange request, over TLS and
        /// over SSH alike. Not critical: a server that does not know it goes on as without it,
        /// and the response decides either way (RFC 8915 § 4.1.7).
        /// </remarks>
        public DomainName? RequestedNTPServer { get; }

        /// <summary>
        /// The most recent successful key exchange, whoever asked for it.
        /// </summary>
        /// <remarks>
        /// Worth reading after a query, because the client may have run one on its own: an empty
        /// cookie pool obliges it to (RFC 8915 § 5.7), and the response that comes back carries
        /// new keys as well as new cookies. A caller still holding the previous response would
        /// seal its next request under keys the server has already replaced.
        /// </remarks>
        public NTSKE_Response? LastNTSKEResponse { get; private set; }

        /// <summary>
        /// How many key exchanges this client started by itself, rather than being asked to.
        /// </summary>
        /// <remarks>
        /// One per emptied cookie pool, at most one per query and no more often than
        /// <see cref="NTSCookiePoolPolicy.MinimumRenegotiationInterval"/>. A number that climbs
        /// is a server that is not replenishing, or a network that is not delivering.
        /// </remarks>
        public Int64 AutomaticKeyExchanges
            => Interlocked.Read(ref automaticKeyExchanges);

        /// <summary>
        /// Whether this client claims RFC 8915 § 5.1's exporter context for AES-128-GCM-SIV, by
        /// sending IANA record type 1024 whenever it offers that algorithm.
        /// </summary>
        /// <remarks>
        /// <para>
        /// On by default, and there is no good reason to turn it off except to be an older
        /// client on purpose. chrony derives algorithm 30's keys with algorithm id 15 in the
        /// exporter context and has done since it shipped the algorithm; the record is how the
        /// two implementations agree to stop. Claiming it costs four octets and is ignored by a
        /// server that has never heard of it.
        /// </para>
        /// <para>
        /// Turning it off makes this client speak the older dialect outright, which is the only
        /// way to reach that code path deliberately — and it is a path that will be taken in the
        /// field for as long as there are servers that predate the record.
        /// </para>
        /// </remarks>
        public Boolean CompliantAES128GCMSIVExporterContext { get; }

        /// <summary>
        /// Whether the key exchange offers NTPv5 (default: no). With
        /// <see cref="NTPv5Support.Draft"/> it offers NTPv5 under the draft's protocol ID
        /// before NTPv4, and names its draft in record 0x4001, as draft-ietf-ntp-ntpv5-10 § 11 has a
        /// client of a draft do; the keys are then those of whichever protocol the server agreed to.
        /// </summary>
        public NTPv5Support NTPv5 { get; init; } = NTPv5Support.Disabled;

        /// <summary>
        /// The next protocols the key exchange offers, in this order - or null for those of
        /// <see cref="NTPv5"/>: NTPv5 before NTPv4 where it is offered, NTPv4 alone otherwise.
        /// </summary>
        /// <remarks>
        /// For a client that is to prefer NTPv4 and still be given NTPv5, or to be given NTPv5
        /// alone: [ 0, 0x8001 ] or [ 0x8001 ]. NTPv5 (0x8001) is offered only where
        /// <see cref="NTPv5"/> is not disabled, as only then are the draft record of § 11 sent
        /// and an answer agreeing to it accepted; a list without any protocol left is NTPv4.
        /// </remarks>
        public IReadOnlyList<UInt16>? OfferedNextProtocols { get; init; }

        /// <summary>
        /// The next protocols the key exchange offers, in the order it offers them.
        /// </summary>
        private UInt16[] NextProtocolsToOffer()
        {

            var offered = (OfferedNextProtocols ?? (NTPv5 != NTPv5Support.Disabled ? [ NTPv5Draft.NTSNextProtocolId, 0 ] : [ 0 ])).
                              Where(protocol => protocol == 0 || protocol == NTPv5Draft.NTSNextProtocolId && NTPv5 != NTPv5Support.Disabled).
                              Distinct().
                              ToArray();

            return offered.Length > 0 ? offered : [ 0 ];

        }

        /// <summary>
        /// Whether the key exchange agreed to NTPv4, alone or beside NTPv5. A response without
        /// a Next Protocol Negotiation record is read as one of NTPv4, as RFC 8915 knew no other.
        /// </summary>
        private static Boolean AgreesToNTPv4(NTSKE_Response Response)
        {
            var protocols = Response.NextProtocols;
            return protocols.Count == 0 || protocols.Contains((UInt16) 0);
        }

        #endregion

        #region Constructor(s)

        /// <summary>
        /// Create a new NTS client.
        /// </summary>
        /// <param name="Hostname">The hostname or IP address of the NTS server.</param>
        /// <param name="NTSKE_Port">An optional NTS-KE port (default: 4460).</param>
        /// <param name="NTP_Port">An optional NTP port (default: 123).</param>
        /// <param name="Id">An optional unique identifier for the client.</param>
        /// <param name="RemoteCertificateValidator">An optional remote certificate validator. It is handed the chain built without asking whether anything in it is revoked, and asks that itself; without one, the key exchange asks online, for at most NTSKE_TLSClient.RevocationWait.</param>
        /// <param name="IPVersionPreference">The IP version preference for NTS-KE and NTP/NTS network connections.</param>
        /// <param name="Timeout">An optional timeout for the NTS-KE/NTS requests.</param>
        /// <param name="DNSClient">An optional DNS client to use.</param>
        /// <param name="InterleavedMode">
        /// Whether to use the RFC 9769 interleaved client/server mode, which trades one exchange
        /// of latency for a server transmit timestamp taken after the packet was actually sent.
        /// Off by default and opt-in per association, as chrony's <c>xleave</c> is: it only pays
        /// for a client that queries the same server repeatedly, and a single query can never
        /// use it at all.
        /// </param>
        /// <param name="RequestedNTPServer">
        /// The NTP server to ask the key exchange server for, where it is another than the key
        /// exchange server itself: an NTPv4 Server Negotiation record in the request (RFC 8915
        /// § 4.1.7). The NTP server is still the one the response names, or the key exchange
        /// server where it names none.
        /// </param>
        public NTSClient(DomainName                                                     Hostname,
                         IPPort?                                                        NTSKE_Port                   = null,
                         IPPort?                                                        NTP_Port                     = null,
                         UInt16?                                                        Id                           = null,
                         RemoteTLSServerCertificateValidationHandler<NTSKE_TLSClient>?  RemoteCertificateValidator   = null,
                         IPVersionPreference?                                           IPVersionPreference          = null,
                         TimeSpan?                                                      Timeout                      = null,
                         DNSClient?                                                     DNSClient                    = null,
                         NTSCookiePoolPolicy?                                           CookiePoolPolicy             = null,
                         Boolean                                                        InterleavedMode              = false,
                         IEnumerable<AEADAlgorithms>?                                   OfferedAEADAlgorithms        = null,
                         Boolean                                                        CompliantAES128GCMSIVExporterContext = true,
                         TimeProvider?                                                  TimeProvider                 = null,
                         DomainName?                                                    RequestedNTPServer           = null)
        {

            var resolvedOfferedAEADs = (OfferedAEADAlgorithms ?? NTSAEAD.Supported).
                                           Where(NTSAEAD.IsSupported).
                                           ToArray();

            if (resolvedOfferedAEADs.Length == 0)
                throw new ArgumentException("At least one of the offered AEAD algorithms has to be one this client can perform.",
                                            nameof(OfferedAEADAlgorithms));

            this.Id                          = Id                  ?? RandomExtensions.RandomUInt16();
            this.Hostname                    = Hostname;
            this.NTSKE_Port                  = NTSKE_Port          ?? DefaultNTSKE_Port;
            this.NTP_Port                    = NTP_Port            ?? DefaultNTP_Port;
            this.RemoteCertificateValidator  = RemoteCertificateValidator;
            this.IPVersionPreference         = IPVersionPreference ?? Hermod.IPVersionPreference.PreferIPv6;
            this.Timeout                     = Timeout             ?? DefaultTimeout;
            this.ownsDNSClient               = DNSClient is null;
            this.DNSClient                   = DNSClient           ?? new DNSClient();
            this.CookiePoolPolicy            = (CookiePoolPolicy   ?? new NTSCookiePoolPolicy()).Normalize();
            this.TimeProvider                = TimeProvider        ?? System.TimeProvider.System;
            this.InterleavedAssociation      = InterleavedMode ? new InterleavedAssociation() : null;
            this.OfferedAEADAlgorithms       = resolvedOfferedAEADs;
            this.CompliantAES128GCMSIVExporterContext = CompliantAES128GCMSIVExporterContext;
            this.RequestedNTPServer          = RequestedNTPServer;

        }

        /// <summary>
        /// Create a new NTS client connecting directly to a literal IP address (IPv4 or IPv6).
        /// </summary>
        public NTSClient(IPAddress                                                      HostIPAddress,
                         IPPort?                                                        NTSKE_Port                           = null,
                         IPPort?                                                        NTP_Port                             = null,
                         UInt16?                                                        Id                                   = null,
                         RemoteTLSServerCertificateValidationHandler<NTSKE_TLSClient>?  RemoteCertificateValidator           = null,
                         IPVersionPreference?                                           IPVersionPreference                  = null,
                         TimeSpan?                                                      Timeout                              = null,
                         DNSClient?                                                     DNSClient                            = null,
                         NTSCookiePoolPolicy?                                           CookiePoolPolicy                     = null,
                         Boolean                                                        InterleavedMode                      = false,
                         IEnumerable<AEADAlgorithms>?                                   OfferedAEADAlgorithms                = null,
                         Boolean                                                        CompliantAES128GCMSIVExporterContext = true,
                         TimeProvider?                                                  TimeProvider                         = null,
                         DomainName?                                                    RequestedNTPServer                   = null)

            : this(DomainName.Empty,
                   NTSKE_Port,
                   NTP_Port,
                   Id,
                   RemoteCertificateValidator,
                   IPVersionPreference,
                   Timeout,
                   DNSClient,
                   CookiePoolPolicy,
                   InterleavedMode,
                   OfferedAEADAlgorithms,
                   CompliantAES128GCMSIVExporterContext,
                   TimeProvider,
                   RequestedNTPServer)

        {
            this.HostIPAddress = HostIPAddress;
        }

        #endregion


        #region BuildNTSKERequest (RequestNTSPublicKeys = false, OverSSH = false)

        /// <summary>
        /// Create a new NTS-KE request.
        /// </summary>
        /// <remarks>
        /// Public so that what a key exchange asks for can be seen without one: the records a
        /// request carries are this client's settings, and a server that ignores one of them
        /// does not say so.
        /// </remarks>
        /// <param name="RequestNTSPublicKeys">Whether to request the public keys used for NTS response signing.</param>
        /// <param name="OverSSH">Whether the request goes over the SSH subsystem instead of TLS.</param>
        /// <param name="OfferSSHExporter">Whether to offer the SSH exporter of option A before the transport of option B: only for a client that holds the exporter of its connection.</param>
        public  Byte[] BuildNTSKERequest(Boolean RequestNTSPublicKeys = false,
                                         Boolean OverSSH              = false,
                                         Boolean OfferSSHExporter     = false)
        {

            var records = new List<NTSKE_Record>() {
                              // NTPv5 first where it is offered, NTPv4 to fall back on - or
                              // the next protocols asked for, in their order.
                              NTSKE_Record.NextProtocolNegotiation(NextProtocolsToOffer()),
                              // Everything this client can perform, in preference order.
                              // RFC 8915 § 4.1.5 leaves the choice to the server but has it
                              // choose from this list, so offering only the mandatory algorithm
                              // — as this used to — silently declines every faster one a server
                              // has.
                              NTSKE_Record.AEADAlgorithmNegotiation(OfferedAEADAlgorithms)
                          };

            // Offering AES-128-GCM-SIV means saying which of the two key derivations in the wild
            // this client can do. Without this record chrony's server assumes the other one — and
            // so must this client, or the two agree on an algorithm and then never manage to
            // exchange a packet on it.
            //
            // Not over SSH, though: the deviation lives in the TLS-based implementations, and NTS-KE
            // over SSH always derives with RFC 8915 § 5.1's context.
            if (!OverSSH &&
                CompliantAES128GCMSIVExporterContext &&
                OfferedAEADAlgorithms.Contains(AEADAlgorithms.AES_128_GCM_SIV))
            {
                records.Add(NTSKE_Record.CompliantAES128GCMSIVExporterContext());
            }

            // Where the keys may come from without a TLS exporter: the exporter of the SSH
            // connection first where this client holds it, and always the transport of option B,
            // which the white paper makes mandatory. A client behind OpenSSH's ssh -s holds no
            // exporter, and offers the transport alone.
            if (OverSSH)
                records.Add(OfferSSHExporter
                                ? NTSKE_Record.SSHKeyBindingRequest(SSHKeyBindingMethods.Exporter, SSHKeyBindingMethods.Transport)
                                : NTSKE_Record.SSHKeyBindingRequest(SSHKeyBindingMethods.Transport));

            if (RequestNTSPublicKeys)
                records.Add(NTSKE_Record.NTSRequestPublicKey());

            // The NTP server asked for, on both transports, before the end of the message.
            if (RequestedNTPServer is DomainName ntpServer)
                records.Add(new NTSKERecords.NTPv4ServerNegotiation(false, System.Text.Encoding.ASCII.GetBytes(ntpServer.Trimmed)));

            // draft-ietf-ntp-ntpv5-10 § 11: the draft, non-critical, ASCII, no trailing zeros.
            if (NTPv5 != NTPv5Support.Disabled)
                records.Add(new NTSKE_Record(false,
                                             (NTSKE_RecordTypes) NTPv5Draft.NTSKEDraftRecordType,
                                             NTPv5Draft.IdentificationBytes.ToArray()));

            records.Add(NTSKE_Record.EndOfMessage);

            return records.ToByteArray();

        }

        #endregion

        #region (private) BuildNTSRequest   (NTSKEResponse = null, UniqueId = null)

        /// <summary>
        /// Builds an NTP mode=3 request with minimal NTS EFs:
        ///   1) Unique ID (0104)
        ///   2) NTS Cookie (0204)
        ///   3) NTS Auth & Encrypted (0404) - with placeholder AEAD data
        /// </summary>
        private static NTPRequest BuildNTSRequest(NTSKE_Response?     NTSKEResponse           = null,
                                                  Byte[]?             Cookie                  = null,
                                                  Byte[]?             UniqueId                = null,
                                                  Byte[]?             Plaintext               = null,
                                                  SignedResponseMode  RequestSignedResponse   = SignedResponseMode.None,
                                                  UInt16              SignedResponseKeyId     = NTSRequestSignedResponseExtension.AnyKey,
                                                  UInt64?             TransmitTimestamp       = null,
                                                  UInt64?             OriginateTimestamp      = null,
                                                  UInt64?             ReceiveTimestamp        = null,
                                                  UInt16              CookiePlaceholderCount  = 0,
                                                  UInt16              CookiePlaceholderLength = 100,
                                                  UInt64              ReferenceTimestamp      = 0,
                                                  TimeProvider?       TimeProvider            = null)
        {

            // The caller normally supplies the transmit timestamp, having read the clock right
            // before the send; the clock is only read here when it does not, and then from the
            // given clock rather than the ambient one.
            var ntpPacket1  = new NTPRequest(
                                  OriginateTimestamp: OriginateTimestamp,
                                  ReferenceTimestamp: ReferenceTimestamp,
                                  ReceiveTimestamp:   ReceiveTimestamp,
                                  TransmitTimestamp:  TransmitTimestamp
                                                          ?? NTPPacket.GetCurrentNTPTimestamp(TimeProvider ?? System.TimeProvider.System)
                              );

            IEnumerable<NTPExtension> requestExtensions;

            if (NTSKEResponse is not null &&
                Cookie        is not null &&
                NTSKEResponse.C2SKey.Length > 0)
            {

                var extensions = new List<NTPExtension>(3 + CookiePlaceholderCount + (RequestSignedResponse != SignedResponseMode.None ? 1 : 0)) {
                                     NTPExtension.UniqueIdentifier(UniqueId),
                                     NTPExtension.NTSCookie(Cookie)
                                 };

                for (var i = 0; i < CookiePlaceholderCount; i++)
                    extensions.Add(NTPExtension.NTSCookiePlaceholder(CookiePlaceholderLength));

                if (RequestSignedResponse != SignedResponseMode.None)
                    extensions.Add(new NTSRequestSignedResponseExtension(SignedResponseKeyId));

                var adLength = 48;
                for (var i = 0; i < extensions.Count; i++)
                    adLength += extensions[i].Length;

                Byte[]? rentedAd = null;
                Span<Byte> adSpan = adLength <= 512
                                        ? stackalloc Byte[adLength]
                                        : (rentedAd = System.Buffers.ArrayPool<Byte>.Shared.Rent(adLength)).AsSpan(0, adLength);

                try
                {

                    ntpPacket1.WriteHeaderTo(adSpan);
                    var adOffset = 48;
                    for (var i = 0; i < extensions.Count; i++)
                    {
                        var ext = extensions[i];
                        ext.WriteTo(adSpan.Slice(adOffset, ext.Length));
                        adOffset += ext.Length;
                    }

                    // Basically this extension validates all data (NTP header + extensions) which came before it!
                    extensions.Add(
                        AuthenticatorAndEncryptedExtension.Create(
                            NTSKEResponse,
                            adSpan,
                            Plaintext.AsSpan()
                        )
                    );

                }
                finally
                {
                    if (rentedAd is not null)
                        System.Buffers.ArrayPool<Byte>.Shared.Return(rentedAd);
                }

                requestExtensions = extensions;

            }
            else
            {
                requestExtensions = [];
            }

            var ntpPacket = new NTPRequest(
                                ntpPacket1,
                                Extensions: requestExtensions
                            );

            return ntpPacket;

        }

        #endregion

        #region GetNTSKERecords (RequestNTSPublicKeys = false, Timeout = null, CancellationToken = default)

        /// <summary>
        /// Get NTS-KE records from the server and return a structured result.
        /// </summary>
        /// <param name="RequestNTSPublicKeys">Whether to request the public keys used for NTS response signing.</param>
        /// <param name="Timeout">An optional timeout.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        public async Task<NTSKEResult> GetNTSKERecords(Boolean            RequestNTSPublicKeys   = false,
                                                       TimeSpan?          Timeout                = null,
                                                       CancellationToken  CancellationToken      = default)
        {

            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);

            var timeout                  = Timeout ?? this.Timeout ?? DefaultTimeout;
            var totalStopwatch           = Stopwatch.StartNew();
            var resolvedIPAddresses      = Array.Empty<IPAddress>();
            var connectedIPAddress       = default(IPAddress);
            var dnsLookupDuration        = default(TimeSpan?);
            var tcpConnectDuration       = default(TimeSpan?);
            var tlsHandshakeDuration     = default(TimeSpan?);
            var ntsKEProtocolDuration    = default(TimeSpan?);

            NTSKE_TimingInfo TakeTimingInfoSnapshot()
                => new (
                       DNSLookupDuration:      dnsLookupDuration,
                       TCPConnectDuration:     tcpConnectDuration,
                       TLSHandshakeDuration:   tlsHandshakeDuration,
                       NTSKEProtocolDuration:  ntsKEProtocolDuration,
                       TotalDuration:          totalStopwatch.Elapsed,
                       ResolvedIPAddresses:    resolvedIPAddresses,
                       ConnectedIPAddress:     connectedIPAddress
                   );

            try
            {

                using var timeoutCTS = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
                timeoutCTS.CancelAfter(timeout);

                var dnsStopwatch     = Stopwatch.StartNew();

                // An NTS-KE host given as a bare IP address needs no lookup, and asking a
                // resolver for it would fail. NTPRemoteEndPointResolver already handles
                // literals for the UDP leg; this keeps the two legs consistent, so a server
                // can be addressed by IP throughout.
                IEnumerable<IPAddress> ipAddresses;

                if (HostIPAddress is { } hostIP)
                    ipAddresses = [ hostIP ];

                // DomainName renders as an FQDN, so the trailing root dot has to come off
                // before this can look like an address literal.
                else if (System.Net.IPAddress.TryParse(Hostname.ToString().TrimEnd('.').Trim('[', ']'), out var literalIPAddress))
                    ipAddresses = [ literalIPAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6
                                        ? IPv6Address.Parse(literalIPAddress.ToString())
                                        : IPv4Address.Parse(literalIPAddress.ToString()) ];

                // AAAA and A at once, and not waiting for a family that does not answer once the other has:
                // the Resolution Delay of RFC 8305 §3, so that a name server dropping one of the two queries
                // does not take the whole budget of the key exchange.
                else
                    ipAddresses = await NTPRemoteEndPointResolver.QueryIPAddressesToConnect(
                                            DNSClient,
                                            Hostname,
                                            this.IPVersionPreference,
                                            timeout,
                                            timeoutCTS.Token
                                        ).ConfigureAwait(false);

                resolvedIPAddresses  = this.IPVersionPreference switch {
                                           IPVersionPreference.IPv6Only    => [.. ipAddresses.Where  (ipAddress => ipAddress is IPv6Address        )],
                                           IPVersionPreference.IPv4Only    => [.. ipAddresses.Where  (ipAddress => ipAddress is IPv4Address        )],
                                           IPVersionPreference.PreferIPv4  => [.. ipAddresses.OrderBy(ipAddress => ipAddress is IPv4Address ? 0 : 1)],
                                           _                               => [.. ipAddresses.OrderBy(ipAddress => ipAddress is IPv6Address ? 0 : 1)]
                                       };
                dnsLookupDuration    = dnsStopwatch.Elapsed;

                if (resolvedIPAddresses.Length == 0)
                    return NTSKEResult.Failed(
                               $"No IP address found for {HostText}!",
                               NTSKEErrorCategory.DNS,
                               TakeTimingInfoSnapshot()
                           );

                var tcpStopwatch     = Stopwatch.StartNew();
                var lastException    = default(Exception);
                var tcpClient        = default(TcpClient);

                foreach (var ipAddress in resolvedIPAddresses)
                {

                    var candidate = new TcpClient() {
                                        ReceiveTimeout = (Int32) timeout.TotalMilliseconds,
                                        SendTimeout    = (Int32) timeout.TotalMilliseconds
                                    };

                    try
                    {

                        await candidate.ConnectAsync(
                                  ipAddress. ToDotNet(),
                                  NTSKE_Port.ToUInt16(),
                                  timeoutCTS.Token
                              ).ConfigureAwait(false);

                        tcpClient          = candidate;
                        connectedIPAddress = ipAddress;
                        break;

                    }
                    catch (Exception ex)
                    {
                        lastException = ex;
                        candidate.Dispose();
                    }

                }

                tcpConnectDuration = tcpStopwatch.Elapsed;

                if (tcpClient is null)
                    return NTSKEResult.Failed(
                               lastException?.Message ?? $"Could not connect to {HostText}:{NTSKE_Port}!",
                               NTSKEErrorCategory.TCPConnect,
                               TakeTimingInfoSnapshot()
                           );

                using (tcpClient)
                using (var networkStream = tcpClient.GetStream())
                {

                    var tlsClientProtocol  = new TlsClientProtocol(networkStream);
                    var certClock          = ReferenceEquals(TimeProvider, System.TimeProvider.System)
                                                 ? null
                                                 : TimeProvider;
                    var ntsTlsClient       = HostIPAddress is { } expectedIP
                                                 ? new NTSKE_TLSClient(RemoteCertificateValidator,
                                                                       expectedIP,
                                                                       certClock)
                                                 : new NTSKE_TLSClient(RemoteCertificateValidator,
                                                                       Hostname,
                                                                       certClock);

                    var tlsStopwatch       = Stopwatch.StartNew();
                    var tlsHandshakeTask   = Task.Run(
                                                 () => tlsClientProtocol.Connect(ntsTlsClient),
                                                 CancellationToken.None
                                             );

                    // The delay ends early when the caller cancels, since its token is linked to
                    // the caller's: that is no timeout, and a caller told one would take an
                    // interruption for a server that did not answer.
                    if (await Task.WhenAny(tlsHandshakeTask, Task.Delay(timeout, timeoutCTS.Token)).ConfigureAwait(false) != tlsHandshakeTask)
                        return CancellationToken.IsCancellationRequested
                                   ? NTSKEResult.Failed(
                                         "NTS-KE operation canceled.",
                                         NTSKEErrorCategory.Canceled,
                                         TakeTimingInfoSnapshot(),
                                         ntsTlsClient.TLSInfo
                                     )
                                   : NTSKEResult.Failed(
                                         "TLS handshake timed out.",
                                         NTSKEErrorCategory.TLSHandshake,
                                         TakeTimingInfoSnapshot(),
                                         ntsTlsClient.TLSInfo
                                     );

                    try
                    {
                        await tlsHandshakeTask.ConfigureAwait(false);
                    }
                    catch (Exception e)
                    {

                        // Categorised here rather than left to the message sniffing in
                        // NTSKEResult, which is a fallback for failures that arrive without
                        // context and had none for this one: a server offering only TLS 1.2
                        // produces "protocol_version(70)", which contains neither "handshake" nor
                        // "certificate" and so was reported as a bare exception. Only the timeout
                        // above was ever categorised, which is the one handshake failure that
                        // does not throw.
                        //
                        // The certificate is the exception worth separating, because a peer whose
                        // certificate this client will not accept is a different problem from one
                        // whose TLS it cannot speak — and the validator throws from inside
                        // NotifyServerCertificate, so both arrive here.
                        var certificateRejected = e is TlsFatalAlert alert &&
                                                  alert.AlertDescription is AlertDescription.bad_certificate
                                                                         or AlertDescription.unsupported_certificate
                                                                         or AlertDescription.certificate_revoked
                                                                         or AlertDescription.certificate_expired
                                                                         or AlertDescription.certificate_unknown
                                                                         or AlertDescription.unknown_ca;

                        return NTSKEResult.Failed(
                                   $"The TLS handshake failed: {e.Message}",
                                   certificateRejected
                                       ? NTSKEErrorCategory.TLSCertificate
                                       : NTSKEErrorCategory.TLSHandshake,
                                   TakeTimingInfoSnapshot(),
                                   ntsTlsClient.TLSInfo
                               );

                    }

                    tlsHandshakeDuration   = tlsStopwatch.Elapsed;

                    // Before a single record goes out, because the ALPN identifier is the only
                    // thing in the handshake that says the peer agreed to speak NTS-KE. RFC 8915
                    // § 3 makes the extension "integral to NTS" and REQUIRED for interoperability;
                    // a server that completes the handshake without selecting ntske/1 has agreed
                    // to nothing, and everything this client would do next — send records, read a
                    // reply, derive keys from the exporter — assumes it did.
                    //
                    // This used to be recorded and never read. It went unnoticed because no test
                    // could reach it: nothing in the conformance suite terminated TLS on this
                    // client's far side until there was a server that kept the request.
                    if (!ntsTlsClient.NTSKEApplicationProtocolSelected)
                    {

                        try
                        {
                            tlsClientProtocol.Close();
                        }
                        catch
                        { }

                        return NTSKEResult.Failed(
                                   $"The TLS handshake completed, but the server did not select the " +
                                   $"'{NTSKE_TLSClient.ApplicationProtocol}' application protocol " +
                                   $"({(ntsTlsClient.TLSInfo?.NegotiatedApplicationProtocol is String selected &&
                                        selected.IsNotNullOrEmpty()
                                            ? $"it selected '{selected}'"
                                            : "it selected none")}), " +
                                   $"so it has not agreed to speak NTS-KE.",
                                   NTSKEErrorCategory.TLSHandshake,
                                   TakeTimingInfoSnapshot(),
                                   ntsTlsClient.TLSInfo
                               );

                    }

                    var ntsKEStopwatch     = Stopwatch.StartNew();
                    var ntsKERequest       = BuildNTSKERequest(RequestNTSPublicKeys);
                    await tlsClientProtocol.Stream.WriteAsync(ntsKERequest, timeoutCTS.Token).ConfigureAwait(false);
                    await tlsClientProtocol.Stream.FlushAsync(              timeoutCTS.Token).ConfigureAwait(false);

                    var readResult         = await NTSKEMessageReader.ReadAsync(
                                                       tlsClientProtocol.Stream,
                                                       timeout,
                                                       MaxNTSKEResponseSize,
                                                       timeoutCTS.Token
                                                   ).ConfigureAwait(false);

                    ntsKEProtocolDuration  = ntsKEStopwatch.Elapsed;

                    if (readResult.ErrorMessage is not null)
                        return NTSKEResult.Failed(
                                   readResult.ErrorMessage,
                                   TakeTimingInfoSnapshot(),
                                   ntsTlsClient.TLSInfo
                               );

                    if (readResult.ResponseBytes is not null &&
                        readResult.ResponseBytes.Length > 0)
                    {

                        if (NTSKE_Record.TryParse(readResult.ResponseBytes, out var records, out var errorResponse))
                        {

                            if (!NTSKERecordValidator.ValidateServerResponse(records, out var validationError, out var validationErrorCategory, AcceptNTPv5: NTPv5 != NTPv5Support.Disabled))
                                return NTSKEResult.Failed(
                                           validationError ?? "Invalid NTS-KE response!",
                                           validationErrorCategory,
                                           TakeTimingInfoSnapshot(),
                                           ntsTlsClient.TLSInfo
                                       );

                            // Only now, because RFC 8915 § 5.1 puts the negotiated algorithm
                            // into the exporter context and its key length decides how much to
                            // ask for. Deriving at handshake time — as this used to — means
                            // deciding the algorithm before the server has said which one, and
                            // works exactly as long as there is only one.
                            var negotiation = new NTSKE_Response(records, [], []);
                            var negotiated  = negotiation.AEADAlgorithm;

                            // RFC 8915 § 4.1.5 lets a server "select among any of the client's
                            // offered choices" and ignore their order — but the choice is from
                            // that list, and nothing else is a choice at all.
                            //
                            // The validator has already established that this client can perform
                            // the algorithm, which is a different question and not enough on its
                            // own: OfferedAEADAlgorithms exists so that a deployment can have a
                            // policy about which primitives it will use, and a client that
                            // accepts whatever comes back has no such policy however it is
                            // configured.
                            if (!OfferedAEADAlgorithms.Contains(negotiated))
                            {

                                try
                                {
                                    tlsClientProtocol.Close();
                                }
                                catch
                                { }

                                return NTSKEResult.Failed(
                                           $"The server chose AEAD algorithm {negotiated.AsText()} " +
                                           $"({(UInt16) negotiated}), which this client did not offer " +
                                           $"({String.Join(", ", OfferedAEADAlgorithms.Select(algorithm => algorithm.AsText()))}).",
                                           NTSKEErrorCategory.UnsupportedAlgorithm,
                                           TakeTimingInfoSnapshot(),
                                           ntsTlsClient.TLSInfo
                                       );

                            }

                            try
                            {
                                // And whether the server echoed record 1024, which for
                                // AES-128-GCM-SIV decides which of the two exporter contexts in
                                // the wild both sides are about to use.
                                (C2S_Key, S2C_Key) = ntsTlsClient.KeysFor(
                                                         negotiated,
                                                         CompliantAES128GCMSIVExporterContext &&
                                                             negotiation.CompliantAES128GCMSIVExporterContext,
                                                         // The protocol picks the key pair; both come from the NTPv4 context.
                                                         negotiation.NextProtocol
                                                     );
                            }
                            catch (Exception e)
                            {
                                return NTSKEResult.Failed(
                                           $"The server chose AEAD algorithm {negotiated.AsText()}, which this " +
                                           $"client cannot use: {e.Message}",
                                           NTSKEErrorCategory.Protocol,
                                           TakeTimingInfoSnapshot(),
                                           ntsTlsClient.TLSInfo
                                       );
                            }
                            finally
                            {
                                try
                                {
                                    tlsClientProtocol.Close();
                                }
                                catch
                                { }
                            }

                            var ntsKEResponse = new NTSKE_Response(
                                                    records,
                                                    C2S_Key,
                                                    S2C_Key,
                                                    TakeTimingInfoSnapshot(),
                                                    ntsTlsClient.TLSInfo
                                                );

                            LastNTSKEResponse = ntsKEResponse;

                            return NTSKEResult.SuccessResult(ntsKEResponse);

                        }

                        return NTSKEResult.Failed(
                                   errorResponse ?? "Could not parse NTS-KE response!",
                                   NTSKEErrorCategory.Protocol,
                                   TakeTimingInfoSnapshot(),
                                   ntsTlsClient.TLSInfo
                               );

                    }

                    return NTSKEResult.Failed(
                               $"No response received from {Hostname}!",
                               NTSKEErrorCategory.Timeout,
                               TakeTimingInfoSnapshot(),
                               ntsTlsClient.TLSInfo
                           );

                }

            }
            catch (OperationCanceledException) when (!CancellationToken.IsCancellationRequested)
            {
                return NTSKEResult.Failed(
                           "NTS-KE operation timed out.",
                           NTSKEErrorCategory.Timeout,
                           TakeTimingInfoSnapshot()
                       );
            }
            catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
            {
                return NTSKEResult.Failed(
                           "NTS-KE operation canceled.",
                           NTSKEErrorCategory.Canceled,
                           TakeTimingInfoSnapshot()
                       );
            }
            catch (Exception ex)
            {
                return NTSKEResult.Failed(
                           ex.Message,
                           TakeTimingInfoSnapshot()
                       );
            }

        }

        #endregion

        #region GetNTSKERecordsOverSSH (SSHClient, RequestNTSPublicKeys = false, OfferSSHExporter = true, Timeout = null, CancellationToken = default)

        /// <summary>
        /// Get NTS-KE records over SSH instead of TLS: the subsystem
        /// <see cref="NTSKE_SSH.SubsystemName"/> of the white paper "NTS Key Establishment over
        /// SSH", with the exporter of the connection (option A) or the transported secret
        /// (option B), whichever the server selects.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The SSH connection is the caller's. Connecting, verifying the host key against a pin or
        /// an SSH CA, and logging in with the client's key all happen before this, and the trust
        /// placed in that host key is the trust in the cookies this returns. It is also what lets
        /// the key exchange run as one more channel of a connection that already carries OCPP
        /// (section 8.3 of the white paper), without a handshake of its own.
        /// </para>
        /// <para>
        /// The exporter is offered first, as section 4.5 of the white paper prefers it where both
        /// ends terminate SSH themselves, and the transport after it; with
        /// <paramref name="OfferSSHExporter"/> false the transport alone. Every exchange gets keys
        /// of its own either way, from the nonce or the secret the server sends with it, so a
        /// client may make as many on one connection as it likes.
        /// </para>
        /// <para>
        /// NTP afterwards is exactly as after a key exchange over TLS: the response carries the
        /// keys and the cookies, and <c>QueryTime</c> takes it as it is.
        /// </para>
        /// </remarks>
        /// <param name="SSHClient">An SSH connection to the NTS-KE server, authenticated in both directions.</param>
        /// <param name="RequestNTSPublicKeys">Whether to request the public keys used for NTS response signing.</param>
        /// <param name="OfferSSHExporter">Whether to offer the exporter of the connection (option A) before the transport (option B).</param>
        /// <param name="Timeout">An optional timeout.</param>
        /// <param name="CancellationToken">An optional cancellation token.</param>
        public async Task<NTSKEResult> GetNTSKERecordsOverSSH(SSHClient          SSHClient,
                                                              Boolean            RequestNTSPublicKeys   = false,
                                                              Boolean            OfferSSHExporter       = true,
                                                              TimeSpan?          Timeout                = null,
                                                              CancellationToken  CancellationToken      = default)
        {

            var timeout                = Timeout ?? this.Timeout ?? DefaultTimeout;
            var totalStopwatch         = Stopwatch.StartNew();
            var ntsKEProtocolDuration  = default(TimeSpan?);

            // No DNS, no TCP and no TLS of its own: the SSH connection was there before.
            NTSKE_TimingInfo TakeTimingInfoSnapshot()
                => new (
                       NTSKEProtocolDuration:  ntsKEProtocolDuration,
                       TotalDuration:          totalStopwatch.Elapsed
                   );

            try
            {

                using var timeoutCTS = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
                timeoutCTS.CancelAfter(timeout);

                var ntsKEStopwatch = Stopwatch.StartNew();

                SshMuxChannel channel;

                try
                {
                    channel = await SSHClient.OpenSubsystem(
                                        NTSKE_SSH.SubsystemName,
                                        timeoutCTS.Token
                                    ).ConfigureAwait(false);
                }
                catch (SshWireException e)
                {

                    // Section 3.2 of the white paper: a client whose subsystem request is refused
                    // gives up, and never falls back to another transport in silence — that would
                    // trade the host key it pinned for whatever the other transport trusts.
                    return NTSKEResult.Failed(
                               $"The SSH server refused the subsystem '{NTSKE_SSH.SubsystemName}': {e.Message}",
                               NTSKEErrorCategory.SSHSubsystem,
                               TakeTimingInfoSnapshot()
                           );

                }

                try
                {

                    await channel.SendDataAsync(
                              BuildNTSKERequest(RequestNTSPublicKeys, OverSSH: true, OfferSSHExporter: OfferSSHExporter),
                              timeoutCTS.Token
                          ).ConfigureAwait(false);

                    // The records delimit themselves by their lengths, just as over TLS, so the
                    // same reader serves: the channel is a byte stream like any other.
                    var readResult = await NTSKEMessageReader.ReadAsync(
                                               channel.Input,
                                               timeout,
                                               MaxNTSKEResponseSize,
                                               timeoutCTS.Token
                                           ).ConfigureAwait(false);

                    ntsKEProtocolDuration = ntsKEStopwatch.Elapsed;

                    if (readResult.ErrorMessage is not null)
                        return NTSKEResult.Failed(
                                   readResult.ErrorMessage,
                                   TakeTimingInfoSnapshot()
                               );

                    if (readResult.ResponseBytes is null ||
                        readResult.ResponseBytes.Length == 0)
                        return NTSKEResult.Failed(
                                   "No NTS-KE response received over SSH!",
                                   NTSKEErrorCategory.Timeout,
                                   TakeTimingInfoSnapshot()
                               );

                    if (!NTSKE_Record.TryParse(readResult.ResponseBytes, out var records, out var errorResponse))
                        return NTSKEResult.Failed(
                                   errorResponse ?? "Could not parse NTS-KE response!",
                                   NTSKEErrorCategory.Protocol,
                                   TakeTimingInfoSnapshot()
                               );

                    if (!NTSKERecordValidator.ValidateServerResponse(records, out var validationError, out var validationErrorCategory, OverSSH: true, AcceptNTPv5: NTPv5 != NTPv5Support.Disabled))
                        return NTSKEResult.Failed(
                                   validationError ?? "Invalid NTS-KE response!",
                                   validationErrorCategory,
                                   TakeTimingInfoSnapshot()
                               );

                    // The choice is from the offered list, as over TLS — see GetNTSKERecords.
                    var negotiated = new NTSKE_Response(records, [], []).AEADAlgorithm;

                    if (!OfferedAEADAlgorithms.Contains(negotiated))
                        return NTSKEResult.Failed(
                                   $"The server chose AEAD algorithm {negotiated.AsText()} " +
                                   $"({(UInt16) negotiated}), which this client did not offer " +
                                   $"({String.Join(", ", OfferedAEADAlgorithms.Select(algorithm => algorithm.AsText()))}).",
                                   NTSKEErrorCategory.UnsupportedAlgorithm,
                                   TakeTimingInfoSnapshot()
                               );

                    // The validator has made sure that there is exactly one.
                    var keyBinding = records.OfType<NTSKERecords.SSHKeyBinding>().Single();

                    if (!keyBinding.TryGetSelection(out var method, out var methodData, out var selectionError))
                        return NTSKEResult.Failed(
                                   selectionError,
                                   NTSKEErrorCategory.Protocol,
                                   TakeTimingInfoSnapshot()
                               );

                    if (method == SSHKeyBindingMethods.Exporter && !OfferSSHExporter)
                        return NTSKEResult.Failed(
                                   $"The server selected the SSH Key Binding method {method} (0x{(UInt16) method:x4}), " +
                                   $"which this client did not offer.",
                                   NTSKEErrorCategory.Protocol,
                                   TakeTimingInfoSnapshot()
                               );

                    // Always § 5.1's context over SSH, which record 1024 does not change. The
                    // exporter of the connection with the nonce of this exchange, or the secret.
                    (C2S_Key, S2C_Key) = NTSKE_ExportedKeys.ExportAll(method == SSHKeyBindingMethods.Exporter
                                                                          ? NTSKE_ExportedKeys.SSHExporter(SSHClient.Exporter, methodData)
                                                                          : NTSKE_ExportedKeys.TransportedSecretExporter(methodData)).
                                                            For(negotiated,
                                                                CompliantExporterContext:  true,
                                                                NextProtocol:              new NTSKE_Response(records, [], []).NextProtocol);

                    var ntsKEResponse = new NTSKE_Response(
                                            records,
                                            C2S_Key,
                                            S2C_Key,
                                            TakeTimingInfoSnapshot()
                                        );

                    LastNTSKEResponse = ntsKEResponse;

                    return NTSKEResult.SuccessResult(ntsKEResponse);

                }
                finally
                {
                    try
                    {
                        await channel.CloseAsync(CancellationToken.None).ConfigureAwait(false);
                    }
                    catch
                    { }
                }

            }
            catch (OperationCanceledException) when (!CancellationToken.IsCancellationRequested)
            {
                return NTSKEResult.Failed(
                           "NTS-KE operation over SSH timed out.",
                           NTSKEErrorCategory.Timeout,
                           TakeTimingInfoSnapshot()
                       );
            }
            catch (OperationCanceledException) when (CancellationToken.IsCancellationRequested)
            {
                return NTSKEResult.Failed(
                           "NTS-KE operation over SSH canceled.",
                           NTSKEErrorCategory.Canceled,
                           TakeTimingInfoSnapshot()
                       );
            }
            catch (Exception ex)
            {
                return NTSKEResult.Failed(
                           ex.Message,
                           TakeTimingInfoSnapshot()
                       );
            }

        }

        #endregion


        #region (private) CreateCookiePoolDiagnosticsLocked()

        private NTSCookiePoolDiagnostics CreateCookiePoolDiagnosticsLocked()

            => new (
                   cookieQueue.Count,
                   CookiePoolPolicy.MaxCookiePoolSize,
                   CookiePoolPolicy.LowWatermark,
                   seededCookieCount,
                   cookiesReceived,
                   cookiesConsumed,
                   droppedCookieCount
               );

        #endregion

        #region (private) AddReceivedCookies(Cookies)

        private void AddReceivedCookies(IEnumerable<Byte[]> Cookies)
        {

            lock (cookieLock)
                AddCookiesLocked(Cookies, IsSeeded: false);

        }

        #endregion

        #region (private) AddCookiesLocked(Cookies, IsSeeded)

        private void AddCookiesLocked(IEnumerable<Byte[]>  Cookies,
                                      Boolean              IsSeeded)
        {

            foreach (var cookie in Cookies)
            {

                var cookieId = Convert.ToBase64String(cookie);

                if (!IsSeeded)
                    cookiesReceived++;

                if (!FitsIntoARequest(cookie) ||
                    cookieQueue.Count >= CookiePoolPolicy.MaxCookiePoolSize ||
                    !knownCookies.Add(cookieId))
                {
                    droppedCookieCount++;
                    continue;
                }

                cookieQueue.Enqueue(cookie);

                if (IsSeeded)
                    seededCookieCount++;

            }

        }

        #endregion

        #region (private) FitsIntoARequest(Cookie)

        /// <summary>
        /// Whether a request can carry the cookie at all.
        /// </summary>
        /// <remarks>
        /// A cookie is opaque to the client (RFC 8915, section 6), but it travels in an extension
        /// field, and one of NTPv4 has at least 12 octets of value (RFC 7822, section 7.5). A
        /// cookie that no request can be built with was never spent, so it went back to the pool
        /// and failed the next query as well: a pool of nothing else failed for good, as it was
        /// never empty and so never negotiated again. NTPv5 has no such minimum.
        /// </remarks>
        private Boolean FitsIntoARequest(Byte[] Cookie)

            => Cookie.Length >= (activeCookiePoolResponse is null || AgreesToNTPv4(activeCookiePoolResponse) ? 12 : 1) &&
               Cookie.Length <= UInt16.MaxValue - 7;

        #endregion

        #region (private) AddCookies(Cookies)

        private void AddCookies(IEnumerable<Byte[]> Cookies)
        {

            AddReceivedCookies(Cookies);

        }

        #endregion

        #region SeedCookies(NTSKEResponse)

        /// <summary>
        /// Seed the local cookie pool from an NTS-KE response.
        /// Already seeded responses are ignored.
        /// </summary>
        public void SeedCookies(NTSKE_Response NTSKEResponse)
        {

            lock (cookieLock)
                SeedLocked(NTSKEResponse);

        }

        #endregion

        #region (private) SeedLocked(NTSKEResponse)

        /// <summary>
        /// Take the cookies of a key exchange into the pool, retiring whatever
        /// is already queued when it came from an earlier one.
        /// </summary>
        /// <remarks>
        /// <para>
        /// A cookie is not a bearer token that stands on its own: the server
        /// decrypts it to recover the C2S and S2C keys of the exchange that
        /// issued it, and checks the request against those. Cookie and keys are
        /// therefore one thing, and the pool can only ever hold the generation
        /// whose keys the next request will be sealed under. A new exchange
        /// does not make the queued cookies surplus, it makes them unusable,
        /// and spending one earns a Kiss-o'-Death 'NTSN' - the same answer a
        /// server gives to a replayed cookie, which is what it looks like from
        /// there. <see cref="RenegotiateExhaustedPool"/> has the note for this
        /// same pairing seen from the other side.
        /// </para>
        /// <para>
        /// That a caller runs its own key exchange on a client that has been
        /// used before is the ordinary case rather than the odd one - it is
        /// what any "synchronise now" does - so this is where the generations
        /// have to be kept apart. The symptom otherwise is the worst kind: the
        /// first exchange on a fresh client works, and every one after it is
        /// NAKed.
        /// </para>
        /// <para>
        /// A response already seeded is ignored, because its cookies are single
        /// use and seeding it again would put spent ones back.
        /// </para>
        /// </remarks>
        private void SeedLocked(NTSKE_Response NTSKEResponse)
        {

            if (!seededNTSKEResponses.Add(NTSKEResponse))
                return;

            RetirePoolLocked();

            activeCookiePoolResponse = NTSKEResponse;
            AddCookiesLocked(NTSKEResponse.Cookies, IsSeeded: true);

        }

        #endregion

        #region (private) RetirePoolLocked()

        /// <summary>
        /// Drop every queued cookie, counted as dropped because they were never
        /// spent and now never can be.
        /// </summary>
        /// <remarks>
        /// Worth counting rather than quietly discarding: a client that keeps
        /// retiring cookies is one whose caller runs a key exchange per
        /// request, which works but pays a TLS handshake every time and throws
        /// away all but one cookie of every batch.
        /// </remarks>
        private void RetirePoolLocked()
        {

            droppedCookieCount += cookieQueue.Count;

            cookieQueue. Clear();
            knownCookies.Clear();

        }

        #endregion

        #region (private) RetireOnNTSNAK(Response, Request)

        /// <summary>
        /// Throw the pool away when the server said the cookie was no good.
        /// </summary>
        /// <remarks>
        /// <para>
        /// RFC 8915 section 5.7: a client that receives an NTS NAK "SHOULD discard all cookies
        /// and AEAD keys associated with the server and initiate a fresh NTS-KE handshake". The
        /// reason is that a NAK says the cookie could not be unwrapped - the server has rotated
        /// the key it was sealed with, or it came from an exchange the server no longer holds -
        /// and every other cookie in the pool was issued by the same exchange, so they are all
        /// equally dead.
        /// </para>
        /// <para>
        /// This is <see cref="NTPKissAction.RenegotiateNTS"/> carried out. Emptying the pool is
        /// the whole of it: an exchange is run when there is nothing left to spend, so a pool
        /// that empties here is a handshake on the next query - and a client that did not empty
        /// it would never run one again, because the cookies that cannot work are exactly what
        /// keeps it looking full.
        /// </para>
        /// <para>
        /// The kiss is read with the request beside it, so a forged packet claiming to be a NAK
        /// cannot empty the pool of a client that never sent the request it answers.
        /// </para>
        /// </remarks>
        private void RetireOnNTSNAK(NTPPacket? Response,
                                    NTPPacket? Request)
        {

            if (Response is null ||
               !NTPKissOfDeath.TryRead(Response, Request, out var kiss) ||
                kiss.Action != NTPKissAction.RenegotiateNTS)
            {
                return;
            }

            lock (cookieLock)
                RetirePoolLocked();

        }

        #endregion

        #region (private) TryTakeCookie(NTSKEResponse, out Cookie)

        private Boolean TryTakeCookie(NTSKE_Response? NTSKEResponse,
                                      out Byte[]?     Cookie)

            => TryTakeCookieWithGeneration(NTSKEResponse, out Cookie, out _);

        private Boolean TryTakeCookieWithGeneration(NTSKE_Response?      NTSKEResponse,
                                                    out Byte[]?          Cookie,
                                                    out NTSKE_Response?  PoolResponse)
        {

            lock (cookieLock)
            {

                if (NTSKEResponse is not null)
                    SeedLocked(NTSKEResponse);

                if (cookieQueue.TryDequeue(out Cookie))
                {
                    knownCookies.Remove(Convert.ToBase64String(Cookie));
                    cookiesConsumed++;
                    PoolResponse = activeCookiePoolResponse ?? NTSKEResponse;
                    return true;
                }

            }

            Cookie       = null;
            PoolResponse = null;
            return false;

        }

        private void ReturnUnusedCookie(NTSKE_Response?  PoolResponse,
                                        Byte[]?          Cookie)
        {

            if (Cookie is null || Cookie.Length == 0)
                return;

            lock (cookieLock)
            {

                if (PoolResponse is not null &&
                    activeCookiePoolResponse is not null &&
                    !ReferenceEquals(activeCookiePoolResponse, PoolResponse))
                {
                    return;
                }

                var key = Convert.ToBase64String(Cookie);
                if (knownCookies.Add(key))
                {
                    cookieQueue.Enqueue(Cookie);
                    if (cookiesConsumed > 0)
                        cookiesConsumed--;
                }

            }

        }

        private static Boolean EndpointsMatch(System.Net.IPEndPoint  Received,
                                              System.Net.IPEndPoint  Expected)
        {

            if (Received.Port != Expected.Port)
                return false;

            var receivedAddr = Received.Address.IsIPv4MappedToIPv6 ? Received.Address.MapToIPv4() : Received.Address;
            var expectedAddr = Expected.Address.IsIPv4MappedToIPv6 ? Expected.Address.MapToIPv4() : Expected.Address;

            return receivedAddr.Equals(expectedAddr);

        }

        #endregion

        #region (private) RenegotiateExhaustedPool(CancellationToken)

        /// <summary>
        /// Run the key exchange again because the cookie pool is empty, unless the policy says
        /// not to or the last one was too recent.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The clock is read and the attempt recorded <em>before</em> the handshake, not after.
        /// A key exchange that fails is exactly the one a caller in a loop would retry hardest,
        /// and rate limiting that only counted successes would not limit that case at all.
        /// </para>
        /// <para>
        /// Returns the new response rather than storing it and letting the caller find it,
        /// because the caller has to use it: the cookies it brought and the keys it derived are
        /// one thing, and the request being built is about to need both.
        /// </para>
        /// </remarks>
        private async Task<NTSKE_Response?> RenegotiateExhaustedPool(Boolean            RequestNTSPublicKeys,
                                                                     CancellationToken  CancellationToken)
        {

            if (!CookiePoolPolicy.RenegotiateWhenExhausted)
                return null;

            Task<NTSKE_Response?>? sharedTask;
            var startedHere = false;

            lock (renegotiationLock)
            {

                if (inFlightRenegotiation is not null)
                {
                    sharedTask = inFlightRenegotiation;
                }
                else
                {

                    var now = TimeProvider.GetUtcNow();

                    if (lastAutomaticKeyExchange.HasValue &&
                        now - lastAutomaticKeyExchange.Value < CookiePoolPolicy.MinimumRenegotiationInterval)
                    {
                        return null;
                    }

                    lastAutomaticKeyExchange = now;
                    startedHere              = true;
                    Interlocked.Increment(ref automaticKeyExchanges);

                    sharedTask               = RunAutomaticKeyExchangeAsync(RequestNTSPublicKeys, CancellationToken);
                    inFlightRenegotiation    = sharedTask;

                }

            }

            try
            {
                return startedHere
                           ? await sharedTask.ConfigureAwait(false)
                           : await sharedTask.WaitAsync(CancellationToken).ConfigureAwait(false);
            }
            finally
            {
                if (startedHere)
                {
                    lock (renegotiationLock)
                    {
                        if (ReferenceEquals(inFlightRenegotiation, sharedTask))
                            inFlightRenegotiation = null;
                    }
                }
            }

        }

        private async Task<NTSKE_Response?> RunAutomaticKeyExchangeAsync(Boolean            RequestNTSPublicKeys,
                                                                         CancellationToken  CancellationToken)
        {

            var result = await GetNTSKERecords(
                                   RequestNTSPublicKeys:  RequestNTSPublicKeys,
                                   CancellationToken:     CancellationToken
                               ).ConfigureAwait(false);

            return result.Success
                       ? result.Response
                       : null;

        }

        #endregion

        #region (private) CalculateCookiePlaceholderCount()

        private UInt16 CalculateCookiePlaceholderCount()
        {

            lock (cookieLock)
            {

                var missingCookies = CookiePoolPolicy.TargetCookieCount - cookieQueue.Count - 1;
                return (UInt16) Math.Clamp(
                                    missingCookies,
                                    0,
                                    CookiePoolPolicy.MaxPlaceholders
                                );

            }

        }

        #endregion

        #region (private) AddCookies(NTPResponse)

        private void AddCookies(NTPResponse NTPResponse)
        {

            AddCookies(
                NTPResponse.Extensions.
                    OfType<NTSCookieExtension>().
                    Where(cookieExtension => cookieExtension.Encrypted).
                    Select(cookieExtension => cookieExtension.Value)
            );

        }

        #endregion

        #region (private) TryRememberAcceptedResponse(Response, RemoteDescription)

        private Boolean TryRememberAcceptedResponse(NTPResponse Response,
                                                    String      RemoteDescription)
        {

            if (!Response.TransmitTimestamp.HasValue)
                return true;

            var fingerprint = $"{RemoteDescription}|{Response.TransmitTimestamp.Value:X16}";

            lock (responseHistoryLock)
            {

                if (!recentResponses.Add(fingerprint))
                    return false;

                recentResponseQueue.Enqueue(fingerprint);

                while (recentResponseQueue.Count > MaxRecentResponses &&
                       recentResponseQueue.TryDequeue(out var oldFingerprint))
                {
                    recentResponses.Remove(oldFingerprint);
                }

                return true;

            }

        }

        #endregion


        #region (private) ReceiveBuffer

        /// <summary>
        /// The largest datagram there is, so that none is ever cut short on arrival.
        /// </summary>
        private const Int32 MaxUDPDatagramSize = 65536;

        /// <summary>
        /// A buffer to receive datagrams into, borrowed for one query and given back after it.
        /// </summary>
        /// <remarks>
        /// A UdpClient made one of these 64 kilobytes for itself, and a query made a UdpClient:
        /// four fifths of everything a query allocated was a buffer of which an NTP response
        /// fills a few hundred bytes. It is still as large, because a smaller one would have
        /// a datagram that does not fit fail the receive, and with it the query, for anyone
        /// who can reach the socket.
        /// </remarks>
        private readonly struct ReceiveBuffer() : IDisposable
        {

            public Byte[] Bytes { get; } = ArrayPool<Byte>.Shared.Rent(MaxUDPDatagramSize);

            public void Dispose()
                => ArrayPool<Byte>.Shared.Return(Bytes);

        }

        #endregion

        #region (private static) ReceiveResponseAsync(UDPSocket, Buffer, Timeout, OverSSH, CancellationToken)

        /// <summary>
        /// The next response: from the channel of NTP over SSH where there is one, and otherwise
        /// from the socket.
        /// </summary>
        private static Task<(UdpReceiveResult? Result, Boolean TimedOut)>

            ReceiveResponseAsync(Socket?             UDPSocket,
                                 Byte[]              Buffer,
                                 TimeSpan            Timeout,
                                 NTPOverSSHChannel?  OverSSH,
                                 CancellationToken   CancellationToken)

            => OverSSH is not null
                   ? OverSSH.ReceiveAsync(Timeout, CancellationToken)
                   : ReceiveUdpResponseAsync(UDPSocket!, Buffer, Timeout, CancellationToken);

        #endregion

        #region (private static) ReceiveUdpResponseAsync(UDPSocket, Buffer, Timeout, CancellationToken)

        private static readonly System.Net.IPEndPoint anyIPv4EndPoint = new (System.Net.IPAddress.Any,     0);
        private static readonly System.Net.IPEndPoint anyIPv6EndPoint = new (System.Net.IPAddress.IPv6Any, 0);

        /// <summary>
        /// Receive one datagram into the given buffer, and hand it out in its own length.
        /// </summary>
        private static async Task<(UdpReceiveResult? Result, Boolean TimedOut)>

            ReceiveUdpResponseAsync(Socket              UDPSocket,
                                    Byte[]              Buffer,
                                    TimeSpan            Timeout,
                                    CancellationToken   CancellationToken)

        {

            using var timeoutCTS = CancellationTokenSource.CreateLinkedTokenSource(CancellationToken);
            timeoutCTS.CancelAfter(Timeout);

            try
            {

                var received = await UDPSocket.ReceiveFromAsync(
                                         Buffer.AsMemory(),
                                         SocketFlags.None,
                                         UDPSocket.AddressFamily == AddressFamily.InterNetworkV6
                                             ? anyIPv6EndPoint
                                             : anyIPv4EndPoint,
                                         timeoutCTS.Token
                                     ).ConfigureAwait(false);

                return (
                    new UdpReceiveResult(
                        Buffer.AsSpan(0, received.ReceivedBytes).ToArray(),
                        (System.Net.IPEndPoint) received.RemoteEndPoint
                    ),
                    false
                );

            }
            catch (OperationCanceledException) when (!CancellationToken.IsCancellationRequested)
            {
                return (null, true);
            }

        }

        #endregion

        #region (private static) ResolveBySystemAsync(Hostname, Port, CancellationToken)

        /// <summary>
        /// Resolve a host through the operating system resolver honoring <see cref="IPVersionPreference"/>:
        /// where a request goes when this client's own resolver found none.
        /// </summary>
        private static async Task<System.Net.IPEndPoint> ResolveBySystemAsync(String               Hostname,
                                                                              IPPort               Port,
                                                                              IPVersionPreference  IPVersionPreference,
                                                                              CancellationToken    CancellationToken)
        {

            var trimmed = Hostname.Trim('[', ']').TrimEnd('.');

            if (System.Net.IPAddress.TryParse(trimmed, out var literal))
            {
                var allowed = IPVersionPreference switch {
                                  IPVersionPreference.IPv4Only => literal.AddressFamily == AddressFamily.InterNetwork,
                                  IPVersionPreference.IPv6Only => literal.AddressFamily == AddressFamily.InterNetworkV6,
                                  _                            => true
                              };

                if (!allowed)
                    throw new SocketException((Int32) SocketError.HostNotFound);

                return new System.Net.IPEndPoint(literal, Port.ToInt32());
            }

            var ipAddresses = await System.Net.Dns.GetHostAddressesAsync(
                                        trimmed,
                                        CancellationToken
                                    ).ConfigureAwait(false);

            var selected = (IPVersionPreference switch {
                                IPVersionPreference.IPv4Only   => ipAddresses.Where  (ip => ip.AddressFamily == AddressFamily.InterNetwork),
                                IPVersionPreference.IPv6Only   => ipAddresses.Where  (ip => ip.AddressFamily == AddressFamily.InterNetworkV6),
                                IPVersionPreference.PreferIPv4 => ipAddresses.OrderBy(ip => ip.AddressFamily == AddressFamily.InterNetwork   ? 0 : 1),
                                _                              => ipAddresses.OrderBy(ip => ip.AddressFamily == AddressFamily.InterNetworkV6 ? 0 : 1)
                            }).FirstOrDefault();

            if (selected is null)
                throw new SocketException((Int32) SocketError.HostNotFound);

            return new System.Net.IPEndPoint(selected, Port.ToInt32());

        }

        #endregion

        #region (private static) VerifySignature(Response, NTSKEResponse, SignedResponseMode)

        /// <summary>
        /// Check the signature of a response that has otherwise been accepted against the
        /// public keys the key exchange named.
        /// </summary>
        /// <remarks>
        /// Against those keys and no others: they came over the authenticated key exchange,
        /// which is what ties them to the server that was asked.
        ///
        /// A key has to have been valid at the time the response gives, not at the time
        /// this machine believes it is: the response is asked for because that belief may
        /// be wrong, and its transmit timestamp is under the NTS authenticator. It is
        /// also the time the signature vouches for.
        /// </remarks>
        /// <param name="Response">The accepted response.</param>
        /// <param name="NTSKEResponse">The key exchange the query was made with.</param>
        /// <param name="SignedResponseMode">Whether, and how, a signed response was asked for.</param>
        /// <param name="RequestedKeyId">The id of the key that was asked for, or AnyKey.</param>
        /// <param name="TimeProvider">The clock the era of the response's timestamp is resolved against.</param>
        private static (NTSSignatureVerification Verification, UInt16? KeyId)

            VerifySignature(NTPPacket           Response,
                            NTSKE_Response?     NTSKEResponse,
                            SignedResponseMode  SignedResponseMode,
                            UInt16              RequestedKeyId,
                            TimeProvider        TimeProvider)

        {

            if (SignedResponseMode == SignedResponseMode.None)
                return (NTSSignatureVerification.NotRequested, null);

            if (Response.NTSSignedResponse() is not NTSSignedResponseExtension signature)
                return (NTSSignatureVerification.NotSigned, null);

            PublicKey? publicKey = null;

            try
            {
                publicKey = NTSKEResponse?.PublicKeys.FirstOrDefault(key => key.Id == signature.KeyId);
            }
            catch
            {
                // A public key record that cannot be read names no key.
            }

            // Not the key that was asked for. Whatever it is the signature of, it is not
            // the proof the caller wanted, and is not looked at any further.
            if (RequestedKeyId != NTSRequestSignedResponseExtension.AnyKey &&
                RequestedKeyId != signature.KeyId)
            {
                return (NTSSignatureVerification.WrongKey, signature.KeyId);
            }

            if (publicKey is null)
                return (NTSSignatureVerification.UnknownKey, signature.KeyId);

            if (!signature.Verify(Response, publicKey))
                return (NTSSignatureVerification.Invalid, signature.KeyId);

            var signedAt = new DateTimeOffset(
                               NTPPacket.NTPTimestampToDateTime(Response.TransmitTimestamp ?? 0, TimeProvider),
                               TimeSpan.Zero
                           );

            return (publicKey.IsValidAt(signedAt)
                        ? NTSSignatureVerification.Verified
                        : NTSSignatureVerification.KeyNotValid,
                    signature.KeyId);

        }

        #endregion

        #region (private static) SignatureFailure(Verification, KeyId, RequestedKeyId, What)

        /// <summary>
        /// Why a signature fails the query it was asked for by, or null where it does not.
        /// </summary>
        /// <remarks>
        /// A signature that is wrong fails it, whoever asked: not the named key's, or of a
        /// key that was not valid. Whoever asked for one key in particular is failed by
        /// anything but that key's word as well - a signature of another key, or of a key
        /// by that number which the key exchange did not name and nothing can be checked
        /// against. Naming a key says that no other proof will do.
        ///
        /// Asked for no key in particular, a signature of a key the key exchange did not
        /// name is reported and the query stands, and so does a response without any: the
        /// time is still one the NTS authenticator vouches for.
        /// </remarks>
        /// <param name="Verification">What became of the signature.</param>
        /// <param name="KeyId">The id of the key the response is signed with.</param>
        /// <param name="RequestedKeyId">The id of the key that was asked for, or AnyKey.</param>
        /// <param name="What">The response, as the message calls it.</param>
        private static String? SignatureFailure(NTSSignatureVerification  Verification,
                                                UInt16?                   KeyId,
                                                UInt16                    RequestedKeyId,
                                                String                    What)

            => Verification switch {

                   NTSSignatureVerification.Invalid
                       => $"The signature of the {What} is not the one of the public key {KeyId} the key exchange named!",

                   NTSSignatureVerification.KeyNotValid
                       => $"The {What} is signed with the public key {KeyId}, which was not valid at the time it gives!",

                   NTSSignatureVerification.WrongKey
                       => $"The {What} is signed with the public key {KeyId}, and not with the public key {RequestedKeyId} that was asked for!",

                   NTSSignatureVerification.UnknownKey when RequestedKeyId != NTSRequestSignedResponseExtension.AnyKey
                       => $"The {What} is signed with the public key {KeyId} that was asked for, and the key exchange named no such key!",

                   _   => null

               };

        #endregion

        #region QueryTime (Timeout = null, NTSKEResponse = null, SignedResponseMode = None, SignedResponseKeyId = AnyKey, ...)

        /// <summary>
        /// Sends a single NTS-authenticated NTP request and returns a structured result.
        /// </summary>
        /// <param name="SignedResponseMode">
        /// Whether to ask for a signed response. Where one is asked for, its signature is
        /// checked here against the public keys of <paramref name="NTSKEResponse"/>, and
        /// <see cref="NTSQueryResult.SignatureVerification"/> says what came of it. A
        /// signature that is not the named key's fails the query, and so does one of a key
        /// that was not valid at the time the response gives.
        /// </param>
        /// <param name="SignedResponseKeyId">
        /// The id of the key the response is to be signed with, as the key exchange named it;
        /// <see cref="NTSRequestSignedResponseExtension.AnyKey"/> leaves the choice to the
        /// server. A response signed with another key than the one asked for fails the query,
        /// as <see cref="NTSSignatureVerification.WrongKey"/>, and so does one signed with
        /// that key where the key exchange did not name it: whoever names a key wants that
        /// key's word, checked.
        /// </param>
        /// <param name="NTPServer">
        /// Which of the servers the key exchange named to send this request to,
        /// to the exclusion of the others; null takes them in the order they
        /// were named.
        /// </param>
        /// <remarks>
        /// Naming one is how each of several negotiated servers can be reached
        /// in its own right - without it only the first that resolves is ever
        /// asked, so a fault in the second is invisible.
        ///
        /// It can only name one this exchange actually offered. RFC 8915
        /// section 4.1.7 says the negotiated server is the one "that will
        /// accept the supplied cookies", and a cookie is spent by sending it:
        /// pointing it at a server holding different master keys wastes it and
        /// reports the resulting NAK against the wrong machine.
        /// </remarks>
        /// <param name="AdvertiseNTPv5">
        /// Put the negotiation magic of draft-ietf-ntp-ntpv5-10 § 12 in the reference timestamp
        /// of a plain request, so that a server supporting NTPv5 echoes it; see
        /// <see cref="NTSQueryResult.ServerAdvertisesNTPv5"/>. Ignored under NTS, where the key
        /// exchange negotiates the version.
        /// </param>
        public Task<NTSQueryResult> QueryTime(TimeSpan?           Timeout               = null,
                                              NTSKE_Response?     NTSKEResponse         = null,
                                              SignedResponseMode  SignedResponseMode    = SignedResponseMode.None,
                                              UInt16              SignedResponseKeyId   = NTSRequestSignedResponseExtension.AnyKey,
                                              String?             NTPServer             = null,
                                              Boolean             AdvertiseNTPv5        = false,
                                              CancellationToken   CancellationToken     = default)

            => QueryTimeCore(Timeout,
                             NTSKEResponse,
                             SignedResponseMode,
                             SignedResponseKeyId,
                             NTPServer,
                             AdvertiseNTPv5,
                             OverSSH: null,
                             CancellationToken);


        /// <summary>
        /// Sends a single NTPv4 request over SSH instead of UDP, on a channel of NTP over SSH
        /// (section 10 of the white paper "NTS Key Establishment over SSH"), and returns what
        /// came of it, exactly as <see cref="QueryTime"/> does on UDP.
        /// </summary>
        /// <remarks>
        /// <para>
        /// No NTS: the channel authenticates the server by its host key and protects every
        /// message, as NTS would. A response is matched to its request by its origin timestamp,
        /// as on UDP, and one for an earlier request is passed over (section 10.4).
        /// </para>
        /// <para>
        /// The channel stays open for the next query. One that has ended fails the query, and
        /// nothing is sent over UDP in its place (section 10.7).
        /// </para>
        /// </remarks>
        /// <param name="Channel">An open channel of NTP over SSH to the server.</param>
        /// <param name="Timeout">How long to wait for a valid response.</param>
        /// <param name="AdvertiseNTPv5">
        /// Put the negotiation magic of draft-ietf-ntp-ntpv5-10 § 12 in the reference timestamp,
        /// so that a server supporting NTPv5 echoes it; inside the channel nobody on the way can
        /// remove it (section 10.4).
        /// </param>
        /// <param name="CancellationToken">A cancellation token.</param>
        public Task<NTSQueryResult> QueryTimeOverSSH(NTPOverSSHChannel  Channel,
                                                     TimeSpan?          Timeout             = null,
                                                     Boolean            AdvertiseNTPv5      = false,
                                                     CancellationToken  CancellationToken   = default)

            => QueryTimeCore(Timeout,
                             NTSKEResponse:        null,
                             SignedResponseMode:   SignedResponseMode.None,
                             SignedResponseKeyId:  NTSRequestSignedResponseExtension.AnyKey,
                             NTPServer:            null,
                             AdvertiseNTPv5:       AdvertiseNTPv5,
                             OverSSH:              Channel,
                             CancellationToken);


        /// <summary>
        /// The query of <see cref="QueryTime"/>, on UDP, or over SSH where a channel is given.
        /// </summary>
        private async Task<NTSQueryResult> QueryTimeCore(TimeSpan?           Timeout,
                                                         NTSKE_Response?     NTSKEResponse,
                                                         SignedResponseMode  SignedResponseMode,
                                                         UInt16              SignedResponseKeyId,
                                                         String?             NTPServer,
                                                         Boolean             AdvertiseNTPv5,
                                                         NTPOverSSHChannel?  OverSSH,
                                                         CancellationToken   CancellationToken)
        {

            if (NTSKEResponse?.ErrorMessage is not null)
                return NTSQueryResult.FailedWithPacket(
                           NTSKEResponse.ErrorMessage ?? "Unknown NTS-KE error!",
                           NTSQueryErrorCategory.NTSKE,
                           RemainingCookiesAfterQuery: AvailableCookieCount,
                           CookiePoolDiagnostics:      CookiePoolDiagnostics
                       );

            // RFC 8915 § 4.1.2: the client proceeds with what the key exchange agreed to. One
            // that agreed to NTPv5 alone left keys and cookies for NTPv5, and its cookies go into
            // no NTPv4 request - even where the keys are the same, as they are under the draft.
            if (NTSKEResponse is not null && !AgreesToNTPv4(NTSKEResponse))
                return NTSQueryResult.FailedWithPacket(
                           $"The key exchange negotiated next protocol {NTSKEResponse.NextProtocol}, not NTPv4 (0)!",
                           NTSQueryErrorCategory.NTSKE,
                           RemainingCookiesAfterQuery: AvailableCookieCount,
                           CookiePoolDiagnostics:      CookiePoolDiagnostics
                       );

            ObjectDisposedException.ThrowIf(Volatile.Read(ref disposed) != 0, this);

            var timeout = Timeout ?? this.Timeout ?? DefaultTimeout;

            #region Documentation

            // NTP + UniqueId + NTS Cookie + NTS Auth request
            // 230008200000000000000000000000000000000000000000000000000000000000000000000000005001ac7cd6000835
            // 0104 0024 2027e75e68914d89bdd2461d6c18a87914ae432326ae452516f1af36876c37e2
            // 0204 0068 9dad3e6fcd545c8fc9a6eb945be9e2a600760641ea6e3d89c47fc692135e9ba4ca075866699e30a46b4b31f195f6d7cf8c72a4556189029c19d3c2eedda04969441c47a62004307a62c9b57cae3dc4a4af2be69757c30bd5c917e3e25564dfa3a3e283a0
            // 0404 0028 0010 0010 768f82009746999ea26472c70d9e4906 3b474cf41d387f62e78ae20224c53209

            // NTP + UniqueId + NTS Auth with Encrypted Data response
            // 240308e7000001a00000003974cb60e3eb51b89a96d03cb65001ac7cd6000835eb51b99eb19a6fd1eb51b99eb19e575e
            // 0104 0024 2027e75e68914d89bdd2461d6c18a87914ae432326ae452516f1af36876c37e2
            // 0404 0090 0010 0078 c562375b4cf5e6338cecf184f1c9b739ecc6daa3e27bbda9935a184f9089bc5ad6060a80afd71b5dcd421b332f4f26fdb53d9a1d092662595944696573fea2c1ae33761b04f5b399f504779bf4745caab96ac43c10595f0abe61aedbb6471b806e737cba62035e8bfd44279ed869996102168d9c68edf37cba02d3db49ca6aaf28923d67bb43e0ba

            #endregion

            var cookie = default(Byte[]?);
            var activePoolResponse = default(NTSKE_Response?);
            var cookiePlaceholderCount = (UInt16) 0;

            if (NTSKEResponse is not null)
            {

                if (TryTakeCookieWithGeneration(NTSKEResponse, out cookie, out activePoolResponse))
                {
                    // Keep the cookie paired with the exact NTS-KE generation that minted it,
                    // even if another thread renegotiated while this caller held an older response.
                    if (activePoolResponse is not null)
                        NTSKEResponse = activePoolResponse;
                }
                else
                {

                    // RFC 8915 § 5.7: "If the client does not have any cookies that it has not
                    // already sent, it SHOULD initiate a rerun of the NTS-KE protocol." Nothing else
                    // recovers from this. A cookie only arrives in answer to a request, and there is
                    // nothing left to make one with — so a pool that empties, empties for good.
                    var requestPublicKeys = SignedResponseMode != SignedResponseMode.None ||
                                            NTSKEResponse.PublicKeys.Any();

                    var renegotiated = await RenegotiateExhaustedPool(requestPublicKeys, CancellationToken).ConfigureAwait(false);

                    if (renegotiated is null ||
                        !TryTakeCookieWithGeneration(renegotiated, out cookie, out activePoolResponse))
                    {

                        return NTSQueryResult.FailedWithPacket(
                                   "No NTS cookie available!",
                                   NTSQueryErrorCategory.Cookie,
                                   RemainingCookiesAfterQuery: AvailableCookieCount,
                                   CookiePoolDiagnostics:      CookiePoolDiagnostics
                               );

                    }

                    // The new keys go with the new cookies. Using the caller's response from here on
                    // would seal the request under the previous exchange's C2S key while the cookie
                    // hands the server the new one, and every packet would be NAKed — which is worse
                    // than the failure this just recovered from, because it looks like an attack.
                    NTSKEResponse = activePoolResponse ?? renegotiated;

                    // A renewed key exchange that agreed to NTPv5 alone left cookies and keys
                    // for NTPv5, which an NTPv4 request cannot use.
                    if (!AgreesToNTPv4(NTSKEResponse))
                    {

                        ReturnUnusedCookie(activePoolResponse, cookie);

                        return NTSQueryResult.FailedWithPacket(
                                   $"The renewed key exchange negotiated next protocol {NTSKEResponse.NextProtocol}, not NTPv4 (0)!",
                                   NTSQueryErrorCategory.NTSKE,
                                   RemainingCookiesAfterQuery: AvailableCookieCount,
                                   CookiePoolDiagnostics:      CookiePoolDiagnostics
                               );

                    }

                }

            }

            if (NTSKEResponse is not null)
                cookiePlaceholderCount = CalculateCookiePlaceholderCount();

            // Over SSH the channel is the server: there is nothing to resolve.
            var remoteEndPoint     = OverSSH is not null ? OverSSH.RemoteEndPoint : await NTPRemoteEndPointResolver.ResolveAsync(
                                               NTSKEResponse,
                                               HostText,
                                               NTP_Port,
                                               DNSClient,
                                               IPVersionPreference,
                                               timeout,
                                               CancellationToken,
                                               NTPServer
                                           ).ConfigureAwait(false);

            var remoteDescription  = OverSSH is not null ? OverSSH.Description : remoteEndPoint is not null
                                         ? remoteEndPoint.ToString()
                                         : NTPServer ?? NTPRemoteEndPointResolver.GetRemoteDescription(
                                               NTSKEResponse,
                                               HostText,
                                               NTP_Port
                                           );

            // RFC 8915 § 4.1.7: the NTPv4 Server Negotiation record names the server "with
            // which the client should associate and that will accept the supplied cookies".
            // Nobody else was said to accept them.
            //
            // So when the key exchange directed this client elsewhere and that server cannot
            // be resolved, there is no measurement to be had. Sending the request to the
            // fallback host instead — the host the key exchange happened on — spends a cookie
            // on a server that in any real deployment holds different master keys, and turns
            // a plain misconfiguration into an authentication failure reported against the
            // wrong machine. On a single host serving both roles it would even appear to
            // work, which is worse: the redirect would be silently ineffective.
            //
            // The fallback below remains right for every other case, including a plain NTP
            // query with no key exchange behind it.
            if (remoteEndPoint is null &&
                NTSKEResponse?.NTPv4ServerNames.Any() == true)
            {

                ReturnUnusedCookie(activePoolResponse, cookie);

                return NTSQueryResult.FailedWithPacket(
                           $"The NTS-KE server directed this client to {remoteDescription}, which could not be resolved.",
                           NTSQueryErrorCategory.DNS,
                           RemainingCookiesAfterQuery: AvailableCookieCount,
                           CookiePoolDiagnostics:      CookiePoolDiagnostics
                       );

            }

            // RFC 9769 § 2. In the interleaved mode all three timestamp fields carry values
            // from the previous exchange rather than the clock as it reads now: the origin is
            // the server's receive timestamp, the receive field this client's arrival time for
            // that response, and the transmit field this client's accurate transmit timestamp
            // of the previous request. Figure 1 of § 2 shows the pattern.
            //
            // Which means the transmit field is a cookie for the server to echo, not a claim
            // about when this packet was sent. The value that matters for the measurement is
            // taken after the send, below.
            var interleaved        = InterleavedAssociation;
            var interleavedRequest = interleaved?.CanSendInterleaved == true;

            var requestOrigin      = interleavedRequest
                                         ? interleaved!.NextRequestOrigin()
                                         : 0UL;

            // RFC 9769 § 6: "Clients using the interleaved mode SHOULD randomize all bits of
            // receive and transmit timestamps in their requests ... to make it more difficult for
            // off-path attackers to guess the origin timestamp in the server response." Both
            // fields come back as the origin — the transmit one in a basic-mode response, the
            // receive one in an interleaved-mode response — so both are what an attacker would
            // have to guess to forge a reply.
            //
            // Only for a client that uses the mode at all: a plain client's transmit timestamp is
            // its T1 and nothing here is asking it to stop being one. That includes this client's
            // own first request, which is in the basic mode and still gets a nonce, because the
            // first response is as forgeable as any other.
            var (nonceReceive, nonceTransmit) = interleaved is not null
                                                    ? InterleavedAssociation.NewRequestNonces()
                                                    : (0UL, 0UL);

            // § 2 requires the opening request to carry a zero receive timestamp: that is how the
            // server knows there is no earlier exchange being referred to. The transmit field has
            // no such duty and is a nonce from the first packet onwards.
            var requestReceive     = interleavedRequest
                                         ? nonceReceive
                                         : 0UL;

            // Whether the request has left, for whoever reads why a query failed: an
            // exception before that is not one of receiving anything.
            var requestSent = false;

            System.Net.IPEndPoint destination;
            try
            {
                destination = remoteEndPoint ?? await ResolveBySystemAsync(
                                                          HostText,
                                                          NTP_Port,
                                                          IPVersionPreference,
                                                          CancellationToken
                                                      ).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                ReturnUnusedCookie(activePoolResponse, cookie);

                return NTSQueryResult.FailedWithPacket(
                           "NTP query operation canceled.",
                           NTSQueryErrorCategory.Canceled,
                           remoteEndPoint,
                           remoteDescription,
                           cookie,
                           AvailableCookieCount,
                           CookiePoolDiagnostics: CookiePoolDiagnostics
                       );
            }
            catch (Exception e)
            {
                ReturnUnusedCookie(activePoolResponse, cookie);

                return NTSQueryResult.FailedWithPacket(
                           $"NTP request to {remoteDescription} could not be sent: {e.Message}",
                           NTSQueryErrorCategory.Exception,
                           remoteEndPoint,
                           remoteDescription,
                           cookie,
                           AvailableCookieCount,
                           CookiePoolDiagnostics: CookiePoolDiagnostics
                       );
            }

            // A socket of its own for every query, and with it a source port of its own
            // (RFC 9109). The socket and not a UdpClient around it, which is the same socket
            // and 64 kilobytes to receive into, made anew every time.
            using (var receiveBuffer = new ReceiveBuffer())
            using (var udpSocket     = OverSSH is not null ? null : new Socket(
                                           destination.AddressFamily,
                                           SocketType.Dgram,
                                           ProtocolType.Udp
                                       ))
            {

                try
                {

                    // Whatever is not the network is done before the clock is read: where to
                    // send to, and the port to send from. A socket that is not bound binds
                    // itself in its first send, and on Windows that is well over a hundred
                    // microseconds between a transmit timestamp and the datagram it is in.
                    // They were charged to the way there, and half of them to the offset.
                    udpSocket?.Bind(
                        udpSocket.AddressFamily == AddressFamily.InterNetworkV6
                            ? anyIPv6EndPoint
                            : anyIPv4EndPoint
                    );

                    // The transmit timestamp of a plain client, which the server echoes and which
                    // matches its response to this request. Over SSH it is T1 as well; on UDP T1
                    // is read after the send - see actualRequestTransmit.
                    var transmitTimestamp  = interleaved is not null
                                                 ? nonceTransmit
                                                 : NTPPacket.GetCurrentNTPTimestamp(TimeProvider);

                    var requestPacket      = BuildNTSRequest(
                                                 NTSKEResponse,
                                                 cookie,
                                                 RandomNumberGenerator.GetBytes(32),
                                                 Plaintext:               null,
                                                 RequestSignedResponse:   SignedResponseMode,
                                                 SignedResponseKeyId:     SignedResponseKeyId,
                                                 TransmitTimestamp:       transmitTimestamp,
                                                 OriginateTimestamp:      requestOrigin,
                                                 ReceiveTimestamp:        requestReceive,
                                                 CookiePlaceholderCount:  cookiePlaceholderCount,
                                                 CookiePlaceholderLength: (UInt16) Math.Min(UInt16.MaxValue, Math.Max(0, cookie?.Length ?? 100)),
                                                 ReferenceTimestamp:      AdvertiseNTPv5 && NTSKEResponse is null ? NTPv5Draft.NegotiationMagic : 0UL,
                                                 TimeProvider:            TimeProvider
                                             );

                    var requestData        = requestPacket.ToByteArray();

                    var beforeSend             = TimeProvider.GetUtcNow().UtcDateTime;
                    var sendStopwatchTimestamp = Stopwatch.GetTimestamp();

                    if (OverSSH is not null)
                    {

                        // Section 10.4: what came too late for an earlier request is no answer
                        // to this one, and the length and the request go in one write.
                        OverSSH.DiscardPending();

                        await OverSSH.SendAsync(
                                  requestData,
                                  CancellationToken
                              ).ConfigureAwait(false);

                    }
                    else
                        await udpSocket!.SendToAsync(
                                  requestData,
                                  SocketFlags.None,
                                  destination,
                                  CancellationToken
                              );

                    requestSent = true;

                    // T1 as this client computes with it, taken once the request is built and
                    // sealed, so that cost is not charged to the way there. On UDP it is the
                    // reading right before the send plus the send, up
                    // to the median of the recent sends (UDPSendTime): a socket of its own for
                    // every query (RFC 9109) pays 100 to 250 µs on Windows for its first
                    // datagram before it leaves, which read before the send put half into the
                    // offset, while a stall once it has left, read after the send, made the
                    // delay short and the offset wrong in just the samples the clock filter
                    // keeps. Over SSH it is the reading right before the write (section 10.6 of
                    // the white paper "NTS Key Establishment over SSH"), used only in the
                    // interleaved mode: a write returns when SSH and the other channels let it,
                    // which can be long after the request has left. The request still carries the reading from before it
                    // was built, which the server echoes and which matches the response to it.
                    // In the interleaved mode it is also the client's half of what RFC 9769 is
                    // for: the value the *next* request will carry in its transmit field, and
                    // the one the measurement completed by the next response will use.
                    var actualRequestTransmit       = NTPPacket.GetCurrentNTPTimestamp(OverSSH is null
                                                                                           ? UDPSendTime.Shared.T1(beforeSend, TimeProvider.GetUtcNow().UtcDateTime)
                                                                                           : beforeSend);

                    // The first datagram that could not be accepted, and what to report
                    // for it. Both stay unused when a valid response arrives in time.
                    Func<NTSQueryResult>?  rejectedResult    = null;
                    NTPPacket?             rejectedResponse  = null;

                    while (true)
                    {

                        // Never longer than the one timeout the caller gave, however many
                        // datagrams have to be passed over on the way to the answer.
                        var remainingTime               = timeout - Stopwatch.GetElapsedTime(sendStopwatchTimestamp);

                        (UdpReceiveResult? Result, Boolean TimedOut) receiveResult1WithTimeout = remainingTime > TimeSpan.Zero
                                                              ? await ReceiveResponseAsync(udpSocket, receiveBuffer.Bytes, remainingTime, OverSSH, CancellationToken).ConfigureAwait(false)
                                                              : (Result: (UdpReceiveResult?) null, TimedOut: true);

                        if (interleaved is not null &&
                            (receiveResult1WithTimeout.TimedOut || receiveResult1WithTimeout.Result is null))
                        {
                            // § 2: "The protocol recovers from packet loss. When a client request or
                            // server response is lost, the client will use the same origin timestamp
                            // in the next request." So the association is kept — but not forever;
                            // past the limit the held timestamps are too old for the server to still
                            // have the matching pair, and the next request starts over.
                            interleaved.RecordUnansweredRequest();
                        }

                        if (receiveResult1WithTimeout.TimedOut ||
                            receiveResult1WithTimeout.Result is null)
                        {

                            // Nothing better came. Only now does a datagram that was passed
                            // over take effect: RFC 8915 § 5.7 has the client act on an NTS NAK
                            // when no valid response followed it, not on its arrival.
                            if (rejectedResult is not null)
                            {

                                // Before the result is built, so that the cookies it
                                // reports as remaining are the ones that remain.
                                RetireOnNTSNAK(rejectedResponse, requestPacket);

                                return rejectedResult();

                            }

                            return NTSQueryResult.FailedWithPacket(
                                       $"No 1st NTP response from {remoteDescription} within {Math.Round(timeout.TotalSeconds, 2)} seconds timeout!",
                                       NTSQueryErrorCategory.NTPTimeout,
                                       remoteEndPoint,
                                       remoteDescription,
                                       cookie,
                                       AvailableCookieCount,
                                       SendStopwatchTimestamp: sendStopwatchTimestamp,
                                       CookiePoolDiagnostics:  CookiePoolDiagnostics
                                   );

                        }

                        var receiveResult1              = receiveResult1WithTimeout.Result.Value;

                        // The socket is not connected, so anyone can send to it.
                        // Only the server that was asked can have the answer (using destination,
                        // which is always populated even when falling back to system DNS).
                        if (!EndpointsMatch(receiveResult1.RemoteEndPoint, destination))
                        {
                            continue;
                        }

                        // T4: this client's clock, the same one T1 came from — an offset computed
                        // from two different clocks would be meaningless. The Stopwatch reading
                        // beside it measures the network, not the clock; see the TimeProvider
                        // property for why that one stays where it is.
                        var destinationTime1            = TimeProvider.GetUtcNow().UtcDateTime;
                        var destinationTimestamp1       = NTPPacket.GetCurrentNTPTimestamp(destinationTime1);
                        var receiveStopwatchTimestamp1  = Stopwatch.GetTimestamp();

                        if (NTPResponse.TryParse(receiveResult1.Buffer,
                                                 out var ntpResponse1,
                                                 out var errorResponse1,
                                                 Request:                    requestPacket,
                                                 NTSKey:                     NTSKEResponse?.S2CKey,
                                                 ExpectedUniqueId:           null,
                                                 DestinationTimestamp:       destinationTimestamp1,
                                                 SendStopwatchTimestamp:     sendStopwatchTimestamp,
                                                 ReceiveStopwatchTimestamp:  receiveStopwatchTimestamp1,
                                                 // Sealed under whatever the key exchange agreed on,
                                                 // so it can only be opened under the same.
                                                 // T1 as this client recorded it: read once the request was
                                                 // sent - see actualRequestTransmit. In the interleaved mode the
                                                 // origin field is a nonce and no offset can be computed from it,
                                                 // and on UDP the echo is read before the send, which the first
                                                 // datagram of a fresh socket makes 150 µs or more on Windows.
                                                 // Null over SSH, where section 10.6 of the white paper has the
                                                 // client read T1 right before it writes, and the echo is it.
                                                 AEADAlgorithm:              NTSKEResponse?.AEADAlgorithm ?? NTSAEAD.Default,
                                                 RequestTransmitTimestamp:   interleaved is not null || OverSSH is null ? actualRequestTransmit : null,
                                                 // T4 as a date, which the era of T1 to T4 is resolved against.
                                                 DestinationTime:            destinationTime1))
                        {

                            // RFC 9769 § 2: which of the request's two timestamps came back as the
                            // origin says which mode the response is in, and that decides how the
                            // rest of it must be read. Decided before validation, because two of
                            // the validator's checks depend on the answer.
                            var responseMode = interleaved is null
                                                   ? InterleavedResponseMode.Basic
                                                   : InterleavedAssociation.Classify(
                                                         ntpResponse1,
                                                         requestPacket.ReceiveTimestamp,
                                                         requestPacket.TransmitTimestamp ?? 0
                                                     );

                            var elapsed1    = Stopwatch.GetElapsedTime(sendStopwatchTimestamp, receiveStopwatchTimestamp1);

                            var validation1 = NTSResponseValidator.Validate(
                                                  ntpResponse1,
                                                  requestPacket,
                                                  requestPacket.UniqueIdentifier(),
                                                  NTSKEResponse?.S2CKey,
                                                  RequireNTS:              NTSKEResponse is not null,
                                                  Interleaved:             responseMode == InterleavedResponseMode.Interleaved,
                                                  Elapsed:                 elapsed1,
                                                  Completed:               responseMode == InterleavedResponseMode.Interleaved
                                                                               ? interleaved?.MeasurementFor(ntpResponse1)
                                                                               : null,
                                                  // The receive timestamp, as the transmit timestamp of an
                                                  // interleaved response is that of the one before it.
                                                  ContradictsCertificate:  ntpResponse1.ReceiveTimestamp != 0 &&
                                                                           NTSKEResponse?.ContradictsCertificate(
                                                                               NTPPacket.NTPTimestampToDateTime(ntpResponse1.ReceiveTimestamp, destinationTime1),
                                                                               beforeSend,
                                                                               sendStopwatchTimestamp
                                                                           ) == true
                                              );

                            if (!validation1.IsValid)
                            {

                                // RFC 8915 § 5.7: a response that does not validate is
                                // discarded, and the client goes on waiting for one that
                                // does. Returning here would let anyone who can reach this
                                // socket end the query with a single forged datagram, and
                                // with a forged NTS NAK throw the cookies away as well.
                                // Keep the first rejected datagram, unless a later one is a
                                // matching NTS NAK so a stray garbage packet cannot mask it.
                                var isMatchingNtsNak = NTPKissOfDeath.TryRead(ntpResponse1, requestPacket, out var rejectedKiss) &&
                                                       rejectedKiss.Action == NTPKissAction.RenegotiateNTS;

                                var hadMatchingNtsNak = rejectedResponse is not null &&
                                                        NTPKissOfDeath.TryRead(rejectedResponse, requestPacket, out var previousKiss) &&
                                                        previousKiss.Action == NTPKissAction.RenegotiateNTS;

                                if (rejectedResult is null || (isMatchingNtsNak && !hadMatchingNtsNak))
                                {

                                    rejectedResponse = ntpResponse1;

                                    rejectedResult   = () => NTSQueryResult.Failed(
                                                                 validation1.ErrorMessage ?? "NTP/NTS response validation failed.",
                                                                 validation1.ErrorCategory,
                                                                 remoteEndPoint,
                                                                 remoteDescription,
                                                                 cookie,
                                                                 AvailableCookieCount,
                                                                 SendStopwatchTimestamp:     sendStopwatchTimestamp,
                                                                 ReceiveStopwatchTimestamp:  receiveStopwatchTimestamp1,
                                                                 DestinationTimestamp:       destinationTimestamp1,
                                                                 Response:                   ntpResponse1,
                                                                 CookiePoolDiagnostics:      CookiePoolDiagnostics,
                                                                 ResponseValidation:         validation1
                                                             );

                                }

                                continue;

                            }

                            NTSResponseValidationResult? replayValidation1 = null;

                            #region A 2nd signed response was announced

                            // Only an announcement the authenticator covers. One appended behind
                            // it could come from anyone, and would have this client wait for a
                            // second response that the server never meant to send.
                            if (ntpResponse1.NTSSignedResponseAnnouncement() is { IsScheduled: true, Authenticated: true })
                            {

                                // What was said of the first response holds for the second: it
                                // comes from the server that was asked, and it begins with the
                                // first one, or it is passed over. And the wait for it comes
                                // out of the same timeout, which is not granted a second time.
                                (UdpReceiveResult? Result, Boolean TimedOut) receiveResult2WithTimeout;

                                var passedOverNoPrefix = false;

                                while (true)
                                {

                                    var remainingTime2 = timeout - Stopwatch.GetElapsedTime(sendStopwatchTimestamp);

                                    receiveResult2WithTimeout = remainingTime2 > TimeSpan.Zero
                                                                    ? await ReceiveResponseAsync(udpSocket, receiveBuffer.Bytes, remainingTime2, OverSSH, CancellationToken).ConfigureAwait(false)
                                                                    : (Result: (UdpReceiveResult?) null, TimedOut: true);

                                    if (receiveResult2WithTimeout.Result is not UdpReceiveResult candidate2)
                                        break;

                                    if (!EndpointsMatch(candidate2.RemoteEndPoint, destination))
                                    {
                                        continue;
                                    }

                                    if (!receiveResult1.Buffer.IsPrefixOf(candidate2.Buffer))
                                    {
                                        passedOverNoPrefix = true;
                                        continue;
                                    }

                                    break;

                                }

                                if (receiveResult2WithTimeout.Result is null && passedOverNoPrefix)
                                {

                                    return NTSQueryResult.FailedWithPacket(
                                               "1st NTP response is not a prefix of the 2nd NTP response!",
                                               NTSQueryErrorCategory.Protocol,
                                               remoteEndPoint,
                                               remoteDescription,
                                               cookie,
                                               AvailableCookieCount,
                                               SendStopwatchTimestamp:     sendStopwatchTimestamp,
                                               ReceiveStopwatchTimestamp:  receiveStopwatchTimestamp1,
                                               DestinationTimestamp:       destinationTimestamp1,
                                               CookiePoolDiagnostics:      CookiePoolDiagnostics
                                           );

                                }

                                if (receiveResult2WithTimeout.TimedOut ||
                                    receiveResult2WithTimeout.Result is null)
                                {

                                    return NTSQueryResult.FailedWithPacket(
                                               $"No 2nd NTP response from {remoteDescription} within {Math.Round(timeout.TotalSeconds, 2)} seconds timeout!",
                                               NTSQueryErrorCategory.NTPTimeout,
                                               remoteEndPoint,
                                               remoteDescription,
                                               cookie,
                                               AvailableCookieCount,
                                               SendStopwatchTimestamp:     sendStopwatchTimestamp,
                                               ReceiveStopwatchTimestamp:  receiveStopwatchTimestamp1,
                                               DestinationTimestamp:       destinationTimestamp1,
                                               CookiePoolDiagnostics:      CookiePoolDiagnostics
                                           );

                                }

                                var receiveResult2              = receiveResult2WithTimeout.Result.Value;

                                // White paper § 2.3: the first response is the time measurement.
                                // The second repeats its timestamps, but it comes later by the time
                                // the server took to sign - so it is read with the T4 of the first,
                                // and its offset and delay are those of the first response.
                                var destinationTime2            = destinationTime1;
                                var destinationTimestamp2       = destinationTimestamp1;
                                var receiveStopwatchTimestamp2  = receiveStopwatchTimestamp1;

                                if (NTPResponse.TryParse(receiveResult2.Buffer,
                                                         out var ntpResponse2,
                                                         out var errorResponse2,
                                                         Request:                    requestPacket,
                                                         NTSKey:                     NTSKEResponse?.S2CKey,
                                                         ExpectedUniqueId:           null,
                                                         DestinationTimestamp:       destinationTimestamp2,
                                                         SendStopwatchTimestamp:     sendStopwatchTimestamp,
                                                         ReceiveStopwatchTimestamp:  receiveStopwatchTimestamp2,
                                                         AEADAlgorithm:              NTSKEResponse?.AEADAlgorithm ?? NTSAEAD.Default,
                                                         RequestTransmitTimestamp:   interleaved is not null || OverSSH is null ? actualRequestTransmit : null,
                                                         DestinationTime:            destinationTime2))
                                {

                                    var validation2 = NTSResponseValidator.Validate(
                                                          ntpResponse2,
                                                          requestPacket,
                                                          requestPacket.UniqueIdentifier(),
                                                          NTSKEResponse?.S2CKey,
                                                          RequireNTS:   NTSKEResponse is not null,
                                                          Interleaved:  responseMode == InterleavedResponseMode.Interleaved
                                                      );

                                    if (!validation2.IsValid)
                                    {

                                        RetireOnNTSNAK(ntpResponse2, requestPacket);

                                        return NTSQueryResult.Failed(
                                                   validation2.ErrorMessage ?? "NTP/NTS 2nd response validation failed.",
                                                   validation2.ErrorCategory,
                                                   remoteEndPoint,
                                                   remoteDescription,
                                                   cookie,
                                                   AvailableCookieCount,
                                                   SendStopwatchTimestamp:     sendStopwatchTimestamp,
                                                   ReceiveStopwatchTimestamp:  receiveStopwatchTimestamp2,
                                                   DestinationTimestamp:       destinationTimestamp2,
                                                   Response:                   ntpResponse2,
                                                   CookiePoolDiagnostics:      CookiePoolDiagnostics,
                                                   ResponseValidation:         validation2
                                               );

                                    }

                                    if (!TryRememberAcceptedResponse(ntpResponse2, remoteDescription))
                                    {

                                        var replayValidation2 = NTSResponseValidator.Validate(
                                                                    ntpResponse2,
                                                                    requestPacket,
                                                                    requestPacket.UniqueIdentifier(),
                                                                    NTSKEResponse?.S2CKey,
                                                                    RequireNTS:   NTSKEResponse is not null,
                                                                    IsReplay:     true,
                                                                    Interleaved:  responseMode == InterleavedResponseMode.Interleaved
                                                                );

                                        return NTSQueryResult.Failed(
                                                   replayValidation2.ErrorMessage ?? "NTP/NTS 2nd response duplicate/replay detected.",
                                                   replayValidation2.ErrorCategory,
                                                   remoteEndPoint,
                                                   remoteDescription,
                                                   cookie,
                                                   AvailableCookieCount,
                                                   SendStopwatchTimestamp:     sendStopwatchTimestamp,
                                                   ReceiveStopwatchTimestamp:  receiveStopwatchTimestamp2,
                                                   DestinationTimestamp:       destinationTimestamp2,
                                                   Response:                   ntpResponse2,
                                                   CookiePoolDiagnostics:      CookiePoolDiagnostics,
                                                   ResponseValidation:         replayValidation2
                                               );

                                    }

                                    AddCookies(ntpResponse2);

                                    var measurement2 = responseMode == InterleavedResponseMode.Interleaved
                                                           ? interleaved?.MeasurementFor(ntpResponse2)
                                                           : null;

                                    interleaved?.RecordValidResponse(
                                        ntpResponse2,
                                        actualRequestTransmit,
                                        destinationTimestamp1,
                                        elapsed1
                                    );

                                    var (signature2, signatureKeyId2) = VerifySignature(ntpResponse2, NTSKEResponse, SignedResponseMode, SignedResponseKeyId, TimeProvider);

                                    if (SignatureFailure(signature2, signatureKeyId2, SignedResponseKeyId, "2nd NTP response") is String signatureFailure2)
                                        return NTSQueryResult.Failed(
                                                   signatureFailure2,
                                                   NTSQueryErrorCategory.NTSAuthentication,
                                                   remoteEndPoint,
                                                   remoteDescription,
                                                   cookie,
                                                   AvailableCookieCount,
                                                   SendStopwatchTimestamp:     sendStopwatchTimestamp,
                                                   ReceiveStopwatchTimestamp:  receiveStopwatchTimestamp2,
                                                   DestinationTimestamp:       destinationTimestamp2,
                                                   Response:                   ntpResponse2,
                                                   CookiePoolDiagnostics:      CookiePoolDiagnostics,
                                                   ResponseValidation:         validation2,
                                                   SignatureVerification:      signature2,
                                                   SignatureKeyId:             signatureKeyId2
                                               );

                                    return NTSQueryResult.SuccessResult(
                                               ntpResponse2,
                                               remoteEndPoint,
                                               remoteDescription,
                                               cookie,
                                               AvailableCookieCount,
                                               1,
                                               ntpResponse2.Extensions.Any(extension => extension is NTSCookieExtension { Encrypted: true }),
                                               CookiePoolDiagnostics,
                                               validation2,
                                               InterleavedMeasurement:  measurement2,
                                               SignatureVerification:   signature2,
                                               SignatureKeyId:          signatureKeyId2
                                           );
                                }

                                RetireOnNTSNAK(ntpResponse2, requestPacket);

                                return NTSQueryResult.FailedWithClassifiedPacket(
                                           "NTP 2nd response error: " + errorResponse2,
                                           remoteEndPoint,
                                           remoteDescription,
                                           cookie,
                                           AvailableCookieCount,
                                           SendStopwatchTimestamp:     sendStopwatchTimestamp,
                                           ReceiveStopwatchTimestamp:  receiveStopwatchTimestamp2,
                                           DestinationTimestamp:       destinationTimestamp2,
                                           CookiePoolDiagnostics:      CookiePoolDiagnostics
                                       );

                            }

                            #endregion

                            if (!TryRememberAcceptedResponse(ntpResponse1, remoteDescription))
                            {

                                replayValidation1 = NTSResponseValidator.Validate(
                                                        ntpResponse1,
                                                        requestPacket,
                                                        requestPacket.UniqueIdentifier(),
                                                        NTSKEResponse?.S2CKey,
                                                        RequireNTS:   NTSKEResponse is not null,
                                                        IsReplay:     true,
                                                        Interleaved:  responseMode == InterleavedResponseMode.Interleaved
                                                    );

                                return NTSQueryResult.Failed(
                                           replayValidation1.ErrorMessage ?? "NTP/NTS response duplicate/replay detected.",
                                           replayValidation1.ErrorCategory,
                                           remoteEndPoint,
                                           remoteDescription,
                                           cookie,
                                           AvailableCookieCount,
                                           SendStopwatchTimestamp:     sendStopwatchTimestamp,
                                           ReceiveStopwatchTimestamp:  receiveStopwatchTimestamp1,
                                           DestinationTimestamp:       destinationTimestamp1,
                                           Response:                   ntpResponse1,
                                           CookiePoolDiagnostics:      CookiePoolDiagnostics,
                                           ResponseValidation:         replayValidation1
                                       );

                            }

                            AddCookies(ntpResponse1);

                            // RFC 9769 § 2. The measurement has to be taken before the association
                            // is advanced, because it is made from the timestamps the previous
                            // exchange left behind and this response's transmit timestamp — and
                            // recording this response overwrites exactly those.
                            var measurement = responseMode == InterleavedResponseMode.Interleaved
                                                  ? interleaved?.MeasurementFor(ntpResponse1)
                                                  : null;

                            interleaved?.RecordValidResponse(
                                ntpResponse1,
                                actualRequestTransmit,
                                destinationTimestamp1,
                                elapsed1
                            );

                            // Asked for directly, the signature came with this response; asked
                            // for as a second response that was not announced, it did not come.
                            var (signature1, signatureKeyId1) = VerifySignature(ntpResponse1, NTSKEResponse, SignedResponseMode, SignedResponseKeyId, TimeProvider);

                            if (SignatureFailure(signature1, signatureKeyId1, SignedResponseKeyId, "NTP response") is String signatureFailure1)
                                return NTSQueryResult.Failed(
                                           signatureFailure1,
                                           NTSQueryErrorCategory.NTSAuthentication,
                                           remoteEndPoint,
                                           remoteDescription,
                                           cookie,
                                           AvailableCookieCount,
                                           SendStopwatchTimestamp:     sendStopwatchTimestamp,
                                           ReceiveStopwatchTimestamp:  receiveStopwatchTimestamp1,
                                           DestinationTimestamp:       destinationTimestamp1,
                                           Response:                   ntpResponse1,
                                           CookiePoolDiagnostics:      CookiePoolDiagnostics,
                                           ResponseValidation:         validation1,
                                           SignatureVerification:      signature1,
                                           SignatureKeyId:             signatureKeyId1
                                       );

                            return NTSQueryResult.SuccessResult(
                                       ntpResponse1,
                                       remoteEndPoint,
                                       remoteDescription,
                                       cookie,
                                       AvailableCookieCount,
                                       1,
                                       ntpResponse1.Extensions.Any(extension => extension is NTSCookieExtension { Encrypted: true }),
                                       CookiePoolDiagnostics,
                                       validation1,
                                       measurement,
                                       signature1,
                                       signatureKeyId1
                                   );

                        }
                        else
                        {

                            // As above: passed over, and reported only if nothing valid follows.
                            if (rejectedResult is null)
                            {

                                rejectedResponse = ntpResponse1;

                                rejectedResult   = () => NTSQueryResult.FailedWithClassifiedPacket(
                                                             "NTP 1st response error: " + errorResponse1,
                                                             remoteEndPoint,
                                                             remoteDescription,
                                                             cookie,
                                                             AvailableCookieCount,
                                                             SendStopwatchTimestamp:     sendStopwatchTimestamp,
                                                             ReceiveStopwatchTimestamp:  receiveStopwatchTimestamp1,
                                                             DestinationTimestamp:       destinationTimestamp1,
                                                             CookiePoolDiagnostics:      CookiePoolDiagnostics,
                                                             Response:                   ntpResponse1
                                                          );

                            }

                            continue;
                        }

                    }

                }
                catch (OperationCanceledException)
                {
                    if (!requestSent)
                        ReturnUnusedCookie(activePoolResponse, cookie);

                    return NTSQueryResult.FailedWithPacket(
                               "NTP query operation canceled.",
                               NTSQueryErrorCategory.Canceled,
                               remoteEndPoint,
                               remoteDescription,
                               cookie,
                               AvailableCookieCount,
                               CookiePoolDiagnostics: CookiePoolDiagnostics
                           );
                }
                catch (Exception e)
                {
                    if (!requestSent)
                        ReturnUnusedCookie(activePoolResponse, cookie);

                    // Until the request has left there is the address to send to, the
                    // socket being bound, the request being built and the send itself.
                    return NTSQueryResult.FailedWithPacket(
                               requestSent
                                   ? $"NTP receive exception from {remoteDescription}: {e.Message}"
                                   : $"NTP request to {remoteDescription} could not be sent: {e.Message}",
                               NTSQueryErrorCategory.Exception,
                               remoteEndPoint,
                               remoteDescription,
                               cookie,
                               AvailableCookieCount,
                               CookiePoolDiagnostics: CookiePoolDiagnostics
                           );
                }

            }

        }

        #endregion


        


        #region TryValidateNTSAuthenticatorExtension(ReceivedValue, AssociatedData, C2SKey, ExpectedPlaintext, out ErrorResponse)

        /// <summary>
        /// Validates the NTS Authenticator and Encrypted Extension Field received from an NTS request.
        /// The extension value should have the format:
        /// [NonceLength (2 bytes) || CiphertextLength (2 bytes) || padded(Nonce) || padded(Ciphertext)]
        /// where each of nonce and ciphertext is padded to a 4-byte boundary.
        /// The validation is performed by re-computing the AEAD encryption using the provided C2S key,
        /// the expected associated data (e.g. NTP header || UniqueId EF || Cookie EF)
        /// and the expected plaintext.
        /// </summary>
        /// <param name="ReceivedValue">
        /// The raw value bytes of the authenticator extension (excluding the 4-byte NTPExtension header).
        /// </param>
        /// <param name="AssociatedData">
        /// The associated data as a list of byte arrays (for example: [NTP header, UniqueId extension, Cookie extension]).
        /// </param>
        /// <param name="S2CKey">The server-to-client key derived from the TLS session (e.g. 32 bytes for AES-SIV).</param>
        /// <param name="ExpectedPlaintext">
        /// The plaintext that was encrypted (for example, in testing it might be "Hello world!" as UTF8 bytes).
        /// In a real implementation, this would be the concatenation of confidential internal extension fields.
        /// </param>
        internal static Boolean TryValidateNTSAuthenticatorExtension(Byte[]         ReceivedValue,
                                                                   IList<Byte[]>  AssociatedData,
                                                                   Byte[]         S2CKey,
                                                                   Byte[]         ExpectedPlaintext,
                                                                   out String?    ErrorResponse)
        {

            ErrorResponse = null;

            if (ReceivedValue is null || ReceivedValue.Length < 4)
            {
                ErrorResponse = "NTS Authenticator and Encrypted extension value is null or too short!";
                return false;
            }

            var nonceLen                  = (UInt16) ((ReceivedValue[0] << 8) | ReceivedValue[1]);
            var ciphertextLen             = (UInt16) ((ReceivedValue[2] << 8) | ReceivedValue[3]);

            var paddedNonceLen            = (nonceLen      + 3) & ~3;
            var paddedCiphertextLen       = (ciphertextLen + 3) & ~3;

            // Verify that the total length of the received value matches expectations:
            var expectedTotalValueLength  = 4 + paddedNonceLen + paddedCiphertextLen;
            if (ReceivedValue.Length != expectedTotalValueLength)
            {
                ErrorResponse = "NTS Authenticator and Encrypted extension value has unexpected length!";
                return false;
            }

            var receivedNonce             = new Byte[nonceLen];
            Buffer.BlockCopy(ReceivedValue, 4, receivedNonce, 0, nonceLen);

            var receivedCiphertext        = new Byte[ciphertextLen];
            if (ciphertextLen > 0)
                Buffer.BlockCopy(ReceivedValue, 4 + paddedNonceLen, receivedCiphertext, 0, ciphertextLen);

            // Recompute the AEAD output using AES-SIV.
            // Our AesSiv class expects an IList<byte[]> as associated data.
            var aesSiv                    = new AES_SIV(S2CKey);
            var computedOutput            = aesSiv.Encrypt(AssociatedData, receivedNonce, ExpectedPlaintext);

            // computedOutput should be SIV || Ciphertext.
            // Let’s assume that our implementation produces a computedOutput of length = (nonceLen + ciphertextLen)
            // (e.g. if plaintext is non-empty, computedOutput includes both parts).
            if (computedOutput.Length < nonceLen)
            {
                ErrorResponse = "Computed AEAD output is too short!";
                return false;
            }

            var computedNonce             = new Byte[nonceLen];
            Buffer.BlockCopy(computedOutput, 0, computedNonce, 0, nonceLen);

            var computedCiphertextLen     = Math.Max(computedOutput.Length - nonceLen, 16);
            var computedCiphertext        = new Byte[computedCiphertextLen];
            if (computedOutput.Length > nonceLen)
                Buffer.BlockCopy(computedOutput, nonceLen, computedCiphertext, 0, computedCiphertextLen);

            var nonceMatch                = receivedNonce.     IsEqualTo(computedNonce);
            var ciphertextMatch           = receivedCiphertext.IsEqualTo(computedCiphertext);

            return nonceMatch && ciphertextMatch;

        }

        #endregion


        #region GetNextPollInterval(MinPollInterval, MaxPollInterval, RandomizationMode, JitterFactor)

        /// <summary>
        /// Gets the next poll interval for NTP requests.
        /// </summary>
        /// <param name="MinPollInterval">The minimum poll interval (e.g. 64 seconds).</param>
        /// <param name="MaxPollInterval">The maximum poll interval (e.g. 1024 seconds).</param>
        /// <param name="RandomizationMode">The randomization mode to apply to the poll interval (e.g. None, Uniform, Jitter, Poisson).</param>
        /// <param name="JitterFactor">The jitter factor to apply when using Jitter randomization mode (e.g. 0.25 for ±25% jitter).</param>
        public static TimeSpan GetNextPollInterval(TimeSpan?             MinPollInterval,
                                                   TimeSpan?             MaxPollInterval,
                                                   NTPRandomizationMode  RandomizationMode,
                                                   PercentageDouble?     JitterFactor)
        {

            if (!MinPollInterval.HasValue || !MaxPollInterval.HasValue)
                return TimeSpan.FromSeconds(128);

            var minSec         = MinPollInterval.Value.TotalSeconds;
            var maxSec         = MaxPollInterval.Value.TotalSeconds;

            if (minSec > maxSec)
                throw new ArgumentException("The minimum poll interval cannot be greater than the maximum poll interval!", nameof(MinPollInterval));

            // BaseIntervall: geometrical mean (works well for powers of 2)
            var baseSec        = Math.Sqrt(minSec * maxSec);
            var randomizedSec  = baseSec;

            switch (RandomizationMode)
            {

                // just the base interval!
                case NTPRandomizationMode.None:
                    break;

                case NTPRandomizationMode.Uniform:
                    randomizedSec  = Random.Shared.NextDouble()
                                        * (maxSec - minSec) + minSec;
                    break;

                case NTPRandomizationMode.Jitter:
                    randomizedSec  = baseSec
                                        * (1.0 + (Random.Shared.NextDouble() * 2.0 - 1.0)
                                        * (JitterFactor?.Value ?? DefaultJitter.Value));
                    break;

                case NTPRandomizationMode.Poisson:
                    randomizedSec  = - Math.Log(1.0 - Random.Shared.NextDouble())
                                        / (1.0 / baseSec);
                    break;

            }

            return TimeSpan.FromSeconds(
                       Math.Clamp(
                           randomizedSec,
                           minSec,
                           maxSec
                       )
                   );

        }

        #endregion


        #region Dispose() / DisposeAsync()

        /// <summary>
        /// Release managed resources owned by this client (specifically an internally created <see cref="DNSClient"/>).
        /// A caller-supplied <see cref="DNSClient"/> is not disposed.
        /// </summary>
        public void Dispose()
        {
            Dispose(Disposing: true);
            GC.SuppressFinalize(this);
        }

        /// <summary>
        /// Release managed resources owned by this client.
        /// </summary>
        protected virtual void Dispose(Boolean Disposing)
        {

            if (Interlocked.Exchange(ref disposed, 1) != 0)
                return;

            if (Disposing && ownsDNSClient)
                DNSClient.Dispose();

        }

        /// <summary>
        /// Release managed resources owned by this client asynchronously (specifically an internally created <see cref="DNSClient"/>).
        /// A caller-supplied <see cref="DNSClient"/> is not disposed.
        /// </summary>
        public async ValueTask DisposeAsync()
        {

            if (Interlocked.Exchange(ref disposed, 1) != 0)
                return;

            if (ownsDNSClient)
                await DNSClient.DisposeAsync().ConfigureAwait(false);

            GC.SuppressFinalize(this);

        }

        #endregion


    }

}
