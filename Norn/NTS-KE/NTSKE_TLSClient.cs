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

using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;
using Org.BouncyCastle.Security;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Illias;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.NTS
{

    /// <summary>
    /// The Network Time Security Key Establishment (NTS-KE) TLS client.
    /// </summary>
    /// <remarks>
    /// Whether the server's certificate is revoked is asked by whoever judges it. A validator of
    /// one's own is handed the chain built without asking, and asks itself, as it sees fit and
    /// within a time limit of its own. Without one, the chain is built asking online, for at most
    /// <see cref="RevocationWait"/>: a certificate known to be revoked is a chain error, and one
    /// whose status could not be had is not held against it - see
    /// <see cref="ValidatingTlsAuthentication.ChainErrorsOf"/>.
    /// </remarks>
    public class NTSKE_TLSClient(RemoteTLSServerCertificateValidationHandler<NTSKE_TLSClient>?  RemoteCertificateValidator    = null,
                                 DomainName?                                                    ExpectedHostname              = null,
                                 TimeProvider?                                                  TimeProvider                  = null)

        : DefaultTlsClient(
              new BcTlsCrypto(
                  new SecureRandom()
              )
          )

    {

        #region Data

        /// <summary>
        /// The ALPN protocol identifier RFC 8915 § 4 assigns to NTS-KE, registered with IANA as
        /// the seven octets 0x6E 0x74 0x73 0x6B 0x65 0x2F 0x31.
        /// </summary>
        public const String ApplicationProtocol = "ntske/1";

        private readonly RemoteTLSServerCertificateValidationHandler<NTSKE_TLSClient>? remoteCertificateValidator = RemoteCertificateValidator;

        #endregion

        #region Properties

        /// <summary>
        /// How long the handshake waits for a revocation list or an OCSP responder, where no
        /// validator of one's own judges the server's certificate, before it goes ahead without
        /// the answer: inside the handshake, which a responder out of reach would otherwise hold
        /// up for as long as the operating system waits.
        /// </summary>
        public static TimeSpan  RevocationWait  { get; } = TimeSpan.FromSeconds(3);

        public Org.BouncyCastle.Tls.TlsContext?  NTSKEContext    { get; private set; }

        public DomainName?  ExpectedHostname   { get; } = ExpectedHostname;

        /// <summary>
        /// An explicit literal IP address (IPv4 or IPv6) the server's certificate is checked
        /// against via iPAddress SANs when the client connected by IP rather than DNS name.
        /// </summary>
        public IPAddress?   ExpectedIPAddress  { get; }

        /// <summary>
        /// Optional clock used as the X.509 certificate chain verification time (e.g., a
        /// Roughtime-bootstrapped clock when the operating system RTC is unset). When <c>null</c>
        /// or <see cref="System.TimeProvider.System"/>, the OS clock is used.
        /// </summary>
        public TimeProvider?  TimeProvider       { get; } = TimeProvider;

        /// <summary>
        /// Create an NTS-KE TLS client connecting directly to a literal IP address.
        /// </summary>
        public NTSKE_TLSClient(RemoteTLSServerCertificateValidationHandler<NTSKE_TLSClient>?  RemoteCertificateValidator,
                               IPAddress                                                      ExpectedIPAddress,
                               TimeProvider?                                                  TimeProvider = null)

            : this(RemoteCertificateValidator,
                   (DomainName?) null,
                   TimeProvider)

        {
            this.ExpectedIPAddress = ExpectedIPAddress;
        }

        /// <summary>
        /// TLS certificate and handshake information captured during NTS-KE.
        /// </summary>
        public NTSKE_TLSInfo?  TLSInfo       { get; private set; }

        /// <summary>
        /// The leaf server certificate captured during NTS-KE.
        /// </summary>
        public X509Certificate2?  ServerCertificate
            => TLSInfo?.ServerCertificate;

        /// <summary>
        /// The negotiated TLS cipher suite.
        /// </summary>
        public String?  NegotiatedCipherSuite
            => TLSInfo?.NegotiatedCipherSuite;

        /// <summary>
        /// The negotiated TLS protocol version.
        /// </summary>
        public String?  NegotiatedTLSVersion
            => TLSInfo?.NegotiatedTLSVersion;

        /// <summary>
        /// Whether the server selected <see cref="ApplicationProtocol"/>, which is the only thing
        /// in the handshake that says the peer agreed to speak NTS-KE at all.
        /// </summary>
        /// <remarks>
        /// <para>
        /// RFC 8915 § 3 calls the Application-Layer Protocol Negotiation extension "integral to
        /// NTS" and its support "REQUIRED for interoperability", and § 4 describes the exchange as
        /// one "with the client offering (via an ALPN extension), and the server accepting, an
        /// application-layer protocol of ntske/1". Neither says in so many words what a client
        /// does when the server does not accept it — which is exactly why this needs to be
        /// somewhere a caller can see rather than left implicit.
        /// </para>
        /// <para>
        /// False also covers the server that sent no ALPN extension at all. RFC 7301 lets a
        /// server that does not implement ALPN stay silent and complete the handshake, so silence
        /// is the common case rather than an exotic one — and a server that does not implement
        /// ALPN is, by § 3, not an NTS-KE server.
        /// </para>
        /// </remarks>
        public Boolean  NTSKEApplicationProtocolSelected
            => TLSInfo?.NegotiatedApplicationProtocol == ApplicationProtocol;

        /// <summary>
        /// The NTP-KE Client-2-Server Key
        /// </summary>
        public Byte[]?      NTS_C2S_Key     { get; private set; }

        /// <summary>
        /// The NTP-KE Server-2-Client Key
        /// </summary>
        public Byte[]?      NTS_S2C_Key     { get; private set; }

        #endregion


        #region NotifyHandshakeComplete()

        public override void NotifyHandshakeComplete()
        {

            base.NotifyHandshakeComplete();

            NTSKEContext = base.m_context;

            var securityParameters = NTSKEContext.SecurityParameters;
            var cipherSuiteId      = securityParameters.CipherSuite;

            TLSInfo = (TLSInfo ?? new NTSKE_TLSInfo()).WithHandshakeInfo(
                          GetCipherSuiteName(cipherSuiteId),
                          cipherSuiteId,
                          securityParameters.NegotiatedVersion?.Name,
                          securityParameters.ApplicationProtocol?.GetUtf8Decoding(),
                          securityParameters.KeyExchangeAlgorithm
                      );

            ExportAllKeys();

        }

        #endregion

        #region ExportAllKeys() / KeysFor(AEADAlgorithm, CompliantExporterContext = true)

        /// <summary>
        /// Every key pair this key exchange could still turn out to need, derived from inside the
        /// handshake-complete callback because that is the only place BouncyCastle allows it.
        /// </summary>
        private NTSKE_ExportedKeys? exportedKeys;


        private void ExportAllKeys()
        {

            exportedKeys = NTSKE_ExportedKeys.ExportAll(NTSKEContext!);

            // The mandatory algorithm's keys are what these properties held before an AEAD could
            // be negotiated at all, and callers that never negotiate still read them.
            (NTS_C2S_Key, NTS_S2C_Key) = exportedKeys.For(NTSAEAD.Default);

        }

        /// <summary>
        /// The keys for the agreed algorithm.
        /// </summary>
        /// <param name="AEADAlgorithm">The AEAD algorithm the key exchange settled on.</param>
        /// <param name="CompliantExporterContext">
        /// Whether the server echoed the Compliant AES-128-GCM-SIV Exporter Context record, which
        /// is the only thing that makes RFC 8915 § 5.1's context the right one to use for
        /// algorithm 30. Ignored for every other algorithm.
        /// </param>
        /// <exception cref="NotSupportedException">
        /// No keys were derived for it, which means it is not one this implementation supports —
        /// and so not one it should have agreed to.
        /// </exception>
        public (Byte[] C2SKey, Byte[] S2CKey) KeysFor(AEADAlgorithms  AEADAlgorithm,
                                                      Boolean         CompliantExporterContext   = true,
                                                      UInt16          NextProtocol               = 0)
        {

            if (exportedKeys is null)
                throw new NotSupportedException("The TLS handshake has not completed, so no NTS keys have been derived yet.");

            var keys = exportedKeys.For(AEADAlgorithm, CompliantExporterContext, NextProtocol);

            NTS_C2S_Key = keys.C2SKey;
            NTS_S2C_Key = keys.S2CKey;

            return keys;

        }

        #endregion

        #region SetCertificateInfo(ServerCertificate, CertificateChain, CertificatePolicyErrors, ...)

        internal void SetCertificateInfo(X509Certificate2                   ServerCertificate,
                                         IEnumerable<X509Certificate2>      CertificateChain,
                                         SslPolicyErrors                    CertificatePolicyErrors,
                                         IEnumerable<X509Certificate2>?     ValidatedChain    = null,
                                         IEnumerable<X509ChainStatusFlags>? ChainStatus       = null,
                                         DomainName?                        CheckedHostname   = null,
                                         X509RevocationMode?                RevocationMode    = null)
        {

            TLSInfo = new NTSKE_TLSInfo(
                          ServerCertificate,
                          CertificateChain,
                          CertificatePolicyErrors,
                          TLSInfo?.NegotiatedCipherSuite,
                          TLSInfo?.NegotiatedCipherSuiteId,
                          TLSInfo?.NegotiatedTLSVersion,
                          TLSInfo?.NegotiatedApplicationProtocol,
                          TLSInfo?.KeyExchangeAlgorithm,
                          ValidatedChain,
                          ChainStatus,
                          CheckedHostname,
                          RevocationMode
                      );

        }

        #endregion

        #region (private) GetCipherSuiteName(CipherSuiteId)

        private static String GetCipherSuiteName(Int32 CipherSuiteId)

            => CipherSuiteId switch {
                   0x1301  => "TLS_AES_128_GCM_SHA256",
                   0x1302  => "TLS_AES_256_GCM_SHA384",
                   0x1303  => "TLS_CHACHA20_POLY1305_SHA256",
                   0x1304  => "TLS_AES_128_CCM_SHA256",
                   0x1305  => "TLS_AES_128_CCM_8_SHA256",
                   _       => $"0x{CipherSuiteId:X4}"
               };

        #endregion

        #region (override) GetProtocolVersions()

        public override ProtocolVersion[] GetProtocolVersions()

            => [ProtocolVersion.TLSv13];

        #endregion

        // Restrict to a subset of TLS 1.3 cipher suites
        //public override int[] GetCipherSuites()
        //
        //    => new int[] {
        //           CipherSuite.TLS_AES_256_GCM_SHA384,
        //           CipherSuite.TLS_CHACHA20_POLY1305_SHA256,
        //           CipherSuite.TLS_AES_128_GCM_SHA256,
        //       };

        #region (protected override) GetSniServerNames()

        /// <summary>
        /// Advertise the target hostname via TLS SNI (RFC 6066 § 3) when connecting by DNS name.
        /// Literal IP addresses are omitted as RFC 6066 § 3 forbids them in host_name SNI entries.
        /// </summary>
        protected override IList<ServerName>? GetSniServerNames()
        {

            if (ExpectedIPAddress is not null)
                return null;

            // DomainName.ToString() appends a trailing root dot; strip it so RFC 6066 § 3
            // host_name omits the trailing dot and literal IP addresses are recognized and omitted.
            var host = ExpectedHostname?.ToString().TrimEnd('.').Trim('[', ']');

            if (String.IsNullOrWhiteSpace(host) ||
                System.Net.IPAddress.TryParse(host, out _))
            {
                return null;
            }

            return [
                       new ServerName(
                           NameType.host_name,
                           System.Text.Encoding.ASCII.GetBytes(host)
                       )
                   ];

        }

        #endregion

        #region (override) GetClientExtensions()

        public override IDictionary<Int32, Byte[]> GetClientExtensions()
        {

            var clientExtensions = base.GetClientExtensions();

            clientExtensions ??= new Dictionary<Int32, Byte[]>();

            TlsExtensionsUtilities.AddAlpnExtensionClient(
                clientExtensions,
                [ProtocolName.Ntske_1]
            );

            return clientExtensions;

        }

        #endregion

        #region (override) GetAuthentication()

        public override TlsAuthentication GetAuthentication()
        {
            return new ValidatingTlsAuthentication(
                       this,
                       remoteCertificateValidator
                   );
        }

        #endregion

    }


    public class ValidatingTlsAuthentication(NTSKE_TLSClient                                                NTSKETLSClient,
                                             RemoteTLSServerCertificateValidationHandler<NTSKE_TLSClient>?  RemoteCertificateValidator   = null)

        : TlsAuthentication

    {

        #region Data

        private readonly RemoteTLSServerCertificateValidationHandler<NTSKE_TLSClient>? remoteCertificateValidator = RemoteCertificateValidator;

        #endregion


        public TlsCredentials GetClientCredentials(Org.BouncyCastle.Tls.CertificateRequest CertificateRequest)
        {
            // We don't do client-certificate-based auth here:
            return null!;
        }

        public void NotifyServerCertificate(TlsServerCertificate ServerCertificate)
        {

            var certList = ServerCertificate.Certificate.GetCertificateList();
            if (certList is null || certList.Length == 0)
                throw new TlsFatalAlert(AlertDescription.certificate_unknown);

            var certificateChain  = certList.
                                        Select(certificate => X509CertificateLoader.LoadCertificate(certificate.GetEncoded())).
                                        ToArray();
            var remoteCertificate = certificateChain[0];
            var transferred       = false;

            try
            {

                // Validate the chain with .NET's X509Chain, asking about revocation only where no
                // validator of one's own is there to ask - see ChainPolicyFor.
                using var chain = new X509Chain {
                                      ChainPolicy = ChainPolicyFor(AskHere: remoteCertificateValidator is null)
                                  };

                // When the caller injected a clock (for example a RoughtimeTimeProvider on a
                // cold-start device whose OS clock is still at 1970-01-01), evaluate certificate
                // NotBefore/NotAfter against that clock rather than the unset OS clock.
                if (NTSKETLSClient.TimeProvider is { } verificationClock &&
                    !ReferenceEquals(verificationClock, System.TimeProvider.System))
                {
                    chain.ChainPolicy.VerificationTime        = verificationClock.GetUtcNow().UtcDateTime;
                    chain.ChainPolicy.VerificationTimeIgnored = false;
                }


                foreach (var cert in certificateChain.Skip(1))
                    chain.ChainPolicy.ExtraStore.Add(cert);


                var policyErrors = SslPolicyErrors.None;

                // Validate the chain via the leafCertificate.
                // Some platforms (notably Windows CryptoAPI on Ed25519-signed certificates) throw
                // CryptographicException from X509Chain.Build when the signature algorithm is not
                // supported by the OS chain engine. Treat that as a chain error rather than letting
                // it escape as TLS internal_error(80), so TLSInfo is still populated and a custom
                // validator (e.g. certificate pinning) can still decide.
                Boolean chainBuilt;
                try
                {
                    chainBuilt = chain.Build(remoteCertificate);
                }
                catch (System.Security.Cryptography.CryptographicException)
                {
                    chainBuilt    = false;
                    policyErrors |= SslPolicyErrors.RemoteCertificateChainErrors;
                }

                if (ChainErrorsOf(chainBuilt, chain.ChainStatus.Select(status => status.Status)))
                    policyErrors |= SslPolicyErrors.RemoteCertificateChainErrors;

                if (NTSKETLSClient.ExpectedIPAddress is { } expectedIP)
                {
                    if (!remoteCertificate.MatchesIPAddress(expectedIP.ToDotNet()))
                        policyErrors |= SslPolicyErrors.RemoteCertificateNameMismatch;
                }
                else if (NTSKETLSClient.ExpectedHostname is not null &&
                         !HostnameMatches(remoteCertificate, NTSKETLSClient.ExpectedHostname.ToString()))
                {
                    policyErrors |= SslPolicyErrors.RemoteCertificateNameMismatch;
                }

                // Everything the validation found, kept before anything is decided on it - see
                // NTSKE_TLSInfo. The chain as built here rather than as sent, because its end is
                // the root this machine judged the certificate by; and copied, because the chain
                // disposes of its own certificates with itself.
                NTSKETLSClient.SetCertificateInfo(
                    remoteCertificate,
                    certificateChain,
                    policyErrors,
                    ValidatedChain:   [.. chain.ChainElements.Select(element => X509CertificateLoader.LoadCertificate(element.Certificate.RawData))],
                    ChainStatus:      [.. chain.ChainStatus.  Select(status  => status.Status)],
                    CheckedHostname:  NTSKETLSClient.ExpectedHostname,
                    RevocationMode:   chain.ChainPolicy.RevocationMode
                );
                transferred = true;

                if (remoteCertificateValidator is not null)
                {

                    var tlsValidationResult = remoteCertificateValidator(
                                                   this,
                                                   remoteCertificate,
                                                   chain,
                                                   NTSKETLSClient,
                                                   policyErrors
                                               );

                    if (!tlsValidationResult.IsValid)
                        throw new TlsFatalAlert(AlertDescription.certificate_unknown);

                    return;

                }

                if (policyErrors != SslPolicyErrors.None)
                    throw new TlsFatalAlert(AlertDescription.certificate_unknown);

            }
            finally
            {
                if (!transferred)
                {
                    foreach (var cert in certificateChain)
                        cert.Dispose();
                }
            }

        }

        /// <summary>
        /// How the chain of the server's certificate is built: asking whether anything in it is
        /// revoked, or leaving that to a validator of one's own.
        /// </summary>
        /// <remarks>
        /// Where it is asked here, it is asked online, of the whole chain, for at most
        /// <see cref="NTSKE_TLSClient.RevocationWait"/>, and a certificate whose status could not
        /// be had is not held against it - see <see cref="ChainErrorsOf"/>. Where a validator
        /// judges the certificate, it is not asked here: the validator is handed the chain to
        /// ask itself, as it sees fit and within a time limit of its own. A chain asked about
        /// here already would have held the handshake up for as long as the operating system
        /// waits for a list out of reach, and made a revoked certificate a chain that does not
        /// validate rather than a certificate that is revoked.
        /// </remarks>
        /// <param name="AskHere">Whether no validator of one's own judges the certificate.</param>
        public static X509ChainPolicy ChainPolicyFor(Boolean AskHere)

            => AskHere
                   ? new X509ChainPolicy {
                         RevocationMode       = X509RevocationMode.Online,
                         RevocationFlag       = X509RevocationFlag.EntireChain,
                         UrlRetrievalTimeout  = NTSKE_TLSClient.RevocationWait,
                         VerificationFlags    = X509VerificationFlags.IgnoreEndRevocationUnknown                  |
                                                X509VerificationFlags.IgnoreCertificateAuthorityRevocationUnknown |
                                                X509VerificationFlags.IgnoreRootRevocationUnknown
                     }
                   : new X509ChainPolicy {
                         RevocationMode       = X509RevocationMode.NoCheck,
                         VerificationFlags    = X509VerificationFlags.NoFlag
                     };

        /// <summary>
        /// Whether a chain that was built - or not - has errors: whether it did not build for
        /// anything but a revocation status that could not be had.
        /// </summary>
        /// <remarks>
        /// A list or a responder out of reach is not held against the certificate. The flags that
        /// say so are not reported the same way everywhere: where the platform reports the chain
        /// as not built for them alone, it is built all the same. A certificate that is revoked,
        /// and everything else, is an error.
        /// </remarks>
        /// <param name="Built">What building the chain returned.</param>
        /// <param name="ChainStatus">What the chain reported.</param>
        public static Boolean ChainErrorsOf(Boolean                            Built,
                                            IEnumerable<X509ChainStatusFlags>  ChainStatus)

            => !Built &&
               !(ChainStatus.Any() &&
                 ChainStatus.All(status => status is X509ChainStatusFlags.NoError
                                                  or X509ChainStatusFlags.RevocationStatusUnknown
                                                  or X509ChainStatusFlags.OfflineRevocation));

        /// <summary>
        /// Whether the server's certificate was issued for the host this client connected to —
        /// RFC 9525 § 6.3, matching the reference identifier against the presented ones.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The matching itself is <see cref="DNSNamePattern"/>'s. It used to be a dozen lines
        /// here, and it was the wrong dozen lines to own: comparing a wildcard against a host
        /// name is a rule with exactly one correct reading and several plausible wrong ones,
        /// every wrong one accepts a certificate issued for somebody else, and none of them
        /// looks wrong on the page. It belongs somewhere it can be tested once.
        /// </para>
        /// <para>
        /// The subject alternative names are the only names consulted. The Common Name fallback
        /// through GetNameInfo is gone: RFC 9525 § 6.1 dropped it, browsers stopped honouring it
        /// years before that, and a client that keeps it accepts certificates that no
        /// certificate authority may issue any more. It was also worse than it looked here —
        /// GetNameInfo reports one name, so a certificate valid for several was judged on
        /// whichever the platform picked.
        /// </para>
        /// </remarks>
        private static Boolean HostnameMatches(X509Certificate2  Certificate,
                                               String            Hostname)
        {

            // DomainName.ToString() appends a trailing root dot; strip it before IP literal detection.
            var trimmed = Hostname.TrimEnd('.').Trim('[', ']');

            if (System.Net.IPAddress.TryParse(trimmed, out var ipAddress))
                return Certificate.MatchesIPAddress(ipAddress);

            return DomainName.TryParse(Hostname, out var hostName, out _) &&
                   Certificate.MatchesHostName(hostName);

        }

    }

}
