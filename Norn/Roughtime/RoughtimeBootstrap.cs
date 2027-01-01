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
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Norn.NTS;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Roughtime
{

    /// <summary>
    /// A <see cref="TimeProvider"/> anchored to a cryptographically verified RFC 10049 Roughtime
    /// measurement and advanced monotonically via <see cref="Stopwatch"/> — independent of the
    /// operating system's wall clock (RFC 10049 § 6).
    /// </summary>
    /// <remarks>
    /// Intended as an NTS cold-start bootstrap clock for devices whose system RTC is unset or
    /// reset (e.g. 1970-01-01): pass this provider to <c>NTSClient(..., TimeProvider: ...)</c> and
    /// validate X.509 certificate <c>notBefore</c>/<c>notAfter</c> bounds against it before
    /// NTS/NTP takes over for millisecond-level synchronization.
    /// </remarks>
    public sealed class RoughtimeTimeProvider : TimeProvider
    {

        #region Data

        private readonly DateTimeOffset  anchorTime;
        private readonly Int64           anchorTimestamp;

        #endregion

        #region Properties

        /// <summary>
        /// The verified Roughtime midpoint at bootstrap time.
        /// </summary>
        public DateTimeOffset  AnchorTime             { get => anchorTime; }

        /// <summary>
        /// Initial uncertainty radius (<c>sigma</c> in RFC 10049 § 6).
        /// </summary>
        public TimeSpan        InitialUncertainty     { get; }

        /// <summary>
        /// Assumed upper bound on local clock frequency error (<c>phi</c> in RFC 10049 § 6,
        /// default: 100 ppm = <c>1e-4</c>).
        /// </summary>
        public Double          FrequencyErrorBound    { get; }

        /// <summary>
        /// Current uncertainty bound <c>sigma + d * phi</c> after elapsed monotonic time <c>d</c>
        /// (RFC 10049 § 6).
        /// </summary>
        public TimeSpan CurrentUncertainty
        {
            get
            {
                var elapsed = Stopwatch.GetElapsedTime(anchorTimestamp);
                return InitialUncertainty + TimeSpan.FromSeconds(elapsed.TotalSeconds * FrequencyErrorBound);
            }
        }

        #endregion

        #region Constructor(s)

        public RoughtimeTimeProvider(DateTimeOffset  AnchorTime,
                                     TimeSpan        InitialUncertainty,
                                     Double          FrequencyErrorBound  = 1e-4)
        {

            if (InitialUncertainty < TimeSpan.Zero)
                throw new ArgumentOutOfRangeException(nameof(InitialUncertainty));

            if (FrequencyErrorBound < 0)
                throw new ArgumentOutOfRangeException(nameof(FrequencyErrorBound));

            this.anchorTime           = AnchorTime.ToUniversalTime();
            this.anchorTimestamp      = Stopwatch.GetTimestamp();
            this.InitialUncertainty   = InitialUncertainty;
            this.FrequencyErrorBound  = FrequencyErrorBound;

        }

        #endregion


        /// <inheritdoc/>
        public override DateTimeOffset GetUtcNow()
            => anchorTime + Stopwatch.GetElapsedTime(anchorTimestamp);

        /// <summary>
        /// Conservatively check whether an X.509 certificate's <c>[NotBefore, NotAfter]</c>
        /// validity window contains the entire Roughtime uncertainty interval
        /// <c>[now - CurrentUncertainty, now + CurrentUncertainty]</c> (RFC 10049 § 6,
        /// RFC 8915 § 8.5).
        /// </summary>
        /// <remarks>
        /// Requiring full containment rather than mere overlap fails closed: a certificate that
        /// expired just before <c>now</c> or expires within the uncertainty radius cannot slip
        /// through regardless of where the true time lies within <c>± CurrentUncertainty</c>.
        /// </remarks>
        public Boolean IsCertificateValidNow(DateTimeOffset NotBefore, DateTimeOffset NotAfter)
        {

            var now         = GetUtcNow();
            var uncertainty = CurrentUncertainty;

            if (now - DateTimeOffset.MinValue < uncertainty ||
                DateTimeOffset.MaxValue - now < uncertainty)
            {
                return false;
            }

            return (now - uncertainty) >= NotBefore &&
                   (now + uncertainty) <= NotAfter;

        }

        /// <summary>
        /// Check whether an NTP measurement's claimed server time lies within the RFC 10049 § 6
        /// Roughtime bounding interval around <see cref="GetUtcNow"/>.
        /// </summary>
        public Boolean IsWithinRoughBound(DateTimeOffset ClaimedUtcTime, TimeSpan? ExtraMargin = null)
        {
            var delta = (ClaimedUtcTime - GetUtcNow()).Duration();
            return delta <= CurrentUncertainty + (ExtraMargin ?? TimeSpan.Zero);
        }

    }


    /// <summary>
    /// Outcome of an NTS cold-start bootstrap via Roughtime (RFC 10049 § 6).
    /// </summary>
    public sealed record RoughtimeBootstrapResult(Boolean                 Success,
                                                  RoughtimeTimeProvider?  TimeProvider,
                                                  RoughtimeChainResult    Chain,
                                                  String?                 ErrorMessage);


    /// <summary>
    /// High-level NTS cold-start helper (RFC 10049 § 6): establishes a verified rough clock from
    /// one or more trusted Roughtime servers so NTS-KE can validate X.509 certificates even when
    /// the local system clock is unset.
    /// </summary>
    public static class RoughtimeBootstrap
    {

        /// <summary>
        /// Run a chained Roughtime query across <paramref name="Servers"/> and return a monotonic
        /// <see cref="RoughtimeTimeProvider"/> ready for <c>NTSClient</c>.
        /// </summary>
        public static async Task<RoughtimeBootstrapResult> EstablishAsync(IReadOnlyList<RoughtimeServerEndpoint>  Servers,
                                                                          TimeSpan?                               Timeout              = null,
                                                                          Boolean                                 RepeatTwice          = true,
                                                                          Int32                                   MinimumResponses     = 2,
                                                                          Double                                  FrequencyErrorBound  = 1e-4,
                                                                          CancellationToken                       CancellationToken    = default)
        {

            var client = new RoughtimeClient(Timeout);
            var chain  = await client.QueryChainAsync(Servers, RepeatTwice, MinimumResponses, CancellationToken).ConfigureAwait(false);

            if (!chain.Success || chain.Midpoint is null || chain.Radius is null)
                return new RoughtimeBootstrapResult(false, null, chain, chain.ErrorMessage ?? "Roughtime bootstrap failed.");

            var provider = new RoughtimeTimeProvider(chain.Midpoint.Value, chain.Radius.Value, FrequencyErrorBound);

            return new RoughtimeBootstrapResult(true, provider, chain, null);

        }

        /// <summary>
        /// Build a strict <see cref="RemoteTLSServerCertificateValidationHandler{NTSKE_TLSClient}"/>
        /// that validates the server's X.509 certificate chain and hostname against
        /// <paramref name="TimeProvider"/> (RFC 10049 § 6) and, optionally, against
        /// <paramref name="CustomTrustRoots"/> (for private PKI or hermetic test roots).
        /// </summary>
        /// <remarks>
        /// Unlike an <c>--insecure</c> bypass, this validator enforces both hostname/IP matching
        /// and cryptographic chain validation, evaluating <c>NotBefore</c>/<c>NotAfter</c> at
        /// <see cref="RoughtimeTimeProvider.GetUtcNow"/> (within
        /// <see cref="RoughtimeTimeProvider.CurrentUncertainty"/>).
        /// </remarks>
        public static RemoteTLSServerCertificateValidationHandler<NTSKE_TLSClient> CreateCertificateValidator(
            RoughtimeTimeProvider          TimeProvider,
            X509Certificate2Collection?    CustomTrustRoots  = null)
        {

            ArgumentNullException.ThrowIfNull(TimeProvider);

            return (sender, certificate, chain, tlsClient, policyErrors) =>
            {

                if (certificate is null)
                    return TLSValidationResult.Failed("Server presented no certificate.");

                if (policyErrors.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch))
                    return TLSValidationResult.Failed("Server certificate hostname/IP mismatch.");

                if (!TimeProvider.IsCertificateValidNow(
                        new DateTimeOffset(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero),
                        new DateTimeOffset(certificate.NotAfter. ToUniversalTime(), TimeSpan.Zero)))
                {
                    return TLSValidationResult.Failed(
                        $"Server certificate validity [{certificate.NotBefore.ToUniversalTime():u}, {certificate.NotAfter.ToUniversalTime():u}] " +
                        $"does not cover Roughtime clock {TimeProvider.GetUtcNow():u} (± {TimeProvider.CurrentUncertainty.TotalSeconds:0.#} s)."
                    );
                }

                if (CustomTrustRoots is null || CustomTrustRoots.Count == 0)
                {
                    return policyErrors == SslPolicyErrors.None
                               ? TLSValidationResult.Success()
                               : TLSValidationResult.Failed($"Certificate validation failed: {policyErrors}.");
                }

                using var customChain = new X509Chain();
                customChain.ChainPolicy.RevocationMode          = X509RevocationMode.NoCheck;
                customChain.ChainPolicy.TrustMode               = X509ChainTrustMode.CustomRootTrust;
                customChain.ChainPolicy.VerificationTime        = TimeProvider.GetUtcNow().UtcDateTime;
                customChain.ChainPolicy.VerificationTimeIgnored = false;

                foreach (var root in CustomTrustRoots)
                    customChain.ChainPolicy.CustomTrustStore.Add(root);

                if (chain is not null)
                {
                    foreach (var elem in chain.ChainElements)
                    {
                        if (!elem.Certificate.RawData.AsSpan().SequenceEqual(certificate.RawData))
                            customChain.ChainPolicy.ExtraStore.Add(elem.Certificate);
                    }
                }

                var built = customChain.Build(certificate);
                if (!built)
                {
                    var reasons = String.Join(", ", customChain.ChainStatus.Select(s => $"{s.Status}: {s.StatusInformation.Trim()}"));
                    return TLSValidationResult.Failed($"Custom-root chain validation failed at Roughtime {TimeProvider.GetUtcNow():u}: {reasons}");
                }

                return TLSValidationResult.Success();

            };

        }

    }

}
