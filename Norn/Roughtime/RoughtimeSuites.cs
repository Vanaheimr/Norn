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
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Roughtime
{

    /// <summary>
    /// A crypto-agile signature suite bound to a single Roughtime version identifier
    /// (RFC 10049 § 9.5, § 12.2).
    /// </summary>
    /// <remarks>
    /// Every suite pins its version number, key/signature sizes, signing/verification primitives,
    /// and null-terminated domain-separation context strings so that standard RFC 10049 v1
    /// (Ed25519), Ed448, FIPS 204 ML-DSA, FIPS 205 SLH-DSA, and classical+PQC hybrids share one
    /// uniform wire format with zero algorithm-confusion risk.
    /// </remarks>
    public interface IRoughtimeSignatureSuite
    {

        /// <summary>
        /// The uint32 version number carried in <c>VER</c> and <c>VERS</c>.
        /// </summary>
        UInt32   VersionId             { get; }

        /// <summary>
        /// Canonical <c>publicKeyType</c> identifier used in RFC 10049 § 8.3 server lists
        /// (e.g. <c>"ed25519"</c>, <c>"ed448"</c>, <c>"ml-dsa-65"</c>, <c>"ed25519+ml-dsa-65"</c>).
        /// </summary>
        String   PublicKeyType         { get; }

        /// <summary>
        /// Raw public key length in octets (before 4-octet wire alignment).
        /// </summary>
        Int32    PublicKeySize         { get; }

        /// <summary>
        /// Wire-encoded public key length in <c>DELE.PUBK</c> (multiple of 4 per RFC 10049 § 4.2).
        /// </summary>
        Int32    WirePublicKeySize     => (PublicKeySize + 3) & ~3;

        /// <summary>
        /// Raw signature length in octets (before 4-octet wire alignment).
        /// </summary>
        Int32    SignatureSize         { get; }

        /// <summary>
        /// Wire-encoded signature length in <c>SIG</c> (multiple of 4 per RFC 10049 § 4.2).
        /// </summary>
        Int32    WireSignatureSize     => (SignatureSize + 3) & ~3;

        /// <summary>
        /// Whether this suite uses post-quantum (or hybrid post-quantum) cryptography.
        /// </summary>
        Boolean  IsPostQuantum         { get; }

        /// <summary>
        /// Null-terminated domain-separation context string for <c>CERT.SIG</c> over <c>DELE</c>.
        /// </summary>
        Byte[]   DelegationContext     { get; }

        /// <summary>
        /// Null-terminated domain-separation context string for root <c>SIG</c> over <c>SREP</c>.
        /// </summary>
        Byte[]   ResponseContext              { get; }

        /// <summary>
        /// Optional legacy/interoperability alternate delegation context string accepted during
        /// verification only (used solely for RFC 10049 v1 Ed25519, where RFC 10049 § 5.2.6 prose
        /// uses lowercase <c>"Roughtime v1 ..."</c> while RFC 10049 Appendix B test vectors and
        /// <c>draft-ietf-ntp-roughtime-19</c> servers sign with <c>"RoughTime v1 ..."</c>).
        /// </summary>
        Byte[]?  AlternateDelegationContext   => null;

        /// <summary>
        /// Optional legacy/interoperability alternate response context string accepted during
        /// verification only (see <see cref="AlternateDelegationContext"/>).
        /// </summary>
        Byte[]?  AlternateResponseContext     => null;

        /// <summary>
        /// Generate a fresh key pair for this suite.
        /// </summary>
        RoughtimeKeyPair GenerateKeyPair();

        /// <summary>
        /// Sign <c>Context || Payload</c> with <paramref name="PrivateKey"/>.
        /// </summary>
        Byte[] Sign(ReadOnlySpan<Byte>  PrivateKey,
                    ReadOnlySpan<Byte>  Context,
                    ReadOnlySpan<Byte>  Payload);

        /// <summary>
        /// Verify <paramref name="Signature"/> over <c>Context || Payload</c> under <paramref name="PublicKey"/>.
        /// </summary>
        Boolean Verify(ReadOnlySpan<Byte>  PublicKey,
                       ReadOnlySpan<Byte>  Context,
                       ReadOnlySpan<Byte>  Payload,
                       ReadOnlySpan<Byte>  Signature);

    }


    /// <summary>
    /// A long-term or ephemeral Roughtime key pair bound to its <see cref="IRoughtimeSignatureSuite"/>.
    /// </summary>
    public sealed class RoughtimeKeyPair
    {

        /// <summary>
        /// The signature suite this key pair belongs to.
        /// </summary>
        public IRoughtimeSignatureSuite  Suite            { get; }

        /// <summary>
        /// Raw encoded public key bytes (length equals <c>Suite.PublicKeySize</c>).
        /// </summary>
        public Byte[]                    PublicKey        { get; }

        /// <summary>
        /// Raw encoded private key bytes.
        /// </summary>
        public Byte[]                    PrivateKey       { get; }

        /// <summary>
        /// The 32-octet RFC 10049 § 5.1.4 <c>SRV</c> identifier: <c>SHA-512(0xff || PublicKey)[0..32]</c>.
        /// </summary>
        public Byte[]                    ServerId         { get; }

        /// <summary>
        /// Base64 encoding of <see cref="PublicKey"/>, as used in RFC 10049 § 8.3 server lists.
        /// </summary>
        public String                    PublicKeyBase64
            => Convert.ToBase64String(PublicKey);


        public RoughtimeKeyPair(IRoughtimeSignatureSuite  Suite,
                                Byte[]                    PublicKey,
                                Byte[]                    PrivateKey)
        {

            ArgumentNullException.ThrowIfNull(Suite);
            ArgumentNullException.ThrowIfNull(PublicKey);
            ArgumentNullException.ThrowIfNull(PrivateKey);

            if (PublicKey.Length != Suite.PublicKeySize)
                throw new ArgumentException($"Public key for {Suite.PublicKeyType} must be {Suite.PublicKeySize} octets, not {PublicKey.Length}.", nameof(PublicKey));

            this.Suite       = Suite;
            this.PublicKey   = (Byte[]) PublicKey.Clone();
            this.PrivateKey  = (Byte[]) PrivateKey.Clone();
            this.ServerId    = RoughtimeMerkleTree.ComputeServerId(this.PublicKey);

        }

    }


    /// <summary>
    /// Registry of supported Roughtime signature suites (RFC 10049 v1 Ed25519 plus crypto-agile
    /// Ed448, FIPS 204 ML-DSA, classical+PQC hybrids and FIPS 205 SLH-DSA).
    /// </summary>
    public static class RoughtimeSuites
    {

        public static IRoughtimeSignatureSuite  Ed25519                { get; } = new Ed25519RoughtimeSuite();
        public static IRoughtimeSignatureSuite  Ed448                  { get; } = new Ed448RoughtimeSuite();
        public static IRoughtimeSignatureSuite  MLDsa44                { get; } = new MLDsaRoughtimeSuite(RoughtimeVersions.MLDsa44, "ml-dsa-44", MLDsaParameters.ml_dsa_44, 1312, 2420);
        public static IRoughtimeSignatureSuite  MLDsa65                { get; } = new MLDsaRoughtimeSuite(RoughtimeVersions.MLDsa65, "ml-dsa-65", MLDsaParameters.ml_dsa_65, 1952, 3309);
        public static IRoughtimeSignatureSuite  MLDsa87                { get; } = new MLDsaRoughtimeSuite(RoughtimeVersions.MLDsa87, "ml-dsa-87", MLDsaParameters.ml_dsa_87, 2592, 4627);
        public static IRoughtimeSignatureSuite  HybridEd25519MLDsa65   { get; } = new HybridRoughtimeSuite(RoughtimeVersions.Hybrid_Ed25519_MLDsa65, "ed25519+ml-dsa-65", Ed25519, MLDsa65);
        public static IRoughtimeSignatureSuite  HybridEd448MLDsa87     { get; } = new HybridRoughtimeSuite(RoughtimeVersions.Hybrid_Ed448_MLDsa87,   "ed448+ml-dsa-87",   Ed448,   MLDsa87);
        public static IRoughtimeSignatureSuite  SlhDsaSha2_128s        { get; } = new SlhDsaRoughtimeSuite(RoughtimeVersions.SlhDsaSha2_128s, "slh-dsa-sha2-128s", SlhDsaParameters.slh_dsa_sha2_128s, 32, 7856);

        private static readonly ConcurrentDictionary<UInt32, IRoughtimeSignatureSuite>  byVersion = new ();
        private static readonly ConcurrentDictionary<String, IRoughtimeSignatureSuite>  byName    = new (StringComparer.OrdinalIgnoreCase);

        static RoughtimeSuites()
        {
            Register(Ed25519);
            Register(Ed448);
            Register(MLDsa44);
            Register(MLDsa65);
            Register(MLDsa87);
            Register(HybridEd25519MLDsa65);
            Register(HybridEd448MLDsa87);
            Register(SlhDsaSha2_128s);
        }


        /// <summary>
        /// All currently registered signature suites, sorted by ascending version identifier.
        /// </summary>
        public static IReadOnlyList<IRoughtimeSignatureSuite> All
            => [ .. byVersion.Values.OrderBy(suite => suite.VersionId) ];


        /// <summary>
        /// Register an additional custom or future signature suite (e.g., FN-DSA / Falcon).
        /// </summary>
        public static void Register(IRoughtimeSignatureSuite Suite)
        {
            ArgumentNullException.ThrowIfNull(Suite);
            byVersion[Suite.VersionId]    = Suite;
            byName[Suite.PublicKeyType]   = Suite;
        }


        public static Boolean TryGetByVersion(UInt32                                           VersionId,
                                              [NotNullWhen(true)] out IRoughtimeSignatureSuite? Suite)
            => byVersion.TryGetValue(VersionId, out Suite);


        public static Boolean TryGetByPublicKeyType(String                                           PublicKeyType,
                                                    [NotNullWhen(true)] out IRoughtimeSignatureSuite? Suite)
            => byName.TryGetValue(PublicKeyType, out Suite);


        /// <summary>
        /// Pad a raw key or signature to a multiple of 4 octets with trailing zeros so every
        /// RFC 10049 § 4.2 tag offset stays 4-octet aligned (no-op when already aligned, e.g. Ed25519).
        /// </summary>
        public static Byte[] PadTo4(ReadOnlySpan<Byte> Raw)
        {
            var aligned = (Raw.Length + 3) & ~3;
            if (aligned == Raw.Length)
                return Raw.ToArray();

            var padded = new Byte[aligned];
            Raw.CopyTo(padded);
            return padded;
        }

        /// <summary>
        /// Strip trailing zero alignment octets from a wire-encoded key or signature, rejecting
        /// any non-zero padding octet to prevent malleability.
        /// </summary>
        public static Boolean TryUnpadFrom4(ReadOnlySpan<Byte>       Wire,
                                            Int32                    RawLength,
                                            out ReadOnlySpan<Byte>   Raw)
        {
            var aligned = (RawLength + 3) & ~3;
            if (Wire.Length != aligned)
            {
                Raw = default;
                return false;
            }

            for (var i = RawLength; i < aligned; i++)
            {
                if (Wire[i] != 0)
                {
                    Raw = default;
                    return false;
                }
            }

            Raw = Wire[..RawLength];
            return true;
        }

        internal static Byte[] MakeContext(String Text)
        {
            var bytes = new Byte[Encoding.ASCII.GetByteCount(Text) + 1];
            Encoding.ASCII.GetBytes(Text, bytes);
            bytes[^1] = 0x00;
            return bytes;
        }

        internal static Byte[] Combine(ReadOnlySpan<Byte> Context, ReadOnlySpan<Byte> Payload)
        {
            var combined = new Byte[Context.Length + Payload.Length];
            Context.CopyTo(combined);
            Payload.CopyTo(combined.AsSpan(Context.Length));
            return combined;
        }


        #region Ed25519 (RFC 10049 v1)

        private sealed class Ed25519RoughtimeSuite : IRoughtimeSignatureSuite
        {

            public UInt32   VersionId          => RoughtimeVersions.V1_Ed25519;
            public String   PublicKeyType      => "ed25519";
            public Int32    PublicKeySize      => 32;
            public Int32    SignatureSize      => 64;
            public Boolean  IsPostQuantum      => false;
            public Byte[]   DelegationContext           { get; } = MakeContext("Roughtime v1 delegation signature");
            public Byte[]   ResponseContext             { get; } = MakeContext("Roughtime v1 response signature");
            // RFC 10049 Appendix B vectors (generated 2026-03-16) and draft-ietf-ntp-roughtime-19
            // servers use capital 'T' ("RoughTime v1 ..."), whereas RFC 10049 § 5.2.1 / § 5.2.6
            // prose uses lowercase 't' ("Roughtime v1 ..."). Accepting both on verification keeps
            // delegation and response contexts strictly disjoint while interoperating with both.
            public Byte[]?  AlternateDelegationContext  { get; } = MakeContext("RoughTime v1 delegation signature");
            public Byte[]?  AlternateResponseContext    { get; } = MakeContext("RoughTime v1 response signature");

            public RoughtimeKeyPair GenerateKeyPair()
            {
                // RFC 10049 § 9.3: generated via RFC 8032 § 5.1.5 procedure.
                var privateKey = new Ed25519PrivateKeyParameters(new SecureRandom());
                var publicKey  = privateKey.GeneratePublicKey();
                return new RoughtimeKeyPair(this, publicKey.GetEncoded(), privateKey.GetEncoded());
            }

            public Byte[] Sign(ReadOnlySpan<Byte> PrivateKey, ReadOnlySpan<Byte> Context, ReadOnlySpan<Byte> Payload)
            {
                var key    = new Ed25519PrivateKeyParameters(PrivateKey);
                var signer = new Ed25519Signer();
                signer.Init(true, key);
                signer.BlockUpdate(Context);
                signer.BlockUpdate(Payload);
                return signer.GenerateSignature();
            }

            public Boolean Verify(ReadOnlySpan<Byte> PublicKey, ReadOnlySpan<Byte> Context, ReadOnlySpan<Byte> Payload, ReadOnlySpan<Byte> Signature)
            {
                if (PublicKey.Length != PublicKeySize || Signature.Length != SignatureSize)
                    return false;

                try
                {
                    var key      = new Ed25519PublicKeyParameters(PublicKey);
                    var verifier = new Ed25519Signer();
                    verifier.Init(false, key);
                    verifier.BlockUpdate(Context);
                    verifier.BlockUpdate(Payload);
                    return verifier.VerifySignature(Signature.ToArray());
                }
                catch
                {
                    return false;
                }
            }

        }

        #endregion

        #region Ed448 (RFC 8032)

        private sealed class Ed448RoughtimeSuite : IRoughtimeSignatureSuite
        {

            public UInt32   VersionId          => RoughtimeVersions.Ed448;
            public String   PublicKeyType      => "ed448";
            public Int32    PublicKeySize      => 57;
            public Int32    SignatureSize      => 114;
            public Boolean  IsPostQuantum      => false;
            public Byte[]   DelegationContext  { get; } = MakeContext($"Roughtime 0x{RoughtimeVersions.Ed448:X8} delegation signature");
            public Byte[]   ResponseContext    { get; } = MakeContext($"Roughtime 0x{RoughtimeVersions.Ed448:X8} response signature");

            public RoughtimeKeyPair GenerateKeyPair()
            {
                var privateKey = new Ed448PrivateKeyParameters(new SecureRandom());
                var publicKey  = privateKey.GeneratePublicKey();
                return new RoughtimeKeyPair(this, publicKey.GetEncoded(), privateKey.GetEncoded());
            }

            public Byte[] Sign(ReadOnlySpan<Byte> PrivateKey, ReadOnlySpan<Byte> Context, ReadOnlySpan<Byte> Payload)
            {
                var key    = new Ed448PrivateKeyParameters(PrivateKey);
                var signer = new Ed448Signer([]);
                signer.Init(true, key);
                signer.BlockUpdate(Context);
                signer.BlockUpdate(Payload);
                return signer.GenerateSignature();
            }

            public Boolean Verify(ReadOnlySpan<Byte> PublicKey, ReadOnlySpan<Byte> Context, ReadOnlySpan<Byte> Payload, ReadOnlySpan<Byte> Signature)
            {
                if (PublicKey.Length != PublicKeySize || Signature.Length != SignatureSize)
                    return false;

                try
                {
                    var key      = new Ed448PublicKeyParameters(PublicKey);
                    var verifier = new Ed448Signer([]);
                    verifier.Init(false, key);
                    verifier.BlockUpdate(Context);
                    verifier.BlockUpdate(Payload);
                    return verifier.VerifySignature(Signature.ToArray());
                }
                catch
                {
                    return false;
                }
            }

        }

        #endregion

        #region ML-DSA (FIPS 204: ML-DSA-44 / ML-DSA-65 / ML-DSA-87)

        private sealed class MLDsaRoughtimeSuite(UInt32           VersionId,
                                                 String           PublicKeyType,
                                                 MLDsaParameters  Parameters,
                                                 Int32            PublicKeySize,
                                                 Int32            SignatureSize) : IRoughtimeSignatureSuite
        {

            public UInt32   VersionId          { get; } = VersionId;
            public String   PublicKeyType      { get; } = PublicKeyType;
            public Int32    PublicKeySize      { get; } = PublicKeySize;
            public Int32    SignatureSize      { get; } = SignatureSize;
            public Boolean  IsPostQuantum      => true;
            public Byte[]   DelegationContext  { get; } = MakeContext($"Roughtime 0x{VersionId:X8} delegation signature");
            public Byte[]   ResponseContext    { get; } = MakeContext($"Roughtime 0x{VersionId:X8} response signature");

            public RoughtimeKeyPair GenerateKeyPair()
            {
                var generator = new MLDsaKeyPairGenerator();
                generator.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), Parameters));
                var pair       = generator.GenerateKeyPair();
                var privateKey = (MLDsaPrivateKeyParameters) pair.Private;
                var publicKey  = (MLDsaPublicKeyParameters)  pair.Public;
                return new RoughtimeKeyPair(this, publicKey.GetEncoded(), privateKey.GetEncoded());
            }

            public Byte[] Sign(ReadOnlySpan<Byte> PrivateKey, ReadOnlySpan<Byte> Context, ReadOnlySpan<Byte> Payload)
            {
                var key    = MLDsaPrivateKeyParameters.FromEncoding(Parameters, PrivateKey.ToArray());
                var signer = new MLDsaSigner(Parameters, deterministic: true);
                signer.Init(true, key);
                signer.BlockUpdate(Context);
                signer.BlockUpdate(Payload);
                return signer.GenerateSignature();
            }

            public Boolean Verify(ReadOnlySpan<Byte> PublicKey, ReadOnlySpan<Byte> Context, ReadOnlySpan<Byte> Payload, ReadOnlySpan<Byte> Signature)
            {
                if (PublicKey.Length != PublicKeySize || Signature.Length != SignatureSize)
                    return false;

                try
                {
                    var key      = MLDsaPublicKeyParameters.FromEncoding(Parameters, PublicKey.ToArray());
                    var verifier = new MLDsaSigner(Parameters, deterministic: true);
                    verifier.Init(false, key);
                    verifier.BlockUpdate(Context);
                    verifier.BlockUpdate(Payload);
                    return verifier.VerifySignature(Signature.ToArray());
                }
                catch
                {
                    return false;
                }
            }

        }

        #endregion

        #region SLH-DSA (FIPS 205: SLH-DSA-SHA2-128s)

        private sealed class SlhDsaRoughtimeSuite(UInt32            VersionId,
                                                  String            PublicKeyType,
                                                  SlhDsaParameters  Parameters,
                                                  Int32             PublicKeySize,
                                                  Int32             SignatureSize) : IRoughtimeSignatureSuite
        {

            public UInt32   VersionId          { get; } = VersionId;
            public String   PublicKeyType      { get; } = PublicKeyType;
            public Int32    PublicKeySize      { get; } = PublicKeySize;
            public Int32    SignatureSize      { get; } = SignatureSize;
            public Boolean  IsPostQuantum      => true;
            public Byte[]   DelegationContext  { get; } = MakeContext($"Roughtime 0x{VersionId:X8} delegation signature");
            public Byte[]   ResponseContext    { get; } = MakeContext($"Roughtime 0x{VersionId:X8} response signature");

            public RoughtimeKeyPair GenerateKeyPair()
            {
                var generator = new SlhDsaKeyPairGenerator();
                generator.Init(new SlhDsaKeyGenerationParameters(new SecureRandom(), Parameters));
                var pair       = generator.GenerateKeyPair();
                var privateKey = (SlhDsaPrivateKeyParameters) pair.Private;
                var publicKey  = (SlhDsaPublicKeyParameters)  pair.Public;
                return new RoughtimeKeyPair(this, publicKey.GetEncoded(), privateKey.GetEncoded());
            }

            public Byte[] Sign(ReadOnlySpan<Byte> PrivateKey, ReadOnlySpan<Byte> Context, ReadOnlySpan<Byte> Payload)
            {
                var key    = SlhDsaPrivateKeyParameters.FromEncoding(Parameters, PrivateKey.ToArray());
                var signer = new SlhDsaSigner(Parameters, deterministic: true);
                signer.Init(true, key);
                signer.BlockUpdate(Context);
                signer.BlockUpdate(Payload);
                return signer.GenerateSignature();
            }

            public Boolean Verify(ReadOnlySpan<Byte> PublicKey, ReadOnlySpan<Byte> Context, ReadOnlySpan<Byte> Payload, ReadOnlySpan<Byte> Signature)
            {
                if (PublicKey.Length != PublicKeySize || Signature.Length != SignatureSize)
                    return false;

                try
                {
                    var key      = SlhDsaPublicKeyParameters.FromEncoding(Parameters, PublicKey.ToArray());
                    var verifier = new SlhDsaSigner(Parameters, deterministic: true);
                    verifier.Init(false, key);
                    verifier.BlockUpdate(Context);
                    verifier.BlockUpdate(Payload);
                    return verifier.VerifySignature(Signature.ToArray());
                }
                catch
                {
                    return false;
                }
            }

        }

        #endregion

        #region Hybrid (Classical + Post-Quantum: both signatures required)

        private sealed class HybridRoughtimeSuite(UInt32                    VersionId,
                                                  String                    PublicKeyType,
                                                  IRoughtimeSignatureSuite  Classical,
                                                  IRoughtimeSignatureSuite  PostQuantum) : IRoughtimeSignatureSuite
        {

            public UInt32   VersionId          { get; } = VersionId;
            public String   PublicKeyType      { get; } = PublicKeyType;
            public Int32    PublicKeySize      { get; } = Classical.PublicKeySize + PostQuantum.PublicKeySize;
            public Int32    SignatureSize      { get; } = Classical.SignatureSize + PostQuantum.SignatureSize;
            public Boolean  IsPostQuantum      => true;
            public Byte[]   DelegationContext  { get; } = MakeContext($"Roughtime 0x{VersionId:X8} delegation signature");
            public Byte[]   ResponseContext    { get; } = MakeContext($"Roughtime 0x{VersionId:X8} response signature");

            private readonly Int32 classicalPrivateKeySize = Classical.VersionId == RoughtimeVersions.V1_Ed25519 ? 32 : 57;

            public RoughtimeKeyPair GenerateKeyPair()
            {
                var c = Classical.  GenerateKeyPair();
                var p = PostQuantum.GenerateKeyPair();

                var pub  = new Byte[c.PublicKey.Length  + p.PublicKey.Length];
                var priv = new Byte[c.PrivateKey.Length + p.PrivateKey.Length];

                c.PublicKey. CopyTo(pub,  0);
                p.PublicKey. CopyTo(pub,  c.PublicKey.Length);
                c.PrivateKey.CopyTo(priv, 0);
                p.PrivateKey.CopyTo(priv, c.PrivateKey.Length);

                return new RoughtimeKeyPair(this, pub, priv);
            }

            public Byte[] Sign(ReadOnlySpan<Byte> PrivateKey, ReadOnlySpan<Byte> Context, ReadOnlySpan<Byte> Payload)
            {
                if (PrivateKey.Length <= classicalPrivateKeySize)
                    throw new ArgumentException($"Hybrid private key for {PublicKeyType} is truncated.", nameof(PrivateKey));

                var cSig = Classical.  Sign(PrivateKey[..classicalPrivateKeySize], Context, Payload);
                var pSig = PostQuantum.Sign(PrivateKey[classicalPrivateKeySize..], Context, Payload);

                var combined = new Byte[cSig.Length + pSig.Length];
                cSig.CopyTo(combined, 0);
                pSig.CopyTo(combined, cSig.Length);
                return combined;
            }

            public Boolean Verify(ReadOnlySpan<Byte> PublicKey, ReadOnlySpan<Byte> Context, ReadOnlySpan<Byte> Payload, ReadOnlySpan<Byte> Signature)
            {
                if (PublicKey.Length != PublicKeySize || Signature.Length != SignatureSize)
                    return false;

                var cOk = Classical.Verify(PublicKey[..Classical.PublicKeySize],
                                           Context,
                                           Payload,
                                           Signature[..Classical.SignatureSize]);

                var pOk = PostQuantum.Verify(PublicKey[Classical.PublicKeySize..],
                                             Context,
                                             Payload,
                                             Signature[Classical.SignatureSize..]);

                // Both halves MUST verify (AND combiner).
                return cOk && pOk;
            }

        }

        #endregion

    }

}
