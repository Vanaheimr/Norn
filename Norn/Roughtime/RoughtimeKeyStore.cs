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

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Roughtime
{

    /// <summary>
    /// Persistent JSON storage for long-term RFC 10049 Roughtime server root key pairs, so
    /// <c>norn serve --roughtime-keys &lt;file&gt;</c> retains a stable public identity across
    /// restarts.
    /// </summary>
    /// <remarks>
    /// Private key bytes are never included in exceptions or logs. On Unix platforms, created
    /// files are restricted to owner read/write (<c>0600</c>) before moving into place.
    /// </remarks>
    public static class RoughtimeKeyStore
    {

        private const Int32 CurrentFormatVersion = 1;


        /// <summary>
        /// Load root key pairs from <paramref name="FilePath"/> if it exists; otherwise generate
        /// fresh key pairs for <paramref name="SuitesToCreate"/> (default: Ed25519), persist them
        /// atomically to <paramref name="FilePath"/> and return them.
        /// </summary>
        public static (IReadOnlyList<RoughtimeKeyPair> Keys, Boolean Created) LoadOrCreate(
            String                                   FilePath,
            IEnumerable<IRoughtimeSignatureSuite>?   SuitesToCreate  = null)
        {

            if (String.IsNullOrWhiteSpace(FilePath))
                throw new ArgumentException("Key store file path must not be empty.", nameof(FilePath));

            if (File.Exists(FilePath))
                return (Load(FilePath), false);

            var suites = SuitesToCreate?.ToArray() ?? [];
            if (suites.Length == 0)
                suites = [ RoughtimeSuites.Ed25519 ];

            var keys = suites.Select(suite => suite.GenerateKeyPair()).ToArray();
            Save(FilePath, keys);
            return (keys, true);

        }


        /// <summary>
        /// Load and cryptographically self-verify all root key pairs stored in
        /// <paramref name="FilePath"/>.
        /// </summary>
        public static IReadOnlyList<RoughtimeKeyPair> Load(String FilePath)
        {

            if (String.IsNullOrWhiteSpace(FilePath))
                throw new ArgumentException("Key store file path must not be empty.", nameof(FilePath));

            var json = File.ReadAllText(FilePath);
            var root = JObject.Parse(json);

            if (root["keys"] is not JArray keyArray || keyArray.Count == 0)
                throw new InvalidDataException($"Roughtime key store '{FilePath}' must contain a non-empty 'keys' array.");

            var keys = new List<RoughtimeKeyPair>(keyArray.Count);

            for (var i = 0; i < keyArray.Count; i++)
            {

                if (keyArray[i] is not JObject obj)
                    throw new InvalidDataException($"Roughtime key store '{FilePath}': entry {i} is not a JSON object.");

                var keyType = obj["publicKeyType"]?.Value<String>();
                var ver     = obj["version"]?.Value<UInt32?>();

                IRoughtimeSignatureSuite? suite = null;
                if (keyType is not null && RoughtimeSuites.TryGetByPublicKeyType(keyType, out var byName))
                    suite = byName;
                else if (ver is UInt32 v && RoughtimeSuites.TryGetByVersion(v, out var byVer))
                    suite = byVer;

                if (suite is null)
                    throw new InvalidDataException($"Roughtime key store '{FilePath}': entry {i} has unknown suite '{keyType}' / version '{ver}'.");

                var pubB64  = obj["publicKey"]?.Value<String>();
                var privB64 = obj["privateKey"]?.Value<String>();

                if (String.IsNullOrWhiteSpace(pubB64) || String.IsNullOrWhiteSpace(privB64))
                    throw new InvalidDataException($"Roughtime key store '{FilePath}': entry {i} ({suite.PublicKeyType}) is missing publicKey or privateKey.");

                Byte[] pubKey;
                Byte[] privKey;
                try
                {
                    pubKey  = Convert.FromBase64String(pubB64);
                    privKey = Convert.FromBase64String(privB64);
                }
                catch (FormatException)
                {
                    throw new InvalidDataException($"Roughtime key store '{FilePath}': entry {i} ({suite.PublicKeyType}) has invalid base64 encoding.");
                }

                if (pubKey.Length != suite.PublicKeySize)
                    throw new InvalidDataException($"Roughtime key store '{FilePath}': entry {i} ({suite.PublicKeyType}) publicKey length is {pubKey.Length}, expected {suite.PublicKeySize}.");

                // Self-verify the key pair (sign + verify a probe) so a corrupted or mismatched
                // private/public key pair fails loudly at startup instead of issuing bad responses.
                var probe = "norn-roughtime-keystore-probe"u8;
                Byte[] probeSig;
                try
                {
                    probeSig = suite.Sign(privKey, suite.DelegationContext, probe);
                }
                catch (Exception)
                {
                    throw new InvalidDataException($"Roughtime key store '{FilePath}': entry {i} ({suite.PublicKeyType}) privateKey could not be used to sign.");
                }

                if (!suite.Verify(pubKey, suite.DelegationContext, probe, probeSig))
                    throw new InvalidDataException($"Roughtime key store '{FilePath}': entry {i} ({suite.PublicKeyType}) privateKey does not match publicKey.");

                keys.Add(new RoughtimeKeyPair(suite, pubKey, privKey));

            }

            return keys;

        }


        /// <summary>
        /// Persist <paramref name="Keys"/> atomically to <paramref name="FilePath"/> with
        /// owner-only permissions (<c>0600</c>) on Unix platforms.
        /// </summary>
        public static void Save(String FilePath, IEnumerable<RoughtimeKeyPair> Keys)
        {

            if (String.IsNullOrWhiteSpace(FilePath))
                throw new ArgumentException("Key store file path must not be empty.", nameof(FilePath));

            ArgumentNullException.ThrowIfNull(Keys);

            var keyList = Keys.ToArray();
            if (keyList.Length == 0)
                throw new ArgumentException("At least one Roughtime key pair is required.", nameof(Keys));

            var directory = Path.GetDirectoryName(Path.GetFullPath(FilePath));
            if (!String.IsNullOrEmpty(directory))
                Directory.CreateDirectory(directory);

            var array = new JArray();
            foreach (var key in keyList)
            {
                array.Add(new JObject(
                    new JProperty("version",       key.Suite.VersionId),
                    new JProperty("publicKeyType", key.Suite.PublicKeyType),
                    new JProperty("serverId",      Convert.ToHexString(key.ServerId).ToLowerInvariant()),
                    new JProperty("publicKey",     Convert.ToBase64String(key.PublicKey)),
                    new JProperty("privateKey",    Convert.ToBase64String(key.PrivateKey))
                ));
            }

            var doc = new JObject(
                          new JProperty("formatVersion", CurrentFormatVersion),
                          new JProperty("keys",          array)
                      );

            var tempPath = $"{FilePath}.{Guid.NewGuid():N}.tmp";

            try
            {

                if (!OperatingSystem.IsWindows())
                {
                    using var stream = new FileStream(
                                           tempPath,
                                           new FileStreamOptions {
                                               Mode               = FileMode.CreateNew,
                                               Access             = FileAccess.Write,
                                               Share              = FileShare.None,
                                               UnixCreateMode     = UnixFileMode.UserRead | UnixFileMode.UserWrite
                                           }
                                       );
                    using var writer = new StreamWriter(stream);
                    writer.Write(doc.ToString(Formatting.Indented));
                }
                else
                {
                    File.WriteAllText(tempPath, doc.ToString(Formatting.Indented));
                }

                File.Move(tempPath, FilePath, overwrite: true);

            }
            catch
            {
                try { File.Delete(tempPath); } catch { }
                throw;
            }

        }

    }

}
