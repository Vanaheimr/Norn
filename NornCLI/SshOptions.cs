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

using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.CLI
{

    /// <summary>
    /// Shared SSH connection arguments for <c>norn ke --ssh</c>, <c>norn query --ssh</c> and
    /// <c>norn query --ke-ssh</c>.
    /// </summary>
    internal sealed class SshConnectionConfig
    {

        public static readonly String[] ValuedOptionNames = [
            "--ssh-port",
            "--ssh-user",
            "--ssh-key",
            "--ssh-key-passphrase",
            "--ssh-password",
            "--ssh-host-key"
        ];

        public IPPort                  Port             { get; }
        public User_Id                 Username         { get; }
        public IReadOnlyList<ISshHostKey> Credentials   { get; }
        public String?                 Password         { get; }
        public String?                 HostKeyPin       { get; }
        public Boolean                 Insecure         { get; }

        private SshConnectionConfig(IPPort                     Port,
                                    User_Id                    Username,
                                    IReadOnlyList<ISshHostKey> Credentials,
                                    String?                    Password,
                                    String?                    HostKeyPin,
                                    Boolean                    Insecure)
        {
            this.Port         = Port;
            this.Username     = Username;
            this.Credentials  = Credentials;
            this.Password     = Password;
            this.HostKeyPin   = HostKeyPin;
            this.Insecure     = Insecure;
        }


        /// <summary>
        /// Parse the SSH options from <paramref name="Arguments"/>. Always consumes the option names
        /// when <paramref name="Active"/> is true; throws if any SSH-only option is passed when
        /// <paramref name="Active"/> is false.
        /// </summary>
        public static SshConnectionConfig? Read(CommandLine  Arguments,
                                                Boolean      Active,
                                                Boolean      Insecure,
                                                Output       Output)
        {

            var sshPort        = Arguments.PortValue("--ssh-port");
            var sshUser        = Arguments.Value("--ssh-user");
            var sshKeyPath     = Arguments.Value("--ssh-key");
            var sshPassphrase  = Arguments.Value("--ssh-key-passphrase");
            var sshPassword    = Arguments.Value("--ssh-password");
            var sshHostKey     = Arguments.Value("--ssh-host-key");

            if (!Active)
            {

                if (sshPort       is not null ||
                    sshUser       is not null ||
                    sshKeyPath    is not null ||
                    sshPassphrase is not null ||
                    sshPassword   is not null ||
                    sshHostKey    is not null)
                {
                    throw new UsageException("SSH options (--ssh-*) require --ssh (or --ke-ssh).");
                }

                return null;

            }

            if (sshPassphrase is not null && sshKeyPath is null)
                throw new UsageException("--ssh-key-passphrase requires --ssh-key.");

            if (sshHostKey is null && !Insecure)
                throw new UsageException("SSH requires --ssh-host-key <SHA256:...> to pin the server's host key, or --insecure to skip host-key verification.");

            if (sshHostKey is not null && Insecure)
                throw new UsageException("--ssh-host-key and --insecure contradict each other.");

            var userText = sshUser ?? Environment.UserName;

            if (String.IsNullOrWhiteSpace(userText))
                throw new UsageException("--ssh-user is required when no local user name is set.");

            var credentials = new List<ISshHostKey>();

            if (sshKeyPath is not null)
            {
                try
                {
                    var keyText = File.ReadAllText(sshKeyPath);
                    credentials.Add(SshKeyGenerator.LoadPrivateKey(keyText, sshPassphrase).Key);
                }
                catch (Exception e)
                {
                    throw new UsageException($"--ssh-key '{sshKeyPath}' could not be loaded: {e.Message}");
                }
            }

            if (Insecure)
                Output.Note("norn: --insecure: the SSH host key is not being checked, so nothing " +
                            "here shows you are talking to the server you named.");

            return new SshConnectionConfig(
                       sshPort ?? IPPort.Parse(22),
                       User_Id.Parse(userText),
                       credentials,
                       sshPassword,
                       sshHostKey,
                       Insecure
                   );

        }


        /// <summary>
        /// Connect and authenticate to the SSH server, returning both the open client and the
        /// server's SHA-256 host-key fingerprint as observed during the handshake.
        /// </summary>
        public async Task<(SSHClient Client, String? HostKeyFingerprint)> ConnectAsync(String             Host,
                                                                                       TimeSpan           Timeout,
                                                                                       Boolean            IPv4Only,
                                                                                       CancellationToken  CancellationToken)
        {

            String? observedFingerprint = null;

            using var dnsClient = new DNSClient(SearchForIPv6DNSServers: !IPv4Only);

            var options = new SSHClientOptions {
                              Username        = Username,
                              DNSClient       = dnsClient,
                              Credentials     = Credentials,
                              Password        = Password,
                              ConnectTimeout  = Timeout,
                              VerifyHostKey   = blob => {
                                  observedFingerprint = SshFingerprint.Sha256(blob);
                                  if (Insecure)
                                      return true;
                                  return String.Equals(observedFingerprint, HostKeyPin, StringComparison.Ordinal);
                              }
                          };

            var client = await SSHClient.Connect(Host, Port, options, CancellationToken).ConfigureAwait(false);

            return (client, observedFingerprint);

        }

    }

}
