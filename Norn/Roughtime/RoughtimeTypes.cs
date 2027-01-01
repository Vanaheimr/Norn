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

using System.Diagnostics.CodeAnalysis;
using System.Globalization;

using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

using org.GraphDefined.Vanaheimr.Hermod;

#endregion

namespace org.GraphDefined.Vanaheimr.Norn.Roughtime
{

    /// <summary>
    /// One network address of a Roughtime server (RFC 10049 § 8.3).
    /// </summary>
    public sealed record RoughtimeAddress(RoughtimeTransport  Protocol,
                                          String              Host,
                                          IPPort              Port)
    {

        public String Formatted
            => Host.Contains(':') && !Host.StartsWith('[')
                   ? $"[{Host}]:{Port}"
                   : $"{Host}:{Port}";

        public static Boolean TryParse(String                                   ProtocolText,
                                       String                                   AddressText,
                                       [NotNullWhen(true)]  out RoughtimeAddress? Address,
                                       [NotNullWhen(false)] out String?           Error)
        {

            Address = null;
            Error   = null;

            RoughtimeTransport protocol;
            if (String.Equals(ProtocolText, "udp", StringComparison.OrdinalIgnoreCase))
                protocol = RoughtimeTransport.Udp;
            else if (String.Equals(ProtocolText, "tcp", StringComparison.OrdinalIgnoreCase))
                protocol = RoughtimeTransport.Tcp;
            else
            {
                Error = $"Unsupported Roughtime transport '{ProtocolText}' (expected 'udp' or 'tcp').";
                return false;
            }

            if (String.IsNullOrWhiteSpace(AddressText))
            {
                Error = "Roughtime address must not be empty.";
                return false;
            }

            var text  = AddressText.Trim();
            var colon = text.LastIndexOf(':');
            if (colon <= 0 || colon < text.LastIndexOf(']'))
            {
                Error = $"Roughtime address '{AddressText}' must include ':port'.";
                return false;
            }

            var hostPart = text[..colon].Trim('[', ']');
            var portPart = text[(colon + 1)..];

            if (String.IsNullOrWhiteSpace(hostPart))
            {
                Error = $"Roughtime address '{AddressText}' has an empty host.";
                return false;
            }

            if (!UInt16.TryParse(portPart, NumberStyles.None, CultureInfo.InvariantCulture, out var portNumber) || portNumber == 0)
            {
                Error = $"Roughtime address '{AddressText}' has an invalid port '{portPart}'.";
                return false;
            }

            Address = new RoughtimeAddress(protocol, hostPart, IPPort.Parse(portNumber));
            return true;

        }

    }


    /// <summary>
    /// Trusted Roughtime server configuration (RFC 10049 § 8.3).
    /// </summary>
    public sealed class RoughtimeServerEndpoint
    {

        public String                           Name            { get; }
        public IRoughtimeSignatureSuite         Suite           { get; }
        public Byte[]                           PublicKey       { get; }
        public Byte[]                           ServerId        { get; }
        public IReadOnlyList<RoughtimeAddress>  Addresses       { get; }

        public String PublicKeyBase64
            => Convert.ToBase64String(PublicKey);


        public RoughtimeServerEndpoint(String                         Name,
                                       IRoughtimeSignatureSuite       Suite,
                                       Byte[]                         PublicKey,
                                       IEnumerable<RoughtimeAddress>  Addresses)
        {

            ArgumentNullException.ThrowIfNull(Suite);
            ArgumentNullException.ThrowIfNull(PublicKey);
            ArgumentNullException.ThrowIfNull(Addresses);

            if (PublicKey.Length != Suite.PublicKeySize)
                throw new ArgumentException($"Public key for {Suite.PublicKeyType} must be {Suite.PublicKeySize} octets, not {PublicKey.Length}.", nameof(PublicKey));

            var addrList = Addresses.ToArray();
            if (addrList.Length == 0)
                throw new ArgumentException("A Roughtime server endpoint requires at least one address.", nameof(Addresses));

            this.Name       = String.IsNullOrWhiteSpace(Name) ? addrList[0].Formatted : Name;
            this.Suite      = Suite;
            this.PublicKey  = (Byte[]) PublicKey.Clone();
            this.ServerId   = RoughtimeMerkleTree.ComputeServerId(this.PublicKey);
            this.Addresses  = addrList;

        }


        /// <summary>
        /// Parse an RFC 10049 § 8.3 <c>application/roughtime-server+json</c> server list.
        /// </summary>
        public static Boolean TryParseServerList(String                                                        Json,
                                                 [NotNullWhen(true)]  out IReadOnlyList<RoughtimeServerEndpoint>? Servers,
                                                 [NotNullWhen(false)] out String?                                 Error)
        {

            Servers = null;
            Error   = null;

            try
            {

                var root = JObject.Parse(Json);
                if (root["servers"] is not JArray serverArray || serverArray.Count == 0)
                {
                    Error = "Server list JSON must contain a non-empty 'servers' array (RFC 10049 § 8.3).";
                    return false;
                }

                var list = new List<RoughtimeServerEndpoint>(serverArray.Count);

                foreach (var token in serverArray)
                {

                    if (token is not JObject obj)
                    {
                        Error = "Each entry in 'servers' must be a JSON object.";
                        return false;
                    }

                    var name    = obj["name"]?.Value<String>() ?? "";
                    var keyType = obj["publicKeyType"]?.Value<String>();
                    var keyB64  = obj["publicKey"]?.Value<String>();
                    var ver     = obj["version"]?.Value<UInt32?>();

                    IRoughtimeSignatureSuite? suite = null;

                    if (keyType is not null && RoughtimeSuites.TryGetByPublicKeyType(keyType, out var byName))
                        suite = byName;
                    else if (ver is UInt32 v && RoughtimeSuites.TryGetByVersion(v, out var byVer))
                        suite = byVer;

                    if (suite is null)
                    {
                        Error = $"Unknown Roughtime publicKeyType '{keyType}' / version '{ver}'.";
                        return false;
                    }

                    if (String.IsNullOrWhiteSpace(keyB64))
                    {
                        Error = $"Server '{name}' is missing 'publicKey'.";
                        return false;
                    }

                    Byte[] pubKey;
                    try
                    {
                        pubKey = Convert.FromBase64String(keyB64);
                    }
                    catch (FormatException)
                    {
                        Error = $"Server '{name}' has invalid base64 'publicKey'.";
                        return false;
                    }

                    if (pubKey.Length != suite.PublicKeySize)
                    {
                        Error = $"Server '{name}' public key has {pubKey.Length} octets; {suite.PublicKeyType} requires {suite.PublicKeySize}.";
                        return false;
                    }

                    if (obj["addresses"] is not JArray addrArray || addrArray.Count == 0)
                    {
                        Error = $"Server '{name}' must contain a non-empty 'addresses' array.";
                        return false;
                    }

                    var addresses = new List<RoughtimeAddress>(addrArray.Count);
                    foreach (var addrToken in addrArray)
                    {
                        if (addrToken is not JObject addrObj)
                        {
                            Error = $"Server '{name}' has a non-object entry in 'addresses'.";
                            return false;
                        }

                        var proto = addrObj["protocol"]?.Value<String>() ?? "";
                        var addr  = addrObj["address"]?.Value<String>()  ?? "";
                        if (!RoughtimeAddress.TryParse(proto, addr, out var parsedAddr, out var addrError))
                        {
                            Error = $"Server '{name}': {addrError}";
                            return false;
                        }
                        addresses.Add(parsedAddr);
                    }

                    list.Add(new RoughtimeServerEndpoint(name, suite, pubKey, addresses));

                }

                Servers = list;
                return true;

            }
            catch (Exception e)
            {
                Error = $"Could not parse Roughtime server list JSON: {e.Message}";
                return false;
            }

        }


        /// <summary>
        /// Serialize a set of endpoints into an RFC 10049 § 8.3 <c>application/roughtime-server+json</c> document.
        /// </summary>
        public static String ToServerListJson(IEnumerable<RoughtimeServerEndpoint> Servers)
        {

            var array = new JArray();

            foreach (var server in Servers)
            {
                array.Add(new JObject(
                    new JProperty("name",          server.Name),
                    new JProperty("version",       server.Suite.VersionId),
                    new JProperty("publicKeyType", server.Suite.PublicKeyType),
                    new JProperty("publicKey",     server.PublicKeyBase64),
                    new JProperty("addresses",     new JArray(
                        server.Addresses.Select(a => new JObject(
                            new JProperty("protocol", a.Protocol == RoughtimeTransport.Tcp ? "tcp" : "udp"),
                            new JProperty("address",  a.Formatted)
                        ))
                    ))
                ));
            }

            return new JObject(new JProperty("servers", array)).ToString(Formatting.Indented);

        }

    }


    /// <summary>
    /// Outcome of a single RFC 10049 Roughtime query.
    /// </summary>
    public sealed record RoughtimeQueryResult(Boolean                   Success,
                                              String                    ServerName,
                                              RoughtimeTransport        Transport,
                                              UInt32                    NegotiatedVersion   = 0,
                                              IReadOnlyList<UInt32>?    SupportedVersions   = null,
                                              UInt64                    MidpointSeconds     = 0,
                                              UInt32                    RadiusSeconds       = 0,
                                              TimeSpan?                 RoundTripTime       = null,
                                              Byte[]?                   ServerPublicKey     = null,
                                              Byte[]?                   ChainingRand        = null,
                                              Byte[]?                   RequestPacket       = null,
                                              Byte[]?                   ResponsePacket      = null,
                                              String?                   ErrorMessage        = null,
                                              TimeSpan?                 BackoffRemaining    = null)
    {

        /// <summary>
        /// Highest Unix timestamp representable as a .NET <see cref="DateTimeOffset"/>
        /// (<c>9999-12-31T23:59:59Z</c>). Larger uint64 <c>MIDP</c> values return <c>null</c> from
        /// <see cref="Midpoint"/> instead of throwing <see cref="ArgumentOutOfRangeException"/> or
        /// wrapping negative.
        /// </summary>
        public const UInt64 MaxRepresentableUnixSeconds = 253_402_300_799UL;

        /// <summary>
        /// Server midpoint timestamp as UTC <see cref="DateTimeOffset"/> (RFC 10049 § 4.1.4), or
        /// <c>null</c> when the query failed or <see cref="MidpointSeconds"/> exceeds
        /// <see cref="MaxRepresentableUnixSeconds"/>.
        /// </summary>
        public DateTimeOffset? Midpoint
            => Success && MidpointSeconds <= MaxRepresentableUnixSeconds
                   ? DateTimeOffset.FromUnixTimeSeconds((Int64) MidpointSeconds)
                   : null;

        /// <summary>
        /// Server-reported uncertainty radius (<c>RADI</c>) as <see cref="TimeSpan"/>.
        /// </summary>
        public TimeSpan? Radius
            => Success
                   ? TimeSpan.FromSeconds(RadiusSeconds)
                   : null;

        /// <summary>
        /// Effective uncertainty radius including half of the observed <see cref="RoundTripTime"/>
        /// (<c>RADI + RTT / 2</c>).
        /// </summary>
        public TimeSpan? EffectiveRadius
            => Success
                   ? TimeSpan.FromSeconds(RadiusSeconds) +
                     (RoundTripTime is TimeSpan rtt && rtt > TimeSpan.Zero ? rtt / 2 : TimeSpan.Zero)
                   : null;

        /// <summary>
        /// Lower bound <c>MIDP - RADI</c> in seconds (clamped at 0 to avoid underflow).
        /// </summary>
        public UInt64 LowerBoundSeconds
            => MidpointSeconds >= RadiusSeconds ? MidpointSeconds - RadiusSeconds : 0UL;

        /// <summary>
        /// Upper bound <c>MIDP + RADI</c> in seconds (saturating on overflow).
        /// </summary>
        public UInt64 UpperBoundSeconds
            => UInt64.MaxValue - MidpointSeconds < RadiusSeconds
                   ? UInt64.MaxValue
                   : MidpointSeconds + RadiusSeconds;

    }


    /// <summary>
    /// One step inside an RFC 10049 § 8.4.1 malfeasance report.
    /// </summary>
    public sealed record RoughtimeMalfeasanceEntry(Byte[]   PublicKey,
                                                   Byte[]?  Rand,
                                                   Byte[]   Request,
                                                   Byte[]   Response);


    /// <summary>
    /// Cryptographic proof of causal inconsistency between Roughtime servers, serialized in the
    /// official RFC 10049 § 8.4.1 <c>application/roughtime-malfeasance+json</c> format.
    /// </summary>
    public sealed class RoughtimeMalfeasanceReport
    {

        public IReadOnlyList<RoughtimeMalfeasanceEntry>  Responses   { get; }

        public RoughtimeMalfeasanceReport(IEnumerable<RoughtimeMalfeasanceEntry> Responses)
        {
            var list = Responses?.ToArray() ?? throw new ArgumentNullException(nameof(Responses));
            if (list.Length < 2)
                throw new ArgumentException("A malfeasance report requires at least two chained responses.", nameof(Responses));
            this.Responses = list;
        }


        /// <summary>
        /// Serialize to RFC 10049 § 8.4.1 <c>application/roughtime-malfeasance+json</c>.
        /// </summary>
        public String ToJson()
        {

            var array = new JArray();

            for (var i = 0; i < Responses.Count; i++)
            {
                var entry = Responses[i];
                var obj   = new JObject(new JProperty("publicKey", Convert.ToBase64String(entry.PublicKey)));

                if (entry.Rand is not null)
                    obj.Add(new JProperty("rand", Convert.ToBase64String(entry.Rand)));

                obj.Add(new JProperty("request",  Convert.ToBase64String(entry.Request)));
                obj.Add(new JProperty("response", Convert.ToBase64String(entry.Response)));

                array.Add(obj);
            }

            return new JObject(new JProperty("responses", array)).ToString(Formatting.Indented);

        }


        /// <summary>
        /// Parse an RFC 10049 § 8.4.1 <c>application/roughtime-malfeasance+json</c> report.
        /// </summary>
        public static Boolean TryParseJson(String                                          Json,
                                           [NotNullWhen(true)]  out RoughtimeMalfeasanceReport? Report,
                                           [NotNullWhen(false)] out String?                     Error)
        {

            Report = null;
            Error  = null;

            try
            {

                var root = JObject.Parse(Json);
                if (root["responses"] is not JArray arr || arr.Count < 2)
                {
                    Error = "Malfeasance report must contain a 'responses' array with at least two entries.";
                    return false;
                }

                var entries = new List<RoughtimeMalfeasanceEntry>(arr.Count);

                for (var i = 0; i < arr.Count; i++)
                {

                    if (arr[i] is not JObject obj)
                    {
                        Error = $"Entry {i} in 'responses' is not a JSON object.";
                        return false;
                    }

                    var pkB64   = obj["publicKey"]?.Value<String>();
                    var randB64 = obj["rand"]?.Value<String>();
                    var reqB64  = obj["request"]?.Value<String>();
                    var respB64 = obj["response"]?.Value<String>();

                    if (pkB64 is null || reqB64 is null || respB64 is null)
                    {
                        Error = $"Entry {i} is missing required 'publicKey', 'request' or 'response'.";
                        return false;
                    }

                    if (i > 0 && randB64 is null)
                    {
                        Error = $"Entry {i} is missing required chaining blind 'rand' (RFC 10049 § 8.4.1).";
                        return false;
                    }

                    entries.Add(new RoughtimeMalfeasanceEntry(
                        Convert.FromBase64String(pkB64),
                        randB64 is not null ? Convert.FromBase64String(randB64) : null,
                        Convert.FromBase64String(reqB64),
                        Convert.FromBase64String(respB64)
                    ));

                }

                Report = new RoughtimeMalfeasanceReport(entries);
                return true;

            }
            catch (Exception e)
            {
                Error = $"Could not parse malfeasance report JSON: {e.Message}";
                return false;
            }

        }


        /// <summary>
        /// Independently verify this malfeasance report: every request/response must be a valid
        /// RFC 10049 exchange under its stated public key, every step <c>k &gt; 0</c> must chain
        /// from step <c>k - 1</c> via <c>H(resp_{k-1} || rand_k)</c>, and at least one pair
        /// <c>(i, j)</c> with <c>i &lt; j</c> must violate causal ordering
        /// (<c>MIDP_i - RADI_i &gt; MIDP_j + RADI_j</c>).
        /// </summary>
        public Boolean Verify(out String Summary)
        {

            var verified = new List<(UInt64 Midpoint, UInt32 Radius, UInt64 Lower, UInt64 Upper)>(Responses.Count);

            for (var i = 0; i < Responses.Count; i++)
            {

                var entry = Responses[i];

                if (!RoughtimePacket.TryParse(entry.Request, out var reqMsg, out var reqErr))
                {
                    Summary = $"Step {i}: invalid request packet ({reqErr}).";
                    return false;
                }

                if (!reqMsg.TryGetBytes(RoughtimeTags.NONC, out var sentNonce) ||
                    sentNonce.Length != RoughtimeProtocol.NonceLength)
                {
                    Summary = $"Step {i}: request missing 32-octet NONC.";
                    return false;
                }

                if (i > 0)
                {
                    if (entry.Rand is null || entry.Rand.Length != RoughtimeProtocol.NonceLength)
                    {
                        Summary = $"Step {i}: missing 32-octet chaining blind 'rand'.";
                        return false;
                    }

                    var expectedNonce = RoughtimeMerkleTree.DeriveChainedNonce(Responses[i - 1].Response, entry.Rand);
                    if (!sentNonce.AsSpan().SequenceEqual(expectedNonce))
                    {
                        Summary = $"Step {i}: request NONC does not match H(response[{i - 1}] || rand[{i}]).";
                        return false;
                    }
                }

                if (!reqMsg.TryGetVersionList(RoughtimeTags.VER, out var offeredVersions))
                {
                    Summary = $"Step {i}: request missing valid VER list.";
                    return false;
                }

                var result = RoughtimeClient.ValidateResponsePacket(
                                 entry.Response,
                                 entry.Request,
                                 sentNonce,
                                 offeredVersions,
                                 entry.PublicKey,
                                 $"step-{i}",
                                 RoughtimeTransport.Udp,
                                 entry.Rand,
                                 null
                             );

                if (!result.Success)
                {
                    Summary = $"Step {i}: response failed cryptographic validation ({result.ErrorMessage}).";
                    return false;
                }

                verified.Add((result.MidpointSeconds, result.RadiusSeconds, result.LowerBoundSeconds, result.UpperBoundSeconds));

            }

            // RFC 10049 § 8.2: check causal ordering for every pair (i, j) with i < j.
            for (var i = 0; i < verified.Count; i++)
            {
                for (var j = i + 1; j < verified.Count; j++)
                {
                    if (verified[i].Lower > verified[j].Upper)
                    {
                        Summary = $"Malfeasance proved: response {i} ({verified[i].Midpoint} ± {verified[i].Radius} s) " +
                                  $"cannot precede response {j} ({verified[j].Midpoint} ± {verified[j].Radius} s).";
                        return true;
                    }
                }
            }

            Summary = "All chained responses are cryptographically valid and causally consistent (no malfeasance proved).";
            return false;

        }

    }


    /// <summary>
    /// Outcome of a multi-server chained Roughtime measurement (RFC 10049 § 8.2).
    /// </summary>
    public sealed record RoughtimeChainResult(Boolean                              Success,
                                              DateTimeOffset?                      Midpoint,
                                              TimeSpan?                            Radius,
                                              IReadOnlyList<RoughtimeQueryResult>  Responses,
                                              Boolean                              MalfeasanceDetected,
                                              RoughtimeMalfeasanceReport?          MalfeasanceReport,
                                              String?                              ErrorMessage);

}
