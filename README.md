# Norn – Network Time Security (NTS) and Roughtime for C# / .NET

[![CI](https://github.com/Vanaheimr/Norn/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/Norn/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/Norn/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/Norn/actions/workflows/nightly.yml)

<img src="Logo/norn-logo.svg" alt="drawing" width="25%"/>

This software library allows you to implement and use the *Network Time Secure* protocol as defined by the IETF together with some vendor extensions for additional use cases.

## Quickstart

### Minimal NTS client

```csharp
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Norn.NTS;

var client = new NTSClient(
    DomainName.Parse("time.cloudflare.com")
);

var ntske = await client.GetNTSKERecords();
if (!ntske.Success)
    throw new Exception(ntske.ErrorMessage);

var ntp = await client.QueryTime(NTSKEResponse: ntske.Response);
if (!ntp.Success)
    throw new Exception(ntp.ErrorMessage);

Console.WriteLine(ntp.Response?.TransmitTimestamp);
Console.WriteLine(ntp.Diagnostics.StopwatchRoundTripTime);
```

### Monitoring client

`NTSKEResult.Diagnostics` exposes NTS-KE timing, TLS information, announced NTP
servers/ports and warning records. `NTSQueryResult.Diagnostics` exposes the
selected endpoint, high-resolution send/receive timestamps, RTT, validation
result and cookie-pool state.

```csharp
var ntske = await client.GetNTSKERecords(RequestNTSPublicKeys: true);

Console.WriteLine(ntske.Diagnostics.TimingInfo?.DNSLookupDuration);
Console.WriteLine(ntske.Diagnostics.TLSInfo?.NegotiatedCipherSuite);
Console.WriteLine(String.Join(", ", ntske.Diagnostics.WarningMessages));

var ntp = await client.QueryTime(
    ntske.Response,
    SignedResponseMode: SignedResponseMode.Scheduled
);

Console.WriteLine(ntp.Diagnostics.RemoteDescription);
Console.WriteLine(ntp.Diagnostics.StopwatchRoundTripTime);
Console.WriteLine(ntp.Diagnostics.CookiePoolDiagnostics?.AvailableCookieCount);
```

### Several servers, of which one lies

NTS says who speaks, not that it is true. A `TimeSourceGroup` asks several servers and says what the
time is by those that agree, or that there is none:

```csharp
var group   = new TimeSourceGroup(
                  "public",
                  [
                      new NTSServerEndpoint(DomainName.Parse("ptbtime1.ptb.de")),
                      new NTSServerEndpoint(DomainName.Parse("time.cloudflare.com")),
                      new NTSServerEndpoint(DomainName.Parse("nts.netnod.se"))
                  ],
                  MinServers:  2
              );

var verdict = await group.Measure(new MeasurementEngine(new MonitoringConfig()), new DNSClient());

Console.WriteLine(verdict);            // "-127.2 ms from 3 server(s), spread 1.7 ms"
Console.WriteLine(verdict.Offset);     // null where they disagree
Console.WriteLine(verdict.SetAside);   // the servers not believed
```

The selection is that of RFC 5905 § 11.2.1: servers that cannot all be right within the error each
admits, its root distance, contradict each other, and the majority decides. A server that may be wrong
by a second or more is not counted, and servers that smear leap seconds do not belong into one group
with those that do not. `Agreement: TimeSourceAgreement.WithinMaxDeviation` lets answers agree within
`MaxDeviation` instead, a minute, and does not notice a lie below that.

### Name resolution

The key exchange host, and an NTP server the key exchange names by name, are
resolved with the Resolution Delay of RFC 8305 §3 ("Happy Eyeballs Version 2"):
AAAA and A are asked for at once, and once one family has answered with
addresses the other is waited for 50 ms and no longer. A name server that never
answers for one family - an AAAA query dropped on the way, a resolver that knows
only the A record - so costs 50 ms, and not the whole budget of the key
exchange. The addresses are tried IPv6 first, unless `IPVersionPreference`
says otherwise; `IPv6Only` and `IPv4Only` ask for that family alone. The
monitoring's own DNS measurement still waits for both answers, to see all the
addresses a name has.

### NTS server

```csharp
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.HTTP;
using org.GraphDefined.Vanaheimr.Norn.NTS;

var server = new NTSServer(
    NTSKEPort:          IPPort.Parse(4460),
    NTSPort:            IPPort.Parse(123),
    ExternalURLs:       [ URL.Parse("udp://time.example.org:123") ],
    MasterKeysFilePath: "masterKeys.json"
);

await server.Start();

var metrics = server.Metrics;
Console.WriteLine(metrics.NTPRequestsReceived);
```

### Metrics

A running server publishes its counters through `System.Diagnostics.Metrics`, as the meter
`Vanaheimr.Norn.NTS.Server`, and every `TimeSourceGroup` what became of its rounds, as
`Vanaheimr.Norn.TimeSync`: for an OpenTelemetry exporter, or to look at from outside:

```powershell
dotnet-counters monitor --process-id 1234 --counters Vanaheimr.Norn.NTS.Server,Vanaheimr.Norn.TimeSync
```

| Instrument | Tags | |
|---|---|---|
| `norn.ntp.server.requests` | `norn.transport`: `udp`, `tls`, `ssh` | requests received |
| `norn.ntp.server.requests.refused` | `norn.reason`: `access_list`, `rate_limit`, `too_many`, `without_nts`, `invalid`, `failed` | requests that got no time |
| `norn.ntp.server.requests.active` | | being answered right now |
| `norn.ntp.server.responses`, `.signed`, `norn.ntp.server.kisses` | `norn.transport`: `udp_or_ssh`, `tls` | responses sent |
| `norn.ntp.server.response.duration` | | seconds from reception to sending |
| `norn.ntp.server.ntpv5.requests`, `.responses`, `.naks` | | those of NTPv5 |
| `norn.ntske.server.connections`, `.refused`, `.active` | `norn.reason`: `access_list`, `too_many`, `invalid`, `failed` | key exchanges |
| `norn.ntske.server.responses`, `norn.ntske.server.duration` | | their responses, and how long they take over TLS |
| `norn.ntp_over_tls.server.connections`, `norn.ntp_over_ssh.server.channels`, each with `.refused` | `norn.reason` | the other transports |
| `norn.timesync.rounds` | `norn.group`, `norn.outcome`: `usable`, `servers_disagree`, `too_few_servers`, `nothing_answered` | rounds of a group |
| `norn.timesync.offset`, `norn.timesync.spread` | `norn.group` | seconds the clock is behind, seconds the servers are apart |
| `norn.timesync.server.answers` | `norn.group`, `server.address`, `norn.result`: `agreed`, `set_aside`, `undecided`, `failed` | what was made of a server's answers |
| `norn.timesync.server.offset`, `norn.timesync.server.root_distance` | `norn.group`, `server.address` | seconds, and how wrong they can be |
| `norn.roughtime.server.requests` | `norn.transport`: `udp`, `tcp` | Roughtime requests received (`Vanaheimr.Norn.Roughtime.Server`) |
| `norn.roughtime.server.responses` | | Roughtime signed responses sent |
| `norn.roughtime.server.requests.refused` | `norn.reason`: `invalid`, `amplification` | Roughtime requests ignored or dropped for § 9.7 amplification protection |
| `norn.roughtime.server.delegation_rotations` | | online delegation key rotations performed |
| `norn.roughtime.server.connections.active`, `.refused` | `norn.reason`: `too_many` | open Roughtime TCP connections and those rejected by per-IP or global limits |
| `norn.roughtime.server.response.duration` | `norn.transport`: `udp`, `tcp` | seconds from receiving a Roughtime request until its response was built |

Those of a server carry its port as `server.port`. Worth an alarm: `norn.timesync.rounds` other than
`usable`, and `set_aside` for a server of your own.

### Production server with certificate

For production deployments, provide a real TLS certificate and matching private
key. The self-signed certificate generated by the default constructor is meant
for local tests and development only.

```csharp
Org.BouncyCastle.X509.X509Certificate certificate = LoadCertificate();
Org.BouncyCastle.Crypto.Parameters.ECPrivateKeyParameters privateKey = LoadPrivateKey();

var server = new NTSServer(
    TLSCertificate:       certificate,
    TLSPrivateKey:        privateKey,
    TLSServerSubjectName: "time.example.org",
    ExternalURLs:         [ URL.Parse("udp://time.example.org:123") ]
);
```

### NTP over TLS

NTPv4 as chapter 7 of BSI TR-03109-5 has it, in a TLS connection instead of UDP datagrams: the
connection authenticates the server, and the client too where the server wants a certificate of
it. NTPv5 goes the same way (`QueryNTPv5`), behind its length. It is not NTS: there is no key
exchange and there are no cookies. The guideline names no port, so the server listens only
where it is given one, and the client asks on 443 unless told otherwise.

```csharp
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.NTPOverTLS;

var server = new NTSServer(
    TLSCertificate:       certificate,
    TLSPrivateKey:        privateKey,
    TLSServerSubjectName: "time.example.org",
    NTPOverTLSPort:       IPPort.Parse(443)
);

var client = new NTPOverTLSClient("time.example.org", IPPort.Parse(443));
var result = await client.QueryTime();

Console.WriteLine(result.Success ? result.ClockOffset : result.ErrorMessage);
```

`NTPOverTLSClientCertificateValidator` makes the server ask for a client certificate, and says
which it takes.

### NTS-KE and NTP over SSH

For a private network without a PKI: the server is known by its SSH host key, the client by its
SSH key. Either the key exchange alone runs over SSH (`GetNTSKERecordsOverSSH`) and NTP with NTS
goes over UDP as always, or, where UDP does not get through, the NTP messages go through the SSH
connection themselves (`QueryTimeOverSSH`, `QueryNTPv5OverSSH`). Both are vendor extensions, the
subsystems `ntske/1@open.charging.cloud` and `ntp@open.charging.cloud`.

```csharp
using org.GraphDefined.Vanaheimr.Illias;
using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SSH;
using org.GraphDefined.Vanaheimr.Hermod.SSH.Client;
using org.GraphDefined.Vanaheimr.Norn.NTS;

var server = new NTSServer(
    SSHPort:          IPPort.Parse(2222),
    SSHHostKeys:      [ hostKey ],
    SSHAuthenticator: SshUserAuthenticator.ForAuthorizedKeys(clientKey.PublicKeyBlob),
    NTPOverSSH:       true
);

await using var ssh = await SSHClient.Connect(
    "time.example.org",
    IPPort.Parse(2222),
    new SSHClientOptions {
        Username      = User_Id.Parse("ntp"),
        Credentials   = [ clientKey ],
        VerifyHostKey = blob => blob.AsSpan().SequenceEqual(hostKey.PublicKeyBlob)
    }
);

var client = new NTSClient(DomainName.Parse("time.example.org"));

// The key exchange over SSH, NTP with NTS over UDP ...
var ntske = await client.GetNTSKERecordsOverSSH(ssh);
var ntp   = await client.QueryTime(NTSKEResponse: ntske.Response);

// ... or NTP over SSH as well.
await using var channel = await NTPOverSSHChannel.OpenAsync(ssh);
var overSSH = await client.QueryTimeOverSSH(channel);
```

`SSHPort` is for the key exchange; NTP over SSH is on it only with `NTPOverSSH: true`.

### Roughtime (RFC 10049) & NTS cold-start bootstrap

`org.GraphDefined.Vanaheimr.Norn.Roughtime` implements [RFC 10049](https://www.rfc-editor.org/rfc/rfc10049)
(Roughtime) over UDP and TCP (port 5319), with multi-server causal chaining (§ 8.2),
`application/roughtime-malfeasance+json` cryptographic proofs of lying servers (§ 8.4.1),
`RoughtimeServer` with automatic online key rotation and Merkle-tree batch signing, and
`RoughtimeBootstrap` / `RoughtimeTimeProvider` to bootstrap an unset system clock (e.g.
`1970-01-01`) so NTS-KE can validate X.509 certificate validity windows (§ 6) before NTS/NTP
takes over.

Alongside RFC 10049 v1 (`ed25519`, version `0x00000001`), Norn's Roughtime implementation is
crypto-agile via version-bound signature suites: `ed448` (`0xC04E0001`), `ml-dsa-44`
(`0xC04E0011`), `ml-dsa-65` (`0xC04E0012`), `ml-dsa-87` (`0xC04E0013`), classical+PQC hybrids
`ed25519+ml-dsa-65` (`0xC04E0021`) and `ed448+ml-dsa-87` (`0xC04E0022`), and
`slh-dsa-sha2-128s` (`0xC04E0031`).

```csharp
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Norn.NTS;
using org.GraphDefined.Vanaheimr.Norn.Roughtime;

var bootstrap = await RoughtimeBootstrap.EstablishAsync(roughtimeServers);
if (!bootstrap.Success || bootstrap.TimeProvider is null)
    throw new Exception(bootstrap.ErrorMessage);

// NTS-KE validates X.509 NotBefore/NotAfter against the Roughtime-bootstrapped clock.
await using var client = new NTSClient(
    DomainName.Parse("time.example.org"),
    TimeProvider: bootstrap.TimeProvider
);
```

## Command line

For the times when there is nothing to embed the library in — checking a server, finding out why
a key exchange fails, standing one up for an afternoon — **[NornCLI](NornCLI/README.md)** wraps
the same API in a small tool:

```bash
norn query time.cloudflare.com                          # how far off is this clock, according to that server
norn group time.cloudflare.com ptbtime1.ptb.de nts.netnod.se  # consensus across several servers (TimeSourceGroup)
norn ke    time.cloudflare.com                          # what the key exchange negotiated, and how long each leg took
norn roughtime --servers servers.json                   # RFC 10049 chained rough time (Ed25519, Ed448, ML-DSA, SLH-DSA)
norn serve --port 12123 --roughtime-port 15319          # an NTS-KE, NTP, optional NTP-over-TLS and Roughtime server
```

## Interoperability

Norn is verified against **chronyd** (GnuTLS) and **ntpd-rs** (rustls) in both directions — each
of them as a client against a Norn server, and Norn's client against each of them — with
**gnutls-cli** as a third TLS stack on the key exchange. The public NTS servers of
**Cloudflare**, **PTB**, **Netnod** and **time.nl** are queried with certificate validation left
switched on; Norn's own suite adds the OpenChargingCloud deployments.

For monitoring deployments prefer explicit certificate validation, record NTS-KE warnings, and
inspect `NTSKEResult.Diagnostics` plus `NTSQueryResult.Diagnostics` for timing and validation
data.

### Conformance suite

Those tests do not live here.
**[NTSConformanceTests](https://github.com/Vanaheimr/NTSConformanceTests)** is an adversarial
RFC-conformance and interoperability suite for this library, and it carries its own NTP/NTS
codec — written from the RFCs, sharing no code with Norn, not even a crypto library — so that a
disagreement between the two is evidence rather than a tautology. It can emit deliberately
malformed packets as well, which is what makes the negative tests possible at all. Its
[RFC coverage table](https://github.com/Vanaheimr/NTSConformanceTests#rfc-coverage) is the
straight answer to what Norn implements, what is only partly checked, and what is out of scope.

It has found 22 RFC deviations here so far, one of them critical: cookies were neither encrypted
nor authenticated, which put both session keys on the wire and let any forged cookie through. All
are fixed, each with a test that failed first. Several were reachable from nowhere else —
[AES-128-GCM-SIV against chronyd](https://github.com/Vanaheimr/NTSConformanceTests#the-aes-128-gcm-siv-exporter-context)
is the one worth reading, because two implementations making the same mistake agree with each
other perfectly, and no test with Norn on both ends could ever have found it.


## Performance

One NTS query over loopback takes 400 to 500 µs and 16 KB in the client, and 60 to 100 µs and
15.5 KB in the server. Most of the client's time is not NTS but the UDP socket it makes for
every query, which is deliberate: a socket of its own is a source port of its own.
**[PERFORMANCE.md](PERFORMANCE.md)** has it phase by phase for both sides, how it was measured,
and what is still open. It is one machine and one query at a time: it says where the cost is,
not what a server can carry.


## RFCs
- [rfc4330 - Simple Network Time Protocol (SNTP) Version 4](https://datatracker.ietf.org/doc/html/rfc4330)
- [rfc5297 - Synthetic Initialization Vector (SIV) Authenticated Encryption Using the Advanced Encryption Standard (AES)](https://datatracker.ietf.org/doc/html/rfc5297)
- [rfc5905 - Network Time Protocol Version 4: Protocol and Algorithms Specification](https://datatracker.ietf.org/doc/html/rfc5905)
- [rfc7384 - Security Requirements of Time Protocols in Packet Switched Networks](https://datatracker.ietf.org/doc/html/rfc7384)
- [rfc7822 - Network Time Protocol Version 4 (NTPv4) Extension Fields](https://datatracker.ietf.org/doc/html/rfc7822)
- [rfc8305 - Happy Eyeballs Version 2: Better Connectivity Using Concurrency](https://datatracker.ietf.org/doc/html/rfc8305) - the Resolution Delay of its section 3
- [rfc8915 - Network Time Security for the Network Time Protocol](https://datatracker.ietf.org/doc/html/rfc8915)
- [rfc10049 - Roughtime](https://www.rfc-editor.org/rfc/rfc10049) - rough authenticated time, chaining, malfeasance proofs and NTS cold-start bootstrap (with crypto-agile Ed448 / ML-DSA / SLH-DSA suites)
- [draft-ietf-ntp-ntpv5-10 - Network Time Protocol Version 5](https://datatracker.ietf.org/doc/draft-ietf-ntp-ntpv5/) - how it differs from NTPv4, and what Norn implements of it: [Norn/NTPv5/README.md](Norn/NTPv5/README.md)


### Project Security Policy

We take security very seriously and continuously review security vulnerabilities within the code, and try to provide fixes in a timely manner.

Please **do not** report security vulnerabilities through public GitHub issues. Report them privately, through
[GitHub Private Vulnerability Reporting](https://github.com/Vanaheimr/Norn/security/advisories/new) or by email to
github@graphdefined.com. [SECURITY.md](SECURITY.md) says what a report should contain.


### Your participation

This software is Open Source under the [GNU Affero General Public License (AGPL)](LICENSE).
We appreciate your participation in this ongoing project, and your help to improve it.
If you find bugs, want to request a feature or send us a pull request, feel free to use the normal GitHub features to do so.
For this please read the Contributor License Agreement carefully and send us a signed copy or use a similar free and open license.
