# norn

NTP and Network Time Security, from the command line.

[Norn](../README.md) is a library, for putting NTS inside other software. This is the small tool
that ships beside it, for the times when there is nothing to put it inside: checking a server,
finding out why a key exchange fails, querying a quorum of servers, or standing a server up.

It implements nothing of its own. Each command is a short program against the library's public
API, and everything they print was already available to anyone writing C#.

```
norn query     <host>     Measure the clock offset against one server.
norn group     <host> ... Ask several servers together and judge consensus (TimeSourceGroup).
norn ke        <host>     Run the RFC 8915 key exchange (TLS or SSH) and report what was negotiated.
norn roughtime [host]     Query RFC 10049 Roughtime servers (chaining, malfeasance proofs, PQC/Ed448).
norn serve                Run an NTS-KE, NTP, optional NTP-over-TLS and Roughtime server.
```

Every command prints its own help with `norn <command> --help`, and `--help` is read before the
rest of the command line — so it still works next to an option that would otherwise be rejected,
which is when it is most likely to be reached for.

## Running it

Until it is published as a .NET tool, from this repository:

```bash
dotnet run --project NornCLI -- query time.cloudflare.com
```

Everything below writes `norn` for that. To get the short form, publish it once and put the
output directory on your `PATH`:

```bash
dotnet publish NornCLI -c Release
```

That leaves `norn` (`norn.exe` on Windows) in
`NornCLI/bin/Release/net11.0/publish/`.

## norn query

The everyday one: how far off is this machine's clock, according to that server.

```console
$ norn query time.cloudflare.com
NTS query to time.cloudflare.com

  Server                [2606:4700:f1::1]:123
  Offset                +9.525700 ms
  Delay                 42.506200 ms
  Network RTT           17.195100 ms
  Stratum               3
  Reference             IPv4/Hash: 10.214.8.5 (0x0AD60805)
  Leap                  none
  Precision             2^-25 s
  Root delay            8.346500 ms
  Root disp.            0.244100 ms
  Mode                  basic
  Cookies left          8
```

NTS over TLS + UDP is the default. Other transports and protocol modes are selected explicitly:

- `--plain` — plain NTP over UDP, no key exchange, no authentication.
- `--tls` — NTP over TLS after BSI TR-03109-5 chapter 7 (default port 443; supports `--ntpv5` and `--negotiate`).
- `--ssh` — NTP over SSH (`ntp@open.charging.cloud`, supports NTPv4, `--ntpv5`, `--negotiate`, `--interleaved`).
- `--ke-ssh` — NTS-KE over SSH (`ntske/1@open.charging.cloud`), then NTS-authenticated NTPv4/NTPv5 over UDP.
- `--ntpv5` — NTPv5 (`draft-ietf-ntp-ntpv5-10`) over NTS, `--plain`, `--tls` or `--ssh`.
- `--negotiate` — draft § 12 negotiation from NTPv4 (`NTP5DRFT`) to NTPv5 (with `--plain`, `--tls` or `--ssh`).
- `--signed` (and optional `--signing-key-id <n>`) — request and verify a digitally signed second response (Secure Time Sync § 2.3, NTS only).

| Option | |
|---|---|
| `--port <n>` | NTP port (default 123; with `--tls`: 443) |
| `--ke-port <n>` | NTS-KE TLS port (default 4460) |
| `--plain` | Plain NTP over UDP, without NTS |
| `--tls` | NTP over TLS (BSI TR-03109-5) |
| `--ssh` | NTP over SSH (`ntp@open.charging.cloud`) |
| `--ke-ssh` | NTS-KE over SSH (`ntske/1@open.charging.cloud`) + NTS over UDP |
| `--ntpv5` | Use NTPv5 (`draft-ietf-ntp-ntpv5-10`) |
| `--negotiate` | Negotiate NTPv5 from NTPv4 (draft § 12; with `--plain`, `--tls` or `--ssh`) |
| `--signed` | Request and verify a signed second response (NTS only) |
| `--signing-key-id <n>` | Require a specific signing key id (default 0, any key) |
| `--count <n>` | How many queries to send (default 1) |
| `--interval <s>` | Seconds between queries (default 1) |
| `--timeout <s>` | How long to wait for each leg (default 5) |
| `--interleaved` | Interleaved mode (RFC 9769 / NTPv5 § 8). Needs `--count 2` or more |
| `--ipv4`, `--ipv6` | Force an address family (default: prefer IPv6) |
| `--insecure` | Do not validate the TLS certificate or SSH host key |
| `--ssh-port`, `--ssh-user`, `--ssh-key`, `--ssh-key-passphrase`, `--ssh-password`, `--ssh-host-key` | SSH connection and host-key pinning options (with `--ssh` or `--ke-ssh`) |
| `--bootstrap-roughtime <file>` | Bootstrap rough time from an RFC 10049 server list JSON before NTS-KE |
| `--json` | Emit one JSON object instead of text |

## norn group

Ask several servers in parallel and judge consensus with `TimeSourceGroup` — RFC 5905 § 11.2.1
root-distance selection by default, or `WithinMaxDeviation` when `--max-deviation` is given.

```bash
norn group time.cloudflare.com ptbtime1.ptb.de nts.netnod.se ntppool1.time.nl --min-servers 3
```

Each host may carry per-server ports: `host:port` (NTP/TLS port for `--plain`/`--tls`, NTS-KE
port for NTS) or `host:kePort/ntpPort` for explicit NTS-KE and NTP ports.

| Option | |
|---|---|
| `--port <n>` | Default NTP port (default 123; with `--tls`: 443) |
| `--ke-port <n>` | Default NTS-KE port (default 4460) |
| `--plain`, `--tls` | Plain NTP or NTP over TLS instead of NTS |
| `--ntpv5` | Prefer NTPv5, falling back to NTPv4 |
| `--signed` | Require verified signed responses (NTS only) |
| `--min-servers <n>` | Quorum of agreeing servers (default: 2 for 2+ hosts, else 1) |
| `--max-deviation <s>` | Use `WithinMaxDeviation` with this gap in seconds |
| `--timeout <s>` | Timeout per server (default 10) |
| `--ipv4`, `--ipv6` | Force an address family |
| `--insecure` | Do not validate server TLS certificates |
| `--json` | Emit one JSON object instead of text |

## norn ke

The key exchange on its own, over TLS (default) or over SSH (`--ssh`), for when a query fails
and the question is where.

| Option | |
|---|---|
| `--ke-port <n>` | NTS-KE TLS port (default 4460) |
| `--ntpv5` | Also offer NTPv5 (`draft-ietf-ntp-ntpv5-10`) before NTPv4 |
| `--ssh` | Run NTS-KE over SSH (`ntske/1@open.charging.cloud`) |
| `--ssh-port`, `--ssh-user`, `--ssh-key`, `--ssh-key-passphrase`, `--ssh-password`, `--ssh-host-key` | SSH connection and host-key pinning options |
| `--timeout <s>` | How long to wait (default 10) |
| `--ipv4`, `--ipv6` | Force an address family (default: prefer IPv6) |
| `--insecure` | Do not validate the TLS certificate or SSH host key |
| `--public-keys` | Also ask for the public keys used for signed responses |
| `--json` | Emit one JSON object instead of text |

## norn roughtime

Query one RFC 10049 Roughtime server, chain several from an `application/roughtime-server+json`
list (producing an `application/roughtime-malfeasance+json` report if any server contradicts
causality), or independently verify a saved malfeasance report.

```bash
norn roughtime --list-suites
norn roughtime roughtime.example.com --public-key <base64> --suite ed448
norn roughtime --servers servers.json --malfeasance-out report.json
norn roughtime --verify-malfeasance report.json
```

| Option | |
|---|---|
| `--public-key <base64>` | Server long-term public key (required for single-server query) |
| `--suite <name>` | Signature suite: `ed25519` (default), `ed448`, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `ed25519+ml-dsa-65`, `ed448+ml-dsa-87`, `slh-dsa-sha2-128s` |
| `--port <n>` | Roughtime port (default 5319) |
| `--tcp`, `--udp` | Force transport (default: TCP for PQC suites, UDP otherwise) |
| `--servers <file>` | RFC 10049 § 8.3 server list JSON for multi-server chaining |
| `--min-servers <n>` | Minimum agreeing servers for `--servers` |
| `--no-repeat` | Query each server once instead of repeating twice (§ 8.2) |
| `--malfeasance-out <file>` | Write `application/roughtime-malfeasance+json` when causality fails |
| `--verify-malfeasance <file>` | Independently verify a saved malfeasance report JSON file |
| `--list-suites` | List supported signature suites and version IDs |
| `--timeout <s>` | Timeout per request (default 5) |
| `--json` | Emit one JSON object instead of text |

## norn serve

An NTS-KE, NTP and optional NTP-over-TLS server, until interrupted. Ports 123 and 4460 need
privileges on most systems; pick high ones to run it as yourself.

```bash
norn serve --port 12123 --ke-port 14460 --tls-port 14443 --ntpv5
```

| Option | |
|---|---|
| `--port <n>` | NTP port to listen on (default 123) |
| `--ke-port <n>` | NTS-KE port to listen on (default 4460) |
| `--tls-port <n>` | Also serve NTP over TLS (BSI TR-03109-5) on this TCP port |
| `--roughtime-port <n>` | Also serve RFC 10049 Roughtime (UDP + TCP) on this port |
| `--roughtime-keys <file>` | Load/persist long-term Roughtime root keys (JSON, `0600` on Unix) |
| `--roughtime-suites <list>` | Comma-separated Roughtime suites (default: `ed25519`) |
| `--ntpv5` | Also answer NTPv5 (`draft-ietf-ntp-ntpv5-10`) |
| `--no-plain` | Refuse plain NTP on UDP; answer authenticated NTS only |
| `--listen <address>` | Address to bind (default 0.0.0.0; use `::` for both families) |
| `--cert <file>`, `--key <file>` | TLS certificate and private key, PEM |
| `--signing-key <file>`, `--signing-key-id <n>` | ECDSA private key (PEM) and key id for signed responses |
| `--advertise <host>` | Host name for the NTPv4 Server Negotiation record |
| `--master-keys <file>` | Where to persist the cookie master keys |
| `--rate-limit <s>` | Average seconds between answers per client address |
| `--burst <n>` | Requests one address may fire back to back (default 8) |
| `--deny <networks>` | Networks not to answer at all, separated by commas; `all` for every address |
| `--allow <networks>` | Networks to answer inside the denied ones |
| `--no-interleaved` | Refuse the RFC 9769 interleaved mode |
| `--auth-interleaved` | Offer the interleaved mode only to authenticated clients |
| `--stratum <n>` | Stratum to report (default 1) |
| `--refid <text>` | Reference identifier to report (default `LOCL`) |
| `--quiet` | Do not print per-request logging |

### Under systemd

Started by a `.socket` unit, `serve` answers on the sockets the unit hands over (`LISTEN_FDS`,
`sd_listen_fds(3)`) and binds none of its own. When `NOTIFY_SOCKET` is set (`Type=notify`), it
also speaks `sd_notify(3)`:

- sends `READY=1` and an initial `STATUS=…` once listening,
- updates `STATUS=…` whenever counters change,
- sends `WATCHDOG=1` at half `WatchdogSec=` when `WATCHDOG_USEC` is set for this process,
- sends `STOPPING=1` as graceful shutdown starts on `SIGTERM`.

```ini
# norn.socket
[Socket]
ListenDatagram=123
ListenStream=4460

[Install]
WantedBy=sockets.target
```

```ini
# norn.service
[Service]
Type=notify
WatchdogSec=30s
ExecStart=/usr/local/bin/norn serve --cert /etc/norn/cert.pem --key /etc/norn/key.pem --master-keys /var/lib/norn/master-keys.json
User=norn
StateDirectory=norn
```

A socket goes where `FileDescriptorName=` says (`ntp`, `nts-ke`, `ntp-over-tls`, or `roughtime`
for UDP and/or TCP Roughtime sockets), and one without a name of its own goes by its kind (UDP to
NTP, TCP to NTS-KE).

## Scripting it

Three rules hold throughout:

- **Exit codes distinguish failure from mistyping:** `0` success, `1` operation failed, `2`
  command line could not be understood, `130` interrupted by Ctrl-C.
- **`--json` puts the document on stdout and nothing else:** warnings, notes and errors stay on
  stderr, including on failure.
- **No option silently does nothing:** an unknown or contradictory option exits `2`.

## Where the behaviour is pinned

`conformance/NTSConformance.CLI.Tests` in the
[conformance suite](https://github.com/Vanaheimr/NTSConformanceTests) runs `norn` as a process
to verify exit codes, stdout/stderr separation, wire behaviour, and JSON output across every
command.
