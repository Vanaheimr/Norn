# Working on Norn

Norn is a library for secure time in C# on .NET 11: Network Time Security
(RFC 8915), NTPv4 and NTPv5, client and server. Around it are a command line
tool, HTTP APIs and the monitoring of time servers. Use English for code,
comments, documentation and commit messages.

## Find the right file

| Area | Where |
| --- | --- |
| NTP packets, NTPv4 | `Norn/NTPv4/` |
| NTPv5, still a draft | `Norn/NTPv5/`, explained in its [README.md](Norn/NTPv5/README.md). What belongs to one revision of the draft is in `NTPv5Draft.cs` alone |
| The key exchange (NTS-KE) over TLS and SSH | `Norn/NTS-KE/` |
| Cookies, AEAD and the NTS extension fields | `Norn/NTS/` |
| The client | `Norn/NTSClient/` |
| The server, its master keys and limits | `Norn/NTSServer/` |
| NTP over TLS (BSI TR-03109-5) | `Norn/NTPOverTLS/` |
| Roughtime (RFC 10049 + crypto-agile PQC/Ed448 suites) | `Norn/Roughtime/` |
| Several servers judged together | `Norn/TimeSync/` |
| Measuring and monitoring servers | `Norn/Monitoring/` |
| The command line tool `norn` | `NornCLI/`, described in [NornCLI/README.md](NornCLI/README.md) |
| HTTP and web APIs of a server | `NornHTTPAPI/`, `NornWebAPI/` |
| HTTP and web APIs of the monitoring | `NornDroneHTTPAPI/`, `NornDroneWebAPI/` |
| Tests, in folders named as in `Norn/` | `NornTests/`, described in [NornTests/README.md](NornTests/README.md) |
| What a query costs, and the program that measures it | [PERFORMANCE.md](PERFORMANCE.md), `NornTimings/` |

Sockets, DNS, TLS helpers, SSH and HTTP come from
[Hermod](https://github.com/Vanaheimr/Hermod). Fix a defect in them there, and
do not work around it here.

## Build and test

You need the .NET 11 SDK and four more repositories. They are referenced by
relative path, so they have to be checked out beside this one:

```
Vanaheimr/
├── Norn/
├── Hermod/
├── Styx/
├── TOTP.NET/
└── MetrologicalCBOR.NET/
```

There is no solution file. The tests build the library, the command line tool
and the web API of the server:

```sh
dotnet build NornTests/NornTests.csproj --configuration Release
dotnet test NornTests/NornTests.csproj --configuration Release --no-build --filter "TestCategory!=External&TestCategory!=LiveNetwork"
```

- Run one test class with `--filter "FullyQualifiedName~NTSCookie_Tests"`.
- No test references the two projects of the drone. Build
  `NornDroneWebAPI/NornDroneWebAPI.csproj`, which builds both, when you change
  something they use.
- `NornTimings/Phases/NornTimings.Phases.csproj` puts marks into copies of
  `NTSClient.cs` and `NTSServer.cs`, by the lines of code they stand at. Build
  it after a change to one of the two. When it names a mark, adapt
  `NornTimings/Phases/InsertMarks.cs`.
- The tests in `NornTests/ExternalServers/` ask public servers. They are
  `[Explicit]`: name the class to run them, and only when you mean to.
- CI builds and tests on Windows and on Debian 13, with `master` of the other
  four repositories. A red run may come from one of them.

## Rules to keep

- **The specification decides**, not what Norn does today. Name the RFC or the
  draft and its section in the comment.
- **What a peer sends is hostile until it is checked.** Parsers return `false`
  and an error, and do not throw. Check a length before you use it.
- **Session keys leave the server over TLS or SSH only**, and never go into a
  log. The same holds for master keys and private keys.
- **Every query has a UDP socket of its own**, and with it a source port of its
  own. It costs time, and it is meant to.
- **Durations are measured with `Stopwatch`**, not with the difference of two
  readings of the clock. The clock may be set in between.
- **Our own formats have no fallback.** When one changes, the old form is not
  read any more. This does not apply to what an RFC defines.

## Write tests

- Add a test that fails without the change, and see it fail.
- Take ports from `FreePorts` and start servers with it. A fixed port, or one
  only found free, is taken by somebody else sooner or later.
- Allow for a busy machine: `OneClock` for a measured offset, `Settled` for a
  counter the server updates after its response. Do not just raise a limit.
- [NTSConformanceTests](https://github.com/Vanaheimr/NTSConformanceTests) has a
  codec of its own and tests Norn against other implementations. Run it for
  changes to what is on the wire: a mistake Norn makes on both ends is not seen
  by the tests here.

## Style

Follow the code around you: framework type names (`String`, `UInt16`,
`Boolean`), parameters in PascalCase, aligned columns, `#region` blocks and XML
documentation on public members. New files start with the AGPL header of the
existing ones. A comment says why, not what.

## Prepare the change

- Update [README.md](README.md) and the README of the folder when they are
  affected.
- The subject of a commit is a sentence that says what is true now. The body
  says why, in plain words.
- Vulnerabilities are reported privately. See [SECURITY.md](SECURITY.md).
- State which checks you ran and which you left out.
