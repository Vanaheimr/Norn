# NornTimings: raw output

What `norn-timings-phases` printed, kept as it came. The tables of
[PERFORMANCE.md](../../PERFORMANCE.md) are drawn from these.

| Files | Where | Norn | Command |
|---|---|---|---|
| `2026-12-05-linux-capped-1..2.txt` | Debian 13 in WSL 2, kernel 6.18, 16 logical processors, .NET 11.0.0 | 2ce24d0 | `norn-timings-phases query --queries=20000 --in-process` |
| `2026-12-05-linux-uncapped-1..2.txt` | the same | 2ce24d0 | the same with `--t1-after-the-send` |

`capped` is T1 as `UDPSendTime` has it, the reading right before the send plus the send, up to
twice the shortest send seen; `uncapped` the clock as read after the send. The runs alternated,
capped first.
