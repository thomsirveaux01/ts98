# ts98 — Tailscale for Windows 98 SE

A Tailscale node that runs on Windows 98, plus the pieces needed to make it
useful there: a virtual network adapter so ordinary Win98 applications can use
the tunnel, a one-command setup tool, and a system-tray agent.

Target machine: a period-accurate Win98 SE VM on a **pre-SSE** CPU — a PII
Klamath. That constraint shapes everything below and is permanent.

Proven 2026-12-14: two Win98SE machines 150 miles apart became tailnet nodes
and ran **Age of Empires II LAN mode** between them, over the tailnet.

## What the pieces are

```
  Win98 application  (a game, anything)
        |
        |  OS routing / netconf-written adapter IP
        v
  [ TS98MIN.SYS ]           our NDIS 5.0 virtual miniport (private repo
        |                   ts98-driver). A pipe. No intelligence.
        |  tun device (--tun=ts98)
        v
  [ TS98.EXE ]              the node: our tailscale-98 fork's tailscaled,
        |                   pinned v1.106.7. WireGuard, netstack, control
        |                   plane, peers, LocalAPI on 127.0.0.1:41112.
        v
  tailscale control plane / DERP / peers

  [ TS98WIN.EXE ]   the app: tray + main window in one process; spawns the node
                    hidden at logon, polls its status, Connect/Disconnect/Exit/Open TS98.
  [ T98SETUP.EXE ]  one command from "driver installed" to "node online":
                    starts the node, presents the auth URL, writes the
                    adapter IP, sets the tray autostart.
  [ TS98CLI.EXE ]    the tailscale CLI, for the daemon.
```

**Go-98** — a fork of the **Go toolchain** (compiler and runtime), not of
Tailscale. Built for `GOOS=windows GOARCH=386 GO386=softfloat`. It patches what
Win98 lacks: `CreateProcessW` is a `#120` stub, the MIB tables do not work, TLS
must live at `fs:0x14`. Everything here is built *with* it.

**tailscale-98** — our fork of Tailscale pinned to release **v1.106.7**,
cross-compiled for Win98. It produces the node (`TS98.EXE`, tailscaled mode)
and the CLI. It is not the official binary.

**The driver** — an NDIS 5.0 virtual miniport. **It does not connect to
anything, and the tunnel does not live in it.** It is a pipe between the
Windows network stack and the node process, so that a normal Win98
application's packets get routed *into* the tunnel and replies back *out*.

## Why the driver is load-bearing

The netstack can **serve and receive** with no adapter at all. So without the
driver the node can talk to the tailnet, but only from inside its own process.
A Win98 game has no way in, because the OS does not know the tunnel exists.

Making the OS route through the tunnel is the driver's entire reason to exist.
There is no userspace relay alternative; that option was withdrawn.

## In this repository

| path | what |
|---|---|
| `cmd/t98setup` | the setup tool (auth URL, adapter IP, autostart) |
| `tray/` | `ts98win.c` — the app: tray + main window (C, raw Win32) |
| `internal/` | netconf (adapter registry chain), quit98 (session-end), win32 helpers, spawn, report, uplog |
| `probe/` | guest-side test probes (file ops, netconf, UDP, API, session-end) |
| `scripts/` | `make-media98.sh` (install-media assembly), `tailnet-check.sh` (is the node actually online?), guest batch files |

The node and CLI are built from the **tailscale-98** fork, not this repo; this
repo holds the setup tool, the tray, the adapter configuration and the media
assembly.

## Building

Go and C builds run in the Linux cross-compile container (image
`ts98-w98-cross`: Go-98 toolchain + mingw-w64; see the `win98-cross-compile`
skill). **Gate every EXE before shipping**: `w98gate.py` (i386, PE32,
subsystem version 4.00, import audit), `sse_scan.py` against the recorded
baseline, `impdump.py`. A red binary does not ship.

`scripts/make-media98.sh` assembles the install media (4 EXEs + driver INF/SYS
+ notices + md5 manifest). `scripts/tailnet-check.sh` exists because the gates
say nothing about whether the node actually joins and *stays* on the tailnet —
on 2026-12-08 the node had been offline for four hours and nothing noticed.

## Licensing

MIT for **code we wrote only**. See `LICENSE` and `THIRD-PARTY.md`.

Linking is not licensing: the shipped node links BSD-3 `tailscale.com`, which
does not relicense this source — it means the BSD notice travels with the
binary. That is what `THIRD-PARTY.md` is for.

**No driver code is in this repository.** The Win9x NDIS 5.0 miniport lives in
its own private repo, `ts98-driver`, because the licensing of that tree is
**undecided**: one of its files (`ts98min.inf`) is a modified derivative of
SoftEther's Apache-2.0 Neo9x INF. Do not move driver code into this MIT tree,
and do not treat that repo's contents as MIT, until licensing is settled.

Driver code derived from GPL-2.0 references **ships separately under its own
licence**, not merged into this tree.