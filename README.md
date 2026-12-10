# ts98 — Tailscale for Windows 98 SE

A Tailscale node that runs on Windows 98 Second Edition, plus the pieces needed
to make it useful there: a virtual network adapter so ordinary Win98
applications can use the tunnel, and a tray-resident GUI.

Target machine: a period-accurate Win98 SE VM (86Box) on a **pre-SSE** CPU —
a PII Klamath. That constraint shapes everything below and is permanent;
86Box cannot emulate an SSE-capable CPU.

## What the pieces are

```
  Win98 application  (a game, a browser, anything)
        |
        |  OS routing  -- the part that does not work yet
        v
  [ virtual NDIS 5 adapter ]   the driver. A pipe. No intelligence.
        |
        |  IOCTLs: packets down, packets up
        v
  [ ts98 CLI ]                 the tunnel lives HERE:
        |                      WireGuard, netstack, control plane, peers.
        |                      LocalAPI on 127.0.0.1:41112
        v
  tailscale control plane / DERP / peers
        ^
        |  LocalAPI (status JSON, /shutdown)
  [ GUI ]                     a disposable view, holds no state
  [ tray ]                    owns the CLI's lifecycle
```

**Go-98** — a fork of the **Go toolchain** (compiler and runtime), not of
Tailscale. Built for `GOOS=windows GOARCH=386 GO386=softfloat`. It patches what
Win98 lacks: `CreateProcessW` is a `#120` stub, the MIB tables do not work, TLS
must live at `fs:0x14`. Everything here is built *with* it.

**ts98 (the CLI)** — our build of Tailscale, from a fork pinned to release
**v1.106.4**, cross-compiled for Win98. It is the node: it authenticates, holds
the control-plane connection, maintains the WireGuard tunnel, and talks to
peers. It is not the official binary.

**The driver** — an NDIS 5.0 virtual miniport. **It does not connect to
anything, and the tunnel does not live in it.** It is a pipe between the
Windows network stack and the CLI process, so that a normal Win98 application's
packets get routed *into* our process and replies get routed back *out*.

**GUI** — a disposable view over the CLI's LocalAPI. Killable and restartable.

**Tray** — owns the CLI's lifecycle. "Close" hides the window; the node stays up.

## Why the driver is load-bearing

The netstack can **serve and receive** with no adapter at all — that was proven
earlier (Gate F). So without the driver the CLI can talk to the tailnet, but
only from inside its own process. A Win98 game has no way in, because the OS
does not know the tunnel exists.

Making the OS route through the tunnel is the driver's entire reason to exist.
There is no userspace relay alternative; that option was withdrawn.

## Status

| piece | status |
|---|---|
| Go-98 toolchain | built and running on the guest |
| CLI / node | joins and holds the tailnet |
| serve + receive via netstack | proven (Gate F) |
| **driver** | **separate private repo (`ts98-driver`) — no driver code in this tree** |
| GUI | all prior code discarded; the design is kept |
| tray | not started |

## Building

```sh
scripts/gates.sh              # build everything, then gate every binary
scripts/tailnet-check.sh      # is the node actually on the tailnet?
```

`gates.sh` checks the things a Win98 binary must satisfy and that a normal
build will not catch: i386, PE OS version 4.0, 512-byte file alignment, and no
SSE instructions outside the CPUID-gated set. **A red binary does not ship.**

`tailnet-check.sh` exists because the first four of those checks say nothing
about whether the node actually joins and *stays* on the tailnet. It exited
silent for four hours while the node was down.

## Licensing

MIT for **code we wrote only**. See `LICENSE` and `THIRD-PARTY.md`.

Linking is not licensing: `ts98` imports BSD-3 `tailscale.com`, which does not
relicense this source — it means the BSD notice travels with a binary. That is
what `THIRD-PARTY.md` is for.

**No driver code is in this repository.** The Win9x NDIS 5.0 miniport lives in
its own private repo, `ts98-driver`, because the licensing of that tree is
**undecided**: one of its files (`ts98min.inf`) is a modified derivative of
SoftEther's Apache-2.0 Neo9x INF, and the tree was written against GPL-2.0
reference drivers. Do not move driver code into this MIT tree, and do not
treat that repo's contents as MIT, until licensing is settled.

Driver code derived from GPL-2.0 references **ships separately under its own
licence**, not merged into this tree.
