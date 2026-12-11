# Third-party components

Verified against each project's actual `LICENSE` file on 2026-12-07, not from
memory. Do not trust a note in this project about a licence without re-checking
the source — that mistake has already been made once here.

## Inventory

| Component | Licence | Copyright holder | How we use it |
|---|---|---|---|
| **Go** (toolchain) | BSD 3-Clause | Copyright 2009 The Go Authors | Forked. `Go-98` **must stay BSD-3** — it cannot be MIT. |
| **tailscale.com** | BSD 3-Clause | Copyright (c) 2020 Tailscale Inc & contributors | Forked. Our Win9x patches are derivative works and **stay BSD-3**. |
| **`golang.org/x/sys`** | BSD 3-Clause | Copyright 2009 The Go Authors | Forked. Stays BSD-3. |
| **Tailscale baked CA roots** — `ts/net/bakedroots/bakedroots.go` | BSD 3-Clause | Copyright (c) Tailscale Inc & contributors | The four Let's Encrypt roots in `ROOTS.PEM` ARE the constants from this file, emitted byte for byte by `tools/makeroots`. A derivative of a BSD-3 source, so the notice above already covers it. |
| **`wireguard-go`** | MIT | (standard MIT) | Forked. Stays MIT. |
| **SoftEther VPN — `Neo9x_x86.sys`** | Apache 2.0 | Copyright (c) Daiyuu Nobori, SoftEther Project at University of Tsukuba, and SoftEther Corporation | **NOT USED. Reference only, read-only.** The shipped adapter was closed as a dead end on 2026-12-08 (`docs/19` §14): the binary is a 2009 build that imports no `NdisMIndicate*`, so it cannot deliver a packet to the OS. We keep it as a source of the INF shape and the wire protocol, and ship nothing from it. |
| **I217-LM_W98** | GPL-2.0-or-later | sdz-mods | **Reference only, never linked.** Read for the Win98 NDIS 5 build recipe and the Win9x compat-layer design. Any code we derive from it ships **separately under GPL**, not in this tree. |
| **This repository's own code** | MIT | Andrew Cunningham | `cmd/ts98`, `probe/`, the build harness. |

## ROOTS.PEM — where the trust anchors come from

Windows 98 has no certificate store Go can use (CryptoAPI faults on 9x; the fork
gates it out), so the node is handed a PEM bundle by `SSL_CERT_FILE`. That bundle
was, for a while, a copy of the build machine's own `/etc/ssl/cert.pem` — 123
roots of host-OS-dependent provenance. It is now **built, not copied**:

```
ts98> go run ./tools/makeroots -out ../deploy98/ROOTS.PEM
```

`tools/makeroots` reads `ts/net/bakedroots/bakedroots.go` from the pinned tree and
emits the same four certificates `bakedroots.Get()` loads — the Let's Encrypt
Generation X and Generation Y roots — after parsing each one and refusing to write
if any is expired. Those are the roots tailscaled itself falls back on
(`net/tlsdial` and `net/dnscache` both set `opts.Roots = bakedroots.Get()`), so our
trust anchors are the vendor's, pinned with the vendored tree, reproducible from
this repository alone.

Four roots instead of 123 is a real narrowing, so the check that justified it,
measured 2026-12-11 against the live tailnet: the control plane, `login`, `api` and
four DERP servers all present Let's Encrypt chains rooted at **Root YE**, and this
tailnet has no DoH or DoT resolver in its netmap. The old bundle could only reach
those chains by following two cross-signatures down to ISRG Root X1. The reason to
care about the difference, and the one thing to revisit if a future build dials
anything outside Tailscale, is written out in `tools/makeroots/main.go`.

## Consequences worth stating plainly

- **MIT is only available for code we wrote.** Four components above are forks
  or third-party and keep their upstream licences. There is no way to make
  `Go-98` MIT — it is a fork of Go.
- **Linking is not licensing.** `ts98` imports `tailscale.com/tsnet`, which is
  BSD-3. That does not force this repository's source to be BSD-3; it means the
  BSD notice must travel with any *binary* distribution. That is what this file
  is for.
- **We ship no third-party driver.** The Neo9x adapter is no longer a runtime
  dependency — it was closed as a dead end on 2026-12-08 (`docs/19` §14), and
  the replacement is our NDIS 5.0 miniport (`docs/20` §10), which lives in the
  separate private repo `ts98-driver` and **not in this tree**. Provenance of
  that tree, measured 2026-12-10: the C sources are ours (5 trivial lines of
  overlap with the reference trees), but **`ts98min.inf` is a modified
  derivative of SoftEther's Apache-2.0 Neo9x INF** — it still carries their
  URL, build number, `DriverVer`/`DriverVersion` values and `KeepLink`
  parameter. That tree therefore has **no licence chosen** and stays out of
  this MIT repo until that is decided. Two
  obligations stay on the record because they are easy to conflate:
  - *Reading* Apache-2.0 or GPL source and citing it → fine, no obligation.
  - *Deriving* from GPL source → that code ships **separately under GPL**.
    Nothing GPL-licensed goes into this MIT tree.
  SoftEther's tree also contains **no 9x build recipe at all**
  (`Neo.vcproj` builds only Win32/x64 against the Windows 7 DDK, with no
  `WIN9X` and no `NDIS30_MINIPORT`), which is a second reason the prebuilt
  `.sys` could never have been ours to maintain. See `docs/19` §9b.

## SoftEther's own warnings

`src/WARNING.TXT` in the SoftEther tree asks readers to review it before use.
The parts relevant to us: their shipping driver is normally digitally signed
(VeriSign-issued, Symantec-sub-signed). **The binary we install has no build
provenance we can verify** — we cannot rebuild it to check what is in it.
Windows 98 does not enforce driver signing, so this does not block anything,
but it is a real caveat and belongs on the record.

SoftEther's `LICENSE` also points at `src/THIRD_PARTY.TXT` for bundled
components. **We no longer install anything from SoftEther**, so those bundled
parts are out of scope entirely. This section is kept only because it records
why the prebuilt binary was never a good idea: its build provenance is
unverifiable and it cannot be rebuilt.

## Clean-room note — standing rule

**The Neo adapter's wire protocol was learned by READING SoftEther's reference
implementation (`src/Neo/NDIS5.c`, `Neo.c`, `Neo.h`), and then implemented
independently in Go. No upstream C is copied into this repository.**

That distinction is what keeps this clean. Reading source to understand an
interface and writing your own implementation is not a derivative work; pasting
their code into ours would be, and would pull Apache-2.0 obligations into this
repository.

**Do not paste SoftEther C into this repo.** If a future change genuinely
requires it, stop and re-read this section first — it changes the licensing of
the file it lands in.

Our docs cite exactly which upstream files were read, which is the provenance
record that matters.