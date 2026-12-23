# Third-party components

Verified against each project's actual `LICENSE` file, not from memory. Do not
trust a note in this project about a licence without re-checking the source —
that mistake has already been made once here.

## Inventory

| Component | Licence | Copyright holder | How we use it |
|---|---|---|---|
| **Go** (toolchain) | BSD 3-Clause | Copyright 2009 The Go Authors | Forked. `Go-98` **must stay BSD-3** — it cannot be MIT. |
| **tailscale.com** | BSD 3-Clause | Copyright (c) 2020 Tailscale Inc & contributors | Forked (`tailscale-98`, pinned v1.106.7). Our Win9x patches are derivative works and **stay BSD-3**. The shipped node binary is built from that fork, so its BSD notice travels with it. |
| **`golang.org/x/sys`** | BSD 3-Clause | Copyright 2009 The Go Authors | Forked (`x-sys-98`). Stays BSD-3. This repo's own code links it. |
| **`wireguard-go`** | MIT | (standard MIT) | Forked (`wireguard-go-98`). Stays MIT. Used by the tailscale-98 fork, not by this module directly. |
| **I217-LM_W98** | GPL-2.0-or-later | sdz-mods | **Reference only, never linked.** Any code we derive from it ships **separately under GPL**, not in this tree. |
| **This repository's own code** | MIT | Andrew Cunningham | `cmd/t98setup`, `tray/`, `internal/`, `probe/`, `scripts/`. |

## Consequences worth stating plainly

- **MIT is only available for code we wrote.** The forks above keep their
  upstream licences. There is no way to make `Go-98` MIT — it is a fork of Go.
- **Linking is not licensing.** The shipped node binary links BSD-3
  `tailscale.com`; that does not relicense this repository's source, it means
  the BSD notice must travel with the *binary* distribution. That is what this
  file is for.
- **We ship no third-party driver.** The shipped adapter is our NDIS 5.0
  miniport (`docs/20` §10), which lives in the separate private repo
  `ts98-driver` and **not in this tree**; that tree has **no licence chosen**
  and stays out of this MIT repo until that is decided. Two obligations stay
  on the record because they are easy to conflate:
  - *Reading* Apache-2.0 or GPL source and citing it → fine, no obligation.
  - *Deriving* from GPL source → that code ships **separately under GPL**.
    Nothing GPL-licensed goes into this MIT tree.

## Clean-room note — standing rule

**Interface knowledge is gathered by READING reference implementations and
documentation, then implemented independently. No upstream C is copied into
this repository.** Reading source to understand an interface and writing your
own implementation is not a derivative work; pasting their code into ours would
be, and would pull that project's obligations into this repository.

**Do not paste third-party C into this repo.** If a future change genuinely
requires it, stop and re-read this section first — it changes the licensing of
the file it lands in.