#!/bin/bash
# make-media.sh — assemble (or verify) the canonical ts98 install media.
#
# WHY THIS EXISTS. The media folder had files nobody could trace: ROOTS.PEM
# turned out to be a copy of the build Mac's own /etc/ssl/cert.pem, and the
# question "is what is on D: the current build?" had to be answered by hand,
# file by file. Every file on the media now has exactly one producer, and this
# script is that producer. If a file cannot be produced from a repo, it does not
# belong on the media.
#
#   TS98.EXE      go build of ./cmd/ts98 at this repo's HEAD   (-ldflags="-s -w")
#   ROOTS.PEM     go run ./tools/makeroots        (Tailscale baked roots)
#   THIRDPTY.TXT  python3 scripts/media-text.py THIRD-PARTY.md
#   LICENSE.TXT   ./LICENSE
#   INSTALL.BAT   scripts/guest/INSTALL.BAT
#   START98.BAT   scripts/guest/START98.BAT
#   START98.PIF   go run ./tools/makepif -- a launcher whose MS-DOS window
#                 closes itself when the node stops (tools/makepif/main.go
#                 carries the measurement that led here)
#   TS98MIN.INF   ../ts98-driver/ts98min.inf
#   TS98MIN.SYS   built on the Win2K/VC6 VM -- this script CANNOT build it, so it
#                 requires the file to already be there and reports on it. That
#                 is deliberate: silently skipping the one artefact we cannot
#                 reproduce locally is how a stale driver ends up on a guest.
#   README.TXT    generated here, with the md5 of everything above.
#
# USAGE
#   scripts/make-media.sh            build everything and write the media
#   scripts/make-media.sh --verify   rebuild into a temp dir and compare; change
#                                    nothing. Exit 1 means the media is stale.
#
# It never touches a VM and never mounts anything.

set -u

REPO="$(cd "$(dirname "$0")/.." && pwd)"
MEDIA="${MEDIA:-$REPO/../deploy98}"
DRIVER="${DRIVER:-$REPO/../ts98-driver}"
# The Go fork lives in the app's workspace, whose path carries a per-install
# project id, so it is found rather than hardcoded. Set GOROOT to override.
if [ -z "${GOROOT:-}" ]; then
  for c in "$HOME"/.lmstudio/apps/bionic/projects/*/workspace/go-fork; do
    [ -x "$c/bin/go" ] && GOROOT="$c" && break
  done
fi
GOPATH="${GOPATH:-$REPO/../gopath}"
GOCACHE="${GOCACHE:-$REPO/../gocache}"
GOBIN="$GOROOT/bin/go"

MODE=build
[ "${1:-}" = "--verify" ] && MODE=verify
[ "${1:-}" = "" ] || [ "$MODE" = verify ] || { echo "usage: make-media.sh [--verify]"; exit 2; }

say() { printf '%s\n' "$*"; }
die() { printf 'make-media: %s\n' "$*" >&2; exit 1; }

# crlfify <file> — 9x Notepad needs CRLF; a LF-only text file on the media opens
# as one long line, and a mixed file is worse because it looks fine in the
# editor you built it with. ROOTS.PEM is exempt on purpose: it is machine-read
# and keeping the upstream bytes verbatim is worth more than uniformity here.
crlfify() {
  python3 -c 'import sys; d=open(sys.argv[1],"rb").read().replace(b"\r\n",b"\n").replace(b"\n",b"\r\n"); open(sys.argv[1],"wb").write(d)' "$1" \
    || die "crlfify $1 failed"
}

[ -x "$GOBIN" ] || die "no go at $GOBIN (set GOROOT)"
[ -d "$DRIVER" ] || die "no driver repo at $DRIVER (set DRIVER)"
[ "$(git -C "$REPO" status --porcelain 2>/dev/null)" = "" ] || die "ts98 tree is dirty: commit or stash first, or the VCS stamp in TS98.EXE will not name a commit"

OUT="$MEDIA"
if [ "$MODE" = verify ]; then
  OUT="$(mktemp -d)"
  say "verify mode: rebuilding into $OUT"
fi
mkdir -p "$OUT"

export GOPATH GOCACHE GO111MODULE=on GOFLAGS=-mod=mod
export GOROOT
PATH="$GOROOT/bin:$PATH"

# ---- TS98.EXE -------------------------------------------------------------
# -s -w is not cosmetic: without it the binary is 31,879,680 bytes instead of
# 21,888,512, because the Go symbol table is ~10 MB. Measured 2026-12-11.
say "== TS98.EXE  (go build ./cmd/ts98)"
( cd "$REPO" && GOOS=windows GOARCH=386 GO386=softfloat "$GOBIN" build -ldflags="-s -w" -o "$OUT/TS98.EXE" ./cmd/ts98 ) \
  || die "client build failed"

# ---- ROOTS.PEM ------------------------------------------------------------
say "== ROOTS.PEM (tools/makeroots)"
# env -u, not a bare "go run": makeroots is a HOST tool, and every shell in this
# project exports GOOS=windows GOARCH=386 for the client build. Without clearing
# them the tool is cross-compiled to a .exe and the script dies with
# "exec format error" -- which reads like a broken tool and is really the caller's
# environment. The TS98.EXE line above sets them explicitly; this one has to unset
# them. Measured 2026-12-11 running --verify from such a shell.
( cd "$REPO" && env -u GOOS -u GOARCH -u GO386 "$GOBIN" run ./tools/makeroots -src "$REPO/../tailscale-98/net/bakedroots/bakedroots.go" -out "$OUT/ROOTS.PEM" ) \
  || die "makeroots failed"

# ---- text and batch files -------------------------------------------------
say "== THIRDPTY.TXT, LICENSE.TXT, INSTALL.BAT, START98.BAT, RCHK.BAT"
python3 "$REPO/scripts/media-text.py" "$REPO/THIRD-PARTY.md" > "$OUT/THIRDPTY.TXT" || die "media-text failed"
cp "$REPO/LICENSE" "$OUT/LICENSE.TXT" || die "copying LICENSE failed"
crlfify "$OUT/LICENSE.TXT"
cp "$REPO/scripts/guest/INSTALL.BAT" "$OUT/INSTALL.BAT" || die "copying INSTALL.BAT failed"
cp "$REPO/scripts/guest/START98.BAT" "$OUT/START98.BAT" || die "copying START98.BAT failed"
cp "$REPO/scripts/guest/RCHK.BAT"   "$OUT/RCHK.BAT"   || die "copying RCHK.BAT failed"

# ---- START98.PIF ----------------------------------------------------------
# A .PIF and not a batch, because on 9x the PIF flag is the ONLY thing that
# closes an MS-DOS window when the program in it ends. Both alternatives were
# measured on ts98-dev 2026-12-11 and both leave a window for a human: `exit`
# at the end of a batch, and launching through `command.com /c` (which ends the
# shell and then prints "This MS-DOS program has terminated. Click the Close
# button..."). The exit code is not a lever either. See tools/makepif/main.go.
# It points at C:\TS98, not D:: INSTALL stages the .pif and every later boot
# runs it with no disc mounted.
say "== START98.PIF (tools/makepif)"
( cd "$REPO" && env -u GOOS -u GOARCH -u GO386 "$GOBIN" run ./tools/makepif \
    -out "$OUT/START98.PIF" -program 'C:\TS98\START98.BAT' -title 'ts98 node' ) \
  || die "makepif failed"

say "== TS98MIN.INF (from ts98-driver)"
cp "$DRIVER/ts98min.inf" "$OUT/TS98MIN.INF" || die "copying ts98min.inf failed"

# ---- TS98MIN.SYS ----------------------------------------------------------
# In build mode the .sys must already be in the media folder (it comes off the
# Win2K VM). In verify mode it is copied in for comparison. Either way its md5
# is reported, and the only proof that it matches ts98-driver HEAD is the
# rebuild-and-compare described in README.TXT.
if [ "$MODE" = verify ]; then
  [ -f "$MEDIA/TS98MIN.SYS" ] || die "no TS98MIN.SYS in $MEDIA to verify against"
  cp "$MEDIA/TS98MIN.SYS" "$OUT/TS98MIN.SYS"
else
  [ -f "$MEDIA/TS98MIN.SYS" ] || die "TS98MIN.SYS is missing from $MEDIA. Build it on the Win2K VM (see README.TXT) and put it there; this script does not fabricate a driver."
fi

# ---- README.TXT -----------------------------------------------------------
{
  printf '================================================================\r\n'
  printf ' ts98 - canonical install media\r\n'
  printf ' Windows 98 SE client for a Tailscale tailnet\r\n'
  printf '================================================================\r\n\r\n'
  printf '  Generated by ts98> scripts/make-media.sh\r\n'
  printf '  Client:  ts98 %s\r\n' "$(git -C "$REPO" rev-parse --short HEAD)"
  printf '           %s\r\n' "$(git -C "$REPO" log -1 --format=%s)"
  printf '  Driver:  ts98-driver %s\r\n\r\n' "$(git -C "$DRIVER" rev-parse --short HEAD 2>/dev/null || echo unknown)"
  printf '  MD5 MANIFEST (README.TXT itself is not listed)\r\n\r\n'
  for f in TS98.EXE TS98MIN.SYS TS98MIN.INF ROOTS.PEM INSTALL.BAT START98.BAT START98.PIF LICENSE.TXT THIRDPTY.TXT; do
    printf '    %-13s %s\r\n' "$f" "$(md5 -q "$OUT/$f")"
  done
  printf '\r\n'
  cat <<'TXT'
  WHERE EACH FILE COMES FROM

    TS98.EXE      go build of cmd/ts98 at the commit above, GOOS=windows
                  GOARCH=386 GO386=softfloat, -ldflags="-s -w". The binary
                  carries its own VCS stamp, so "which commit is this?" is
                  answerable from the file: look for vcs.revision inside it.
    TS98MIN.SYS   Built on the Win2K/VC6 DDK VM from the ts98-driver repo,
                  then copied here. This is the one file the script cannot
                  produce, so it is the one file you must prove. The proof is
                  a rebuild, not an assertion: build ts98min.c + w9xmem.c
                  from ts98-driver HEAD in a CLEAN directory on the VM, then
                  compare. A fresh build of the same source differs from the
                  shipped file in exactly five bytes -- three in the COFF
                  TimeDateStamp and two in the OptionalHeader checksum the
                  linker computes over the image. If a rebuild differs in any
                  other byte, the media is not that source. Verified this way
                  on 2026-12-11 against ts98-driver 98d9cb3.
    TS98MIN.INF   ts98-driver/ts98min.inf, copied unmodified.
    ROOTS.PEM     ts98> go run ./tools/makeroots. The four Let's Encrypt roots
                  Tailscale bakes into tailscaled, read out of the pinned
                  vendored tree. It is NOT a copy of any machine's certificate
                  store, and it must never become one again -- see
                  tools/makeroots/main.go for what that cost and why four roots
                  are the right number here.
    THIRDPTY.TXT  ts98> python3 scripts/media-text.py THIRD-PARTY.md -- a plain
                  ASCII, CRLF rendering of THIRD-PARTY.md for 9x Notepad.
    LICENSE.TXT   ts98/LICENSE.
    INSTALL.BAT   ts98/scripts/guest/INSTALL.BAT.
    START98.BAT   ts98/scripts/guest/START98.BAT.
    START98.PIF   ts98> go run ./tools/makepif -program C:\TS98\START98.BAT
                  -- a Windows 9x program-information file with the "close
                  window on exit" flag set, so the MS-DOS window goes away by
                  itself when the node stops instead of waiting for a click.
                  Generated from scratch: no Microsoft file is in the repo.
    RCHK.BAT      ts98/scripts/guest/RCHK.BAT.

  CLIENT AND DRIVER ARE ONE ARTEFACT. From TSH6 the client refuses a driver
  with a different build tag and calls a GET_MAC that older drivers do not
  have, so a matched pair ships together or not at all. INSTALL.BAT copies the
  .sys over C:\WINDOWS\SYSTEM\TS98MIN.SYS for exactly that reason.

WHAT IS IN IT

  INSTALL.BAT    stage the client and driver into C:\TS98
  START98.BAT    start the node; staged into C:\TS98 by INSTALL
  START98.PIF    the same, in a launcher that closes its own window
  RCHK.BAT       trust-path self-test; run it with D:\RCHK
  TS98.EXE       the client, and the node
  TS98MIN.SYS    the NDIS 5.0 miniport: the virtual network card
  TS98MIN.INF    what Windows needs in order to install that card
  ROOTS.PEM      TLS trust anchors
  LICENSE.TXT    MIT, for the code we wrote
  THIRDPTY.TXT   upstream notices that travel with the binary
  README.TXT     this file

INSTALL, ON A MACHINE THAT HAS NEVER HAD ts98

  1. Mount this folder as D:, boot, then run:   D:\INSTALL
  2. Install the adapter. This is the ONE step still done by
     hand: Control Panel, Add New Hardware, Have Disk, and point
     it at C:\TS98\TS98MIN.INF.
  3. C:\TS98\TS98.EXE setup
     It prints an authentication link. Open that link on ANOTHER
     device: this machine's own browser cannot load the site.
     Name the node with -hostname if the default is not the name
     you want.
  4. Reboot.
  5. C:\TS98\START98

THE STATION ADDRESS

  Each machine gets its own MAC (02-54-39-38-xx-xx) from step 3. setup writes it
  into the adapter's registry key, the driver reads it at the next boot, and
  C:\TS98\START98 prints what the driver reported and where it came from. A
  machine still reporting BUILT-IN DEFAULT has not been through setup, or has
  not rebooted since.

STARTING IT ON ANY LATER BOOT

  C:\TS98\START98

  Or C:\TS98\START98.PIF, the same thing through a launcher that
  closes its own MS-DOS window once the node stops. Plain START98
  leaves the window sitting there afterwards: 9x has no other lever
  than the PIF flag, and the exit code is not one.

SELF-TEST: IS THE TRUST PATH REAL?

  D:\RCHK

  It stages D:\TS98.EXE to C:\TS98\TS98RC.EXE and runs the trust
  self-test twice, because a node can be online and healthy while
  ROOTS.PEM is being ignored (tailscale falls back to trust anchors
  compiled into the binary). Leg A runs the client's own trust path:
  the four Tailscale hosts must verify and www.google.com must be
  rejected -- only a pool equal to ROOTS.PEM does both. Leg B points
  SSL_CERT_FILE at a self-signed poison root and demands the opposite.
  A trust path that passes leg A and FAILS leg B is not a trust path.
  Reports are files: C:\TS98\RCHK1.TXT, RCHK2.TXT, RCHK0.TXT.

  That is the whole command. The hostname and the state folder
  come from C:\TS98\TS98.CFG, which step 3 wrote.

  A machine that has never run setup has no TS98.CFG, so it falls
  back to the built-in name TS98-1 and says so on its first line.
  Any machine that is not TS98-1 has to say its own name the first
  time:

    C:\TS98\TS98.EXE up -tun -hostname ts98-2

  Once setup has run there, START98 by itself is enough again.

UPGRADING A MACHINE THAT ALREADY HAS IT

  D:\INSTALL again, then reboot. If only the client changed there
  is no hardware re-scan to do.

WHAT IS NOT HERE

  Old probes, one-off batches, the DUN / L2TP / RAS packages from
  the WAN investigation, and every superseded build. The record of
  what shipped is the git log, not this folder.

  To rebuild or check everything here: ts98> scripts/make-media.sh, or
  scripts/make-media.sh --verify to ask whether this folder is current
  without changing it.
TXT
} > "$OUT/README.TXT" || die "writing README.TXT failed"
crlfify "$OUT/README.TXT"

# ---- gate: text files on the media are ASCII and CRLF-clean ---------------
for f in README.TXT LICENSE.TXT THIRDPTY.TXT INSTALL.BAT START98.BAT RCHK.BAT TS98MIN.INF; do
  python3 - "$OUT/$f" <<'GATE' || die "line-ending/ASCII gate failed above"
import sys
d = open(sys.argv[1], "rb").read()
bad = sum(1 for b in d if b > 127)
bare = d.count(b"\n") - d.count(b"\r\n")
name = sys.argv[1].rsplit("/", 1)[-1]
if bad:
    print("  FAIL %-13s %d non-ASCII bytes (9x Notepad shows mojibake)" % (name, bad)); sys.exit(1)
if bare:
    print("  FAIL %-13s %d bare LF (opens as one long line)" % (name, bare)); sys.exit(1)
print("  ok   %-13s ascii, CRLF" % name)
GATE
done

if [ "$MODE" = verify ]; then
  say ""
  say "== comparison: media vs freshly built =="
  rc=0
  for f in TS98.EXE TS98MIN.SYS TS98MIN.INF ROOTS.PEM INSTALL.BAT START98.BAT START98.PIF RCHK.BAT LICENSE.TXT THIRDPTY.TXT README.TXT; do
    a="$(md5 -q "$MEDIA/$f" 2>/dev/null || echo MISSING)"
    b="$(md5 -q "$OUT/$f" 2>/dev/null || echo MISSING)"
    if [ "$a" = "$b" ]; then say "  SAME     $f"; else say "  DIFFERS  $f   media=$a  fresh=$b"; rc=1; fi
  done
  rm -rf "$OUT"
  [ "$rc" = 0 ] && say "verdict: media is current" || say "verdict: MEDIA IS STALE -- run scripts/make-media.sh"
  exit "$rc"
fi

say ""
say "== media written to $OUT =="
for f in "$OUT"/*; do printf '  %-13s %10s  %s\n' "$(basename "$f")" "$(stat -f %z "$f")" "$(md5 -q "$f")"; done
