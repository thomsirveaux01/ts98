#!/bin/bash
# make-media98.sh — assemble the canonical ts98 install media (tailscaled mode).
#
# WHAT SHIPS. One driver artefact pair plus four EXEs and two notices:
#
#   TS98MIN.INF   ../ts98-driver/ts98min.inf        (driver install, manual step)
#   TS98MIN.SYS   prebuilt on the Win2K/VC6 box — this script CANNOT build it,
#                 so it requires the file (DRIVER_SYS=) and reports its md5.
#   TS98.EXE      the node: tailscale-98 fork cmd/tailscaled, --tun=ts98
#   TS98WIN.EXE  the tray agent (spawns the daemon hidden, autostarts at logon)
#   T98CLI.EXE    tailscale CLI for the daemon (T98SETUP drives `up` with it)
#   T98SETUP.EXE  the one command: ensure daemon, auth URL, adapter IP, autostart
#   INSTALL.BAT   staged copy of scripts/guest/INSTALLD.BAT
#   LICENSE.TXT / THIRDPTY.TXT / README.TXT (README carries every md5)
#
# There is deliberately NO ROOTS.PEM: the tailscaled daemon uses the compiled-in
# root store; ROOTS.PEM was a tsnet-client artefact.
#
# The EXEs are NOT built here — they are produced by the container cross-build
# (see rules.md §9) and collected into one directory, by default ../tray. This
# script assembles, manifests, and (with GATE=1) re-runs the 98 gate over every
# EXE before shipping it.
#
# USAGE
#   scripts/make-media98.sh                        # from ../tray, default driver
#   DRIVER_SYS=/path/to/TS98MIN.SYS EXE_DIR=/path scripts/make-media98.sh
#
# It never touches a VM and never mounts anything.

set -u

REPO="$(cd "$(dirname "$0")/.." && pwd)"
MEDIA="${MEDIA:-$REPO/../deploy98}"
DRIVER="${DRIVER:-$REPO/../ts98-driver}"
EXE_DIR="${EXE_DIR:-$REPO/../tray}"
DRIVER_SYS="${DRIVER_SYS:-$EXE_DIR/../ts98min-tsh7-mtu1400.sys}"

say() { printf '%s\n' "$*"; }
die() { printf 'make-media98: %s\n' "$*" >&2; exit 1; }

[ -d "$MEDIA" ] || mkdir -p "$MEDIA"

# ---- collect -----------------------------------------------------------------

for f in TS98.EXE TS98WIN.EXE T98CLI.EXE T98SETUP.EXE; do
  [ -f "$EXE_DIR/$f" ] || die "missing $EXE_DIR/$f (build it in the container first)"
  cp "$EXE_DIR/$f" "$MEDIA/$f"
done
[ -f "$DRIVER/ts98min.inf" ] || die "missing $DRIVER/ts98min.inf"
cp "$DRIVER/ts98min.inf" "$MEDIA/TS98MIN.INF"
[ -f "$DRIVER_SYS" ] || die "missing driver binary; set DRIVER_SYS=/path/to/TS98MIN.SYS"
cp "$DRIVER_SYS" "$MEDIA/TS98MIN.SYS"

# The client and the driver are one artefact from TSH6 on (build tag + GET_MAC):
# refuse to ship a pair whose tags disagree is a guest-side check, but the
# manifest at least pins both md5s next to each other.

# ---- notices -----------------------------------------------------------------

[ -f "$REPO/LICENSE" ] && cp "$REPO/LICENSE" "$MEDIA/LICENSE.TXT"
if [ -f "$REPO/THIRD-PARTY.md" ]; then
  python3 "$REPO/scripts/media-text.py" "$REPO/THIRD-PARTY.md" > "$MEDIA/THIRDPTY.TXT" \
    || die "media-text.py failed on THIRD-PARTY.md"
fi

# INSTALL.BAT is the daemon-mode installer, renamed for the media.
sed 's/\r$//' "$REPO/scripts/guest/INSTALLD.BAT" | sed 's/$/\r/' > "$MEDIA/INSTALL.BAT"

# ---- README with the md5 manifest ---------------------------------------------

{
  echo "ts98 install media"
  echo "=================="
  echo
  echo "ORDER OF OPERATIONS:"
  echo "  1. Install the network driver BY HAND: Add New Hardware /"
  echo "     Have Disk from this media (TS98MIN.INF). Reboot."
  echo "  2. Run:  D:\\INSTALL"
  echo "     It stages the app and starts setup. A boxed auth URL appears:"
  echo "     open it on ANOTHER device (this machine's browser cannot load"
  echo "     the site), authenticate, and come back. Setup configures the"
  echo "     adapter and says whether a reboot is needed."
  echo "     The node takes this machine's computer name by default."
  echo "     To pick a name:  D:\INSTALL ts98-2"
  echo "  3. Reboot when told to. After that the tray icon appears by"
  echo "     itself at logon and starts the node hidden — no windows."
  echo
  echo "Contents (md5):"
  for f in "$MEDIA"/*; do
    b="$(basename "$f")"
    printf '  %s  %s  %s\n' "$(md5 -q "$f" 2>/dev/null || md5sum "$f" | cut -d' ' -f1)" \
      "$(stat -f%z "$f" 2>/dev/null || stat -c%s "$f")" "$b"
  done
  echo
  echo "Built $(date -u '+%Y-%m-%d %H:%M UTC') from:"
  for r in ts98 ts98-driver tailscale-98; do
    d="$REPO/../$r"
    [ -d "$d/.git" ] && printf '  %s %s\n' "$r" "$(git -C "$d" rev-parse --short HEAD 2>/dev/null)"
  done
} > "$MEDIA/README.TXT"

say "media written to $MEDIA:"
ls -la "$MEDIA" | tail -n +2

# ---- optional gate --------------------------------------------------------------

if [ "${GATE:-0}" = "1" ]; then
  command -v python3 >/dev/null || die "GATE=1 but no python3"
  GATE_DIR="${GATE_DIR:?GATE=1 needs GATE_DIR=/path/to/vmprobes_scripts (python on PATH needs pefile)}"
  for f in TS98.EXE TS98WIN.EXE T98CLI.EXE T98SETUP.EXE; do
    python3 "$GATE_DIR/w98gate.py" "$MEDIA/$f" >/dev/null
    rc=$?
    # gate contract: 0 pass, 1 fail, 2 pass-with-warnings (e.g. static CRT)
    [ "$rc" -eq 1 ] && die "gate FAILED on $f"
    say "gate ok: $f (exit $rc)"
  done
fi