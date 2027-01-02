#!/bin/bash
# make-media98.sh -- assemble the canonical ts98 install media.
#
# Rewritten (g98#128) to match the flow the deploys actually
# use since build 16: app first, driver second, auth in the app's wizard.
# The previous version still required T98SETUP.EXE, which no longer exists.
#
# WHAT SHIPS. One driver pair in a DRIVER\ subfolder plus four EXEs and
# two notices:
#
#   TS98.EXE       the node: tailscale-98 fork cmd/tailscaled, --tun=ts98
#   TS98WIN.EXE    the app: tray + main window + first-run wizard
#   TS98CLI.EXE    tailscale CLI for the daemon
#   TS98FIX.EXE    adapter-address repair (g98#123 rename of T98SETUP)
#   DRIVER\TS98_9X.inf   9x INF (written from the 98 DDK sample format;
#                        source of truth stays in ts98-driver)
#   DRIVER\TS98MIN.SYS   prebuilt on the Win2K/VC6 box -- this script
#                        CANNOT build it, so it requires DRIVER_SYS=
#   DRIVER\Win2K\         the NT pair (TS98_NT.inf + the .sys), so a
#                        Win2K Have Disk never sees the 9x INF and vice
#                        versa
#   LICENSE.TXT / 3RDPARTY.TXT
#
# The EXEs are NOT built here -- they are produced by the container
# cross-build (rules.md section 9) and collected into one directory
# (EXE_DIR=). This script assembles, manifests, and (with GATE=1) re-runs
# the 98 gate over every EXE before shipping.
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
# The 9x .sys is a Win2K-box artifact; driverstage98 is where the last
# gated build lands (md5 logged in docs/20 when it was produced).
DRIVER_SYS="${DRIVER_SYS:-$REPO/../../driverstage98/TS98MIN.SYS}"

say() { printf '%s\n' "$*"; }
die() { echo "make-media98: $*" >&2; exit 1; }

mkdir -p "$MEDIA/DRIVER"

# ---- collect -----------------------------------------------------------------

for f in TS98.EXE TS98WIN.EXE TS98CLI.EXE TS98FIX.EXE TS98DRV.EXE; do
  [ -f "$EXE_DIR/$f" ] || die "missing $EXE_DIR/$f (build it in the container first; TS98DRV via build16.sh)"
  cp "$EXE_DIR/$f" "$MEDIA/$f"
done
# The NSIS installer is built FROM the assembled media (its File lines
# read this folder), so it is collected here only when it already exists:
#   makensis -DSRCDIR=$MEDIA ts98/installer/ts98setup.nsi
# (makensis writes OutFile next to the .nsi; move it into $MEDIA).
[ -f "$MEDIA/setup.exe" ] && say "note  setup.exe present in media (built separately)"
# Platform-separated driver layout. 9x points Have Disk at DRIVER\ and sees only TS98_9X.inf; NT
# points at DRIVER\Win2K and sees only TS98_NT.inf. Each folder carries
# the .sys its INF copies.
[ -f "$DRIVER/TS98_9X.inf" ] || die "missing $DRIVER/TS98_9X.inf"
cp "$DRIVER/TS98_9X.inf" "$MEDIA/DRIVER/TS98_9X.inf"
[ -f "$DRIVER_SYS" ] || die "missing driver binary; set DRIVER_SYS=/path/to/TS98MIN.SYS"
cp "$DRIVER_SYS" "$MEDIA/DRIVER/TS98MIN.SYS"
mkdir -p "$MEDIA/DRIVER/Win2K"
[ -f "$DRIVER/TS98_NT.inf" ] && {
  cp "$DRIVER/TS98_NT.inf" "$MEDIA/DRIVER/Win2K/TS98_NT.inf"
  cp "$DRIVER_SYS" "$MEDIA/DRIVER/Win2K/TS98MIN.SYS"
}
# No TightVNC on the media: it was our test-harness
# tool, not part of the product.

# ---- notices -----------------------------------------------------------------

[ -f "$REPO/LICENSE" ] && cp "$REPO/LICENSE" "$MEDIA/LICENSE.TXT"
[ -f "$REPO/scripts/notices-3rdparty.txt" ] \
  && cp "$REPO/scripts/notices-3rdparty.txt" "$MEDIA/3RDPARTY.TXT" \
  || die "missing scripts/notices-3rdparty.txt"

# No INSTALL.BAT and no README on the media: setup.exe is the install
# path (human 2026-12-28); the manual-staging script and the build-history
# README both belonged nowhere.

# ---- update package ---------------------------------------------------------

# The in-app updater consumes exactly this pair: a zip of the files it may
# replace (the fixed list in cmd/ts98upd) and a SHA-256 manifest. Both are
# GitHub release assets; driver-carrying releases omit them on purpose, which
# is how installed clients get steered to setup.exe instead.
VER="$(sed -n 's/^#define TS98_VERSION "\(.*\)"$/\1/p' "$REPO/gui/version.h")"
[ -n "$VER" ] || die "could not read TS98_VERSION from gui/version.h"
UFILES=""
for f in TS98.EXE TS98WIN.EXE TS98CLI.EXE TS98FIX.EXE 3RDPARTY.TXT LICENSE.TXT; do
  [ -f "$MEDIA/$f" ] && UFILES="$UFILES $f"
done
UPD="$MEDIA/ts98-update-$VER.zip"
rm -f "$UPD" "$MEDIA/SHA256SUMS.txt"
( cd "$MEDIA" && zip -q -j -X "$UPD" $UFILES ) || die "zip failed"
( cd "$MEDIA" && shasum -a 256 "ts98-update-$VER.zip" ) > "$MEDIA/SHA256SUMS.txt"
# The in-app updater verifies setup.exe the same way before handing off to
# it, so the manifest must carry its line whenever the installer is present.
[ -f "$MEDIA/setup.exe" ] &&
  ( cd "$MEDIA" && shasum -a 256 setup.exe ) >> "$MEDIA/SHA256SUMS.txt"
say "update package: $(basename "$UPD") + SHA256SUMS.txt"

say "media written to $MEDIA:"
ls -laR "$MEDIA" | sed -n '1,40p'

# ---- optional gate --------------------------------------------------------------

if [ "${GATE:-0}" = "1" ]; then
  command -v python3 >/dev/null || die "GATE=1 but no python3"
  GATE_DIR="${GATE_DIR:?GATE=1 needs GATE_DIR=/path/to/vmprobes_scripts (python on PATH needs pefile)}"
  for f in TS98.EXE TS98WIN.EXE TS98CLI.EXE TS98FIX.EXE; do
    python3 "$GATE_DIR/w98gate.py" "$MEDIA/$f" >/dev/null
    rc=$?
    # gate contract: 0 pass, 1 fail, 2 pass-with-warnings (e.g. static CRT)
    [ "$rc" -eq 1 ] && die "gate FAILED on $f"
    say "gate ok: $f (exit $rc)"
  done
fi