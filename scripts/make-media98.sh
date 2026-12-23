#!/bin/bash
# make-media98.sh -- assemble the canonical ts98 install media.
#
# Rewritten 2026-12-22 (g98#128) to match the flow the deploys actually
# use since build 16: app first, driver second, auth in the app's wizard.
# The previous version still required T98SETUP.EXE, which no longer exists.
#
# WHAT SHIPS. One driver pair in a DRIVER\ subfolder plus four EXEs and
# two notices:
#
#   INSTALL.BAT    stages everything to C:\Program Files\TS98 (from
#                  scripts/guest/INSTALLD.BAT); no interactive setup runs
#   TS98.EXE       the node: tailscale-98 fork cmd/tailscaled, --tun=ts98
#   TS98WIN.EXE    the app: tray + main window + first-run wizard
#   T98CLI.EXE     tailscale CLI for the daemon
#   T98REPAIR.EXE  adapter-address repair (g98#123 rename of T98SETUP)
#   DRIVER\TS98MIN.INF   9x INF (SoftEther-derived; stays in ts98-driver)
#   DRIVER\TS98MIN.SYS   prebuilt on the Win2K/VC6 box -- this script
#                        CANNOT build it, so it requires DRIVER_SYS=
#   DRIVER\ts98min-w2k.inf  shipped when present (W2K guests)
#   LICENSE.TXT / THIRDPTY.TXT (README.TXT carries the md5 manifest)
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

for f in TS98.EXE TS98WIN.EXE T98CLI.EXE T98REPAIR.EXE; do
  [ -f "$EXE_DIR/$f" ] || die "missing $EXE_DIR/$f (build it in the container first)"
  cp "$EXE_DIR/$f" "$MEDIA/$f"
done
[ -f "$DRIVER/ts98min.inf" ] || die "missing $DRIVER/ts98min.inf"
cp "$DRIVER/ts98min.inf" "$MEDIA/DRIVER/TS98MIN.INF"
[ -f "$DRIVER_SYS" ] || die "missing driver binary; set DRIVER_SYS=/path/to/TS98MIN.SYS"
cp "$DRIVER_SYS" "$MEDIA/DRIVER/TS98MIN.SYS"
[ -f "$DRIVER/ts98min-w2k.inf" ] && cp "$DRIVER/ts98min-w2k.inf" "$MEDIA/DRIVER/ts98min-w2k.inf"
# test-harness convenience: copied only when the staging dir carries one
[ -f "$EXE_DIR/tightvnc-1.3.10-setup.exe" ] && \
  cp "$EXE_DIR/tightvnc-1.3.10-setup.exe" "$MEDIA/"

# ---- notices -----------------------------------------------------------------

[ -f "$REPO/LICENSE" ] && cp "$REPO/LICENSE" "$MEDIA/LICENSE.TXT"
if [ -f "$REPO/THIRD-PARTY.md" ]; then
  python3 "$REPO/scripts/media-text.py" "$REPO/THIRD-PARTY.md" > "$MEDIA/THIRDPTY.TXT" \
    || die "media-text.py failed on THIRD-PARTY.md"
fi

# INSTALL.BAT is the media installer, renamed for the media.
sed 's/\r$//' "$REPO/scripts/guest/INSTALLD.BAT" | sed 's/$/\r/' > "$MEDIA/INSTALL.BAT"

# ---- README with the md5 manifest ---------------------------------------------

{
  echo "ts98 install media"
  echo "=================="
  echo
  echo "ORDER OF OPERATIONS (app first, driver second; auth is in the app):"
  echo "  1. Run:  D:\\INSTALL"
  echo "     It stages the app to C:\\Program Files\\TS98, including the"
  echo "     DRIVER folder the next step reads from."
  echo "  2. Install the network driver: Add New Hardware (or Device"
  echo "     Manager) -> Have Disk -> C:\\Program Files\\TS98\\DRIVER"
  echo "     (TS98MIN.INF). Reboot."
  echo "  3. Start TS98WIN. The wizard shows the auth URL (open it on"
  echo "     ANOTHER device - this machine's browser cannot load the site)"
  echo "     or takes an auth key, and lets you set the node name"
  echo "     (default: this computer's name). After auth, only the tray"
  echo "     icon remains."
  echo
  echo "Contents (md5 refreshes at each deploy):"
  for f in "$MEDIA"/*; do
    b="$(basename "$f")"
    [ -d "$f" ] && continue
    [ "$b" = "README.TXT" ] && continue
    printf '  %s  %s  %s\n' "$(md5 -q "$f" 2>/dev/null || md5sum "$f" | cut -d' ' -f1)" \
      "$(stat -f%z "$f" 2>/dev/null || stat -c%s "$f")" "$b"
  done
  for f in "$MEDIA/DRIVER"/*; do
    printf '  %s  %s  DRIVER\\%s\n' "$(md5 -q "$f" 2>/dev/null || md5sum "$f" | cut -d' ' -f1)" \
      "$(stat -f%z "$f" 2>/dev/null || stat -c%s "$f")" "$(basename "$f")"
  done
  echo
  echo "Built $(date -u '+%Y-%m-%d %H:%M UTC') from:"
  for r in ts98 ts98-driver tailscale-98; do
    d="$REPO/../$r"
    [ -d "$d/.git" ] && printf '  %s %s\n' "$r" "$(git -C "$d" rev-parse --short HEAD 2>/dev/null)"
  done
} > "$MEDIA/README.TXT"

say "media written to $MEDIA:"
ls -laR "$MEDIA" | sed -n '1,40p'

# ---- optional gate --------------------------------------------------------------

if [ "${GATE:-0}" = "1" ]; then
  command -v python3 >/dev/null || die "GATE=1 but no python3"
  GATE_DIR="${GATE_DIR:?GATE=1 needs GATE_DIR=/path/to/vmprobes_scripts (python on PATH needs pefile)}"
  for f in TS98.EXE TS98WIN.EXE T98CLI.EXE T98REPAIR.EXE; do
    python3 "$GATE_DIR/w98gate.py" "$MEDIA/$f" >/dev/null
    rc=$?
    # gate contract: 0 pass, 1 fail, 2 pass-with-warnings (e.g. static CRT)
    [ "$rc" -eq 1 ] && die "gate FAILED on $f"
    say "gate ok: $f (exit $rc)"
  done
fi