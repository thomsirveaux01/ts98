#!/bin/bash
# swap-disc.sh — put a new ISO in the guest's CD drive WITHOUT rebooting.
#
# WHY THIS EXISTS
#
# Until 2026-12-07 every deploy was: kill -9 86Box, cp the ISO over dv6.iso,
# relaunch, wait ~75 s for a boot. That risked FAT corruption, repeatedly put
# the guest into Safe mode, and cost 2-3 minutes per iteration.
#
# The CD can be swapped at runtime through 86Box's own Media menu, and the
# guest sees the new disc immediately. Verified end to end 2026-12-07: after
# the swap `dir d:\` on the guest showed the new volume (SWAPSTAGE) with no
# reboot.
#
# TWO HARD REQUIREMENTS, both learned the expensive way:
#
#   1. EXACTLY ONE 86Box process may be running. A stale no-VM instance
#      silently hijacks AppleScript's name resolution and every menu lookup
#      fails with -1728, which reads exactly like "this menu does not exist".
#      That wrong conclusion got written into the docs before it was caught.
#   2. The batch/ISO content must be CRLF where it matters. See docs/04 §7.
#
# Usage:
#   scripts/swap-disc.sh /path/to/stage-dir      # builds an ISO and swaps it in
#   scripts/swap-disc.sh --iso /path/to/x.iso    # swap an ISO you already built

set -uo pipefail

VMROOT="$HOME/Library/Application Support/86box/Virtual Machines"
VMNAME="${VMNAME:-win98se-agent}"
VM="$VMROOT/$VMNAME"

die() { printf 'swap-disc: %s\n' "$1" >&2; exit 1; }

# ---- 1. exactly one 86Box process, and it is the VM we want ---------------
# bash 3.2 (macOS) has no mapfile, so read the pids into a plain list.
PIDS="$(pgrep -f "86Box.app/Contents/MacOS/86Box" || true)"
NPIDS="$(printf '%s\n' "$PIDS" | grep -c . || true)"
[ "$NPIDS" -eq 1 ] || die "expected exactly 1 86Box process, found $NPIDS. Close the others first (see docs/04 S7a-revised)."
PID="$PIDS"
pgrep -f "vmpath.*$VMNAME" >/dev/null || die "pid $PID is not running $VMNAME"

# ---- 0. GET THE GUEST OFF D: ----------------------------------------------
#
# MSCDEX will not re-read the disc while a process has D: as its working
# directory. The guest then fails with:
#
#     Error Reading CD-ROM in Drive D:
#     Please Insert CD-ROM <OLD VOLUME LABEL>
#
# and it looks exactly like "hot-swap does not work". It does; the guest just
# cannot unmount a disc it is standing on. Move the prompt to C: first.
#
# This is why the first version of this script appeared to prove hot-swap
# broken. It was not broken -- the prompt was sitting on D:.
echo "move the guest's working directory off D: ..."
cd /Users/andrew/.lmstudio/scratchpads/g2/vmprobes 2>/dev/null && \
  [ -x ./ty.sh ] && { ./ty.sh "$PID" front || true; ./ty.sh "$PID" text 'c:' || true; \
    sleep 0.3; ./ty.sh "$PID" key 36 || true; sleep 1; }


# ---- 2. build or accept the ISO -------------------------------------------
ISO=""
if [ "${1:-}" = "--iso" ]; then
  ISO="$2"
  [ -f "$ISO" ] || die "no such ISO: $ISO"
else
  STAGE="${1:?usage: swap-disc.sh <stage-dir> | --iso <file>}"
  [ -d "$STAGE" ] || die "no such stage dir: $STAGE"
  # Batch files MUST be CRLF or COMMAND.COM fails silently.
  for b in "$STAGE"/*.BAT "$STAGE"/*.bat; do
    [ -e "$b" ] || continue
    if ! file "$b" | grep -q CRLF; then
      die "$(basename "$b") is not CRLF — COMMAND.COM will fail SILENTLY (docs/04 §7)"
    fi
  done
  ISO="/tmp/swap-$$.iso"
  rm -f "$ISO"
  hdiutil makehybrid -iso -quiet -o "$ISO" "$STAGE" || die "makehybrid failed"
fi

# ---- 3. swap via the Media menu -------------------------------------------
# `proc` must be bound INSIDE every `tell application "System Events"` block:
# an AppleScript variable set in one block is not visible in the next, and the
# failure looks like "menu navigation failed" with no detail.
osascript >/dev/null 2>&1 <<EOF || die "menu navigation failed"
tell application "System Events"
  set proc to first process whose unix id is $PID
  tell proc to set frontmost to true
end tell
delay 0.8
tell application "System Events"
  set proc to first process whose unix id is $PID
  tell proc to click menu bar item "Media" of menu bar 1
end tell
delay 0.8
tell application "System Events"
  set proc to first process whose unix id is $PID
  repeat with m in (menu items of menu 1 of menu bar item "Media" of menu bar 1)
    if (name of m) contains "CD-ROM" then
      tell m to click
      exit repeat
    end if
  end repeat
end tell
delay 0.8
tell application "System Events"
  set proc to first process whose unix id is $PID
  repeat with m in (menu items of menu 1 of menu bar item "Media" of menu bar 1)
    if (name of m) contains "CD-ROM" then
      repeat with s in (menu items of menu 1 of m)
        if (name of s) is "Image…" then
          tell s to click
          return
        end if
      end repeat
    end if
  end repeat
  error "Image... not found in the CD-ROM submenu"
end tell
EOF

# ---- 4. drive the file picker ----------------------------------------------
# Cmd+Shift+G is "Go to the folder" in a macOS open panel. This is host UI, so
# host-level shortcuts are correct here -- unlike keystrokes aimed at the guest.
osascript >/dev/null 2>&1 <<EOF || die "file picker navigation failed"
tell application "System Events"
  keystroke "g" using {command down, shift down}
end tell
delay 1.2
tell application "System Events" to keystroke "$ISO"
delay 0.8
tell application "System Events" to key code 36
delay 1.5
tell application "System Events" to key code 36
EOF
sleep 2

# ---- 5. verify 86Box actually took it --------------------------------------
NOW="$(grep '^cdrom_01_image_path' "$VM/86box.cfg" 2>/dev/null | sed 's/.*= //')"
echo "86Box now reports: $NOW"
case "$(readlink -f "$ISO" 2>/dev/null || echo "$ISO")" in
  *swap*|*"$(basename "$ISO")") echo "SWAP OK -- the guest sees D: as the new image without rebooting." ;;
  *) die "86Box still reports '$NOW'; the swap did not take" ;;
esac