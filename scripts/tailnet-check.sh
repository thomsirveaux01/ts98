#!/bin/bash
# tailnet-check.sh — the liveness gate that did not exist.
#
# WHY THIS EXISTS
#
# scripts/gates.sh proves a binary is well-formed: i386, PE osver 4.0,
# FileAlignment 512, no ungated SSE, unit tests pass. NONE of that says the
# node actually joins and STAYS on the tailnet. On 2026-12-08 the node had been
# offline for four hours and nothing noticed, because the one thing the project
# exists to do was unmeasured. A gate that lives in prose is a gate that does
# not run; this one runs.
#
# Usage:
#   scripts/tailnet-check.sh            check once
#   scripts/tailnet-check.sh --watch N  check every N seconds, log transitions
#   scripts/tailnet-check.sh --ping     also ping the node's tailnet IP
#
# Exit 0 = node online. Exit 1 = offline or not listed. Exit 2 = cannot tell
# (no tailscale CLI) — deliberately NOT reported as a pass.
set -uo pipefail

# The CURRENT node is `ts98-1` (registered from the pristine VM, 2026-12-10,
# tailnet IPv4 100.97.57.59). `ts98-1-1` is the OLD pre-pristine node: still
# listed, permanently offline. That stale name was the default here until
# 2026-12-10, so this gate was reporting the liveness of a machine that no
# longer exists — a light wired to the wrong device. Override with TS98_NODE.
NODE="${TS98_NODE:-ts98-1}"
TS="/Applications/Tailscale.app/Contents/MacOS/Tailscale"
[ -x "$TS" ] || TS="$(command -v tailscale || true)"
HIST="${TS98_HIST:-$HOME/.lmstudio/scratchpads/g2/tailnet-history.log}"

check_once() {
  if [ -z "$TS" ]; then echo "NO-TAILSCALE-CLI"; return 2; fi
  local line
  # Match the HOSTNAME COLUMN exactly, case-insensitively. A substring grep for
  # "ts98-1" also matches "ts98-1-1", and `head -1` then returns whichever sorts
  # first in `status` output — so the gate could report the OLD offline node
  # while the live one was up, or the reverse. Column 2 of `tailscale status` is
  # the machine name. tolower() on both sides, not IGNORECASE: IGNORECASE is a
  # GNU awk extension and macOS ships one-true-awk.
  line="$("$TS" status 2>/dev/null | awk -v n="$NODE" 'tolower($2)==tolower(n) {print; exit}')"
  if [ -z "$line" ]; then echo "NOT-LISTED  $NODE"; return 1; fi
  if printf '%s' "$line" | grep -qi "offline"; then
    echo "OFFLINE  $line"; return 1
  fi
  echo "ONLINE   $line"; return 0
}

record() {
  local state="$1"
  mkdir -p "$(dirname "$HIST")" 2>/dev/null
  printf '%s\t%s\t%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$state" "$NODE" >> "$HIST"
}

if [ "${1:-}" = "--watch" ]; then
  N="${2:-60}"
  prev=""
  echo "watching $NODE every ${N}s; transitions appended to $HIST"
  while :; do
    out="$(check_once)"; rc=$?
    case $rc in 0) s=ONLINE;; 1) s=OFFLINE;; *) s=UNKNOWN;; esac
    if [ "$s" != "$prev" ]; then
      printf '%s  %s\n' "$(date +%H:%M:%S)" "$s"
      record "$s"
      prev="$s"
    fi
    sleep "$N"
  done
fi

out="$(check_once)"; rc=$?
printf '%s\n' "$out"
if [ $rc -eq 0 ]; then st=ONLINE; elif [ $rc -eq 1 ]; then st=OFFLINE; else st=UNKNOWN; fi
record "$st"

# --ping: the stronger gate. `status` ONLINE only means the CONTROL PLANE sees
# the node; it says nothing about whether IP traffic round-trips, which is the
# thing the project exists to do. Opt-in rather than default because data-plane
# reachability still depends on adapter addressing/routing being programmed — so
# a ping failure today is expected, not a regression. Once addressing lands this
# is the gate that actually matters.
if [ "${1:-}" = "--ping" ] && [ $rc -eq 0 ]; then
  # $out is "ONLINE   <ip> <name> ..." — the state word is field 1, the IP is
  # field 2. Taking field 1 pinged the literal string "ONLINE".
  nip="$(printf '%s' "$out" | awk '{print $2}')"
  if ping -c 3 -t 6 "$nip" >/dev/null 2>&1; then
    echo "PING OK    $nip"; record "PING-OK"
  else
    echo "PING FAIL  $nip (control plane up, data plane not answering)"
    record "PING-FAIL"
  fi
fi

exit $rc
