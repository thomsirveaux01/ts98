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
#
# Exit 0 = node online. Exit 1 = offline or not listed. Exit 2 = cannot tell
# (no tailscale CLI) — deliberately NOT reported as a pass.
set -uo pipefail

NODE="${TS98_NODE:-ts98-1-1}"
TS="/Applications/Tailscale.app/Contents/MacOS/Tailscale"
[ -x "$TS" ] || TS="$(command -v tailscale || true)"
HIST="${TS98_HIST:-$HOME/.lmstudio/scratchpads/g2/tailnet-history.log}"

check_once() {
  if [ -z "$TS" ]; then echo "NO-TAILSCALE-CLI"; return 2; fi
  local line
  line="$("$TS" status 2>/dev/null | grep -i -- "$NODE" | head -1)"
  if [ -z "$line" ]; then echo "NOT-LISTED"; return 1; fi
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
exit $rc
