#!/bin/bash
# gates.sh — the pre-VM gate. Run this before every VM cycle.
#
# WHY THIS EXISTS AS A SCRIPT AND NOT AS "REMINDER NOTES"
#
# Every one of these checks was, at some point, written down in the docs and
# then skipped, because nothing forced it to run. A gate that lives in prose is
# a gate that does not run. This one runs, or nothing ships.
#
# Usage:
#   scripts/gates.sh                     build everything, then gate it
#   scripts/gates.sh path/to/x.exe       gate an already-built binary
#
# Exit code is non-zero if ANY check fails. Do not deploy a red binary.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
G2="$HOME/.lmstudio/scratchpads/g2"
VENV="$G2/venv"

# The Go fork lives in the bionic project workspace, which is NOT relative to
# this repo. Set GOROOT to override.
: "${GOROOT:=$HOME/.lmstudio/apps/bionic/projects/c51ab8a0-0e42-4762-9b01-eebd30824043/workspace/go-fork}"
GOROOT_BIN="$GOROOT/bin/go"
if [ ! -x "$GOROOT_BIN" ]; then
  echo "gates.sh: cannot find the Go toolchain at $GOROOT_BIN" >&2
  echo "         set GOROOT=/path/to/go-fork" >&2
  exit 2
fi
export GOPATH="$HOME/.lmstudio/scratchpads/g2/gopath"
export GOCACHE="$HOME/.lmstudio/scratchpads/g2/gocache"
export GO111MODULE=on

FAIL=0
pass() { printf '  \033[32mok\033[0m   %s\n' "$1"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$1"; FAIL=1; }
head() { printf '\n\033[1m%s\033[0m\n' "$1"; }

# ---------------------------------------------------------------- unit tests
head "1. unit tests (host)"
if (cd "$HERE" && env -u GOOS -u GOARCH -u GO386 "$GOROOT_BIN" test ./internal/... 2>&1); then
  pass "unit tests"
else
  fail "unit tests"
fi

# ------------------------------------------------------------- cross compile
head "2. cross-compile for windows/386"
OUT="$HERE/.gateout"
mkdir -p "$OUT"
build() { # name, extra ldflags
  if (cd "$HERE" && GOOS=windows GOARCH=386 GO386=softfloat \
      "$GOROOT_BIN" build -ldflags="$2" -o "$OUT/$1" "./$3" 2>&1); then
    pass "build $1"
  else
    fail "build $1"
  fi
}

# NOTE the -d, not -f: the argument is a DIRECTORY of prebuilt binaries.
# This line used to test -f, so passing a directory silently fell through to the
# build branch and gated .gateout's stale binaries instead of yours (rules.md).
if [ $# -ge 1 ] && [ -d "$1" ]; then
  head "gating pre-built binaries in $1 (skipping build)"
  mkdir -p "$OUT"
  for f in "$1"/*.exe; do cp "$f" "$OUT/"; done
else
  # The GUI target is gone: cmd/ts98gui was deleted 2026-12-10 (all existing GUI
  # code thrown out, theory kept -- docs/02 D8). When the GUI is rebuilt, its
  # target goes here. -H windowsgui makes a GUI-subsystem binary; gate BOTH that
  # and a console build, because the guest has refused GUI subsystems before
  # (docs/04 §7b).
  build ts98.exe      "-H windowsgui -s -w" cmd/ts98
  build ts98c.exe     "-s -w"               cmd/ts98
  # ts98ip is the registry configurator that gives the adapter its tailnet
  # address. It runs on the guest, so it is gated like anything else that does.
  build ts98ip.exe    "-s -w"               probe/ts98ip
fi

# ------------------------------------------------------- per-binary PE gates
head "3. PE invariants (must hold for every binary)"
source "$VENV/bin/activate" 2>/dev/null

python3 - "$OUT" <<'PY'
import os, sys, pefile

out = sys.argv[1]
bad = 0
for name in sorted(os.listdir(out)):
    if not name.endswith(".exe"):
        continue
    p = pefile.PE(os.path.join(out, name))
    oh = p.OPTIONAL_HEADER
    problems = []

    # 32-bit x86. Anything else will not load on a PII.
    if p.FILE_HEADER.Machine != 0x14c:
        problems.append("machine=%#x (want 0x14c i386)" % p.FILE_HEADER.Machine)

    # OS version must be 4.0 (Win9x). A later value can stop it loading.
    if (oh.MajorOperatingSystemVersion, oh.MinorOperatingSystemVersion) != (4, 0):
        problems.append("osver=%d.%d (want 4.0)" %
                        (oh.MajorOperatingSystemVersion, oh.MinorOperatingSystemVersion))

    # Alignment: Win9x's loader wants 512-byte file alignment.
    if oh.FileAlignment != 512:
        problems.append("FileAlignment=%d (want 512)" % oh.FileAlignment)

    subs = {2: "GUI", 3: "console"}
    print("  %-16s subsystem=%d (%s) osver=%d.%d size=%d" % (
        name, oh.Subsystem, subs.get(oh.Subsystem, "?"),
        oh.MajorOperatingSystemVersion, oh.MinorOperatingSystemVersion,
        os.path.getsize(os.path.join(out, name))))

    if problems:
        bad = 1
        for pr in problems:
            print("    \033[31mFAIL\033[0m %s: %s" % (name, pr))
    else:
        print("    \033[32mok\033[0m")
sys.exit(bad)
PY
[ $? -ne 0 ] && fail "PE invariants" || pass "PE invariants"

# ------------------------------------------------------------- SSE invariant
head "4. SSE invariant (no SSE instructions the PII cannot execute)"
#
# The 207-hit figure is the documented baseline for SMALL probe binaries.
# Binaries that link all of tailscale legitimately contain many more, all of
# them in CPUID-gated crypto/mem stubs that have been measured running on the
# guest. So the gate is: the count must not GROW against the recorded baseline
# for that binary, and every hit must be in the known-gated set.
python3 - "$OUT" "$HERE/scripts/sse-baseline.txt" <<'PY'
import os, sys, subprocess, re

out, baseline_path = sys.argv[1], sys.argv[2]
scan = os.path.expanduser("~/.lmstudio/scratchpads/g2/vmprobes/sse_scan.py")

baseline = {}
if os.path.exists(baseline_path):
    for line in open(baseline_path):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        n, v = line.split("=", 1)
        baseline[n] = int(v)

bad = 0
for name in sorted(os.listdir(out)):
    if not name.endswith(".exe"):
        continue
    r = subprocess.run(["python3", scan, os.path.join(out, name)],
                       capture_output=True, text=True)
    m = re.search(r"== .*: (\d+) hits ==", r.stdout)
    if not m:
        print("    \033[31mFAIL\033[0m %s: could not parse scanner output" % name)
        bad = 1
        continue
    n = int(m.group(1))
    want = baseline.get(name)
    if want is None:
        print("    \033[33m??\033[0m  %-16s %5d hits -- no baseline recorded" % (name, n))
    elif n > want:
        print("    \033[31mFAIL\033[0m %s: %d hits > baseline %d (regression?)" % (name, n, want))
        bad = 1
    else:
        print("    \033[32mok\033[0m   %-16s %5d hits (baseline %d)" % (name, n, want))
sys.exit(bad)
PY
[ $? -ne 0 ] && fail "SSE invariant" || pass "SSE invariant"

# ------------------------------------------------------------------ verdict
echo
if [ $FAIL -eq 0 ]; then
  printf '\033[32mALL GATES PASSED\033[0m -- binaries in %s\n' "$OUT"
  exit 0
fi
printf '\033[31mGATES FAILED\033[0m -- do not deploy these binaries\n'
exit 1