#!/bin/bash
# xfer-loopback.sh — prove probe/ts98xf's protocol works BEFORE spending a guest
# cycle on it, and prove it can FAIL before trusting that it passed.
#
# WHY A LOOPBACK TEST IS WORTH A FILE
#
# A guest cycle on 86Box costs minutes plus a reboot, and the harness drops
# characters while you type. Running a half-tested tool there means the failure
# you get back is ambiguous between "Win98 TCP is broken" and "you mistyped a
# flag" — and this project has chased the second for hours while believing it
# found the first. So the protocol gets exercised on localhost first, where it
# costs a second.
#
# WHY THE NEGATIVE CASES ARE THE POINT
#
# A check that cannot fail is not a check. Cases 5-8 poison the expectation
# (wrong CRC, missing file, hostile path, oversized file) and require a nonzero
# exit. If a poisoned run ever PASSES, the test is broken and says so out loud.
# The project's own rules.md calls this out: "Differential-test before believing
# a pass: if a measured value equals a fallback constant, poison the constant and
# re-run."
#
# Usage: scripts/xfer-loopback.sh [path-to-mac-binary]
set -uo pipefail

BIN="${1:-/tmp/ts98xf-mac}"
PORT="${PORT:-18481}"
W="$(mktemp -d /tmp/xferlb.XXXXXX)"
SRV="http://127.0.0.1:$PORT"
pass=0; fail=0

say()  { printf '%s\n' "$*"; }
ok()   { printf 'PASS  %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf 'FAIL  %s\n' "$*"; fail=$((fail+1)); }

[ -x "$BIN" ] || { say "no binary at $BIN — build it:"; say "  GOOS=darwin \$GOROOT/bin/go build -o /tmp/ts98xf-mac ./probe/ts98xf"; exit 2; }

# ---- fixtures ---------------------------------------------------------------
mkdir -p "$W/srv" "$W/dl"
head -c 3000000 /dev/urandom > "$W/srv/RAND3M.BIN"
printf 'hello ts98\n' > "$W/srv/SMALL.TXT"
head -c 200000 /dev/urandom > "$W/UPLOAD.BIN"
LOG="$W/xf.log"

# ---- server up --------------------------------------------------------------
"$BIN" SERVE -dir "$W/srv" -port "$PORT" -seconds 120 -put -log "$W/serve.log" &
SRVPID=$!
up=""
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if curl -s -o /dev/null "$SRV/" 2>/dev/null; then up=1; break; fi
  sleep 0.3
done
if [ -z "$up" ]; then say "server never came up on $PORT"; kill $SRVPID 2>/dev/null; exit 2; fi
say "server up on $PORT (pid $SRVPID), dir $W/srv"

# 1. GET a 3 MB file, expect VERDICT PASS
out="$("$BIN" GET -url "$SRV/RAND3M.BIN" -out "$W/dl/RAND3M.BIN" -log "$LOG" 2>&1)"
if grep -q "VERDICT PASS" <<<"$out" && cmp -s "$W/srv/RAND3M.BIN" "$W/dl/RAND3M.BIN"; then
  ok "1 GET 3MB: VERDICT PASS and byte-identical to source"
else
  bad "1 GET 3MB: $(grep -E 'VERDICT|VERIFY|FATAL' <<<"$out" | tr '\n' ' ')"
fi

# 2. the reported CRC must equal what python computes independently
want="$(python3 -c 'import zlib,sys;print("%08x"%zlib.crc32(open(sys.argv[1],"rb").read()))' "$W/dl/RAND3M.BIN")"
got="$(grep -o 'crc-disk=[0-9a-f]*' <<<"$out" | head -1 | cut -d= -f2)"
if [ -n "$want" ] && [ "$want" = "$got" ]; then
  ok "2 CRC agrees with an independent implementation: $want"
else
  bad "2 CRC mismatch: tool=$got python=$want"
fi

# 3. the THROUGHPUT line must exist and be sane. "Sane" here means: a number at
# least 1 kB/s, or the tool's own explicit refusal to time something that finished
# inside the clock resolution (which is what loopback does). What it must never be
# is 0, negative, or a ten-digit artifact of dividing by a clamped 1 ms — the kind
# of number that reads as a result. On the guest this case is the real one.
rate="$(grep -o 'kbyte-s=[^ ]*' <<<"$out" | head -1 | cut -d= -f2)"
if grep -q THROUGHPUT <<<"$out" && { [ "$rate" = "n/a(too-fast-to-time)" ] || { [[ "$rate" =~ ^[0-9]+$ ]] && [ "${rate:0:1}" != "0" ] && [ "${#rate}" -le 7 ]; }; }; then
  ok "3 THROUGHPUT sane on loopback: kbyte-s=$rate"
else
  bad "3 THROUGHPUT missing or absurd: kbyte-s='${rate:-none}' line=$(grep THROUGHPUT <<<"$out")"
fi

# 4. PUT a file, then compare on disk
out="$("$BIN" GET -url "$SRV/SMALL.TXT" -out "$W/dl/SMALL.TXT" -log "$LOG" 2>&1)"
[ -s "$W/dl/SMALL.TXT" ] && cmp -s "$W/srv/SMALL.TXT" "$W/dl/SMALL.TXT" \
  && ok "4 GET small text file identical" || bad "4 GET small: $(grep VERDICT <<<"$out")"

# 5. PUT round trip (server must store it, read it back, and match)
uplog="$W/serve2.log"
kill $SRVPID 2>/dev/null; sleep 0.4
"$BIN" SERVE -dir "$W/srv" -port "$PORT" -seconds 90 -put -log "$uplog" &
SRVPID=$!
sleep 0.8
curl -s -T "$W/UPLOAD.BIN" "$SRV/UPLOADED.BIN" >/dev/null
sleep 0.6
if [ -f "$W/srv/UPLOADED.BIN" ] && cmp -s "$W/UPLOAD.BIN" "$W/srv/UPLOADED.BIN" \
   && grep -q "MATCH stream-vs-disk=true" "$uplog"; then
  ok "5 PUT stored byte-identical and server read-back matched"
else
  bad "5 PUT: $(grep -E 'STORED|MATCH|WRITE-FAIL' "$uplog" | tail -2 | tr '\n' ' ')"
fi

# ---- negative controls: each MUST be refused --------------------------------
# 6. wrong expected CRC must FAIL the run, or the CRC check is decoration
out="$("$BIN" GET -url "$SRV/SMALL.TXT" -out "$W/dl/S2.TXT" -crc deadbeef -log "$LOG" 2>&1)"
rc=$?
if [ $rc -ne 0 ] && grep -q "VERDICT FAIL" <<<"$out"; then
  ok "6 poisoned -crc rejected (exit $rc)"
else
  bad "6 POISONED CRC PASSED — the integrity check is not real (exit $rc)"
fi

# 7. missing file -> 404, nonzero exit
out="$("$BIN" GET -url "$SRV/NO-SUCH-FILE.BIN" -out "$W/dl/NOPE.BIN" -log "$LOG" 2>&1)"
rc=$?
if [ $rc -ne 0 ] && grep -q "http-code=404" <<<"$out"; then
  ok "7 missing file refused with 404 (exit $rc)"
else
  bad "7 missing file not refused (exit $rc): $(tr '\n' ' ' <<<"$out")"
fi

# 8. path traversal must be refused, in both encodings, and must not read outside
out=$(curl -s -o /dev/null -w '%{http_code}' "$SRV/..%2f..%2fetc%2fpasswd")
# --path-as-is: without it curl resolves the dot-segments itself and the server
# never sees the attempt, which would make this case pass for the wrong reason.
out2=$(curl -s --path-as-is -o /dev/null -w '%{http_code}' "$SRV/../../../../../../etc/passwd")
out3=$(curl -s --path-as-is -o /dev/null -w '%{http_code}' -T "$W/UPLOAD.BIN" "$SRV/../ESCAPED.BIN")
if [ "$out" = "400" ] && [ "$out2" = "400" ] && [ "$out3" = "400" ] \
   && [ ! -f "$W/srv/passwd" ] && [ ! -f "$W/ESCAPED.BIN" ] && [ ! -f "$W/srv/ESCAPED.BIN" ]; then
  ok "8 traversal refused: get-encoded=$out get-literal=$out2 put-literal=$out3 (400 all, nothing escaped)"
else
  bad "8 TRAVERSAL NOT BLOCKED: get-encoded=$out get-literal=$out2 put-literal=$out3"
fi

# 9. oversized fetch must be refused before it fills the disk
out="$("$BIN" GET -url "$SRV/RAND3M.BIN" -out "$W/dl/BIG.BIN" -maxmb 1 -log "$LOG" 2>&1)"
rc=$?
if [ $rc -ne 0 ] && grep -q "too-big" <<<"$out"; then
  ok "9 -maxmb enforced (exit $rc)"
else
  bad "9 -maxmb not enforced (exit $rc)"
fi

# 10. curl, i.e. a third-party client, gets the same bytes and the CRC header
curl -s -D "$W/hdr.txt" -o "$W/dl/CURL.BIN" "$SRV/RAND3M.BIN"
hcrc="$(tr -d '\r' < "$W/hdr.txt" | awk -F': ' 'tolower($1)=="x-ts98-crc32"{print $2}')"
if cmp -s "$W/srv/RAND3M.BIN" "$W/dl/CURL.BIN" && [ "$hcrc" = "$want" ]; then
  ok "10 curl got identical bytes and a matching X-Ts98-Crc32 ($hcrc)"
else
  bad "10 curl: identical=$(cmp -s "$W/srv/RAND3M.BIN" "$W/dl/CURL.BIN" && echo yes || echo no) hdr-crc=${hcrc:-none} want=$want"
fi

kill $SRVPID 2>/dev/null; wait 2>/dev/null
say ""
say "xfer-loopback: PASS=$pass FAIL=$fail  (workdir $W)"
say "note: this proves the PROTOCOL and this tool. It says nothing about TCP"
say "through our NDIS miniport on Win98 — that is the thing still unmeasured."
[ "$fail" -eq 0 ]
