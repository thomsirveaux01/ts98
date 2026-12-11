#!/usr/bin/env python3
"""udppeer-mac.py — the Mac half of the ts98 UDP size sweep.

The guest half is ts98/probe/ts98udp (TS98UDP.EXE). It sweeps UDP payload sizes
across the MTU boundary, and this is the peer it talks to: it binds the port the
guest sends TO, receives the guest's sweep, and sends the same sweep back.

WHY THE SIZE LIST AND COUNT MUST MATCH THE GUEST EXACTLY
    ts98udp keeps ONE per-size row and computes `lost = sent - recv`, where
    `sent` counts what the GUEST transmitted and `recv` counts what arrived from
    this peer. That is only a real loss figure because both sides send the same
    number of datagrams of each size, so "sent" doubles as "how many should come
    back". Send a different count or a different size list and the guest's table
    silently reports nonsense — a size you never sent shows lost=3, a size you
    sent twice as often shows a phantom gain. This script therefore takes the
    same --sizes and --count and refuses to invent its own defaults: they mirror
    the guest's defaults so the two stay in step by construction.

The datagram format is ts98udp's, byte for byte, because the receiver verifies
the payload and not just the length — a datagram that arrives with the wrong
tail counts as `bad`, not `received`, and that distinction is the point.
    [0:4] 'TS98'  [4:8] sequence, big-endian  [8:] b[i] = (i*7 + 3) & 0xFF

WHEN TO SEND
    The guest sends its sweep immediately at startup and then only listens, for
    --secs. So this script binds first, waits for the guest's first packet (that
    is the signal its send phase has begun and it is now in the listen window),
    waits a beat, and sends. If nothing arrives it sends anyway after --max-wait,
    so a guest that failed to start produces "0 received" rather than a hang.

Usage (peer = the guest's tailnet IP):
    python3 udppeer-mac.py --peer 100.97.57.59:45454 --listen 45455 \
        --sizes 64,1200,1350,1400 --count 3 --secs 150
"""
import argparse
import socket
import struct
import sys
import time

MAGIC = b"TS98"
HDR = 8


def build(size: int, seq: int) -> bytes:
    b = bytearray(size)
    b[0:4] = MAGIC
    b[4:8] = struct.pack(">I", seq & 0xFFFFFFFF)
    for i in range(HDR, size):
        b[i] = (i * 7 + 3) & 0xFF
    return bytes(b)


def check(b: bytes):
    """Returns (seq, ok, why). Mirrors ts98udp's check() exactly."""
    if len(b) < HDR:
        return 0, False, "shorter-than-header"
    if b[0:4] != MAGIC:
        return 0, False, "bad-magic"
    seq = struct.unpack(">I", b[4:8])[0]
    for i in range(HDR, len(b)):
        if b[i] != (i * 7 + 3) & 0xFF:
            return seq, False, "pattern-wrong-at-%d" % i
    return seq, True, ""


class Row:
    __slots__ = ("sent", "recv", "bad", "why", "seqs")

    def __init__(self):
        self.sent = self.recv = self.bad = 0
        self.why = ""
        self.seqs = []      # sequence numbers received, for gap reporting


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--peer", required=True, help="guest tailnet IP:port to send to")
    ap.add_argument("--listen", type=int, default=45455)
    # Mirrors ts98udp defaultSizes. Change one, change the other.
    ap.add_argument("--sizes", default="64,256,512,1024,1200,1350,1400,1472,1500,2000")
    ap.add_argument("--count", type=int, default=3)
    ap.add_argument("--gap", type=float, default=0.25, help="seconds between sends")
    ap.add_argument("--secs", type=int, default=150, help="total window")
    ap.add_argument("--max-wait", type=float, default=90.0,
                    help="send even if the guest never started, after this long")
    ap.add_argument("--start-delay", type=float, default=2.0,
                    help="pause after the guest's first packet, before sending")
    ap.add_argument("--out", default="/tmp/udppeer.txt")
    a = ap.parse_args()

    sizes = [int(s) for s in a.sizes.split(",") if s.strip()]
    out = open(a.out, "w", buffering=1)

    def log(msg):
        line = "%s %s" % (time.strftime("%H:%M:%S"), msg)
        print(line, flush=True)
        out.write(line + "\n")

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", a.listen))
    s.settimeout(2.0)
    log("BOUND 0.0.0.0:%d peer=%s sizes=%s count=%d secs=%d"
        % (a.listen, a.peer, sizes, a.count, a.secs))

    uni = {}
    other = {}
    start = time.time()
    first_from_peer = None
    sent_now = False
    # sendto() wants an address TUPLE, not the "host:port" string. Passing the
    # string raises ValueError, which is not an OSError, so it walked straight
    # past the per-send handler and killed the process mid-sweep. Caught by
    # loopback self-test, before any guest run.
    phost, pport = a.peer.rsplit(":", 1)
    dst = (phost, int(pport))

    def row(m, k):
        if k not in m:
            m[k] = Row()
        return m[k]

    def send_phase():
        seq = 1
        for sz in sizes:
            r = row(uni, sz)
            for _ in range(a.count):
                try:
                    s.sendto(build(sz, seq), dst)
                    r.sent += 1
                    seq += 1
                except OSError as e:
                    r.bad += 1
                    if not r.why:
                        r.why = "send:" + str(e)
                    log("SEND size=%d ERR %s" % (sz, e))
                time.sleep(a.gap)
        log("SENDPHASE done t+%03ds" % int(time.time() - start))

    while True:
        left = a.secs - (time.time() - start)
        if left <= 0:
            break
        # Trigger: the guest's own first datagram means its send phase ran and it
        # is now listening. Send shortly after, once.
        if not sent_now and first_from_peer is not None:
            if time.time() - first_from_peer >= a.start_delay:
                sent_now = True
                send_phase()
                continue
        if not sent_now and (time.time() - start) > a.max_wait:
            log("NOTE: nothing from the peer in %.0fs; sending anyway" % a.max_wait)
            sent_now = True
            send_phase()
            continue
        try:
            data, frm = s.recvfrom(65536)
        except socket.timeout:
            continue
        except OSError as e:
            log("RECV ERR %s" % e)
            continue
        src = frm[0]
        seq, ok, why = check(data)
        peer_host = phost
        if src == peer_host:
            if first_from_peer is None:
                first_from_peer = time.time()
                log("first packet from peer size=%d t+%03ds"
                    % (len(data), int(time.time() - start)))
            r = row(uni, len(data))
            if ok:
                r.recv += 1
                r.seqs.append(seq)
            else:
                r.bad += 1
                if not r.why:
                    r.why = why
        else:
            r = row(other, src)
            if ok:
                r.recv += 1
            else:
                r.bad += 1

    log("")
    log("=== PEER TABLE (sent = Mac->guest, recv = guest->Mac) ===")
    log("%-6s %-6s %-6s %-6s %-6s %s" % ("SIZE", "sent", "recv", "lost", "bad", "note"))
    for sz in sizes:
        r = uni.get(sz, Row())
        lost = r.sent - r.recv
        note = r.why
        if lost > 0 and r.seqs:
            note = (note + " " if note else "") + "got-seqs=%s" % r.seqs
        log("%-6d %-6d %-6d %-6d %-6d %s" % (sz, r.sent, r.recv, lost, r.bad, note))
    for host, r in other.items():
        log("OTHER %-15s recv=%d bad=%d" % (host, r.recv, r.bad))
    log("=== PEER DONE t+%03ds ===" % int(time.time() - start))
    s.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
