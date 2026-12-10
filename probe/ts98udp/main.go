// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

// Command ts98udp moves UDP datagrams between this machine and one peer, in
// every size that matters, and says which ones arrived.
//
// # WHY THIS EXISTS
//
// Ping closed the tailnet path on 2026-12-10: 5/5 from the Mac to the guest,
// and the driver's rx/tx counters moved with it. Ping is not the transport any
// game uses. ICMP is what the stack answers as a courtesy; a game sends UDP,
// usually one datagram per frame, often 200-1200 bytes, and it never retries.
// So "ping works" leaves three questions open, and this tool answers all three
// in one guest run because every guest run costs minutes and a reboot:
//
//  1. Does UDP unicast reach a peer, guest -> Mac?
//  2. Does UDP unicast arrive, Mac -> guest?
//  3. At what payload size does it stop working — the MTU cliff?
//
// Question 3 is the one expected to bite. The driver advertises
// OID_GEN_MAXIMUM_TOTAL_SIZE 1500 so Windows sizes this interface at 1500,
// while the tunnel underneath carries roughly 1280-1400. A 32-byte ping never
// notices. Oversized traffic does not fail with an error; it fragments, or a
// fragment gets dropped somewhere that has no voice, and the application just
// sees silence. Sizes are therefore swept across the boundary rather than
// sampled below it.
//
// The sizes deliberately include 1472 (the largest IPv4 payload that fits one
// frame at MTU 1500), 1500 and 2000 (which force the stack to fragment), so the
// run distinguishes "works", "fragments and survives", and "disappears".
//
// # WHY THE PAYLOAD IS CHECKED AND NOT JUST COUNTED
//
// A datagram that arrives at the wrong length, or with the tail of a previous
// datagram in it, is a far worse bug than one that is lost — loss is visible to
// the application, corruption is not. Every datagram carries a magic value, a
// sequence number and a position-dependent byte pattern, and the receiver
// verifies all three. `bad` counts datagrams that arrived but were wrong, and
// it is separated from `lost` on purpose.
//
// # WHY IT ALSO PROVES WHICH ADAPTER CARRIED THE TRAFFIC
//
// The peer address is a tailnet address, and 100.64.0.0/10 is on-link only on
// the ts98 adapter, so the route is forced. The peer's log therefore shows the
// guest's tailnet address as the source: if a packet shows up from there it came
// through the driver. The tool prints the source address it used for the same
// reason — a result that cannot be attributed to an interface is not a result.
package main

import (
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"ts98/internal/report"
)

const (
	magic0 = 'T'
	magic1 = 'S'
	magic2 = '9'
	magic3 = '8'
	hdr    = 8 // magic(4) + sequence(4)
)

// defaultSizes straddles the cliff on purpose: well below, at the MTU-1500
// payload limit, and above it so fragmentation is exercised.
var defaultSizes = []int{64, 256, 512, 1024, 1200, 1350, 1400, 1472, 1500, 2000}

// ---- logging ----------------------------------------------------------------

// rep is a thin shim over the shared reporter (ts98/internal/report), which is
// now the only place file-output logic lives.
//
// The version deleted here opened the report file and `return`ed on error. On
// the guest the open always failed, so every line went to stdout only and the
// tool still looked like it had logged everything — which is how §10.22 ended
// up transcribed off a screenshot. A logging path that cannot fail quietly is
// the minimum for a tool describing a machine nobody is sitting in front of.
type rep struct{ l *report.Log }

func newRep(path string) *rep { return &rep{l: report.New(path)} }

func (r *rep) f(format string, a ...interface{}) { r.l.F(format, a...) }

// ---- payload ----------------------------------------------------------------

func build(size int, seq uint32) []byte {
	b := make([]byte, size)
	b[0], b[1], b[2], b[3] = magic0, magic1, magic2, magic3
	binary.BigEndian.PutUint32(b[4:8], seq)
	for i := hdr; i < size; i++ {
		b[i] = byte(i*7 + 3)
	}
	return b
}

// check returns ok=false plus a reason. Sizes and pattern, not just arrival.
func check(b []byte) (seq uint32, ok bool, why string) {
	if len(b) < hdr {
		return 0, false, "shorter-than-header"
	}
	if b[0] != magic0 || b[1] != magic1 || b[2] != magic2 || b[3] != magic3 {
		return 0, false, "bad-magic"
	}
	seq = binary.BigEndian.Uint32(b[4:8])
	for i := hdr; i < len(b); i++ {
		if b[i] != byte(i*7+3) {
			return seq, false, fmt.Sprintf("pattern-wrong-at-%d", i)
		}
	}
	return seq, true, ""
}

// ---- per-size accounting ----------------------------------------------------

type tally struct {
	sent, recv, bad int
	lost            int
	badWhy          string
}

// ---- main -------------------------------------------------------------------

func main() {
	listen := 45454
	to := ""
	count := 3
	secs := 90
	gapMS := 250
	sizes := defaultSizes
	out := `C:\TS98\UDP1.TXT`
	bcast := ""

	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		if !strings.HasPrefix(args[i], "-") {
			continue
		}
		key := strings.TrimLeft(args[i], "-")
		val := ""
		if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			val = args[i+1]
			i++
		}
		switch key {
		case "listen":
			listen, _ = strconv.Atoi(val)
		case "to":
			to = val
		case "count":
			count, _ = strconv.Atoi(val)
		case "secs":
			secs, _ = strconv.Atoi(val)
		case "gap":
			gapMS, _ = strconv.Atoi(val)
		case "out":
			out = val
		case "bcast":
			bcast = val
		case "sizes":
			sizes = nil
			for _, p := range strings.Split(val, ",") {
				if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil {
					sizes = append(sizes, n)
				}
			}
		}
	}

	r := newRep(out)
	start := time.Now()
	tick := func() string { return fmt.Sprintf("t+%03ds", int(time.Since(start).Seconds())) }

	r.f("ts98udp start %s peer=%q sizes=%v count=%d secs=%d",
		time.Now().Format("15:04:05"), to, sizes, count, secs)

	laddr := &net.UDPAddr{Port: listen}
	pc, err := net.ListenUDP("udp", laddr)
	if err != nil {
		r.f("FATAL bind udp %d: %v", listen, err)
		os.Exit(1)
	}
	defer pc.Close()
	r.f("BOUND %s", pc.LocalAddr().String())

	// What address will Winsock use for this peer? This is the interface choice
	// made visible: it must be the tailnet address on the ts98 adapter, not the
	// SLiRP address, or nothing about this test means what it claims to.
	if to != "" {
		if host, _, e := net.SplitHostPort(to); e == nil {
			if a, e := net.ResolveUDPAddr("udp", to); e == nil {
				r.f("PEER %s -> %s", host, a.String())
			}
		}
	}

	recvPer := map[int]*tally{}
	var seq uint32
	var sentTotal int

	sendTo := func(dst string, size int, label string) {
		addr, e := net.ResolveUDPAddr("udp", dst)
		if e != nil {
			r.f("RESOLVE %s %v", dst, e)
			return
		}
		for n := 0; n < count; n++ {
			seq++
			p := build(size, seq)
			pc.SetWriteDeadline(time.Now().Add(5 * time.Second))
			w, e := pc.WriteTo(p, addr)
			sentTotal++
			if recvPer[size] == nil {
				recvPer[size] = &tally{}
			}
			recvPer[size].sent++
			if e != nil {
				recvPer[size].bad++
				if recvPer[size].badWhy == "" {
					recvPer[size].badWhy = "send:" + e.Error()
				}
				r.f("SEND %s size=%d n=%d ERR %v", label, size, n+1, e)
				continue
			}
			r.f("SEND %s size=%d n=%d wrote=%d to=%s", label, size, n+1, w, addr.String())
			if gapMS > 0 {
				time.Sleep(time.Duration(gapMS) * time.Millisecond)
			}
		}
	}

	if to != "" {
		for _, s := range sizes {
			sendTo(to, s, "uni")
		}
	}
	// Broadcast is the discovery mechanism every period game uses (DirectPlay
	// session announce, LAN server browse). Recorded here as an observation, not
	// a verdict: whether the stack even emits it, and whether SendTo refuses it,
	// both matter, and neither can be seen from a unicast test.
	if bcast != "" {
		sendTo(bcast, 128, "bcast")
	}
	r.f("SENDPHASE %s done sent=%d", tick(), sentTotal)

	// Receive until the window closes. Deadlines rather than a goroutine: one
	// thread, no shared state, and a stuck read shows up as the window expiring
	// rather than as a hang.
	deadline := start.Add(time.Duration(secs) * time.Second)
	buf := make([]byte, 65536)
	var recvTotal, recvBad int
	for {
		left := time.Until(deadline)
		if left <= 0 {
			break
		}
		if left > 2*time.Second {
			left = 2 * time.Second
		}
		pc.SetReadDeadline(time.Now().Add(left))
		n, from, e := pc.ReadFrom(buf)
		if e != nil {
			if ne, ok := e.(net.Error); ok && ne.Timeout() {
				continue
			}
			r.f("RECV ERR %v", e)
			continue
		}
		seqn, ok, why := check(buf[:n])
		if recvPer[n] == nil {
			recvPer[n] = &tally{}
		}
		recvTotal++
		if !ok {
			recvBad++
			recvPer[n].bad++
			if recvPer[n].badWhy == "" {
				recvPer[n].badWhy = why
			}
		}
		recvPer[n].recv++
		status := "ok"
		if !ok {
			status = "BAD:" + why
		}
		r.f("RECV %s size=%d seq=%d from=%s %s", tick(), n, seqn, from.String(), status)
	}

	// Summary: single column, one line per size, because two-column output is
	// unreadable through this guest's OCR (docs/04 §16) and this is the part
	// that gets read off a screenshot.
	sz := make([]int, 0, len(recvPer))
	for k := range recvPer {
		sz = append(sz, k)
	}
	sort.Ints(sz)
	r.f("SUMMARY sent=%d recv=%d bad=%d elapsed=%ds",
		sentTotal, recvTotal, recvBad, int(time.Since(start).Seconds()))
	for _, k := range sz {
		t := recvPer[k]
		lost := t.sent - t.recv
		if lost < 0 {
			lost = 0
		}
		extra := ""
		if t.badWhy != "" {
			extra = " why=" + t.badWhy
		}
		r.f("SIZE %d sent=%d recv=%d lost=%d bad=%d%s", k, t.sent, t.recv, lost, t.bad, extra)
	}
	r.f("DONE %s", tick())
	// Last line, on the console only: whether the file was real. If this says
	// FAILED then nothing above it reached disk, and the console is the only
	// witness left.
	fmt.Println(r.l.Summary())
}
