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
	"syscall"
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
	badWhy          string
}

// lost is computed, never stored. It is only meaningful against a send count in
// the SAME table, and the entire point of the split below is that some sends must
// not be subtracted from some receives.
func (t *tally) lost() int {
	if n := t.sent - t.recv; n > 0 {
		return n
	}
	return 0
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
	rcvbuf := 0
	holdSec := 0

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
		case "rcvbuf":
			rcvbuf, _ = strconv.Atoi(val)
		case "hold":
			holdSec, _ = strconv.Atoi(val)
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

	// THE RECEIVE BUFFER, READ DIRECTLY INSTEAD OF INFERRED FROM SURVIVOR COUNTS.
	//
	// The "inbound size hole" turned out to be this tool: it slept through its own
	// send phase, inbound datagrams queued on the socket until something about 8 KB
	// large overflowed, and the loss looked like a size cliff (docs/20 §11.5). The
	// survivor arithmetic was exact — 8,256 bytes at two send rates twelve-fold
	// apart — but it is still arithmetic on WHO DID NOT ARRIVE. This reads the
	// number itself.
	//
	// WHY IT MATTERS BEYOND CLOSING THAT CHAPTER: the limit is a property of the
	// guest's stack, not of our driver, and every real game on this thing will hit
	// it. Whether SO_RCVBUF can actually be raised on Win98 decides whether our
	// client can do anything about a bursty peer or whether the only fix is "read
	// faster". Both answers are useful; neither is currently known.
	//
	// `-rcvbuf 0` (the default) asks for nothing and just reports what is there.
	// A run that reports so-rcvbuf ~= the requested value means the knob works; a
	// run where it stays at the default no matter what was asked means 98 ignored
	// it, which the SO_SNDBUF line helps disambiguate from the call not landing.
	// WHY THE SETSOCKOPT IS HAND-ROLLED: net.UDPConn.SetReadBufferSize does not
	// exist on Windows — it is built only for unix/wasm (net/set-buffer.go). So
	// this goes straight at winsock through RawConn.Control, which is also the only
	// way to read the value back.
	applyAndReport := func(tag string, want int) {
		rc, e := pc.SyscallConn()
		if e != nil {
			r.f("SOCKOPT %s sysconn-err=%v", tag, e)
			return
		}
		var rb, sb int
		var eSet, eRb, eSb, eC error
		eC = rc.Control(func(fd uintptr) {
			h := syscall.Handle(fd)
			if want > 0 {
				eSet = syscall.SetsockoptInt(h, syscall.SOL_SOCKET, syscall.SO_RCVBUF, want)
			}
			rb, eRb = syscall.GetsockoptInt(h, syscall.SOL_SOCKET, syscall.SO_RCVBUF)
			sb, eSb = syscall.GetsockoptInt(h, syscall.SOL_SOCKET, syscall.SO_SNDBUF)
		})
		r.f("SOCKOPT %s requested=%d set-err=%v so-rcvbuf=%d rcv-err=%v so-sndbuf=%d snd-err=%v control=%v",
			tag, want, eSet, rb, eRb, sb, eSb, eC)
	}
	applyAndReport("bind", rcvbuf)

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

	// THREE tables, because one table lied three times.
	//
	// The broadcast probe fires `count` datagrams at a broadcast address, at size
	// 128, which is deliberately NOT one of the unicast sizes. The peer cannot
	// receive that address, so those datagrams can never come back — but they were
	// being added to the SAME per-size `sent` counter as the unicast sizes, and
	// `lost = sent - recv` then printed
	//
	//	SIZE 128 sent=3 recv=0 lost=3 bad=0
	//
	// as though the tailnet had dropped three inbound datagrams. It dropped
	// nothing; nothing was ever inbound. That fabricated row appeared in every
	// result in docs/20 §10.22 and §10.24 and cost attention every time the table
	// was read. A summary that can manufacture a loss is worse than no summary:
	// it sends you looking in a direction with nothing in it.
	//
	// INBOUND ATTRIBUTION HAS A HARD PLATFORM LIMIT, so the third table exists.
	// Win98 cannot tell us which LOCAL address a datagram arrived on:
	// `RecvMsg`/`ReadMsg*` always return `oobn=0`, with no `IP_PKTINFO` equivalent
	// (rules.md). We therefore cannot mark an inbound datagram "arrived as
	// broadcast" from the API, and we do not pretend to. What the socket DOES
	// report is the SOURCE, so attribution is by source: the peer address is
	// known, so anything from it is unicast, and anything from anywhere else —
	// including our own broadcast looping back into a socket bound to
	// INADDR_ANY — goes to `other`, which names its source instead of being
	// folded into the unicast loss count.
	uniPer := map[int]*tally{}   // sent to the peer + everything received from it
	bcPer := map[int]*tally{}    // broadcast sends only; inbound cannot be attributed
	other := map[string]*tally{} // inbound from a source that is not the peer, by host
	var seq uint32
	var uniSent, bcSent, recvTotal, recvBad, recvOther int

	// The peer's host, without its port — the inbound attribution key.
	peerHost := ""
	if to != "" {
		if h, _, e := net.SplitHostPort(to); e == nil {
			peerHost = h
		}
	}

	// tallyOf returns the row for size, creating it. Mode selects the table.
	tallyOf := func(m map[int]*tally, size int) *tally {
		if m[size] == nil {
			m[size] = &tally{}
		}
		return m[size]
	}

	// handleOne reads at most one datagram, waiting no longer than d, and tallies
	// it. It returns true if a datagram arrived. Split out of the receive loop so
	// the SEND loop can call it -- see drain.
	buf := make([]byte, 65536)
	handleOne := func(d time.Duration) bool {
		pc.SetReadDeadline(time.Now().Add(d))
		n, from, e := pc.ReadFrom(buf)
		if e != nil {
			if ne, ok := e.(net.Error); ok && ne.Timeout() {
				return false
			}
			r.f("RECV ERR %v", e)
			return false
		}
		seqn, ok, why := check(buf[:n])
		status := "ok"
		if !ok {
			status = "BAD:" + why
		}

		// Attribute by source, because 98 cannot attribute by local address.
		fromHost := "?"
		if from != nil {
			if h, _, e := net.SplitHostPort(from.String()); e == nil {
				fromHost = h
			} else {
				fromHost = from.String()
			}
		}
		if peerHost != "" && fromHost == peerHost {
			t := tallyOf(uniPer, n)
			recvTotal++
			if !ok {
				recvBad++
				t.bad++
				if t.badWhy == "" {
					t.badWhy = why
				}
			}
			t.recv++
		} else {
			if other[fromHost] == nil {
				other[fromHost] = &tally{}
			}
			recvOther++
			other[fromHost].recv++
			if !ok {
				other[fromHost].bad++
				if other[fromHost].badWhy == "" {
					other[fromHost].badWhy = why
				}
			}
		}
		r.f("RECV %s size=%d seq=%d from=%s src=%s %s",
			tick(), n, seqn, from.String(), fromHost, status)
		return true
	}

	// drain spends the gap reading instead of sleeping.
	//
	// THIS IS THE FIX FOR A MEASUREMENT ARTIFACT THAT LASTED DAYS. The send loop
	// used to `time.Sleep` the whole gap and only started reading after the last
	// datagram went out. Inbound datagrams that arrived during our own send phase
	// therefore sat in the socket receive buffer, which on Win98 SE holds on the
	// order of 8 KB -- about nineteen datagrams of mixed size -- and everything
	// past that was dropped by the stack before we ever looked. The result looked
	// exactly like a size-dependent inbound hole above ~1350 bytes, reproduced
	// "every run", and was not monotone in size, because it was neither a size
	// effect nor an MTU effect: it was OUR OWN PROBE REFUSING TO READ WHILE IT WAS
	// BUSY SENDING. The driver counters were already telling us this -- client tx
	// and driver indicated rose by the full frame count, delta arithmetic exact,
	// with no unaccounted frames anywhere -- and we did not believe the counters.
	//
	// Any test that claims to measure BIDIRECTIONAL traffic has to be reading
	// while it writes, which is what a game does. drain is what makes that true.
	drain := func(d time.Duration) {
		end := time.Now().Add(d)
		for {
			left := time.Until(end)
			if left <= 0 {
				return
			}
			if left > 25*time.Millisecond {
				left = 25 * time.Millisecond
			}
			handleOne(left)
		}
	}

	sendTo := func(dst string, size int, label string, m map[int]*tally, total *int) {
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
			*total++
			t := tallyOf(m, size)
			t.sent++
			if e != nil {
				t.bad++
				if t.badWhy == "" {
					t.badWhy = "send:" + e.Error()
				}
				r.f("SEND %s size=%d n=%d ERR %v", label, size, n+1, e)
				continue
			}
			r.f("SEND %s size=%d n=%d wrote=%d to=%s", label, size, n+1, w, addr.String())
			if gapMS > 0 {
				// drain, not sleep: see drain above. Sleeping here is what made
				// every inbound-loss number this tool ever produced meaningless.
				drain(time.Duration(gapMS) * time.Millisecond)
			}
		}
	}

	if to != "" {
		for _, s := range sizes {
			sendTo(to, s, "uni", uniPer, &uniSent)
		}
	}
	// Broadcast is the discovery mechanism every period game uses (DirectPlay
	// session announce, LAN server browse). Recorded here as an observation, not
	// a verdict: whether the stack even emits it, and whether SendTo refuses it,
	// both matter, and neither can be seen from a unicast test. It is counted in
	// its OWN table so it can never appear as an inbound loss.
	if bcast != "" {
		sendTo(bcast, 128, "bcast", bcPer, &bcSent)
	}
	r.f("SENDPHASE %s done uni_sent=%d bcast_sent=%d", tick(), uniSent, bcSent)

	// -hold N: sit on the socket WITHOUT READING for N seconds, then drain.
	//
	// This is the receive-buffer measurement, and it deliberately reproduces what
	// used to be a bug. To size a queue you have to stop draining it; the fixed
	// probe drains continuously, which is correct for a game and useless for
	// measuring a buffer. So: burst the peer during the hold, then read everything
	// that is still there. Survivors x size ~= the queue that survived, and the
	// SOCKOPT line above says what the socket claimed that queue was. Two numbers
	// that agree is a measurement; one of them alone is a story.
	//
	// Pair it with a peer that bursts: --gap 0 --count 40 --sizes 1024 is 40 KB
	// aimed at a socket that defaults to roughly 8 KB.
	//
	// It sits AFTER the send phase on purpose: the Mac peer triggers its burst on
	// seeing the guest's first datagram, so a guest that held before sending would
	// leave the peer waiting on --max-wait instead of bursting when asked.
	if holdSec > 0 {
		r.f("HOLD begin seconds=%d (NOT reading)", holdSec)
		time.Sleep(time.Duration(holdSec) * time.Second)
		r.f("HOLD end")
	}

	// Receive until the window closes, through the same handleOne the send phase
	// used. Deadlines rather than a goroutine: one thread, no shared state, and a
	// stuck read shows up as the window expiring rather than as a hang.
	deadline := start.Add(time.Duration(secs) * time.Second)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			break
		}
		if left > 2*time.Second {
			left = 2 * time.Second
		}
		handleOne(left)
	}

	// SUMMARY first: it is the one line that survives a bad OCR pass, so it must
	// be true on its own without the table underneath it. Broadcast sends are
	// reported but never subtracted from a receive count.
	uniLost := uniSent - recvTotal
	if uniLost < 0 {
		// More from the peer than we sent to it: the peer is sending on its own
		// schedule, so this is normal, and clamping beats printing a negative.
		uniLost = 0
	}
	r.f("SUMMARY UNI sent=%d recv=%d lost=%d bad=%d | BCAST sent=%d recv=unattributable | OTHER recv=%d | elapsed=%ds",
		uniSent, recvTotal, uniLost, recvBad, bcSent, recvOther,
		int(time.Since(start).Seconds()))

	// Unicast table — the result. One line per size, because two-column output is
	// unreadable through this guest's OCR (docs/04 §16) and this is the part that
	// gets read off a screenshot.
	sz := make([]int, 0, len(uniPer))
	for k := range uniPer {
		sz = append(sz, k)
	}
	sort.Ints(sz)
	for _, k := range sz {
		t := uniPer[k]
		extra := ""
		if t.badWhy != "" {
			extra = " why=" + t.badWhy
		}
		r.f("UNI %d sent=%d recv=%d lost=%d bad=%d%s", k, t.sent, t.recv, t.lost(), t.bad, extra)
	}

	// Broadcast table — an observation about emission, not a loss figure. `recv`
	// is printed as `n/a` rather than 0 on purpose: 0 would read as "none arrived"
	// when in fact we cannot tell which arrivals were broadcasts (oobn is always 0
	// on 98). Anything that did come back from a broadcast shows up under OTHER.
	bsz := make([]int, 0, len(bcPer))
	for k := range bcPer {
		bsz = append(bsz, k)
	}
	sort.Ints(bsz)
	for _, k := range bsz {
		t := bcPer[k]
		extra := ""
		if t.badWhy != "" {
			extra = " why=" + t.badWhy
		}
		r.f("BCAST %d sent=%d recv=n/a bad=%d%s", k, t.sent, t.bad, extra)
	}

	// Anything received from a host other than the peer, named. Our own broadcast
	// looping back to a socket bound to INADDR_ANY lands here, and calling that
	// "inbound from the peer" would be a lie that flatters the loss count.
	hosts := make([]string, 0, len(other))
	for k := range other {
		hosts = append(hosts, k)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		t := other[h]
		extra := ""
		if t.badWhy != "" {
			extra = " why=" + t.badWhy
		}
		r.f("OTHER %s recv=%d bad=%d%s", h, t.recv, t.bad, extra)
	}
	r.f("DONE %s", tick())
	// Last line, on the console only: whether the file was real. If this says
	// FAILED then nothing above it reached disk, and the console is the only
	// witness left.
	fmt.Println(r.l.Summary())
}
