// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows || darwin || linux

// Command ts98xf moves a FILE between two tailnet nodes over TCP and proves the
// bytes that arrived are the bytes that left.
//
// # WHY THIS EXISTS
//
// Everything we know about the data plane we know from UDP and ICMP. Ping closed
// the path (10/10, ttl=128) and the UDP sweep came back 50/50 at every payload
// size in both directions. Neither of those exercises TCP, and TCP is not a
// smaller version of UDP: it is a connection state machine, a retransmission
// timer, a window, and a stack that will resegment what we hand it. Nothing in
// this project has ever put a SYN through our miniport.
//
// That gap matters twice over:
//
//  1. Games. Most period LAN games are UDP or IPX, but the ones that are not
//     are TCP, and a half-working TCP (connects, then stalls on retransmit) is
//     a far more confusing failure than a port that simply refuses.
//  2. Taildrop. Tailscale's own file transfer is peerapi, which is HTTP/2 over
//     TCP to the peer's tailnet address. We cannot ask "does Taildrop work on
//     Win98 through our driver" until "does TCP work" has an answer, or a
//     Taildrop failure tells us nothing about which of the two is broken.
//
// So this tool is a GATE, and it is deliberately not a Tailscale thing: it speaks
// plain HTTP/1.0 over a plain TCP socket, so the other end can be curl. That is
// the point. A passing run proves that an unmodified third-party program, which
// knows nothing about us, can pull bytes through our NDIS miniport and get an
// uncorrupted file out. A file landing intact on a 300 MHz machine through a
// driver we wrote is a much harder claim to argue with than another counter
// table.
//
// # WHY CRC32 AND NOT SHA-256
//
// crc32.IEEE is pure Go on GOARCH=386 and costs nothing in the import table or in
// SSE risk, and it is more than strong enough to prove "the bytes are the bytes"
// over a path we are debugging. Adding crypto/sha256 to test a FAT write would
// also mean re-baselining the node's SSE gate for no diagnostic gain. CRC32 does
// not detect adversarial tampering and is not claimed to.
//
// # WHY THE RECEIVE SIDE READS THE FILE BACK OFF DISK
//
// FAT records a file's size when the handle CLOSES (rules.md), and a crashed
// process leaves output in orphaned clusters that read back as 0 bytes (docs/04
// §16). So the byte count and CRC we report for a received file are taken from a
// fresh open+read AFTER the writer is closed. What we report is what a later
// program will see, not what we think we wrote.
//
// MODES
//
//	TS98XF SERVE -dir DIR [-port N] [-seconds N] [-maxmb N]
//	        Plain HTTP/1.0 file server on DIR, every interface (so it is reachable
//	        on both the SLiRP address and the tailnet address). GET / lists DIR.
//	        GET /NAME sends the file with X-Ts98-Crc32. PUT /NAME stores a file
//	        when -put is given. It is a diagnostic with no authentication and no
//	        TLS: run it on purpose, for a measured interval, and stop it after.
//
//	TS98XF GET -url http://HOST:PORT/NAME -out FILE [-crc HEX] [-maxmb N]
//	        Fetch one file over TCP, store it, verify it.
//
// Output is single-column `label value` lines: two-column output is unreadable
// through this guest's OCR (docs/04 §16), and every line goes to the console AND
// a report file through internal/report, which cannot fail quietly.
//
// IT DOES NOT TOUCH THE TAILSET, THE REGISTRY, OR THE DRIVER. It is an ordinary
// application on top of the stack, which is exactly what is under test.
//
// # WHY IT BUILDS FOR macOS AND LINUX TOO
//
// Deliberately, for two reasons that both save guest cycles.
//
// The first is that a protocol nobody has run end to end is a protocol with a bug
// in it. Building for the Mac means the whole request/response/CRC/read-back path
// can be exercised on localhost in a second, so a failure on the guest is a
// finding about Win98 or our driver rather than about a typo in this file.
// `scripts/xfer-loopback.sh` does exactly that before anything is deployed.
//
// The second is symmetry of the two ends. The Mac half of the test is THIS program
// and not a script, so both ends compute CRC32 the same way, verify the same way,
// and read the file back off disk the same way. If the two ends disagree, the
// disagreement is about the path between them — which is the only thing we are
// trying to learn. curl is still supported (it is plain HTTP/1.0), and a curl
// round trip is the stronger proof that a third-party program works over the
// tunnel; this program is the one that tells us WHERE it broke.
package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"ts98/internal/report"
)

const (
	maxName    = 255
	maxHeaders = 64
	readChunk  = 32 * 1024
)

// ---- reporting ---------------------------------------------------------------

type rep struct{ l *report.Log }

func (r *rep) f(format string, a ...interface{}) { r.l.F(format, a...) }

// ---- arguments ---------------------------------------------------------------

type opts struct {
	mode     string
	url      string
	out      string
	dir      string
	port     int
	secs     int
	maxMB    int
	wantCRC  string
	logPath  string
	allowPut bool
}

// parseArgs is hand-rolled on purpose, matching the other probes: `flag` prints a
// usage block on any mistake, and a console app launched from Run closes its
// window on exit, so a usage block is a message nobody ever sees. Errors here are
// one line and go to the report file too.
func parseArgs(argv []string) (*opts, error) {
	o := &opts{port: 8080, maxMB: 32, secs: 0}
	if len(argv) < 1 {
		return nil, fmt.Errorf("no mode given")
	}
	o.mode = strings.ToUpper(argv[0])
	for i := 1; i < len(argv); i++ {
		if !strings.HasPrefix(argv[i], "-") {
			continue
		}
		key := strings.ToLower(strings.TrimLeft(argv[i], "-"))
		val := ""
		if i+1 < len(argv) && !strings.HasPrefix(argv[i+1], "-") {
			val = argv[i+1]
			i++
		}
		switch key {
		case "url":
			o.url = val
		case "out":
			o.out = val
		case "dir":
			o.dir = val
		case "port":
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 || n > 65535 {
				return nil, fmt.Errorf("bad -port %q", val)
			}
			o.port = n
		case "seconds":
			n, err := strconv.Atoi(val)
			if err != nil || n < 0 {
				return nil, fmt.Errorf("bad -seconds %q", val)
			}
			o.secs = n
		case "maxmb":
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 {
				return nil, fmt.Errorf("bad -maxmb %q", val)
			}
			o.maxMB = n
		case "crc":
			o.wantCRC = strings.ToLower(strings.TrimSpace(val))
		case "log":
			o.logPath = val
		case "put":
			o.allowPut = true
		default:
			return nil, fmt.Errorf("unknown flag %q", argv[i])
		}
	}
	return o, nil
}

// ---- integrity ---------------------------------------------------------------

func crcHex(u uint32) string {
	return hex.EncodeToString([]byte{byte(u >> 24), byte(u >> 16), byte(u >> 8), byte(u)})
}

// crcFile streams a file through CRC32 and returns the sum and the byte count.
func crcFile(path string) (uint32, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	h := crc32.NewIEEE()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, n, err
	}
	return h.Sum32(), n, nil
}

// baseName turns a URL path into a single safe file name. The rules are
// Tailscale's own Taildrop rules (feature/taildrop/paths.go, validateBaseName):
// no separators, no Windows-reserved characters, no dot-segments, no leading dot,
// and local to the directory. A server that accepts a path from the network and
// joins it to a directory unsanitized is how a diagnostic tool becomes a way to
// write anywhere on the guest's C: drive.
func baseName(p string) (string, bool) {
	if u, err := url.PathUnescape(p); err == nil {
		p = u
	}
	// DECODE FIRST, THEN REJECT SEPARATORS. This server serves one flat directory
	// and has no notion of a subtree, so a request path with a separator anywhere
	// in it is refused rather than flattened to its last segment.
	//
	// The first version of this function did `filepath.Base(p)` instead. It could
	// not escape the directory, so it looked safe and passed a casual look — but
	// `GET /../../Windows/win.ini` then answered with `srv\win.ini` if one happened
	// to exist, and the log said `name=passwd` for an attempt at
	// `/../../etc/passwd`. Taking an attack and quietly turning it into a different
	// request is worse than refusing it: the operator reading the log afterwards
	// cannot see that anything was attempted. The localhost test caught this
	// (scripts/xfer-loopback.sh case 8) precisely because it asserts a 400 and not
	// merely "did not leak".
	p = strings.TrimPrefix(p, "/")
	if strings.ContainsAny(p, "/\\") {
		return "", false
	}
	if p == "" || p == "." || p == ".." || len(p) > maxName {
		return "", false
	}
	if strings.HasPrefix(p, ".") || strings.Contains(p, "..") {
		return "", false
	}
	for _, r := range p {
		switch r {
		case '/', '\\', ':', '*', '"', '<', '>', '|', '?', 0:
			return "", false
		}
		if !unicode.IsGraphic(r) {
			return "", false
		}
	}
	return p, true
}

// ---- wire helpers ------------------------------------------------------------

// writeResponse writes an HTTP/1.0 status line plus headers. bodyLen goes into
// Content-Length; pass -1 for a body whose length we do not know, which forces
// the connection to close to mark the end.
func writeResponse(c net.Conn, code int, status string, hdrs [][2]string, bodyLen int64) error {
	var b strings.Builder
	b.WriteString("HTTP/1.0 ")
	b.WriteString(strconv.Itoa(code))
	b.WriteByte(' ')
	b.WriteString(status)
	b.WriteString("\r\n")
	for _, h := range hdrs {
		b.WriteString(h[0])
		b.WriteString(": ")
		b.WriteString(h[1])
		b.WriteString("\r\n")
	}
	if bodyLen >= 0 {
		b.WriteString("Content-Length: ")
		b.WriteString(strconv.FormatInt(bodyLen, 10))
		b.WriteString("\r\n")
	}
	b.WriteString("Connection: close\r\n\r\n")
	_, err := io.WriteString(c, b.String())
	return err
}

func writeText(c net.Conn, code int, status, body string) {
	_ = writeResponse(c, code, status, [][2]string{{"Content-Type", "text/plain"}}, int64(len(body)))
	_, _ = io.WriteString(c, body)
}

// readRequestLineAndHeaders returns method, raw path, and lower-cased headers.
func readRequest(br *bufio.Reader) (method, path string, hdrs map[string]string, err error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return "", "", nil, fmt.Errorf("request line: %v", err)
	}
	f := strings.Fields(line)
	if len(f) < 2 {
		return "", "", nil, fmt.Errorf("malformed request line %q", strings.TrimSpace(line))
	}
	method = strings.ToUpper(f[0])
	path = f[1]
	hdrs = map[string]string{}
	for i := 0; i < maxHeaders; i++ {
		h, err := br.ReadString('\n')
		if err != nil {
			return method, path, hdrs, fmt.Errorf("header %d: %v", i, err)
		}
		h = strings.TrimRight(h, "\r\n")
		if h == "" {
			break
		}
		if j := strings.IndexByte(h, ':'); j > 0 {
			hdrs[strings.ToLower(strings.TrimSpace(h[:j]))] = strings.TrimSpace(h[j+1:])
		}
	}
	return method, path, hdrs, nil
}

// ---- serve mode --------------------------------------------------------------

func serve(o *opts, r *rep) int {
	if o.dir == "" {
		r.f("ERROR serve needs -dir DIR")
		return 2
	}
	fi, err := os.Stat(o.dir)
	if err != nil || !fi.IsDir() {
		r.f("ERROR -dir %q is not a directory: %v", o.dir, err)
		return 2
	}
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", o.port))
	if err != nil {
		r.f("FATAL listen tcp :%d: %v", o.port, err)
		return 1
	}
	// Every interface, deliberately. The guest has the SLiRP NIC at 10.0.2.15 and
	// our tailnet adapter at 100.97.57.59, and a listener on 0.0.0.0 answers on
	// both. The LOCAL address on each accepted socket then says which one the
	// peer reached, which is the adapter attribution `ipconfig` cannot give us on
	// this box (rules.md).
	r.f("SERVE-LISTEN %s dir=%s put=%v maxmb=%d", ln.Addr().String(), o.dir, o.allowPut, o.maxMB)
	if o.secs > 0 {
		go func() {
			time.Sleep(time.Duration(o.secs) * time.Second)
			r.f("SERVE-TIMEOUT %d seconds", o.secs)
			_ = ln.Close()
		}()
	}
	n := 0
	for {
		c, err := ln.Accept()
		if err != nil {
			r.f("SERVE-EXIT served=%d accept=%v", n, err)
			return 0
		}
		n++
		// One goroutine per connection, each with its own deadline. A
		// single-threaded server that blocks on one half-open guest socket stops
		// answering everyone, and has hung this project's host-side test server
		// before (docs/04 §5 item 12). The lesson applies in both directions.
		go handleConn(c, o, r, n)
	}
}

func handleConn(c net.Conn, o *opts, r *rep, id int) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(180 * time.Second))
	br := bufio.NewReaderSize(c, readChunk)

	method, rawPath, hdrs, err := readRequest(br)
	if err != nil {
		r.f("CONN%d REQ-ERR %v", id, err)
		return
	}
	la, _ := splitHost(c.RemoteAddr().String())
	r.f("CONN%d %s path=%s from=%s local=%s", id, method, rawPath, la, c.LocalAddr().String())

	if rawPath == "/" && method == "GET" {
		writeListing(c, o.dir, r, id)
		return
	}
	name, ok := baseName(rawPath)
	if !ok {
		r.f("CONN%d REJECT-NAME %s", id, rawPath)
		writeText(c, 400, "Bad Request", "invalid name\n")
		return
	}
	switch method {
	case "GET":
		sendFile(c, o, r, id, name)
	case "PUT":
		if !o.allowPut {
			r.f("CONN%d PUT-DISABLED name=%s", id, name)
			writeText(c, 405, "Method Not Allowed", "put disabled: run with -put\n")
			return
		}
		storeFile(c, br, o, r, id, name, hdrs)
	default:
		writeText(c, 400, "Bad Request", "GET or PUT only\n")
	}
}

func splitHost(addr string) (string, string) {
	if h, p, err := net.SplitHostPort(addr); err == nil {
		return h, p
	}
	return addr, ""
}

func writeListing(c net.Conn, dir string, r *rep, id int) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		writeText(c, 500, "Internal Server Error", "readdir: "+err.Error()+"\n")
		return
	}
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString("ts98xf listing dir=" + dir + " files=" + strconv.Itoa(len(names)) + "\n")
	for _, n := range names {
		b.WriteString(n + "\n")
	}
	body := b.String()
	_ = writeResponse(c, 200, "OK", [][2]string{{"Content-Type", "text/plain"}}, int64(len(body)))
	_, _ = io.WriteString(c, body)
	r.f("CONN%d LISTING dir=%s files=%d", id, dir, len(names))
}

func sendFile(c net.Conn, o *opts, r *rep, id int, name string) {
	p := filepath.Join(o.dir, name)
	fi, err := os.Stat(p)
	if err != nil {
		r.f("CONN%d NOT-FOUND name=%s", id, name)
		writeText(c, 404, "Not Found", "no such file\n")
		return
	}
	if fi.IsDir() {
		writeText(c, 400, "Bad Request", "is a directory\n")
		return
	}
	if fi.Size() > int64(o.maxMB)*1024*1024 {
		r.f("CONN%d TOO-BIG name=%s bytes=%d maxmb=%d", id, name, fi.Size(), o.maxMB)
		writeText(c, 413, "Request Entity Too Large", "over -maxmb\n")
		return
	}

	// Pass 1: CRC before sending, because HTTP/1.0 has no trailers and the
	// checksum has to be in the headers the peer reads before the body.
	t0 := time.Now()
	sum, n, err := crcFile(p)
	if err != nil {
		r.f("CONN%d CRC-FAIL name=%s %v", id, name, err)
		writeText(c, 500, "Internal Server Error", "crc: "+err.Error()+"\n")
		return
	}
	crcMS := time.Since(t0).Milliseconds()

	if err := writeResponse(c, 200, "OK", [][2]string{
		{"Content-Type", "application/octet-stream"},
		{"X-Ts98-Name", name},
		{"X-Ts98-Crc32", crcHex(sum)},
	}, n); err != nil {
		r.f("CONN%d HEADER-WRITE-FAIL %v", id, err)
		return
	}
	f, err := os.Open(p)
	if err != nil {
		r.f("CONN%d OPEN-FAIL %v", id, err)
		return
	}
	t1 := time.Now()
	wrote, err := io.Copy(c, f)
	f.Close()
	ms := time.Since(t1).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	if err != nil {
		r.f("CONN%d SEND-ABORT name=%s wrote=%d of=%d %v", id, name, wrote, n, err)
		return
	}
	r.f("CONN%d SENT name=%s bytes=%d crc32=%s crc-ms=%d send-ms=%d kbyte-s=%s",
		id, name, wrote, crcHex(sum), crcMS, ms, rate(wrote, ms))
}

func storeFile(c net.Conn, br *bufio.Reader, o *opts, r *rep, id int, name string, hdrs map[string]string) {
	cl := int64(-1)
	if v := hdrs["content-length"]; v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			cl = n
		}
	}
	if cl > int64(o.maxMB)*1024*1024 {
		r.f("CONN%d PUT-TOO-BIG name=%s claim=%d maxmb=%d", id, name, cl, o.maxMB)
		writeText(c, 413, "Request Entity Too Large", "over -maxmb\n")
		return
	}
	p := filepath.Join(o.dir, name)
	f, err := os.Create(p)
	if err != nil {
		r.f("CONN%d CREATE-FAIL name=%s %v", id, name, err)
		writeText(c, 500, "Internal Server Error", "create: "+err.Error()+"\n")
		return
	}
	h := crc32.NewIEEE()
	src := io.Reader(br)
	if cl >= 0 {
		src = io.LimitReader(br, cl)
	}
	t0 := time.Now()
	got, err := io.Copy(io.MultiWriter(f, h), src)
	cerr := f.Close() // FAT records the size on CLOSE; nothing below is true until this returns
	ms := time.Since(t0).Milliseconds()
	if ms < 1 {
		ms = 1
	}
	if err != nil || cerr != nil {
		r.f("CONN%d WRITE-FAIL name=%s got=%d copy=%v close=%v", id, name, got, err, cerr)
		writeText(c, 500, "Internal Server Error", "write failed\n")
		return
	}
	streamSum := h.Sum32()

	// Read it back. This is the only number in this tool that describes what a
	// later program will actually find on the disk.
	diskSum, diskN, err := crcFile(p)
	if err != nil {
		r.f("CONN%d READBACK-FAIL name=%s %v", id, name, err)
	}
	wantHdr := hdrs["x-ts98-crc32"]

	body := "OK name=" + name + " bytes=" + strconv.FormatInt(diskN, 10) +
		" crc32=" + crcHex(diskSum) + "\n"
	_ = writeResponse(c, 200, "OK", [][2]string{{"Content-Type", "text/plain"}}, int64(len(body)))
	_, _ = io.WriteString(c, body)

	r.f("CONN%d STORED name=%s recv=%d disk=%d crc-stream=%s crc-disk=%s crc-header=%s",
		id, name, got, diskN, crcHex(streamSum), crcHex(diskSum), orNone(wantHdr))
	r.f("CONN%d MATCH stream-vs-disk=%v header-vs-disk=%v recv-ms=%d kbyte-s=%s",
		id, streamSum == diskSum && got == diskN,
		wantHdr == "" || wantHdr == crcHex(diskSum), ms, rate(diskN, ms))
}

// rate returns a throughput string, or a refusal to produce one. Timing a
// transfer that took a few milliseconds measures the timer, not the path, and a
// ten-digit number in a report that gets read off OCR is worse than no number.
func rate(bytes int64, ms int64) string {
	if ms < 50 {
		return "n/a(too-fast-to-time)"
	}
	return strconv.FormatInt(bytes*1000/ms/1024, 10)
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// ---- get mode ----------------------------------------------------------------

func fetch(o *opts, r *rep) int {
	if o.url == "" {
		r.f("ERROR get needs -url http://HOST:PORT/NAME")
		return 2
	}
	if o.out == "" {
		r.f("ERROR get needs -out FILE")
		return 2
	}
	u, err := url.Parse(o.url)
	if err != nil || u.Host == "" {
		r.f("ERROR cannot parse -url %q", o.url)
		return 2
	}
	hostport := u.Host
	if !strings.Contains(u.Host, ":") {
		hostport = u.Host + ":80"
	}
	path := u.Path
	if path == "" {
		path = "/"
	}

	t0 := time.Now()
	// DialTimeout, not Dial: the default connect timeout is long enough to look
	// like a hung machine, and on this harness "hung" costs a whole guest cycle to
	// distinguish from "still waiting".
	c, err := net.DialTimeout("tcp", hostport, 20*time.Second)
	if err != nil {
		r.f("FATAL connect %s: %v", hostport, err)
		return 1
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(300 * time.Second))

	// THE MOST IMPORTANT LINE IN THIS MODE. `local` is the source address Winsock
	// chose for a connection to a tailnet peer. If it is the ts98 adapter's
	// address, the route went out our miniport and the stack made the right
	// choice; if it is 10.0.2.15, it went out SLiRP and nothing this run reports
	// is a tailnet result. `ipconfig` cannot attribute an address to an adapter on
	// this box (rules.md), so this is the attribution, and it is printed first so
	// a wrong answer cannot be read past.
	lh, lp := splitHost(c.LocalAddr().String())
	rh, rp := splitHost(c.RemoteAddr().String())
	r.f("CONNECTED local=%s:%s remote=%s:%s ms=%d", lh, lp, rh, rp, time.Since(t0).Milliseconds())
	if strings.HasPrefix(lh, "10.0.2.") {
		r.f("WARNING source is the SLiRP adapter, not the tailnet adapter")
	}

	if _, err = fmt.Fprintf(c, "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n", path, u.Host); err != nil {
		r.f("FATAL request write: %v", err)
		return 1
	}

	br := bufio.NewReaderSize(c, readChunk)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		r.f("FATAL status line: %v", err)
		return 1
	}
	code := 0
	if f := strings.Fields(statusLine); len(f) >= 2 {
		code, _ = strconv.Atoi(f[1])
	}
	r.f("RESPONSE %s", strings.TrimSpace(statusLine))
	hdrs := map[string]string{}
	for i := 0; i < maxHeaders; i++ {
		h, err := br.ReadString('\n')
		if err != nil {
			r.f("ERROR headers: %v", err)
			return 1
		}
		h = strings.TrimRight(h, "\r\n")
		if h == "" {
			break
		}
		if j := strings.IndexByte(h, ':'); j > 0 {
			hdrs[strings.ToLower(strings.TrimSpace(h[:j]))] = strings.TrimSpace(h[j+1:])
		}
	}
	if code != 200 {
		body, _ := io.ReadAll(io.LimitReader(br, 512))
		r.f("FAILED http-code=%d body=%q", code, strings.TrimSpace(string(body)))
		return 1
	}
	cl := int64(-1)
	if v := hdrs["content-length"]; v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			cl = n
		}
	}
	if cl > int64(o.maxMB)*1024*1024 {
		r.f("FAILED too-big claim=%d maxmb=%d", cl, o.maxMB)
		return 1
	}
	srvCRC := hdrs["x-ts98-crc32"]

	f, err := os.Create(o.out)
	if err != nil {
		r.f("FATAL create %s: %v", o.out, err)
		return 1
	}
	h := crc32.NewIEEE()
	src := io.Reader(br)
	if cl >= 0 {
		src = io.LimitReader(br, cl)
	}
	tBody := time.Now()
	got, err := io.Copy(io.MultiWriter(f, h), src)
	cerr := f.Close()
	bodyMS := time.Since(tBody).Milliseconds()
	if bodyMS < 1 {
		bodyMS = 1
	}
	if err != nil || cerr != nil {
		r.f("FATAL body read=%d copy=%v close=%v", got, err, cerr)
		return 1
	}
	streamSum := h.Sum32()

	diskSum, diskN, err := crcFile(o.out)
	if err != nil {
		r.f("ERROR readback %s: %v", o.out, err)
		return 1
	}

	r.f("RECEIVED file=%s bytes=%d crc-stream=%s crc-disk=%s", o.out, diskN, crcHex(streamSum), crcHex(diskSum))
	r.f("SERVER name=%s crc32=%s", orNone(hdrs["x-ts98-name"]), orNone(srvCRC))
	matchServer := srvCRC == "" || srvCRC == crcHex(diskSum)
	matchWant := o.wantCRC == "" || strings.ToLower(o.wantCRC) == crcHex(diskSum)
	r.f("VERIFY stream-vs-disk=%v server-crc=%v requested-crc=%v",
		streamSum == diskSum && got == diskN, matchServer, matchWant)
	r.f("THROUGHPUT bytes=%d ms=%d kbyte-s=%s total-ms=%d",
		diskN, bodyMS, rate(diskN, bodyMS), time.Since(t0).Milliseconds())

	ok := streamSum == diskSum && got == diskN && matchServer && matchWant
	if ok {
		r.f("VERDICT PASS file=%s bytes=%d crc32=%s", o.out, diskN, crcHex(diskSum))
		return 0
	}
	r.f("VERDICT FAIL see VERIFY line above")
	return 1
}

// ---- main --------------------------------------------------------------------

// defaultLogPath keeps the "nothing on C:\ root" rule on the guest without
// forcing a Windows path on the Mac half of a test.
func defaultLogPath() string {
	if runtime.GOOS == "windows" {
		return "c:\\ts98\\xf.log"
	}
	return "ts98xf.log"
}

func usage(r *rep) {
	r.f("USAGE ts98xf SERVE -dir DIR [-port N] [-seconds N] [-maxmb N] [-put]")
	r.f("USAGE ts98xf GET -url http://HOST:PORT/NAME -out FILE [-crc HEXCRC32] [-maxmb N]")
	r.f("USAGE both: -log FILE (default c:\\ts98\\xf.log)")
}

func main() {
	o, err := parseArgs(os.Args[1:])
	if err != nil {
		// No report file yet, so this goes to stdout — which on this harness means
		// "nobody sees it", which is why every other failure path here writes a
		// file. Parse errors are the one case where that is unavoidable: we do not
		// know where the operator wanted the log.
		fmt.Println("ARGS", err)
		usage(&rep{l: report.New("")})
		os.Exit(2)
	}
	if o.logPath == "" {
		o.logPath = defaultLogPath()
	}
	r := &rep{l: report.New(o.logPath)}
	r.f("ts98xf %s mode=%s", time.Now().Format("2006-01-02 15:04:05"), o.mode)

	rc := 0
	switch o.mode {
	case "SERVE":
		rc = serve(o, r)
	case "GET":
		rc = fetch(o, r)
	case "HELP":
		usage(r)
	default:
		r.f("ERROR unknown mode %q", o.mode)
		usage(r)
		rc = 2
	}
	// Last line, console only: whether the file is real. If it says FAILED then
	// nothing above it reached disk and the console is the only witness left.
	fmt.Println(r.l.Summary())
	os.Exit(rc)
}
