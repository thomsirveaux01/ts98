// probe/t28 — Phase 3 batch 3.2-recon: how far does a real tsnet client get
// on Windows 98 SE with no auth key, and where exactly does it stop?
//
// Why no key: tsnet's start() builds every Windows-specific subsystem before
// it authenticates — os.Executable, state dir, logpolicy+filch file I/O,
// netmon (interface enumeration: the #1 risk from docs/11), magicsock,
// wireguard engine, gvisor netstack, file state store, LocalBackend. With no
// auth key the backend lands in NeedsLogin and calls StartLoginInteractive,
// which makes a REAL control-plane HTTPS registration attempt in the
// background. So a keyless run still exercises and logs the entire
// contact path (DNS -> TLS 1.3 -> /machine/register) — which is the 3.2
// question — without needing a secret in the VM.
//
// Output discipline (docs/04 §14): everything is written straight to
// c:\t28log.txt with raw CreateFileA/WriteFile, line by line, so a crash, a
// hang or a watchdog exit still leaves a usable log on disk. Go's stdout does
// not survive a command.com redirect, and the C:\THROW.TXT runtime mirror is a
// backstop for panics only.
//
// Hard watchdog: the batch runs t28 then tc sequentially, so a hung t28 would
// waste the whole VM cycle. time.AfterFunc flushes and exits the process.
package main

import (
	"encoding/binary"

	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/net/neotun"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"tailscale.com/atomicfile"
	"tailscale.com/ipn"
	"tailscale.com/ipn/store"
	"tailscale.com/tsnet"
)

var (
	k32          = syscall.NewLazyDLL("kernel32.dll")
	pCreateFileA = k32.NewProc("CreateFileA")
	pWriteFile   = k32.NewProc("WriteFile")
	pCloseHandle = k32.NewProc("CloseHandle")
	pGLE         = k32.NewProc("GetLastError")
	pGetVersion  = k32.NewProc("GetVersion")
)

const maxLog = 175000 // stay under tc's 200 KB read window

var (
	lk       sync.Mutex
	logH     uintptr
	logBytes int
	dropped  int
	t0       = time.Now()
)

func sz(s string) *byte { b := append([]byte(s), 0); return &b[0] }

func logOpen(path string) bool {
	h, _, _ := pCreateFileA.Call(uintptr(unsafe.Pointer(sz(path))),
		0x40000000, 3, 0, 2, 0x80, 0) // GENERIC_WRITE, SHARE_RW, CREATE_ALWAYS
	if h == ^uintptr(0) || h == 0 {
		e, _, _ := pGLE.Call()
		print("T28 LOGOPEN FAIL err=" + fmt.Sprint(e) + "\n")
		return false
	}
	logH = h
	return true
}

// lf writes one line to the log file (flushed immediately) and the console.
func lf(format string, args ...any) {
	s := fmt.Sprintf("[%7.2fs] ", time.Since(t0).Seconds()) + fmt.Sprintf(format, args...) + "\n"
	print(s)
	lk.Lock()
	defer lk.Unlock()
	if logH == 0 {
		return
	}
	if logBytes+len(s) > maxLog {
		dropped++
		if dropped != 1 && dropped%100 != 0 {
			return
		}
		s = fmt.Sprintf("... LOG CAP %d lines dropped ...\n", dropped)
	}
	var written uint32
	pWriteFile.Call(logH, uintptr(unsafe.Pointer(sz(s))), uintptr(len(s)),
		uintptr(unsafe.Pointer(&written)), 0)
	logBytes += int(written)
}

// io.Writer adapter so the standard library logger also lands in our file.
type logw struct{}

func (logw) Write(p []byte) (int, error) {
	s := string(p)
	for len(s) > 0 && s[len(s)-1] == '\n' {
		s = s[:len(s)-1]
	}
	lf("stdlog: %s", s)
	return len(p), nil
}

// tslog is what tsnet/tailscale logs through.
func tslog(format string, args ...any) {
	lf("TS "+format, args...)
}

func step(name string) func() {
	lf(">>> %s", name)
	return func() {}
}

// xsysProbe answers two questions by *calling* rather than by reading docs
// (rules.md D7/D8: "the export exists" != "the API works").
//
//  1. Does the patched x/sys loader now resolve non-kernel32 procs?
//     x/sys's loadLibraryEx used LoadLibraryExW, which Win9x exports as a
//     #120 stub, so every non-kernel32 DLL failed to load and the first
//     LazyProc.Addr() panicked "winapi error #120". fork#27 routes that case
//     to LoadLibraryA. Measured proof it was the loader and not missing APIs:
//     T26 recorded ws2_32!setsockopt as present, yet x/sys could not resolve it.
//
//  2. Win98's kernel32 export table lists a batch of W-suffixed entry points
//     that GetProcAddress returns addresses for. T26's address column showed
//     several of them sharing one address, 27 bytes apart -- which smells like
//     a shared #120 stub, but that is inference, not measurement. Call them and
//     read the errno. This decides how much of x/sys's W surface is dead and
//     therefore whether batch 3.1c (registry W->A) is worth doing.
func xsysProbe() {
	lf("--- xsysProbe: DLL loader + W-stub measurement ---")

	loaders := []struct{ dll, proc string }{
		{"ws2_32.dll", "setsockopt"},   // the proc that panicked at 13:00
		{"ws2_32.dll", "WSAIoctl"},     // magicsock/ioctl path
		{"iphlpapi.dll", "GetIfTable"}, // fork#25's MTU source
		{"iphlpapi.dll", "GetAdaptersAddresses"},
		{"advapi32.dll", "RegOpenKeyExW"}, // batch 3.1c candidate
		{"advapi32.dll", "RegQueryValueExW"},
		{"ole32.dll", "CLSIDFromString"}, // known #120 on call
		{"netapi32.dll", "NetUserGetInfo"},
		{"dnsapi.dll", "DnsQuery_A"},
		{"winhttp.dll", "WinHttpOpen"},
		{"userenv.dll", "GetUserProfileDirectoryA"},
		{"psapi.dll", "EnumProcessModules"},
	}
	for _, p := range loaders {
		func() {
			defer func() {
				if r := recover(); r != nil {
					lf("XSYS %-12s %-26s PANIC %v", p.dll, p.proc, r)
				}
			}()
			if e := windows.NewLazySystemDLL(p.dll).NewProc(p.proc).Find(); e != nil {
				lf("XSYS %-12s %-26s ERR %v", p.dll, p.proc, e)
			} else {
				lf("XSYS %-12s %-26s RESOLVED", p.dll, p.proc)
			}
		}()
	}

	// Raw W calls through the same kernel32 handle x/sys uses.
	buf := make([]uint16, 260)
	call := func(name string, a ...uintptr) uintptr {
		defer func() {
			if r := recover(); r != nil {
				lf("WSTUB %-22s PANIC %v", name, r)
			}
		}()
		pr := k32.NewProc(name)
		if e := pr.Find(); e != nil {
			lf("WSTUB %-22s NOTFOUND %v", name, e)
			return 0
		}
		r1, _, e1 := syscall.SyscallN(pr.Addr(), a...)
		lf("WSTUB %-22s ret=%d errno=%v", name, r1, e1)
		return r1
	}
	wide := func(s string) uintptr {
		p, err := syscall.UTF16PtrFromString(s)
		if err != nil {
			panic(err)
		}
		return uintptr(unsafe.Pointer(p))
	}
	bp := uintptr(unsafe.Pointer(&buf[0]))

	call("GetSystemDirectoryW", bp, uintptr(len(buf)))
	lf("  GetSystemDirectoryW wrote %q", syscall.UTF16ToString(buf))
	call("GetTempPathW", uintptr(len(buf)), bp)
	lf("  GetTempPathW wrote %q", syscall.UTF16ToString(buf))
	call("GetWindowsDirectoryW", bp, uintptr(len(buf)))
	lf("  GetWindowsDirectoryW wrote %q", syscall.UTF16ToString(buf))
	call("GetModuleFileNameW", 0xfffffffe, bp, uintptr(len(buf)))
	lf("  GetModuleFileNameW wrote %q", syscall.UTF16ToString(buf))
	call("GetModuleHandleW", wide("kernel32.dll"))
	call("LoadLibraryExW", wide("ws2_32.dll"), 0, 0)
	call("LoadLibraryW", wide("ws2_32.dll"))
	// Control: the A-side of the same jobs must still work.
	bufA := make([]byte, 260)
	bpa := uintptr(unsafe.Pointer(&bufA[0]))
	prA := k32.NewProc("GetSystemDirectoryA")
	if e := prA.Find(); e == nil {
		r1, _, e1 := syscall.SyscallN(prA.Addr(), bpa, uintptr(len(bufA)))
		lf("CTL  GetSystemDirectoryA    ret=%d errno=%v -> %q", r1, e1, zeroTerm(bufA))
	} else {
		lf("CTL  GetSystemDirectoryA    NOTFOUND %v", e)
	}
	lf("--- xsysProbe done ---")
}

// logStore wraps tsnet's state store and reports every read and write.
//
// Why: measured 2026-12-06 the state file gains a _machinekey but never a
// profile, its mtime never moves during a run, and tailscale logs no
// WriteState error -- which the source says should be impossible, because
// profileManager.setProfilePrefsNoPermCheck writes whenever profile.Key() !=
// "" and silently drops the prefs only when it is "". Reading the source
// cannot settle which branch runs, so watch the calls instead.
//
// Writes are logged in full. Reads are logged once per key plus every miss,
// because ReadState is polled and would otherwise drown the log.
type logStore struct {
	inner  ipn.StateStore
	seenR  map[ipn.StateKey]bool
	writes int
}

func (s *logStore) ReadState(id ipn.StateKey) ([]byte, error) {
	bs, err := s.inner.ReadState(id)
	if !s.seenR[id] || err != nil {
		s.seenR[id] = true
		lf("STORE READ  %-34s -> %d bytes err=%v", string(id), len(bs), err)
	}
	return bs, err
}

func (s *logStore) WriteState(id ipn.StateKey, bs []byte) error {
	s.writes++
	lf("STORE WRITE #%d %-30s <- %d bytes", s.writes, string(id), len(bs))
	err := s.inner.WriteState(id, bs)
	lf("STORE WRITE #%d   done err=%v", s.writes, err)
	return err
}

// atomicfileRoundTrip exercises the exact path tailscale's state store uses:
// atomicfile.WriteFile -> os.CreateTemp -> write -> Sync -> Rename over an
// ALREADY-EXISTING destination.
//
// Why: measured 2026-12-06, c:\tsnet-recon\tailscaled.state stayed 119 bytes
// with a STALE mtime (13:48:28) across three separate runs, and every run
// logged "profile not found" and minted a fresh node key. So either the write
// is not landing, or it is landing somewhere else. This isolates that question
// from tailscale entirely: three writes to one path, each read straight back.
// If the 2nd/3rd come back as stale content, Rename-over-existing is the bug.
func atomicfileRoundTrip(dir string) {
	p := dir + "\\af-rt.txt"
	for i, s := range []string{"write-0", "write-1-MUST-WIN", "write-2-MUST-WIN"} {
		if err := atomicfile.WriteFile(p, []byte(s), 0o600); err != nil {
			lf("AFRT write %d ERR %v", i, err)
			continue
		}
		bs, rerr := os.ReadFile(p)
		if rerr != nil {
			lf("AFRT read %d ERR %v", i, rerr)
			continue
		}
		verdict := "FAIL"
		if string(bs) == s {
			verdict = "PASS"
		}
		lf("AFRT %s write %d: file=%q want=%q", verdict, i, string(bs), s)
	}
}

// dumpStateFile prints the state store's bytes. It is JSON (FileStore caches a
// map[stateKey][]byte and json.MarshalIndent's it), so it is safe to log as
// text and it answers "is the profile in there?" outright.
func dumpStateFile(path string) {
	bs, err := os.ReadFile(path)
	if err != nil {
		lf("STATEFILE CONTENT ERR %v", err)
		return
	}
	lf("STATEFILE CONTENT (%d bytes): %s", len(bs), string(bs))
}

// logStateDir reports what is actually on disk in the state directory.
//
// Why raw Win32: Go's os.ReadDir returned #5 ERROR_ACCESS_DENIED on the
// directory itself (measured twice), which tells us nothing. FindFirstFileA
// is the ANSI path the rest of the port uses and it works.
func logStateDir(dir string) {
	pat := dir + "\\*"
	findFirst := k32.NewProc("FindFirstFileA")
	findNext := k32.NewProc("FindNextFileA")
	findClose := k32.NewProc("FindClose")
	if e := findFirst.Find(); e != nil {
		lf("STATEDIR %-22s FindFirstFileA NOTFOUND %v", dir, e)
		return
	}
	// WIN32_FIND_DATAA on 386:
	//   off  0  dwFileAttributes   (4)
	//   off  4  ftCreationTime     (8)
	//   off 12  ftLastAccessTime   (8)
	//   off 20  ftLastWriteTime    (8)
	//   off 28  nFileSizeHigh      (4)
	//   off 32  nFileSizeLow       (4)
	//   off 36  dwReserved0        (4)
	//   off 40  dwReserved1        (4)
	//   off 44  cFileName[260]
	//   off 304 cAlternateFileName[14]
	// BUG FIX 2026-12-06: the first version read offName-8/offName-4, i.e.
	// dwReserved0/1, and so printed size=0 for every file -- including one
	// os.Stat measured at 119 bytes in the same run. Size lives 16/12 bytes
	// before the name, not 8/4.
	const offName = 44
	const offSizeHi = offName - 16
	const offSizeLo = offName - 12
	fd := make([]byte, offName+260+14+8)
	h, _, errno := syscall.SyscallN(findFirst.Addr(), uintptr(unsafe.Pointer(sz(pat))),
		uintptr(unsafe.Pointer(&fd[0])))
	if h == ^uintptr(0) || h == 0 {
		lf("STATEDIR %-22s FindFirstFileA errno=%v", dir, errno)
		return
	}
	for {
		n := 0
		for fd[offName+n] != 0 {
			n++
		}
		name := string(fd[offName : offName+n])
		if name != "." && name != ".." {
			// nFileSizeHigh is the HIGH dword: shift it, do not shift the low one.
			// BUG FIX 2 (2026-12-06): the previous version computed
			// ls<<32|hs, which printed 511101108224 for a file os.Stat put at
			// 119 bytes (119<<32) and 68719476736 for a 16-byte file (16<<32).
			// The offsets were right; the assembly was backwards.
			hs := binary.LittleEndian.Uint32(fd[offSizeHi:])
			ls := binary.LittleEndian.Uint32(fd[offSizeLo:])
			lf("STATEDIR   %-20s size=%d attrs=%#x",
				name, uint64(hs)<<32|uint64(ls), binary.LittleEndian.Uint32(fd[0:4]))
		}
		var next uintptr
		next, _, _ = syscall.SyscallN(findNext.Addr(), h, uintptr(unsafe.Pointer(&fd[0])))
		if next == 0 {
			break
		}
	}
	findClose.Call(h)
}

// hasTailnetAddr reports whether the node has a usable IPv4 Tailscale address.
//
// BUG FIX 2026-12-06: both callers tested `strings.Contains(s, "invalid")`
// against safeAddrs' "v4/v6" string. Win9x has no IPv6, so v6 is permanently
// "invalid IP" and the test was true forever -- serveGateF would spin for 200 s
// and then SKIP, and the approval loop would spin for its whole 25-minute
// window. Test the v4 half only.
func hasTailnetAddr(s string) bool {
	v4 := strings.SplitN(s, "/", 2)[0]
	return v4 != "" && !strings.Contains(v4, "invalid")
}

// serveGateF starts the Gate F listener and waits for one real connection
// from anywhere on the tailnet, then exits.
//
// Gate E proved the node gets a Tailscale address. This proves the last
// unproven hop: application bytes actually crossing the tunnel. The guest
// serves a canned HTTP response; the human curls it from any machine already
// on the tailnet, so nothing has to be installed on either end.
func serveGateF(ts *tsnet.Server) {
	ip := ""
	for i := 0; i < 40; i++ {
		ip = safeAddrs(ts)
		if hasTailnetAddr(ip) {
			break
		}
		if i%6 == 0 {
			lf("GATE-F waiting for the node address (%s)", ip)
		}
		time.Sleep(5 * time.Second)
	}
	if !hasTailnetAddr(ip) {
		lf("GATE-F SKIP: node has no tailnet address yet (%s)", ip)
		return
	}
	lf("GATE-F node address = %s", ip)

	// ts.Listen did NOT return on the 2026-12-06 15:51 run: "GATE-F node
	// address" printed, "GATE-F LISTENING" never did, and the client kept
	// running (DERP keepalives through t+102s). Reading tsnet's source rules
	// out the obvious suspects -- resolveListenAddr is pure parsing,
	// Start() returns immediately when already started, s.Tun is nil so the
	// gVisor branch is skipped, and registerListener is pure in-memory.
	// So: run it on a goroutine with a deadline and say which call never
	// comes back, instead of hanging silently.
	type listenResult struct {
		ln  net.Listener
		err error
	}
	resCh := make(chan listenResult, 1)
	go func() {
		lf("GATE-F entering ts.Listen(\"tcp\", \":80\")")
		l, e := ts.Listen("tcp", ":80")
		lf("GATE-F ts.Listen RETURNED err=%v", e)
		resCh <- listenResult{ln: l, err: e}
	}()
	var res listenResult
	select {
	case res = <-resCh:
	case <-time.After(60 * time.Second):
		lf("GATE-F FAIL: ts.Listen did not return within 60s — this is the Gate F blocker")
		return
	}
	if res.err != nil {
		lf("GATE-F Listen ERR %v", res.err)
		return
	}
	ln := res.ln
	lf("GATE-F LISTENING on tcp/%v - try: curl http://%s/", ln.Addr(), strings.SplitN(ip, "/", 2)[0])

	seen := make(chan string, 16)
	go func() {
		n := 0
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				lf("GATE-F Accept ended after %d conns: %v", n, aerr)
				return
			}
			n++
			remote := c.RemoteAddr().String()
			lf("GATE-F ACCEPT #%d from %s (local %s)", n, remote, c.LocalAddr())
			seen <- remote

			body := "hello from windows 98 se over tailscale\r\n"
			resp := "HTTP/1.1 200 OK\r\n" +
				"Content-Type: text/plain\r\n" +
				"Content-Length: " + fmt.Sprint(len(body)) + "\r\n" +
				"Connection: close\r\n\r\n" + body
			cw, werr := io.WriteString(c, resp)
			lf("GATE-F wrote %d/%d bytes err=%v", cw, len(resp), werr)
			c.Close()
			lf("GATE-F connection #%d closed", n)
		}
	}()

	select {
	case r := <-seen:
		lf("*** GATE-F PASS: first connection from %s ***", r)
		time.Sleep(45 * time.Second) // let a human poke it a few more times
	case <-time.After(12 * time.Minute):
		lf("GATE-F no connection within 12 minutes")
	}
}

// safeAddrs calls tsnet's TailscaleIPs and reports a hard death instead of
// taking the whole probe down with it.
func safeAddrs(ts *tsnet.Server) string {
	defer func() {
		if r := recover(); r != nil {
			lf("TailscaleIPs PANIC %v", r)
		}
	}()
	a, b := ts.TailscaleIPs()
	return a.String() + "/" + b.String()
}

func zeroTerm(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func main() {
	if !logOpen("c:\\t28log.txt") {
		print("T28 ABORT: no log file\n")
		return
	}
	lf("T28 TSNET RECON START")
	lf("goversion=%s goos=%s goarch=%s numcpu=%d", runtime.Version(), runtime.GOOS, runtime.GOARCH, runtime.NumCPU())
	// Raw GetVersion (Win9x-style) for context.
	v, _, _ := pGetVersion.Call()
	lf("GetVersion raw=%#x (low byte=minor, next=major&0x0f on 9x)", v)

	// Watchdog: guarantees we exit and let tc run, whatever tsnet does.
	// Must outlive the 25-minute await-approval deadline further down, or it
	// kills the process in the middle of the very window it exists to protect
	// (this was a 560 s watchdog against a 25 min window -- caught before
	// burning a VM cycle on it).
	watch := time.AfterFunc(28*time.Minute, func() {
		lf("WATCHDOG 28m FIRE — exiting so tc can upload")
		pCloseHandle.Call(logH)
		syscall.Exit(4)
	})
	_ = watch

	// ---- environment facts tsnet will depend on
	if ex, err := os.Executable(); err != nil {
		lf("os.Executable ERR %v", err)
	} else {
		lf("os.Executable = %s", ex)
	}
	if hn, err := os.Hostname(); err != nil {
		lf("os.Hostname ERR %v", err)
	} else {
		lf("os.Hostname = %s", hn)
	}
	// tsnet calls UserConfigDir only when Dir is empty; we set Dir, but the
	// result is useful for the 3.1 stub list either way.
	if cd, err := os.UserConfigDir(); err != nil {
		lf("os.UserConfigDir ERR %v", err)
	} else {
		lf("os.UserConfigDir = %s", cd)
	}
	if wd, err := os.Getwd(); err != nil {
		lf("os.Getwd ERR %v", err)
	} else {
		lf("os.Getwd = %s", wd)
	}
	// Interface view from Go's own net package (fork returns ENOSYS on 98 —
	// confirm, because tailscale's behaviour depends on it).
	if ifs, err := net.Interfaces(); err != nil {
		lf("net.Interfaces ERR %v (len=%d)", err, len(ifs))
	} else {
		lf("net.Interfaces OK count=%d", len(ifs))
	}
	if ips, err := net.InterfaceAddrs(); err != nil {
		lf("net.InterfaceAddrs ERR %v", err)
	} else {
		lf("net.InterfaceAddrs OK count=%d", len(ips))
	}
	if addrs, err := net.LookupHost("controlplane.tailscale.com"); err != nil {
		lf("LookupHost(controlplane) ERR %v", err)
	} else if len(addrs) > 0 {
		lf("LookupHost(controlplane) = %s (%d addrs)", addrs[0], len(addrs))
	}

	// ---- x/sys loader + Win9x "W-stub" measurement (batch 3.1d)
	xsysProbe()

	// ---- the actual client
	stateDir := "c:\\tsnet-recon"
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		lf("MkdirAll(%s) ERR %v", stateDir, err)
	} else {
		lf("MkdirAll(%s) OK", stateDir)
	}
	// BEFORE starting: does the previous run's node key survive on disk? This
	// is the "profile not found" question from the 13:55 run.
	logStateDir(stateDir)
	statePath := stateDir + "\\tailscaled.state"
	if fi, err := os.Stat(statePath); err != nil {
		lf("STATEFILE tailscaled.state ERR %v", err)
	} else {
		lf("STATEFILE tailscaled.state OK %d bytes mtime=%v", fi.Size(), fi.ModTime())
	}
	dumpStateFile(statePath)
	atomicfileRoundTrip(stateDir)

	// Watch the state store rather than infer from the file.
	st, serr := store.NewFileStore(tslog, stateDir+"\\tailscaled.state")
	if serr != nil {
		lf("NewFileStore ERR %v", serr)
	}

	// Path 3 (docs/19): attach the REAL Neo virtual adapter as the tun.Device
	// instead of letting tsnet fall back to its no-op TUN. Failure is deliberately
	// non-fatal — a missing/broken adapter must not take down the Gate E path,
	// which reaches the control plane over MagicSock independently of the TUN.
	var neoTun tun.Device
	if nd, nerr := neotun.OpenNeo(); nerr == nil {
		neoTun = nd
		lf("Neo virtual adapter OPENED - using it as tun.Device")
	} else {
		lf("Neo virtual adapter UNAVAILABLE (%v) - falling back to tsnet default", nerr)
	}

	ts := &tsnet.Server{
		Dir:      stateDir,
		Hostname: "TS98-1",
		Logf:     tslog,
		UserLogf: tslog,
		Store:    &logStore{inner: st, seenR: map[ipn.StateKey]bool{}},
		Tun:      neoTun,
		// AuthKey deliberately empty: we want the NeedsLogin -> interactive
		// login path, which still performs a real control-plane request.
	}
	lf("calling ts.Start() (no auth key)")
	tStart := time.Now()
	err := ts.Start()
	lf("ts.Start() returned err=%v elapsed=%v", err, time.Since(tStart).Round(time.Millisecond))

	// Guarded: the 2026-12-06 13:19 run went silent right here (no further
	// log line and no Go panic in C:\THROW.TXT, yet command.com still got as
	// far as tc), i.e. something in this call died hard instead of returning
	// an error. Log the step and recover, so the next run says which.
	lf(">> about to call ts.TailscaleIPs()")
	lf("TailscaleIPs: v4=%v v6=%v", safeAddrs(ts), safeAddrs(ts))
	lf(">> TailscaleIPs survived")

	// Stay alive. Batch 3.2 needs a HUMAN to click the auth URL, and the
	// node's identity lives only in this process: measured 2026-12-06, every
	// run minted a *different* node key ("profile not found" at startup --
	// the state file is not surviving between runs), so an approval given
	// after we exit lands on a node that no longer exists. Keeping the client
	// connected until the approval lands is what makes Gate E observable.
	// ---- GATE F: serve a fixed response over the tailnet -------------
	//
	// Gate E proved the node gets an address. Gate F proves application bytes
	// actually cross the tunnel. The guest serves a canned HTTP response on
	// port 80; the human curls http://100.119.199.51/ from any machine already
	// on the tailnet. No host-side installs needed on either end.
	serveGateF(ts)

	// WAIT FOR A HUMAN TO APPROVE, THEN EXIT PROMPTLY.
	//
	// Why this is the fix and not a workaround (traced through the source and
	// then measured with the logStore wrapper, 2026-12-06):
	//
	//   profileManager.SetPrefs only takes its full path when the prefs carry
	//   a valid Persist -- i.e. Persist.NodeID != "" AND
	//   Persist.UserProfile().LoginName() != "". Both are filled in from the
	//   CONTROL PLANE's registration response / netmap (direct.go:872 and
	//   direct.go:1254), which only happen once the node is AUTHORIZED.
	//   Until then the profile's Key is "", and
	//   setProfilePrefsNoPermCheck silently drops the prefs:
	//         if profile.Key() != "" { write } else if !isCurrent { error }
	//   Measured: ZERO store writes in a whole pre-authorization run.
	//
	// So "the node key is not being persisted" is NOT a Win9x bug and not a
	// bug at all -- the profile is written only after approval, on every OS.
	// The earlier failures were purely that the client had already exited when
	// the approval was clicked, so the approval landed on a node whose key was
	// never written down.
	//
	// Keeping the process alive across the approval therefore fixes it AND
	// self-heals: once authorized, control sends the netmap, Persist fills in,
	// setProfilePrefs generates the ID+Key (profiles.go: "Generate an ID and
	// [ipn.StateKey] now that we have the node info") and the profile is saved.
	// Every later run then reuses the same node key.
	deadline := time.Now().Add(25 * time.Minute)
	authorized := false
	for i := 0; time.Now().Before(deadline); i++ {
		time.Sleep(10 * time.Second)
		ips := safeAddrs(ts)
		if !hasTailnetAddr(ips) {
			if i%6 == 0 {
				lf("AWAIT-APPROVAL poll %d: TailscaleIPs %s (giving up in %v)",
					i, ips, time.Until(deadline).Round(time.Minute))
			}
			continue
		}
		lf("GATE-E AUTHORIZED: TailscaleIPs %s (after %d polls)", ips, i)
		authorized = true
		time.Sleep(20 * time.Second) // let the map arrive and the profile persist
		break
	}
	if !authorized {
		lf("GATE-E NOT authorized within the window; TailscaleIPs %s", safeAddrs(ts))
	}

	// What did the state dir end up with? (file I/O evidence: logpolicy conf,
	// filch log, state file)
	if ents, err := os.ReadDir(stateDir); err != nil {
		lf("ReadDir(%s) ERR %v", stateDir, err)
	} else {
		for _, e := range ents {
			info, ierr := e.Info()
			if ierr == nil {
				lf("  state file %s %d bytes", e.Name(), info.Size())
			} else {
				lf("  state file %s (info err %v)", e.Name(), ierr)
			}
		}
	}

	// AFTER: what did the run write?
	logStateDir(stateDir)

	lf("T28 DONE (leaving tsnet up; process exit will tear it down)")
	lf("bytes_logged=%d dropped=%d", logBytes, dropped)
	pCloseHandle.Call(logH)
	syscall.Exit(0)
}
