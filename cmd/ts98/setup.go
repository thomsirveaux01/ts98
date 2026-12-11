// cmd/ts98/setup.go — `ts98 setup`: authenticate, then make the adapter a real
// tailnet interface.
//
// WHAT THIS IS FOR. Before setup, the ts98 adapter is a device with a driver and
// no identity: it exists in the Network applet, TCP/IP is bound to it, and it has
// no address, so nothing can reach the machine over it and the machine cannot
// reach anything over it. setup does the two things a person would otherwise do
// by hand — register the node with the tailnet, then put the node's tailnet
// address on the adapter — in one command, on the machine, once.
//
// THE TARGET FLOW (human decisions, 2026-12-10; build to these, do not relitigate):
//
//  1. copy one folder onto the machine -- ts98min.sys, ts98min.inf, ts98.exe,
//     ROOTS.PEM, notices
//  2. install the adapter -- the one genuinely GUI step today
//  3. ts98 setup -- this command: auth, then the address
//  4. reboot -- setup does it, "for good measure"
//  5. ts98 up -tun -- the node, on the adapter
//
// AUTH IS URL-PRIMARY, AUTH-KEY IS THE FALLBACK. This is the opposite of the
// headless-first ordering these docs carried earlier, and it is deliberate: the
// person installing this has a browser and should be able to click a link. The
// TS_AUTHKEY environment variable remains for the box with nobody at the
// keyboard, and it wins when it is set, because asking a human to authenticate a
// node that already has credentials is worse than the reverse.
//
// WHY THE MASK IS 255.192.0.0 AND NOT A /24. Tailscale hands out 100.64.0.0/10.
// With a /24 the adapter only believes it owns its own little subnet, so 98 has no
// route for any other peer and sends it to a default gateway that must not exist
// (SLiRP keeps the default route — it is the box's only way to the control plane).
// A /10 makes the whole tailnet on-link, so no route and no gateway is needed.
// Measured 2026-12-10: with 255.192.0.0 UDP flows in both directions; with /24
// nothing off the adapter's own subnet was reachable. See docs/20 §10.22 and the
// "still owed" item in rules.md.
//
// WHY SETUP DOES NOT TOUCH THE TUNNEL. It opens no device handle and starts no
// node: it authenticates, writes the registry, and leaves. That keeps it usable
// while `ts98 up` is not running, and keeps a failed setup from leaving a
// half-running node holding the state directory.
//
// WIN9X RULES THIS FILE RUNS UNDER: no O_APPEND (the log writer appends with
// open + Seek(0, END); see logLine and the long comment at the top of cmdUp in
// main.go), no W-form APIs, no ntdll. The reboot is
// ExitWindowsEx from user32 — there is no W variant to get wrong, and the
// NT-only InitiateSystemShutdown is not used.
package main

import (
	"context"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"ts98/internal/netconf"
	"ts98/internal/tsconf"
	"ts98/internal/uplog"

	"tailscale.com/ipn"
	"tailscale.com/tsnet"
)

const (
	// defaultMask is the /10 covering Tailscale's CGNAT range. See the header.
	defaultMask = "255.192.0.0"
	// defaultAuthWait bounds how long setup waits for a human to click a link.
	// Nine minutes: long enough to find a browser on another machine and type in
	// a long URL by hand, short enough that a forgotten setup does not sit there
	// forever holding the state directory.
	defaultAuthWait = 9 * time.Minute
)

// cmdSetup registers this node and puts its tailnet address on the ts98
// adapter. It used to be a two-line wrapper whose only job was to close the
// log before os.Exit -- main() ends in os.Exit, which does NOT run deferred
// calls, and FAT writes a file’s size when the handle closes, so a log left
// open read back as 0 bytes even though every line was written. That is now
// structural rather than something each subcommand has to remember: the log
// writer never holds a handle (see logLine in main.go), so there is nothing
// left to close and the wrapper went away with it.
func cmdSetup(args []string) int {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	dir := fs.String("state", defaultStateDir, "state directory (node key lives here)")
	host := fs.String("hostname", "TS98-1", "tailnet hostname")
	logPath := fs.String("log", "c:\\ts98\\setup.log", "log file")
	logMaxKB := fs.Int("log-max-kb", int(uplog.DefaultMaxBytes/1024),
		"truncate the log once it exceeds this many KiB (0 = unlimited)")
	mask := fs.String("mask", defaultMask, "subnet mask to write (why /10: see setup.go header)")
	force := fs.Bool("force", false, "override netconf's collision and address guards (read the audit first)")
	noReboot := fs.Bool("no-reboot", false, "do not reboot at the end")
	rebootDelay := fs.Int("reboot-delay", 20, "seconds to wait before rebooting, so output can be read")
	authWait := fs.Int("auth-wait", int(defaultAuthWait/time.Second), "seconds to wait for interactive login")
	popup := fs.Bool("popup", false, "also show the auth URL in a dialog box (see showAuthPopup)")
	cfgPath := fs.String("cfg", tsconf.DefaultPath, "per-machine settings file to write (see internal/tsconf)")
	fs.Parse(args)

	if err := uplog.SetDest(*logPath); err != nil {
		fmt.Println("log file unavailable:", err)
	}
	uplog.SetMaxBytes(int64(*logMaxKB) * 1024)

	// Same precedence as `up`: an explicit -hostname outranks the CFG file, which
	// outranks the default. So re-running setup on a machine that already has one
	// keeps that name unless told otherwise, and re-running it WITH a name
	// overwrites the file (below) -- which is how a node gets renamed.
	ncfg := tsconf.Load(*cfgPath)
	hostVal, hostSrc := tsconf.Resolve(fs, "hostname", *host, tsconf.Hostname, ncfg)
	dirVal, dirSrc := tsconf.Resolve(fs, "state", *dir, tsconf.State, ncfg)
	*host, *dir = hostVal, dirVal

	say("=== ts98 setup ===")
	say(rootsNote)
	say("state=" + *dir + "  (" + dirSrc + ")")
	say("hostname=" + *host + "  (" + hostSrc + ")")
	say("mask=" + *mask)
	hostName = *host

	// ---- 1. authenticate ---------------------------------------------------
	//
	// Two paths, and the environment variable is the one that wins when present.
	authKey := strings.TrimSpace(os.Getenv("TS_AUTHKEY"))
	if authKey != "" {
		say("auth: TS_AUTHKEY is set -- using it, no browser needed")
	} else {
		say("auth: no TS_AUTHKEY -- using the interactive login URL")
	}

	srv := &tsnet.Server{
		Dir:      *dir,
		Hostname: *host,
		AuthKey:  authKey,
		Logf:     func(f string, a ...interface{}) { say("tsnet: " + fmt.Sprintf(f, a...)) },
	}
	// Start(), not Up(): Start brings the backend up and begins login; Up would
	// block until Running and throw the notifications away -- and the notification
	// carrying BrowseToURL IS the interactive auth path, so we have to watch the
	// bus ourselves. Start is also what LocalClient calls, so calling it first is
	// harmless and makes the intent legible.
	if err := srv.Start(); err != nil {
		say("SETUP FAILED: tsnet.Start: " + err.Error())
		return 1
	}
	lc, err := srv.LocalClient()
	if err != nil {
		say("SETUP FAILED: LocalClient: " + err.Error())
		return 1
	}

	wait := time.Duration(*authWait) * time.Second
	if wait <= 0 {
		wait = defaultAuthWait
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()

	w, err := lc.WatchIPNBus(ctx, ipn.NotifyInitialState)
	if err != nil {
		say("SETUP FAILED: WatchIPNBus: " + err.Error())
		return 1
	}
	defer w.Close()

	shown := ""
	deadline := time.Now().Add(wait)
	say("waiting up to " + wait.String() + " for the node to register...")

	// The link goes up ONCE and then the console is silent for minutes while a
	// person reads a ~100-character URL off a 300 MHz screen and retypes it on
	// another machine. By the time they look back, the URL has scrolled. So it is
	// repeated on a timer until someone authenticates.
	//
	// The repeat writes through say() like everything else. say() has no lock: a
	// line could interleave with one from the main goroutine. That costs a
	// garbled log line and nothing else, which is cheaper than threading a mutex
	// through every say() call in the file.
	urlMu := &sync.Mutex{}
	currentURL := ""
	// stopNag is idempotent and is CALLED, not left to the defer. Closing it only
	// at function return meant the "still waiting to be authenticated" repeat kept
	// printing after auth succeeded and through the reboot countdown, which makes a
	// successful setup read as a failing one (observed on guest 2, 2026-12-10).
	nagDone := make(chan struct{})
	var closeNag sync.Once
	stopNag := func() { closeNag.Do(func() { close(nagDone) }) }
	defer stopNag()
	go func() {
		t := time.NewTicker(nagEvery)
		defer t.Stop()
		for {
			select {
			case <-nagDone:
				return
			case <-t.C:
				urlMu.Lock()
				u := currentURL
				urlMu.Unlock()
				if u != "" {
					say("still waiting to be authenticated -- open this on ANOTHER machine:")
					say("  " + u)
				}
			}
		}
	}()
auth:
	for {
		n, err := w.Next()
		if err != nil {
			say("SETUP FAILED: watching the backend: " + err.Error())
			if time.Now().After(deadline) {
				say("(the wait expired before anyone authenticated)")
			}
			return 1
		}
		if n.ErrMessage != nil {
			say("SETUP FAILED: backend: " + *n.ErrMessage)
			return 1
		}
		if u := n.BrowseToURL; u != nil && *u != "" && *u != shown {
			shown = *u
			urlMu.Lock()
			currentURL = *u
			urlMu.Unlock()
			printAuthURL(*u, *popup, filepath.Join(filepath.Dir(*logPath), authURLFileName))
		}
		if n.State != nil {
			say("state: " + (*n.State).String())
			switch *n.State {
			case ipn.Running:
				say("registered and running")
				break auth
			case ipn.NeedsMachineAuth:
				say("NOTE: this tailnet requires a machine key approval. An administrator")
				say("      must approve this node in the admin console before setup can finish.")
			}
		}
	}
	// Authenticated. The repeat has nothing left to say from here; the rest of
	// setup (address write, read-back, reboot countdown) must not be interleaved
	// with a stale "still waiting" line.
	stopNag()

	// Our own address. srv.TailscaleIPs() and nothing else: ipnstate.Self.Addrs is
	// endpoint AddrPorts, and reading it as the tailnet IP produced a wrong answer
	// once already (docs/17 §8).
	ip4, ip6 := srv.TailscaleIPs()
	if !ip4.IsValid() {
		say("SETUP FAILED: the node is Running but has no IPv4 tailnet address")
		if !ip6.IsValid() {
			say("  (and no IPv6 one either -- the ts98 adapter is IPv4-only, so this node")
			say("   cannot be configured onto it; check the tailnet's address assignment)")
		}
		return 1
	}
	say("tailnet IPv4=" + ip4.String())
	if ip6.IsValid() {
		say("tailnet IPv6=" + ip6.String() + " (not configured: 98 has no IPv6)")
	}

	// ---- 2. put that address on the adapter --------------------------------
	if _, bits, err := parseMask(*mask); err != nil {
		say("SETUP FAILED: -mask " + err.Error())
		return 1
	} else {
		say(fmt.Sprintf("mask %s accepted as /%d", *mask, bits))
	}
	t, err := netconf.Apply(ip4.String(), *mask, *force,
		func(f string, a ...interface{}) { say(fmt.Sprintf(f, a...)) })
	if err != nil {
		say("SETUP FAILED: configuring the adapter: " + err.Error())
		if t != nil {
			say("  target was " + t.KeyPath)
		}
		return 1
	}
	// Read it back through a fresh handle. Set() already does this internally;
	// doing it again here is cheap and means the line below is an observation
	// rather than a restatement of what we asked for.
	curIP, curMask, err := t.Read()
	if err != nil {
		say("SETUP FAILED: could not read the key back after writing it: " + err.Error())
		return 1
	}
	if curIP != ip4.String() || curMask != *mask {
		say(fmt.Sprintf("SETUP FAILED: after writing, %s reads %s/%s, not %s/%s",
			t.KeyPath, curIP, curMask, ip4.String(), *mask))
		return 1
	}
	say(fmt.Sprintf("adapter configured: %s = %s/%s", t.KeyPath, curIP, curMask))

	// The registry is a claim; the stack is the fact. OnStack answers for the stack
	// as it is RIGHT NOW, which before a reboot is usually still the old address --
	// so this reports, it does not gate. A reboot is in the flow either way
	// (human decision 2026-12-10), which is exactly why "does a registry address
	// change need a rebind, or a reboot?" stopped being load-bearing.
	if found, iface, mac, oerr := netconf.OnStack(ip4.String()); oerr != nil {
		say("verify: OnStack failed: " + oerr.Error())
	} else if found {
		say(fmt.Sprintf("verify: %s is LIVE on interface %s (mac %s)", ip4, iface, mac))
	} else {
		say("verify: " + ip4.String() + " is in the registry but not yet live on any")
		say("        interface -- expected until the adapter is re-read, i.e. after reboot")
	}

	// ---- 2b. record this machine's identity -------------------------------
	//
	// Written only after the things it describes have actually succeeded -- an
	// auth that completed and an adapter address that read back. A CFG written
	// earlier would claim an identity for a machine that has neither.
	cfgVals := map[string]string{tsconf.Hostname: *host, tsconf.State: *dir, tsconf.Mask: *mask}
	if err := tsconf.Write(*cfgPath, cfgVals); err != nil {
		// Loud, and deliberately NOT fatal. This node is authenticated and its
		// adapter is configured; discarding both because a text file failed would
		// turn a working machine into a broken one. `up` still runs here, it just
		// falls back to the default hostname -- and says so on its first line.
		say("WARNING: could not write " + *cfgPath + ": " + err.Error())
		say("         `up` will fall back to the default hostname on this machine.")
		say("         To fix it once the file system is sane again, re-run:")
		say("             ts98 setup -hostname " + *host + " -no-reboot")
	} else if back := tsconf.Load(*cfgPath); back.Get(tsconf.Hostname) != *host {
		// Read it back through a fresh parse, the same way every other write in
		// this command is verified. FAT records a size on close, and a CFG that
		// silently wrote 0 bytes would otherwise be discovered on next boot.
		say(fmt.Sprintf("WARNING: %s was written but reads back as hostname=%q, not %s",
			*cfgPath, back.Get(tsconf.Hostname), *host))
		say("         Check the file by hand before rebooting.")
	} else {
		say("recorded in " + *cfgPath + ": hostname=" + *host +
			" state=" + *dir + " mask=" + *mask)
		say("  from here on `ts98 up -tun` needs no hostname on this machine")
	}

	// ---- 2c. give this machine its own station address ---------------------
	//
	// The driver ships with one built-in MAC, so until now every ts98 machine
	// has been 02-54-39-38-00-01. Harmless while each guest is its own L2 island
	// (the client strips and rebuilds L2 per guest, so the station address never
	// crosses the tunnel), and wrong the moment two of them share a real LAN --
	// which is the product. So setup assigns one here: generate, write it to the
	// adapter's registry key, and let the reboot at the end of this command be
	// what makes the driver read it.
	//
	// Anything already in the key is left alone, including an address a person
	// typed into the adapter's Advanced page: that value is theirs. Only the
	// built-in default, or no value at all, counts as unprovisioned.
	//
	// Not fatal when it cannot write. A shared default address is a correctness
	// gap on a multi-machine LAN, not a reason to fail a setup that authenticated
	// and configured its adapter -- but it is said out loud, every time.
	macInst, _, macNow, macErr := netconf.AdapterMac()
	switch {
	case macErr != nil:
		say("mac: " + macErr.Error())
		say("     leaving the adapter address alone")
	case macNow == "" || netconf.IsDefaultMac(macNow):
		m, merr := netconf.NewLocalMac()
		if merr != nil {
			say("mac: " + merr.Error() + " -- leaving the adapter address alone")
			break
		}
		want := netconf.FormatMac(m)
		inst, old, werr := netconf.SetAdapterMac(want)
		if werr != nil {
			say("mac: " + werr.Error())
			say("     the adapter keeps " + macNow + ": this node works, it just shares")
			say("     an address with every other unprovisioned ts98 machine")
			break
		}
		if old == "" {
			old = "(none)"
		}
		say("mac: Class\\Net\\" + inst + " " + old + " -> " + want)
		say("     the driver reads it the next time the adapter initialises, which is")
		say("     the reboot below. `ts98 up` prints the address the driver reports,")
		say("     with where it came from -- that line is the proof this took effect.")
	default:
		say("mac: Class\\Net\\" + macInst + " already carries " + macNow + " -- left alone")
	}

	// ---- 3. finish ---------------------------------------------------------
	if *noReboot {
		// Close the backend so a -no-reboot setup does not leave a node holding
		// the state directory that `ts98 up` is about to want.
		say("closing the node (--no-reboot)")
		srv.Close()
		say("=== setup complete, no reboot requested ===")
		say("next: ts98 up -tun")
		return 0
	}

	say("=== setup complete ===")
	say("The adapter's address is written. It takes effect when the adapter is")
	say("re-read, so the next step is a reboot.")
	if *rebootDelay > 0 {
		say(fmt.Sprintf("rebooting in %d seconds -- press Ctrl+C now to stop that", *rebootDelay))
		for i := *rebootDelay; i > 0; i-- {
			say(fmt.Sprintf("  %d", i))
			time.Sleep(time.Second)
		}
	}
	say("rebooting now")
	// Nothing to flush or close: the log writer closed the file after every
	// line, so ExitWindowsEx cannot cut off a write or leave a 0-byte entry.
	if err := reboot(); err != nil {
		say("REBOOT FAILED: " + err.Error())
		say("Reboot the machine by hand before running `ts98 up -tun`.")
		return 1
	}
	// ExitWindowsEx returns only if the shutdown was aborted.
	return 0
}

// authURLFileName and nagEvery: the link is also written to a file (8.3-clean,
// beside the log) so it can be opened or copied without reading the screen, and
// repeated on this interval while setup waits.
const (
	authURLFileName = "AUTHURL.TXT"
	nagEvery        = 75 * time.Second
)

// printAuthURL makes the link impossible to miss, because on this platform it is
// the whole interactive auth path -- and because the link is NOT for this
// machine.
//
// DO NOT HAND THE URL TO THIS MACHINE'S BROWSER, and there is deliberately no
// code path here that would. Windows 98 ships IE 5.5 with a CryptoAPI stack that
// cannot negotiate modern TLS or validate a current CA chain; the human
// confirmed on 2026-12-10 that the login site will not load or authenticate
// there. An earlier version had an opt-in -browser flag that called
// ShellExecuteA; it could only ever produce a browser error page on a box that
// takes minutes to start a browser, so it is deleted rather than defaulted off.
// The flow is: read the URL here, open it on any other device, come back. setup
// waits, and nothing here needs to be pressed.
func printAuthURL(u string, popup bool, urlPath string) {
	bar := strings.Repeat("=", 76)
	say("")
	say(bar)
	say("  AUTHENTICATE THIS NODE -- open this link on ANOTHER device")
	say("  (this machine's own browser cannot load the site)")
	say(bar)
	say("")
	say(u)
	say("")
	if p := writeAuthURLFile(u, urlPath); p != "" {
		say("Also written to " + p)
	}
	say("Then come back here. setup waits; nothing else needs to be pressed.")
	if popup {
		showAuthPopup(u)
	}
}

// writeAuthURLFile puts the link in a plain text file so it can be read or
// copied without transcribing a screen. Best-effort: a failure here costs the
// convenience, not the authentication, so it reports and moves on.
func writeAuthURLFile(u, p string) string {
	if p == "" {
		return ""
	}
	if err := os.WriteFile(p, []byte(u+"\r\n"), 0o644); err != nil {
		say("could not write " + p + " (" + err.Error() + ") -- use the URL above")
		return ""
	}
	return p
}

// parseMask validates a dotted-quad NETMASK -- not a prefix length, and not an
// address that merely parses. 98's registry stores IPMask as a dotted quad, so a
// non-contiguous value like 255.0.255.0 would be written happily and then break
// the interface in a way that is miserable to diagnose over a serial console.
// Returns the canonical mask and its prefix length.
func parseMask(s string) (netip.Addr, int, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("%q is not an IPv4 dotted quad: %v", s, err)
	}
	if !a.Is4() {
		return netip.Addr{}, 0, fmt.Errorf("%q is not an IPv4 dotted quad", s)
	}
	b := a.As4()
	var v uint32
	bits := 0
	for _, x := range b {
		v = v<<8 | uint32(x)
		for i := 0; i < 8; i++ {
			if x&(1<<uint(i)) != 0 {
				bits++
			}
		}
	}
	var want uint32
	switch {
	case bits == 0:
		want = 0
	case bits == 32:
		want = 0xFFFFFFFF
	default:
		want = ^uint32(0) << uint(32-bits)
	}
	if v != want {
		return netip.Addr{}, 0, fmt.Errorf("%q has %d bits set but is not a contiguous netmask "+
			"(a /%d mask is %s)", s, bits, bits, maskString(want))
	}
	return a, bits, nil
}

// maskString renders a uint32 mask as a dotted quad, for error messages only.
func maskString(v uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", v>>24&0xFF, v>>16&0xFF, v>>8&0xFF, v&0xFF)
}

// ---- reboot and browser, both via the smallest possible syscall surface ------

const ewxReboot = 0x00000002 // EWX_REBOOT

// reboot asks Windows 98 to restart. ExitWindowsEx is the only shutdown API that
// exists on 9x at all -- InitiateSystemShutdown and ExitWindowsEx's privilege
// checks are NT-only, and 9x has no security model to fail against, so a normal
// process can call it. It tears the machine down asynchronously: this returns
// while the shutdown is still beginning, or fails.
func reboot() error {
	user32 := syscall.NewLazyDLL("user32.dll")
	ewe := user32.NewProc("ExitWindowsEx")
	if err := ewe.Find(); err != nil {
		return fmt.Errorf("user32!ExitWindowsEx not found: %w", err)
	}
	r, _, e := syscall.SyscallN(ewe.Addr(), ewxReboot, 0)
	if r == 0 {
		// The third return IS the last error; do not call GetLastError after this
		// (rules.md: the runtime has already consumed it).
		return fmt.Errorf("ExitWindowsEx failed: %w", e)
	}
	return nil
}

// showAuthPopup puts the link in a dialog box, for when the console window has
// been buried. It is the second half of the human's 2026-12-10 instruction:
// either show it in the CLI and pause, or pop it up -- never open it locally.
//
// THREE things this has to get right, and each is why it looks over-built:
//
//  1. MessageBoxA does not return until the box is dismissed. The auth watcher
//     runs in THIS process, so calling it on the current goroutine would stall
//     the watch loop and setup would never notice a completed login. Hence the
//     goroutine.
//  2. LockOSThread, so a parked modal loop cannot idle out a pooled worker
//     thread that the runtime wants to reuse.
//  3. MessageBoxA, not MessageBoxW -- the W form is a #120 stub on 98 (docs/18).
//
// STATUS: compiles; MessageBoxA is documented for 9x; NOT yet shown on the
// guest, which is why -popup defaults to false. Flip it once it has been seen.
func showAuthPopup(u string) {
	go func() {
		runtime.LockOSThread()
		user32 := syscall.NewLazyDLL("user32.dll")
		mb := user32.NewProc("MessageBoxA")
		if err := mb.Find(); err != nil {
			say("popup: user32!MessageBoxA not found (" + err.Error() + ")")
			return
		}
		text, err := syscall.BytePtrFromString(
			"Open this link on another machine to finish authenticating.\r\n\r\n" +
				u + "\r\n\r\nThis machine's own browser cannot load the site.")
		if err != nil {
			return
		}
		title, err := syscall.BytePtrFromString("ts98 setup: authenticate this node")
		if err != nil {
			return
		}
		const mbIconInformation = 0x00000040
		const mbTopmost = 0x00040000
		syscall.SyscallN(mb.Addr(), 0,
			uintptr(unsafe.Pointer(text)),
			uintptr(unsafe.Pointer(title)),
			mbIconInformation|mbTopmost)
		runtime.KeepAlive(text)
		runtime.KeepAlive(title)
	}()
}
