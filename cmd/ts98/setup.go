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
// WIN9X RULES THIS FILE RUNS UNDER: no O_APPEND (openAppendLog, and see the long
// comment at the top of cmdUp in main.go), no W-form APIs, no ntdll. The reboot is
// ExitWindowsEx from user32 — there is no W variant to get wrong, and the
// NT-only InitiateSystemShutdown is not used.
package main

import (
	"context"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"ts98/internal/netconf"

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

// cmdSetup is a thin wrapper whose only job is to close the log. main() ends in
// os.Exit, which does NOT run deferred calls, and on FAT a file's size is written
// to its directory entry when the handle CLOSES -- so a setup log left open can
// read back as 0 bytes even though every line was written. That is the same
// failure this project already hit with crash-truncated probe logs, and it is
// avoided here rather than discovered later on a guest where it looks like setup
// produced nothing.
func cmdSetup(args []string) int {
	code := setupRun(args)
	closeSetupLog()
	return code
}

// closeSetupLog closes the shared log handle. Safe to call more than once.
func closeSetupLog() {
	if logf != nil {
		logf.Close()
		logf = nil
	}
}

func setupRun(args []string) int {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	dir := fs.String("state", "c:\\ts98", "state directory (node key lives here)")
	host := fs.String("hostname", "TS98-1", "tailnet hostname")
	logPath := fs.String("log", "c:\\ts98\\setup.log", "log file")
	mask := fs.String("mask", defaultMask, "subnet mask to write (why /10: see setup.go header)")
	force := fs.Bool("force", false, "override netconf's collision and address guards (read the audit first)")
	noReboot := fs.Bool("no-reboot", false, "do not reboot at the end")
	rebootDelay := fs.Int("reboot-delay", 20, "seconds to wait before rebooting, so output can be read")
	authWait := fs.Int("auth-wait", int(defaultAuthWait/time.Second), "seconds to wait for interactive login")
	browser := fs.Bool("browser", false, "try to open the auth URL in the default browser (opt-in: launches IE)")
	fs.Parse(args)

	if f, err := openAppendLog(*logPath); err != nil {
		fmt.Println("log file unavailable:", err)
	} else {
		logf = f
	}

	say("=== ts98 setup ===")
	say("state=" + *dir + " hostname=" + *host + " mask=" + *mask)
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
			printAuthURL(*u, *browser)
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
	// Close the log BEFORE the reboot: ExitWindowsEx may not give us another
	// instruction, and an un-closed log is a 0-byte log on FAT.
	closeSetupLog()
	if err := reboot(); err != nil {
		say("REBOOT FAILED: " + err.Error())
		say("Reboot the machine by hand before running `ts98 up -tun`.")
		return 1
	}
	// ExitWindowsEx returns only if the shutdown was aborted.
	return 0
}

// printAuthURL makes the link impossible to miss, because on this platform it is
// the whole interactive auth path: the guest has a 300 MHz CPU, and the fastest
// way to authenticate is often to read the URL out and type it somewhere else.
func printAuthURL(u string, launchBrowser bool) {
	say("")
	say("To finish, open this link in a browser on ANY device:")
	say("")
	say("  " + u)
	say("")
	say("Then come back here. setup waits; nothing else needs to be pressed.")
	if launchBrowser {
		if err := openInBrowser(u); err != nil {
			say("browser: could not open it here (" + err.Error() + ") -- use the URL above")
		} else {
			say("browser: asked the shell to open it")
		}
	}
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

// openInBrowser hands the URL to the shell. Opt-in, never assumed: on a 300 MHz
// box launching IE is a multi-minute event, and setup must work when there is no
// browser at all. ShellExecuteA is the A-form, so it is not a #120 stub.
func openInBrowser(u string) error {
	shell32 := syscall.NewLazyDLL("shell32.dll")
	se := shell32.NewProc("ShellExecuteA")
	if err := se.Find(); err != nil {
		return fmt.Errorf("shell32!ShellExecuteA not found: %w", err)
	}
	verb, err := syscall.BytePtrFromString("open")
	if err != nil {
		return err
	}
	urlb, err := syscall.BytePtrFromString(u)
	if err != nil {
		return err
	}
	const swShownormal = 1
	r, _, _ := syscall.SyscallN(se.Addr(), 0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(urlb)),
		0, 0, swShownormal)
	// ShellExecuteA returns an HINSTANCE; values <= 32 are errors.
	if r <= 32 {
		return fmt.Errorf("ShellExecuteA returned %d", r)
	}
	runtime.KeepAlive(verb)
	runtime.KeepAlive(urlb)
	return nil
}
