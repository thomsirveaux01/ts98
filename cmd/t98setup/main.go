// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

// Command t98setup is the tailscaled-mode equivalent of the tsnet-era
// `ts98 setup`: ONE command that takes a machine from "driver installed" to
// "node online with its adapter configured".
//
//	1. make sure the daemon is running (spawn TS98.EXE hidden if not)
//	2. auth: trigger login when the backend needs it, then present the URL —
//	   boxed on the console, repeated every 75 s, written to AUTHURL.TXT,
//	   optionally in a MessageBox (-popup) — and WAIT. There is deliberately
//	   no path that opens this machine's browser: 98 ships IE 5.5, which
//	   cannot negotiate modern TLS or validate a current chain (human-confirmed
//	   2026-12-10). The link is for another device.
//	3. configure: give the ts98 adapter the node's tailnet IPv4 with a /10
//	   mask through netconf.Apply — the same identification chain, collision
//	   audit and address guard the old setup used. When the guard sees only
//	   OUR stale address on OUR adapter (re-auth with a new node key, or a
//	   node whose IP moved), the refusal is reported and retried with force,
//	   because Find() has already proven the key belongs to our MAC.
//	4. report: the registry IP binds only at boot, so a written address ends
//	   with REBOOT REQUIRED (-reboot performs it).
//
// Everything is read from the daemon's own status endpoint (127.0.0.1:41112,
// the tsapi schema trayapi9x.go serves) — no in-process tailscale code, no
// second opinion about what the node is doing.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"ts98/internal/netconf"
	"ts98/internal/quit98"
	"ts98/internal/report"
	"ts98/internal/spawn"
)

// The app lives at C:\Program Files\TS98 (human order 2026-12-16). The space
// is safe here: every child we spawn goes through internal/spawn, which quotes
// arguments containing spaces, and the go98 runtime parses quoted command lines.
const (
	apiBase     = "http://127.0.0.1:41112"
	daemonExe   = `C:\Program Files\TS98\TS98.EXE`
	cliExe      = `C:\Program Files\TS98\T98CLI.EXE`
	authFile    = `C:\Program Files\TS98\AUTHURL.TXT`
	adapterMask = "255.192.0.0" // /10: the whole tailnet on-link, no gateway
	nagEvery = 75 * time.Second
)

// apiStatus is the slice of the daemon's /status this tool reads. Field names
// match trayapi9x.go's JSON exactly.
type apiStatus struct {
	BackendState string   `json:"backendState"`
	AuthURL      string   `json:"authUrl"`
	IPs          []string `json:"ips"`
	Self         struct {
		HostName string   `json:"hostName"`
		IPs      []string `json:"ips"`
	} `json:"self"`
}

type rep struct{ l *report.Log }

func (r *rep) f(format string, a ...interface{}) { r.l.F(format, a...) }

func finish(r *rep, code int) {
	fmt.Println(r.l.Summary())
	os.Exit(code)
}

// getStatus fetches /status; ok=false means the daemon is not answering.
func getStatus() (st *apiStatus, ok bool) {
	c := &http.Client{Timeout: 5 * time.Second}
	resp, err := c.Get(apiBase + "/status")
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, false
	}
	st = &apiStatus{}
	if json.NewDecoder(resp.Body).Decode(st) != nil {
		return nil, false
	}
	return st, true
}

// ---- spawning the daemon and the CLI ---------------------------------------

// Both children start through internal/spawn: the correct STARTUPINFOA layout
// and a hidden window by default (SW_HIDE; CREATE_NO_WINDOW alone is ignored
// by the 98 console — measured, and the tray relies on the same construction).
// Handles are closed at Start; liveness is asked of the status endpoint, which
// is the honest source anyway.

func spawnDaemon(r *rep) error {
	c := &spawn.Cmd{
		Path:    daemonExe,
		Args:    []string{"--statedir=C:\\Program Files\\TS98\\TS98DSTATE", "--tun=ts98", "-verbose=2"},
		Dir:     `C:\Program Files\TS98`,
		Console: true, // the daemon's -verbose=2 output belongs to its console
	}
	if _, err := c.Start(); err != nil {
		return err
	}
	r.f("spawned daemon hidden")
	return nil
}

// triggerLogin asks the backend to start an interactive login, which is what
// makes the control plane hand out the AuthURL. `tailscale up` is exactly that
// call (EditPrefs WantRunning=true); fire-and-forget — its own console output
// is redundant with this tool's boxed URL, and it exits when the login does.
// A -name rides along as `up --hostname`, which the CLI validates (DNS rules)
// and folds into the profile prefs.
func triggerLogin(r *rep, name string) {
	args := []string{"up"}
	if name != "" {
		args = append(args, "--hostname", name)
	}
	r.f("backend needs login — running T98CLI %s to request an auth URL", strings.Join(args, " "))
	c := &spawn.Cmd{Path: cliExe, Args: args, Dir: `C:\Program Files\TS98`, Console: true}
	if _, err := c.Start(); err != nil {
		r.f("T98CLI up failed to start: %v — is %s present?", err, cliExe)
	}
}

// applyName runs `up --hostname` against a RUNNING node — the same call the
// login trigger uses, which on an authenticated backend just updates prefs and
// propagates. Synchronous, and the result is verified against a fresh status
// fetch rather than assumed.
func applyName(r *rep, name string) {
	r.f("applying node name %q (up --hostname)", name)
	cmd := exec.Command(cliExe, "up", "--hostname", name)
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.f("T98CLI up --hostname failed: %v — output: %s", err, strings.TrimSpace(string(out)))
		return
	}
	if st, ok := getStatus(); ok && strings.ToLower(st.Self.HostName) == name {
		r.f("node name is now %s", st.Self.HostName)
		return
	}
	r.f("WARNING: the node does not report the name %q yet — it may take a moment, "+
		"or the CLI rejected it (check T98SETUP.LOG and the admin console)", name)
}

// ---- the auth URL presentation (same contract as the tsnet-era setup) -------

func printAuthURL(r *rep, u string, popup bool) {
	bar := strings.Repeat("=", 76)
	r.f("")
	r.f("%s", bar)
	r.f("  AUTHENTICATE THIS NODE -- open this link on ANOTHER device")
	r.f("  (this machine's own browser cannot load the site)")
	r.f("%s", bar)
	r.f("")
	r.f("%s", u)
	r.f("")
	if err := os.WriteFile(authFile, []byte(u+"\r\n"), 0o644); err != nil {
		r.f("could not write %s (%v) -- use the URL above", authFile, err)
	} else {
		r.f("Also written to %s", authFile)
	}
	r.f("Then come back here. t98setup waits; nothing else needs to be pressed.")
	if popup {
		showAuthPopup(r, u)
	}
}

// showAuthPopup mirrors cmd/ts98's popup: MessageBoxA on its own
// LockOSThread'd goroutine (a parked modal loop must not stall the watch),
// A-form only (W is a #120 stub on 98).
func showAuthPopup(r *rep, u string) {
	go func() {
		runtime.LockOSThread()
		user32 := syscall.NewLazyDLL("user32.dll")
		mb := user32.NewProc("MessageBoxA")
		if err := mb.Find(); err != nil {
			r.f("popup: user32!MessageBoxA not found (%v)", err)
			return
		}
		text, _ := syscall.BytePtrFromString(
			"Open this link on another machine to finish authenticating.\r\n\r\n" +
				u + "\r\n\r\nThis machine's own browser cannot load the site.")
		title, _ := syscall.BytePtrFromString("ts98 setup — authenticate")
		syscall.SyscallN(mb.Addr(), 0, uintptr(unsafe.Pointer(text)),
			uintptr(unsafe.Pointer(title)), 0)
	}()
}

// ---- autostart ----------------------------------------------------------------

// writeRunKey installs the logon autostart for the tray: the human's stated
// post-auth experience is "I should only see the tray icon", and the tray is
// what spawns the daemon hidden — one Run-key entry gives both. Idempotent:
// re-running setup just rewrites the same value. A failure here is a warning,
// not a fatal error: auth and the adapter IP have already succeeded, and the
// tray can still be started by hand from the install directory.
func writeRunKey(r *rep) {
	const hklm = uintptr(0x80000002)
	const keyAllAccess = 0x000F003F
	adv := syscall.NewLazyDLL("advapi32.dll")
	create, set, closeK := adv.NewProc("RegCreateKeyExA"), adv.NewProc("RegSetValueExA"), adv.NewProc("RegCloseKey")
	delV := adv.NewProc("RegDeleteValueA")
	for _, p := range []*syscall.LazyProc{create, set, closeK} {
		if err := p.Find(); err != nil {
			r.f("autostart: %s not found (%v) — start the tray by hand after reboot", p.Name, err)
			return
		}
	}
	path, _ := syscall.BytePtrFromString(`Software\Microsoft\Windows\CurrentVersion\Run`)
	name, _ := syscall.BytePtrFromString("TS98")
	// 8.3 SHORT path, unquoted — measured on ts98-dev 2026-12-16: 98's Run-key
	// handler does NOT take a quoted value (it failed the logon launch with
	// "Error Starting Program ... appears to be corrupt"), and an unquoted
	// spaced path splits at the space. PROGRA~1 is the system-drive name for
	// C:\Program Files; the guest's volume generates 8.3 names (verified).
	val := append([]byte(`C:\PROGRA~1\TS98\TS98WIN.EXE`), 0) // REG_SZ: one terminating NUL
	var h uintptr
	// RegCreateKeyExA, not RegOpenKeyExA: the Run key need not exist on a
	// fresh install, and create-when-missing is exactly the semantics wanted.
	// (h,klass,options,security all zero/nil.)
	res, _, _ := syscall.SyscallN(create.Addr(), hklm, uintptr(unsafe.Pointer(path)), 0, 0, 0,
		keyAllAccess, 0, uintptr(unsafe.Pointer(&h)), 0)
	if res != 0 {
		r.f("autostart: RegCreateKeyExA(Run) LSTATUS=%d — start the tray by hand after reboot", res)
		return
	}
	defer syscall.SyscallN(closeK.Addr(), h)
	// g98#69: the app is TS98WIN.EXE (tray+window, one process). Remove the
	// legacy value so a pre-rename install does not autostart a dead path.
	if legacy, err := syscall.BytePtrFromString("TS98 Tray"); err == nil {
		syscall.SyscallN(delV.Addr(), h, uintptr(unsafe.Pointer(legacy)))
		runtime.KeepAlive(legacy)
	}
	res, _, _ = syscall.SyscallN(set.Addr(), h, uintptr(unsafe.Pointer(name)), 0, 1 /*REG_SZ*/,
		uintptr(unsafe.Pointer(&val[0])), uintptr(len(val)))
	runtime.KeepAlive(val)
	runtime.KeepAlive(name)
	if res != 0 {
		// The Reg* APIs return the code directly; GetLastError is not it.
		r.f("autostart: RegSetValueExA LSTATUS=%d — start the tray by hand after reboot", res)
		return
	}
	r.f(`autostart: Run "TS98" = C:\Program Files\TS98\TS98WIN.EXE (starts the node hidden at logon)`)
}

// ---- reboot (ExitWindowsEx: the only shutdown API 9x has) --------------------

func rebootNow(r *rep) {
	user32 := syscall.NewLazyDLL("user32.dll")
	ewe := user32.NewProc("ExitWindowsEx")
	if err := ewe.Find(); err != nil {
		r.f("ExitWindowsEx not found: %v — reboot manually", err)
		return
	}
	res, _, e := syscall.SyscallN(ewe.Addr(), 0x00000002 /*EWX_REBOOT*/, 0)
	if res == 0 {
		r.f("ExitWindowsEx failed: %v — reboot manually", e)
		return
	}
	r.f("rebooting now")
}

// ---- main --------------------------------------------------------------------

func main() {
	fs := flag.NewFlagSet("t98setup", flag.ContinueOnError)
	popup := fs.Bool("popup", false, "also show the auth URL in a dialog box")
	name := fs.String("name", "", "node name to use (default: this machine's computer name)")
	force := fs.Bool("force", false, "write the adapter IP even if the guard refuses")
	doReboot := fs.Bool("reboot", false, "reboot immediately after writing the adapter IP")
	out := fs.String("out", `C:\Program Files\TS98\T98SETUP.LOG`, "report file")
	fs.Parse(os.Args[1:])
	r := &rep{l: report.New(*out)}

	// POLICY (human 2026-12-14, after a Windows ME reboot hung on this very
	// window): every EXE we ship that can be alive with a console must answer
	// the session-end query, or it blocks the reboot with the "not responding"
	// chain. quit98 is that answer: hidden window, TRUE to the query, exit
	// within a grace period. Setup is the long-lived one here — it waits up to
	// authBudget for the human to authenticate — so a reboot mid-wait used to
	// hang the machine on it.
	q := quit98.Start(quit98.Options{
		Name: "t98setup",
		Note: func(s string) { r.f("%s", s) },
	})
	r.f("%s", q.Status())

	// 1. the daemon must be running.
	if _, ok := getStatus(); !ok {
		r.f("daemon not answering on %s — spawning it hidden", apiBase)
		if err := spawnDaemon(r); err != nil {
			r.f("ERROR spawning daemon: %v — start it first and re-run", err)
			finish(r, 1)
		}
		deadline := time.Now().Add(90 * time.Second)
		for time.Now().Before(deadline) {
			time.Sleep(5 * time.Second)
			if _, ok := getStatus(); ok {
				break
			}
		}
		if _, ok := getStatus(); !ok {
			r.f("ERROR daemon did not come up — check the driver install, then re-run")
			finish(r, 1)
		}
	}

	// The node name is -name only, NOT an interactive prompt: a measured
	// 2026-12-14 guest run showed fmt.Scanln returning immediately (run
	// complete in under 5 s, answer treated as empty) — Go-on-98 console
	// stdin does not block, so a prompt here would silently swallow whatever
	// the human typed. INSTALL.BAT passes its first argument through as
	// -name; that is the ask-at-setup path.
	nodeName := strings.ToLower(strings.TrimSpace(*name))
	if nodeName != "" {
		r.f("node name: %s", nodeName)
	}

	// 2. auth. The wait is INDEFINITE: the auth URL stays valid until used or
	// expired control-side, so giving up on a clock only ever strands the
	// machine between "node authed" and "adapter configured" — seen live on
	// ts98-se-2, 2026-12-14 (human authed after the old 15-minute budget,
	// setup had exited, IP step never ran, node online but 100% loss). The
	// 75 s re-print keeps the URL in front of whoever walks back by.
	r.f("watching for auth (indefinitely; the URL is re-shown every 75 s)…")
	loginTriggered, shown, lastNag := false, "", time.Time{}
	var st *apiStatus
	for {
		var ok bool
		st, ok = getStatus()
		if !ok {
			r.f("status fetch failed — daemon may be restarting; keeping watch")
			time.Sleep(5 * time.Second)
			continue
		}
		if st.BackendState == "Running" {
			break
		}
		if !loginTriggered && (st.BackendState == "NeedsLogin" || st.BackendState == "NoState") {
			triggerLogin(r, nodeName)
			loginTriggered = true
		}
		if st.AuthURL != "" {
			switch {
			case st.AuthURL != shown:
				printAuthURL(r, st.AuthURL, *popup)
				shown, lastNag = st.AuthURL, time.Now()
			case time.Since(lastNag) >= nagEvery:
				printAuthURL(r, st.AuthURL, false) // nag, no second popup
				lastNag = time.Now()
			}
		}
		time.Sleep(5 * time.Second)
	}
	r.f("backend Running")
	if nodeName != "" && strings.ToLower(st.Self.HostName) != nodeName {
		applyName(r, nodeName)
	}

	// 3. the adapter's address.
	nodeIP := ""
	for _, a := range st.Self.IPs {
		if strings.Contains(a, ".") {
			nodeIP = a
			break
		}
	}
	if nodeIP == "" {
		for _, a := range st.IPs {
			if strings.Contains(a, ".") {
				nodeIP = a
				break
			}
		}
	}
	if nodeIP == "" {
		r.f("ERROR the node is Running but has no IPv4 in its status — refusing to guess")
		finish(r, 1)
	}

	t, err := netconf.Find()
	if err != nil {
		r.f("ERROR netconf.Find: %v", err)
		finish(r, 1)
	}
	curIP, curMask, _ := t.Read()
	if curIP == nodeIP && curMask == adapterMask {
		// The registry is a CLAIM; the IP stack is the FACT (netconf's own rule).
		// A value written without a reboot since sits in the registry while the
		// live stack keeps dropping frames — seen live on ts98-se-2, 2026-12-14:
		// "already holds, NO reboot needed" while pings were 100% loss. So the
		// no-op verdict requires OnStack, not just a matching registry.
		r.f("adapter %s registry holds %s/%s", t.KeyPath, curIP, curMask)
		found, iface, mac, oerr := netconf.OnStack(nodeIP)
		switch {
		case oerr != nil:
			r.f("could not check the live stack (%v) — assuming NOT bound: REBOOT REQUIRED", oerr)
		case found:
			r.f("and the live stack has it on %s (mac %s) — nothing to write, NO reboot needed",
				iface, mac)
		default:
			r.f("but the LIVE stack does not hold it — the value was written without a reboot since, and 98 binds this only at boot. REBOOT REQUIRED.")
		}
		writeRunKey(r)
		finish(r, 0)
	}
	r.f("writing adapter IP: %s (currently %q/%q)", nodeIP, curIP, curMask)
	_, err = netconf.Apply(nodeIP, adapterMask, *force, r.f)
	if err != nil {
		// The guard's usual refusal is "the key already holds a different,
		// non-zero address" — which on this machine means OUR stale address
		// (Find() proved the key belongs to our MAC). That is exactly the case
		// force exists for; anything else stays a hard failure.
		if !*force && strings.Contains(err.Error(), "already holds") {
			r.f("guard saw a stale address on our own adapter — retrying with force")
			if _, err2 := netconf.Apply(nodeIP, adapterMask, true, r.f); err2 != nil {
				r.f("ERROR applying IP even with force: %v", err2)
				finish(r, 1)
			}
		} else {
			r.f("ERROR applying IP: %v", err)
			finish(r, 1)
		}
	}
	r.f("adapter IP written. Windows 9x binds it only at boot: REBOOT REQUIRED.")
	writeRunKey(r)
	if *doReboot {
		rebootNow(r)
	} else {
		r.f("reboot when ready (or re-run with -reboot), then start the node again.")
	}
	finish(r, 0)
}