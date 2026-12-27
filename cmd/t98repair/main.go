// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

// Command t98repair: the adapter-address repair tool (trimmed from t98setup
// in g98#123; the wizard owns auth and naming now). ONE job: read the node's
// tailnet IPv4 from the daemon's 41112 status endpoint, give the ts98 adapter
// that address with a /10 mask through netconf.Apply (-force writes past the
// "already holds" refusal, which on this machine means our own stale address),
// and report -- a written address ends with REBOOT REQUIRED because 9x binds
// the registry IP at boot only (-reboot performs it).
//
// CONTRACT: TS98WIN greps this tool's report for "adapter IP written",
// "LIVE stack does not hold it" and "NO reboot needed" -- those strings are
// a contract, not prose. Callers: the post-auth netconf pass (no arguments)
// and the g98#120 stale-IP repair (-force -out Logs\T98IPFIX.LOG, hidden,
// killed after 60 s).
// needed" -- those strings are a contract, not prose.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"time"

	"ts98/internal/netconf"
	"ts98/internal/quit98"
	"ts98/internal/report"
)

const (
	apiBase     = "http://127.0.0.1:41112"
	adapterMask = "255.192.0.0" // /10: the whole tailnet on-link, no gateway
)

// apiStatus is the slice of the daemon's /status this tool reads. Field names
// match trayapi9x.go's JSON exactly.
type apiStatus struct {
	BackendState string   `json:"backendState"`
	IPs          []string `json:"ips"`
	Self         struct {
		IPs []string `json:"ips"`
	} `json:"self"`
}

type rep struct{ l *report.Log }

func (r *rep) f(format string, a ...interface{}) { r.l.F(format, a...) }

func finish(r *rep, code int) {
	fmt.Println(r.l.Summary())
	os.Exit(code)
}

// getStatus fetches /status over a raw loopback socket; ok=false means the
// daemon is not answering. A hand-rolled HTTP/1.0 GET instead of net/http:
// the http stack (tls, mime, gzip) is most of this EXE's size, and one fixed
// GET to 127.0.0.1 does not need it. The server closes after the response.
func getStatus() (st *apiStatus, ok bool) {
	conn, err := net.DialTimeout("tcp", "127.0.0.1:41112", 5*time.Second)
	if err != nil {
		return nil, false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprint(conn, "GET /status HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n"); err != nil {
		return nil, false
	}
	raw, err := io.ReadAll(conn)
	if err != nil {
		return nil, false
	}
	headerEnd := bytes.Index(raw, []byte("\r\n\r\n"))
	if headerEnd < 0 || !bytes.HasPrefix(raw, []byte("HTTP/1.")) ||
		!bytes.Contains(raw[:headerEnd], []byte(" 200 ")) {
		return nil, false
	}
	st = &apiStatus{}
	if json.Unmarshal(raw[headerEnd+4:], st) != nil {
		return nil, false
	}
	return st, true
}

// ---- NT live apply (2K/XP only; 9x keeps the boot-time bind) ------------------

// liveApplyAndVerify notifies the stack that the interface configuration
// changed -- the mechanism the network applet itself uses -- and then
// checks the FACT: the stack holding the address. Returns true only on a
// verified live apply; the caller keeps its existing REBOOT REQUIRED line
// as the fallback. The success string must contain "NO reboot needed"
// (the TS98WIN contract) and must NOT contain "adapter IP written" or
// "LIVE stack does not hold it" (both of which win the grep and would
// re-raise the modal).
func liveApplyAndVerify(r *rep, t *netconf.Target, ip, mask string) bool {
	if err := netconf.NotifyLiveApply(t, ip, mask); err != nil {
		r.f("NT live apply: notify failed (%v) -- keeping the reboot flow", err)
		return false
	}
	for i := 0; i < 5; i++ {
		found, iface, mac, oerr := netconf.OnStack(ip)
		if oerr != nil {
			r.f("NT live apply: stack check failed (%v) -- keeping the reboot flow", oerr)
			return false
		}
		if found {
			r.f("NT live apply: the stack holds %s on %s (mac %s) right after the notify", ip, iface, mac)
			return true
		}
		time.Sleep(time.Second)
	}
	r.f("NT live apply: notified, but the stack still does not hold %s", ip)
	return false
}

// ---- reboot (ExitWindowsEx: the only shutdown API 9x has) --------------------

func rebootNow(r *rep) {
	user32 := syscall.NewLazyDLL("user32.dll")
	ewe := user32.NewProc("ExitWindowsEx")
	if err := ewe.Find(); err != nil {
		r.f("ExitWindowsEx not found: %v -- reboot manually", err)
		return
	}
	res, _, e := syscall.SyscallN(ewe.Addr(), 0x00000002 /*EWX_REBOOT*/, 0)
	if res == 0 {
		r.f("ExitWindowsEx failed: %v -- reboot manually", e)
		return
	}
	r.f("rebooting now")
}

// ---- main --------------------------------------------------------------------

func main() {
	fs := flag.NewFlagSet("t98repair", flag.ContinueOnError)
	force := fs.Bool("force", false, "write the adapter IP even if the guard refuses")
	doReboot := fs.Bool("reboot", false, "reboot immediately after writing the adapter IP")
	out := fs.String("out", `C:\Program Files\TS98\TS98FIX.LOG`, "report file")
	fs.Parse(os.Args[1:])
	r := &rep{l: report.New(*out)}

	// POLICY: every EXE we ship that can be alive with a console must answer
	// the session-end query, or it blocks the reboot with the "not responding"
	// chain. quit98 is that answer: hidden window, TRUE to the query, exit
	// within the grace period.
	q := quit98.Start(quit98.Options{
		Name: "t98repair",
		Note: func(s string) { r.f("%s", s) },
	})
	r.f("%s", q.Status())

	// The daemon must be up: this tool repairs an address the node already
	// holds; there is nothing to repair against a dead daemon, and (unlike
	// the old t98setup) spawning one is not this tool's job any more.
	st, ok := getStatus()
	if !ok {
		r.f("ERROR daemon not answering on %s -- nothing to repair against", apiBase)
		finish(r, 1)
	}

	// The node's IPv4: self first (this machine's own address), the general
	// list only as fallback.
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
		r.f("ERROR backend %s but the status has no IPv4 -- refusing to guess", st.BackendState)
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
		// live stack keeps dropping frames — seen live on another Win98 node:
		// "already holds, NO reboot needed" while pings were 100% loss. So the
		// no-op verdict requires OnStack, not just a matching registry.
		r.f("adapter %s registry holds %s/%s", t.KeyPath, curIP, curMask)
		found, iface, mac, oerr := netconf.OnStack(nodeIP)
		switch {
		case oerr != nil:
			r.f("could not check the live stack (%v) -- assuming NOT bound: REBOOT REQUIRED", oerr)
		case found:
			r.f("and the live stack has it on %s (mac %s) -- nothing to write, NO reboot needed",
				iface, mac)
		default:
			if netconf.IsNT() && liveApplyAndVerify(r, t, nodeIP, adapterMask) {
				r.f("the stale binding is gone and nothing else needs writing -- NO reboot needed")
			} else {
				r.f("but the LIVE stack does not hold it -- the value was written without a reboot since, and Windows binds this only at boot. REBOOT REQUIRED.")
			}
		}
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
			r.f("guard saw a stale address on our own adapter -- retrying with force")
			if _, err2 := netconf.Apply(nodeIP, adapterMask, true, r.f); err2 != nil {
				r.f("ERROR applying IP even with force: %v", err2)
				finish(r, 1)
			}
		} else {
			r.f("ERROR applying IP: %v", err)
			finish(r, 1)
		}
	}
	if netconf.IsNT() && liveApplyAndVerify(r, t, nodeIP, adapterMask) {
		r.f("the address is live on the stack -- NO reboot needed")
	} else {
		r.f("adapter IP written. Windows binds this only at boot: REBOOT REQUIRED.")
	}
	if *doReboot {
		rebootNow(r)
	} else {
		r.f("reboot when ready (or re-run with -reboot), then start the node again.")
	}
	finish(r, 0)
}