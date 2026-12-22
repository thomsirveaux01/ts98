// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

// Command t98repair is the adapter-address repair tool (renamed and trimmed
// from t98setup, g98#123: the interactive setup half moved into TS98WIN's
// first-run wizard, which owns auth, node naming and the adapter IP write
// through this same tool). What remains is ONE job:
//
//	1. read the node's tailnet IPv4 from the daemon's own status endpoint
//	   (127.0.0.1:41112, the tsapi schema trayapi9x.go serves),
//	2. give the ts98 adapter that address with a /10 mask through
//	   netconf.Apply -- the identification chain, collision audit and
//	   address guard; -force writes past the guard's "already holds"
//	   refusal, which on this machine means our own stale address
//	   (Find() has already proven the key belongs to our MAC),
//	3. report: the registry IP binds only at boot, so a written address
//	   ends with REBOOT REQUIRED (-reboot performs it).
//
// Two callers: TS98WIN's post-auth netconf pass (no arguments, default log)
// and its stale-IP repair (g98#120: -force with -out Logs\T98IPFIX.LOG,
// spawned hidden and killed after 60 s). TS98WIN greps this tool's report
// for "adapter IP written", "LIVE stack does not hold it" and "NO reboot
// needed" -- those strings are a contract, not prose.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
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
	out := fs.String("out", `C:\Program Files\TS98\T98REPAIR.LOG`, "report file")
	fs.Parse(os.Args[1:])
	r := &rep{l: report.New(*out)}

	// POLICY (human 2026-12-14, after a Windows ME reboot hung on this very
	// window): every EXE we ship that can be alive with a console must answer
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
		// live stack keeps dropping frames — seen live on ts98-se-2, 2026-12-14:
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
			r.f("but the LIVE stack does not hold it -- the value was written without a reboot since, and Windows binds this only at boot. REBOOT REQUIRED.")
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
	r.f("adapter IP written. Windows binds this only at boot: REBOOT REQUIRED.")
	if *doReboot {
		rebootNow(r)
	} else {
		r.f("reboot when ready (or re-run with -reboot), then start the node again.")
	}
	finish(r, 0)
}