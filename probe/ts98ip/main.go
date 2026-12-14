// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

// Command ts98ip reads and writes this machine's static TCP/IP settings for the
// ts98 adapter, so the client can give the adapter its tailnet address instead
// of a human doing it in the Network applet.
//
// # WHAT THIS IS
//
// A thin CLI over internal/netconf, which owns the whole registry job: the
// chain that identifies WHICH Class\NetTrans instance belongs to our adapter
// (Class\Net DeviceVxDs -> Enum\Root\Net -> Bindings MSTCP\NNNN -> MSTCP-family
// ordinal), the collision audit, the address guard, the IPAddress/IPMask writes
// and the OnStack verification. See that package's header for why none of this
// is guessable.
//
// The previous version of this tool carried its own copy of the registry walk
// and matched NetTrans instances by DriverDesc. That could not work: every
// NetTrans instance in the MSTCP family reads DriverDesc "TCP/IP" on this
// guest, so -match found either zero keys or four and picked one (measured
// 2026-12-14, TS98IP report). Matching by the adapter's own identity is what
// netconf does; this file adds only argument parsing and report-file plumbing.
//
// # WHY THE ADDRESS IS NEEDED AT ALL
//
// The driver and client move frames, but the 98 IP stack only delivers a frame
// to an address it owns. Setting the node's tailnet IPv4 with a /10 mask makes
// the whole tailnet on-link on this adapter: no route, no gateway (SLiRP keeps
// the default route), and the client answers ARP for every peer. There is no
// API to reload the TCP/IP binding on 9x, so `set` ends with a reboot prompt.
package main

import (
	"fmt"
	"net/netip"
	"os"

	"ts98/internal/netconf"
	"ts98/internal/report"
)

// rep is the only place file-output logic lives (internal/report: console gets
// every line whatever happens, the first file failure is announced in the same
// breath, and Summary() says how many lines made it to disk).
type rep struct{ l *report.Log }

func newRep(path string) *rep { return &rep{l: report.New(path)} }

func (r *rep) f(format string, a ...interface{}) { r.l.F(format, a...) }

// finish says whether the report file was real, then exits. os.Exit skips
// deferred calls, so every exit path goes through here.
func finish(r *rep, code int) {
	if r != nil {
		fmt.Println(r.l.Summary())
	}
	os.Exit(code)
}

func cmdShow(r *rep) error {
	t, err := netconf.Find()
	if err != nil {
		return err
	}
	r.f("ts98ip show -- target %s", t)
	r.f("netconf: registry API from %s", netconf.RegFrom())

	ip, mask, err := t.Read()
	if err != nil {
		r.f("READ %s ERR %v", t.KeyPath, err)
	} else {
		r.f("READ IPAddress=%s IPMask=%s", ip, mask)
	}

	if en, exists, derr := t.DHCPEnabled(); derr != nil {
		r.f("DHCP read ERR %v", derr)
	} else {
		r.f("DHCP enabled=%v exists=%v", en, exists)
	}

	if ip != "" {
		found, iface, mac, oerr := netconf.OnStack(ip)
		if oerr != nil {
			r.f("ONSTACK %s ERR %v", ip, oerr)
		} else {
			r.f("ONSTACK %s found=%v iface=%s mac=%s", ip, found, iface, mac)
		}
	}
	return nil
}

func cmdSet(r *rep, ip, mask string, force bool) error {
	t, err := netconf.Apply(ip, mask, force, r.f)
	if err != nil {
		return err
	}
	r.f("SET target %s", t)
	r.f("RESULT written. Windows 9x has no API to reload the binding: REBOOT REQUIRED.")
	return nil
}

func usage() {
	fmt.Println("usage: ts98ip show          [-out FILE]")
	fmt.Println("       ts98ip set -ip A -mask M [-force] [-out FILE]")
	fmt.Println("default -out: C:\\TS98\\TS98IP.TXT")
	fmt.Println("set runs netconf.Apply: adapter identification chain, collision")
	fmt.Println("audit and address guard included; -force overrides the guards.")
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		usage()
		finish(nil, 2)
	}
	cmd := args[0]
	fs := map[string]string{}
	flag := ""
	for i := 1; i < len(args); i++ {
		a := args[i]
		if len(a) > 1 && a[0] == '-' {
			flag = a[1:]
			if i+1 < len(args) && args[i+1][0] != '-' {
				fs[flag] = args[i+1]
				i++
			} else {
				fs[flag] = "1"
			}
		}
	}

	out := `C:\TS98\TS98IP.TXT`
	if v, ok := fs["out"]; ok {
		out = v
	}
	r := newRep(out)

	switch cmd {
	case "show":
		if err := cmdShow(r); err != nil {
			r.f("ERROR %v", err)
			finish(r, 1)
		}
	case "set":
		a1, err1 := netip.ParseAddr(fs["ip"])
		a2, err2 := netip.ParseAddr(fs["mask"])
		if err1 != nil || err2 != nil || !a1.Is4() || !a2.Is4() {
			r.f("ERROR -ip and -mask are both required and both must be dotted IPv4")
			usage()
			finish(r, 2)
		}
		if err := cmdSet(r, fs["ip"], fs["mask"], fs["force"] == "1"); err != nil {
			r.f("ERROR %v", err)
			finish(r, 1)
		}
	default:
		usage()
		finish(r, 2)
	}
	finish(r, 0)
}