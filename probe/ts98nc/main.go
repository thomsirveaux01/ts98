// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

// Command ts98nc answers one question: does internal/netconf's registry chain
// actually resolve on a real Windows 98 SE machine, and does it land on the key
// we already know is right?
//
// IT READS AND WRITES NOTHING. Find(), Read() and OnStack() are all read-only,
// and there is deliberately no flag here that calls Set or Apply. The point of
// this run is to see the resolution before anything is allowed to change the
// registry, so the capability is not compiled in.
//
// The control it is measured against: the build guest's adapter is known by
// hand to be Class\Net\0005 (DeviceVxDs=TS98MIN.SYS, MAC 02-54-39-38-00-01) and
// its TCP/IP address was written by hand into Class\NetTrans\0005, and ipconfig
// reported that address on that MAC. So a correct resolution reports
// NetTransInst=0005 AND Read() returning 100.97.57.59. If it resolves to any
// other instance, or resolves to 0005 but reads a different address, the chain
// is wrong and Apply must not ship.
package main

import (
	"fmt"
	"os"
	"strings"

	"ts98/internal/netconf"
	"ts98/internal/report"
)

func main() {
	out := `C:\TS98\NC1.TXT`
	args := os.Args[1:]
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-out" {
			out = args[i+1]
			i++
		}
	}
	r := report.New(out) // no Close: report.Log opens and appends per line

	F := func(f string, a ...interface{}) { r.F(f, a...) }

	F("ts98nc start -- read-only registry resolution check")
	F("adapter identity: DriverDesc=%q DeviceVxDs contains %q",
		netconf.AdapterDesc, netconf.DriverFile)

	t, err := netconf.Find()
	if err != nil {
		F("FIND FAILED: %v", err)
		F("VERDICT resolve=FAIL")
		fmt.Println("FIND FAILED:", err)
		fmt.Println(r.Summary())
		return
	}
	F("registry API from: %s", netconf.RegFrom())
	F("Class\\Net instance      : %s", t.ClassNetInst)
	F("Enum\\Root\\Net instance  : %s", t.EnumInst)
	F("adapter DriverDesc      : %q", t.AdapterDesc)
	F("adapter NetworkAddress  : %s", t.AdapterMAC)
	F("binding                 : MSTCP\\%04d", t.MstcpInst)
	F("MSTCP family (ascending): %v", t.MstcpFamily)
	F("ordinal used            : %d", t.Ordinal)
	F("TARGET                  : %s", t.KeyPath)

	ip, mask, err := t.Read()
	if err != nil {
		F("READ FAILED on %s: %v", t.KeyPath, err)
	} else {
		F("current IPAddress     : %s", ip)
		F("current IPMask        : %s", mask)
	}

	// The control. Both halves must hold or the mapping is not proven.
	const wantInst = "0005"
	const wantIP = "100.97.57.59"
	const wantMAC = "02-54-39-38-00-01"
	okInst := t.NetTransInst == wantInst
	okIP := ip == wantIP
	okMAC := strings.EqualFold(strings.ReplaceAll(t.AdapterMAC, ":", "-"), wantMAC)
	F("CONTROL instance==%s : %v", wantInst, okInst)
	F("CONTROL address ==%s : %v", wantIP, okIP)
	F("CONTROL mac     ==%s : %v", wantMAC, okMAC)
	if okInst && okIP && okMAC {
		F("VERDICT resolve=PASS (the chain lands on the key the hand-written .reg used, and reads back the address ipconfig shows on our MAC)")
	} else {
		F("VERDICT resolve=FAIL -- do NOT ship Apply; the mapping is not corroborated on this machine")
	}

	// What the stack says, independently of the registry.
	found, iface, mac, err := netconf.OnStack(wantIP)
	if err != nil {
		F("ONSTACK error: %v", err)
	} else {
		F("ONSTACK %s on interface %q mac %s (found=%v)", wantIP, iface, mac, found)
	}

	F("DONE")
	fmt.Println(r.Summary())
}
