// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

// Command ts98nc answers one question: does internal/netconf's registry chain
// actually resolve on a real Windows 98 SE machine, and does it land on the key
// we already know is right?
//
// NC4 CHANGES ONE THING: the collision audit now ENUMERATES instead of probing
// fixed key names (netconf.enum_windows.go), so it can finally see the PCI
// adapter -- the SLiRP PCnet at Enum\PCI\VEN_1022&DEV_2000&...\BUS_00&DEV_0A&FUNC_00
// -- which NC2 and NC3 both reported as ENUM-NOT-FOUND. The expected NC4 result is
// NC2's answer PLUS that adapter resolving, with Complete() true. EnumHits is
// printed in full so a wrong walk is arguable rather than merely distrusted.
// Everything else is byte-for-byte the same checks, on the same controls.
//
// IT READS AND WRITES NOTHING. Find(), Read(), OnStack(), Audit() and
// EnumCapStandard() are all read-only -- open-with-KEY_READ, query, close -- and
// there is deliberately no flag here that reaches Set or Apply. The point of this
// run is to see all of that before anything is allowed to change the registry, so
// the write capability is not compiled in at all.
//
// IT RUNS EVERY CHECK EVERY TIME, with no flags to forget. A guest cycle on this
// harness is the scarcest thing in the project; a probe that only does what it was
// told to do wastes it. Three questions, one boot:
//
//  1. does the chain still resolve to the right key?        (the control)
//  2. does the collision audit see every adapter, and does
//     anything collide?                                     (Audit)
//  3. can this machine enumerate subkeys at all -- specifically
//     Enum\PCI, which is what Audit() needs to see PCI NICs?  (EnumCap)
//
// Question 3 is a re-measurement, not new ground: the package header records
// RegEnumKeyA as returning zero subkeys here, and that single fact is the only
// reason the audit cannot cover PCI adapters. If it actually works, the audit gets
// strictly better. If it genuinely does not, the answer is now on the record with
// the exact return codes rather than inherited from a note.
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
	out := `C:\TS98\NC4.TXT`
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

	// ---- check 2: the collision audit -------------------------------------
	F("--- COLLISION AUDIT ---")
	au, aerr := netconf.Audit()
	if aerr != nil {
		F("AUDIT FAILED: %v", aerr)
		F("VERDICT audit=FAIL")
	} else {
		F("%s", au.String())
		F("audit complete (nothing unlocated)? %v", au.Complete())
		F("audit collisions: %d", len(au.Collisions))
		oursSeen := false
		for _, a := range au.Resolved {
			if a.Ours {
				oursSeen = true
				F("audit OURS resolved to NetTrans\\%s via %s binding %d (enum key %s)",
					a.NetTransInst, a.Bus, a.MstcpBinding, a.EnumPath)
			}
		}
		// The whole enum walk, printed. au.String() gives the method and the COUNT
		// of hits; the rows are what make a wrong walk visible -- e.g. a depth-3
		// key found but its depth-2 parent also reported, or PCI names coming back
		// with no Driver value at all.
		F("audit enum walk: %d Enum hit(s), method: %s", len(au.EnumHits), au.EnumMethod)
		for _, h := range au.EnumHits {
			F("ENUMHIT bus=%s driver=%s bind=%d desc=%q path=%s",
				h.Bus, h.Driver, h.Binding, h.Desc, h.Path)
		}
		F("CONTROL audit finds OUR adapter among the resolved: %v", oursSeen)
		switch {
		case len(au.Collisions) > 0:
			F("VERDICT audit=COLLISION -- Apply must refuse here")
		case !oursSeen:
			F("VERDICT audit=FAIL -- the audit did not resolve our own adapter")
		case !au.Complete():
			F("VERDICT audit=PASS-INCOMPLETE -- no collision, but %d adapter(s) were "+
				"invisible to it; NC4 expected COMPLETE, so an UNRESOLVED row here means "+
				"the tree walk is wrong, not the platform", len(au.Unresolved))
		default:
			F("VERDICT audit=PASS")
		}
	}

	// ---- check 3: can this machine enumerate at all? ----------------------
	// Read the cSubKeys column against the RegEnumKeyA column. A key with
	// cSubKeys>0 where RegEnumKeyA errors or returns an empty name is a BROKEN
	// enumeration -- the thing the package has been working around. A key with
	// cSubKeys=0 and a working RegEnumValueA is simply childless, which is
	// normal, and must not be mistaken for the same failure.
	F("--- ENUMERATION CAPABILITY (re-measurement) ---")
	for _, c := range netconf.EnumCapStandard() {
		F("ENUMCAP %s", c.String())
	}

	// NC2 measured RegEnumKeyA -> ERROR_INVALID_PARAMETER on every key, while
	// RegQueryInfoKeyA and RegEnumValueA both worked on the same handles. That
	// points at our call, not at the platform, so this runs the plausible fixes as
	// separate rows and lets the answer name the cause. Enum\PCI is the prize:
	// RegQueryInfoKeyA already says it has 7 children, so a working RegEnumKeyA
	// turns the collision audit from partial into complete.
	F("--- RegEnumKeyA VARIANT MATRIX ---")
	for _, path := range []string{`Enum\Root\Net`, `Enum\PCI`} {
		F("MATRIX on %s", path)
		for _, row := range netconf.EnumKeyVariants(path) {
			F("MATRIX   %s", row.String())
		}
	}

	F("DONE")
	fmt.Println(r.Summary())
}
