// internal/netconf/audit_windows.go — the pre-write collision check.
//
// WHY THIS EXISTS. Find() resolves OUR adapter to one Class\NetTrans instance by
// ordinal (see the header of netconf_windows.go and docs/20 §10.26/§10.27). The
// target key is anonymous: every Class\NetTrans instance in the MSTCP family
// carries the same seven values and differs only in IPAddress/IPMask. There is no
// back-pointer from a TCP/IP key to the adapter that owns it. Measured on the
// guest 2026-12-10 (RTNT.TXT): 0001, 0002, 0003 and 0005 are byte-identical apart
// from the address.
//
// So if the ordinal is ever wrong, the write lands on ANOTHER adapter's TCP/IP
// key, and the only thing that notices is something that already knew which key
// that other adapter owns. Apply's existing guard (refuse to overwrite a different
// non-zero address) does NOT catch it, because every one of those other instances
// reads 0.0.0.0 in the export — a wrong write onto a peer adapter would sail
// through and silently take away that adapter's address. On the one machine we
// have measured, that peer is SLiRP, the only route off the box.
//
// This file is that "something that already knew". It walks every network adapter
// the registry knows about, resolves each one through the same chain Find() uses,
// and reports two things:
//
//   - Collisions: two adapters resolving to the same Class\NetTrans instance.
//     That is the failure mode, and it is now detectable BEFORE the write.
//   - Unresolved: adapters whose enum entry this code could not locate, which
//     means the audit is incomplete and the caller must be told so rather than
//     shown a clean bill of health.
//
// WHAT IT CANNOT DO, AND WHY (this is a limitation of this file, not of 98).
// Adapters enumerated under HKLM\Enum\Root\Net are reachable, because those
// instance keys are named 0000, 0001, ... and can be PROBED. Adapters under
// HKLM\Enum\PCI live under keys named after their hardware ID
// (VEN_1022&DEV_2000&SUBSYS_20001022&REV_40\BUS_00&DEV_0A&FUNC_00) — names that
// cannot be guessed, so they can only be found by ENUMERATION, and this file does
// not enumerate: it inherited the probe-only style of the rest of the package.
//
// That style rests on a measurement that has since been shown WRONG. Re-measured on
// the guest 2026-12-10 (docs/20 §10.28): RegEnumKeyA is indeed useless here, but it
// returns #87 ERROR_INVALID_PARAMETER for every key at every buffer size from 33 to
// 512 — it is a stub, not an enumerator returning nothing — and **RegEnumKeyExA
// enumerates correctly** (Enum\PCI → "IRQHOLDER"). RegQueryInfoKeyA also works and
// reports Enum\PCI as having 7 children. So enumeration IS available.
//
// Consequence, stated plainly: PCI adapters currently land in Unresolved rather than
// Resolved, and so are never counted in a collision, because THIS FILE has not been
// converted yet — not because Windows 98 cannot do it. Converting the walk to
// RegEnumKeyExA makes Audit().Complete() achievable; the owed item is in rules.md.
// Measured behaviour today (NC2.TXT): SLiRP's PCnet reports ENUM-NOT-FOUND, and its
// binding is recovered offline from the Enum\PCI export instead. docs/20 §10.29 shows
// how the audit and that export together still prove there is no collision.
package netconf

import (
	"fmt"
	"sort"
	"strings"
)

// Bus labels reported by Adapter.Bus.
const (
	BusRoot      = "Root" // HKLM\Enum\Root\Net — probeable, resolved here
	BusUnlocated = ""     // enum entry not found under any bus we can walk
)

// Adapter is one network adapter as the registry sees it, plus the TCP/IP key it
// resolves to (empty when it does not resolve).
type Adapter struct {
	ClassNetInst string // Class\Net\0005
	Desc         string // DriverDesc, e.g. "ts98 Virtual Network Adapter"
	DeviceVxDs   string // the discriminator, e.g. "TS98MIN.SYS"
	Mac          string // NetworkAddress if the key carries one
	Bus          string // BusRoot or BusUnlocated
	EnumInst     string // Enum\Root\Net\0004
	MstcpBinding int    // the MSTCP\NNNN suffix; -1 when unknown or absent
	NetTransInst string // resolved Class\NetTrans instance; "" when unresolved
	Ours         bool   // DeviceVxDs names our driver file
}

// String is one line, for logs. Field order matches the audit banner so a log
// line can be read against the legend without decoding it.
func (a Adapter) String() string {
	state := "UNRESOLVED"
	if a.NetTransInst != "" {
		state = "NetTrans\\" + a.NetTransInst
	} else if a.Bus == BusUnlocated {
		state = "ENUM-NOT-FOUND"
	} else {
		state = "NO-TCPIP"
	}
	bus := a.Bus
	if bus == BusUnlocated {
		bus = "?"
	}
	mine := ""
	if a.Ours {
		mine = " OURS"
	}
	return fmt.Sprintf("Net\\%s [%s] dvxd=%s bus=%s enum=%s bind=%d -> %s%s",
		a.ClassNetInst, a.Desc, a.DeviceVxDs, bus, a.EnumInst, a.MstcpBinding, state, mine)
}

// AuditReport is the result of one walk.
type AuditReport struct {
	Family []string // the MSTCP-family Class\NetTrans instances, ascending

	Adapters   []Adapter // everything found under Class\Net
	Resolved   []Adapter // those with a Class\NetTrans target
	Unresolved []Adapter // those whose enum entry could not be located
	NoTCPIP    []Adapter // located, but TCP/IP is not bound to them

	// Collisions names a Class\NetTrans instance that more than one adapter
	// resolved to. Non-empty means DO NOT WRITE.
	Collisions []string
}

// String renders the whole audit for a log, one line per adapter plus the verdict.
func (a *AuditReport) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "netconf audit: MSTCP family %v; %d adapter(s), %d resolved, %d no-tcpip, %d unresolved",
		a.Family, len(a.Adapters), len(a.Resolved), len(a.NoTCPIP), len(a.Unresolved))
	for _, ad := range a.Adapters {
		b.WriteString("\nnetconf audit   " + ad.String())
	}
	for _, c := range a.Collisions {
		b.WriteString("\nnetconf audit   COLLISION " + c)
	}
	return b.String()
}

// Complete reports whether every adapter was accounted for. It is deliberately a
// separate question from "no collisions": an audit that could not see half the
// adapters is not a clean audit, and callers must not present it as one.
func (a *AuditReport) Complete() bool { return len(a.Unresolved) == 0 }

// Audit walks every adapter under Class\Net and resolves each one. It reads
// nothing and changes nothing.
func Audit() (*AuditReport, error) {
	if err := openReg(); err != nil {
		return nil, err
	}
	out := &AuditReport{}
	fam, err := mstcpFamily()
	if err != nil {
		return nil, err
	}
	out.Family = fam

	// Pass 1: every adapter. Class\Net instances are named 0000..001F, so this is
	// a probe, not an enumeration -- the technique this entire package uses.
	// Which adapter is "ours" comes from DeviceVxDs, the same discriminator
	// Find() uses -- deliberately not by calling Find(), so an audit can still
	// run and still report on a machine where Find() fails.
	for i := 0; i < maxInstances; i++ {
		name := fmt.Sprintf("%04d", i)
		h, e := regOpen(hklm, pathClassNet+`\`+name, keyRead)
		if e != nil {
			continue // probing, not enumerating
		}
		dv, _ := regString(h, "DeviceVxDs")
		desc, _ := regString(h, "DriverDesc")
		mac, _ := regString(h, "NetworkAddress")
		regClose(h)
		if strings.TrimSpace(dv) == "" && strings.TrimSpace(desc) == "" {
			continue // an instance key that opened but describes nothing
		}
		out.Adapters = append(out.Adapters, Adapter{
			ClassNetInst: name,
			Desc:         desc,
			DeviceVxDs:   dv,
			Mac:          mac,
			MstcpBinding: -1,
			Ours:         strings.Contains(strings.ToUpper(dv), strings.ToUpper(DriverFile)),
		})
	}

	// Pass 2: every root-enumerated adapter, in ONE sweep of Enum\Root\Net. Each
	// instance's Driver value is the join back to Class\Net, so this single pass
	// maps all root adapters at once -- no per-adapter re-walk.
	type rootInfo struct {
		enumInst string
		binding  int
	}
	byDriver := map[string]rootInfo{}
	for i := 0; i < maxInstances; i++ {
		name := fmt.Sprintf("%04d", i)
		h, e := regOpen(hklm, pathEnumRootNet+`\`+name, keyRead)
		if e != nil {
			continue
		}
		drv, _ := regString(h, "Driver")
		regClose(h)
		drv = strings.TrimSpace(drv)
		if !strings.HasPrefix(strings.ToUpper(drv), "NET\\") {
			continue // not a network adapter's enum entry
		}
		bind, berr := findMstcpBinding(name)
		if berr != nil {
			bind = -1 // located, but TCP/IP is not bound to it
		}
		byDriver[strings.ToUpper(drv)] = rootInfo{enumInst: name, binding: bind}
	}

	// Join, and resolve each adapter that has a binding.
	targets := map[string][]string{} // Class\NetTrans instance -> adapter labels
	for i := range out.Adapters {
		ad := &out.Adapters[i]
		ri, ok := byDriver[strings.ToUpper(`Net\`+ad.ClassNetInst)]
		if !ok {
			ad.Bus = BusUnlocated
			out.Unresolved = append(out.Unresolved, *ad)
			continue
		}
		ad.Bus = BusRoot
		ad.EnumInst = ri.enumInst
		ad.MstcpBinding = ri.binding
		switch {
		case ri.binding < 0:
			out.NoTCPIP = append(out.NoTCPIP, *ad)
		case ri.binding >= len(fam):
			// Out of range is its own kind of wrong: the binding names an ordinal
			// the family does not have. Say so rather than call it unresolved.
			ad.NetTransInst = ""
			out.Collisions = append(out.Collisions,
				fmt.Sprintf("Net\\%s binds MSTCP\\%04d but the family %v has only %d member(s)",
					ad.ClassNetInst, ri.binding, fam, len(fam)))
			out.NoTCPIP = append(out.NoTCPIP, *ad)
		default:
			ad.NetTransInst = fam[ri.binding]
			out.Resolved = append(out.Resolved, *ad)
			labels := targets[ad.NetTransInst]
			targets[ad.NetTransInst] = append(labels, "Net\\"+ad.ClassNetInst)
		}
	}

	for inst, labels := range targets {
		if len(labels) > 1 {
			sort.Strings(labels)
			out.Collisions = append(out.Collisions,
				fmt.Sprintf("Class\\NetTrans\\%s claimed by %d adapters: %s",
					inst, len(labels), strings.Join(labels, ", ")))
		}
	}
	sort.Strings(out.Collisions)
	return out, nil
}
