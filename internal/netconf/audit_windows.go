// internal/netconf/audit_windows.go — the pre-write collision check.
//
// WHY THIS EXISTS. Find() resolves OUR adapter to one Class\NetTrans instance by
// ordinal (netconf_windows.go, docs/20 §10.26/§10.27). The target key is anonymous:
// every Class\NetTrans instance in the MSTCP family carries the same values and
// differs only in IPAddress/IPMask — measured on the guest (RTNT.TXT, re-confirmed
// NC2.TXT), 0001/0002/0003/0005 are identical apart from the address. There is no
// back-pointer from a TCP/IP key to the adapter that owns it.
//
// So if the ordinal is ever wrong the write lands on ANOTHER adapter's TCP/IP key,
// and nothing in the target key reveals that. Apply's address guard does not catch
// it either, because every other instance in the family reads 0.0.0.0 — a
// wrong-ordinal write onto SLiRP, the box's only route to the control plane, would
// pass the guard and quietly take SLiRP's address away.
//
// This file is what catches it. It walks EVERY adapter the registry knows about,
// resolves each through the same chain Find() uses, and reports:
//
//   - Collisions: two adapters resolving to the same Class\NetTrans instance.
//     That is the failure mode. Apply refuses to write when it is non-empty.
//   - Unresolved: adapters this code could not place. The audit is then partial and
//     says so; a partial audit must never be read as a clean bill of health.
//
// IT COVERS PCI ADAPTERS, AND DID NOT USED TO. The first version probed fixed
// 0000..001F key names, like the rest of the package, and so could only see
// root-enumerated devices: a PCI NIC's enum key is named after its hardware ID
// (VEN_1022&DEV_2000&SUBSYS_20001022&REV_40\BUS_00&DEV_0A&FUNC_00) and cannot be
// guessed. That limitation was inherited from a wrong measurement, not imposed by
// Windows — see enum_windows.go and docs/20 §10.28. RegEnumKeyExA enumerates fine,
// so ScanEnumTree walks every bus under HKLM\Enum by name and PCI adapters are now
// resolved like any other.
//
// PROVEN READ-ONLY ON THE GUEST 2026-12-10 (NC2.TXT, the probe-only version): 5
// adapters, 3 resolved, 0 collisions, ours -> NetTrans\0005. Combined with the
// offline Enum\PCI export that formed a complete bijection — bindings 0,1,2,3 onto
// family members 0001,0002,0003,0005, each used once — which is both the strongest
// confirmation of 0-based indexing and proof that no collision exists on that
// machine. docs/20 §10.29. The enumerated version below should reproduce that AND
// resolve the fourth adapter itself; NC4.TXT is the check.
package netconf

import (
	"fmt"
	"sort"
	"strings"
)

// BusUnlocated is Adapter.Bus when no enum key could be found for an adapter.
const BusUnlocated = ""

// Adapter is one network adapter as the registry sees it, plus the TCP/IP key it
// resolves to (empty when it does not resolve).
type Adapter struct {
	ClassNetInst string // Class\Net class-instance key, e.g. "0005"
	Desc         string // DriverDesc, e.g. "ts98 Virtual Network Adapter"
	DeviceVxDs   string // the discriminator, e.g. "TS98MIN.SYS"
	Mac          string // NetworkAddress if the key carries one
	Bus          string // "Root", "PCI", ... or BusUnlocated
	EnumPath     string // full HKLM-relative enum key
	MstcpBinding int    // the MSTCP\NNNN suffix; -1 when unknown or absent
	NetTransInst string // resolved Class\NetTrans instance; "" when unresolved
	Ours         bool   // DeviceVxDs names our driver file
}

// String is one line, for logs.
func (a Adapter) String() string {
	state := "ENUM-NOT-FOUND"
	switch {
	case a.NetTransInst != "":
		state = "NetTrans\\" + a.NetTransInst
	case a.Bus != BusUnlocated:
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
		a.ClassNetInst, a.Desc, a.DeviceVxDs, bus, a.EnumPath, a.MstcpBinding, state, mine)
}

// EnumHit is one key under HKLM\Enum whose Driver value names a network class
// instance — that is, one enumerated network adapter.
type EnumHit struct {
	Bus     string // "Root", "PCI", ...
	Path    string // full HKLM-relative path to the instance key
	Driver  string // "Net\0005"
	Desc    string // DeviceDesc
	Binding int    // MSTCP\NNNN suffix, -1 when TCP/IP is not bound
}

// AuditReport is the result of one walk.
type AuditReport struct {
	Family []string // the MSTCP-family Class\NetTrans instances, ascending

	Adapters   []Adapter
	Resolved   []Adapter
	Unresolved []Adapter // enum entry could not be located
	NoTCPIP    []Adapter // located, but TCP/IP is not bound to them

	// How each walk was done, so "found 5" can be read honestly: enumeration
	// finding five, probing finding five, and probing finding five of seven are
	// three different statements.
	ClassNetMethod string
	EnumMethod     string

	// Collisions names a Class\NetTrans instance more than one adapter resolved
	// to. Non-empty means DO NOT WRITE.
	Collisions []string

	// EnumHits is every network adapter found under HKLM\Enum, kept so a wrong
	// audit can be argued with instead of merely distrusted.
	EnumHits []EnumHit
}

// String renders the whole audit for a log.
func (a *AuditReport) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "netconf audit: MSTCP family %v; %d adapter(s), %d resolved, %d no-tcpip, %d unresolved (class\\net walk: %s; enum walk: %s, %d net key(s) found)",
		a.Family, len(a.Adapters), len(a.Resolved), len(a.NoTCPIP), len(a.Unresolved),
		a.ClassNetMethod, a.EnumMethod, len(a.EnumHits))
	for _, ad := range a.Adapters {
		b.WriteString("\nnetconf audit   " + ad.String())
	}
	for _, c := range a.Collisions {
		b.WriteString("\nnetconf audit   COLLISION " + c)
	}
	return b.String()
}

// Complete reports whether every adapter was accounted for. Deliberately separate
// from "no collisions": an audit that could not see half the adapters is not clean.
func (a *AuditReport) Complete() bool { return len(a.Unresolved) == 0 }

// ScanEnumTree walks HKLM\Enum looking for keys whose Driver value names a
// Class\Net instance.
//
// The tree is not one shape. Root-enumerated devices live at
// Enum\Root\Net\<instance>; PCI devices at Enum\PCI\<HardwareID>\<instance>. So the
// walk goes three levels under Enum and tests BOTH depth-2 and depth-3 keys for a
// Net Driver value, which covers the container form and the instance form without
// hardcoding either bus name.
//
// Depth is capped deliberately: instance keys have LogConfig, Bindings and
// ChildNNNN children, and nothing interesting lives below them. Walking into those
// would multiply the work for no extra adapters.
func ScanEnumTree() (hits []EnumHit, method string) {
	buses, busHow := EnumKeysOrProbe(`Enum`)
	method = fmt.Sprintf("buses=%v (%s)", buses, busHow)
	for _, bus := range buses {
		l1, _ := EnumKeysOrProbe(`Enum\` + bus)
		for _, c1 := range l1 {
			if strings.EqualFold(c1, "LogConfig") || strings.EqualFold(c1, "Bindings") {
				continue
			}
			p1 := `Enum\` + bus + `\` + c1
			// Depth 2: does this key itself name a Net instance?
			if h, ok := enumHit(bus, p1); ok {
				hits = append(hits, h)
			}
			// Depth 3: the usual place.
			l2, _ := EnumKeysOrProbe(p1)
			for _, c2 := range l2 {
				up := strings.ToUpper(c2)
				if strings.EqualFold(c2, "LogConfig") || strings.EqualFold(c2, "Bindings") ||
					strings.HasPrefix(up, "CHILD") {
					continue
				}
				if h, ok := enumHit(bus, p1+`\`+c2); ok {
					hits = append(hits, h)
				}
			}
		}
	}
	return hits, method
}

// enumHit reports whether the key at path is an enumerated network adapter, and
// returns its details if so.
func enumHit(bus, path string) (EnumHit, bool) {
	h, err := regOpen(hklm, path, keyRead)
	if err != nil {
		return EnumHit{}, false
	}
	drv, _ := regString(h, "Driver")
	desc, _ := regString(h, "DeviceDesc")
	regClose(h)
	drv = strings.TrimSpace(drv)
	if !strings.HasPrefix(strings.ToUpper(drv), `NET\`) {
		return EnumHit{}, false
	}
	out := EnumHit{Bus: bus, Path: path, Driver: drv, Desc: desc, Binding: -1}
	// The binding lives in a Bindings subkey. Its ABSENCE is meaningful: TCP/IP is
	// not bound to this adapter, which is different from not finding the adapter at
	// all, and the audit reports the two separately.
	if b, berr := findMstcpBindingAt(path); berr == nil {
		out.Binding = b
	}
	return out, true
}

// Audit walks every adapter under Class\Net and resolves each one. It reads nothing
// and changes nothing.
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

	// Pass 1: every adapter. Enumerated now, with the fixed-name probe kept as a
	// fallback — see enum_windows.go for why the fallback is worth keeping.
	insts, how := EnumKeysOrProbe(pathClassNet)
	out.ClassNetMethod = how
	for _, name := range insts {
		// Class\Net can carry non-numeric children; those are not adapter
		// instances and would only add noise.
		if !looksLikeInstanceKey(name) {
			continue
		}
		h, e := regOpen(hklm, pathClassNet+`\`+name, keyRead)
		if e != nil {
			continue
		}
		dv, _ := regString(h, "DeviceVxDs")
		desc, _ := regString(h, "DriverDesc")
		mac, _ := regString(h, "NetworkAddress")
		regClose(h)
		if strings.TrimSpace(dv) == "" && strings.TrimSpace(desc) == "" {
			continue // opened, but describes nothing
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

	// Pass 2: every enumerated adapter, in one tree walk. The Driver value is the
	// join back to Class\Net, and it is the only join there is.
	hits, enumHow := ScanEnumTree()
	out.EnumMethod = enumHow
	out.EnumHits = hits
	byDriver := map[string]EnumHit{}
	for _, h := range hits {
		// Two keys claiming the same Driver value is itself worth surfacing, but it
		// is a PnP database problem rather than a TCP/IP one, so the first wins.
		k := strings.ToUpper(h.Driver)
		if _, dup := byDriver[k]; !dup {
			byDriver[k] = h
		}
	}

	// Join, and resolve each adapter that has a binding.
	targets := map[string][]string{}
	for i := range out.Adapters {
		ad := &out.Adapters[i]
		hit, ok := byDriver[strings.ToUpper(`Net\`+ad.ClassNetInst)]
		if !ok {
			ad.Bus = BusUnlocated
			out.Unresolved = append(out.Unresolved, *ad)
			continue
		}
		ad.Bus = hit.Bus
		ad.EnumPath = hit.Path
		ad.MstcpBinding = hit.Binding
		switch {
		case hit.Binding < 0:
			out.NoTCPIP = append(out.NoTCPIP, *ad)
		case hit.Binding >= len(fam):
			ad.NetTransInst = ""
			out.Collisions = append(out.Collisions,
				fmt.Sprintf("Net\\%s binds MSTCP\\%04d but the family %v has only %d member(s)",
					ad.ClassNetInst, hit.Binding, fam, len(fam)))
			out.NoTCPIP = append(out.NoTCPIP, *ad)
		default:
			// X2: resolve through the binding's Driver pointer, the same read
			// Find() uses — an audit that resolved by ordinal could certify a
			// mapping the writer no longer uses.
			inst, perr := findNetTransForBinding(hit.Binding)
			if perr != nil {
				ad.NetTransInst = ""
				out.Unresolved = append(out.Unresolved, *ad)
				continue
			}
			ad.NetTransInst = inst
			out.Resolved = append(out.Resolved, *ad)
			targets[ad.NetTransInst] = append(targets[ad.NetTransInst], "Net\\"+ad.ClassNetInst)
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

// looksLikeInstanceKey keeps the adapter list to class instances: the four-digit
// form this package has always used.
func looksLikeInstanceKey(s string) bool {
	if len(s) != 4 {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
