// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

// Package netconf gives this node an IP address on the ts98 miniport adapter
// without a human editing the registry. It is the step that turns "the node
// authenticated" into "this machine is on the tailnet".
//
// # WHY THIS IS NOT JUST WRITING A KNOWN REGISTRY VALUE
//
// The address lives in
//
//	HKLM\System\CurrentControlSet\Services\Class\NetTrans\<NNNN>
//	   "IPAddress"=REG_SZ   "IPMask"=REG_SZ
//
// and the instance number is not stable and not guessable. On the build guest
// the working key is 0005, and 0005 is also the number a hand-written .reg file
// used for a week, which is exactly how a coincidence gets mistaken for a rule.
// The same box holds four TCP/IP instances -- 0001, 0002, 0003 and 0005 -- and
// every one of them has "DriverDesc"="TCP/IP" and an identical DeviceVxDs list.
// Nothing inside a NetTrans instance says which network adapter it belongs to.
// That is why probe/ts98ip's DriverDesc match cannot work: it matches four keys
// and picks one.
//
// THE CHAIN THAT DOES IDENTIFY IT (measured on the build guest 2026-12-10 by
// exporting all three keys to a floppy and reading them here)
//
//	(1) Class\Net\<n>            "DeviceVxDs"="TS98MIN.SYS"      <- names OUR driver
//	                             "NetworkAddress"="02-54-39-38-00-01"
//	                             "DriverDesc"="ts98 Virtual Network Adapter"
//	(2) Enum\Root\Net\<i>        "Driver"="Net\<n>"              <- same object, enumerated
//	                             "DeviceDesc"="ts98 Virtual Network Adapter"
//	(3) Enum\Root\Net\<i>\Bindings  a value NAMED "MSTCP\<NNNN>" <- the transport bound to it
//	(4) Enum\Network\MSTCP\<NNNN>  "Driver" value <- names the exact Class\NetTrans key
//
// Step 4 used to be an ordinal inference (the Nth MSTCP-family NetTrans instance,
// ascending), corroborated on one machine and wrong in the field: on a box where
// an orphan instance shifts the list, the ordinal picks a key that is not the
// adapter's binding (to-do X2, the APIPA-after-clean-setup failure of 2026-12-11).
// The binding's NNNN is an instance under Enum\Network\MSTCP whose "Driver" value
// 98 itself wrote at bind time — a read, not an inference. findNetTransForBinding
// refuses any key that lacks DeviceVxDs (an orphan cannot be a live binding).
//
// The guard in Apply stays regardless: a key that already holds a different,
// non-zero address is evidence something upstream is wrong, and Apply refuses to
// write rather than clobbering somebody else's adapter.
//
// ENFORCEMENT OF THE 9x RULES THIS PACKAGE RUNS UNDER
//
//   - RegOpenKeyExA is NOT exported by 98's kernel32 (measured: #127). Each
//     procedure is resolved on its own and its providing module recorded, because
//     the registry API here is split across two DLLs and picking one module for
//     the whole set is the wrong shape.
//   - The walks in THIS FILE still probe the fixed names 0000..001F with
//     RegOpenKeyExA rather than enumerating. That is a workaround, and the
//     measurement behind it was wrong: the note it came from said "RegEnumKeyA
//     reports zero subkeys", and re-measuring on the guest (docs/20 10.28) shows
//     RegEnumKeyA actually returns #87 ERROR_INVALID_PARAMETER for every key, at
//     every buffer size from 33 to 512, under both KEY_READ and
//     KEY_ENUMERATE_SUB_KEYS -- and kernel32 exports it not at all. RegEnumKeyExA
//     from advapi32 enumerates correctly, and RegQueryInfoKeyA and RegEnumValueA
//     both work. So enumeration IS available here: Audit() uses it
//     (audit_windows.go via enum_windows.go) and therefore sees PCI adapters.
//     Find() and mstcpFamily() still probe, which is correct but capped at 32
//     instances -- converting them is an open item in rules.md, not a correctness
//     problem, because the keys they look for are always the numeric form.
//   - HKLM\Enum is used directly. The CurrentControlSet alias for it is not
//     assumed to exist on 9x; the path used here is the one that actually
//     exported on the guest.
//   - No O_APPEND, no ntdll, no W-form APIs. Logging goes through the caller's
//     logf, not through a file this package opens.
package netconf

import (
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

// Identity of our adapter, as it appears in the registry. Both come from the
// INF we install, so they are ours to rely on: DeviceVxDs is the driver file
// name and AdapterDesc is the DriverDesc the INF writes.
const (
	DriverFile  = "TS98MIN.SYS"
	AdapterDesc = "ts98 Virtual Network Adapter"
)

const (
	pathClassNet    = `SYSTEM\CurrentControlSet\Services\Class\Net`
	pathClassNetTr  = `SYSTEM\CurrentControlSet\Services\Class\NetTrans`
	pathEnumRootNet = `Enum\Root\Net` // directly under HKLM, not under CurrentControlSet

	hklm            = uintptr(0x80000002)
	keyRead         = 0x00020019 // STANDARD_RIGHTS_READ|QUERY_VALUE|ENUMERATE_SUB_KEYS|NOTIFY
	keyWrite        = 0x00020006 // STANDARD_RIGHTS_WRITE|SET_VALUE|CREATE_SUB_KEY
	regSZ           = 1
	regDword        = 4
	errorSuccess    = 0
	errFileNotFound = 2 // RegQueryValueExA on a value name that is not there

	// maxInstances bounds every probe loop. 32 is generous: a 9x box with more
	// than 32 net instances is a different problem, and an unbounded loop that
	// relies on enumeration is the thing we are avoiding.
	maxInstances = 32
	// maxBindings bounds the MSTCP\NNNN probe over the Bindings value names.
	maxBindings = 32
)

// ---- registry access --------------------------------------------------------

type regAPI struct {
	open, query, set, closeKey *syscall.LazyProc
	from                       string
}

var reg regAPI

// openReg resolves the registry entry points once, each from whichever module
// actually exports it, and records which. Resolving up front rather than lazily
// means a missing export produces one clear line instead of a Go panic halfway
// through a walk.
func openReg() error {
	if reg.open != nil {
		return nil
	}
	want := []struct {
		name string
		slot **syscall.LazyProc
	}{
		{"RegOpenKeyExA", &reg.open},
		{"RegQueryValueExA", &reg.query},
		{"RegSetValueExA", &reg.set},
		{"RegCloseKey", &reg.closeKey},
	}
	var missing []string
	for _, w := range want {
		var found *syscall.LazyProc
		var mod string
		for _, m := range []string{"kernel32.dll", "advapi32.dll"} {
			p := syscall.NewLazyDLL(m).NewProc(w.name)
			// Find() returns nil ONLY when the export exists. Inverting this test
			// is what once accepted a kernel32 with no RegOpenKeyExA and then
			// panicked on Addr().
			if err := p.Find(); err == nil {
				found, mod = p, m
				break
			}
		}
		if found == nil {
			missing = append(missing, w.name)
			continue
		}
		*w.slot = found
		if !strings.Contains(reg.from, mod) {
			if reg.from == "" {
				reg.from = mod
			} else {
				reg.from += "+" + mod
			}
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("registry API missing on this platform: %s (looked in kernel32.dll and advapi32.dll)",
			strings.Join(missing, ", "))
	}
	return nil
}

// Each wrapper below is counted against the Win32 prototype in its comment, not
// against the others: an argument-count slip compiles, links, and reports
// somebody else's failure (docs/20 10.21 cost a VM cycle to find one).

// regOpen: RegOpenKeyExA(hKey, lpSubKey, ulOptions, samDesired, phkResult)
func regOpen(parent uintptr, sub string, access uint32) (uintptr, error) {
	b, err := syscall.BytePtrFromString(sub)
	if err != nil {
		return 0, err
	}
	var h uintptr
	r, _, e := syscall.SyscallN(reg.open.Addr(), parent,
		uintptr(unsafe.Pointer(b)), 0, uintptr(access), uintptr(unsafe.Pointer(&h)))
	runtime.KeepAlive(b)
	if r != errorSuccess {
		return 0, fmt.Errorf("RegOpenKeyExA(%s): %w", sub, syscall.Errno(r))
	}
	_ = e
	return h, nil
}

// regClose: RegCloseKey(hKey)
func regClose(h uintptr) {
	if h == 0 {
		return
	}
	_, _, _ = syscall.SyscallN(reg.closeKey.Addr(), h)
}

// regString: RegQueryValueExA(hKey, lpValueName, NULL, lpType, lpData, lpcbData)
// The two-call shape: NULL data to get the size, then the real read.
func regString(h uintptr, name string) (string, error) {
	nb, err := syscall.BytePtrFromString(name)
	if err != nil {
		return "", err
	}
	defer runtime.KeepAlive(nb)

	var typ, size uint32
	r, _, _ := syscall.SyscallN(reg.query.Addr(), h, uintptr(unsafe.Pointer(nb)),
		0, uintptr(unsafe.Pointer(&typ)), 0, uintptr(unsafe.Pointer(&size)))
	if r != errorSuccess {
		return "", fmt.Errorf("RegQueryValueExA(%s) size: %w", name, syscall.Errno(r))
	}
	if typ != regSZ {
		return "", fmt.Errorf("RegQueryValueExA(%s): expected REG_SZ, type is %d", name, typ)
	}
	if size == 0 || size > 4096 {
		return "", fmt.Errorf("RegQueryValueExA(%s): implausible size %d", name, size)
	}
	buf := make([]byte, size)
	r, _, _ = syscall.SyscallN(reg.query.Addr(), h, uintptr(unsafe.Pointer(nb)),
		0, uintptr(unsafe.Pointer(&typ)), uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)))
	if r != errorSuccess {
		return "", fmt.Errorf("RegQueryValueExA(%s) data: %w", name, syscall.Errno(r))
	}
	return strings.TrimRight(string(buf[:size]), "\x00"), nil
}

// regHas: does a value name exist? RegQueryValueExA with every out pointer NULL
// still reports whether the value is there, which is what lets us probe the
// Bindings value names instead of enumerating them.
func regHas(h uintptr, name string) bool {
	nb, err := syscall.BytePtrFromString(name)
	if err != nil {
		return false
	}
	defer runtime.KeepAlive(nb)
	r, _, _ := syscall.SyscallN(reg.query.Addr(), h, uintptr(unsafe.Pointer(nb)), 0, 0, 0, 0)
	return r == errorSuccess
}

// regSetString: RegSetValueExA(hKey, lpValueName, Reserved, dwType, lpData, cbData).
// REG_SZ on the wire is the text plus one terminating NUL, and the length
// includes it -- writing the bare text is how you get a value that reads back
// with a byte of garbage on the end.
func regSetString(h uintptr, name, value string) error {
	nb, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	defer runtime.KeepAlive(nb)
	data := append([]byte(value), 0)
	r, _, _ := syscall.SyscallN(reg.set.Addr(), h, uintptr(unsafe.Pointer(nb)), 0,
		uintptr(regSZ), uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)))
	runtime.KeepAlive(data)
	if r != errorSuccess {
		return fmt.Errorf("RegSetValueExA(%s=%q): %w", name, value, syscall.Errno(r))
	}
	return nil
}

// regSetDword: RegSetValueExA with dwType=REG_DWORD. lpData points at the four
// bytes themselves, so pass &v -- handing SyscallN the value as a uintptr writes
// the wrong shape and it reads back as garbage on the next word.
func regSetDword(h uintptr, name string, value uint32) error {
	nb, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	defer runtime.KeepAlive(nb)
	v := value
	r, _, _ := syscall.SyscallN(reg.set.Addr(), h, uintptr(unsafe.Pointer(nb)), 0,
		uintptr(regDword), uintptr(unsafe.Pointer(&v)), 4)
	runtime.KeepAlive(v)
	if r != errorSuccess {
		return fmt.Errorf("RegSetValueExA(%s=%d): %w", name, value, syscall.Errno(r))
	}
	return nil
}

// regDwordVal: RegQueryValueExA for a REG_DWORD, two-call shape like regString.
// A value name that is not there is a REAL answer, not a failure -- 98 treats an
// absent EnableDHCP as 0 -- so it comes back as exists=false with a nil error.
func regDwordVal(h uintptr, name string) (val uint32, exists bool, err error) {
	nb, err := syscall.BytePtrFromString(name)
	if err != nil {
		return 0, false, err
	}
	defer runtime.KeepAlive(nb)
	var typ, size uint32
	r, _, _ := syscall.SyscallN(reg.query.Addr(), h, uintptr(unsafe.Pointer(nb)),
		0, uintptr(unsafe.Pointer(&typ)), 0, uintptr(unsafe.Pointer(&size)))
	if r == errFileNotFound {
		return 0, false, nil
	}
	if r != errorSuccess {
		return 0, false, fmt.Errorf("RegQueryValueExA(%s) size: %w", name, syscall.Errno(r))
	}
	if typ != regDword || size != 4 {
		return 0, true, fmt.Errorf("RegQueryValueExA(%s): expected REG_DWORD, got type %d size %d", name, typ, size)
	}
	var v uint32
	r, _, _ = syscall.SyscallN(reg.query.Addr(), h, uintptr(unsafe.Pointer(nb)),
		0, uintptr(unsafe.Pointer(&typ)), uintptr(unsafe.Pointer(&v)),
		uintptr(unsafe.Pointer(&size)))
	if r != errorSuccess {
		return 0, true, fmt.Errorf("RegQueryValueExA(%s) data: %w", name, syscall.Errno(r))
	}
	return v, true, nil
}

// ---- what we found ----------------------------------------------------------

// Target is the resolved answer: which registry key holds this adapter's TCP/IP
// address, plus everything that went into the decision, so a wrong answer can be
// argued with instead of merely trusted.
type Target struct {
	NetTransInst string // "0005" -- the key to write
	ClassNetInst string // "0005" -- Class\Net instance that names our driver
	EnumInst     string // "0004" -- Enum\Root\Net instance for the same adapter
	MstcpInst    int    // 3      -- the MSTCP ordinal in that adapter's Bindings
	Ordinal      int    // 3      -- index into the ascending MSTCP-family list

	AdapterDesc string // DriverDesc of the adapter
	AdapterMAC  string // NetworkAddress from Class\Net, may be empty

	// MstcpFamily is the ascending list step 4 built, so the ordinal that was
	// used can be re-read without re-walking the registry.
	MstcpFamily []string

	// KeyPath is the full HKLM path, for messages and for a human verifying.
	KeyPath string

	// GUID, when non-empty, marks an NT target (netconf_nt.go): KeyPath is then
	// the Tcpip\Parameters\Interfaces key and the 9x instance fields above are
	// unused. 9x targets never set it, so every 9x code path stays as it was.
	GUID string
}

// RegFrom names the DLL(s) the registry API came from, which on 98 is not one.
func RegFrom() string { return reg.from }

func (t *Target) String() string {
	if t.GUID != "" {
		return fmt.Sprintf("NT interface %s (adapter %q)", t.GUID, t.AdapterDesc)
	}
	return fmt.Sprintf("Class\\NetTrans\\%s (adapter %q mac %s, Class\\Net\\%s, Enum\\Root\\Net\\%s, binding MSTCP\\%04d via Driver pointer)",
		t.NetTransInst, t.AdapterDesc, t.AdapterMAC, t.ClassNetInst, t.EnumInst, t.MstcpInst)
}

// ---- the walk ---------------------------------------------------------------

// findClassNet returns the Class\Net instance whose DeviceVxDs names our driver.
// DeviceVxDs is the discriminator, not DriverDesc: the description is a string
// the INF happens to write and the user can rename it in the Network applet,
// while DeviceVxDs is what the loader actually loads.
func findClassNet() (inst, desc, mac string, err error) {
	for i := 0; i < maxInstances; i++ {
		name := fmt.Sprintf("%04d", i)
		h, e := regOpen(hklm, pathClassNet+`\`+name, keyRead)
		if e != nil {
			continue // does not exist; probing, not enumerating
		}
		dv, _ := regString(h, "DeviceVxDs")
		if strings.Contains(strings.ToUpper(dv), strings.ToUpper(DriverFile)) {
			desc, _ = regString(h, "DriverDesc")
			mac, _ = regString(h, "NetworkAddress")
			regClose(h)
			return name, desc, mac, nil
		}
		regClose(h)
	}
	return "", "", "", fmt.Errorf("no %s instance has DeviceVxDs containing %s: the adapter is not installed. "+
		"Install it from the Network applet before running setup", pathClassNet, DriverFile)
}

// findEnumInst returns the Enum\Root\Net instance whose Driver value points at
// Class\Net\<classNetInst>. That pointer is the join, and it is the only one:
// the adapter class key carries no binding of its own.
func findEnumInst(classNetInst string) (string, string, error) {
	want := `Net\` + classNetInst
	for i := 0; i < maxInstances; i++ {
		name := fmt.Sprintf("%04d", i)
		h, e := regOpen(hklm, pathEnumRootNet+`\`+name, keyRead)
		if e != nil {
			continue
		}
		drv, _ := regString(h, "Driver")
		if strings.EqualFold(strings.TrimSpace(drv), want) {
			desc, _ := regString(h, "DeviceDesc")
			regClose(h)
			return name, desc, nil
		}
		regClose(h)
	}
	return "", "", fmt.Errorf("no %s instance has Driver=%q: the adapter is installed but was never enumerated",
		pathEnumRootNet, want)
}

// findMstcpBinding returns the MSTCP ordinal bound to a root-enumerated adapter,
// named by its instance under Enum\Root\Net. Thin wrapper over findMstcpBindingAt.
func findMstcpBinding(enumInst string) (int, error) {
	return findMstcpBindingAt(pathEnumRootNet + `\` + enumInst)
}

// findMstcpBindingAt returns the MSTCP ordinal named by the Bindings subkey of ANY
// enumerated adapter instance, given that instance's full HKLM-relative path. It
// takes a path rather than an instance number because the instance number only
// identifies the key on the ROOT bus: a PCI adapter's instance key is
// Enum\PCI\<HardwareID>\<instance>, and Audit() has to resolve adapters on both.
//
// The value NAMES under Bindings are the answer ("MSTCP\0003"), and the suffix is
// the ordinal into the MSTCP-family NetTrans list (docs/20 10.27, proven on two
// buses). They are probed with RegQueryValueExA rather than enumerated with
// RegEnumValueA: the probe is what has actually run on the guest (NC2.TXT resolved
// three adapters through it), and RegEnumValueA, while measured working in
// isolation (docs/20 10.28), has never resolved a binding here. Proven beats
// plausible.
func findMstcpBindingAt(enumPath string) (int, error) {
	h, err := regOpen(hklm, enumPath+`\Bindings`, keyRead)
	if err != nil {
		return 0, fmt.Errorf("open Bindings for %s: %w", enumPath, err)
	}
	defer regClose(h)
	for n := 0; n < maxBindings; n++ {
		if regHas(h, fmt.Sprintf("MSTCP\\%04d", n)) {
			return n, nil
		}
	}
	return 0, fmt.Errorf("%s\\Bindings names no MSTCP instance: TCP/IP is not bound to the adapter. "+
		"Bind TCP/IP to it in the Network applet", enumPath)
}

// findNetTransForBinding resolves a binding's NNNN — the suffix of the
// "MSTCP\NNNN" value name under an adapter's Bindings — to its exact
// Class\NetTrans instance through the Enum\Network\MSTCP\<NNNN> "Driver" value
// (X2: a read of the mapping 98 wrote at bind time, replacing the ordinal).
// The recorded Driver forms are a bare instance number or a path ending in one,
// so the last four-digit group wins. A key with no DeviceVxDs is an orphan
// instance: refused loudly rather than written through.
func findNetTransForBinding(binding int) (string, error) {
	p := fmt.Sprintf(`Enum\Network\MSTCP\%04d`, binding)
	h, err := regOpen(hklm, p, keyRead)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", p, err)
	}
	drv, derr := regString(h, "Driver")
	regClose(h)
	if derr != nil {
		return "", fmt.Errorf("read Driver from %s: %w", p, derr)
	}
	inst := ""
	for i := 0; i+4 <= len(drv); i++ {
		g := drv[i : i+4]
		digits := true
		for c := 0; c < 4; c++ {
			if g[c] < '0' || g[c] > '9' {
				digits = false
				break
			}
		}
		if digits {
			inst = g
		}
	}
	if inst == "" {
		return "", fmt.Errorf("%s Driver=%q names no four-digit instance", p, drv)
	}
	h2, err := regOpen(hklm, pathClassNetTr+`\`+inst, keyRead)
	if err != nil {
		return "", fmt.Errorf("%s Driver=%q points at missing %s\\%s: %w", p, drv, pathClassNetTr, inst, err)
	}
	dv, _ := regString(h2, "DeviceVxDs")
	regClose(h2)
	if strings.TrimSpace(dv) == "" {
		return "", fmt.Errorf("%s\\%s (named by %s Driver=%q) has no DeviceVxDs -- an orphan instance "+
			"cannot be this adapter's TCP/IP binding; refusing to write through it", pathClassNetTr, inst, p, drv)
	}
	return inst, nil
}

// mstcpFamily lists, ascending, the Class\NetTrans instances that are TCP/IP --
// identified by Ndi\DeviceID, which is what the transport calls itself, rather
// than by DriverDesc, which is the same string for all of them.
func mstcpFamily() ([]string, error) {
	var out []string
	for i := 0; i < maxInstances; i++ {
		name := fmt.Sprintf("%04d", i)
		h, e := regOpen(hklm, pathClassNetTr+`\`+name+`\Ndi`, keyRead)
		if e != nil {
			continue
		}
		id, _ := regString(h, "DeviceID")
		regClose(h)
		if strings.EqualFold(strings.TrimSpace(id), "MSTCP") {
			out = append(out, name)
		}
	}
	return out, nil
}

// Find resolves the chain. It reads nothing and changes nothing.
func Find() (*Target, error) {
	if IsNT() {
		return findNT() // Windows 2000 and later: netconf_nt.go
	}
	if err := openReg(); err != nil {
		return nil, err
	}

	classNetInst, desc, mac, err := findClassNet()
	if err != nil {
		return nil, err
	}
	enumInst, enumDesc, err := findEnumInst(classNetInst)
	if err != nil {
		return nil, err
	}
	if enumDesc != "" && desc != "" && !strings.EqualFold(enumDesc, desc) {
		// Not fatal -- the enum description is the PnP one and can differ -- but
		// it is worth knowing, because a surprise here is a surprise in the join.
		enumDesc = enumDesc + " (!= class DriverDesc " + desc + ")"
	}
	mstcpInst, err := findMstcpBinding(enumInst)
	if err != nil {
		return nil, err
	}
	fam, err := mstcpFamily()
	if err != nil {
		return nil, err
	}
	if len(fam) == 0 {
		return nil, errors.New(`no Class\NetTrans instance has Ndi DeviceID "MSTCP": TCP/IP is not installed`)
	}
	if mstcpInst >= len(fam) {
		return nil, fmt.Errorf("adapter is bound to MSTCP\\%04d but there are only %d MSTCP-family NetTrans instances (%v); "+
			"the binding and the transports disagree -- rebind TCP/IP to the adapter in the Network applet",
			mstcpInst, len(fam), fam)
	}
	inst, derr := findNetTransForBinding(mstcpInst)
	if derr != nil {
		return nil, derr
	}
	// The pointer and the family list must agree; disagreement means the PnP
	// database is inconsistent and either answer could be wrong.
	inFam := false
	for _, f := range fam {
		if f == inst {
			inFam = true
		}
	}
	if !inFam {
		return nil, fmt.Errorf("binding MSTCP\\%04d points at %s\\%s, which is not in the MSTCP-family list %v -- "+
			"refusing to guess", mstcpInst, pathClassNetTr, inst, fam)
	}

	return &Target{
		NetTransInst: inst,
		ClassNetInst: classNetInst,
		EnumInst:     enumInst,
		MstcpInst:    mstcpInst,
		Ordinal:      mstcpInst,
		AdapterDesc:  desc,
		AdapterMAC:   mac,
		MstcpFamily:  fam,
		KeyPath:      `HKLM\` + pathClassNetTr + `\` + inst,
	}, nil
}

// ---- read and write ---------------------------------------------------------

// Read returns the current IPAddress and IPMask on the target key.
func (t *Target) Read() (ip, mask string, err error) {
	if t.GUID != "" {
		return t.ntRead() // NT target: netconf_nt.go
	}
	if err := openReg(); err != nil {
		return "", "", err
	}
	h, err := regOpen(hklm, pathClassNetTr+`\`+t.NetTransInst, keyRead)
	if err != nil {
		return "", "", err
	}
	defer regClose(h)
	if ip, err = regString(h, "IPAddress"); err != nil {
		return "", "", err
	}
	if mask, err = regString(h, "IPMask"); err != nil {
		return ip, "", err
	}
	return ip, mask, nil
}

// Set writes the static address AND TURNS DHCP OFF. The second half is not a
// nicety: without it the first half does nothing at all.
//
// WHY EnableDHCP BELONGS HERE. On a fresh install 98 creates the adapter's
// TCP/IP key with EnableDHCP=1, and while that flag is set MSTCP ignores
// IPAddress/IPMask entirely -- it broadcasts a DHCPREQUEST, gets no answer on a
// tunnel interface with no server behind it, and self-assigns an APIPA address
// out of 169.254/16 with a /16 mask. Measured on the second guest 2026-12-11:
// setup wrote 100.101.188.88/255.192.0.0, the read-back matched, the reboot
// happened, and ipconfig STILL reported "DHCP Enabled: Yes" with
// 169.254.253.186/255.255.0.0 and a fresh lease timestamp. The first guest never
// showed this because its key had been made static by hand during the TSA.REG
// week, so the flag was already 0 there -- a machine-specific accident that let a
// broken setup look correct for weeks.
//
// NECESSARY, NOT SUFFICIENT -- and the insufficiency was the expensive part.
// Clearing the flag on the WRONG key does nothing, and reading the value back
// successfully does not tell you the key was wrong. On that second guest the flag
// WAS cleared and verified and the adapter STILL came up APIPA after a clean
// reboot, because the ordinal chain netconf then used picked Class\NetTrans\0004,
// an orphan instance, instead of the adapter's real binding. That misidentification
// is now fixed by reading the binding's Driver pointer (X2), but the standing rule
// outlives the bug: a clean setup log does NOT prove the adapter holds the address;
// ipconfig on the adapter's MAC does.
//
// The Dhcp* values are deliberately left alone. With EnableDHCP=0 the stack does
// not consult them, and deleting values we do not have to delete is just extra
// ways to be wrong.
//
// Set does NOT rebind or reboot: 9x reads these at bind time, so the caller
// decides whether to reboot (setup does, deliberately).
func (t *Target) Set(ip, mask string) error {
	if strings.TrimSpace(ip) == "" || strings.TrimSpace(mask) == "" {
		return fmt.Errorf("refusing to write an empty address (%q/%q)", ip, mask)
	}
	if err := openReg(); err != nil {
		return err
	}
	h, err := regOpen(hklm, pathClassNetTr+`\`+t.NetTransInst, keyWrite)
	if err != nil {
		return fmt.Errorf("open %s for write: %w", t.KeyPath, err)
	}
	defer regClose(h)
	if err := regSetString(h, "IPAddress", ip); err != nil {
		return err
	}
	if err := regSetString(h, "IPMask", mask); err != nil {
		return err
	}
	if err := regSetDword(h, "EnableDHCP", 0); err != nil {
		return err
	}
	// Read it back through a fresh handle. A write that reports success and is
	// not there is the failure mode this project has been bitten by before, and
	// it is cheap to rule out here rather than one reboot later.
	back, _, err := t.Read()
	if err != nil {
		return fmt.Errorf("wrote %s but cannot read it back: %w", ip, err)
	}
	if back != ip {
		return fmt.Errorf("wrote IPAddress=%s but it reads back %q on %s", ip, back, t.KeyPath)
	}
	// The DHCP flag gets its own read-back for the same reason, and because it is
	// the one that silently un-does the other two: if it is still set, the
	// address above is decoration and the box will boot into APIPA.
	en, _, derr := t.DHCPEnabled()
	if derr != nil {
		return fmt.Errorf("wrote %s but cannot confirm DHCP is off on %s: %w", ip, t.KeyPath, derr)
	}
	if en {
		return fmt.Errorf("wrote EnableDHCP=0 but DHCP still reads enabled on %s: while DHCP is on, 98 "+
			"ignores IPAddress/IPMask and the adapter takes an APIPA address instead of %s", t.KeyPath, ip)
	}
	return nil
}

// DHCPEnabled reports the EnableDHCP flag on the target key. exists=false means
// the value is absent, which 98 reads as off, so callers that only care about
// "will the static address be honoured" can test `enabled` and ignore `exists`.
func (t *Target) DHCPEnabled() (enabled, exists bool, err error) {
	if err := openReg(); err != nil {
		return false, false, err
	}
	h, err := regOpen(hklm, pathClassNetTr+`\`+t.NetTransInst, keyRead)
	if err != nil {
		return false, false, err
	}
	defer regClose(h)
	v, exists, err := regDwordVal(h, "EnableDHCP")
	if err != nil || !exists {
		return false, exists, err
	}
	return v != 0, true, nil
}

// Apply resolves the target, guards, and writes.
//
// The guard is the whole reason Apply exists as distinct from Set. Before
// writing, Apply looks at what is already in the key: an empty or 0.0.0.0 key is
// what a fresh or unconfigured instance looks like and is safe to write; a key
// that already holds some OTHER address is evidence the chain resolved wrong (or
// the key was configured by hand), and clobbering a working adapter's static
// address is a much worse outcome than not configuring ours. Force overrides the
// guard; nothing else does.
func Apply(ip, mask string, force bool, logf func(string, ...interface{})) (*Target, error) {
	log := func(f string, a ...interface{}) {
		if logf != nil {
			logf(f, a...)
		}
	}
	if IsNT() {
		return applyNT(ip, mask, force, log) // Windows 2000 and later: netconf_nt.go
	}
	t, err := Find()
	if err != nil {
		return nil, err
	}
	log("netconf: registry API from %s", RegFrom())
	log("netconf: target %s", t)

	// COLLISION AUDIT -- the check the address guard below cannot be.
	//
	// Every other Class\NetTrans instance in the family reads 0.0.0.0 (measured,
	// RTNT.TXT), so a wrong-ordinal write onto a PEER adapter passes the
	// "different non-zero address" test further down and silently takes that
	// adapter's address away. On the one machine we have measured, that peer is
	// SLiRP -- the only route off the box. The audit resolves every adapter the
	// registry knows about through the same chain Find() just used, and refuses if
	// two of them claim the key we are about to write. See audit_windows.go, whose
	// header records what the audit provably cannot see.
	//
	// An audit that ERRORS is a refusal, not a pass: Find() just succeeded, so a
	// failure here means the walk went wrong -- exactly the condition we must not
	// write through.
	au, aerr := Audit()
	if aerr != nil {
		log("netconf: collision audit FAILED (%v); refusing to write", aerr)
		return t, fmt.Errorf("collision audit: %w", aerr)
	}
	log("%s", au.String())
	if len(au.Collisions) > 0 {
		if !force {
			return t, fmt.Errorf("collision audit REFUSED the write: %s. Two adapters resolve to the same "+
				"TCP/IP key, so writing this address would take it away from one of them. "+
				"Re-run with force only after reading the audit above and deciding which is which.",
				strings.Join(au.Collisions, "; "))
		}
		log("netconf: WARNING proceeding despite %d collision(s), because force was given", len(au.Collisions))
	}
	if !au.Complete() {
		log("netconf: WARNING audit is INCOMPLETE -- %d adapter(s) had no enum entry under "+
			"Enum\\Root\\Net (a PCI adapter, most likely) and could not be checked. No collision "+
			"was detected, which is not the same as none existing. See audit_windows.go.",
			len(au.Unresolved))
	}

	curIP, curMask, err := t.Read()
	if err != nil {
		// A key with no IPAddress value yet is normal on a fresh instance; treat
		// "absent" as empty rather than as a failure, but say so.
		log("netconf: could not read current values (%v); treating as unconfigured", err)
		curIP, curMask = "", ""
	}
	log("netconf: current IPAddress=%q IPMask=%q", curIP, curMask)

	if curIP != "" && curIP != "0.0.0.0" && curIP != ip && !force {
		return t, fmt.Errorf("%s already holds address %s, which is not the %s we are about to write. "+
			"Either the MSTCP-ordinal mapping picked the wrong instance, or this adapter was configured by hand. "+
			"Not writing over it; re-run with force to override.",
			t.KeyPath, curIP, ip)
	}

	if err := t.Set(ip, mask); err != nil {
		return t, err
	}
	if en, exists, derr := t.DHCPEnabled(); derr != nil {
		log("netconf: WARNING could not re-read EnableDHCP on %s: %v", t.KeyPath, derr)
	} else if en {
		log("netconf: WARNING DHCP is STILL ENABLED on %s -- 98 will ignore the address and self-assign an APIPA one", t.KeyPath)
	} else if exists {
		log("netconf: wrote IPAddress=%s IPMask=%s to %s, EnableDHCP=0", ip, mask, t.KeyPath)
	} else {
		log("netconf: wrote IPAddress=%s IPMask=%s to %s, EnableDHCP absent (98 reads absent as off)", ip, mask, t.KeyPath)
	}
	return t, nil
}

// ---- verification against the live stack ------------------------------------

// OnStack reports whether the address is actually in use on an interface, and
// which one. This is the check that matters: the registry is a claim, the IP
// stack is the fact. After a reboot the client calls this and reports the answer
// rather than assuming the write took effect.
//
// The MAC filter is deliberately loose -- it reports the interface it found
// whatever it is -- because the point is to catch the case where the address
// landed on the WRONG adapter, and filtering by MAC would hide exactly that.
func OnStack(ip string) (found bool, iface string, mac string, err error) {
	wantIP := net.ParseIP(ip)
	if wantIP == nil {
		return false, "", "", fmt.Errorf("OnStack: %q is not an IP address", ip)
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return false, "", "", fmt.Errorf("net.Interfaces: %w", err)
	}
	for _, ifi := range ifaces {
		addrs, aerr := ifi.Addrs()
		if aerr != nil {
			continue
		}
		for _, a := range addrs {
			var host string
			switch n := a.(type) {
			case *net.IPNet:
				host = n.IP.String()
			case *net.IPAddr:
				host = n.IP.String()
			}
			if host == wantIP.String() {
				return true, ifi.Name, ifi.HardwareAddr.String(), nil
			}
		}
	}
	return false, "", "", nil
}
