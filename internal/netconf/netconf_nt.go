// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

// netconf_nt.go -- the Windows NT (2000 and later) branch of Find/Apply.
//
// WHY A BRANCH AND NOT A SECOND TOOL. T98REPAIR ships to both worlds from one
// build; which registry world it lives in is decided at run time by IsNT(). The
// 9x machinery in netconf_windows.go is untouched: every NT entry point below
// hangs off a one-line dispatch in Find/Apply/Read, and a 9x box takes the
// byte-identical path it always did.
//
// THE NT LAYOUT (measured on win2k-ts98 2026-12-22, registry export of
// Control\Class and of the interface key):
//
//   - The adapter's class key is
//     HKLM\SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-00002BE10318}\NNNN
//     (the network-adapters class GUID). Its "DriverDesc" carries the INF's
//     description ("ts98 Virtual Network Adapter (NT)") and "NetCfgInstanceId"
//     is the {GUID} TCP/IP knows the adapter by -- the same join the 9x chain
//     needs four registry hops to build, and here it is one key deep.
//   - The per-interface TCP/IP configuration lives under
//     HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}:
//     "EnableDHCP" REG_DWORD, "IPAddress" REG_MULTI_SZ, and the mask value is
//     named "SubnetMask" REG_MULTI_SZ (NOT "IPMask" -- that is the 9x name;
//     measured: both read hex(7) "0.0.0.0" on a DHCP-enabled fresh instance).
//   - "0.0.0.0" as the first IPAddress entry is NT's spelling of "unconfigured",
//     so the 9x guard logic (empty-or-0.0.0.0 is safe to write) maps over 1:1.
//   - The Dhcp* values (DhcpIPAddress, ...) are maintained by the DHCP client;
//     with EnableDHCP=0 the stack ignores them, and deleting values we do not
//     have to delete is just extra ways to be wrong (same rule as the 9x Set).
//
// WHAT THIS FILE DOES NOT DO. No collision audit: the audit walks 9x's
// Class\NetTrans/Enum\Root\Net machinery, which does not exist on NT, and NT's
// layout makes the wrong-key failure mode structurally impossible -- the target
// key IS the adapter's, named by its own class key. The address guard from
// Apply is kept verbatim in spirit: a key holding a different non-zero address
// is refused unless force says otherwise.
//
// Live apply (changing the address without a reboot) would need
// DhcpNotifyConfigChange from dhcpcsvc.dll; that is deliberately NOT here. The
// MS-documented behavior for registry edits is that a reboot applies them, and
// the 9x UX already has a reboot-required flow, so the repair tool's
// REBOOT REQUIRED verdict stands on both platforms.

package netconf

import (
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const (
	// The network adapters class GUID. Fixed by Plug and Play, not by our INF.
	pathNetClassNT  = `SYSTEM\CurrentControlSet\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}`
	pathTcpipIfaceNT = `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces`

	regMultiSZ = 7

	// descMatchNT is the lowercase needle a class key's DriverDesc must contain
	// to be ours. The NT INF appends " (NT)" to the description, so the match is
	// on the shared prefix, not the whole AdapterDesc string.
	descMatchNT = "ts98 virtual network adapter"
)

// osVerMajor caches GetVersionExA's dwMajorVersion; -1 = not asked yet, 0 = the
// call failed (callers then take the 9x path, which is what a 9x box does anyway).
var osVerMajor = int8(-1)

// IsNT reports whether this is an NT-based Windows (2000 and later), i.e. the
// registry layout this file implements. GetVersionExA with a plain
// OSVERSIONINFOA (148 bytes -- the EX-sized struct fails on 98, rules.md §10)
// is the discriminator: major >= 5 means NT.
func IsNT() bool {
	if osVerMajor < 0 {
		osVerMajor = 0
		var buf [148]byte
		*(*uint32)(unsafe.Pointer(&buf[0])) = 148 // dwOSVersionInfoSize
		k32 := syscall.NewLazyDLL("kernel32.dll")
		p := k32.NewProc("GetVersionExA")
		if r, _, _ := syscall.SyscallN(p.Addr(), uintptr(unsafe.Pointer(&buf[0]))); r != 0 {
			osVerMajor = int8(*(*uint32)(unsafe.Pointer(&buf[4]))) // dwMajorVersion
		}
	}
	return osVerMajor >= 5
}

// ---- MULTI_SZ helpers ---------------------------------------------------------

// regMSZFirst reads a REG_MULTI_SZ and returns its first element. An absent
// value is an error (same contract as regString); a present-but-empty value
// comes back as "".
func regMSZFirst(h uintptr, name string) (string, error) {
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
	if typ != regMultiSZ {
		return "", fmt.Errorf("RegQueryValueExA(%s): expected REG_MULTI_SZ, type is %d", name, typ)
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
	elems := strings.Split(string(buf[:size]), "\x00")
	return strings.TrimRight(elems[0], "\x00"), nil
}

// regSetMSZ writes a one-element REG_MULTI_SZ: the element, its NUL, and the
// sequence-terminating second NUL (rules.md §10: one NUL per element PLUS one
// to end the sequence).
func regSetMSZ(h uintptr, name, value string) error {
	nb, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	defer runtime.KeepAlive(nb)
	data := append([]byte(value), 0, 0)
	r, _, _ := syscall.SyscallN(reg.set.Addr(), h, uintptr(unsafe.Pointer(nb)), 0,
		uintptr(regMultiSZ), uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)))
	runtime.KeepAlive(data)
	if r != errorSuccess {
		return fmt.Errorf("RegSetValueExA(%s=%q): %w", name, value, syscall.Errno(r))
	}
	return nil
}

// ---- the NT walk ---------------------------------------------------------------

// findNT is Find's NT counterpart: enumerate the network-adapters class key,
// keep the subkey whose DriverDesc is ours, and take its NetCfgInstanceId as
// the interface key to operate on. Refuses to guess: zero matches or more than
// one is a hard error, and the interface key must actually exist.
func findNT() (*Target, error) {
	if err := openReg(); err != nil {
		return nil, err
	}
	names, _, err := EnumKeys(pathNetClassNT)
	if err != nil {
		return nil, fmt.Errorf("enumerate %s: %w", pathNetClassNT, err)
	}
	type hit struct{ inst, guid, desc string }
	var hits []hit
	for _, n := range names {
		h, e := regOpen(hklm, pathNetClassNT+`\`+n, keyRead)
		if e != nil {
			continue
		}
		desc, _ := regString(h, "DriverDesc")
		guid, _ := regString(h, "NetCfgInstanceId")
		regClose(h)
		if strings.TrimSpace(guid) != "" && strings.Contains(strings.ToLower(desc), descMatchNT) {
			hits = append(hits, hit{n, strings.TrimSpace(guid), desc})
		}
	}
	switch len(hits) {
	case 0:
		return nil, fmt.Errorf("no %s subkey has a DriverDesc containing %q: the adapter is not installed. " +
			"Install it from the Network applet (or Device Manager) before running setup", pathNetClassNT, descMatchNT)
	case 1:
	default:
		guids := make([]string, len(hits))
		for i, h := range hits {
			guids[i] = h.inst + "=" + h.guid
		}
		return nil, fmt.Errorf("%s has %d subkeys describing our adapter (%s) -- refusing to guess which one is live",
			pathNetClassNT, len(hits), strings.Join(guids, ", "))
	}
	h := hits[0]
	ifacePath := pathTcpipIfaceNT + `\` + h.guid
	ih, e := regOpen(hklm, ifacePath, keyRead)
	if e != nil {
		return nil, fmt.Errorf("adapter %s names interface %s but %s does not exist: TCP/IP is not bound to it. "+
			"Rebind TCP/IP to the adapter and try again", h.inst, h.guid, ifacePath)
	}
	regClose(ih)
	return &Target{
		GUID:        h.guid,
		AdapterDesc: h.desc,
		KeyPath:     `HKLM\` + ifacePath,
	}, nil
}

// ---- NT read/write ---------------------------------------------------------------

func (t *Target) ntOpen(read bool) (uintptr, error) {
	acc := uint32(keyRead)
	if !read {
		acc = keyWrite
	}
	h, err := regOpen(hklm, pathTcpipIfaceNT+`\`+t.GUID, acc)
	if err != nil {
		return 0, fmt.Errorf("open %s: %w", t.KeyPath, err)
	}
	return h, nil
}

// ntRead is Read's NT body: IPAddress and SubnetMask, first MULTI_SZ elements.
func (t *Target) ntRead() (ip, mask string, err error) {
	if err := openReg(); err != nil {
		return "", "", err
	}
	h, err := t.ntOpen(true)
	if err != nil {
		return "", "", err
	}
	defer regClose(h)
	if ip, err = regMSZFirst(h, "IPAddress"); err != nil {
		return "", "", err
	}
	if mask, err = regMSZFirst(h, "SubnetMask"); err != nil {
		return ip, "", err
	}
	return ip, mask, nil
}

// ntSet writes the static address and turns DHCP off -- the same two halves and
// the same reasoning as the 9x Set: while EnableDHCP is set, the stack ignores
// IPAddress entirely (on this very machine it self-assigned an APIPA address
// while the flag sat at 1, measured 2026-12-22). Read-back through a fresh
// handle, for the same reason as 9x: a write that is not there is the failure
// mode this project has been bitten by before.
func (t *Target) ntSet(ip, mask string) error {
	if strings.TrimSpace(ip) == "" || strings.TrimSpace(mask) == "" {
		return fmt.Errorf("refusing to write an empty address (%q/%q)", ip, mask)
	}
	if err := openReg(); err != nil {
		return err
	}
	h, err := t.ntOpen(false)
	if err != nil {
		return err
	}
	if err := regSetMSZ(h, "IPAddress", ip); err != nil {
		regClose(h)
		return err
	}
	if err := regSetMSZ(h, "SubnetMask", mask); err != nil {
		regClose(h)
		return err
	}
	if err := regSetDword(h, "EnableDHCP", 0); err != nil {
		regClose(h)
		return err
	}
	regClose(h)

	back, _, rerr := t.ntRead()
	if rerr != nil {
		return fmt.Errorf("wrote %s but cannot read it back: %w", ip, rerr)
	}
	if back != ip {
		return fmt.Errorf("wrote IPAddress=%s but it reads back %q on %s", ip, back, t.KeyPath)
	}
	if err := openReg(); err != nil {
		return err
	}
	h2, err := t.ntOpen(true)
	if err != nil {
		return err
	}
	en, _, derr := regDwordVal(h2, "EnableDHCP")
	regClose(h2)
	if derr != nil {
		return fmt.Errorf("wrote %s but cannot confirm EnableDHCP on %s: %w", ip, t.KeyPath, derr)
	}
	if en != 0 {
		return fmt.Errorf("wrote EnableDHCP=0 but it still reads enabled on %s: while DHCP is on, the stack "+
			"ignores IPAddress and the adapter keeps its APIPA address instead of %s", t.KeyPath, ip)
	}
	return nil
}

// applyNT is Apply's NT body. No collision audit (see file header); the address
// guard is the same rule: an empty or 0.0.0.0 key is unconfigured and safe to
// write, a different non-zero address is refused unless force overrides.
func applyNT(ip, mask string, force bool, log func(string, ...interface{})) (*Target, error) {
	t, err := findNT()
	if err != nil {
		return nil, err
	}
	log("netconf: NT path, registry API from %s", RegFrom())
	log("netconf: target %s", t)

	curIP, curMask, rerr := t.ntRead()
	if rerr != nil {
		log("netconf: could not read current values (%v); treating as unconfigured", rerr)
		curIP, curMask = "", ""
	}
	log("netconf: current IPAddress=%q SubnetMask=%q", curIP, curMask)

	if curIP != "" && curIP != "0.0.0.0" && curIP != ip && !force {
		return t, fmt.Errorf("%s already holds address %s, which is not the %s we are about to write. "+
			"Not writing over it; re-run with force to override.",
			t.KeyPath, curIP, ip)
	}

	if err := t.ntSet(ip, mask); err != nil {
		return t, err
	}
	log("netconf: wrote IPAddress=%s SubnetMask=%s to %s, EnableDHCP=0", ip, mask, t.KeyPath)
	return t, nil
}