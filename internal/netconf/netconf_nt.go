// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

// netconf_nt.go -- the NT (2000+) branch of Find/Apply, dispatched at run
// time by IsNT() from one T98REPAIR build; the 9x path stays byte-identical.
//
// NT layout (measured the Win2K guest 2026-12-22): the adapter's class key is
// Control\Class\{4D36E972-E325-11CE-BFC1-00002BE10318}\NNNN, and its
// "NetCfgInstanceId" joins to TCP/IP in one hop; the per-interface config
// lives under Services\Tcpip\Parameters\Interfaces\{GUID} with "IPAddress"
// and "SubnetMask" REG_MULTI_SZ (NOT 9x's "IPMask"), EnableDHCP REG_DWORD,
// and "0.0.0.0" as first IPAddress entry = unconfigured -- so the 9x guard
// logic maps over 1:1.
//
// No collision audit: the target key IS the adapter's, named by its own
// class key, so the wrong-key failure mode is structurally impossible.
// A registry edit alone is still not live -- NotifyLiveApply below is the
// NT live-apply (the network applet's own mechanism); the 9x path keeps
// the boot-time bind and its REBOOT REQUIRED verdict untouched.

package netconf

import (
	"fmt"
	"runtime"
	"strconv"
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

// NotifyLiveApply asks the TCP/IP stack to re-read the interface's
// configuration NOW instead of at the next boot: the undocumented
// dhcpcsvc.dll entry the network applet itself calls (via netcfgx) to
// make an IP change take effect without a reboot. Parameter shape per
// the transcribed prototype (ReactOS reimplements it from the observed
// contract; period dev write-ups agree): ServerName NULL for the local
// machine, AdapterName = the interface GUID, NewIpAddress TRUE, IpIndex 0
// (our single address), IP and mask in NETWORK byte order, DhcpAction 0
// (don't modify -- ntSet already wrote EnableDHCP=0). Loaded at runtime
// so the shared binary's import table carries nothing new for 9x; called
// only from the IsNT() branch.
func NotifyLiveApply(t *Target, ip, mask string) error {
	dhcp := syscall.NewLazyDLL("dhcpcsvc.dll")
	p := dhcp.NewProc("DhcpNotifyConfigChange")

	ipn, err := ipv4ord(ip)
	if err != nil {
		return err
	}
	maskn, err := ipv4ord(mask)
	if err != nil {
		return err
	}
	wguid, err := syscall.UTF16PtrFromString(t.GUID)
	if err != nil {
		return err
	}

	r, _, e := syscall.SyscallN(p.Addr(),
		0, /* ServerName: NULL */
		uintptr(unsafe.Pointer(wguid)), 1 /* NewIpAddress */, 0 /* IpIndex */,
		uintptr(ipn), uintptr(maskn), 0 /* DhcpAction: don't modify */)
	if r != errorSuccess {
		return fmt.Errorf("DhcpNotifyConfigChange(%s): %v", t.GUID, e)
	}
	return nil
}

// ipv4ord packs a dotted quad into the network-byte-order DWORD the API
// takes -- the value inet_addr returns: first octet in the low byte.
func ipv4ord(s string) (uint32, error) {
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) != 4 {
		return 0, fmt.Errorf("%q is not a dotted quad", s)
	}
	var v uint32
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 || n > 255 {
			return 0, fmt.Errorf("%q is not a dotted quad", s)
		}
		v |= uint32(n) << (8 * i)
	}
	return v, nil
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