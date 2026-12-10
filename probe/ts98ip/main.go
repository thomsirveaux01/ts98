// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

// Command ts98ip reads and writes this machine's static TCP/IP settings in the
// registry, so the client can give the ts98 adapter its tailnet address instead
// of a human doing it in the Network applet.
//
// # WHY THIS EXISTS
//
// The driver and the client already move frames (docs/20 §10.20 closed the round
// trip at 1042 bytes). What does not work is anything off the adapter's own
// subnet: the guest is configured 10.99.0.1/24 and SLiRP holds the default
// gateway, so 100.64/10 traffic never reaches our adapter. A real tailscaled
// programs the interface itself; nobody programs ours. Until that happens the
// tailnet is unreachable from the guest even though the tunnel is up.
//
// Setting the address to the node's tailnet IPv4 with a /10 mask makes the whole
// tailnet ON-LINK on this adapter, which needs no route and no gateway: the stack
// ARPs for each peer and the client already answers that ARP (ts98tun.addPeer).
// So this tool's whole job is to put an IP address and a mask into the registry.
//
// # WHY THE REGISTRY AND NOT THE NETWORK APPLETT
//
// The applet was tried first and it is not a control surface: the IP and mask
// fields can only be reached by Tab-counting through a property sheet whose tab
// order is not documented, a miscount lands on a different control, and a
// backspace sent to the wrong field silently edits it (measured 2026-12-10: a
// blind backspace run deleted the first octet of the subnet mask, and no focus
// rectangle was visible to confirm where the keys were going). A product that
// needs a human to count Tab presses is not a product. The registry is the same
// bytes the applet writes, and every step here is verifiable from the output.
//
// # WIN98 LAYOUT, AND WHY WE DUMP BEFORE WE WRITE
//
// Windows 9x keeps TCP/IP settings under
//
//	HKLM\System\CurrentControlSet\Services\Class\NetTrans\00NN
//
// one subkey per bound component, each naming itself in DriverDesc (for us
// "TCP/IP -> ts98 Virtual Network Adapter"). The adapter itself is a sibling
// class, Class\Net\00NN, which holds NDIS parameters and NOT the IP address.
// Whether IPAddress/SubnetMask are REG_SZ or REG_MULTI_SZ on this guest is
// something this tool refuses to guess: `set` writes back whatever type `dump`
// found, and refuses outright if the value is missing, because writing the wrong
// REG_* type produces a setting the applet then shows as blank.
//
// There is no API to reload the TCP/IP binding on 9x, so a change needs a reboot.
// `set` prints that rather than letting the next person conclude it had no effect.
//
// REGISTRY APIS ON 9x: kernel32, not advapi32
//
// On Windows NT the registry functions live in advapi32.dll. On Windows 95/98/Me
// they are implemented in kernel32.dll. A binary that imports them from advapi32
// is relying on a forwarder. This resolves each procedure from kernel32 first and
// falls back to advapi32, and it PRINTS which module answered, because "which DLL
// provided it" is the fact that decides whether the next 9x program works too.
// Every entry point is the A suffix: the W forms are #120 stubs here (docs/18).
package main

import (
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const (
	hkeyLocalMachine = uintptr(0x80000002)

	keyRead  = 0x00020019
	keyWrite = 0x00020006

	regNone     = 0
	regSz       = 1
	regExpandSz = 2
	regBinary   = 3
	regDword    = 4
	regMultiSz  = 7

	errorSuccess    = 0
	errorNoMoreItem = 259
	errorMoreData   = 234

	nameMax = 256 // registry key and value names are bounded well under this
	dataMax = 2048
)

// The two class keys we care about, and the values `set` is allowed to write.
const (
	classNet     = `SYSTEM\CurrentControlSet\Services\Class\Net`
	classNetTran = `SYSTEM\CurrentControlSet\Services\Class\NetTrans`
)

// Registry procedures, resolved lazily with a kernel32-first search.
//
// Each entry records the module that actually provided the export, so `dump`
// can state it instead of us asserting it.
type registryAPI struct {
	openKey    *syscall.LazyProc
	enumKey    *syscall.LazyProc
	enumValue  *syscall.LazyProc
	queryValue *syscall.LazyProc
	setValue   *syscall.LazyProc
	closeKey   *syscall.LazyProc
	from       string
}

var reg registryAPI

// provenance records which DLL provided each entry point, because that is the
// fact every future 9x binary of ours needs and it is not what the docs say.
//
// MEASURED ON THIS GUEST 2026-12-10: RegOpenKeyExA is NOT in kernel32.dll.
// Searching kernel32 for it answers ERROR_PROC_NOT_FOUND (#127). So the registry
// API on Windows 98 SE is split across two modules — the legacy Win32s-era set
// (RegCloseKey, RegEnumKey, ...) from one and the Ex variants from the other —
// and a search that picks ONE module for the whole API set is the wrong shape.
// Each procedure is therefore resolved on its own and reported individually.
var provenance = map[string]string{}

// resolve finds one export, kernel32 first, and says which module answered.
func resolve(name string) (*syscall.LazyProc, string, error) {
	for _, mod := range []string{"kernel32.dll", "advapi32.dll"} {
		p := syscall.NewLazyDLL(mod).NewProc(name)
		// Find() returns an ERROR: nil means the export was found. Getting this
		// test backwards is what let a kernel32 with no RegOpenKeyExA be accepted
		// and then panic on Addr() — the first guest run of this tool.
		if err := p.Find(); err == nil {
			return p, mod, nil
		}
	}
	return nil, "", fmt.Errorf("%s not exported by kernel32.dll or advapi32.dll", name)
}

// openReg resolves the whole set up front. Resolving lazily would defer the
// failure to the first call, which on this guest means a Go panic in the middle
// of a registry walk instead of one line saying what is missing.
func openReg() error {
	list := []struct {
		name string
		slot **syscall.LazyProc
	}{
		{"RegOpenKeyExA", &reg.openKey},
		{"RegEnumKeyA", &reg.enumKey},
		{"RegEnumValueA", &reg.enumValue},
		{"RegQueryValueExA", &reg.queryValue},
		{"RegSetValueExA", &reg.setValue},
		{"RegCloseKey", &reg.closeKey},
	}
	var missing []string
	for _, w := range list {
		p, mod, err := resolve(w.name)
		if err != nil {
			missing = append(missing, err.Error())
			continue
		}
		*w.slot = p
		provenance[w.name] = mod
		if !strings.Contains(reg.from, mod) {
			if reg.from == "" {
				reg.from = mod
			} else {
				reg.from += "+" + mod
			}
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("%s", strings.Join(missing, "; "))
	}
	return nil
}

// ---- thin wrappers, each annotated with the prototype's argument count ------
//
// Argument count is the bug class that cost a whole VM cycle here: CreateFileA
// called with eight arguments instead of seven compiled, linked, and reported
// someone else's failure (docs/20 §10.21). Every SyscallN below is counted
// against the Win32 prototype in the comment, not against the others.

// RegOpenKeyExA(hKey, lpSubKey, ulOptions, samDesired, phkResult) -> LSTATUS
func regOpen(parent uintptr, sub string, access uint32) (uintptr, error) {
	b, err := syscall.BytePtrFromString(sub)
	if err != nil {
		return 0, err
	}
	var h uintptr
	r, _, _ := syscall.SyscallN(reg.openKey.Addr(), parent,
		uintptr(unsafe.Pointer(b)), 0, uintptr(access), uintptr(unsafe.Pointer(&h)))
	runtime.KeepAlive(b)
	if r != errorSuccess {
		return 0, fmt.Errorf("RegOpenKeyExA(%s): %w", sub, syscall.Errno(r))
	}
	return h, nil
}

// RegCloseKey(hKey) -> LSTATUS
func regClose(h uintptr) {
	syscall.SyscallN(reg.closeKey.Addr(), h)
}

// RegEnumKeyA(hKey, dwIndex, lpName, lpcchName) -> LSTATUS
func regEnumKeys(h uintptr) []string {
	var out []string
	for i := uint32(0); ; i++ {
		buf := make([]byte, nameMax)
		n := uint32(nameMax)
		r, _, _ := syscall.SyscallN(reg.enumKey.Addr(), h, uintptr(i),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)))
		if r != errorSuccess {
			return out
		}
		out = append(out, string(buf[:n]))
	}
}

// regEnumValueAt returns (name, type, data) for one index, or ok=false when the
// index is past the end. RegEnumValueA(hKey, dwIndex, lpValueName,
// lpcchValueName, lpReserved, lpType, lpData, lpcbData) -> LSTATUS — eight.
func regEnumValueAt(h uintptr, i uint32) (name string, typ uint32, data []byte, ok bool) {
	nb := make([]byte, nameMax)
	nln := uint32(nameMax)
	var vt, cb uint32
	r, _, _ := syscall.SyscallN(reg.enumValue.Addr(), h, uintptr(i),
		uintptr(unsafe.Pointer(&nb[0])), uintptr(unsafe.Pointer(&nln)), 0,
		uintptr(unsafe.Pointer(&vt)), 0, uintptr(unsafe.Pointer(&cb)))
	if r != errorSuccess && r != errorMoreData {
		return "", 0, nil, false
	}
	name = string(nb[:nln])
	typ = vt
	if cb == 0 || cb > dataMax {
		return name, typ, nil, true
	}
	db := make([]byte, cb)
	cb2 := cb
	r, _, _ = syscall.SyscallN(reg.enumValue.Addr(), h, uintptr(i),
		uintptr(unsafe.Pointer(&nb[0])), uintptr(unsafe.Pointer(&nln)), 0,
		uintptr(unsafe.Pointer(&vt)), uintptr(unsafe.Pointer(&db[0])),
		uintptr(unsafe.Pointer(&cb2)))
	if r != errorSuccess {
		return name, typ, nil, true
	}
	return name, typ, db[:cb2], true
}

// RegQueryValueExA(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData)
// -> LSTATUS — six. Returns (type, data); data is nil when the value is empty.
func regQuery(h uintptr, name string) (uint32, []byte, error) {
	b, err := syscall.BytePtrFromString(name)
	if err != nil {
		return 0, nil, err
	}
	defer runtime.KeepAlive(b)
	var vt, cb uint32
	r, _, _ := syscall.SyscallN(reg.queryValue.Addr(), h,
		uintptr(unsafe.Pointer(b)), 0, uintptr(unsafe.Pointer(&vt)), 0,
		uintptr(unsafe.Pointer(&cb)))
	if r != errorSuccess && r != errorMoreData {
		return 0, nil, fmt.Errorf("RegQueryValueExA(%s) size: %w", name, syscall.Errno(r))
	}
	if cb == 0 || cb > dataMax {
		return vt, nil, nil
	}
	db := make([]byte, cb)
	cb2 := cb
	r, _, _ = syscall.SyscallN(reg.queryValue.Addr(), h,
		uintptr(unsafe.Pointer(b)), 0, uintptr(unsafe.Pointer(&vt)),
		uintptr(unsafe.Pointer(&db[0])), uintptr(unsafe.Pointer(&cb2)))
	if r != errorSuccess {
		return 0, nil, fmt.Errorf("RegQueryValueExA(%s) data: %w", name, syscall.Errno(r))
	}
	return vt, db[:cb2], nil
}

// RegSetValueExA(hKey, lpValueName, Reserved, dwType, lpData, cbData)
// -> LSTATUS — six. Reserved is the third argument and must be 0.
func regSet(h uintptr, name string, typ uint32, data []byte) error {
	b, err := syscall.BytePtrFromString(name)
	if err != nil {
		return err
	}
	defer runtime.KeepAlive(b)
	var p uintptr
	if len(data) > 0 {
		p = uintptr(unsafe.Pointer(&data[0]))
	}
	r, _, _ := syscall.SyscallN(reg.setValue.Addr(), h, uintptr(unsafe.Pointer(b)),
		0, uintptr(typ), p, uintptr(len(data)))
	if r != errorSuccess {
		return fmt.Errorf("RegSetValueExA(%s): %w", name, syscall.Errno(r))
	}
	return nil
}

// ---- value encoding ---------------------------------------------------------

// szBytes is REG_SZ/REG_EXPAND_SZ wire form: text plus one terminating NUL.
func szBytes(s string) []byte { return append([]byte(s), 0) }

// multiBytes is REG_MULTI_SZ: each string NUL-terminated, then a final NUL so
// the list ends with an empty string.
func multiBytes(list []string) []byte {
	var out []byte
	for _, s := range list {
		out = append(out, s...)
		out = append(out, 0)
	}
	return append(out, 0)
}

// renderValue turns a registry value into one printable token. Everything comes
// out single-token because two-column output is unreadable through this guest's
// OCR (docs/04 §16) — a list is joined with commas, never laid out in columns.
func renderValue(typ uint32, data []byte) string {
	switch typ {
	case regSz, regExpandSz:
		return strings.TrimRight(string(data), "\x00")
	case regMultiSz:
		parts := []string{}
		for _, p := range strings.Split(strings.TrimRight(string(data), "\x00"), "\x00") {
			if p != "" {
				parts = append(parts, p)
			}
		}
		return "[" + strings.Join(parts, ",") + "]"
	case regDword:
		if len(data) >= 4 {
			return fmt.Sprintf("%d", uint32(data[0])|uint32(data[1])<<8|
				uint32(data[2])<<16|uint32(data[3])<<24)
		}
		return "<short-dword>"
	case regNone:
		return "<none>"
	default:
		return fmt.Sprintf("<binary %d bytes>", len(data))
	}
}

func typeName(typ uint32) string {
	switch typ {
	case regSz:
		return "SZ"
	case regExpandSz:
		return "EXPAND_SZ"
	case regBinary:
		return "BINARY"
	case regDword:
		return "DWORD"
	case regMultiSz:
		return "MULTI_SZ"
	}
	return fmt.Sprintf("TYPE%d", typ)
}

// ---- the report -------------------------------------------------------------

// rep is the output channel: stdout AND a file, appended and closed per line.
// The per-line close is not tidiness — a Go process that dies leaves buffered
// output in orphaned clusters that read back as a 0-byte file (docs/04 §16).
type rep struct {
	path string
}

func (r *rep) f(format string, a ...interface{}) {
	line := fmt.Sprintf(format, a...)
	fmt.Println(line)
	if r.path == "" {
		return
	}
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	f.WriteString(line + "\r\n")
	f.Close()
}

// ---- commands ---------------------------------------------------------------

type valueInfo struct {
	name string
	typ  uint32
	data []byte
}

// dumpOne prints every value under one subkey and returns them.
func dumpOne(r *rep, class, sub string, only func(string, valueInfo) bool) []valueInfo {
	path := class + `\` + sub
	h, err := regOpen(hkeyLocalMachine, path, keyRead)
	if err != nil {
		r.f("KEY %s ERR %v", path, err)
		return nil
	}
	defer regClose(h)

	var out []valueInfo
	for i := uint32(0); ; i++ {
		name, typ, data, ok := regEnumValueAt(h, i)
		if !ok {
			break
		}
		vi := valueInfo{name, typ, data}
		out = append(out, vi)
		if only != nil && !only(name, vi) {
			continue
		}
		// One line per value: class|subkey|value|type|rendered
		r.f("V %s|%s|%s|%s", path, name, typeName(typ), renderValue(typ, data))
	}
	return out
}

func cmdDump(r *rep, match string) {
	r.f("ts98ip dump — registry API modules: %s", reg.from)
	for _, n := range []string{"RegOpenKeyExA", "RegEnumKeyA", "RegEnumValueA",
		"RegQueryValueExA", "RegSetValueExA", "RegCloseKey"} {
		r.f("PROC %s from %s", n, provenance[n])
	}
	r.f("NOTE rendering: [a,b] is REG_MULTI_SZ, bare text is REG_SZ")
	for _, class := range []string{classNet, classNetTran} {
		h, err := regOpen(hkeyLocalMachine, class, keyRead)
		if err != nil {
			r.f("CLASS %s ERR %v", class, err)
			continue
		}
		subs := regEnumKeys(h)
		regClose(h)
		r.f("CLASS %s subkeys=%d", class, len(subs))
		for _, s := range subs {
			// Read DriverDesc first so a filtered dump still says what the
			// subkey IS; without it a subkey number alone is useless.
			ph, err := regOpen(hkeyLocalMachine, class+`\`+s, keyRead)
			if err != nil {
				r.f("KEY %s\\%s ERR %v", class, s, err)
				continue
			}
			desc := ""
			if _, d, err := regQuery(ph, "DriverDesc"); err == nil {
				desc = renderValue(regSz, d)
			}
			regClose(ph)
			if match != "" && !strings.Contains(strings.ToLower(desc), strings.ToLower(match)) {
				continue
			}
			r.f("SUBKEY %s\\%s desc=%s", class, s, desc)
			dumpOne(r, class, s, nil)
		}
	}
}

// findBinding returns the NetTrans subkey whose DriverDesc mentions `match`.
func findBinding(match string) (string, string, error) {
	h, err := regOpen(hkeyLocalMachine, classNetTran, keyRead)
	if err != nil {
		return "", "", err
	}
	subs := regEnumKeys(h)
	regClose(h)

	var hits []struct{ sub, desc string }
	for _, s := range subs {
		k, err := regOpen(hkeyLocalMachine, classNetTran+`\`+s, keyRead)
		if err != nil {
			continue
		}
		desc := ""
		if _, d, err := regQuery(k, "DriverDesc"); err == nil {
			desc = renderValue(regSz, d)
		}
		regClose(k)
		if strings.Contains(strings.ToLower(desc), strings.ToLower(match)) {
			hits = append(hits, struct{ sub, desc string }{s, desc})
		}
	}
	switch len(hits) {
	case 0:
		return "", "", fmt.Errorf("no NetTrans subkey has DriverDesc containing %q — run `ts98ip dump` and pick one", match)
	case 1:
		return hits[0].sub, hits[0].desc, nil
	default:
		var who []string
		for _, x := range hits {
			who = append(who, x.sub)
		}
		return "", "", fmt.Errorf("%d NetTrans subkeys match %q (%s) — narrow it with -key", len(hits), match, strings.Join(who, " "))
	}
}

// writeOne writes one value, keeping the type already in place. Writing a
// REG_SZ where the system keeps REG_MULTI_SZ is the kind of change that shows
// up days later as a blank field in the applet, so the type is read, not chosen.
func writeOne(r *rep, h uintptr, name, text string) error {
	typ, _, err := regQuery(h, name)
	if err != nil {
		return fmt.Errorf("%s: %w (refusing to invent a type — run `ts98ip dump`)", name, err)
	}
	var data []byte
	switch typ {
	case regMultiSz:
		data = multiBytes([]string{text})
	case regSz, regExpandSz:
		data = szBytes(text)
	default:
		return fmt.Errorf("%s has type %s, not a string type — refusing to overwrite", name, typeName(typ))
	}
	if err := regSet(h, name, typ, data); err != nil {
		return err
	}
	r.f("WROTE %s type=%s value=%s", name, typeName(typ), text)
	return nil
}

func cmdSet(r *rep, key, match, ip, mask, gw string) error {
	sub, desc := key, "(explicit -key)"
	if key == "" {
		var err error
		sub, desc, err = findBinding(match)
		if err != nil {
			return err
		}
	}
	path := classNetTran + `\` + sub
	r.f("ts98ip set — target %s desc=%s", path, desc)

	h, err := regOpen(hkeyLocalMachine, path, keyWrite)
	if err != nil {
		return err
	}
	defer regClose(h)

	if err := writeOne(r, h, "IPAddress", ip); err != nil {
		return err
	}
	if err := writeOne(r, h, "SubnetMask", mask); err != nil {
		return err
	}
	// Gateway is only touched when asked for. With the mask set to /10 the whole
	// tailnet is on-link, so no gateway is wanted, and leaving the value alone
	// is the difference between "no route added" and "default route hijacked".
	if gw != "" {
		if err := writeOne(r, h, "Gateway", gw); err != nil {
			return err
		}
	} else {
		r.f("GATEWAY untouched — /10 makes the tailnet on-link, none is needed")
	}

	// Read it back through a fresh handle. Verifying in the same run is the
	// difference between "the write returned success" and "the value is there".
	rh, err := regOpen(hkeyLocalMachine, path, keyRead)
	if err != nil {
		return err
	}
	defer regClose(rh)
	for _, n := range []string{"IPAddress", "SubnetMask", "Gateway"} {
		t, d, err := regQuery(rh, n)
		if err != nil {
			r.f("READBACK %s ERR %v", n, err)
			continue
		}
		r.f("READBACK %s type=%s value=%s", n, typeName(t), renderValue(t, d))
	}
	r.f("RESULT written. Windows 9x has no API to reload the binding: REBOOT REQUIRED.")
	return nil
}

func usage() {
	fmt.Println("usage: ts98ip dump [-match TEXT] [-out FILE]")
	fmt.Println("       ts98ip set   [-match TEXT | -key 00NN] -ip A -mask M [-gw A] [-out FILE]")
	fmt.Println("       ts98ip show  [-match TEXT | -key 00NN] [-out FILE]")
	fmt.Println("defaults: -match ts98, -out C:\\TS98\\TS98IP.TXT")
}

func cmdShow(r *rep, key, match string) error {
	sub, desc := key, "(explicit -key)"
	if key == "" {
		var err error
		sub, desc, err = findBinding(match)
		if err != nil {
			return err
		}
	}
	path := classNetTran + `\` + sub
	r.f("ts98ip show — %s desc=%s", path, desc)
	dumpOne(r, classNetTran, sub, func(n string, _ valueInfo) bool {
		switch n {
		case "IPAddress", "SubnetMask", "Gateway", "EnableDHCP", "DhcpIPAddress", "DriverDesc":
			return true
		}
		return false
	})
	return nil
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		usage()
		os.Exit(2)
	}
	cmd := args[0]
	fs := map[string]string{}
	for i := 1; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				fs[strings.TrimLeft(a, "-")] = args[i+1]
				i++
				continue
			}
			fs[strings.TrimLeft(a, "-")] = ""
		}
	}

	out := fs["out"]
	if _, ok := fs["out"]; !ok {
		out = `C:\TS98\TS98IP.TXT`
	}
	r := &rep{path: out}

	if err := openReg(); err != nil {
		r.f("FATAL %v", err)
		os.Exit(1)
	}

	switch cmd {
	case "dump":
		cmdDump(r, fs["match"])
	case "show":
		key, match := fs["key"], "ts98"
		if m, ok := fs["match"]; ok {
			match = m
		}
		if err := cmdShow(r, key, match); err != nil {
			r.f("ERROR %v", err)
			os.Exit(1)
		}
	case "set":
		ip, mask := fs["ip"], fs["mask"]
		a1, err1 := netip.ParseAddr(ip)
		a2, err2 := netip.ParseAddr(mask)
		if err1 != nil || err2 != nil || !a1.Is4() || !a2.Is4() {
			r.f("ERROR -ip and -mask are both required and both must be dotted IPv4")
			usage()
			os.Exit(2)
		}
		match := "ts98"
		if m, ok := fs["match"]; ok {
			match = m
		}
		if err := cmdSet(r, fs["key"], match, ip, mask, fs["gw"]); err != nil {
			r.f("ERROR %v", err)
			os.Exit(1)
		}
	default:
		usage()
		os.Exit(2)
	}
}
