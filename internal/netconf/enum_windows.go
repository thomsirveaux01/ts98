// internal/netconf/enum_windows.go — real subkey enumeration.
//
// WHY THIS FILE EXISTS. Everything else in this package probes fixed names
// (0000..001F) because a measurement said RegEnumKeyA "reports zero subkeys" on
// this guest. That measurement was wrong, and the correction is worth keeping in
// prose because it changed what the code is allowed to do: re-measured on the guest
// 2026-12-10 (docs/20 §10.28, NC3.TXT), RegEnumKeyA returns #87
// ERROR_INVALID_PARAMETER for EVERY key, at buffer sizes 33/132/260/512, under both
// KEY_READ and KEY_ENUMERATE_SUB_KEYS -- it is a stub that rejects every call, not
// an enumerator that returns nothing. **RegEnumKeyExA enumerates correctly**, and
// RegQueryInfoKeyA and RegEnumValueA both work. kernel32 exports neither enum
// function, so advapi32 is the only option and it is the one that works.
//
// What that unlocks: PCI adapters. Their enum keys are named after hardware IDs
// (`VEN_1022&DEV_2000&SUBSYS_20001022&REV_40\BUS_00&DEV_0A&FUNC_00`), so they are
// unreachable by probing and were invisible to the collision audit. Enumerating
// makes the audit complete.
//
// The probe style is kept as a fallback rather than deleted, for two reasons: it is
// what every other walk in the package does, and if enumeration ever regresses on a
// different 98 build the audit should degrade to "partial" with a stated reason, not
// fail outright.
package netconf

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	errorNoMoreItems = 259 // ERROR_NO_MORE_ITEMS
	errorMoreData    = 234 // ERROR_MORE_DATA

	// enumHardCap bounds the walk so a hostile or unexpected registry cannot make
	// the audit loop forever. RegQueryInfoKeyA's cSubKeys is the real bound; this
	// is only the seatbelt, and hitting it is reported rather than hidden.
	enumHardCap = 512

	// enumNameBuf is the per-name buffer. RegEnumKeyA's failure was NOT a buffer
	// size problem (33 through 512 all returned #87), so this is chosen for
	// hardware-ID-length names, which run to ~60 characters.
	enumNameBuf = 256
)

// procEnumKeyEx is resolved once, from the one module that has it.
var procEnumKeyEx = procFrom("advapi32.dll", "RegEnumKeyExA")

// EnumKeys returns the subkey names of one HKLM-relative key, in the order Windows
// hands them out. It uses RegEnumKeyExA and stops at ERROR_NO_MORE_ITEMS.
//
// The count from RegQueryInfoKeyA is returned alongside (want) so a caller can tell
// "enumerated 7 of 7" from "enumerated 0 of 7", which are completely different
// results and must not both look like an empty list -- that ambiguity is exactly
// what the old wrong measurement caused.
func EnumKeys(path string) (names []string, want uint32, err error) {
	if err = openReg(); err != nil {
		return nil, 0, err
	}
	if procEnumKeyEx == nil {
		return nil, 0, fmt.Errorf("advapi32!RegEnumKeyExA not available on this machine")
	}
	h, err := regOpen(hklm, path, keyRead)
	if err != nil {
		return nil, 0, err
	}
	defer regClose(h)

	want = subKeyCount(h)

	for i := 0; i < enumHardCap; i++ {
		buf := make([]byte, enumNameBuf)
		n := uint32(len(buf))
		// RegEnumKeyExA(hKey, iSubKey, lpName, lpcchName, lpReserved, lpClass,
		// lpcchClass, lpftLastWriteTime) -- EIGHT parameters; lpReserved is real
		// and MUST be NULL (winreg.h confirms; a 7-argument call measured on
		// win2k-ts98 2026-12-22 corrupts the stack and dies with 0xC0000005).
		// lpClass/lpcchClass/time are optional and passed NULL.
		r, _, _ := syscall.SyscallN(procEnumKeyEx.Addr(), h, uintptr(i),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)),
			0, 0, 0, 0)
		switch int(r) {
		case 0:
			names = append(names, cstring(buf))
		case errorNoMoreItems:
			return names, want, nil
		case errorMoreData:
			// A name longer than the buffer. On 9x with a 256-byte buffer this
			// should not happen, but stopping silently would truncate the audit,
			// so it is an error the caller has to see.
			return names, want, fmt.Errorf("RegEnumKeyExA(%s, %d): name longer than %d bytes", path, i, enumNameBuf)
		default:
			return names, want, fmt.Errorf("RegEnumKeyExA(%s, index %d) returned %d", path, i, r)
		}
	}
	return names, want, fmt.Errorf("RegEnumKeyExA(%s): hit the %d-name cap after %d names", path, enumHardCap, len(names))
}

// subKeyCount reads cSubKeys from RegQueryInfoKeyA. Returns 0 when unavailable --
// callers treat it as "unknown", never as "empty".
func subKeyCount(h uintptr) uint32 {
	if procQueryInfo.proc == nil {
		return 0
	}
	// RegQueryInfoKeyA takes TWELVE parameters (hKey, lpClass, lpcbClass,
	// lpReserved, lpcSubKeys, lpcbMaxSubKeyLen, lpcbMaxClassLen, lpcValues,
	// lpcbMaxValueNameLen, lpcbMaxValueLen, lpcbSecurityDescriptor,
	// lpftLastWriteTime). This call passed eleven until 2026-12-22: 9x tolerated
	// the missing stdcall word, Windows 2000 corrupted the stack on return
	// (0xC0000005, measured on win2k-ts98; g98#127).
	var cSub uint32
	r, _, _ := syscall.SyscallN(procQueryInfo.proc.Addr(), h,
		0, 0, 0, uintptr(unsafe.Pointer(&cSub)), 0, 0, 0, 0, 0, 0, 0)
	if r != 0 {
		return 0
	}
	return cSub
}

// EnumKeysOrProbe enumerates, and falls back to probing fixed 0000..NNNN names when
// enumeration is unavailable or fails. It always reports which it did, because
// "found 3 adapters" means something different depending on the method.
func EnumKeysOrProbe(path string) (names []string, how string) {
	list, want, err := EnumKeys(path)
	if err == nil && (len(list) > 0 || want == 0) {
		return list, fmt.Sprintf("enum(%d/%d)", len(list), want)
	}
	// Enumeration failed or came back short of its own advertised count. Fall back.
	var out []string
	for i := 0; i < maxInstances; i++ {
		name := fmt.Sprintf("%04d", i)
		h, e := regOpen(hklm, path+`\`+name, keyRead)
		if e != nil {
			continue
		}
		regClose(h)
		out = append(out, name)
	}
	why := "ok"
	if err != nil {
		why = err.Error()
	} else if uint32(len(list)) != want {
		why = fmt.Sprintf("enumerated %d of %d advertised", len(list), want)
	}
	return out, fmt.Sprintf("probe(fallback: %s)", why)
}

// EnumBuses lists the bus names under HKLM\Enum (Root, PCI, ISA, ...).
func EnumBuses() ([]string, string) {
	return EnumKeysOrProbe(`Enum`)
}
