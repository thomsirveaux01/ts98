// internal/netconf/enumcap_windows.go — what the registry ENUMERATION primitives
// actually do on this machine, reported in words.
//
// WHY THIS EXISTS. Everything in this package probes fixed key names (0000..001F)
// instead of enumerating, because RegEnumKeyA was measured to resolve and then
// report zero subkeys on this guest. That is a load-bearing limitation, not a
// style choice: it is the only reason Audit() cannot see PCI adapters, whose enum
// keys are named after hardware IDs and cannot be guessed (see audit_windows.go).
//
// It is also the kind of measured fact this project has been wrong about before,
// and the standing rule is to suspect our own code before the platform. A
// RegEnumKeyA call is easy to get subtly wrong -- the length parameter is bytes on
// the A form and characters on the W form, and passing the buffer size by value
// instead of by reference makes the call succeed while advancing nothing. So this
// file exists to re-measure it properly, on the guest, and print every number,
// rather than to assume the old measurement holds.
//
// IT READS AND WRITES NOTHING THAT MATTERS: RegOpenKeyExA with KEY_READ,
// RegQueryInfoKeyA and RegEnumKeyA. No create, no set, no delete.
package netconf

import (
	"fmt"
	"syscall"
	"unsafe"
)

// pathEnumPCI is where PCI devices are enumerated on 9x. Its children are named
// after hardware IDs, which is precisely why they cannot be probed the way the
// numbered keys can -- see the package header and audit_windows.go.
const pathEnumPCI = `Enum\PCI`

// enumProc is one resolved entry point plus the module it came from, because on
// 98 the registry API is split across two DLLs and "which DLL did it come from"
// is part of every answer here.
type enumProc struct {
	proc *syscall.LazyProc
	from string
	err  error
}

func resolveEnumProc(names ...string) enumProc {
	for _, mod := range []string{"kernel32.dll", "advapi32.dll"} {
		dll := syscall.NewLazyDLL(mod)
		for _, n := range names {
			p := dll.NewProc(n)
			if err := p.Find(); err == nil {
				return enumProc{proc: p, from: mod + "!" + n}
			}
		}
	}
	return enumProc{err: fmt.Errorf("%s not exported by kernel32 or advapi32", names[0])}
}

var (
	procQueryInfo = resolveEnumProc("RegQueryInfoKeyA")
	procEnumKey   = resolveEnumProc("RegEnumKeyA")
	procEnumValue = resolveEnumProc("RegEnumValueA")
)

// EnumCap is one key's enumeration report card.
type EnumCap struct {
	Path         string
	Opened       bool
	OpenErr      error
	SubKeys      uint32 // RegQueryInfoKeyA: cSubKeys
	Values       uint32 // RegQueryInfoKeyA: cValues
	EnumKeyFrom  string // which module RegEnumKeyA resolved to
	EnumKeyErr   error  // the raw return, kept as a number, not prose
	EnumKeyFirst string // the first name RegEnumKeyA returned, if any
	// RegEnumValueA on the same key, to separate "enumeration is broken" from
	// "this key genuinely has no subkeys": if values enumerate but subkeys do
	// not, the key really is childless.
	EnumValueFrom string
	EnumValueErr  error
	EnumValueName string
}

// String renders the whole report card. Every field is printed, including the
// zero ones, because a missing number is exactly as informative as a wrong one.
func (e EnumCap) String() string {
	if !e.Opened {
		return fmt.Sprintf("%s: OPEN FAILED (%v)", e.Path, e.OpenErr)
	}
	s := fmt.Sprintf("%s: opened, cSubKeys=%d cValues=%d", e.Path, e.SubKeys, e.Values)
	s += fmt.Sprintf("; RegEnumKeyA from %s", orNone(e.EnumKeyFrom))
	if e.EnumKeyErr != nil {
		s += fmt.Sprintf(" -> ERR %v", e.EnumKeyErr)
	} else {
		s += fmt.Sprintf(" -> ok, name[0]=%q", e.EnumKeyFirst)
	}
	s += fmt.Sprintf("; RegEnumValueA from %s", orNone(e.EnumValueFrom))
	if e.EnumValueErr != nil {
		s += fmt.Sprintf(" -> ERR %v", e.EnumValueErr)
	} else {
		s += fmt.Sprintf(" -> ok, value[0]=%q", e.EnumValueName)
	}
	return s
}

func orNone(s string) string {
	if s == "" {
		return "NOT FOUND"
	}
	return s
}

// EnumCapOf reports on one absolute-HKLM-relative path.
func EnumCapOf(path string) EnumCap {
	out := EnumCap{Path: path, EnumKeyFrom: procEnumKey.from, EnumValueFrom: procEnumValue.from}
	if err := openReg(); err != nil {
		out.OpenErr = err
		return out
	}
	h, err := regOpen(hklm, path, keyRead)
	if err != nil {
		out.OpenErr = err
		return out
	}
	out.Opened = true
	defer regClose(h)

	// RegQueryInfoKeyA: 12 parameters, the interesting ones being #5 (cSubKeys)
	// and #8 (cValues). Every unused out-parameter still needs a real address --
	// passing 0 for an out-param is legal here, so the ones we do not want are 0.
	if procQueryInfo.proc != nil {
		var cSub, cVal uint32
		r, _, e := syscall.SyscallN(procQueryInfo.proc.Addr(), h,
			0, 0, 0,
			uintptr(unsafe.Pointer(&cSub)),
			0, 0,
			uintptr(unsafe.Pointer(&cVal)),
			0, 0, 0, 0)
		if r == 0 {
			out.SubKeys, out.Values = cSub, cVal
		} else {
			out.OpenErr = fmt.Errorf("RegQueryInfoKeyA returned %d (%v)", r, e)
		}
	}

	// RegEnumKeyA(hKey, dwIndex, lpName, lpcchName). On the A form the count is
	// BYTES and is updated on return; pass it by reference or the call can appear
	// to succeed and return nothing, which is the failure mode being tested for.
	if procEnumKey.proc != nil {
		buf := make([]byte, 512)
		n := uint32(len(buf))
		r, _, e := syscall.SyscallN(procEnumKey.proc.Addr(), h, 0,
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)))
		if r == 0 {
			out.EnumKeyFirst = cstring(buf)
		} else {
			out.EnumKeyErr = fmt.Errorf("%d (count now %d)", r, n)
		}
		_ = e
	}

	// RegEnumValueA(hKey, dwIndex, lpValueName, lpcchValueName, lpReserved,
	// lpType, lpData, lpcbData). Same by-reference length discipline.
	if procEnumValue.proc != nil {
		nbuf := make([]byte, 512)
		nlen := uint32(len(nbuf))
		var vtype uint32
		r, _, _ := syscall.SyscallN(procEnumValue.proc.Addr(), h, 0,
			uintptr(unsafe.Pointer(&nbuf[0])), uintptr(unsafe.Pointer(&nlen)),
			0, uintptr(unsafe.Pointer(&vtype)), 0, 0)
		if r == 0 {
			out.EnumValueName = cstring(nbuf)
		} else {
			out.EnumValueErr = fmt.Errorf("%d (count now %d)", r, nlen)
		}
	}
	return out
}

// EnumCapStandard reports on the keys that matter to the chain, in one call, so a
// single guest run answers "can we enumerate Enum\PCI after all?" without a
// second cycle.
func EnumCapStandard() []EnumCap {
	return []EnumCap{
		EnumCapOf(pathClassNet),             // known to have children
		EnumCapOf(pathClassNetTr),           // known to have children
		EnumCapOf(pathEnumRootNet),          // known to have children
		EnumCapOf(pathEnumPCI),              // THE question
		EnumCapOf(pathClassNet + `\0000`),   // a leaf: has values, no subkeys
	}
}

// cstring reads a NUL-terminated byte buffer as a string.
func cstring(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// ---- the RegEnumKeyA variant matrix ----------------------------------------
//
// MEASURED 2026-12-10 (NC2.TXT, guest), and it changes the story:
//
//	RegQueryInfoKeyA  WORKS.  Enum\PCI reports cSubKeys=7, Class\Net 5,
//	                          Enum\Root\Net 4, a leaf key 2. Every number is right.
//	RegEnumValueA     WORKS.  Returns "Link", "DriverDesc"; ERROR_NO_MORE_ITEMS
//	                          (259) on keys that genuinely have no values.
//	RegEnumKeyA       FAILS with 87 == ERROR_INVALID_PARAMETER, on every key tried,
//	                          including keys that RegQueryInfoKeyA just said have
//	                          five children.
//
// So the old note ("RegEnumKeyA resolves and then reports zero subkeys") was wrong
// in a way that matters: it is not returning an empty list, it is REJECTING THE
// CALL, and only that one function in a family whose other two members work fine
// on the same handles. A function that returns ERROR_INVALID_PARAMETER while its
// siblings succeed on the same key is almost always being called wrongly, not
// missing from the platform -- and the standing rule here is to suspect our own
// code before the OS.
//
// That matters because cSubKeys=7 for Enum\PCI means Windows KNOWS the seven PCI
// children; we just cannot get their names. If any variant below succeeds, the
// collision audit stops being partial and starts covering PCI network cards, which
// is the one gap audit_windows.go documents.
//
// The candidate reasons, each tested as its own row so the answer names the cause
// rather than guessing afterwards:
//
//	a) buffer too large. 512 was the first guess and may exceed what 9x's thunk
//	   accepts; MAX_PATH-ish sizes are the documented expectation.
//	b) wrong module. advapi32.dll on 9x is a forwarding layer over kernel32; the
//	   thunk may validate differently from the real implementation.
//	c) access mask. KEY_READ is 0x20019 and carries STANDARD_RIGHTS_READ. 9x's
//	   advapi32 entry points have historically disliked inherited rights bits;
//	   KEY_ENUMERATE_SUB_KEYS alone (0x8) is what the call actually needs.
//	d) wrong function. RegEnumKeyExA is the newer form and may be the one that is
//	   actually implemented on this box.
//
// READ THE ROWS AGAINST cSubKeys. A row that returns a name on a key with
// cSubKeys>0 is a working enumeration. A row that returns 259 (NO_MORE_ITEMS) on
// such a key is a DIFFERENT and worse failure than 87 -- it means the call was
// accepted and the list came back empty, which is the original claim.

// EnumTry is one RegEnumKeyA experiment.
type EnumTry struct {
	API    string // module!function actually called
	Access uint32 // the access mask the key was opened with
	Buflen uint32 // the buffer size passed in
	Ret    string // "ok name=..." , "ERR n", or why it was skipped
}

// String renders one row.
func (t EnumTry) String() string {
	return fmt.Sprintf("%-34s access=0x%05x buflen=%-4d -> %s", t.API, t.Access, t.Buflen, t.Ret)
}

const (
	accessKeyRead      = keyRead // 0x20019
	accessEnumerate    = 0x0008  // KEY_ENUMERATE_SUB_KEYS, nothing else
	enumNoMoreItems    = 259
	enumInvalidParam   = 87
)

// procFrom resolves one entry point from ONE named module, so a variant can say
// honestly which DLL it actually called. Returns nil when that module does not
// export it -- which is itself a result worth printing.
func procFrom(module, name string) *syscall.LazyProc {
	p := syscall.NewLazyDLL(module).NewProc(name)
	if err := p.Find(); err != nil {
		return nil
	}
	return p
}

// EnumKeyVariants runs the matrix against one key and returns one row per
// experiment, in the order listed above.
func EnumKeyVariants(path string) []EnumTry {
	var out []EnumTry
	if err := openReg(); err != nil {
		return []EnumTry{{API: "(registry API)", Ret: "unavailable: " + err.Error()}}
	}
	type variant struct {
		module string
		fn     string
		access uint32
		buflen uint32
	}
	variants := []variant{
		{"advapi32.dll", "RegEnumKeyA", accessKeyRead, 512},  // a: what NC2 already did
		{"advapi32.dll", "RegEnumKeyA", accessKeyRead, 260},  // a: MAX_PATH
		{"advapi32.dll", "RegEnumKeyA", accessKeyRead, 132},  // a: smaller still
		{"advapi32.dll", "RegEnumKeyA", accessKeyRead, 33},   // a: 32 chars + NUL
		{"kernel32.dll", "RegEnumKeyA", accessKeyRead, 260},  // b: the real impl
		{"kernel32.dll", "RegEnumKeyA", accessEnumerate, 260},// b+c
		{"advapi32.dll", "RegEnumKeyA", accessEnumerate, 260},// c: access mask alone
		{"advapi32.dll", "RegEnumKeyExA", accessKeyRead, 260},// d: the newer form
		{"kernel32.dll", "RegEnumKeyExA", accessKeyRead, 260},
	}
	for _, v := range variants {
		row := EnumTry{API: v.module + "!" + v.fn, Access: v.access, Buflen: v.buflen}
		p := procFrom(v.module, v.fn)
		if p == nil {
			row.Ret = "not exported by this module"
			out = append(out, row)
			continue
		}
		h, oerr := regOpen(hklm, path, v.access)
		if oerr != nil {
			row.Ret = "open failed: " + oerr.Error()
			out = append(out, row)
			continue
		}
		buf := make([]byte, v.buflen)
		n := v.buflen
		// RegEnumKeyA(hKey, iSubKey, lpName, lpcchName)
		// RegEnumKeyExA(hKey, iSubKey, lpName, lpcchName, lpReserved, lpClass,
		//               lpcchClass, ftLastWriteTime) -- lpClass and the class count
		// may both be NULL, but lpReserved MUST be NULL and lpName/lpcchName are
		// mandatory; passing the wrong arity here is exactly the bug being hunted,
		// so the two forms are called by separate branches, not by padding.
		var r uintptr
		var e error
		if v.fn == "RegEnumKeyA" {
			r, _, e = syscall.SyscallN(p.Addr(), h, 0,
				uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)))
		} else {
			r, _, e = syscall.SyscallN(p.Addr(), h, 0,
				uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)),
				0, 0, 0, 0)
		}
		regClose(h)
		switch int(r) {
		case 0:
			row.Ret = fmt.Sprintf("OK name=%q count-now=%d", cstring(buf), n)
		case enumNoMoreItems:
			// On a key with children this is the WORST answer: the call was
			// accepted and returned nothing.
			row.Ret = fmt.Sprintf("ERR %d ERROR_NO_MORE_ITEMS (accepted, empty)", r)
		case enumInvalidParam:
			row.Ret = fmt.Sprintf("ERR %d ERROR_INVALID_PARAMETER (lastErr %v)", r, e)
		default:
			row.Ret = fmt.Sprintf("ERR %d (lastErr %v, count-now %d)", r, e, n)
		}
		out = append(out, row)
	}
	return out
}

// EnumKeyVariantsStandard runs the matrix on the two keys that matter: one whose
// children are already known by probing (so a failure is unambiguous) and the one
// the audit is missing.
func EnumKeyVariantsStandard() map[string][]EnumTry {
	out := map[string][]EnumTry{}
	for _, p := range []string{pathEnumRootNet, pathEnumPCI} {
		out[p] = EnumKeyVariants(p)
	}
	return out
}
