// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

// Package spawn starts child processes on Windows 98.
//
// WHY THIS EXISTS INSTEAD OF os/exec
//
// os/exec PANICS on this guest. It is not a Windows 98 limitation; it is that
// Go's exec_windows.go is written against a Vista-era API:
//
//	newProcThreadAttributeList(2)        // InitializeProcThreadAttributeList
//	new(_STARTUPINFOEXW)
//	flags |= _EXTENDED_STARTUPINFO_PRESENT
//
// Microsoft Learn, InitializeProcThreadAttributeList: "Minimum supported
// client: Windows Vista". Measured on the guest (probe/t41, 2026-12-07): both
// InitializeProcThreadAttributeList and UpdateProcThreadAttribute are absent
// (#127), and CreateProcessW resolves to a W-STUB that returns #120
// ERROR_CALL_NOT_IMPLEMENTED. So exec's own CreateProcess call is unreachable,
// and its attribute-list setup faults before it is reached anyway.
//
// The pre-Vista path works. CreateProcessA is present and a child really ran
// (t41 wrote its output file: "RESULT: SPAWN WORKS"). This package is that
// proven path, lifted out of the probe.
//
// We are deliberately NOT patching the Go toolchain to fix os/exec. That needs
// five new pieces at the lowest layer of the runtime: an ANSI STARTUPINFO, an
// ANSI environment builder, ANSI command-line conversion, a CreateProcessA
// binding (CreateProcess is //sys-bound to CreateProcessW), and a branch
// skipping the extended attribute list. Writing ~150 lines here is smaller,
// and smaller is safer in a runtime we cannot debug on the guest.
//
// CONSEQUENCE, worth stating in any README: os/exec and anything built on it
// stay broken on Win98. Use this package.
//
// quote.go holds the pure command-line logic with no build tag so it can be
// unit-tested from the host.
package spawn

import "strings"

// Quote applies the Windows command-line quoting rules: a token containing a
// space or tab must be wrapped in double quotes, with backslashes doubled when
// they immediately precede an embedded quote.
//
// Exported and pure so it can be tested on the host, where none of the syscall
// machinery in spawn.go compiles.
func Quote(s string) string {
	if s == "" {
		return `""`
	}
	if !strings.ContainsAny(s, " \t") && !strings.ContainsRune(s, '"') {
		return s
	}
	var b strings.Builder
	b.WriteByte('"')
	backslashes := 0
	for _, r := range s {
		switch {
		case r == '\\':
			backslashes++
		case r == '"':
			// An embedded quote must be escaped, and every backslash run before
			// it has to survive the parser: emit the run plus one more so the
			// quote itself is the escaped character. (CommandLineToArgvW reads
			// 2n backslashes followed by " as n backslashes and a literal quote.)
			b.WriteString(strings.Repeat(`\`, backslashes+1))
			b.WriteByte('"')
			backslashes = 0
		default:
			b.WriteString(strings.Repeat(`\`, backslashes))
			backslashes = 0
			b.WriteRune(r)
		}
	}
	b.WriteString(strings.Repeat(`\`, backslashes))
	b.WriteByte('"')
	return b.String()
}