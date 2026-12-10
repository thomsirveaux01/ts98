// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

package main

// console.go — why ts98.exe is a GUI-subsystem binary and how output still works.
//
// ts98.exe is built with `-H windowsgui` (PE subsystem 2) so it can be dropped
// into the Startup folder without leaving a black MS-DOS window sitting on the
// desktop forever. The cost of that is that there is usually NO console at all,
// which makes os.Stdout a dead handle.
//
// The three cases:
//
//	run from a cmd window  -> the child inherits the console; output just works
//	run with -console      -> allocate one, so a background node can be watched
//	run from Startup       -> no console, silent, log file only. That is the point.
//
// Writing to a dead stdout handle is a no-op error, not a crash, so none of this
// is needed for correctness — only for `fmt` output to be visible.

import (
	"os"
	"syscall"
)

var pAllocConsole = syscall.NewLazyDLL("kernel32.dll").NewProc("AllocConsole")

// allocConsole attaches a real console and repoints stdout/stderr at it.
//
// Note the deliberate use of os.OpenFile rather than a raw CreateFileA for
// CONOUT$: a hand-rolled CreateFileA was MEASURED to fail on this Win98 guest
// with INVALID_HANDLE_VALUE and errno 0 (docs/19 §12), while the os package's
// file I/O is proven working. Do not "simplify" this back to a syscall.
func allocConsole() bool {
	r, _, _ := syscall.SyscallN(pAllocConsole.Addr())
	if r == 0 {
		return false
	}
	f, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		// Console exists; we just could not bind stdout to it. Not fatal.
		return true
	}
	os.Stdout = f
	os.Stderr = f
	return true
}
