// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build !windows

package spawn

import "errors"

// Non-Windows stub.
//
// This package only means anything on the guest. The stub exists so that
// `go vet ./...` and `go test ./...` still work from the host, which is where
// the pure logic (command-line quoting) is developed and checked. Nothing here
// is ever shipped: the Windows build never sees this file.

// ErrUnsupported is returned by every operation off-Windows.
var ErrUnsupported = errors.New("spawn: only supported on Windows")

// Process is a placeholder; it is never constructed off-Windows.
type Process struct{ pid int }

// Pid returns the child's process id, or 0 off-Windows.
func (p *Process) Pid() int { return p.pid }

// Available reports whether spawning is possible. Always false off-Windows.
func Available() bool { return false }

// Cmd mirrors the Windows type so callers compile everywhere.
type Cmd struct {
	Path      string
	Args      []string
	Dir       string
	Minimized bool
	Console   bool
}

// Start always fails off-Windows.
func (c *Cmd) Start() (*Process, error) { return nil, ErrUnsupported }

// CommandLine renders the command line. Pure, so it is testable everywhere.
func (c *Cmd) CommandLine() string {
	s := Quote(c.Path)
	for _, a := range c.Args {
		s += " " + Quote(a)
	}
	return s
}