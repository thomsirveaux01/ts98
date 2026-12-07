// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

package spawn

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

var kernel32 = syscall.NewLazyDLL("kernel32.dll")

// startupInfo is the ANSI STARTUPINFO layout from processthreadsapi.h.
//
// Cb is the FIRST field and the OS uses it to find the tail of the struct, so
// a wrong value is silent memory corruption rather than an error. It is always
// set from unsafe.Sizeof below.
//
// Every pointer field is uintptr, not *byte: this is a 32-bit build and the
// ABI cares about width, not Go types.
type startupInfo struct {
	Cb            uint32
	Reserved      uintptr
	Desktop       uintptr
	Title         uintptr
	X, Y          uint32
	XSize, YSize  uint32
	XCountChars   uint32
	YCountChars   uint32
	FillAttribute uint32
	Flags         uint32
	ShowWindow    uint16
	CbReserved2   uint16
	Reserved2     uintptr
	StdInput      uintptr
	StdOutput     uintptr
	StdError      uintptr
}

// processInfo is the ANSI PROCESS_INFORMATION layout.
type processInfo struct {
	Process   uintptr
	Thread    uintptr
	ProcessID uint32
	ThreadID  uint32
}

const (
	// ShowWindow values. SW_HIDE is the default because the GUI launches the
	// node in the background; nothing should flash a window on the desktop.
	swHide          = 0
	swShowMinimized = 2

	startfUseStdHandles = 0x00000100

	createNewConsole = 0x00000010

	errorCallNotImplemented = 120
)

// ErrNotImplemented is returned when CreateProcessA itself is missing. That
// should never happen on 98, but it is distinguished from an ordinary failure
// so a regression is obvious instead of looking like a bad path.
var ErrNotImplemented = errors.New("spawn: CreateProcessA not available")

// Process is a started child. It holds no OS handle: the process and thread
// handles are closed before Start returns, because nothing here waits on
// children.
//
// Liveness is deliberately not tracked. Ask the node whether it is alive -- the
// LocalAPI on 127.0.0.1:41112 answers a plain HTTP GET -- rather than polling a
// handle. WaitForSingleObject is not among the calls proven on this guest, and
// a GUI that must survive the node dying should not come to depend on it.
type Process struct {
	pid int
}

// Pid returns the child's process id.
func (p *Process) Pid() int { return p.pid }

// Available reports whether CreateProcessA resolves. Cheap; safe to call at
// startup to decide whether the GUI can offer a "start node" action at all.
func Available() bool {
	return kernel32.NewProc("CreateProcessA").Find() == nil
}

// Cmd describes a child to start. The zero value is useless; set Path.
type Cmd struct {
	// Path is the executable. A bare name is searched the way the shell
	// searches, but on 98 a full path is safer.
	Path string

	// Args are the arguments, NOT including the program name. Each is quoted
	// by the Windows rules (see Quote) when it contains a space or tab.
	Args []string

	// Dir is the working directory; empty means inherit.
	Dir string

	// Minimized shows the child minimized instead of hidden. Only meaningful
	// for a child that has a window.
	Minimized bool

	// Console gives the child its own console. Only needed if the child writes
	// to stdout -- a GUI-subsystem child like ts98.exe has no stdout to write
	// to, and logs to a file instead.
	Console bool
}

// Start launches the child and returns immediately.
func (c *Cmd) Start() (*Process, error) {
	if c.Path == "" {
		return nil, errors.New("spawn: Cmd.Path is empty")
	}
	proc := kernel32.NewProc("CreateProcessA")
	if err := proc.Find(); err != nil {
		return nil, ErrNotImplemented
	}

	// ANSI throughout. CreateProcessW is a Win98 stub (#120), so the
	// A-suffixed export is the only entry point that does anything.
	//
	// Non-ASCII arguments are therefore mangled rather than rejected: 98 is an
	// ANSI system and this is what every period program does. Paths and flags
	// in this project are ASCII.
	appName, err := cstr(c.Path)
	if err != nil {
		return nil, err
	}
	line, err := cstr(c.CommandLine())
	if err != nil {
		return nil, err
	}

	si := startupInfo{Cb: uint32(unsafe.Sizeof(startupInfo{}))}
	si.ShowWindow = swHide
	if c.Minimized {
		si.ShowWindow = swShowMinimized
	}
	// STARTF_USESTDHANDLES with NULL handles: the child gets no std handles.
	// That is exactly what t41 measured working. Redirecting output would need
	// CreatePipe plus bInheritHandles, which is unproven here -- have the child
	// log to a file instead.
	si.Flags |= startfUseStdHandles
	if c.Console {
		si.Flags |= createNewConsole
	}

	// Built as a live local so the GC cannot collect it mid-syscall. Note that
	// cstr("") still returns a 1-byte NUL buffer, so test the STRING, not the
	// slice length, or we would pass a pointer where the API wants NULL.
	var dirBuf []byte
	var dirPtr uintptr
	if c.Dir != "" {
		dirBuf, err = cstr(c.Dir)
		if err != nil {
			return nil, err
		}
		dirPtr = uintptr(unsafe.Pointer(&dirBuf[0]))
	}

	var pi processInfo

	var flags uintptr
	if c.Console {
		flags |= createNewConsole
	}

	// SyscallN, NOT Syscall9: CreateProcess takes ten arguments and Syscall9
	// carries nine, so ten panics with "syscall: n > len(args)". That bug cost
	// a VM cycle on 2026-12-07.
	r, _, e := syscall.SyscallN(proc.Addr(),
		uintptr(unsafe.Pointer(&appName[0])),
		uintptr(unsafe.Pointer(&line[0])),
		0, // lpProcessAttributes
		0, // lpThreadAttributes
		0, // bInheritHandles
		flags,
		0, // lpEnvironment: NULL means inherit the parent's. There is
		// deliberately no way to override this -- building an ANSI
		// environment block is one of the pieces a Go toolchain patch
		// would have had to add, and NULL is what t41 measured.
		dirPtr,
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)

	// KeepAlive is not decoration. Converting these to uintptr does NOT pin
	// them, so the GC may otherwise collect the byte buffers and &si/&pi
	// between the conversion and the call completing. That is the same bug
	// class that made a raw CreateFileA fail on this guest.
	runtime.KeepAlive(appName)
	runtime.KeepAlive(line)
	runtime.KeepAlive(dirBuf)
	runtime.KeepAlive(si)
	runtime.KeepAlive(pi)

	if r == 0 {
		// SyscallN's third result is already a syscall.Errno, not an error
		// interface -- do not type-assert it.
		if e == errorCallNotImplemented {
			return nil, ErrNotImplemented
		}
		return nil, fmt.Errorf("spawn: CreateProcessA failed (err=%v) for %q", e, c.Path)
	}

	// Close both handles now. Nothing waits on the child, and leaving them open
	// leaks a handle per spawn for the life of the GUI.
	closeHandle(pi.Process)
	closeHandle(pi.Thread)

	return &Process{pid: int(pi.ProcessID)}, nil
}

// CommandLine renders the command line the way CreateProcess expects: the
// program name, then each argument, quoted when it needs it.
func (c *Cmd) CommandLine() string {
	var b strings.Builder
	b.WriteString(Quote(c.Path))
	for _, a := range c.Args {
		b.WriteByte(' ')
		b.WriteString(Quote(a))
	}
	return b.String()
}

// cstr makes a NUL-terminated copy of s.
func cstr(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		if s[i] == 0 {
			return nil, fmt.Errorf("spawn: %q contains a NUL byte", s)
		}
	}
	b := make([]byte, len(s)+1)
	copy(b, s)
	return b, nil
}

var pCloseHandle = kernel32.NewProc("CloseHandle")

func closeHandle(h uintptr) {
	if h == 0 {
		return
	}
	// Errors are ignored deliberately: if the handle is already gone there is
	// nothing to reclaim and no way for the caller to act on it.
	syscall.SyscallN(pCloseHandle.Addr(), h)
}