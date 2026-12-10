// probe/t41 — WHICH process-creation entry points actually exist on Win98?
//
// t40 showed os/exec PANICS on Win98. Reading the fork's
// syscall/exec_windows.go explained why, and it is NOT a Win98 limitation:
//
//	procAttrList, err := newProcThreadAttributeList(2)   // Vista+ API
//	si := new(_STARTUPINFOEXW)
//	flags := ... | _EXTENDED_STARTUPINFO_PRESENT
//	err = CreateProcess(...)
//
// Microsoft Learn, InitializeProcThreadAttributeList: "Minimum supported
// client: Windows Vista". On Win98 that import resolves to nothing and the
// call faults before CreateProcess is ever reached.
//
// So Win98 may well be able to spawn processes perfectly well through the
// OLDER path -- a plain STARTUPINFO (no EX) plus CreateProcessA/W, which is
// what every Win98-era program does. This probe answers that directly, before
// anyone patches Go's syscall layer on the strength of a guess.
//
// It only asks whether the entry points RESOLVE. Resolution is necessary but
// not sufficient, so the second half actually calls CreateProcessA and checks
// whether the child ran.
package main

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

const logPath = "C:\\T41LOG.TXT"

var logf *os.File

func say(s string) {
	fmt.Println(s)
	if logf != nil {
		logf.Write(append([]byte(s), '\r', '\n'))
	}
}

var k32 = syscall.NewLazyDLL("kernel32.dll")

func probe(name string) {
	p := k32.NewProc(name)
	// Find() returns only an error; the address comes from Addr(), which
	// panics if the proc was never resolved -- hence the early return.
	if err := p.Find(); err != nil {
		say(fmt.Sprintf("  %-38s NOT FOUND  (%v)", name, err))
		return
	}
	say(fmt.Sprintf("  %-38s present at %#x", name, p.Addr()))
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "/child" {
		// Proof the child really ran, not merely that CreateProcess returned.
		f, err := os.OpenFile("C:\\T41CHILD.TXT", os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644)
		if err == nil {
			f.Write([]byte("child ran\r\n"))
			f.Close()
		}
		return
	}
	if f, err := os.OpenFile(logPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644); err == nil {
		logf = f
	}
	os.Remove("C:\\T41CHILD.TXT")

	say("T41 start - which process-creation entry points exist?")

	say("Vista+ (Go's os/exec path -- expected absent):")
	probe("InitializeProcThreadAttributeList")
	probe("UpdateProcThreadAttribute")

	say("Pre-Vista (the path a Win98 patch would use):")
	probe("CreateProcessA")
	probe("CreateProcessW")
	probe("CreateProcessAsUserA")
	probe("CloseHandle")

	// Now actually try the old path. STARTUPINFO (ANSI) layout, per
	// processthreadsapi.h; cb is the FIRST field and the OS uses it to find
	// the tail, so getting it wrong is a silent corruption, not an error.
	type startupInfoA struct {
		Cb             uint32
		Reserved       uintptr
		Desktop        uintptr
		Title          uintptr
		X, Y           uint32
		XSize, YSize   uint32
		XCountChars    uint32
		YCountChars    uint32
		FillAttribute  uint32
		Flags          uint32
		ShowWindow     uint16
		CbReserved2    uint16
		Reserved2      uintptr
		StdInput       uintptr
		StdOutput      uintptr
		StdError       uintptr
	}
	type processInfo struct {
		Process     uintptr
		Thread      uintptr
		ProcessID   uint32
		ThreadID    uint32
	}

	const (
		STARTF_USESTDHANDLES = 0x00000100
		CREATE_NEW_CONSOLE   = 0x00000010
	)

	// ANSI, not UTF-16: CreateProcessW turns out to be a Win98 W-STUB -- it
	// resolves but returns #120 ERROR_CALL_NOT_IMPLEMENTED (measured 2026-12-07).
	// CreateProcessA is the A-suffixed export, which on this guest is where the
	// working version lives, exactly as with RegOpenKeyExA/W.
	cstr := func(s string) []byte {
		b := make([]byte, len(s)+1)
		copy(b, s)
		return b
	}
	// C:\WINDOWS\COMMAND.COM, NOT C:\WINDOWS\SYSTEM\COMMAND.COM -- "SYSTEM"
	// is an NT-ism and does not exist on 98. Using it produced
	// ERROR_FILE_NOT_FOUND (#2), which looked like an API failure but was just
	// a wrong path (measured 2026-12-07).
	appName := cstr(`C:\WINDOWS\COMMAND.COM`)
	cmdLine := cstr(`C:\WINDOWS\COMMAND.COM /c echo T41 > C:\T41CMDLINE.TXT`)

	si := startupInfoA{}
	si.Cb = uint32(unsafe.Sizeof(si))
	si.Flags = STARTF_USESTDHANDLES
	si.ShowWindow = 0
	var pi processInfo

	say("calling CreateProcessA directly (no attribute list, plain STARTUPINFO)...")
	// SyscallN, NOT Syscall9: CreateProcess takes ten arguments and Syscall9
	// only carries nine -- passing ten panics with "syscall: n > len(args)".
	// That bug cost a VM cycle on 2026-12-07.
	r, _, e := syscall.SyscallN(k32.NewProc("CreateProcessA").Addr(),
		uintptr(unsafe.Pointer(&appName[0])),
		uintptr(unsafe.Pointer(&cmdLine[0])),
		0, 0,           // process/thread security attributes
		0,              // bInheritHandles
		uintptr(CREATE_NEW_CONSOLE),
		0,              // environment: inherit
		0,              // current directory
		uintptr(unsafe.Pointer(&si)),
		uintptr(unsafe.Pointer(&pi)),
	)
	// KeepAlive is not decoration. Converting these to uintptr does NOT pin
	// them, so the GC is free to collect the UTF-16 buffers and &si/&pi
	// between the conversion and the call completing. That is the same bug
	// class that made a raw CreateFileA fail on this guest (docs/19 S12).
	runtime.KeepAlive(appName)
	runtime.KeepAlive(cmdLine)
	runtime.KeepAlive(si)
	runtime.KeepAlive(pi)

	say(fmt.Sprintf("  CreateProcessA returned r=%d err=%v", r, e))
	if r != 0 {
		say(fmt.Sprintf("  child pid=%d thread=%d", pi.ProcessID, pi.ThreadID))
		// Give it a moment, then confirm from the filesystem.
		for i := 0; i < 20; i++ {
			if _, err := os.Stat("C:\\T41CMDLINE.TXT"); err == nil {
				say("  RESULT: SPAWN WORKS -- the child ran and wrote its file")
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		if _, err := os.Stat("C:\\T41CMDLINE.TXT"); err != nil {
			say("  RESULT: CreateProcess returned OK but no child output appeared")
		}
	} else {
		say("  RESULT: CreateProcessW FAILED -- this path does not work either")
	}

	say("T41 done")
}