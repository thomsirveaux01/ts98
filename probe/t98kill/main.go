// t98kill terminates a process by name on Windows 9x.
//
// WHY THIS EXISTS. A Go console program on 98 does not answer WM_CLOSE, so
// neither Alt+F4 nor the Ctrl+Alt+Del "Close Program" dialog can end one, and a
// running console window blocks a clean shutdown ("You must quit this program
// before you quit Windows"). The only way out that is not a hard power-off is to
// call TerminateProcess from a second process. Measured on the Win98 guest 2026-12-11:
// End Task on an unresponsive probe left the task listed and the dialog open.
//
// WHY THE RAW SYSSCALLS. Go's syscall.Process32First/Next bind the W variants
// (syscall_windows.go:343-344 -> Process32FirstW / Process32NextW), and on 9x
// every W export is a #120 ERROR_CALL_NOT_IMPLEMENTED stub -- so the packaged
// enumeration cannot work here. The unsuffixed Toolhelp functions ARE the ANSI
// ones and they are documented for Windows 95, so this file binds them by name
// and models PROCESSENTRY32 in its ANSI form (CHAR szExeFile[260]).
//
// Usage:  t98kill [namepart]   (default T44; matches the BASE FILE NAME only,
// case-insensitive, substring -- not the path, see the loop)  ->  C:\T98KILL.TXT
package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

const (
	procTerminate     = 0x0001
	th32csSnapProcess = 0x0002
	invalidHandle     = ^syscall.Handle(0)
	maxEntries        = 1024
	logPath           = `C:\T98KILL.TXT`
	errorNoMoreFiles  = syscall.Errno(18) // ERROR_NO_MORE_FILES
)

// processEntry32A is the ANSI PROCESSENTRY32. Every field in the documented
// structure is modelled: nine scalars and a 260-byte name. On 386 that is 296
// bytes, and Size is handed to the OS as unsafe.Sizeof of this type -- never as
// a literal -- because the OS writes the whole structure whether or not we
// modelled all of it.
type processEntry32A struct {
	Size            uint32
	CntUsage        uint32
	ProcessID       uint32
	DefaultHeapID   uintptr
	ModuleID        uint32
	CntThreads      uint32
	ParentProcessID uint32
	PriClassBase    int32
	Flags           uint32
	ExeFile         [260]byte
}

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procCreateToolhelp32Snap = kernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32First       = kernel32.NewProc("Process32First")
	procProcess32Next        = kernel32.NewProc("Process32Next")
	procOpenProcess          = kernel32.NewProc("OpenProcess")
	procTerminateProcess     = kernel32.NewProc("TerminateProcess")
	procCloseHandle          = kernel32.NewProc("CloseHandle")
	procGetCurrentProcessID  = kernel32.NewProc("GetCurrentProcessId")
)

func main() {
	pattern := "T44"
	if len(os.Args) > 1 {
		pattern = strings.ToUpper(os.Args[1])
	}
	var b strings.Builder
	fmt.Fprintf(&b, "t98kill pattern=%s sizeof(PROCESSENTRY32A)=%d\n", pattern, unsafe.Sizeof(processEntry32A{}))

	// Find() rather than Addr(): Addr() panics when the export is missing, and a
	// missing export must be a line in the log, not a window that vanishes.
	for _, p := range []*syscall.LazyProc{procCreateToolhelp32Snap, procProcess32First,
		procProcess32Next, procOpenProcess, procTerminateProcess} {
		if err := p.Find(); err != nil {
			fmt.Fprintf(&b, "MISSING EXPORT %s: %v\n", p.Name, err)
		}
	}
	if err := os.WriteFile(logPath, []byte(b.String()), 0666); err != nil {
		fmt.Println("log write failed:", err)
	}
	if strings.Contains(b.String(), "MISSING EXPORT") {
		fmt.Print(b.String())
		os.Exit(2)
	}

	snap, _, e1 := procCreateToolhelp32Snap.Call(th32csSnapProcess, 0)
	if syscall.Handle(snap) == invalidHandle {
		fmt.Fprintf(&b, "CreateToolhelp32Snapshot failed: %v\n", e1)
		flush(b.String())
		os.Exit(1)
	}
	defer procCloseHandle.Call(snap)

	self, _, _ := procGetCurrentProcessID.Call()
	var me processEntry32A
	me.Size = uint32(unsafe.Sizeof(me))
	r1, _, e1 := procProcess32First.Call(snap, uintptr(unsafe.Pointer(&me)))
	if r1 == 0 {
		fmt.Fprintf(&b, "Process32First failed: %v\n", e1)
		flush(b.String())
		os.Exit(1)
	}

	killed, tried := 0, 0
	for n := 0; n < maxEntries; n++ {
		full := strings.ToUpper(cstr(me.ExeFile[:]))
		if n == 0 {
			fmt.Fprintf(&b, "first entry: pid=%d name=%q\n", me.ProcessID, full)
		}
		// MATCH THE FILE NAME, NEVER THE WHOLE STRING. On 9x szExeFile holds a
		// FULL PATH (measured on the Win98 guest 2026-12-11: the first entry is
		// "C:\WINDOWS\SYSTEM\KERNEL32.DLL"), so a substring match against it
		// kills anything that merely lives in a matching folder -- `t98kill t44`
		// terminated C:\T44\QQUIT2.EXE, a process nobody had asked to kill,
		// because its DIRECTORY contains "t44". Compare the base name only.
		base := full
		if i := strings.LastIndexAny(base, `\/`); i >= 0 {
			base = base[i+1:]
		}
		if base != "" && strings.Contains(base, pattern) && uint32(self) != me.ProcessID {
			tried++
			fmt.Fprintf(&b, "match pid=%d name=%s\n", me.ProcessID, base)
			if terminate(me.ProcessID, b2w(&b)) {
				killed++
			}
		}
		me.Size = uint32(unsafe.Sizeof(me))
		r1, _, e1 := procProcess32Next.Call(snap, uintptr(unsafe.Pointer(&me)))
		if r1 == 0 {
			if !errors.Is(e1, errorNoMoreFiles) {
				fmt.Fprintf(&b, "Process32Next stopped: %v\n", e1)
			}
			break
		}
	}
	fmt.Fprintf(&b, "VERDICT matched=%d terminated=%d\n", tried, killed)
	flush(b.String())
	fmt.Print(b.String())
	if killed == 0 {
		os.Exit(1)
	}
}

// terminate opens the target with PROCESS_TERMINATE only -- no query, no VM op,
// nothing else 9x could refuse -- and ends it with exit code 0.
func terminate(pid uint32, log *strings.Builder) bool {
	h, _, e1 := procOpenProcess.Call(procTerminate, 0, uintptr(pid))
	if h == 0 {
		fmt.Fprintf(log, "  OpenProcess(%d) failed: %v\n", pid, e1)
		return false
	}
	defer procCloseHandle.Call(h)
	r1, _, e1 := procTerminateProcess.Call(h, 0)
	if r1 == 0 {
		fmt.Fprintf(log, "  TerminateProcess(%d) failed: %v\n", pid, e1)
		return false
	}
	fmt.Fprintf(log, "  TerminateProcess(%d) ok\n", pid)
	return true
}

func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func b2w(b *strings.Builder) *strings.Builder { return b }

func flush(s string) {
	os.WriteFile(logPath, []byte(s), 0666)
}
