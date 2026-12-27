package main

// GROUP 9 -- why group 6's three pipe-backed exec checks hang.
//
// THE OBSERVATION TO EXPLAIN (T44 v6, the Win98 guest, 2026-12-11): data crosses a 9x
// pipe fine (`pipe write+read n=7` PASS), a same-process writer closed
// explicitly DOES deliver EOF (`pipe EOF with no child n=6` PASS), and a FILE
// instead of a pipe works end to end (`exec child output to file` PASS). What
// hangs is only the shape where the last writer is closed by a child EXITING.
//
// 6j already closes the parent's own copy of the write end right after Start, so
// "we forgot to close ours" is not the explanation. But exec does not hand the
// child the caller's handle: syscall.StartProcess duplicates each std handle into
// the CURRENT process, inheritable, and cleans those duplicates up with:
//
//	defer DuplicateHandle(parentProcess, fd[i], 0, nil, 0, false,
//	                      DUPLICATE_CLOSE_SOURCE)
//
// (go-fork src/syscall/exec_windows.go, ~line 377; parentProcess ==
// GetCurrentProcess()). That is the NT idiom for "close the source handle", and
// TWO things are wrong with it here:
//
//   1. it is an NT-ism, and 9x is what we are running on;
//   2. it is a deferred call, so its return value and GetLastError are DISCARDED.
//      A silent failure is exactly what would leave a second live write handle in
//      the parent -- and a pipe with any live writer never reports EOF, so the
//      copy goroutine parks in ReadFile forever and (*Cmd).awaitGoroutines never
//      returns. That is the stack we captured, byte for byte.
//
// So this group measures the idiom directly, with no child and no exec in the way
// first (9b-9g), then tests the same question through the real exec path (9h).
//
// Everything here is written to be UNBLOCKABLE where possible: PeekNamedPipe
// instead of ReadFile for state checks, because a probe that hangs teaching us
// something we already knew is a bad probe. The one deliberately-blocking read
// (9f/9g) is inside bounded() and only blocks on the pre-close read, which is
// expected to block.
//
// NOT ASSUMED, MEASURED: whether SetHandleInformation and GetHandleInformation
// even exist on 98 SE. Go's CloseOnExec uses the former, and fork#31's comment in
// exec_windows.go claims "Go marks exactly the handles it wants passed as
// inheritable" -- if the marking call is absent, that claim is false on this
// platform and bInheritHandles passes everything inheritable in the process.

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	h9CloseSource = uintptr(0x1) // DUPLICATE_CLOSE_SOURCE
	h9SameAccess  = uintptr(0x2) // DUPLICATE_SAME_ACCESS
	h9FlagInherit = uintptr(0x1) // HANDLE_FLAG_INHERIT
	h9TypePipe    = uint32(0x3)  // FILE_TYPE_PIPE
	h9EInvalid    = 6            // ERROR_INVALID_HANDLE  (untyped: used as both
	h9EBroken     = 109          // ERROR_BROKEN_PIPE      errno and uintptr)
)

// h9Lookup resolves an export without panicking. LazyProc.Addr() PANICS on a
// missing export, and on 9x "absent" (#127) and "present but stubbed" (#120) are
// different answers that must not be collapsed.
func h9Lookup(dll, name string) (*syscall.LazyProc, syscall.Errno) {
	p := syscall.NewLazyDLL(dll).NewProc(name)
	if err := p.Find(); err != nil {
		if en, ok := err.(syscall.Errno); ok {
			return nil, en // #127 = absent, #120 = present but stubbed
		}
		return nil, 0xFFFFFFFF
	}
	return p, 0
}

func h9Call(p *syscall.LazyProc, a ...uintptr) (uintptr, syscall.Errno) {
	r, _, e := syscall.SyscallN(p.Addr(), a...)
	return r, syscall.Errno(e)
}

// h9CreatePipe makes a pipe we own outright -- raw handles, no *os.File, so no
// finalizer can close something this group is still measuring.
func h9CreatePipe() (rd, wr syscall.Handle, errno syscall.Errno) {
	p, _ := h9Lookup("kernel32.dll", "CreatePipe")
	if p == nil {
		return 0, 0, h9EInvalid
	}
	var r, w syscall.Handle
	_, e := h9Call(p, uintptr(unsafe.Pointer(&r)), uintptr(unsafe.Pointer(&w)), 0, 0)
	return r, w, e
}

// h9Dup duplicates src into THIS process. inherit=true is what StartProcess asks
// for, and it is the property that makes the duplicate visible to CreateProcess.
func h9Dup(src syscall.Handle, inherit bool, opts uintptr) (syscall.Handle, uintptr, syscall.Errno) {
	p, _ := h9Lookup("kernel32.dll", "DuplicateHandle")
	if p == nil {
		return 0, 0, h9EInvalid
	}
	self, _ := syscall.GetCurrentProcess()
	var out syscall.Handle
	r, e := h9Call(p, uintptr(self), uintptr(src), uintptr(self),
		uintptr(unsafe.Pointer(&out)), 0, uintptr(b2i(inherit)), opts)
	return out, r, e
}

// h9CloseSourceIDiom is the exact call StartProcess defers. Returns its r/errno
// and the value it was asked to close.
func h9CloseSourceIDiom(h syscall.Handle) (uintptr, syscall.Errno) {
	p, _ := h9Lookup("kernel32.dll", "DuplicateHandle")
	if p == nil {
		return 0, h9EInvalid
	}
	self, _ := syscall.GetCurrentProcess()
	r, e := h9Call(p, uintptr(self), uintptr(h), 0, 0, 0, 0, h9CloseSource)
	return r, e
}

// h9Alive asks whether a handle VALUE still names an object, by duplicating it to
// a fresh value. GetHandleInformation is not assumed to exist (9a measures it).
func h9Alive(h syscall.Handle) (bool, syscall.Errno) {
	_, r, e := h9Dup(h, false, h9SameAccess)
	return r != 0, e
}

// h9Peek is the non-blocking state probe. PeekNamedPipe reports ERROR_BROKEN_PIPE
// once every write end is gone; while any writer lives it succeeds.
func h9Peek(h syscall.Handle) (avail uint32, errno syscall.Errno, ok bool) {
	p, _ := h9Lookup("kernel32.dll", "PeekNamedPipe")
	if p == nil {
		return 0, h9EInvalid, false
	}
	var a uint32
	r, e := h9Call(p, uintptr(h), 0, 0, 0, uintptr(unsafe.Pointer(&a)), 0)
	return a, e, r != 0
}

func h9FileType(h syscall.Handle) uint32 {
	p, _ := h9Lookup("kernel32.dll", "GetFileType")
	if p == nil {
		return 0xFFFFFFFF
	}
	r, _ := h9Call(p, uintptr(h))
	return uint32(r)
}

func h9Read(h syscall.Handle, buf []byte) (uint32, syscall.Errno) {
	p, _ := h9Lookup("kernel32.dll", "ReadFile")
	if p == nil {
		return 0, h9EInvalid
	}
	var n uint32
	_, e := h9Call(p, uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)),
		uintptr(unsafe.Pointer(&n)), 0)
	return n, e
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func h9State(rd syscall.Handle) string {
	a, e, ok := h9Peek(rd)
	if !ok {
		return fmt.Sprintf("peek=fail#%d", e)
	}
	return fmt.Sprintf("peek=ok avail=%d", a)
}

func handlePath() {
	// 9a. Presence, before anything depends on it. Absent (#127) and stubbed
	// (#120) are reported apart.
	core := ""
	for _, n := range []string{"DuplicateHandle", "CreatePipe", "PeekNamedPipe", "ReadFile", "GetFileType"} {
		_, e := h9Lookup("kernel32.dll", n)
		if e != 0 {
			core += fmt.Sprintf("%s=#%d ", n, e)
		} else {
			core += n + "=ok "
		}
	}
	check("9a pipe/dup exports present", core == "DuplicateHandle=ok CreatePipe=ok PeekNamedPipe=ok ReadFile=ok GetFileType=ok ", core)

	inheritInfo := ""
	for _, n := range []string{"SetHandleInformation", "GetHandleInformation"} {
		_, e := h9Lookup("kernel32.dll", n)
		if e != 0 {
			inheritInfo += fmt.Sprintf("%s=#%d ", n, e)
		} else {
			inheritInfo += n + "=ok "
		}
	}
	check("9b inherit-flag APIs exist on 98", inheritInfo == "SetHandleInformation=ok GetHandleInformation=ok ", inheritInfo)

	// 9c. Baseline: the duplicate is a real pipe handle and inheritable.
	rd, wr, e := h9CreatePipe()
	if rd == 0 {
		check("9c dup is a live pipe handle", false, fmt.Sprintf("CreatePipe failed #%d", e))
		return
	}
	dup, r, e := h9Dup(wr, true, h9SameAccess)
	check("9c dup is a live pipe handle", r != 0 && h9FileType(dup) == h9TypePipe,
		fmt.Sprintf("dup=0x%x r=%d #%d filetype=%d", dup, r, e, h9FileType(dup)))

	// 9d. THE PREMISE: does the NT idiom close the duplicate on this platform?
	// It does not, so THIS check asserts the broken behaviour and PASSES on it --
	// the way group 8's ExpandEnvironmentStringsW line does. v7 wrote this as
	// "assert what we wish were true", which made a permanent FAIL that would have
	// masked any real regression here. The wish is now fork#39's own test (9g).
	ir, ie := h9CloseSourceIDiom(dup)
	alive, ae := h9Alive(dup)
	check("9d premise: CLOSE_SOURCE fails on 9x", ir == 0 && ie == h9EInvalid && alive,
		fmt.Sprintf("idiom r=%d #%d dup still alive=%v (redup #%d) -- expected r=0 #%d alive=true",
			ir, ie, alive, ae, h9EInvalid))

	// 9e. Same question from the pipe's side, three states, all non-blocking.
	rd2, wr2, _ := h9CreatePipe()
	dup2, _, _ := h9Dup(wr2, true, h9SameAccess)
	s1 := h9State(rd2)                   // original + dup both open
	syscall.CloseHandle(wr2)             // only the dup writes
	s2 := h9State(rd2)                   // must still look open
	ir2, ie2 := h9CloseSourceIDiom(dup2) // the idiom
	s3 := h9State(rd2)                   // EOF should show here
	// Premise check: the idiom never drops the writer, so all three states look
	// identical. Asserted as the truth, not wished away (see 9d).
	check("9e premise: pipe stays open", s1 == s2 && s2 == s3,
		fmt.Sprintf("both:%s | dupOnly:%s | afterIdiom:%s (idiom r=%d #%d) -- expected all three identical",
			s1, s2, s3, ir2, ie2))
	syscall.CloseHandle(rd2)

	// 9f. The money question, end to end and blocking: with ONLY an inheritable dup
	// holding the write end open, does a reader get EOF when the idiom closes it?
	// This is 6j's exact shape minus exec.
	// Premise check: the reader stays blocked, because the idiom did not close
	// anything. Expected outcome = the STILL BLOCKED sentence.
	blocked := h9EOFViaClose(false)
	check("9f premise: idiom never drops writer", strings.HasPrefix(blocked, "STILL BLOCKED"), blocked)

	// 9g. The candidate fix, measured the same way: plain CloseHandle on the dup.
	if eof := h9EOFViaClose(true); eof != "" {
		check("9g EOF via plain CloseHandle", false, eof)
	} else {
		check("9g EOF via plain CloseHandle", true, "reader returned after CloseHandle closed the dup")
	}

	// 9h. And through the REAL path: let exec make the duplicate, close our own
	// copy, wait for the child to exit, then ask the pipe whether a writer is left.
	// Non-blocking, so it cannot hang the run the way 6j does.
	self, err := os.Executable()
	if err != nil || self == "" {
		check("9h exec leaves no writer", false, fmt.Sprintf("os.Executable: %v", err))
		return
	}
	pr, pw, err := os.Pipe()
	if err != nil {
		check("9h exec leaves no writer", false, "os.Pipe: "+err.Error())
		return
	}
	c := exec.Command(self, "/say=T44H9")
	c.Stdout = pw
	if err := c.Start(); err != nil {
		check("9h exec leaves no writer", false, "Start: "+err.Error())
		pr.Close()
		pw.Close()
		return
	}
	pw.Close() // our copy gone; only the child's stdout and any leaked dup remain
	werr := c.Wait()

	// Drain first, THEN ask. v7 checked PeekNamedPipe straight after Wait and read
	// "succeeded, avail=6" as "a writer is still open" -- wrong instrument:
	// PeekNamedPipe succeeds while bytes are merely PENDING. ERROR_BROKEN_PIPE only
	// shows up once the buffer is empty and every writer is gone, so the unread
	// "T44H9\n" made a healthy pipe look leaked.
	h := syscall.Handle(pr.Fd())
	drained := 0
	for i := 0; i < 16; i++ {
		a, e, ok := h9Peek(h)
		if !ok || a == 0 {
			_ = e
			break
		}
		buf := make([]byte, 64)
		n, _ := h9Read(h, buf)
		if n == 0 {
			break
		}
		drained += int(n)
	}
	a2, pe, pok := h9Peek(h)

	// The criterion is a READ, not the peek's error code. v8 read "peek failed to
	// report #109" as "a writer is still open", and v9 kept that assumption -- but
	// #109 from PeekNamedPipe is NT's way of saying "no writers left", and 9x is
	// under no obligation to answer that way (9i below measures what it actually
	// does, on a pipe whose writers are known to be gone). A read cannot be
	// misread: it returns when there are no writers and blocks when there are.
	noWriter, readDetail := h9ReadReturns(h, 10*time.Second)
	check("9h exec leaves no writer", noWriter,
		fmt.Sprintf("wait=%v drained=%d peek_ok=%v #%d avail=%d | read: %s", werr, drained, pok, pe, a2, readDetail))

	// 9i. Calibrate the instrument: with EVERY writer closed by an explicit
	// CloseHandle in this process, what does PeekNamedPipe say? If it answers
	// something other than #109 here, then #109 was never available as a signal on
	// this platform and any check that demanded it was measuring the wrong thing.
	rd3, wr3, _ := h9CreatePipe()
	syscall.CloseHandle(wr3)
	ca, ce, cok := h9Peek(rd3)
	say("INFO  9i peek with no writers     ok=%v #%d avail=%d (NT would say #%d) -- calibrates 9h",
		cok, ce, ca, h9EBroken)
	syscall.CloseHandle(rd3)
	pr.Close()

	syscall.CloseHandle(rd)
}

// h9EOFViaClose answers "does the reader see EOF" for a pipe whose only remaining
// writer is an INHERITABLE DUPLICATE, closed either by the NT CLOSE_SOURCE idiom
// (plain=false) or by CloseHandle (plain=true). "" means EOF arrived; anything
// else is the sentence saying it did not.
func h9EOFViaClose(plain bool) string {
	rd, wr, e := h9CreatePipe()
	if rd == 0 {
		return "CreatePipe #" + fmt.Sprint(e)
	}
	dup, r, e := h9Dup(wr, true, h9SameAccess)
	if r == 0 {
		syscall.CloseHandle(rd)
		syscall.CloseHandle(wr)
		return "dup failed #" + fmt.Sprint(e)
	}
	syscall.CloseHandle(wr) // original gone: the dup is now the only writer

	got := make(chan string, 1)
	go func() {
		buf := make([]byte, 8)
		n, re := h9Read(rd, buf)
		got <- fmt.Sprintf("n=%d #%d", n, re)
	}()
	select {
	case s := <-got:
		syscall.CloseHandle(rd)
		return "reader returned BEFORE the close (" + s + ")"
	case <-time.After(3 * time.Second):
		// Expected: a live writer means the read blocks. Now close the dup and
		// the read must complete.
		if plain {
			syscall.CloseHandle(dup)
		} else {
			h9CloseSourceIDiom(dup)
		}
		select {
		case s := <-got:
			syscall.CloseHandle(rd)
			_ = s // n=0 #109 (or #109 alone) is EOF; the detail goes to the caller's line
			return ""
		case <-time.After(10 * time.Second):
			// The goroutine stays parked; os.Exit reaps it. Say so rather than
			// pretending the handle went away.
			return "STILL BLOCKED 10s after closing the dup -- the close did not drop the writer"
		}
	}
}

// h9ReadReturns reports whether a read on h completes within d. A pipe with no
// writers left returns immediately (n=0, or #109); a pipe with a live writer
// blocks, which is the whole signal -- so this answers "is a writer still open"
// without depending on which error code a given Windows family prefers.
func h9ReadReturns(h syscall.Handle, d time.Duration) (bool, string) {
	ch := make(chan string, 1)
	go func() {
		buf := make([]byte, 16)
		n, e := h9Read(h, buf)
		ch <- fmt.Sprintf("returned n=%d #%d", n, e)
	}()
	select {
	case s := <-ch:
		return true, s
	case <-time.After(d):
		return false, "still blocked after " + d.String() + " -- a writer is open"
	}
}
