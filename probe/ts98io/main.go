//go:build windows

// Command ts98io answers one question with a table instead of a theory: which
// file operations actually work on this Win98 guest, and which ones fail
// quietly.
//
// WHY THIS EXISTS
//
// Every Go tool we own silently fails to create its own output file on the
// guest (docs/20 §10.22): `ts98udp -out`, `ts98ip -out` and the node's `-log`
// all produced nothing, while every C probe's log in the same directory is
// present, `os.ReadFile` demonstrably works (the node reads ROOTS.PEM and TLS
// completes), and tsnet's `state\tailscaled.state` was written on the same
// boot. Two symptoms appeared in one boot: our files never created at all, and
// tsnet's `tailscaled.log[12].txt` created at **0 bytes**.
//
// The failure was invisible because our writers discard the error. So before
// guessing at a cause, measure the surface: every flag combination we or
// tsnet use, in each directory that matters, from a literal path and from a
// path that arrived in argv, and always reporting the size after close — "never
// created" and "created but empty" are different bugs and both have been seen.
//
// THE REPORTING CHANNEL MUST NOT SHARE THE DEFECT
//
// Results go to stdout AND to a file written with raw kernel32
// `CreateFileA`+`WriteFile` — deliberately not `os.*`, because if `os.Create`
// is the broken thing then a verdict written with `os.Create` is no verdict.
// The two channels disagreeing is itself the evidence. The transcript is
// re-flushed after every case, so a crash leaves everything that came before
// it (FAT records a size lazily; a crashed writer leaves 0 bytes).
//
// Reading the output: single column, one case per line, `size=-1` means
// `os.Stat` says the file does not exist.
package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// kernel32 file API. Resolved from kernel32 only — never ntdll (docs/04,
// rules.md: 98's ntdll is not the NT module).
const (
	genericWrite   = 0x40000000
	genericRead    = 0x80000000
	fileAppendData = 0x0004
	fileWriteEa    = 0x00000010 // _FILE_WRITE_EA in Go's syscall package
	fileWriteAttr  = 0x00000100 // FILE_WRITE_ATTRIBUTES
	stdRightsWrite = 0x20000000 // STANDARD_RIGHTS_WRITE
	synchronize    = 0x00100000 // SYNCHRONIZE
	fileShareRW    = 0x00000003
	createNew      = 1
	createAlways   = 2
	openExisting   = 3
	openAlways     = 4
	fileBegin      = 0
	fileEnd        = 2
	fileAttrNormal = 0x80
	invalidHandle  = ^uintptr(0)

	// goAppendMask is the EXACT access mask Go's syscall.Open builds for
	// O_CREATE|O_WRONLY|O_APPEND. Read off go-fork/src/syscall/
	// syscall_windows.go:380-393 on 2026-12-10:
	//
	//	access = GENERIC_WRITE            (O_WRONLY)
	//	access |= GENERIC_WRITE           (O_CREAT — no change)
	//	access &^= GENERIC_WRITE          (O_APPEND and no O_TRUNC -> 0)
	//	access |= FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES |
	//	          _FILE_WRITE_EA | STANDARD_RIGHTS_WRITE | SYNCHRONIZE
	//
	// so 0x0004|0x0010|0x0100|0x20000000|0x00100000 = 0x20100114, and
	// GENERIC_WRITE is deliberately REMOVED. Two more facts from that source
	// that change what this probe has to control for:
	//   - Go never passes CREATE_ALWAYS (line 429: it uses OPEN_ALWAYS and
	//     ftruncate for O_TRUNC), so cases 02/05 already prove OPEN_ALWAYS is
	//     fine with GENERIC_WRITE. The disposition is NOT the variable.
	//   - Go always adds O_CLOEXEC (os/file_windows.go:162), so syscall.Open
	//     passes lpSecurityAttributes = NULL, exactly like rawWrite here.
	// Case 02 (ok) and case 03 (#87) therefore differ in ONE field: the mask.
	goAppendMask = fileAppendData | fileWriteEa | fileWriteAttr | stdRightsWrite | synchronize
)

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	procCreateFile     = kernel32.NewProc("CreateFileA")
	procWriteFile      = kernel32.NewProc("WriteFile")
	procClose          = kernel32.NewProc("CloseHandle")
	procLastErr        = kernel32.NewProc("GetLastError")
	procSetFilePointer = kernel32.NewProc("SetFilePointer")
)

// errnoErr converts a syscall.Errno into an error WITHOUT the classic trap:
// Errno(0) stored in an error interface is a NON-NIL interface, so returning
// it directly makes every successful call look like a failure. (Same class of
// bug as LazyProc.Call always returning a non-nil error — rules.md.)
func errnoErr(e syscall.Errno) error {
	if e == 0 {
		return nil
	}
	return e
}

func lastErr() error {
	r, _, _ := syscall.SyscallN(procLastErr.Addr())
	return errnoErr(syscall.Errno(r))
}

// rawWrite writes data to path through kernel32 directly. This is the control
// channel: it is the shape the C probes use, and it is what the transcript is
// written with, so it must not depend on os.*.
func rawWrite(path string, data []byte, access, create uint32) (int64, error) {
	if len(data) == 0 {
		data = []byte{}
	}
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return 0, err
	}
	var bufPtr uintptr
	if len(data) > 0 {
		bufPtr = uintptr(unsafe.Pointer(&data[0]))
	}
	h, _, ce := syscall.SyscallN(procCreateFile.Addr(),
		uintptr(unsafe.Pointer(p)),
		uintptr(access),
		uintptr(fileShareRW),
		0,
		uintptr(create),
		uintptr(fileAttrNormal),
		0)
	if h == invalidHandle {
		// The errno SyscallN returns was captured INSIDE the syscall wrapper.
		// A separate GetLastError call reads 0 by then — that is why case 08
		// reported "ERR (lastErr 0)" and threw away the one number that mattered.
		return 0, errnoErr(ce)
	}
	defer syscall.SyscallN(procClose.Addr(), h)
	var written uint32
	r, _, we := syscall.SyscallN(procWriteFile.Addr(),
		h,
		bufPtr,
		uintptr(len(data)),
		uintptr(unsafe.Pointer(&written)),
		0)
	if r == 0 {
		return int64(written), errnoErr(we)
	}
	return int64(written), nil
}

// openTry is the sweep primitive: open `path` with one exact access mask and
// one exact disposition, then try a 4-byte write, and report the two Win32
// errors separately. It never uses os.* — the thing under test must not be
// part of the instrument.
//
// The file is always pre-seeded to 4 bytes by the caller, so the size after
// the write is itself a readout:
//
//	size 4  -> the write landed at offset 0 (it OVERWROTE the seed)
//	size 8  -> the write landed at the end (it really appended)
func openTry(path string, access, disp uint32) (opened bool, wrote bool, sz int64, cerr, werr error) {
	sz = sizeOf(path)
	p, e := syscall.BytePtrFromString(path)
	if e != nil {
		return false, false, sz, e, nil
	}
	h, _, ce := syscall.SyscallN(procCreateFile.Addr(),
		uintptr(unsafe.Pointer(p)),
		uintptr(access),
		uintptr(fileShareRW),
		0,
		uintptr(disp),
		uintptr(fileAttrNormal),
		0)
	if h == invalidHandle {
		return false, false, sizeOf(path), errnoErr(ce), nil
	}
	data := []byte("XXXX")
	var written uint32
	r, _, we := syscall.SyscallN(procWriteFile.Addr(), h,
		uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)),
		uintptr(unsafe.Pointer(&written)), 0)
	// CLOSE BEFORE THE STAT, NOT AFTER IT. FAT records a file's size when the
	// handle closes, so stat-ing with the handle still open reports the size
	// from BEFORE this write. The first run of this sweep did exactly that
	// (md5 e963cdfa): every CREATE_ALWAYS row read back size=0 after a
	// successful 4-byte write, and every OPEN_ALWAYS row read back the seed's 4
	// even where the write had appended. The open/write verdicts in that run are
	// unaffected — they come from the API return values — but its size column
	// meant nothing. Do not read append behaviour out of a pre-close stat.
	syscall.SyscallN(procClose.Addr(), h)
	sz = sizeOf(path)
	if r == 0 {
		return true, false, sz, nil, errnoErr(we)
	}
	return true, true, sz, nil, nil
}

// seekEnd moves the file pointer of an open handle to end-of-file. This is the
// workaround under test: GENERIC_WRITE + SetFilePointer(FILE_END) instead of
// the FILE_APPEND_DATA access right.
func seekEnd(h uintptr) error {
	r, _, e := syscall.SyscallN(procSetFilePointer.Addr(), h, 0, 0, uintptr(fileEnd))
	if uint32(r) == 0xFFFFFFFF {
		return errnoErr(e)
	}
	return nil
}

// openAppendRaw opens with access, seeks to end, writes data, closes.
func openAppendRaw(path string, access uint32, data string) error {
	p, err := syscall.BytePtrFromString(path)
	if err != nil {
		return err
	}
	h, _, ce := syscall.SyscallN(procCreateFile.Addr(),
		uintptr(unsafe.Pointer(p)), uintptr(access), uintptr(fileShareRW),
		0, uintptr(openAlways), uintptr(fileAttrNormal), 0)
	if h == invalidHandle {
		return errnoErr(ce)
	}
	if err := seekEnd(h); err != nil {
		syscall.SyscallN(procClose.Addr(), h)
		return fmt.Errorf("seekend: %w", err)
	}
	b := []byte(data)
	var written uint32
	r, _, we := syscall.SyscallN(procWriteFile.Addr(), h,
		uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)),
		uintptr(unsafe.Pointer(&written)), 0)
	syscall.SyscallN(procClose.Addr(), h)
	if r == 0 {
		return errnoErr(we)
	}
	return nil
}

// appendSeekGo is the Go-level workaround, and the exact shape internal/report
// now uses: open read/write (no O_APPEND anywhere), seek to end, write, close.
// O_RDWR rather than O_WRONLY because that mask (GENERIC_READ|GENERIC_WRITE)
// is already proven good by case 05.
func appendSeekGo(path, data string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		f.Close()
		return fmt.Errorf("seek: %w", err)
	}
	if _, err := f.WriteString(data); err != nil {
		f.Close()
		return fmt.Errorf("write: %w", err)
	}
	return f.Close()
}

// readBack returns the file's contents, or an error.
func readBack(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ---------------------------------------------------------------- transcript

type transcript struct {
	path  string
	lines []string
	ok    bool
	err   string
}

// f prints to stdout and remembers the line. stdout is readable on the guest
// console even if every file channel is dead, so it is never the only copy.
func (t *transcript) f(format string, a ...interface{}) {
	line := fmt.Sprintf(format, a...)
	fmt.Println(line)
	t.lines = append(t.lines, line+"\r\n")
}

// flush rewrites the whole transcript with raw kernel32. Called after every
// case so the file is always a complete prefix of the run.
func (t *transcript) flush() {
	var b strings.Builder
	for _, l := range t.lines {
		b.WriteString(l)
	}
	n, err := rawWrite(t.path, []byte(b.String()), genericWrite, createAlways)
	if err != nil {
		t.err = err.Error()
		t.ok = false
	} else {
		t.ok = true
		t.err = ""
		_ = n
	}
}

// ------------------------------------------------------------------- probes

type runner struct {
	dir  string
	n    int
	ok   int
	errs int
	t    *transcript
}

// sizeOf reports the file's size, or -1 when os.Stat says it is not there.
// The stat is reported even when the operation "succeeded": a 0-byte file after
// a successful Write is the exact symptom tsnet showed.
func sizeOf(path string) int64 {
	st, err := os.Stat(path)
	if err != nil {
		return -1
	}
	return st.Size()
}

func (r *runner) run(name, path string, fn func() error) {
	r.n++
	err := fn()
	sz := sizeOf(path)
	verdict := "ok"
	detail := ""
	if err != nil {
		verdict = "ERR"
		detail = err.Error()
		r.errs++
	} else {
		r.ok++
	}
	if detail == "" {
		detail = "-"
	}
	// One line per case. name padded, size always present, then the error text
	// (which is where the Win32 error code lives — do not truncate it).
	r.t.f("%02d %-20s size=%-7d %-4s %s", r.n, name, sz, verdict, detail)
	r.t.flush()
}

// line writes a raw line into the transcript without consuming a case number,
// for the mask sweep, which is labelled by mask and disposition rather than by
// an index. It still flushes, so a crash mid-sweep leaves the rows completed.
func (r *runner) line(s string) {
	r.t.f("    %s", s)
	r.t.flush()
}

// writeThenClose is the shape our tools actually use.
func writeThenClose(path string, flags int, mode os.FileMode, data string) error {
	f, err := os.OpenFile(path, flags, mode)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(data); err != nil {
		f.Close()
		return fmt.Errorf("write: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	return nil
}

func main() {
	dir := `C:\TS98`
	out := `C:\TS98\IO1.TXT`
	// A big file guaranteed to exist on an installed machine. (This used to be
	// ROOTS.PEM; that tsnet-era artefact no longer ships.)
	big := `C:\TS98\T98CLI.EXE`
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		if !strings.HasPrefix(args[i], "-") {
			continue
		}
		val := ""
		if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
			val = args[i+1]
			i++
		}
		switch strings.TrimLeft(args[i], "-") {
		case "dir":
			if val != "" {
				dir = val
			}
		case "out":
			if val != "" {
				out = val
			}
		case "file":
			if val != "" {
				big = val
			}
		}
	}

	t := &transcript{path: out}
	start := time.Now()

	t.f("ts98io start %s", time.Now().Format("15:04:05"))
	t.f("dir=%s", dir)
	t.f("out=%s", out)
	// Echo argv exactly as the process received it. If the guest hands us a
	// mangled path, this is where it shows up — and every -out failure tonight
	// came from a path that arrived through argv.
	t.f("argc=%d", len(os.Args))
	for i, a := range os.Args {
		t.f("argv[%d] len=%d [%s]", i, len(a), a)
	}
	t.flush()

	r := &runner{dir: dir, t: t}
	j := func(n string) string { return filepath.Join(dir, n) }

	// 01–06: the os.* shapes.
	r.run("osCreate", j("IO01.TXT"), func() error {
		return writeThenClose(j("IO01.TXT"), os.O_CREATE|os.O_WRONLY, 0o644, "ts98io 01\r\n")
	})
	r.run("openfile-trunc", j("IO02.TXT"), func() error {
		return writeThenClose(j("IO02.TXT"), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644, "ts98io 02\r\n")
	})
	// 03 is the exact shape that failed in ts98udp and ts98ip.
	r.run("openfile-APPEND", j("IO03.TXT"), func() error {
		return writeThenClose(j("IO03.TXT"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644, "ts98io 03\r\n")
	})
	r.run("openfile-apdx", j("IO04.TXT"), func() error {
		if _, err := rawWrite(j("IO04.TXT"), []byte("seed\r\n"), genericWrite, createAlways); err != nil {
			return fmt.Errorf("seed: %w", err)
		}
		return writeThenClose(j("IO04.TXT"), os.O_WRONLY|os.O_APPEND, 0o644, "ts98io 04\r\n")
	})
	// 05 is tsnet's shape, which demonstrably works (tailscaled.state).
	r.run("openfile-RDWR", j("IO05.TXT"), func() error {
		return writeThenClose(j("IO05.TXT"), os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o600, "ts98io 05\r\n")
	})
	r.run("osWriteFile", j("IO06.TXT"), func() error {
		return os.WriteFile(j("IO06.TXT"), []byte("ts98io 06\r\n"), 0o644)
	})

	// 07–08: the same two access modes through kernel32 — the control pair. If
	// these pass while 01–06 fail, the defect is in Go's path, not the OS.
	r.run("raw-create", j("IO07.TXT"), func() error {
		_, err := rawWrite(j("IO07.TXT"), []byte("ts98io 07\r\n"), genericWrite, createAlways)
		return err
	})
	r.run("raw-append", j("IO08.TXT"), func() error {
		if _, err := rawWrite(j("IO08.TXT"), []byte("seed\r\n"), genericWrite, createAlways); err != nil {
			return fmt.Errorf("seed: %w", err)
		}
		_, err := rawWrite(j("IO08.TXT"), []byte("ts98io 08\r\n"), fileAppendData, openAlways)
		return err
	})

	// 09–10: the read path, which is believed good. Prove it in the same run.
	r.run("osReadFile", j("IO09.TXT"), func() error {
		if _, err := rawWrite(j("IO09.TXT"), []byte("0123456789"), genericWrite, createAlways); err != nil {
			return fmt.Errorf("seed: %w", err)
		}
		b, err := os.ReadFile(j("IO09.TXT"))
		if err != nil {
			return err
		}
		if string(b) != "0123456789" {
			return fmt.Errorf("read back %q, want %q", string(b), "0123456789")
		}
		return nil
	})
	r.run("readBigFile", big, func() error {
		b, err := os.ReadFile(big)
		if err != nil {
			return err
		}
		if len(b) < 1000 {
			return fmt.Errorf("only %d bytes read from %s", len(b), big)
		}
		return nil
	})

	// 11–12: literal path vs a path that came from argv. Every failure tonight
	// had an argv-derived path; the one success (tailscaled.state) had one too,
	// so this may be a dead end — measure it rather than assume either way.
	r.run("literalPath", `C:\TS98\IOLIT.TXT`, func() error {
		return writeThenClose(`C:\TS98\IOLIT.TXT`, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644, "ts98io 11\r\n")
	})
	r.run("argvPath", j("IOARGV.TXT"), func() error {
		return writeThenClose(j("IOARGV.TXT"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644, "ts98io 12\r\n")
	})

	// 13: relative name with the cwd inside dir.
	r.run("relativeName", j("IOREL.TXT"), func() error {
		if err := os.Chdir(dir); err != nil {
			return fmt.Errorf("chdir: %w", err)
		}
		return writeThenClose("IOREL.TXT", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644, "ts98io 13\r\n")
	})

	// 14: a name longer than 8.3 — is VFAT the variable?
	r.run("longName", j("IOPROBE-LONGER-THAN-83.TXT"), func() error {
		return writeThenClose(j("IOPROBE-LONGER-THAN-83.TXT"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644, "ts98io 14\r\n")
	})

	// 15: create a directory, then a file inside it.
	r.run("mkdirAll+file", filepath.Join(dir, "IOSUB", "IOSUB.TXT"), func() error {
		if err := os.MkdirAll(filepath.Join(dir, "IOSUB"), 0o777); err != nil {
			return fmt.Errorf("mkdir: %w", err)
		}
		return writeThenClose(filepath.Join(dir, "IOSUB", "IOSUB.TXT"), os.O_CREATE|os.O_WRONLY, 0o644, "ts98io 15\r\n")
	})

	// 16: the drive root, in case the directory is the variable.
	r.run("rootDir", `C:\IOROOT.TXT`, func() error {
		return writeThenClose(`C:\IOROOT.TXT`, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644, "ts98io 16\r\n")
	})

	// 17: append semantics, verified by content length rather than by trusting
	// the call that returned no error.
	r.run("appendSemantics", j("IO17.TXT"), func() error {
		if err := writeThenClose(j("IO17.TXT"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644, "AAAA"); err != nil {
			return err
		}
		if err := writeThenClose(j("IO17.TXT"), os.O_WRONLY|os.O_APPEND, 0o644, "BB"); err != nil {
			return err
		}
		b, err := os.ReadFile(j("IO17.TXT"))
		if err != nil {
			return err
		}
		// Expected is "AAAABB", NOT "AAAABBBB". This expectation was wrong from
		// the day it was written - the seed is 4 bytes and the append is 2 - and
		// it stayed invisible because case 17 always died at the O_APPEND open
		// before reaching the comparison. fork#28 made the open succeed, which is
		// what finally exposed it. A case that has never run far enough to be
		// wrong is an untested assertion, not a passing one.
		if string(b) != "AAAABB" {
			return fmt.Errorf("append gave %q (%d bytes), want AAAABB", string(b), len(b))
		}
		return nil
	})

	// 18: a multi-page write, in case a size is the variable.
	r.run("write8k", j("IO18.TXT"), func() error {
		data := bytes.Repeat([]byte("x"), 8192)
		if err := os.WriteFile(j("IO18.TXT"), data, 0o644); err != nil {
			return err
		}
		b, err := os.ReadFile(j("IO18.TXT"))
		if err != nil {
			return err
		}
		if len(b) != 8192 {
			return fmt.Errorf("wrote 8192, read back %d", len(b))
		}
		return nil
	})

	// 19: delete. The client will need this for any atomic replace.
	r.run("osRemove", j("IO01.TXT"), func() error {
		return os.Remove(j("IO01.TXT"))
	})

	// 20: CONTROL. A call that MUST fail. An over-permissive file API that
	// reports success on nonsense would make every "ok" above a lie, so prove
	// it can say no. (Same trick as ts98ip's CONTROL registry line.)
	r.run("controlMustFail", j("IO-NO-SUCH-DIR-ZZZ\\X.TXT"), func() error {
		f, err := os.OpenFile(j("IO-NO-SUCH-DIR-ZZZ\\X.TXT"), os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		f.Close()
		return fmt.Errorf("CONTROL: OpenFile in a nonexistent directory SUCCEEDED")
	})

	// ---------------------------------------------------------------- 21 onward
	//
	// 20 cases in, the failure is isolated to ONE field of CreateFileA:
	// dwDesiredAccess. Case 02 (os.OpenFile O_CREATE|O_WRONLY|O_TRUNC, ok) and
	// case 03 (same call + O_APPEND, #87) go through the same Go code path with
	// the same disposition (Go never uses CREATE_ALWAYS — syscall_windows.go:429)
	// the same NULL security attributes (os always sets O_CLOEXEC) and the same
	// attributes word. The only thing that changes is the access mask.
	//
	// So sweep the mask bit by bit and find the exact bit 98 rejects. Each row
	// pre-seeds its own file to 4 bytes, opens once with one mask and one
	// disposition, writes 4 more bytes, and reports the size afterwards:
	//   size 4 = the write landed at offset 0 (overwrote the seed)
	//   size 8 = the write landed at the end (appended)
	// GENERIC_WRITE is in the sweep as the positive control; access 0 as a
	// second control (an open that grants nothing must still succeed).
	// The legend is deliberately explicit because the size column is the only
	// ambiguous thing here: 8 means the write landed at the end, 4 means it went
	// in at offset 0 and rewrote the seed.
	t.f("MASKSWEEP seed=4B write=4B size=8meansAPPENDED 4meansOVERWROTEAT0")
	type maskRow struct {
		name   string
		access uint32
	}
	rows := []maskRow{
		{"GENERIC_WRITE", genericWrite},
		{"GENERIC_READ", genericRead},
		{"ACCESS_0", 0},
		{"FILE_APPEND_DATA", fileAppendData},
		{"APPEND|SYNC", fileAppendData | synchronize},
		{"APPEND|EA|SYNC", fileAppendData | fileWriteEa | synchronize},
		{"APPEND|ATTR|SYNC", fileAppendData | fileWriteAttr | synchronize},
		{"GO_APPEND_0x20100114", goAppendMask},
		{"GW|APPEND", genericWrite | fileAppendData},
		{"GW|GO_APPEND", genericWrite | goAppendMask},
		{"SYNCHRONIZE", synchronize},
		{"FILE_WRITE_EA", fileWriteEa},
		{"FILE_WRITE_ATTR", fileWriteAttr},
		{"STANDARD_RIGHTS_W", stdRightsWrite},
		{"GR|GO_APPEND", genericRead | goAppendMask},
	}
	disps := []struct {
		name string
		disp uint32
	}{{"CREATE_ALWAYS", createAlways}, {"OPEN_ALWAYS", openAlways}, {"OPEN_EXISTING", openExisting}}
	// Names come from the loop indices, never from the mask: several of these
	// masks share a low byte (GENERIC_WRITE, GENERIC_READ and access 0 are all
	// 0x00 in the low 8 bits), so a mask-derived name collides and one row
	// silently overwrites another's file.
	for mi, m := range rows {
		for di, d := range disps {
			// OPEN_EXISTING on a name that does not exist yet would fail for the
			// wrong reason, so seed every path first with the proven-good mask.
			p := j(fmt.Sprintf("IOSW%02d%02d.TXT", mi, di))
			if _, err := rawWrite(p, []byte("SEED"), genericWrite, createAlways); err != nil {
				r.line(fmt.Sprintf("SEEDFAIL %-20s %-14s %v", m.name, d.name, err))
				continue
			}
			opened, _, sz, cerr, werr := openTry(p, m.access, d.disp)
			switch {
			case !opened:
				r.line(fmt.Sprintf("open=FAIL %-20s %-14s err=#%v", m.name, d.name, cerr))
			case werr != nil:
				r.line(fmt.Sprintf("open=OK write=FAIL %-20s %-14s err=#%v size=%d", m.name, d.name, werr, sz))
			default:
				r.line(fmt.Sprintf("open=OK write=OK   %-20s %-14s size=%d", m.name, d.name, sz))
			}
		}
	}

	// 21: the kernel32 workaround, end to end. GENERIC_WRITE + OPEN_ALWAYS +
	// SetFilePointer(FILE_END) + WriteFile. Must give size 8 and "SEEDXXXX".
	r.run("raw-seekend-append", j("IO21.TXT"), func() error {
		if _, err := rawWrite(j("IO21.TXT"), []byte("AAAA"), genericWrite, createAlways); err != nil {
			return fmt.Errorf("seed: %w", err)
		}
		if err := openAppendRaw(j("IO21.TXT"), genericWrite, "BBBB"); err != nil {
			return err
		}
		s, err := readBack(j("IO21.TXT"))
		if err != nil {
			return err
		}
		if s != "AAAABBBB" {
			return fmt.Errorf("got %q (%d B), want AAAABBBB", s, len(s))
		}
		return nil
	})

	// 22: the same trick twice in a row, which is what a log does.
	r.run("raw-seekend-twice", j("IO22.TXT"), func() error {
		if _, err := rawWrite(j("IO22.TXT"), []byte("AAAA"), genericWrite, createAlways); err != nil {
			return fmt.Errorf("seed: %w", err)
		}
		if err := openAppendRaw(j("IO22.TXT"), genericWrite, "BBBB"); err != nil {
			return err
		}
		if err := openAppendRaw(j("IO22.TXT"), genericWrite, "CCCC"); err != nil {
			return err
		}
		s, err := readBack(j("IO22.TXT"))
		if err != nil {
			return err
		}
		if s != "AAAABBBBCCCC" {
			return fmt.Errorf("got %q (%d B), want AAAABBBBCCCC", s, len(s))
		}
		return nil
	})

	// 23: the GO-level workaround — os.OpenFile(O_CREATE|O_RDWR) + Seek(end) +
	// WriteString. This is the shape internal/report now uses.
	r.run("go-rdwr-seek-append", j("IO23.TXT"), func() error {
		if err := os.WriteFile(j("IO23.TXT"), []byte("AAAA"), 0o644); err != nil {
			return fmt.Errorf("seed: %w", err)
		}
		if err := appendSeekGo(j("IO23.TXT"), "BBBB"); err != nil {
			return err
		}
		s, err := readBack(j("IO23.TXT"))
		if err != nil {
			return err
		}
		if s != "AAAABBBB" {
			return fmt.Errorf("got %q (%d B), want AAAABBBB", s, len(s))
		}
		return nil
	})

	// 24: the full report.Log pattern — open/seek/one-line/close, repeated.
	// If this passes, the fix to internal/report is proven on the guest before
	// any tool is rebuilt against it.
	r.run("go-report-shape-4line", j("IO24.TXT"), func() error {
		if err := os.Remove(j("IO24.TXT")); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("pre-clean: %w", err)
		}
		for i := 1; i <= 4; i++ {
			if err := appendSeekGo(j("IO24.TXT"), fmt.Sprintf("line%d\r\n", i)); err != nil {
				return fmt.Errorf("line %d: %w", i, err)
			}
		}
		s, err := readBack(j("IO24.TXT"))
		if err != nil {
			return err
		}
		want := "line1\r\nline2\r\nline3\r\nline4\r\n"
		if s != want {
			return fmt.Errorf("got %d B %q, want %d B", len(s), s, len(want))
		}
		return nil
	})

	// 25: CONTROL for the workaround. A file created fresh by the seek-append
	// path (no prior seed, no O_TRUNC) must exist with exactly the one line.
	// Catches "the open silently created nothing" being hidden by 23/24.
	r.run("go-seek-freshcreate", j("IO25.TXT"), func() error {
		if err := os.Remove(j("IO25.TXT")); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("pre-clean: %w", err)
		}
		if err := appendSeekGo(j("IO25.TXT"), "fresh\r\n"); err != nil {
			return err
		}
		s, err := readBack(j("IO25.TXT"))
		if err != nil {
			return err
		}
		if s != "fresh\r\n" {
			return fmt.Errorf("got %q, want fresh", s)
		}
		return nil
	})

	// 26–27 exist to test go-fork#28, which makes O_APPEND work by seeking
	// instead of asking for FILE_APPEND_DATA. Cases 03/04/11–17 already cover
	// the open-once-write-once shape; these two cover what that patch does NOT
	// get for free, so a future "it works now" claim has something to lean on:
	//   26 many writes down ONE long-lived O_APPEND handle. Seek-at-open only
	//      puts the FIRST write at the end; everything after it lands there
	//      because the position advances. If this fails, the patch is wrong and
	//      every appending log writer is broken, not just the reopening ones.
	//   27 O_APPEND together with O_TRUNC. The patch deliberately skips the seek
	//      on this branch (truncation leaves the end at zero), so a regression
	//      here means the two flags were tangled.
	r.run("go-append-longhandle", j("IO26.TXT"), func() error {
		if err := os.Remove(j("IO26.TXT")); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("pre-clean: %w", err)
		}
		f, err := os.OpenFile(j("IO26.TXT"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			return err
		}
		for _, s := range []string{"AAAA", "BBBB", "CCCC"} {
			if _, err := f.WriteString(s); err != nil {
				f.Close()
				return fmt.Errorf("write %q: %w", s, err)
			}
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("close: %w", err)
		}
		s, err := readBack(j("IO26.TXT"))
		if err != nil {
			return err
		}
		if s != "AAAABBBBCCCC" {
			return fmt.Errorf("got %q (%d B), want AAAABBBBCCCC", s, len(s))
		}
		return nil
	})
	r.run("go-append-plus-trunc", j("IO27.TXT"), func() error {
		if err := os.WriteFile(j("IO27.TXT"), []byte("SEEDSEED"), 0o644); err != nil {
			return fmt.Errorf("seed: %w", err)
		}
		if err := writeThenClose(j("IO27.TXT"),
			os.O_CREATE|os.O_WRONLY|os.O_APPEND|os.O_TRUNC, 0o644, "X"); err != nil {
			return err
		}
		s, err := readBack(j("IO27.TXT"))
		if err != nil {
			return err
		}
		if s != "X" {
			return fmt.Errorf("got %q (%d B), want exactly X", s, len(s))
		}
		return nil
	})

	// 28–29 exist because fork#28 made case 27 (O_APPEND|O_TRUNC) return
	// "XEEDSEED" instead of "X": the file was NOT truncated. That is either a
	// regression from the patch or a pre-existing defect, and the two are told
	// apart by dropping O_APPEND from the same call. Go does not use
	// CREATE_ALWAYS; it opens OPEN_ALWAYS and then ftruncates ONLY if CreateFile
	// reported ERROR_ALREADY_EXISTS (syscall_windows.go:468). If that detection
	// never fires on 98, no O_TRUNC call truncates an existing file here - which
	// would matter well beyond this probe, because tsnet's state file is opened
	// O_RDWR|O_CREATE|O_TRUNC and would be merged over rather than replaced.
	//
	//   28 O_WRONLY|O_CREATE|O_TRUNC, no O_APPEND, existing file -> "X"?
	//   29 O_RDWR  |O_CREATE|O_TRUNC, no O_APPEND, existing file -> "Y"?
	//      (29 is tsnet's exact shape for tailscaled.state.)
	//
	// If 28 and 29 also fail, O_TRUNC-on-an-existing-file is broken here on its
	// own and fork#28 is exonerated for case 27.
	r.run("go-trunc-existing", j("IO28.TXT"), func() error {
		if err := os.WriteFile(j("IO28.TXT"), []byte("SEEDSEED"), 0o644); err != nil {
			return fmt.Errorf("seed: %w", err)
		}
		if err := writeThenClose(j("IO28.TXT"),
			os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644, "X"); err != nil {
			return err
		}
		s, err := readBack(j("IO28.TXT"))
		if err != nil {
			return err
		}
		if s != "X" {
			return fmt.Errorf("got %q (%d B), want exactly X", s, len(s))
		}
		return nil
	})
	r.run("go-trunc-rdwr-existing", j("IO29.TXT"), func() error {
		if err := os.WriteFile(j("IO29.TXT"), []byte("SEEDSEED"), 0o644); err != nil {
			return fmt.Errorf("seed: %w", err)
		}
		if err := writeThenClose(j("IO29.TXT"),
			os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o644, "Y"); err != nil {
			return err
		}
		s, err := readBack(j("IO29.TXT"))
		if err != nil {
			return err
		}
		if s != "Y" {
			return fmt.Errorf("got %q (%d B), want exactly Y", s, len(s))
		}
		return nil
	})

	t.f("SUMMARY cases=%d ok=%d err=%d elapsed=%ds", r.n, r.ok, r.errs, int(time.Since(start).Seconds()))
	t.flush()
	// The state of the transcript itself is reported at the very end, because
	// the file cannot report on its own writing.
	fmt.Printf("RAWLOG path=%s ok=%v err=%s\n", out, t.ok, t.err)
	t.f("RAWLOG path=%s ok=%v err=%s", out, t.ok, t.err)
	t.f("DONE t+%ds", int(time.Since(start).Seconds()))
	t.flush()
}
