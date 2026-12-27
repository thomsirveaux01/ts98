// probe/t44 — does go-fork #31 (the W->A shim) actually work on this guest?
//
// WHY A PROBE AND NOT A TEST: package syscall is windows-only, so none of the
// patched code runs on the build Mac, and a clean compile is not evidence that a
// shim works. Every failure found in this area so far -- a length in the wrong
// unit, a NUL in the wrong place, a flag left set, a nil buffer written through --
// compiles happily. This is the only channel that can see them.
//
// WHAT IT COVERS:
//
//	registry  RegOpenKeyEx / RegQueryValueEx / RegQueryInfoKey / RegEnumKeyEx
//	          through syscall (which exercises the DISPATCH), and
//	          RegCreateKeyEx / RegSetValueEx / RegEnumValue / RegDeleteKey /
//	          RegDeleteValue through the Win9xReg* seam (stdlib syscall does not
//	          export those five at all, so the seam is the only way to reach them).
//	mime      the real consumer of internal/syscall/windows/registry, which keeps
//	          its OWN advapi32 table and is dispatched separately: if both tables
//	          are right, mime.TypeByExtension(".html") stops returning "".
//	env       os.Getenv("PATH") is the regression test for the buffer bug -- any
//	          variable of 100+ characters used to read back empty.
//	exec      os/exec end to end: the attribute-list bypass, STARTUPINFOA, the
//	          ANSI environment block, redirected handles, and the exit status.
//	find      syscall.FindFirstFile / FindNextFile directly, because the stdlib
//	          only reaches them on one branch of os.Stat.
//	x-sys     golang.org/x/sys/windows/registry -- the THIRD advapi32 table, the
//	          one tailscale reads through (hostinfo, winutil, tshttpproxy,
//	          osdiag, syspolicy). It has its own bindings for create / delete /
//	          set / enum-value / MUI / connect-registry / expand-strings, so it
//	          needs its own group: see xsysTable.
//
// NEGATIVE CONTROLS ARE NOT OPTIONAL. Each "it worked" is paired with something
// that must NOT work: a value name that does not exist, a program that does not
// exist, a path that does not exist, an extension nothing knows. A shim that
// reported success for everything would pass a probe without them, and that is
// the exact failure mode this project keeps being bitten by.
//
// Output goes to stdout AND to C:\T44LOG.TXT through internal/uplog (open, write,
// CLOSE per line) so the host can read the log while this is still running and
// `find` works on it. Exit status 1 if any check failed, so a batch file can see
// the verdict without reading anything.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"ts98/internal/uplog"

	"mime"

	// go98-patch probe: the THIRD advapi32 table is only reachable
	// through this import -- nothing else in this probe touches x/sys.
	xregistry "golang.org/x/sys/windows/registry"
)

// mimeLookup is a thin wrapper so the timing line and the assertion can both use
// it, and so a panic inside initTypes (which enumerates all of HKCR) is reported
// as a result rather than as a vanished window.
func mimeLookup(ext string) (out string) {
	defer func() {
		if r := recover(); r != nil {
			out = fmt.Sprintf("PANIC: %v", r)
			say("      panic inside mime.TypeByExtension(%q): %v", ext, r)
		}
	}()
	return mime.TypeByExtension(ext)
}

const (
	logPath          = `C:\T44V11.TXT`
	testKey          = `Software\TS98P31`
	errorNoMoreItems = 259
)

var (
	fails int
	runs  int
)

func say(format string, a ...any) {
	line := fmt.Sprintf(format, a...)
	fmt.Println(line)
	if err := uplog.Append(line); err != nil {
		fmt.Println("log write failed:", err)
	}
}

// check records a verdict. want==false means this line is expected to FAIL, and
// failing is the pass.
func check(name string, ok bool, detail string) {
	runs++
	if ok {
		say("PASS  %-34s %s", name, detail)
		return
	}
	fails++
	say("FAIL  %-34s %s", name, detail)
}

func main() {
	// Child mode runs before anything else, including the log: this same binary is
	// the os/exec group's test child (childMode), and a child must leave no trace
	// in the parent's log.
	if run, code := childMode(os.Args[1:]); run {
		os.Exit(code)
	}
	fmt.Println("T44 fork#31 W->A probe") // before the log exists
	if err := uplog.SetDest(logPath); err != nil {
		fmt.Println("cannot write log:", err)
	}
	say("T44 fork#31 W->A shim probe v11 (env from our own child; 9h judged by read, peek calibrated) -- %s", time.Now().Format("2006-01-02 15:04:05"))
	say("IsWin9x=%v  exe=%q", syscall.IsWin9x(), os.Args[0])

	section("registry read", regRead)
	section("registry write", regWriteRoundTrip)
	section("mime", mimePath)
	section("environment", envVars)
	section("pipes / CancelIo", pipePath)
	section("os/exec", execPath)
	section("handle dup / EOF", handlePath)
	section("FindFirstFile", findPath)
	section("rename", renamePath)
	section("x/sys registry table", xsysTable)

	say("---- verdict: %d checks, %d failed ----", runs, fails)
	// Always exit 0, even on failures -- but NOT for the reason first written
	// here, which was wrong and is now corrected.
	//
	// THE WRONG VERSION: "9x decides whether to close the MS-DOS window by the
	// exit code, so a non-zero code is what left the box open". Measured on
	// the Win98 guest 2026-12-11, that is false in both halves:
	//
	//   - a batch ending with `exit`, launched from Run, still left its window
	//     sitting there at a prompt titled "Finished - kill"; and
	//   - `command.com /c d:\kill.bat` DID end the shell, and the window then
	//     printed "This MS-DOS program has terminated. Click the Close button in
	//     the corner of the window after you have viewed the output and any
	//     possible error messages." and waited for a human -- with exit code 0.
	//
	// So the exit code does not decide anything. KB Q145701 (verified at the
	// kbarchive mirror) only says the MS-DOS window "remains open by default" on
	// 95/98/Me and offers COMMAND.COM /C as the remedy; the PIF format's
	// close-on-exit field is a BOOLEAN flag (base section offset 0x63, bit 0x10),
	// not a condition on the exit code. The lever is the PIF "Close on exit"
	// setting, which is what the Windows 98 Resource Kit tells you to set on a
	// batch's PIF for exactly this reason.
	//
	// Exiting 0 anyway costs nothing, keeps a parent batch's IF ERRORLEVEL from
	// firing on a probe that merely reported failures, and loses no information:
	// Go stdout does not reach a command.com redirect, so the log written above
	// and read back with vhdread.py is the contract, not the exit code.
	os.Exit(0)
}

// section runs one group of checks with a net under it.
//
// This exists because of what the FIRST run of this probe did: the os/exec group
// panicked inside (*Cmd).Start's deferred cleanup, so the groups after it never
// ran, the verdict line was never printed, and the log simply stopped mid-file.
// A panic is a result, not a reason to stop reporting results -- and the text
// belongs in the log, where the host can read it with vhdread.py, rather than on
// a console window that scrolls the important line off the top.
func section(name string, fn func()) {
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		runs++
		fails++
		say("PANIC %-33s %v", name, r)
		buf := make([]byte, 8192)
		n := runtime.Stack(buf, false)
		shown := 0
		for _, line := range strings.Split(string(buf[:n]), "\n") {
			if line == "" {
				continue
			}
			if shown >= 12 {
				say("      ... stack truncated")
				break
			}
			say("      %s", line)
			shown++
		}
	}()
	fn()
}

// ---- registry, read side (through syscall's dispatch) ----------------------

func open(h syscall.Handle, sub string) (syscall.Handle, error) {
	p, err := syscall.UTF16PtrFromString(sub)
	if err != nil {
		return 0, err
	}
	var out syscall.Handle
	if e := syscall.RegOpenKeyEx(h, p, 0, syscall.KEY_READ, &out); e != nil {
		return 0, e
	}
	return out, nil
}

// regString reads one REG_SZ/REG_EXPAND_SZ value through the dispatched API.
func regString(k syscall.Handle, name string) (string, uint32, error) {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", 0, err
	}
	var vt uint32
	buf := make([]byte, 4096)
	n := uint32(len(buf))
	if e := syscall.RegQueryValueEx(k, p, nil, &vt, &buf[0], &n); e != nil {
		return "", vt, e
	}
	return syscall.UTF16ToString(bytesToWords(buf[:n])), vt, nil
}

func bytesToWords(b []byte) []uint16 {
	if len(b) < 2 {
		return nil
	}
	return unsafe.Slice((*uint16)(unsafe.Pointer(&b[0])), len(b)/2)
}

func regRead() {
	say("---- 1. registry read (syscall dispatch) ----")

	k, err := open(syscall.HKEY_LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion`)
	if err != nil {
		check("RegOpenKeyEx HKLM\\...\\CurrentVersion", false, err.Error())
		return
	}
	defer syscall.RegCloseKey(k)
	check("RegOpenKeyEx HKLM\\...\\CurrentVersion", true, "handle open")

	// A value every 98 SE has. If the data conversion is wrong this comes back
	// empty or as mojibake, not as an error -- which is why the content is the
	// assertion, not the error code.
	pfd, vt, err := regString(k, "ProgramFilesDir")
	// Every 98 SE has this value and it is always a C:\ path. Anything else -- an
	// empty string, or bytes that are not UTF-16 -- means the DATA conversion is
	// wrong, which is the failure a name-only shim produces.
	okPfd := err == nil && vt == syscall.REG_SZ &&
		strings.HasPrefix(strings.ToUpper(pfd), `C:\`) &&
		strings.IndexFunc(pfd, func(r rune) bool { return r < 0x20 || r == 0xFFFD }) < 0
	check("RegQueryValueEx REG_SZ content", okPfd,
		fmt.Sprintf("type=%d value=%q err=%v", vt, pfd, err))

	// Size probe: lpData NULL must report the size and still SUCCEED.
	p, _ := syscall.UTF16PtrFromString("ProgramFilesDir")
	var vt2, n2 uint32
	e := syscall.RegQueryValueEx(k, p, nil, &vt2, nil, &n2)
	check("RegQueryValueEx NULL-lpData size probe",
		e == nil && n2 > 0 && n2%2 == 0,
		fmt.Sprintf("err=%v bytes=%d (wide, NUL included)", e, n2))

	// Negative control: a value name that does not exist must NOT read.
	pbad, _ := syscall.UTF16PtrFromString("TS98NoSuchValue_xyz")
	var vtb uint32
	nb := uint32(8)
	bb := make([]byte, 8)
	e = syscall.RegQueryValueEx(k, pbad, nil, &vtb, &bb[0], &nb)
	check("negative: missing value must fail",
		e == syscall.ERROR_FILE_NOT_FOUND, fmt.Sprintf("err=%v", e))

	// RegQueryInfoKey: the counts are the point, not the class.
	var nSub, nVals, maxName, maxVal uint32
	var ft syscall.Filetime
	e = syscall.RegQueryInfoKey(k, nil, nil, nil, &nSub, &nVals, nil, &nVals, &maxName, &maxVal, nil, &ft)
	check("RegQueryInfoKey counts", e == nil && nSub > 0 && nVals > 0,
		fmt.Sprintf("err=%v subkeys=%d values=%d maxName=%d maxVal=%d", e, nSub, nVals, maxName, maxVal))

	// RegEnumKeyEx: enumeration is what the retracted RegEnumKeyA note got wrong,
	// and it is the path registry.ReadSubKeyNames (and so mime) uses.
	names, err := enumKeys(k)
	check("RegEnumKeyEx enumerates",
		err == nil && len(names) > 0 && allPrintable(names),
		fmt.Sprintf("n=%d err=%v first=%q", len(names), err, firstOf(names)))

	// Negative control: one past the end must be NO_MORE_ITEMS, not a zero-length
	// name that reads as a real empty entry.
	_, e = enumKeyAt(k, uint32(len(names)+50))
	check("negative: index past the end", e == syscall.Errno(errorNoMoreItems), fmt.Sprintf("err=%v", e))

	// RegEnumValue through the seam: name AND data need converting, and the
	// unnamed default value exercises the empty-name path.
	vals, err := enumValues(k)
	check("RegEnumValue names+types",
		err == nil && len(vals) > 0 && allPrintable(namesOf(vals)),
		fmt.Sprintf("n=%d err=%v first=%q", len(vals), err, firstOf(namesOf(vals))))
}

func allPrintable(ss []string) bool {
	for _, s := range ss {
		for _, r := range s {
			if r < 0x20 || r == 0x7f {
				return false
			}
		}
	}
	return true
}

func firstOf(ss []string) string {
	if len(ss) == 0 {
		return ""
	}
	return ss[0]
}

type nameType struct {
	name string
	vt   uint32
}

func namesOf(v []nameType) []string {
	out := make([]string, len(v))
	for i, x := range v {
		out[i] = x.name
	}
	return out
}

func enumKeyAt(k syscall.Handle, i uint32) (string, syscall.Errno) {
	buf := make([]uint16, 512)
	n := uint32(len(buf))
	e := syscall.RegEnumKeyEx(k, i, &buf[0], &n, nil, nil, nil, nil)
	if e != nil {
		return "", asErrno(e)
	}
	return syscall.UTF16ToString(buf[:n]), 0
}

func enumKeys(k syscall.Handle) ([]string, error) {
	var out []string
	for i := uint32(0); ; i++ {
		name, e := enumKeyAt(k, i)
		if e == syscall.Errno(errorNoMoreItems) {
			return out, nil
		}
		if e != 0 {
			return out, e
		}
		out = append(out, name)
		if len(out) > 4096 {
			return out, fmt.Errorf("too many subkeys")
		}
	}
}

// enumValues goes through the exported seam because stdlib syscall has no
// RegEnumValue wrapper at all.
func enumValues(k syscall.Handle) ([]nameType, error) {
	var out []nameType
	for i := uint32(0); ; i++ {
		nameBuf := make([]uint16, 512)
		nl := uint32(len(nameBuf))
		data := make([]byte, 8192)
		dl := uint32(len(data))
		var vt uint32
		e := syscall.Win9xRegEnumValue(k, i, &nameBuf[0], &nl, nil, &vt, &data[0], &dl)
		if e == syscall.Errno(errorNoMoreItems) {
			return out, nil
		}
		if e != 0 {
			return out, e
		}
		out = append(out, nameType{syscall.UTF16ToString(nameBuf[:nl]), vt})
		if len(out) > 4096 {
			return out, fmt.Errorf("too many values")
		}
	}
}

// ---- registry, write side (through the seam) -------------------------------

func regWriteRoundTrip() {
	say("---- 2. registry write round-trip ----")

	sw, err := open(syscall.HKEY_CURRENT_USER, "Software")
	if err != nil {
		check("RegOpenKeyEx HKCU\\Software", false, err.Error())
		return
	}
	defer syscall.RegCloseKey(sw)

	sub, _ := syscall.UTF16PtrFromString(testKey)
	var h syscall.Handle
	var disp uint32
	e := syscall.Win9xRegCreateKeyEx(sw, sub, 0, nil, 0, 0x20019, nil, &h, &disp)
	check("RegCreateKeyEx + disposition", e == 0 && h != 0,
		fmt.Sprintf("err=%v disposition=%d (1=new, 2=existing)", e, disp))
	if e != 0 {
		return
	}
	defer syscall.RegCloseKey(h)
	// Leave nothing behind, and do it FIRST so an early return still cleans up.
	defer func() {
		d, _ := syscall.UTF16PtrFromString(testKey)
		if e := syscall.Win9xRegDeleteKey(sw, d); e != 0 {
			say("CLEANUP FAILED  Win9xRegDeleteKey %v -- delete %s by hand", e, testKey)
		}
	}()

	// REG_SZ round trip. The assertion is the STRING, so a data conversion that
	// returns the ANSI bytes unchanged (the plausible-looking wrong shim) fails.
	writeStr(h, "Greeting", "Hello from fork 31")
	got, vt, err := regStringOf(h, "Greeting")
	check("REG_SZ round trip", err == nil && vt == syscall.REG_SZ && got == "Hello from fork 31",
		fmt.Sprintf("type=%d got=%q err=%v", vt, got, err))

	// REG_DWORD: opaque bytes, must pass through untouched.
	dword := uint32(0xDEADBEEF)
	e = syscall.Win9xRegSetValueEx(h, mustPtr("DwordVal"), 0, syscall.REG_DWORD,
		(*byte)(unsafe.Pointer(&dword)), 4)
	var back uint32
	var vt3 uint32
	n := uint32(4)
	if e2 := syscall.RegQueryValueEx(h, mustPtr("DwordVal"), nil, &vt3, (*byte)(unsafe.Pointer(&back)), &n); e2 != nil {
		back, vt3 = 0, 0
	}
	check("REG_DWORD round trip", e == 0 && vt3 == syscall.REG_DWORD && back == 0xDEADBEEF && n == 4,
		fmt.Sprintf("write=%v type=%d got=%#x n=%d", e, vt3, back, n))

	// REG_MULTI_SZ with THREE elements. This is the double-NUL test: an extra NUL
	// after each element makes the A APIs read a one-element list, so the element
	// COUNT is the assertion, not just the first element.
	elems := []string{"alpha", "bravo", "charlie"}
	e = writeMulti(h, "MultiVal", elems)
	gotMulti, vt4, err := readMulti(h, "MultiVal")
	check("REG_MULTI_SZ 3 elements", err == nil && vt4 == syscall.REG_MULTI_SZ && len(gotMulti) == 3 &&
		strings.Join(gotMulti, "|") == "alpha|bravo|charlie",
		fmt.Sprintf("write=%v type=%d n=%d got=%q err=%v", e, vt4, len(gotMulti), gotMulti, err))

	// One element: the boundary where an off-by-one in the terminator shows up.
	e = writeMulti(h, "Multi1", []string{"solo"})
	got1, _, err := readMulti(h, "Multi1")
	check("REG_MULTI_SZ 1 element", err == nil && len(got1) == 1 && got1[0] == "solo",
		fmt.Sprintf("write=%v n=%d got=%q err=%v", e, len(got1), got1, err))

	// The unnamed (default) value: its name is the EMPTY string, which is the case
	// that indexed an empty slice.
	e = writeStrNamed(h, "", "the default value")
	gotDef, _, err := readNamed(h, "")
	check("unnamed default value round trip", err == nil && gotDef == "the default value",
		fmt.Sprintf("write=%v got=%q err=%v", e, gotDef, err))

	// RegEnumValue must now list what we just wrote, default value included.
	vals, err := enumValues(h)
	have := map[string]bool{}
	for _, v := range vals {
		have[v.name] = true
	}
	check("RegEnumValue lists written values",
		err == nil && have["Greeting"] && have["DwordVal"] && have["MultiVal"] && have[""],
		fmt.Sprintf("n=%d err=%v names=%q", len(vals), err, namesOf(vals)))

	// RegDeleteValue, then prove it is gone rather than trusting the return.
	dv, _ := syscall.UTF16PtrFromString("Greeting")
	e = syscall.Win9xRegDeleteValue(h, dv)
	_, _, err = regStringOf(h, "Greeting")
	check("RegDeleteValue really deleted",
		e == 0 && err == syscall.ERROR_FILE_NOT_FOUND, fmt.Sprintf("del=%v readback err=%v", e, err))

	// Negative control on the write side: a value name under a key we never
	// created must not read back as an empty string either.
	_, _, err = regStringOf(h, "NeverWritten_xyz")
	check("negative: unwritten value must fail", err == syscall.ERROR_FILE_NOT_FOUND, fmt.Sprintf("err=%v", err))
}

// asErrno unwraps a syscall error without assuming: a boxed Errno(0) in an
// interface is NON-NIL, which is the trap rules.md names, so a nil-looking Errno
// comes back as 0 rather than as "some error".
func asErrno(e error) syscall.Errno {
	if en, ok := e.(syscall.Errno); ok {
		return en
	}
	return ^syscall.Errno(0) // not a syscall errno: report it as impossible
}

func mustPtr(s string) *uint16 {
	p, err := syscall.UTF16PtrFromString(s)
	if err != nil {
		panic(err)
	}
	return p
}

func writeStr(k syscall.Handle, name, val string) syscall.Errno {
	return writeStrNamed(k, name, val)
}

func writeStrNamed(k syscall.Handle, name, val string) syscall.Errno {
	w, _ := syscall.UTF16FromString(val) // includes the NUL
	return syscall.Win9xRegSetValueEx(k, mustPtr(name), 0, syscall.REG_SZ,
		(*byte)(unsafe.Pointer(&w[0])), uint32(len(w)*2))
}

func writeMulti(k syscall.Handle, name string, elems []string) syscall.Errno {
	var w []uint16
	for _, e := range elems {
		x, err := syscall.UTF16FromString(e)
		if err != nil {
			return syscall.Errno(87)
		}
		w = append(w, x...) // each element NUL-terminated
	}
	w = append(w, 0) // the extra NUL that ends a MULTI_SZ
	return syscall.Win9xRegSetValueEx(k, mustPtr(name), 0, syscall.REG_MULTI_SZ,
		(*byte)(unsafe.Pointer(&w[0])), uint32(len(w)*2))
}

func regStringOf(k syscall.Handle, name string) (string, uint32, error) {
	var vt uint32
	buf := make([]byte, 8192)
	n := uint32(len(buf))
	if e := syscall.RegQueryValueEx(k, mustPtr(name), nil, &vt, &buf[0], &n); e != nil {
		return "", vt, e
	}
	return syscall.UTF16ToString(bytesToWords(buf[:n])), vt, nil
}

func readNamed(k syscall.Handle, name string) (string, uint32, error) {
	return regStringOf(k, name)
}

// readMulti decodes a wide MULTI_SZ into its elements.
func readMulti(k syscall.Handle, name string) ([]string, uint32, error) {
	var vt uint32
	buf := make([]byte, 8192)
	n := uint32(len(buf))
	if e := syscall.RegQueryValueEx(k, mustPtr(name), nil, &vt, &buf[0], &n); e != nil {
		return nil, vt, e
	}
	w := bytesToWords(buf[:n])
	var out []string
	for i := 0; i < len(w); {
		if w[i] == 0 {
			break // the double NUL
		}
		j := i
		for j < len(w) && w[j] != 0 {
			j++
		}
		out = append(out, syscall.UTF16ToString(w[i:j]))
		i = j + 1
	}
	return out, vt, nil
}

// ---- the second table: what mime actually does ----------------------------

func mimePath() {
	say("---- 3. mime (registry package's own advapi32 table) ----")
	// initTypes enumerates every HKCR subkey and reads "Content Type": that is
	// RegEnumKeyEx through syscall plus GetStringValue through the registry
	// package's own table. One call therefore tests both dispatch points.
	t0 := time.Now()
	got := mimeLookup(".html")
	say("      mime.TypeByExtension(.html) = %q in %v", got, time.Since(t0).Round(time.Millisecond))
	check("mime .html via both tables", strings.Contains(got, "html"),
		fmt.Sprintf("got=%q", got))

	// Negative control: an extension nobody has registered must stay empty. An
	// implementation that returned something for every key would pass the line
	// above and fail here.
	bogus := mimeLookup(".zz98nosuchext")
	check("negative: unknown extension is empty", bogus == "", fmt.Sprintf("got=%q", bogus))
}

// ---- environment variables -------------------------------------------------

func envVars() {
	say("---- 4. environment ----")
	// The regression test for the ANSI buffer sizing bug: syscall.Getenv starts
	// with a 100-character buffer, and every variable longer than that used to
	// come back empty with no error. PATH is always longer on this guest.
	path := os.Getenv("PATH")
	check("os.Getenv(PATH) is not empty", len(path) > 0, fmt.Sprintf("len=%d head=%q", len(path), head(path, 60)))
	check("PATH looks like a path list", strings.Contains(strings.ToUpper(path), `\WINDOWS`),
		fmt.Sprintf("len=%d", len(path)))

	// fork#30: the WRITE side, then read it back through the same shim.
	small := "abc"
	if err := os.Setenv("TS98P31VAR", small); err != nil {
		check("os.Setenv short value", false, err.Error())
	} else {
		check("os.Setenv short value", os.Getenv("TS98P31VAR") == small, "round trip")
	}
	// Values longer than the 100-character first buffer syscall.Getenv tries.
	// This is the fork#32 regression: the W->A env shim answered a too-small
	// buffer with (0, ERROR_MORE_DATA), and Getenv's grow loop treats
	// "n <= len(buffer)" as success -- so the value came back EMPTY and found,
	// and the loop never grew. 300 chars forces one grow, 1000 forces two.
	for _, n := range []int{300, 1000} {
		want := strings.Repeat("0123456789", n/10)
		name := fmt.Sprintf("os.Setenv %d-char value", n)
		key := fmt.Sprintf("TS98P31L%d", n)
		if err := os.Setenv(key, want); err != nil {
			check(name, false, err.Error())
			continue
		}
		got := os.Getenv(key)
		check(name, got == want, fmt.Sprintf("want=%d got=%d", len(want), len(got)))
	}
	// Negative control: unset must read as unset, not as "".
	os.Unsetenv("TS98P31GONE")
	check("negative: unset var reads empty and IsSet false", func() bool {
		v, ok := os.LookupEnv("TS98P31GONE")
		return v == "" && !ok
	}(), "LookupEnv ok=false")

	// The inherited block: the child gets what we hold.
	inherited := 0
	for _, kv := range os.Environ() {
		if strings.Contains(kv, "=") {
			inherited++
		}
	}
	check("os.Environ has entries", inherited > 3, fmt.Sprintf("n=%d", inherited))
}

func head(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// ---- pipes, and the CancelIoEx path ---------------------------------------

// pipePath covers what killed the first run. internal/poll.(*FD).Close calls
// syscall.CancelIoEx for every kindPipe handle, and CancelIoEx is Vista+ -- on
// Win98 the LazyProc PANICS ("Failed to find CancelIoEx procedure in
// kernel32.dll: winapi error #127"), and os.Pipe is exactly how os/exec builds a
// child's stdout, so every captured-output exec died on the way out. fork#32
// routes it to the 95-era CancelIo, so both questions get asked here: is
// CancelIo actually present on 98 SE (the fallback depends on it), and does
// closing a pipe survive.
func pipePath() {
	say("---- 5. pipes and CancelIo (fork#32) ----")
	pr, pw, err := os.Pipe()
	if err != nil {
		check("os.Pipe", false, err.Error())
		return
	}
	check("os.Pipe returns both ends", pr != nil && pw != nil, "handles open")

	const msg = "T44PIPE"
	var werr error
	if _, werr = pw.Write([]byte(msg)); werr != nil {
		check("pipe write+read", false, werr.Error())
	} else {
		buf := make([]byte, 16)
		n, rerr := pr.Read(buf)
		check("pipe write+read", rerr == nil && n == len(msg) && string(buf[:n]) == msg,
			fmt.Sprintf("n=%d rerr=%v", n, rerr))
	}

	// Does CancelIo answer on this box? Addr() inside syscall.CancelIo panics on
	// a missing export, so the recover is the assertion.
	var cerr error
	answers := func() (ok bool) {
		defer func() { ok = recover() == nil }()
		cerr = syscall.CancelIo(syscall.Handle(pw.Fd()))
		return true
	}()
	check("CancelIo present on a pipe handle", answers, fmt.Sprintf("err=%v", cerr))

	// The close itself: FD.Close -> CancelIoEx.
	closed := func() (ok bool) {
		defer func() { ok = recover() == nil }()
		pw.Close()
		pr.Close()
		return true
	}()
	check("pipe close does not panic", closed, "both ends closed")

	// Negative control: a closed pipe must not read.
	buf := make([]byte, 16)
	_, rerr := pr.Read(buf)
	check("negative: read after close fails", rerr != nil, fmt.Sprintf("err=%v", rerr))
}

// ---- os/exec ---------------------------------------------------------------

// execHung is set by bounded when a check does not come back. It is not a
// "skip because flaky" flag: once one pipe-backed exec has hung, every other
// pipe-backed exec in the group hangs for the same reason, and sitting through
// four 90-second timeouts on a 300 MHz guest buys nothing. They are reported as
// SKIP with the reason, which keeps the count honest.
var execHung bool

// bounded runs fn and gives it d to finish.
//
// The work is not rescued -- a hung child stays hung and the guest keeps the
// process -- the point is that a HANG becomes a named result: the probe still
// reaches its verdict line, and every goroutine's stack lands in the log on the
// way past. That matters more than it sounds. The second run of this probe hung
// inside the first CombinedOutput, and the only evidence was a console window
// whose scroll-back had already pushed the interesting line off the top; the log
// just stopped mid-file with no verdict and no reason.
func bounded(name string, d time.Duration, fn func()) (hung bool) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
		return false
	case <-time.After(d):
		// Do NOT count the run here: every caller turns a hang into a check(...,
		// false, ...), which counts it once. Counting it in both places is how the
		// 2026-12-11 run reported "45 checks, 6 failed" for 42 checks and 3 real
		// failures.
		execHung = true
		say("HANG  %-34s no result after %v", name, d)
		dumpStacks()
		return true
	}
}

// dumpStacks writes every goroutine's stack into the log. runtime.Stack(all) is
// the only way to see which frame a blocked goroutine is parked in from a host
// that cannot attach a debugger, and the log is readable with vhdread.py while
// the process is still sitting there blocked.
func dumpStacks() {
	buf := make([]byte, 1<<15)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, len(buf)*2)
	}
	say("      ---- all goroutine stacks, %d bytes ----", len(buf))
	for _, line := range strings.Split(string(buf), "\n") {
		if line != "" {
			say("      %s", line)
		}
	}
}

// execTo runs comspec /c <line> with stdout and stderr into a file, and returns
// what the file holds. No pipes anywhere in this path, which is the point: it
// measures CreateProcessA + STARTF_USESTDHANDLES + Wait + the exit code without
// the pipe machinery, so a hang here and a hang in CombinedOutput are different
// diagnoses.
func execTo(comspec, line, path, dir string) (string, error) {
	os.Remove(path)
	f, err := os.Create(path)
	if err != nil {
		return "", err
	}
	c := exec.Command(comspec, "/c", line)
	if dir != "" {
		c.Dir = dir
	}
	c.Stdout = f
	c.Stderr = f
	runErr := c.Run()
	f.Close()
	body, rerr := os.ReadFile(path)
	if runErr != nil {
		return string(body), runErr
	}
	return string(body), rerr
}

func execPath() {
	say("---- 6. os/exec (CreateProcessA, STARTUPINFOA, ANSI env block) ----")

	// The file-output checks below write into C:\T44\ (EXEC1.TXT, EXEC2.TXT,
	// CHILD.TXT). Create the directory up front: on a machine where it was
	// never made, CreateFile fails with #3 (path not found) and the checks
	// report that as a fork failure when it is only a missing directory.
	if err := os.MkdirAll(`C:\T44`, 0o700); err != nil {
		say("      (C:\\T44 not creatable: %v -- file-output checks will report #3)", err)
	}

	comspec := os.Getenv("COMSPEC")
	if comspec == "" {
		comspec = `C:\WINDOWS\COMMAND.COM`
	}
	if _, err := os.Stat(comspec); err != nil {
		check("COMSPEC exists", false, comspec+" "+err.Error())
		return
	}
	say("      COMSPEC = %s", comspec)

	// The child for the file-redirect, exit-code and cwd checks is this program.
	// Not finding ourselves is reported, never silently skipped: an exec group that
	// quietly ran nothing would look like a pass.
	self := selfPath()
	if self == "" {
		check("test child resolvable", false,
			"os.Executable, os.Args[0] and C:\\T44\\T44.EXE are all unusable -- self-child checks skipped")
		return
	}

	// ---- the test child --------------------------------------------------
	//
	// 6a..6d use THIS binary as the child. command.com is a bad instrument for
	// the questions in this group: it re-parses the command line with its own
	// rules, it can print an error and still exit 0, and on 2026-12-11 it is what
	// sat behind a CombinedOutput that never returned. A child we wrote gives a
	// controlled exit code, controlled stdout, no quoting, and no third-party
	// interpreter holding a pipe handle. Child mode is handled as the FIRST
	// statement of main, before the log opens, so a child writes no log.

	// 6a. Child output into a FILE: CreateProcessA + STARTF_USESTDHANDLES + an
	// inherited file handle + Wait, with no pipe anywhere in the path.
	var body string
	var ferr error
	hung := bounded("exec child output to file", 120*time.Second, func() {
		body, ferr = execToFile(self, []string{"/say=T44FILEMARKER"}, `C:\T44\EXEC1.TXT`, "")
	})
	if hung {
		check("exec child output to file", false, "hung -- see the stacks above")
	} else {
		check("exec child output to file", ferr == nil && strings.Contains(body, "T44FILEMARKER"),
			fmt.Sprintf("err=%v body=%q", ferr, head(body, 70)))
	}

	// 6b. Exit status, no pipes (Stdout nil -> the child gets NUL). This is the
	// check fork#33 exists for: while GetProcessTimes was fatal, wait() returned
	// an error for every child, ProcessState was never built, and the code came
	// back -1. The zero case is the negative control -- a wait() that always
	// reported 0 would pass the first half and fail the second.
	if execHung {
		say("SKIP  %-34s exec group already hung", "child exit status is real")
	} else {
		code7, err7 := runExit(self, "/exit=7")
		code0, err0 := runExit(self, "/exit=0")
		check("child exit status is real", code7 == 7 && code0 == 0 && err0 == nil,
			fmt.Sprintf("code7=%d err7=%v code0=%d err0=%v", code7, err7, code0, err0))
	}

	// 6c. Negative control: a program that does not exist must produce an error.
	if execHung {
		say("SKIP  %-34s exec group already hung", "negative: missing program errors")
	} else {
		_, err := runExit(`C:\TS98NOSUCHPROG.EXE`, "/exit=1")
		check("negative: missing program errors", err != nil, fmt.Sprintf("err=%v", err))
	}

	// 6d. lpCurrentDirectory is a separate conversion from the command line, and
	// the child reports its own working directory through os.Getwd -- not `cd`.
	if execHung {
		say("SKIP  %-34s exec group already hung", "lpCurrentDirectory applied")
	} else {
		var out2 string
		var derr error
		hung := bounded("exec with -dir", 120*time.Second, func() {
			out2, derr = execToFile(self, []string{"/cwd"}, `C:\T44\EXEC2.TXT`, `C:\WINDOWS\SYSTEM`)
		})
		if hung {
			check("lpCurrentDirectory applied", false, "hung")
		} else {
			check("lpCurrentDirectory applied", derr == nil && strings.Contains(strings.ToUpper(out2), `SYSTEM`),
				fmt.Sprintf("err=%v out=%q", derr, head(out2, 70)))
		}
	}

	// 6e. EOF on an anonymous pipe, with NO child in sight. io.ReadAll(pr) only
	// returns once every write handle is closed -- which is exactly what
	// CombinedOutput waits for before it reports the child's output. If THIS
	// hangs, os.Pipe EOF is broken and exec is broken because of it, whatever
	// CreateProcess is doing.
	var eofN int
	var eofErr error
	hung = bounded("pipe EOF with no child", 90*time.Second, func() {
		pr, pw, e := os.Pipe()
		if e != nil {
			eofErr = e
			return
		}
		go func() {
			pw.Write([]byte("T44EOF"))
			pw.Close()
		}()
		b, e := io.ReadAll(pr)
		eofN, eofErr = len(b), e
		pr.Close()
	})
	if hung {
		check("pipe EOF with no child", false, "hung -- the reader never saw EOF")
	} else {
		check("pipe EOF with no child", eofErr == nil && eofN == 6,
			fmt.Sprintf("n=%d err=%v", eofN, eofErr))
	}

	// 6f. THE HANG, with the child asked to describe its own handles first.
	//
	// The 2026-12-11 run stopped here and the log stopped with it, because this
	// was the one exec check NOT wrapped in bounded(): no HANG line, no stacks,
	// no verdict. That was an instrument defect and v4 fixes it. It also adds the
	// two bounds that name the failing half, which is the whole point:
	//
	//	context.DeadlineExceeded -> the CHILD never exited; Go killed it
	//	exec.ErrWaitDelay        -> the child EXITED and the read end never saw EOF
	//
	// The second shape is the interesting one: it means a write handle to the
	// pipe is still open somewhere after the child is gone -- a handle-inheritance
	// or a close bug on our side, not child behaviour.
	//
	// /info writes C:\T44\CHILD.TXT itself (an explicit path, not an inherited
	// handle) before it does anything else, so the answer survives even if the
	// parent never comes back: GetFileType of the child's three std handles says
	// whether the pipe was actually delivered (3 = pipe) or whether the child got
	// the console instead (2 = char), which are two completely different bugs.
	var pout string
	var perr error
	hung = bounded("CombinedOutput, self child", 150*time.Second, func() {
		pout, perr = runBounded(self, "/info")
	})
	if hung {
		check("CombinedOutput, self child", false, "hung past bounded() -- neither ctx nor WaitDelay fired")
	} else {
		check("CombinedOutput, self child", perr == nil,
			fmt.Sprintf("%s out=%q", whyExecErr(perr), head(pout, 60)))
	}
	if info, ierr := os.ReadFile(`C:\T44\CHILD.TXT`); ierr == nil {
		for _, line := range strings.Split(strings.ReplaceAll(string(info), "\r\n", "\n"), "\n") {
			if line != "" {
				say("      child: %s", line)
			}
		}
	} else {
		say("      child: CHILD.TXT unreadable: %v", ierr)
	}

	// ---- 6j / 6k: the discriminator for 6f --------------------------------
	//
	// 6f answers "does CombinedOutput come back". It does not say WHICH half is
	// broken, and the two halves have different fixes:
	//
	//   os.Pipe EOF on 9x is broken   -> caller-side rule: capture to a FILE
	//   exec's own pipe teardown      -> a fork fix in os/exec / internal/poll
	//
	// CombinedOutput couples both: it makes the pipes, spawns a copy goroutine per
	// pipe, and closes them inside Wait via closeDescriptors. So build the same
	// pipe BY HAND and take exec's teardown out of it. cmd.Stdout = pw with pw an
	// *os.File is the documented "caller owns the handle" path: exec passes the
	// handle to the child and does NOT close it, so the parent's own Close below
	// is the only thing that can drop the write end.
	//
	// These two are deliberately NOT gated on execHung, unlike 6g/6h: they are the
	// evidence that explains the hang, and they exercise a different code path, so
	// a hung 6f must not suppress them. Each carries its own bounded().
	//
	// 6j reads AFTER Wait. Safe only because the child writes a few bytes: a child
	// that filled the pipe buffer would block on Write, Wait would never return,
	// and this would measure the wrong thing.
	if self != "" {
		var jErr, jrErr error
		var jN int
		hung = bounded("manual pipe, read after Wait", 150*time.Second, func() {
			pr, pw, e := os.Pipe()
			if e != nil {
				jErr = e
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), execTimeout)
			defer cancel()
			c := exec.CommandContext(ctx, self, "/say=T44MANUAL")
			c.WaitDelay = execWait
			c.Stdout = pw // *os.File: exec hands the handle over and leaves it open
			if err := c.Start(); err != nil {
				jErr = err
				pw.Close()
				pr.Close()
				return
			}
			pw.Close() // our copy of the write end goes: EOF now depends on the child alone
			jErr = c.Wait()
			b, e := io.ReadAll(pr)
			jN, jrErr = len(b), e
			pr.Close()
		})
		if hung {
			check("manual pipe, read after Wait", false,
				"hung -- os.Pipe EOF itself is the broken half, not exec's teardown")
		} else {
			check("manual pipe, read after Wait", jErr == nil && jrErr == nil && jN == len("T44MANUAL\n"),
				fmt.Sprintf("wait=%v read=%v n=%d", jErr, jrErr, jN))
		}

		// 6k reads WHILE waiting -- the shape every real caller uses, and the shape
		// CombinedOutput uses internally. If 6j passes and this hangs, the problem is
		// the concurrent reader racing the child's exit; if both pass, exec's
		// teardown is the only remaining suspect.
		var kErr, krErr error
		var kN int
		hung = bounded("manual pipe, read during Wait", 150*time.Second, func() {
			pr, pw, e := os.Pipe()
			if e != nil {
				kErr = e
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), execTimeout)
			defer cancel()
			c := exec.CommandContext(ctx, self, "/say=T44MANUAL")
			c.WaitDelay = execWait
			c.Stdout = pw
			if err := c.Start(); err != nil {
				kErr = err
				pw.Close()
				pr.Close()
				return
			}
			pw.Close()
			got := make(chan int, 1)
			go func() {
				b, e := io.ReadAll(pr)
				krErr = e
				got <- len(b)
			}()
			kErr = c.Wait()
			kN = <-got // if EOF never comes this blocks, and bounded() names it
			pr.Close()
		})
		if hung {
			check("manual pipe, read during Wait", false,
				"hung -- the concurrent reader never saw EOF (this is CombinedOutput's own shape)")
		} else {
			check("manual pipe, read during Wait", kErr == nil && krErr == nil && kN == len("T44MANUAL\n"),
				fmt.Sprintf("wait=%v read=%v n=%d", kErr, krErr, kN))
		}
	}

	// 6g. Captured stdout from our own child: os.Pipe + the copy goroutine + Wait,
	// read back by the parent. 6f said whether the machinery returns; this says
	// whether the BYTES arrive.
	if execHung {
		say("SKIP  %-34s exec group already hung", "CombinedOutput captures bytes")
	} else {
		var sout string
		var serr error
		hung = bounded("CombinedOutput captures bytes", 150*time.Second, func() {
			sout, serr = runBounded(self, "/say=T44PIPE")
		})
		if hung {
			check("CombinedOutput captures bytes", false, "hung past bounded()")
		} else {
			check("CombinedOutput captures bytes", serr == nil && strings.Contains(sout, "T44PIPE"),
				fmt.Sprintf("%s out=%q", whyExecErr(serr), head(sout, 60)))
		}
	}

	// 6h. The same pipe path with a REAL 9x child: command.com, one-word command,
	// no argument that could need quoting. 6f/6g passing and this failing means the
	// problem is in what command.com does with its handles, not in os/exec.
	if execHung {
		say("SKIP  %-34s exec group already hung", "CombinedOutput via command.com")
	} else {
		var cout string
		var cerr error
		hung = bounded("CombinedOutput via command.com", 150*time.Second, func() {
			cout, cerr = runBounded(comspec, "/c", "cd")
		})
		if hung {
			check("CombinedOutput via command.com", false, "hung past bounded()")
		} else {
			check("CombinedOutput via command.com", cerr == nil && strings.TrimSpace(cout) != "",
				fmt.Sprintf("%s out=%q", whyExecErr(cerr), head(cout, 60)))
		}
	}

	// INFO, not a check: what 9x command.com does with an argument that contains a
	// space. Go quotes such an argument, so the child sees
	//     C:\WINDOWS\COMMAND.COM /c "echo T44MARKER"
	// and the 2026-12-11 run recorded `Bad command or file name` from that shape.
	// Whether the quotes are the cause is what this line measures -- it is recorded
	// rather than asserted, because a permanently-failing check would hide real
	// regressions in the verdict. The caller-side rule either way: on 9x, put the
	// command in a .BAT and pass a path with no spaces in it.
	if !execHung {
		qout, qerr := runBounded(comspec, "/c", "echo T44MARKER")
		say("INFO  command.com spaced arg      %s out=%q", whyExecErr(qerr), head(qout, 70))
	}

	// The environment block: if the wide block were passed unchanged, or the ANSI
	// block were passed with CREATE_UNICODE_ENVIRONMENT still set, the child's
	// environment is garbage and `set` shows it -- no COMSPEC= line, or names full
	// of interleaved NULs. `set` is one word, so quoting is not in the way.
	//
	// v8 moved this onto the FILE transport (execTo), and that move is the whole
	// point. As written it went through runBounded -> CombinedOutput -> pipes, and
	// pipes are precisely what was broken, so the check could never reach a verdict
	// on a guest: it hung with 6f, and once 6f hung it was SKIPPED as
	// "exec group already hung" for every run after. Not known good -- unmeasured.
	// Capturing to a file is the transport this project proved works
	// (`exec child output to file` PASS), so this now measures the environment
	// block and nothing else.
	//
	// Deliberately NOT gated on execHung: a pipe hang says nothing about this path,
	// and suppressing it is how the question went unanswered. Still bounded, because
	// a hang is a result and silence is not.
	{
		const envPath = `C:\T44V9.ENV`
		var envOut string
		var envErr error
		hung = bounded("child environment is readable ANSI", 150*time.Second, func() {
			envOut, envErr = execTo(comspec, "set", envPath, "")
		})
		if hung {
			check("child environment is readable ANSI", false, "hung past bounded() (file transport)")
		} else {
			// v8's verdict here was "the file is empty", which is ambiguous: either
			// the child has no environment, or command.com's `set` simply does not
			// honour redirection. `set` is therefore reported, not judged -- the
			// judgement moves to the two `echo %VAR%` checks below, which cannot be
			// confounded that way.
			say("INFO  set via file            %s bytes=%d lines=%d firstNUL=%d head=%q",
				whyExecErr(envErr), len(envOut), strings.Count(envOut, "\n"),
				strings.IndexByte(envOut, 0), head(envOut, 70))
		}
	}

	// The environment block, measured directly: run OUR OWN child and have it
	// report what it was born with. See childEnv for why command.com was dropped.
	//
	// TS98MARK is a variable we set here, so it tests the block we BUILD; COMSPEC
	// is one we never touch, so it tests that the child has an environment at all.
	// ENVNUL catches the specific corruption mode -- a wide block passed through
	// unchanged, or an ANSI block passed with CREATE_UNICODE_ENVIRONMENT still set,
	// puts NULs between the characters.
	if self == "" {
		check("child env: our var reaches child", false, "no self path -- nothing to exec")
	} else {
		const mark = "ABC123"
		if err := os.Setenv("TS98MARK", mark); err != nil {
			check("child env: our var reaches child", false, "os.Setenv: "+err.Error())
		} else {
			var got string
			var gerr error
			hung = bounded("child env: our var reaches child", 150*time.Second, func() {
				got, gerr = execToFile(self, []string{"/env"}, `C:\T44V10.ENV`, "")
			})
			fields := map[string]string{}
			for _, line := range strings.Split(got, "\n") {
				line = strings.TrimSpace(line)
				if i := strings.Index(line, "="); i > 0 {
					fields[line[:i]] = line[i+1:]
				}
			}
			report := fmt.Sprintf("%s count=%s mark=%q comspec=%q nul=%s first=%q",
				whyExecErr(gerr), fields["ENVCOUNT"], fields["TS98MARK"], fields["COMSPEC"],
				fields["ENVNUL"], fields["ENVFIRST"])
			switch {
			case hung:
				check("child env: our var reaches child", false, "hung past bounded()")
			case fields["ENVCOUNT"] == "":
				check("child env: our var reaches child", false, "child produced no env report; "+report)
			default:
				check("child env: our var reaches child",
					fields["TS98MARK"] == mark && fields["ENVNUL"] == "-1",
					report)
			}

			// COMSPEC is the control: inherited from the shell that started the
			// probe, never set by us. If this is present and NUL-free while the
			// marker above is missing, the block is arriving but OUR additions are
			// not; if both are missing the block never arrived at all.
			cs := fields["COMSPEC"]
			check("child env: COMSPEC present in child",
				strings.Contains(strings.ToUpper(cs), "COMMAND.COM") && fields["ENVNUL"] == "-1",
				fmt.Sprintf("comspec=%q nul=%s", cs, fields["ENVNUL"]))
		}
	}
}

// Two clocks, and the pair is the instrument. execTimeout bounds the child's
// whole life: if it fires, the CHILD is the thing that never finished. execWait
// (Cmd.WaitDelay) starts when the child has exited and the pipes are still open:
// if it fires, the child is gone and the pipe is the thing that never finished.
// Without both, a stuck CombinedOutput is just silence -- which is what happened
// on 2026-12-11, where the probe sat in one call and the log had nothing to say.
const (
	execTimeout = 60 * time.Second
	execWait    = 15 * time.Second
)

// selfPath finds an absolute path to this running program, so the probe can
// re-execute itself as the test child. os.Executable is the honest answer, but it
// goes through GetModuleFileNameW and the W forms are where 9x keeps its #120
// stubs (docs/18), so the fallbacks are load-bearing, not decoration: os.Args[0]
// is whatever launched us, and C:\T44\T44.EXE is where this binary is always
// staged. Every candidate is Stat'd -- a stale path that happens to exist is
// worse than no path, so it has to be a file.
func selfPath() string {
	var cands []string
	if p, err := os.Executable(); err == nil {
		cands = append(cands, p)
	} else {
		say("      os.Executable failed (%v); using fallbacks", err)
	}
	if len(os.Args) > 0 {
		cands = append(cands, os.Args[0])
	}
	cands = append(cands, `C:\T44\T44.EXE`)
	for _, p := range cands {
		if p == "" {
			continue
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			say("      test child = %s", p)
			return p
		}
	}
	return ""
}

// childMode is the test child. It runs before the log opens and writes nothing to
// it: one line on stdout, or an exit code, or a description of its own handles.
// It returns (true, code) when os.Args named a child mode.
func childMode(args []string) (bool, int) {
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "/exit="):
			n, err := strconv.Atoi(strings.TrimPrefix(a, "/exit="))
			if err != nil {
				return true, 9
			}
			return true, n
		case strings.HasPrefix(a, "/say="):
			fmt.Println(strings.TrimPrefix(a, "/say="))
			return true, 0
		case a == "/env":
			childEnv()
			return true, 0
		case a == "/cwd":
			wd, err := os.Getwd()
			if err != nil {
				wd = "ERR " + err.Error()
			}
			fmt.Println(wd)
			return true, 0
		case a == "/info":
			childInfo()
			return true, 0
		}
	}
	return false, 0
}

// childInfo writes what the child can see about the handles it was born with.
// GetFileType is the number that matters: 1 DISK (a redirected file), 2 CHAR (the
// console -- meaning inheritance did NOT deliver our handle), 3 PIPE (the pipe
// arrived), 0 UNKNOWN or an error (no handle at all). Written with a plain
// CreateFile-style os.WriteFile to an absolute path, so it does not depend on any
// inherited handle and survives the parent giving up.
// childEnv prints the environment this process was actually BORN with, so the
// parent can judge the block it built. Judged from a file, not a pipe: the parent
// redirects stdout here, which is the transport 6a proved works on 98 SE.
//
// Why not `command.com /c set` or `echo %VAR%`: both turned out to measure
// command.com's argument handling, not the environment. `/c "echo %COMSPEC%"` came
// back "Bad command or file name" (the quoted-spaced-arg quirk already noted in
// this group) and `/c "echo %TS98MARK%"` came back EMPTY -- two different answers
// to two structurally identical calls, which is command.com talking, not the env
// block. Our own child has no such middleman.
func childEnv() {
	env := os.Environ()
	fmt.Printf("ENVCOUNT=%d\n", len(env))
	fmt.Printf("TS98MARK=%s\n", os.Getenv("TS98MARK"))
	fmt.Printf("COMSPEC=%s\n", os.Getenv("COMSPEC"))
	// A wide block handed over as ANSI shows up as NULs inside the names.
	fmt.Printf("ENVNUL=%d\n", strings.IndexByte(strings.Join(env, "\x01"), 0))
	first := "<none>"
	if len(env) > 0 {
		first = env[0]
	}
	fmt.Printf("ENVFIRST=%s\n", head(first, 60))
}

func childInfo() {
	names := []struct {
		which int
		label string
	}{
		{syscall.STD_INPUT_HANDLE, "stdin"},
		{syscall.STD_OUTPUT_HANDLE, "stdout"},
		{syscall.STD_ERROR_HANDLE, "stderr"},
	}
	var b strings.Builder
	if wd, err := os.Getwd(); err == nil {
		fmt.Fprintf(&b, "cwd=%s\n", wd)
	} else {
		fmt.Fprintf(&b, "cwd-err=%v\n", err)
	}
	fmt.Fprintf(&b, "args=%q comspec=%q\n", os.Args, os.Getenv("COMSPEC"))
	for _, n := range names {
		h, herr := syscall.GetStdHandle(n.which)
		t, terr := syscall.GetFileType(h)
		tname := map[uint32]string{0: "UNKNOWN", 1: "DISK", 2: "CHAR", 3: "PIPE"}[t]
		fmt.Fprintf(&b, "%s handle=%#x geterr=%v filetype=%d(%s) typeerr=%v\n",
			n.label, uint(h), herr, t, tname, terr)
	}
	// Proof the child can write to a named file at all -- if this line is missing
	// from the log, the child died before it got here.
	fmt.Fprintf(&b, "wrote=%d\n", len(b.String())+16)
	if err := os.WriteFile(`C:\T44\CHILD.TXT`, []byte(b.String()), 0666); err != nil {
		fmt.Printf("CHILD.TXT write failed: %v\n", err)
	}
}

// execToFile runs a child with stdout AND stderr into a file we created, and
// returns what the file holds. No pipes anywhere in this path, which is the point:
// it measures CreateProcessA + STARTF_USESTDHANDLES + Wait + the exit code without
// the pipe machinery, so a failure here and a failure in CombinedOutput are
// different diagnoses.
func execToFile(name string, args []string, path, dir string) (string, error) {
	os.Remove(path)
	f, err := os.Create(path)
	if err != nil {
		return "", err
	}
	c := exec.Command(name, args...)
	if dir != "" {
		c.Dir = dir
	}
	c.Stdout = f
	c.Stderr = f
	runErr := c.Run()
	f.Close()
	body, rerr := os.ReadFile(path)
	if runErr != nil {
		return string(body), runErr
	}
	return string(body), rerr
}

// runBounded is CombinedOutput with both clocks running. execTimeout bounds the
// child's whole life; WaitDelay starts when the child is gone and the pipes are
// still open. Which one fires names the broken half -- see 6f.
func runBounded(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), execTimeout)
	defer cancel()
	c := exec.CommandContext(ctx, name, args...)
	c.WaitDelay = execWait
	b, err := c.CombinedOutput()
	return string(b), err
}

// whyExecErr translates an exec error into which half of the pipeline failed.
// "ok" means it worked; anything else is a sentence, never a bare errno.
func whyExecErr(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, context.DeadlineExceeded):
		return "CHILD-NEVER-EXITED (context fired, Go killed it)"
	case errors.Is(err, exec.ErrWaitDelay):
		return "CHILD-EXITED-PIPE-NEVER-EOF (WaitDelay fired)"
	default:
		return err.Error()
	}
}

func runExit(name string, args ...string) (int, error) {
	c := exec.Command(name, args...)
	err := c.Run()
	if err == nil {
		return 0, nil
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), err
	}
	return -1, err
}

// renamePath — g98#59 (Taildrop phase 0). Taildrop's final step renames a
// .partial file to its delivered name. os.Rename routes to MoveFileW, which
// is in the 9x #120-stub class, so the shipped path (tailscale-98 g98#59)
// calls MoveFileA through a LazyProc instead. Verdicts recorded here:
// os.Rename fresh + overwrite (documents whatever 98 actually does), and the
// MoveFileA route taildrop uses — each with a negative control (a rename of
// a source that does not exist MUST fail).
func renamePath() {
	say("---- 8. rename (os.Rename vs MoveFileA) ----")
	src := filepath.Join(os.TempDir(), "T44RN.SRC")
	dst := filepath.Join(os.TempDir(), "T44RN.DST")
	os.Remove(src)
	os.Remove(dst)
	if err := os.WriteFile(src, []byte("t44-rename"), 0o600); err != nil {
		check("rename setup write", false, err.Error())
		return
	}

	err := os.Rename(src, dst)
	b, readErr := os.ReadFile(dst)
	_, statErr := os.Stat(src)
	check("os.Rename to a new name", err == nil && readErr == nil && string(b) == "t44-rename" && os.IsNotExist(statErr),
		fmt.Sprintf("err=%v read=%q srcGone=%v", err, b, os.IsNotExist(statErr)))

	// Overwrite: MoveFile-family semantics replace an existing destination;
	// record what 98 really does either way.
	os.WriteFile(src, []byte("t44-second"), 0o600)
	err = os.Rename(src, dst)
	b, _ = os.ReadFile(dst)
	check("os.Rename over an existing dst", err == nil && string(b) == "t44-second",
		fmt.Sprintf("err=%v content=%q", err, b))

	// The shipped taildrop route: MoveFileA via LazyProc.
	var mv = syscall.NewLazyDLL("kernel32.dll").NewProc("MoveFileA")
	moveFileA := func(from, to string) error {
		p1, e := syscall.BytePtrFromString(from)
		if e != nil {
			return e
		}
		p2, e := syscall.BytePtrFromString(to)
		if e != nil {
			return e
		}
		r1, _, e1 := syscall.SyscallN(mv.Addr(), uintptr(unsafe.Pointer(p1)), uintptr(unsafe.Pointer(p2)))
		runtime.KeepAlive(p1)
		runtime.KeepAlive(p2)
		if r1 == 0 {
			return e1
		}
		return nil
	}

	os.Remove(dst)
	os.WriteFile(src, []byte("t44-third"), 0o600)
	err = moveFileA(src, dst)
	b, _ = os.ReadFile(dst)
	_, statErr = os.Stat(src)
	check("MoveFileA via LazyProc", err == nil && string(b) == "t44-third" && os.IsNotExist(statErr),
		fmt.Sprintf("err=%v read=%q srcGone=%v", err, b, os.IsNotExist(statErr)))

	// Negative control: a missing source must fail, not "succeed".
	check("MoveFileA negative: missing src fails", moveFileA(filepath.Join(os.TempDir(), "T44RN.NOPE"), dst) != nil,
		"rename of a nonexistent source returned nil")
	os.Remove(dst)
}

// ---- FindFirstFile / FindNextFile -----------------------------------------

func findPath() {
	say("---- 7. FindFirstFile / FindNextFile ----")
	dir := `C:\WINDOWS\COMMAND.COM`
	if _, err := os.Stat(dir); err != nil {
		dir = `C:\WINDOWS\NOTEPAD.EXE`
	}
	if _, err := os.Stat(dir); err != nil {
		say("      (no known file to look for; content check skipped)")
	}

	pat, err := syscall.UTF16PtrFromString(`C:\WINDOWS\*.COM`)
	if err != nil {
		check("FindFirstFile setup", false, err.Error())
		return
	}
	var fd syscall.Win32finddata
	h, err := syscall.FindFirstFile(pat, &fd)
	if err != nil {
		check("FindFirstFile C:\\WINDOWS\\*.COM", false, err.Error())
		return
	}
	names := []string{syscall.UTF16ToString(fd.FileName[:])}
	attrs := fd.FileAttributes
	for {
		if e := syscall.FindNextFile(h, &fd); e != nil {
			break
		}
		names = append(names, syscall.UTF16ToString(fd.FileName[:]))
		if len(names) > 2000 {
			break
		}
	}
	syscall.FindClose(h)

	matched := false
	for _, n := range names {
		if strings.EqualFold(n, "COMMAND.COM") {
			matched = true
		}
	}
	check("FindFirstFile+FindNextFile names",
		len(names) > 0 && allPrintable(names) && matched,
		fmt.Sprintf("n=%d attrs=%#x foundCOMMAND.COM=%v first=%q", len(names), attrs, matched, firstOf(names)))

	// Negative control: a pattern that matches nothing must fail, not return an
	// empty list as success.
	bad, _ := syscall.UTF16PtrFromString(`C:\WINDOWS\TS98NOSUCHFILE*.ZZZ`)
	var fd2 syscall.Win32finddata
	h2, err := syscall.FindFirstFile(bad, &fd2)
	check("negative: no match must fail",
		err == syscall.ERROR_FILE_NOT_FOUND || err == syscall.ERROR_PATH_NOT_FOUND,
		fmt.Sprintf("handle=%v err=%v", h2, err))

	// os.Stat on the path: the branch that reaches FindFirstFile only when
	// GetFileAttributesEx fails, so this records which path was taken rather than
	// asserting a particular one.
	st, err := os.Stat(`C:\WINDOWS`)
	check("os.Stat C:\\WINDOWS", err == nil && st.IsDir(), fmt.Sprintf("err=%v mode=%v", err, statMode(st)))
	if p, err := filepath.EvalSymlinks(`C:\WINDOWS`); err == nil {
		say("      EvalSymlinks(C:\\WINDOWS) = %q", p)
	}
}

func statMode(st os.FileInfo) os.FileMode {
	if st == nil {
		return 0
	}
	return st.Mode()
}

// ---- 8. the third advapi32 table: golang.org/x/sys/windows/registry --------

// xsysTable exercises the registry bindings in golang.org/x/sys/windows/registry:
// a THIRD set of advapi32 bindings, independent of the two the other groups
// cover. Group 1 goes through package syscall's own table, group 3 through
// internal/syscall/windows/registry (mime's table), and this one is the table
// tailscale actually reaches -- hostinfo, winutil, net/tshttpproxy, util/osdiag
// and util/syspolicy/source all read the registry through it.
//
// WHY IT NEEDS ITS OWN GROUP. Shimming two of the three tables is what left those
// reads returning #120, and #120 arrives dressed as a plausible answer ("no
// proxy", "no policy"), so nothing failed loudly anywhere. Every check below can
// only be satisfied by code in THIS package: the other two tables are reached
// through `syscall`, never through x/sys, so a green group 8 cannot be borrowed
// from group 1 or 3.
//
// The eight bindings this package owns are all branched on IsWin9x:
// regCreateKeyEx, regDeleteKey, regDeleteValue, regEnumValue, regSetValueEx,
// regLoadMUIString, regConnectRegistry, expandEnvironmentStrings. Each gets a
// check. The two with no Windows 9x equivalent are checked as NEGATIVES (must
// report #120, must not panic) rather than skipped -- a skipped check is a check
// that can never fail, which is the failure mode this probe exists to avoid.
func xsysTable() {
	say("---- 8. x/sys registry table (the third advapi32 table) ----")

	const xkey = `Software\TS98P31X`
	// Deliberately NOT xregistry.ALL_ACCESS: that mask is 0xf003f and carries WOW64
	// and key-virtualization bits that mean nothing on 9x. Labelled inference, not
	// measurement -- asking for only the four documented basic rights keeps a
	// failure here pointing at the shim rather than at an access bit.
	const access = xregistry.QUERY_VALUE | xregistry.SET_VALUE |
		xregistry.CREATE_SUB_KEY | xregistry.ENUMERATE_SUB_KEYS

	k, existed, err := xregistry.CreateKey(xregistry.CURRENT_USER, xkey, access)
	check("x-sys CreateKey", err == nil && k != 0,
		fmt.Sprintf("err=%v openedExisting=%v", err, existed))
	if err != nil {
		return
	}
	defer k.Close()
	// Registered before any assertion so an early return still cleans up. `gone`
	// is set when the group's own DeleteKey check runs, so the safety net does not
	// report a cleanup failure for a key the test already deleted on purpose.
	gone := false
	defer func() {
		if gone {
			return
		}
		if e := xregistry.DeleteKey(xregistry.CURRENT_USER, xkey); e != nil {
			say("CLEANUP FAILED  x-sys DeleteKey %v -- delete HKCU\\%s by hand", e, xkey)
		}
	}()

	// regSetValueEx (this table) read back with RegQueryValueEx (syscall's). The
	// assertion is the STRING: a shim that handed the ANSI bytes through unchanged
	// comes out as mojibake here instead of as a pass.
	setErr := k.SetStringValue("Greeting", "hello from x-sys")
	got, vt, getErr := k.GetStringValue("Greeting")
	check("x-sys REG_SZ round trip", setErr == nil && getErr == nil && vt == xregistry.SZ &&
		got == "hello from x-sys",
		fmt.Sprintf("set=%v type=%d got=%q get=%v", setErr, vt, got, getErr))

	// REG_DWORD: opaque bytes that must survive untouched by the text conversion.
	if e := k.SetDWordValue("DwordVal", 0xDEADBEEF); e != nil {
		check("x-sys REG_DWORD round trip", false, e.Error())
	} else {
		val, vt2, e := k.GetIntegerValue("DwordVal")
		check("x-sys REG_DWORD round trip", e == nil && vt2 == xregistry.DWORD && val == 0xDEADBEEF,
			fmt.Sprintf("type=%d got=%#x err=%v", vt2, val, e))
	}

	// REG_MULTI_SZ written and read by this table. The element COUNT is the
	// assertion: an extra terminator per element makes the A APIs report a
	// one-element list, and the first element still looks right.
	if e := k.SetStringsValue("MultiVal", []string{"one", "two", "three"}); e != nil {
		check("x-sys REG_MULTI_SZ round trip", false, e.Error())
	} else {
		list, vt3, e := k.GetStringsValue("MultiVal")
		check("x-sys REG_MULTI_SZ round trip", e == nil && vt3 == xregistry.MULTI_SZ &&
			len(list) == 3 && strings.Join(list, "|") == "one|two|three",
			fmt.Sprintf("type=%d n=%d got=%q err=%v", vt3, len(list), list, e))
	}

	// regEnumValue: this table's own enumerator, reached through ReadValueNames.
	names, enumErr := k.ReadValueNames(-1)
	has := func(want string) bool {
		for _, n := range names {
			if strings.EqualFold(n, want) {
				return true
			}
		}
		return false
	}
	check("x-sys ReadValueNames lists the writes",
		enumErr == nil && len(names) >= 3 && has("Greeting") && has("DwordVal") && has("MultiVal"),
		fmt.Sprintf("n=%d names=%q err=%v", len(names), names, enumErr))

	// ---- expandEnvironmentStrings: the fork#34 seam --------------------------
	//
	// registry.ExpandString is the only caller of this binding, and its grow loop
	// is what makes the contract observable:
	//
	//	n, err := expand(p, &r[0], len(r))   // r starts at 100 CHARACTERS
	//	if err != nil { return "", err }
	//	if n <= len(r) { return UTF16ToString(r[:n]) }
	//	r = make([]uint16, n)                // grow, retry
	//
	// The period-accurate contract is the ReactOS winetest for this API
	// (modules/rostests/winetests/kernel32/environ.c), which enumerates the A form
	// per Windows version with expectations written against real installs and
	// names win98 explicitly. Two rules, and the first cut of the shim broke BOTH:
	// on success the count includes the terminating NUL, and a buffer that is too
	// small is not an error -- the return is the required size, which the winetest
	// asserts as strlen(value)+1 for an undersized buffer. Returning
	// 0 + ERROR_MORE_DATA there turns the grow into a hard failure, so the
	// 300-character check below is the discriminator, and it is the reason this
	// group tests expansion at all rather than trusting the short case.
	//
	// The current Microsoft page states the same two rules, but its own support
	// table reads "Minimum supported client: Windows 2000": it documents the
	// NT-family contract and is not evidence about Windows 98, so it is not cited
	// as authority here. The checks below are the authority for 98 SE.
	if e := os.Setenv("TS98XPROBE", `C:\TS98`); e != nil {
		say("      Setenv failed, the expand checks are degraded: %v", e)
	}

	// MEASURE THE PREMISE. Everything below assumes the W form is a #120 stub on
	// this machine -- that assumption is the ONLY reason the fork routes to the A
	// twin -- and it comes from a rule (the closed KB Q210341 list of wide
	// functions implemented on 95/98, via the win9x-win32-apps skill), not from
	// this guest. docs/18 had no entry for this export. So call it raw and write
	// down what it does HERE. If it answers anything other than #120, the twin is
	// unnecessary and the branch itself is the defect.
	wRes, wRet, wErr, wOut := callExpandW(`%TS98XPROBE%\x`)
	check("measure: ExpandEnvironmentStringsW is #120",
		wRes == "" && wErr == syscall.Errno(120),
		fmt.Sprintf("find=%q r=%d errno=%v out=%q", wRes, wRet, wErr, wOut))
	short, e := xregistry.ExpandString(`%TS98XPROBE%\x`)
	check("x-sys ExpandString expands a set var", e == nil && short == `C:\TS98\x`,
		fmt.Sprintf("got=%q err=%v", short, e))

	// An unset variable is left in place, not blanked: a name that is not found
	// stays unexpanded. This check is what measures that on 98 SE. A shim that
	// returned "" here would still read as a successful expansion, which is why
	// the exact text, not just a non-error, is the assertion.
	none, e := xregistry.ExpandString(`%TS98NOSUCHVAR98%`)
	check("x-sys ExpandString leaves an unset var", e == nil && none == `%TS98NOSUCHVAR98%`,
		fmt.Sprintf("got=%q err=%v", none, e))

	// The grow path: 300 characters through a 100-character first buffer.
	long := strings.Repeat("x", 300)
	if e := os.Setenv("TS98XPROBE300", long); e != nil {
		check("x-sys ExpandString grows past 100 chars", false, e.Error())
	} else {
		gotLong, e := xregistry.ExpandString(`%TS98XPROBE300%`)
		check("x-sys ExpandString grows past 100 chars", e == nil && gotLong == long,
			fmt.Sprintf("len=%d want=300 err=%v", len(gotLong), e))
	}

	// regDeleteValue, verified by the read-back failing, not by the return code.
	delErr := k.DeleteValue("Greeting")
	_, vtAfter, backErr := k.GetStringValue("Greeting")
	check("x-sys DeleteValue really deletes",
		delErr == nil && errors.Is(backErr, syscall.ERROR_FILE_NOT_FOUND),
		fmt.Sprintf("del=%v readback-type=%d readback-err=%v", delErr, vtAfter, backErr))

	// NEGATIVE: a value that was never written.
	_, _, missErr := k.GetStringValue("TS98NeverWritten")
	check("x-sys negative: missing value is #2",
		errors.Is(missErr, syscall.ERROR_FILE_NOT_FOUND), fmt.Sprintf("err=%v", missErr))

	// NEGATIVE: there is no remote registry on 9x and no A form either, so the shim
	// answers #120 itself. What is being tested is that it RETURNS: the binding
	// points at an export this advapi32 does not have, and LazyProc.Addr() on a
	// missing export PANICS, which is why the branch returns before reaching it.
	func() {
		defer func() {
			if r := recover(); r != nil {
				check("x-sys OpenRemoteKey: #120, no panic", false, fmt.Sprintf("PANIC %v", r))
			}
		}()
		rk, e := xregistry.OpenRemoteKey("no-such-host", xregistry.CURRENT_USER)
		check("x-sys OpenRemoteKey: #120, no panic",
			errors.Is(e, syscall.Errno(120)) && rk == 0, fmt.Sprintf("err=%v key=%v", e, rk))
	}()

	// NEGATIVE: RegLoadMUIStringW does not exist on 9x at all. The documented
	// contract is that GetMUIStringValue panics unless LoadRegLoadMUIString has
	// confirmed the export, so the honest pair is: Find() fails, AND the shim still
	// returns an error rather than a panic for a caller that ignores that.
	loadErr := xregistry.LoadRegLoadMUIString()
	muiErr := func() (out error) {
		defer func() {
			if r := recover(); r != nil {
				out = fmt.Errorf("PANIC %v", r)
			}
		}()
		_, e := k.GetMUIStringValue("Greeting")
		return e
	}()
	check("x-sys MUI: Find fails, call is #120 not panic",
		loadErr != nil && muiErr != nil && !strings.Contains(muiErr.Error(), "PANIC"),
		fmt.Sprintf("find=%v call=%v", loadErr, muiErr))

	// regDeleteKey, verified by the reopen failing.
	closeErr := k.Close()
	delKeyErr := xregistry.DeleteKey(xregistry.CURRENT_USER, xkey)
	_, reopenErr := xregistry.OpenKey(xregistry.CURRENT_USER, xkey, access)
	gone = true
	check("x-sys DeleteKey removes the key",
		closeErr == nil && delKeyErr == nil &&
			errors.Is(reopenErr, syscall.ERROR_FILE_NOT_FOUND),
		fmt.Sprintf("close=%v del=%v reopen=%v", closeErr, delKeyErr, reopenErr))
}

// callExpandW calls kernel32!ExpandEnvironmentStringsW directly and reports
// (findError, returnValue, errno, decoded buffer). It deliberately bypasses the
// fork's shim: the point is the raw stub behaviour on this guest, which is the
// premise every Win9xReg* twin stands on. SyscallN's third return IS
// GetLastError, so a #120 is captured here rather than being consumed by a later
// GetLastError call.
func callExpandW(src string) (string, uint32, syscall.Errno, string) {
	p := syscall.NewLazyDLL("kernel32.dll").NewProc("ExpandEnvironmentStringsW")
	if e := p.Find(); e != nil {
		return e.Error(), 0, 0, ""
	}
	ps, err := syscall.UTF16PtrFromString(src)
	if err != nil {
		return "UTF16PtrFromString: " + err.Error(), 0, 0, ""
	}
	buf := make([]uint16, 64)
	r, _, e1 := syscall.SyscallN(p.Addr(), uintptr(unsafe.Pointer(ps)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return "", uint32(r), syscall.Errno(e1), syscall.UTF16ToString(buf)
}
