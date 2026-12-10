// Package report is the only way our Win98 tools write results: to the console
// and to a file, with every failure announced.
//
// WHY THIS EXISTS
//
// ts98ip and ts98udp each opened their report file with os.OpenFile and, until
// 2026-12-10, simply `return`ed when it failed. On the guest that meant a tool
// which could not create its output file at all still looked like it had
// succeeded — all of docs/20 §10.22 had to be read off a screenshot for exactly
// this reason. A tool whose whole job is to tell you what happened on a machine
// nobody is sitting in front of is not allowed to fail quietly about its own
// output.
//
// So: the console gets every line whatever happens, the first file failure is
// announced on the console in the same breath it happens, and Summary() says
// how many lines made it to disk. One implementation, used by every tool, so
// the next one cannot reintroduce the bug.
package report

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// Log writes to stdout and, when Path is set, appends one line per F call and
// closes the file each time.
//
// The per-line close is not tidiness: a Go process that dies leaves buffered
// output in orphaned clusters and the file reads back as 0 bytes (docs/04 §16).
type Log struct {
	Path      string
	lines     int
	openErrs  int
	writeErrs int
	closeErrs int
	lastErr   string
	announced bool
}

// New returns a Log writing to stdout and, if path is not "", to path.
func New(path string) *Log { return &Log{Path: path} }

// appendLine appends one line to Path WITHOUT O_APPEND, and that is the whole
// point of this function.
//
// O_APPEND IS BROKEN ON WINDOWS 98. Measured on this guest 2026-12-10: every
// os.OpenFile with O_APPEND fails with ERROR_INVALID_PARAMETER (#87), and the
// equivalent raw CreateFileA carrying the FILE_APPEND_DATA access right fails
// too — so it is the platform rejecting the access right, not a Go bug. Go's
// syscall.Open (go-fork/src/syscall/syscall_windows.go:385-393) builds the
// append mask as FILE_APPEND_DATA|FILE_WRITE_ATTRIBUTES|_FILE_WRITE_EA|
// STANDARD_RIGHTS_WRITE|SYNCHRONIZE, deliberately REMOVES GENERIC_WRITE, and
// never seeks: it relies entirely on the kernel to append. On 9x there is
// nothing to rely on. The same call WITHOUT O_APPEND succeeds, which is why
// tsnet's state file (O_TRUNC) was written on the same boot that its two log
// files came out at 0 bytes.
//
// The replacement is open-read/write, seek to end, write, close. Because F
// opens and closes the file on every line, seek-at-open gives exactly append
// semantics here: no one else holds the handle between writes.
//
// CAVEAT, and it is a real one: this is append-for-a-single-writer-that-
// reopens-each-time, not a general O_APPEND. A long-lived handle shared with a
// second writer would overwrite instead of appending, because nothing forces
// each write to the end. Nothing in this project does that; if something
// starts to, this function is the place it breaks.
//
// It returns the stage that failed so the caller can count open vs seek vs
// write vs close separately.
func (l *Log) appendLine(line string) (stage string, err error) {
	f, err := os.OpenFile(l.Path, os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		return "open", err
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		f.Close()
		return "seek", err
	}
	if _, err := f.WriteString(line + "\r\n"); err != nil {
		f.Close()
		return "write", err
	}
	if err := f.Close(); err != nil {
		return "close", err
	}
	return "", nil
}

// F prints one line to the console and appends it to the file. It never
// returns an error by design — a logging call in the middle of a probe is not
// somewhere the caller wants to branch — but it never hides one either.
func (l *Log) F(format string, a ...interface{}) {
	line := fmt.Sprintf(format, a...)
	fmt.Println(line)
	l.lines++
	if l.Path == "" {
		return
	}
	stage, err := l.appendLine(line)
	if err == nil {
		return
	}
	switch stage {
	case "open":
		l.openErrs++
	case "close":
		l.closeErrs++
	default:
		l.writeErrs++
	}
	l.lastErr = stage + ": " + err.Error()
	l.announce("LOGFILE " + strings.ToUpper(stage) + " FAILED " + l.Path + ": " + err.Error())
}

// announce prints the failure once, loudly, on the console — the first time
// only, so a tool that logs 200 lines into a dead file produces one alarm
// rather than 200.
func (l *Log) announce(msg string) {
	if l.announced {
		return
	}
	l.announced = true
	fmt.Println("!! " + msg)
}

// Summary is the one line that says whether the file is real. Call it at the
// end of a run: a tool that reported 40 lines and wrote 0 of them is a tool
// that told you nothing.
func (l *Log) Summary() string {
	if l.Path == "" {
		return fmt.Sprintf("LOGFILE none (stdout only) lines=%d", l.lines)
	}
	bad := l.openErrs + l.writeErrs + l.closeErrs
	if bad == 0 {
		return fmt.Sprintf("LOGFILE path=%s lines=%d ok", l.Path, l.lines)
	}
	return fmt.Sprintf("LOGFILE path=%s lines=%d FAILED open=%d write=%d close=%d last=%s",
		l.Path, l.lines, l.openErrs, l.writeErrs, l.closeErrs, l.lastErr)
}

// FileFailed reports whether any part of writing the file failed. Callers that
// treat "no file" as a real problem (rather than a convenience) use this.
func (l *Log) FileFailed() bool {
	return l.Path != "" && (l.openErrs+l.writeErrs+l.closeErrs) > 0
}
