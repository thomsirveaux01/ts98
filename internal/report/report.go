// Package report: how our Win98 tools write results -- console AND file,
// with every failure announced. A tool whose job is to report on an
// unattended machine is not allowed to fail quietly about its own output
// (before 2026-12-10 ts98ip/ts98udp returned silently when the report file
// would not open, and docs/20 §10.22 had to be read off a screenshot).
// Summary() says how many lines reached disk.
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

// appendLine appends one line WITHOUT O_APPEND, and that is the point: 98's
// CreateFileA rejects FILE_APPEND_DATA with #87 (measured 2026-12-10;
// go-fork #28), and Go's syscall.Open append path removes GENERIC_WRITE and
// never seeks. The replacement is open/read-write, seek to end, write, close
// -- exact append semantics only because each line reopens (single writer; a
// long-lived shared handle would overwrite, and nothing here does that).
// Returns the failed stage so callers count open vs seek vs write vs close.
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
