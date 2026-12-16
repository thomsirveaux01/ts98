// Package uplog is the client's log writer: one line per call, file opened,
// written and CLOSED on every call, with an in-place size cap.
//
// Vendored verbatim from the ts98 repo (ts98/internal/uplog) so the daemon and
// the CLI log the same proven way; keep the two copies in sync when one changes.
//
// WHY NOT KEEP A HANDLE OPEN -- two measured reasons, both from the Win98 SE
// guest, both of which cost a debugging cycle:
//
//  1. Sharing. A handle held for the life of the process holds read+write, and
//     the sharing check is BIDIRECTIONAL: a reader that asks for "deny write" is
//     refused with ERROR_SHARING_VIOLATION because of what OUR handle already
//     holds. That is the measured `find /i c:\ts98\up.log` failure while `copy`
//     of the same path succeeds. It was never a missing FILE_SHARE_READ -- the
//     Go fork already passes it (rules.md, "up.log cannot be read by every
//     tool"). Nobody holds the file, so any tool can open it any way.
//  2. Size. FAT writes a file's size into its directory entry when the LAST
//     HANDLE CLOSES, so a log held open for hours reads back at the host as the
//     size as of the last close -- 281,178 recorded against 305,325 actually
//     written, measured live 2026-12-11. Closing every line keeps the directory
//     entry truthful, which is what makes a host-side read of the VHD a usable
//     proof channel with no copy-to-a-fresh-name ritual.
//
// WHY OPEN/SEEK/WRITE/CLOSE AND NOT O_APPEND: 98's CreateFileA rejects the
// FILE_APPEND_DATA access right with ERROR_INVALID_PARAMETER (#87), so an
// O_APPEND open fails outright and the file is never created (go-fork #28). The
// append primitive here is open + Seek(0, END). Single writer only.
//
// WHY TRUNCATE IN PLACE AND NOT ROTATE: rotation by rename needs MoveFileEx,
// which is a #120 ERROR_CALL_NOT_IMPLEMENTED W-stub on 9x (docs/18). A silent
// no-op rotation is worse than no rotation, because it looks configured.
//
// This package deliberately uses no Windows-specific API, so it compiles for any
// GOOS and its own tests run on the build machine. That is the point: the code
// under test is the code that ships to the guest.
package uplog

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

// DefaultMaxBytes is the cap the CLI uses unless told otherwise, and 0 means
// unlimited. The number is a size, not a rate guess: C: on these guests has
// 9.35 GB free and the busiest measured cadence is one diagnostic line every
// 5 s, so 4 MB is months of continuous running while staying small enough to
// read whole on a 300 MHz box.
const DefaultMaxBytes int64 = 4096 * 1024

// term is the line terminator. Windows text files, and command.com's `more` and
// `find` and Notepad all want CRLF; a bare LF log is unreadable in the last one.
const term = "\r\n"

var (
	mu   sync.Mutex
	dest string
	max  = DefaultMaxBytes
)

// SetDest points the writer at p and does NOT keep a handle open. The open here
// is only a writability probe, so a bad path is reported at startup instead of
// on the first line anyone tries to log.
func SetDest(p string) error {
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("%s: close after probe: %w", p, err)
	}
	mu.Lock()
	defer mu.Unlock()
	dest = p
	return nil
}

// Disable stops logging. Append is then a no-op. Safe to call more than once.
func Disable() {
	mu.Lock()
	defer mu.Unlock()
	dest = ""
}

// Dest reports the current path, "" when logging is off.
func Dest() string {
	mu.Lock()
	defer mu.Unlock()
	return dest
}

// SetMaxBytes sets the cap; 0 means unlimited.
func SetMaxBytes(n int64) {
	mu.Lock()
	defer mu.Unlock()
	max = n
}

// MaxBytes reports the current cap.
func MaxBytes() int64 {
	mu.Lock()
	defer mu.Unlock()
	return max
}

// Append writes one line, terminated, and closes the file. An empty dest makes
// it a no-op returning nil, so callers do not have to check whether logging is
// enabled.
//
// The mutex serialises whole lines. With one long-lived handle this did not
// matter (one Write per line); with open/seek/write/close per line, two
// goroutines could each seek to end and clobber each other's bytes. There IS a
// second writer in the client: the LocalAPI serve goroutine logs independently
// of the main one.
func Append(line string) error {
	mu.Lock()
	defer mu.Unlock()
	if dest == "" {
		return nil
	}
	data := []byte(line + term)
	err := appendLocked(dest, max, data)
	if err == nil || !retryableOpenErr(err) {
		return err
	}
	// A transient holder of the file (measured 2026-12-15: an orphaned file
	// channel handle made EVERY append fail with #32 for the life of the
	// daemon, blinding TS98D.LOG) gets a bounded retry instead of an instant
	// drop. The sleep holds mu, which is fine: this is the serialising lock
	// and the delay is sub-second by construction.
	for _, d := range retryBackoffs {
		time.Sleep(d)
		err = appendLocked(dest, max, data)
		if err == nil || !retryableOpenErr(err) {
			return err
		}
	}
	return err
}

// Win32 open-failure codes worth retrying: ERROR_SHARING_VIOLATION and
// ERROR_LOCK_VIOLATION. Both say "somebody holds this file right now", which
// is exactly the transient case; everything else (bad path, no space) is not.
const (
	errSharingViolation = syscall.Errno(32)
	errLockViolation    = syscall.Errno(33)
)

var retryBackoffs = [3]time.Duration{50 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond}

// retryableOpenErr classifies an appendLocked failure. The errno check is
// guarded to Windows because the numbers mean other things elsewhere; the
// string check covers the Go-98 fork, whose errno strings print as
// "winapi error #N" rather than the stock Win32 message text.
func retryableOpenErr(err error) bool {
	var errno syscall.Errno
	if errors.As(err, &errno) && runtime.GOOS == "windows" {
		return errno == errSharingViolation || errno == errLockViolation
	}
	s := err.Error()
	return strings.HasSuffix(s, "error #32") || strings.HasSuffix(s, "error #33")
}

// appendLocked does the work. Split out, and given dest/max as arguments rather
// than reading the globals, so the tests can drive it against a scratch file
// with a tiny cap without touching process state.
func appendLocked(p string, capBytes int64, data []byte) error {
	f, err := os.OpenFile(p, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	defer f.Close()

	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return fmt.Errorf("%s: seek to end: %w", p, err)
	}
	if capBytes > 0 && size+int64(len(data)) > capBytes {
		marker := []byte(fmt.Sprintf("--- log truncated at %d bytes, %s ---%s",
			size, time.Now().Format("2006-01-02 15:04:05"), term))
		if err := f.Truncate(0); err != nil {
			return fmt.Errorf("%s: truncate: %w", p, err)
		}
		// Re-seek explicitly. On Win9x the fork's Ftruncate emulation (fork#26)
		// RESTORES the file pointer to where it was, which here is the old end of
		// file, and writing there would re-extend the file just cut. Do not depend
		// on the pointer either way -- state it.
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return fmt.Errorf("%s: seek after truncate: %w", p, err)
		}
		if _, err := f.Write(marker); err != nil {
			return fmt.Errorf("%s: write marker: %w", p, err)
		}
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("%s: write: %w", p, err)
	}
	// The deferred Close is what commits the size to FAT. It is not decoration.
	return nil
}
