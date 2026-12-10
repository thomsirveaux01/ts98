package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The point of these tests is narrow: a report that cannot reach its file must
// SAY SO. Every line here exists because the opposite behaviour shipped and
// cost a night of reading screenshots (docs/20 §10.22).

func TestWritesFileWhenItCan(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.txt")
	l := New(p)
	l.F("one %d", 1)
	l.F("two %d", 2)
	if l.FileFailed() {
		t.Fatalf("unexpected failure: %s", l.Summary())
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !strings.Contains(string(b), "one 1\r\n") || !strings.Contains(string(b), "two 2\r\n") {
		t.Errorf("file contents %q, want both lines CRLF-terminated", string(b))
	}
	if !strings.HasSuffix(string(b), "\r\n") {
		t.Errorf("file does not end CRLF: %q", string(b))
	}
	if s := l.Summary(); !strings.Contains(s, "lines=2 ok") {
		t.Errorf("Summary %q, want lines=2 ok", s)
	}
}

// The regression itself: a path that cannot exist must be reported, not
// swallowed. This is exactly what os.OpenFile returns on the guest when the
// create fails, and the old code returned silently on it.
func TestReportsUnwritablePath(t *testing.T) {
	p := filepath.Join(t.TempDir(), "no-such-dir", "r.txt")
	l := New(p)
	l.F("hello")
	if !l.FileFailed() {
		t.Fatalf("FileFailed() false for an unwritable path; Summary=%s", l.Summary())
	}
	if l.openErrs != 1 {
		t.Errorf("openErrs=%d, want 1", l.openErrs)
	}
	s := l.Summary()
	if !strings.Contains(s, "FAILED") || !strings.Contains(s, "open=1") {
		t.Errorf("Summary %q must name the failure", s)
	}
	if l.lastErr == "" || !strings.Contains(l.lastErr, "open:") {
		t.Errorf("lastErr=%q, want an open: error", l.lastErr)
	}
}

func TestStdoutOnlyIsNotAFailure(t *testing.T) {
	l := New("")
	l.F("no file configured")
	if l.FileFailed() {
		t.Errorf("stdout-only mode must not report failure: %s", l.Summary())
	}
	if !strings.Contains(l.Summary(), "none") {
		t.Errorf("Summary %q, want it to say none", l.Summary())
	}
}
