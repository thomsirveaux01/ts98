package uplog

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// These tests exercise the same code path the guest runs -- this package uses no
// Windows API, which is the whole reason it exists as a package. What they CANNOT
// prove from a build machine is the two Win32 behaviours that motivated the
// design (ERROR_SHARING_VIOLATION for a concurrent reader, and FAT writing size
// on close). Those are measured on the guest and recorded in rules.md; the
// portable half asserted here is "nothing is held open and the length on disk
// matches what we wrote", which is the property those two behaviours threaten.

func lines(t *testing.T, p string) []string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", p, err)
	}
	if len(b) == 0 {
		return nil
	}
	s := string(b)
	if !strings.HasSuffix(s, "\r\n") {
		t.Errorf("log does not end with CRLF; it ends with %q", s[len(s)-min(2, len(s)):])
	}
	return strings.Split(strings.TrimSuffix(s, "\r\n"), "\r\n")
}

func TestAppendCreatesAndAppendsInOrder(t *testing.T) {
	p := filepath.Join(t.TempDir(), "up.log")
	if err := SetDest(p); err != nil {
		t.Fatalf("SetDest: %v", err)
	}
	defer Disable()
	if Dest() != p {
		t.Fatalf("Dest() = %q, want %q", Dest(), p)
	}
	for i := 1; i <= 3; i++ {
		if err := Append(fmt.Sprintf("line %d", i)); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	got := lines(t, p)
	want := []string{"line 1", "line 2", "line 3"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("lines = %q, want %q", got, want)
	}
	// The length on disk must match what we wrote. On Windows this is exactly the
	// assertion a long-lived handle breaks (FAT writes size on close); here it
	// catches a writer that buffers instead of committing.
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if want := int64(len("line 1\r\nline 2\r\nline 3\r\n")); st.Size() != want {
		t.Errorf("size on disk = %d, want %d", st.Size(), want)
	}
}

func TestNothingIsHeldOpen(t *testing.T) {
	// If the writer kept a handle, this rename would fail on Windows. On unix a
	// rename succeeds regardless, so this is a smoke test here and a real test on
	// the guest -- which is why it also checks the stronger, portable half: the
	// file is readable with a plain exclusive-intent open and has the exact bytes.
	p := filepath.Join(t.TempDir(), "up.log")
	if err := SetDest(p); err != nil {
		t.Fatal(err)
	}
	defer Disable()
	if err := Append("held?"); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(p, p+".moved"); err != nil {
		t.Errorf("rename failed, which on Windows means a handle is still open: %v", err)
	}
	// The stronger, portable half: the bytes are all there, readable by a plain
	// open, with nothing buffered inside the writer.
	if got := string(mustRead(t, p+".moved")); got != "held?\r\n" {
		t.Errorf("contents = %q, want %q", got, "held?\r\n")
	}
}

func TestCapTruncatesInPlaceAndKeepsMarker(t *testing.T) {
	p := filepath.Join(t.TempDir(), "up.log")
	if err := SetDest(p); err != nil {
		t.Fatal(err)
	}
	defer Disable()
	const capBytes = 400
	SetMaxBytes(capBytes)

	// 200 lines of ~30 bytes is ~6 KB, fifteen times the cap.
	for i := 1; i <= 200; i++ {
		if err := Append(fmt.Sprintf("line %03d %s", i, strings.Repeat("x", 20))); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		// The invariant a cap must provide: bounded growth, checked every time
		// rather than only at the end, so a cap that only fires occasionally is
		// caught. Marker plus line is well under 400 here, so no overshoot is
		// expected.
		if st.Size() > capBytes {
			t.Fatalf("after line %d the log is %d bytes, over the %d cap", i, st.Size(), capBytes)
		}
	}

	got := lines(t, p)
	if len(got) < 2 {
		t.Fatalf("only %d lines survived; truncation lost everything", len(got))
	}
	if !strings.Contains(got[0], "log truncated at") {
		t.Errorf("first line = %q, want the truncation marker", got[0])
	}
	// Marker must say how much was dropped, or it is decoration.
	if !regexp.MustCompile(`at \d+ bytes`).MatchString(got[0]) {
		t.Errorf("marker does not report a byte count: %q", got[0])
	}
	// The newest line must be present: the point of truncating at the head.
	if got[len(got)-1] != fmt.Sprintf("line %03d %s", 200, strings.Repeat("x", 20)) {
		t.Errorf("last line = %q, want line 200", got[len(got)-1])
	}
	// Negative control: without truncation the file would be ~6 KB. Asserting the
	// size is small is what makes this test fail if the cap stops working.
	st, _ := os.Stat(p)
	if st.Size() > capBytes {
		t.Errorf("final size %d exceeds cap %d", st.Size(), capBytes)
	}
}

func TestCapBoundaryOffByOne(t *testing.T) {
	// Truncation fires on size+len > cap, so a line that lands EXACTLY on the cap
	// must be kept, and only the NEXT line may truncate. This is the case an `>=`
	// would silently eat, and it is the whole reason the comparison is written out
	// rather than tidied.
	p := filepath.Join(t.TempDir(), "up.log")
	if err := SetDest(p); err != nil {
		t.Fatal(err)
	}
	defer Disable()
	SetMaxBytes(12) // exactly one 10-byte line plus CRLF

	if err := Append("0123456789"); err != nil { // 0 + 12 == 12, not > 12 -> kept
		t.Fatal(err)
	}
	if got := lines(t, p); len(got) != 1 || got[0] != "0123456789" {
		t.Fatalf("a line that exactly fills the cap was dropped: %q", got)
	}

	// One more byte than fits: now it must truncate, write the marker, and keep
	// THIS line (the newest is the one worth having).
	if err := Append("x"); err != nil {
		t.Fatal(err)
	}
	got := lines(t, p)
	if len(got) < 2 {
		t.Fatalf("after overflow want marker + new line, got %q", got)
	}
	if !strings.Contains(got[0], "log truncated at 12 bytes") {
		t.Errorf("marker = %q, want it to name 12 bytes", got[0])
	}
	if got[len(got)-1] != "x" {
		t.Errorf("last line = %q, want the newest line %q", got[len(got)-1], "x")
	}
}

func TestCapZeroMeansUnlimited(t *testing.T) {
	p := filepath.Join(t.TempDir(), "up.log")
	if err := SetDest(p); err != nil {
		t.Fatal(err)
	}
	defer Disable()
	SetMaxBytes(0)
	body := strings.Repeat("y", 100)
	for i := 0; i < 200; i++ {
		if err := Append(body); err != nil {
			t.Fatal(err)
		}
	}
	st, _ := os.Stat(p)
	if want := int64(200 * (len(body) + 2)); st.Size() != want {
		t.Errorf("size = %d, want %d (unlimited)", st.Size(), want)
	}
	if strings.Contains(string(mustRead(t, p)), "truncated") {
		t.Error("cap 0 must never truncate")
	}
}

func TestDisabledIsANoop(t *testing.T) {
	Disable()
	if err := Append("nowhere"); err != nil {
		t.Errorf("Append with no dest = %v, want nil", err)
	}
	if Dest() != "" {
		t.Errorf("Dest() = %q, want empty", Dest())
	}
}

func TestSetDestRejectsUnwritablePath(t *testing.T) {
	Disable()
	bad := filepath.Join(t.TempDir(), "no-such-dir", "up.log")
	if err := SetDest(bad); err == nil {
		t.Fatalf("SetDest(%q) = nil, want an error naming the path", bad)
	} else if !strings.Contains(err.Error(), bad) {
		t.Errorf("error %q does not name the path -- a log failure with no path in it is undebuggable on a guest with no console", err)
	}
	if Dest() != "" {
		t.Errorf("a failed SetDest must leave logging off, got %q", Dest())
	}
}

func TestConcurrentAppendsKeepWholeLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "up.log")
	if err := SetDest(p); err != nil {
		t.Fatal(err)
	}
	defer Disable()
	SetMaxBytes(0) // unbounded so the cap cannot mask an interleaving bug

	const writers, per = 8, 40
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				// A long, writer-unique line: any interleaving shows up as a line
				// that is not exactly one writer's payload.
				if err := Append(fmt.Sprintf("w%d-%s", w, strings.Repeat(string(rune('A'+w)), 64))); err != nil {
					t.Errorf("Append: %v", err)
					return
				}
			}
		}(w)
	}
	wg.Wait()

	got := lines(t, p)
	if len(got) != writers*per {
		t.Fatalf("got %d lines, want %d", len(got), writers*per)
	}
	seen := map[string]int{}
	for _, l := range got {
		seen[l]++
		if n := strings.Count(l, "-"); n != 1 {
			t.Fatalf("line %q looks interleaved", l)
		}
	}
	if len(seen) != writers {
		t.Errorf("got %d distinct lines, want %d (one per writer); interleaving corrupts lines", len(seen), writers)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
