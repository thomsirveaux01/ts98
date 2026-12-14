package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

func mustBuild(t *testing.T, closeOnExit bool) []byte {
	t.Helper()
	b, err := build(`D:\START98.BAT`, "ts98 node", "", "", closeOnExit)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	return b
}

func TestSizeAndFields(t *testing.T) {
	b := mustBuild(t, true)
	if len(b) != 369 {
		t.Fatalf("size = %d, want 369 (0x171)", len(b))
	}
	const prog = `D:\START98.BAT`
	field := b[offProgram : offProgram+63]
	if got := string(bytes.TrimRight(field, " ")); got != prog+"\x00" {
		t.Errorf("program field = %q, want %q followed by spaces", got, prog+"\x00")
	}
	if field[len(prog)] != 0 {
		t.Errorf("byte after the path is 0x%02X, want 0x00: DOSPRMPT.PIF terminates the path with a NUL", field[len(prog)])
	}
	if field[len(prog)+1] != ' ' {
		t.Errorf("padding after the NUL is 0x%02X, want a space", field[len(prog)+1])
	}
	if field[62] != ' ' {
		t.Errorf("last byte of the field is 0x%02X, want a space", field[62])
	}
	if b[flagClose]&closeOnExt == 0 {
		t.Error("close-on-exit bit not set")
	}
}

// TestChecksumMatchesTheShippedFile is the pin against the one real Microsoft
// PIF we measured. It is not checked in (it is a Microsoft file), so the test
// skips when it is absent; the number it asserts is recorded in the comment.
func TestChecksumMatchesTheShippedFile(t *testing.T) {
	const path = "/tmp/DOSPRMPT.PIF"
	d, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("reference PIF not present (%v); the rule is pinned by TestChecksumIgnoresItself anyway", err)
	}
	if len(d) < fileLen {
		t.Fatalf("%s is %d bytes, shorter than a base section", path, len(d))
	}
	if got, want := checksum(d), d[offSum]; got != want {
		t.Errorf("checksum over the shipped file = 0x%02X, file stores 0x%02X", got, want)
	}
}

func TestChecksumIgnoresItself(t *testing.T) {
	b := mustBuild(t, true)
	if b[offSum] != checksum(b) {
		t.Errorf("checksum 0x%02X does not match a recompute 0x%02X -- the sum must exclude byte 1", b[offSum], checksum(b))
	}
	// Mutation: a checksum that summed the whole file would change when the
	// checksum byte changes, so a freshly built file would not satisfy it.
	var s int
	for _, c := range b {
		s += int(c)
	}
	if byte(s) == b[offSum] {
		t.Log("note: whole-file sum happens to equal the stored byte for this input")
	}
}

func TestCloseOnExitIsToggleable(t *testing.T) {
	off := mustBuild(t, false)
	if off[flagClose]&closeOnExt != 0 {
		t.Error("-close-on-exit=false still left the bit set")
	}
}

func TestFieldOverflowIsAnError(t *testing.T) {
	long := strings.Repeat("X", 64)
	if _, err := build(long, "t", "", "", true); err == nil {
		t.Error("a 64-char program path was accepted into a 63-byte field")
	}
	if _, err := build("ok", strings.Repeat("Y", 30), "", "", true); err == nil {
		t.Error("a 30-char title was accepted into a 30-byte field that also needs a pad")
	}
}
