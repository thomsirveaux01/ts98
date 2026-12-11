// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

package tsconf

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteThenLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ts98.cfg")
	in := map[string]string{Hostname: "ts98-dev", State: `c:\ts98\state`, Mask: "255.192.0.0"}
	if err := Write(p, in); err != nil {
		t.Fatalf("Write: %v", err)
	}
	c := Load(p)
	if !c.Found {
		t.Fatalf("loaded file reports Found=false")
	}
	for k, want := range in {
		if got := c.Get(k); got != want {
			t.Errorf("Get(%q) = %q, want %q", k, got, want)
		}
	}
	// CRLF, because Notepad on Windows 98 does not understand a bare LF.
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("re-read: %v", err)
	}
	if !strings.Contains(string(raw), "\r\n") {
		t.Errorf("file has no CRLF line endings:\n%s", raw)
	}
	if strings.Contains(string(raw), "\n") && strings.Count(string(raw), "\n") != strings.Count(string(raw), "\r\n") {
		t.Errorf("file mixes bare LF into a CRLF file")
	}
}

func TestLoadParsesMessyFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ts98.cfg")
	body := "; a batch-style comment\r\n" +
		"# and a shell-style one\r\n" +
		"\r\n" +
		"  HOSTNAME  =  ts98-2  \r\n" +
		"state=c:\\ts98\\state\r\n" +
		"this line has no equals sign\r\n" +
		"mask=255.192.0.0\r\n"
	if err := os.WriteFile(p, []byte(body), 0o666); err != nil {
		t.Fatal(err)
	}
	c := Load(p)
	// Keys are case-insensitive and values are trimmed.
	if got := c.Get(Hostname); got != "ts98-2" {
		t.Errorf("Get(hostname) = %q, want %q", got, "ts98-2")
	}
	if got := c.Get("MASK"); got != "255.192.0.0" {
		t.Errorf("case-insensitive lookup = %q", got)
	}
	// NEGATIVE CONTROLS: these must NOT have become keys. A parser that only
	// skipped '#' would invent a key from the ';' comment, and one that did not
	// check for '=' would invent one from the junk line.
	for _, bad := range []string{"; a batch-style comment", "this line has no equals sign"} {
		k := strings.ToLower(strings.TrimSpace(bad))
		if v := c.Get(k); v != "" {
			t.Errorf("junk line became a key: %q = %q", k, v)
		}
	}
	// The sample has exactly three real keys: hostname, state, mask.
	if len(c.values) != 3 {
		t.Errorf("parsed %d keys (%v), want exactly 3", len(c.values), c.values)
	}
}

// A missing file is the state of a machine before its first setup. `up` has to
// still run there, so this must not be an error and must not panic.
func TestLoadMissingFile(t *testing.T) {
	c := Load(filepath.Join(t.TempDir(), "does-not-exist.cfg"))
	if c.Found {
		t.Errorf("Found=true for a file that does not exist")
	}
	if got := c.Get(Hostname); got != "" {
		t.Errorf("Get on a missing file = %q, want empty", got)
	}
	// A nil *Config is also legal, because Resolve takes whatever Load returned.
	var nilCfg *Config
	if got := nilCfg.Get(Hostname); got != "" {
		t.Errorf("Get on nil Config = %q, want empty", got)
	}
}

// The bug this exists to prevent: an "overwrite" that leaves the old tail
// behind. On Win9x that is what O_TRUNC did (go-fork #29), and a settings file
// with a stale tail re-appears as an old hostname on the next boot.
func TestWriteReplacesCompletely(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ts98.cfg")
	stale := strings.Repeat("hostname=TS98-1\r\n", 1) +
		"state=c:\\ts98\\state\r\nmask=255.255.255.0\r\n" +
		strings.Repeat("junk=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n", 40)
	if err := os.WriteFile(p, []byte(stale), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := Write(p, map[string]string{Hostname: "ts98-dev"}); err != nil {
		t.Fatalf("Write over an existing file: %v", err)
	}
	c := Load(p)
	if got := c.Get(Hostname); got != "ts98-dev" {
		t.Errorf("hostname = %q, want ts98-dev", got)
	}
	// The keys the new write did not include must be GONE, not left behind.
	if got := c.Get(Mask); got != "" {
		t.Errorf("stale mask survived the rewrite: %q", got)
	}
	if got := c.Get("junk"); got != "" {
		t.Errorf("stale junk survived the rewrite: %q", got)
	}
	if got := c.Get(State); got != "" {
		t.Errorf("stale state survived the rewrite: %q", got)
	}
	if len(c.values) != 1 {
		t.Errorf("after rewrite there are %d keys (%v), want 1", len(c.values), c.values)
	}
}

func TestWriteCreatesParentDir(t *testing.T) {
	p := filepath.Join(t.TempDir(), "nested", "deeper", "ts98.cfg")
	if err := Write(p, map[string]string{Hostname: "ts98-3"}); err != nil {
		t.Fatalf("Write into a missing directory: %v", err)
	}
	if got := Load(p).Get(Hostname); got != "ts98-3" {
		t.Errorf("hostname = %q, want ts98-3", got)
	}
}

func TestFlagWasSet(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	host := fs.String("hostname", "TS98-1", "")
	if FlagWasSet(fs, "hostname") {
		t.Errorf("unset flag reported as set")
	}
	if err := fs.Parse([]string{"-hostname", "TS98-1"}); err != nil {
		t.Fatal(err)
	}
	// The subtle case, and the reason this is not `*host != default`: a flag
	// passed with the SAME value as the default is still an explicit instruction
	// and must outrank the settings file.
	if !FlagWasSet(fs, "hostname") {
		t.Errorf("flag explicitly set to the default value reported as unset (value %q)", *host)
	}
}

func TestResolvePrecedence(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ts98.cfg")
	if err := Write(p, map[string]string{Hostname: "ts98-from-file"}); err != nil {
		t.Fatal(err)
	}
	cfg := Load(p)

	tests := []struct {
		name    string
		argv    []string
		wantVal string
		wantSrc string
		flagDef string
	}{
		{"no flag, file present -> file", nil, "ts98-from-file", "from ", "TS98-1"},
		{"flag given, file present -> flag", []string{"-hostname", "explicit"}, "explicit", "-hostname on the command line", "TS98-1"},
		{"flag equal to default still wins", []string{"-hostname", "TS98-1"}, "TS98-1", "-hostname on the command line", "TS98-1"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("t", flag.ContinueOnError)
			v := fs.String("hostname", tc.flagDef, "")
			if err := fs.Parse(tc.argv); err != nil {
				t.Fatal(err)
			}
			got, src := Resolve(fs, "hostname", *v, Hostname, cfg)
			if got != tc.wantVal {
				t.Errorf("value = %q, want %q", got, tc.wantVal)
			}
			if !strings.HasPrefix(src, tc.wantSrc) {
				t.Errorf("source = %q, want prefix %q", src, tc.wantSrc)
			}
		})
	}

	// Neither flag nor file -> the default, and the source says so out loud.
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	v := fs.String("hostname", "TS98-1", "")
	if err := fs.Parse(nil); err != nil {
		t.Fatal(err)
	}
	got, src := Resolve(fs, "hostname", *v, Hostname, Load(filepath.Join(t.TempDir(), "absent.cfg")))
	if got != "TS98-1" {
		t.Errorf("value = %q, want the default", got)
	}
	if !strings.Contains(src, "built-in default") {
		t.Errorf("source = %q; a default must be announced, not silent", src)
	}
	// And a nil Config must not panic.
	if got, _ := Resolve(fs, "hostname", *v, Hostname, nil); got != "TS98-1" {
		t.Errorf("Resolve with nil Config = %q", got)
	}
}
