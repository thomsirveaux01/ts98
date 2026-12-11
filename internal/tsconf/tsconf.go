// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

// Package tsconf is the per-machine settings file, TS98.CFG -- the thing that
// makes `ts98 up` need no arguments.
//
// It is a separate package rather than code inside cmd/ts98 for one reason:
// cmd/ts98 is windows-only (netconf and console are build-constrained), so
// nothing in it can be tested on a dev machine. This file's failure mode is a
// node that comes up under the WRONG NAME and silently registers a second
// tailnet node, which is exactly the class of bug that costs a guest reboot to
// discover. So the parsing, the writing and the precedence live here, where
// tsconf_test.go can run them, and cmd/ts98 only reports the result.
//
// # WHY THIS FILE EXISTS AT ALL
//
// -hostname defaulted to "TS98-1" in BOTH setup and up, and nothing persisted
// the choice. So every command on a second or third node had to repeat
// `-hostname ts98-2`, and forgetting it did not fail -- it registered ANOTHER
// node under the first machine's name. A default that silently mislabels a node
// is worse than no default: it produced a tailnet full of TS98-1 entries and a
// launcher batch per machine, each carrying its own copy of the hostname, which
// is how "what do I run to start this" ended up with three answers.
//
// setup writes the file once; up reads it. Precedence is explicit flag, then
// this file, then the built-in default -- so an explicit flag still wins and
// every existing batch keeps working unchanged. The resolved value AND where it
// came from are printed on every start, because a hostname nobody can see is
// how the wrong node gets registered twice.
//
// # WHAT IS IN IT, AND WHAT IS NOT
//
// Identity and paths only: the hostname, the state directory, and the mask
// setup was asked for. The adapter's ADDRESS is deliberately not duplicated
// here -- the registry is the record of what the stack is configured with, and a
// second copy of it in a text file is a second thing to get out of date. Mask is
// recorded for a human to read; nothing reads it back.
//
// 8.3 name and CRLF lines: it lives beside the node key on a FAT volume, and a
// person opens it in Notepad on Windows 98, which does not understand a bare LF.
package tsconf

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// DefaultPath sits beside the state dir and off the C:\ root (standing rule:
// nothing on C:\ root).
const DefaultPath = "c:\\ts98\\ts98.cfg"

// The keys, lowercase on disk and lowercase on lookup.
const (
	Hostname = "hostname"
	State    = "state"
	Mask     = "mask"
)

// Config is the parsed file. A missing file is NOT an error: it means "nobody
// has chosen anything yet", which is the state of a machine before its first
// setup, and `up` must still run there.
type Config struct {
	Path   string
	Found  bool
	values map[string]string
}

// Load parses path. Any read error is treated as "no file" -- a settings file
// that cannot be read must not stop a node from starting; it costs the caller a
// printed note instead.
func Load(path string) *Config {
	c := &Config{Path: path, values: map[string]string{}}
	b, err := os.ReadFile(path)
	if err != nil {
		return c
	}
	c.Found = true
	c.parse(string(b))
	return c
}

func (c *Config) parse(s string) {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		// Both '#' and ';' -- ';' is what someone reaching for a batch-file habit
		// types, and a silently-parsed comment becomes a mystery key.
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		kv := strings.SplitN(line, "=", 2)
		if len(kv) != 2 {
			continue
		}
		c.values[strings.ToLower(strings.TrimSpace(kv[0]))] = strings.TrimSpace(kv[1])
	}
}

// Get returns "" when absent, and tolerates a nil receiver so a caller can pass
// the result of a load that never happened.
func (c *Config) Get(k string) string {
	if c == nil {
		return ""
	}
	return c.values[strings.ToLower(k)]
}

// Write creates the file fresh instead of overwriting it in place.
//
// NOT PARANOIA: on Win9x, O_TRUNC on an EXISTING file silently did nothing
// (go-fork #29 -- Go only calls Ftruncate when CreateFile reported
// ERROR_ALREADY_EXISTS, and on 9x that after-success last-error read is dead),
// so an "overwrite" that kept the old tail is a failure mode this project has
// already eaten. A settings file whose stale tail reappeared would silently
// re-apply an old hostname on the next boot. Delete-then-create does not depend
// on the fork fix and costs nothing.
func Write(path string, vals map[string]string) error {
	if d := filepath.Dir(path); d != "" && d != "." {
		if err := os.MkdirAll(d, 0o777); err != nil {
			return fmt.Errorf("mkdir %s: %w", d, err)
		}
	}
	// A missing file here is the normal case, so its error is ignored on
	// purpose; the create below is the one that has to work.
	_ = os.Remove(path)

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o666)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	var b strings.Builder
	b.WriteString("; ts98 per-machine settings. Written by `ts98 setup`.\r\n")
	b.WriteString("; `ts98 up` reads hostname and state from here, so it needs no\r\n")
	b.WriteString("; flags. The adapter's IP address is NOT stored here -- the\r\n")
	b.WriteString("; registry holds that. mask is recorded for reading only.\r\n")
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if vals[k] == "" {
			continue
		}
		b.WriteString(strings.ToLower(k) + "=" + vals[k] + "\r\n")
	}
	if _, err := f.WriteString(b.String()); err != nil {
		f.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	// FAT records a file's SIZE when the handle closes, so an un-closed file here
	// reads back as 0 bytes. Close is part of the write, not cleanup.
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	return nil
}

// FlagWasSet reports whether the flag was actually passed, as opposed to holding
// its default. Comparing the value against the default is NOT equivalent: a
// person who types `-hostname TS98-1` on the second machine means it, and that
// explicit intent has to outrank the file.
func FlagWasSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

// Resolve applies the precedence -- explicit flag, then the file, then the
// flag's own default -- and returns WHERE the value came from so the caller can
// print it. The source string is most of the point: an unexplained hostname is
// the bug this package exists to fix.
func Resolve(fs *flag.FlagSet, flagName, flagValue, cfgKey string, c *Config) (value, source string) {
	if FlagWasSet(fs, flagName) {
		return flagValue, "-" + flagName + " on the command line"
	}
	if v := c.Get(cfgKey); v != "" {
		return v, "from " + c.Path
	}
	return flagValue, "built-in default; run `ts98 setup` to record this machine's own"
}
