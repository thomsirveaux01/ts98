// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

package spawn

import "testing"

// Quote is pure and lives in its own build-tag-free file, so these run on the
// host. Everything else in this package only compiles for Windows.
func TestQuote(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", `""`},
		{`C:\WINDOWS\COMMAND.COM`, `C:\WINDOWS\COMMAND.COM`},
		{`--hostname`, `--hostname`},
		{`c:\ts98`, `c:\ts98`},
		{`hello world`, `"hello world"`},
		{`a	b`, `"a	b"`},
		// A backslash run before a quote is emitted as-is plus nothing: 2n
		// backslashes followed by " parses as n backslashes and a literal quote,
		// which is exactly the input. Doubling would change the value.
		{`a"b`, `"a\"b"`},
		{`a\"b`, `"a\\"b"`},
		{`trailing\`, `trailing\`},
		{`q"`, `"q\""`},
	}
	for _, c := range cases {
		if got := Quote(c.in); got != c.want {
			t.Errorf("Quote(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestCommandLine(t *testing.T) {
	c := Cmd{
		Path: `C:\PROGRA~1\TS98\TS98.EXE`,
		Args: []string{"status", "--json"},
	}
	want := `C:\PROGRA~1\TS98\TS98.EXE status --json`
	if got := c.CommandLine(); got != want {
		t.Errorf("CommandLine() = %q, want %q", got, want)
	}

	c2 := Cmd{Path: `C:\TS98\TS98.EXE`, Args: []string{`--state`, `c:\my ts98 dir`}}
	want2 := `C:\TS98\TS98.EXE --state "c:\my ts98 dir"`
	if got := c2.CommandLine(); got != want2 {
		t.Errorf("CommandLine() = %q, want %q", got, want2)
	}
}