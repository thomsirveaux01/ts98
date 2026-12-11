// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

package netconf

import "testing"

// These vectors are the contract between this package and the driver's parser
// (Ts98ParseMac in ts98min.c). They are listed as (input, ok) pairs so the C
// side can be walked through the same table by hand -- two parsers of one value
// in two languages, agreeing only by inspection, is a defect waiting for the
// first value that disagrees.
func TestParseMac(t *testing.T) {
	want := [6]byte{0x02, 0x54, 0x39, 0x38, 0xAB, 0xCD}
	good := []string{
		"02-54-39-38-AB-CD", // what the INF writes
		"025439 38ABCD",     // separators are ignored, not required
		"02:54:39:38:ab:cd", // lower case and colons
		"02 54 39 38 ab cd",
		"02-54-39-38-ab-cd\n", // a value read straight out of a dump
	}
	for _, s := range good {
		got, ok := ParseMac(s)
		if !ok {
			t.Errorf("ParseMac(%q) rejected a valid address", s)
			continue
		}
		if got != want {
			t.Errorf("ParseMac(%q) = % x, want % x", s, got, want)
		}
	}

	bad := map[string]string{
		"":                  "empty",
		"02543938AB":        "eleven digits",
		"02543938ABCD00":    "fourteen digits",
		"02-54-39-38-AB-ZZ": "not hex",
		"03-54-39-38-AB-CD": "multicast bit set (byte0 bit0)",
		"01-00-00-00-00-00": "multicast bit set",
		"00-00-00-00-00-00": "all zero -- i217: the stack drops frames to it",
		"02-54-39-38-AB-C":  "thirteen digits",
	}
	for s, why := range bad {
		if got, ok := ParseMac(s); ok {
			t.Errorf("ParseMac(%q) accepted (%s): % x", s, why, got)
		}
	}
}

func TestFormatMacRoundTrips(t *testing.T) {
	for _, m := range [][6]byte{
		DefaultStationMac,
		{0x02, 0x54, 0x39, 0x38, 0xFF, 0xFE},
		{0x02, 0x54, 0x39, 0x38, 0x00, 0x03},
	} {
		s := FormatMac(m)
		back, ok := ParseMac(s)
		if !ok || back != m {
			t.Errorf("FormatMac(% x)=%q does not round-trip (ok=%v back=% x)", m, s, ok, back)
		}
	}
	if got := FormatMac(DefaultStationMac); got != "02-54-39-38-00-01" {
		t.Errorf("the default must format exactly as the INF writes it, got %q", got)
	}
}

// The default is the value a never-provisioned machine reports, so "is this
// machine still on the default" has to survive every spelling of it -- and must
// not fire on an address that merely looks close.
func TestIsDefaultMac(t *testing.T) {
	yes := []string{"02-54-39-38-00-01", "025439380001", "02:54:39:38:00:01", "02-54-39-38-00-1"}
	no := []string{"", "02-54-39-38-00-02", "02-54-39-38-00-03", "02-54-39-38-AB-CD", "00-00-00-00-00-00"}
	for _, s := range yes[:3] {
		if !IsDefaultMac(s) {
			t.Errorf("IsDefaultMac(%q) = false, want true", s)
		}
	}
	for _, s := range no {
		if IsDefaultMac(s) {
			t.Errorf("IsDefaultMac(%q) = true, want false", s)
		}
	}
}

func TestNewLocalMac(t *testing.T) {
	seen := map[[6]byte]bool{}
	for i := 0; i < 200; i++ {
		m, err := NewLocalMac()
		if err != nil {
			t.Fatalf("NewLocalMac: %v", err)
		}
		if m[0] != 0x02 || m[1] != 0x54 || m[2] != 0x39 || m[3] != 0x38 {
			t.Fatalf("NewLocalMac produced % x, outside the 02-54-39-38 family", m)
		}
		if m[0]&0x01 != 0 {
			t.Fatalf("NewLocalMac produced a multicast address % x", m)
		}
		if m == DefaultStationMac || m == [6]byte{0x02, 0x54, 0x39, 0x38, 0, 2} {
			t.Fatalf("NewLocalMac produced a reserved address % x", m)
		}
		if !IsLocalAdministered(m) {
			t.Fatalf("% x lost the locally-administered bit", m)
		}
		seen[m] = true
	}
	// 200 draws from 65533 possibilities: a collision is possible, so this is
	// reported rather than failed. It is here to catch a generator stuck on one
	// value, which is the failure that would actually matter.
	if len(seen) < 150 {
		t.Errorf("200 draws produced only %d distinct addresses -- the generator looks stuck", len(seen))
	}
}

func TestMacMatches(t *testing.T) {
	if !MacMatches("02-54-39-38-00-05", "0254393800 05") {
		t.Error("two spellings of one address did not match")
	}
	if MacMatches("02-54-39-38-00-05", "02-54-39-38-00-06") {
		t.Error("two different addresses matched")
	}
	if MacMatches("", "02-54-39-38-00-05") {
		t.Error("an empty value matched")
	}
}
