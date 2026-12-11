// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

// Station MAC address: parse, format, generate.
//
// This file carries NO build constraint on purpose. Everything else in this
// package is windows-only and therefore untestable on the host, and these rules
// are the SAME rules the driver applies to the same bytes (Ts98ParseMac in
// ts98min.c). One rule in two languages with only one of them testable is how
// the two drift apart, so the rule lives here where it can be tested and the
// driver's copy is checked against these vectors by hand.
//
// # THE FORM WINDOWS 9x USES
//
// The adapter's connection key holds
//
//	Class\Net\<NNNN>\NetworkAddress   REG_SZ   "02-54-39-38-00-01"
//
// a dashed string, not six raw bytes. Measured on the guest and written that way
// by the INF (%DefaultAddress), with LimitText 12 and UpperCase 1 on the
// Advanced page so a human types twelve hex digits.
//
// Whether NdisReadNetworkAddress hands a 9x miniport that string or a converted
// six-byte buffer is not documented anywhere we can find. The driver accepts
// both and reports which one arrived (TS98_MAC_INFO.Source/RawLen/Raw), so the
// first guest run answers that instead of a guess being written down as a fact.

package netconf

import (
	"crypto/rand"
	"fmt"
)

// DefaultStationMac is what the driver uses when nothing was configured -- and
// therefore, before per-machine provisioning, what EVERY ts98 machine used. Two
// machines on one LAN sharing a MAC is invisible while each is its own L2 island
// (the client strips and rebuilds L2 per guest) and wrong the moment they are
// not, which is why setup now provisions one per machine.
var DefaultStationMac = [6]byte{0x02, 0x54, 0x39, 0x38, 0x00, 0x01}

// macPrefix is the ts98 family: locally administered (bit 1 of byte 0), unicast
// (bit 0 clear), and recognisable in a capture.
var macPrefix = [4]byte{0x02, 0x54, 0x39, 0x38}

// reservedSuffix are the low two bytes already claimed by a built-in address:
// 00-00 (nothing), 00-01 (the driver default above) and 00-02 (the peer MAC the
// canned ARP path announces for every peer). A generated address that landed on
// one of these would collide with a value that means something else.
var reservedSuffix = map[uint16]bool{0x0000: true, 0x0001: true, 0x0002: true}

// FormatMac renders an address the way the INF and the registry store it:
// uppercase hex pairs joined by dashes.
func FormatMac(m [6]byte) string {
	return fmt.Sprintf("%02X-%02X-%02X-%02X-%02X-%02X",
		m[0], m[1], m[2], m[3], m[4], m[5])
}

// ParseMac accepts the forms this value actually appears in -- twelve hex
// digits with or without '-' / ':' / ' ' separators, either case -- and rejects
// what a station address can never be: a group address (bit 0 of byte 0) or all
// zero. Same rule and same rejections as the driver's parser.
func ParseMac(s string) ([6]byte, bool) {
	var m [6]byte
	digits, hi := 0, uint8(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '-' || c == ':' || c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == 0 {
			continue
		}
		var v uint8
		switch {
		case c >= '0' && c <= '9':
			v = c - '0'
		case c >= 'A' && c <= 'F':
			v = c - 'A' + 10
		case c >= 'a' && c <= 'f':
			v = c - 'a' + 10
		default:
			return m, false
		}
		if digits >= 12 {
			return m, false
		}
		if digits%2 == 0 {
			hi = v
		} else {
			m[digits/2] = hi<<4 | v
		}
		digits++
	}
	if digits != 12 {
		return m, false
	}
	if m[0]&0x01 != 0 {
		return m, false // multicast cannot be a station address
	}
	if m == [6]byte{} {
		return m, false
	}
	return m, true
}

// IsDefaultMac reports whether a stored value is still the built-in default,
// ignoring separators and case, so "02-54-39-38-00-01" and "025439380001" and
// "02:54:39:38:00:01" all read the same way.
func IsDefaultMac(s string) bool {
	m, ok := ParseMac(s)
	return ok && m == DefaultStationMac
}

// NewLocalMac generates an address in the ts98 family: 02-54-39-38-xx-xx with
// xx-xx from the system CSPRNG, re-rolled off the reserved suffixes above.
//
// Random rather than derived from something machine-flavoured (volume serial,
// hostname) because it does not have to be reproducible -- it only has to be
// written once and then survive, and the registry is where it survives. The
// derivation sources that would make it reproducible are all either W-form
// syscalls or already-unique-enough to be worth less than the code they cost.
func NewLocalMac() ([6]byte, error) {
	var m [6]byte
	for tries := 0; tries < 64; tries++ {
		var b [2]byte
		if _, err := rand.Read(b[:]); err != nil {
			return m, fmt.Errorf("no random bytes for a station address: %w", err)
		}
		copy(m[:4], macPrefix[:])
		m[4], m[5] = b[0], b[1]
		if !reservedSuffix[uint16(m[4])<<8|uint16(m[5])] {
			return m, nil
		}
	}
	return m, fmt.Errorf("every generated address landed on a reserved suffix")
}

// NormaliseMac rewrites any accepted spelling as the canonical dashed form, so
// a value typed into the Advanced page in lowercase without separators is
// comparable with one the INF wrote. Returns "" when s does not parse.
func NormaliseMac(s string) string {
	m, ok := ParseMac(s)
	if !ok {
		return ""
	}
	return FormatMac(m)
}

// MacMatches compares two spellings of an address.
func MacMatches(a, b string) bool {
	x, y := NormaliseMac(a), NormaliseMac(b)
	return x != "" && x == y
}

// IsLocalAdministered reports bit 1 of byte 0 -- set, the address is locally
// administered and carries no registered OUI; clear, the first three bytes are an
// vendor's. Everything this package generates sets it.
func IsLocalAdministered(m [6]byte) bool { return m[0]&0x02 != 0 }
