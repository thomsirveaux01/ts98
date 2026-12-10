// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

package ts98tun

// frame_test.go covers the ABI translation that dev_windows.go cannot be
// tested for: it runs on the build machine, with no driver and no guest.
//
// The test that matters most is TestSetFrameStaging. A draft of the client
// staged the outgoing Ethernet frame at byte 0 of the TS98_INJECT_RAW buffer
// and then filled in Len and Id, which are bytes 0..7 — overwriting the
// destination MAC and handing the kernel a frame shifted by 8 bytes, with a
// perfectly plausible length. Nothing downstream can tell that apart from a
// correct call: the IOCTL succeeds, the driver queues it, the stack drops it,
// and the guest shows silence. That is a one-line offset bug whose symptom is
// a dead tunnel, so it gets a test rather than a comment.

import (
	"bytes"
	"testing"
	"unsafe"
)

func TestSizePinsMatchDriver(t *testing.T) {
	// The var-block pins in frame.go are the compile-time check; these are the
	// runtime messages, so a mismatch says which struct and what it measured.
	cases := []struct {
		name string
		got  uintptr
		want int
	}{
		{"injectRaw", unsafe.Sizeof(injectRaw{}), 1544},
		{"frameOut", unsafe.Sizeof(frameOut{}), 1568},
		{"injectReq2", unsafe.Sizeof(injectReq2{}), 40},
		{"stats2", unsafe.Sizeof(stats2{}), 80},
		{"rawStats", unsafe.Sizeof(rawStats{}), 24},
	}
	for _, c := range cases {
		if int(c.got) != c.want {
			t.Errorf("sizeof %s = %d, driver says %d", c.name, c.got, c.want)
		}
	}
}

func TestIOCTLCodesMatchGuestLogs(t *testing.T) {
	cases := []struct {
		name string
		got  uint32
		want uint32
	}{
		{"INJECT_V2", iocInjectV2, 0x0022202C},
		{"STATS2", iocStats2, 0x00222034},
		{"SET_CAPTURE", iocSetCapture, 0x0022204C},
		{"READ_FRAME", iocReadFrame, 0x00222054},
		{"INJECT_RAW", iocInjectRaw, 0x0022205C},
		{"RAWSTATS", iocRawStats, 0x00222064},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s = 0x%08X, guest logs say 0x%08X", c.name, c.got, c.want)
		}
	}
}

func TestSetFrameStaging(t *testing.T) {
	var r injectRaw
	// Poison the header fields and the whole slot. If setFrame writes the frame
	// at byte 0, the Len/Id check below fails; if it fails to pad, the stale-
	// byte check fails. Both were live defects, not hypotheticals.
	r.Len = 0xDEADBEEF
	r.ID = 0xFEEDFACE
	for i := range r.Data {
		r.Data[i] = 0xAA
	}

	payload := bytes.Repeat([]byte{0x5A}, 100) // a 100-byte "IP packet"
	n, ok := r.setFrame(payload, StationMAC, PeerMAC)
	if !ok {
		t.Fatalf("setFrame rejected a legal 100-byte packet")
	}
	if n != 114 {
		t.Errorf("frame length = %d, want 14+100", n)
	}
	if r.Len != 0xDEADBEEF || r.ID != 0xFEEDFACE {
		t.Errorf("setFrame touched the header: Len=%08X Id=%08X (the caller sets those)",
			r.Len, r.ID)
	}

	// The frame must live in Data, i.e. at byte 8 of the parameter block.
	frame := r.Data[:n]
	if !bytes.Equal(frame[0:6], StationMAC[:]) {
		t.Errorf("dst MAC = %x, want %x", frame[0:6], StationMAC)
	}
	if !bytes.Equal(frame[6:12], PeerMAC[:]) {
		t.Errorf("src MAC = %x, want %x", frame[6:12], PeerMAC)
	}
	if et := uint16(frame[12])<<8 | uint16(frame[13]); et != 0x0800 {
		t.Errorf("ethertype = 0x%04X, want 0x0800", et)
	}
	if !bytes.Equal(frame[ethHeader:n], payload) {
		t.Errorf("payload not staged intact at Data[%d:]", ethHeader)
	}
	// And the driver must be told to read exactly 8+n bytes: the header plus the
	// frame, no more. This is the expression the IOCTL passes as InBufferSize.
	inLen := injectRawDataOffset + n
	if inLen != 122 {
		t.Errorf("ioctl input length = %d, want 8+114", inLen)
	}
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&r)), unsafe.Sizeof(r))
	if got := buf[injectRawDataOffset : injectRawDataOffset+ethHeader]; !bytes.Equal(got[:6], StationMAC[:]) {
		t.Errorf("bytes at DataOffset are not the dst MAC — frame is staged at the wrong offset")
	}
	if got := buf[0:8]; got[0] != 0xEF || got[7] != 0xFE {
		t.Errorf("header bytes at 0..7 are not Len/Id: %x", got)
	}
}

func TestSetFramePadsToEthernetMinimum(t *testing.T) {
	var r injectRaw
	for i := range r.Data {
		r.Data[i] = 0xA5 // stale bytes from a previous, longer frame
	}
	payload := bytes.Repeat([]byte{0x11}, 20) // 14+20 = 34 < 60
	n, ok := r.setFrame(payload, StationMAC, PeerMAC)
	if !ok {
		t.Fatalf("setFrame rejected a legal 20-byte packet")
	}
	if n != rawMinLen {
		t.Errorf("frame length = %d, want the %d-byte Ethernet minimum", n, rawMinLen)
	}
	if !bytes.Equal(r.Data[ethHeader:ethHeader+20], payload) {
		t.Error("payload corrupted")
	}
	for i := ethHeader + 20; i < n; i++ {
		if r.Data[i] != 0 {
			t.Fatalf("pad byte %d is 0x%02X, not 0 — stale bytes would travel as payload", i, r.Data[i])
		}
	}
}

func TestSetFrameRejects(t *testing.T) {
	var r injectRaw
	if _, ok := r.setFrame(nil, StationMAC, PeerMAC); ok {
		t.Error("empty payload accepted")
	}
	if _, ok := r.setFrame(make([]byte, 0), StationMAC, PeerMAC); ok {
		t.Error("zero-length payload accepted")
	}
	if _, ok := r.setFrame(make([]byte, rawFrameLen-ethHeader+1), StationMAC, PeerMAC); ok {
		t.Error("oversized payload accepted")
	}
	// Exactly full is legal: 14 + 1522 = 1536 = TS98_RAW_FRAME.
	if n, ok := r.setFrame(make([]byte, rawFrameLen-ethHeader), StationMAC, PeerMAC); !ok || n != rawFrameLen {
		t.Errorf("full-MTU payload: n=%d ok=%v, want %d true", n, ok, rawFrameLen)
	}
}

func TestParseARP(t *testing.T) {
	// The 60-byte frame the driver's mode-12 builder produces, laid out by hand
	// from ts98min.c Ts98ArpAt so the parser is checked against the driver's
	// offsets rather than against this file's own assumptions.
	f := make([]byte, rawMinLen)
	copy(f[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(f[6:12], PeerMAC[:])
	f[12], f[13] = 0x08, 0x06
	f[14], f[15] = 0x00, 0x01 // htype ethernet
	f[16], f[17] = 0x08, 0x00 // ptype ipv4
	f[18], f[19] = 6, 4
	f[20], f[21] = 0x00, 0x02 // oper: reply
	copy(f[22:28], PeerMAC[:])
	copy(f[28:32], []byte{100, 64, 1, 2}) // sender IP = the peer
	copy(f[32:38], StationMAC[:])
	copy(f[38:42], []byte{100, 64, 1, 1}) // target IP = ours

	v, ok := parseARP(f)
	if !ok {
		t.Fatalf("parseARP rejected a valid ARP frame")
	}
	if v.op != 2 {
		t.Errorf("op = %d, want 2", v.op)
	}
	if v.senderIP != [4]byte{100, 64, 1, 2} {
		t.Errorf("senderIP = %v, want the peer", v.senderIP)
	}
	if v.targetIP != [4]byte{100, 64, 1, 1} {
		t.Errorf("targetIP = %v, want ours", v.targetIP)
	}

	// A frame that is merely long enough but is not ARP must be rejected — the
	// IP case especially, since that is the frame that arrives every packet.
	ip := make([]byte, 60)
	putEthHeader(ip, StationMAC, PeerMAC, 0x0800)
	ip[14] = 0x45
	if _, ok := parseARP(ip); ok {
		t.Error("parseARP accepted an IPv4 frame")
	}
	if _, ok := parseARP(f[:41]); ok {
		t.Error("parseARP accepted a truncated ARP frame")
	}
}

func TestIsIPv4(t *testing.T) {
	if !isIPv4([]byte{0x45, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) {
		t.Error("valid IPv4 header rejected")
	}
	if isIPv4(make([]byte, 20)) {
		t.Error("zero-filled slot accepted as IPv4 — a stale ring slot would be read as a packet")
	}
	if isIPv4([]byte{0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}) {
		t.Error("IPv6 accepted")
	}
	if isIPv4(make([]byte, 19)) {
		t.Error("short slice accepted")
	}
}
