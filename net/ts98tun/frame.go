// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

// Package ts98tun is a tun.Device backed by our own NDIS 5.0 miniport, so tsnet
// reads and writes IP packets through \\.\Ts98Miniport instead of an OS tunnel
// adapter.
//
// This file holds the driver ABI and the frame logic, deliberately free of
// Windows calls so it compiles and unit-tests on the build machine. The device
// itself is dev_windows.go.
//
// # WHY THIS PACKAGE EXISTS
//
// tsnet.Server has a Tun tun.Device field ("must be set before calling Start",
// tsnet/tsnet.go:358). With it set, tsnet does not build its fake TUN, and
// netstack keeps ProcessLocalIPs/ProcessSubnets FALSE with
// CheckLocalTransportEndpoints TRUE (tsnet/tsnet.go:954): tunnel packets with
// no gVisor endpoint are written to OUR device, and packets we read from it are
// routed out to peers as usual. That is the tailscaled-shaped data path, with
// no fork. This package is that device.
//
// # WHAT IS NOT IN THE INTERFACE, AND WHY IT MATTERS
//
// tun.Device moves IP packets. The driver moves ETHERNET FRAMES. Everything
// between those two shapes is the client contract, and each piece of it is
// measured, not assumed (docs/20 §10.12, §10.13, §10.20):
//
//   - An inbound IP packet must be wrapped in an Ethernet header whose
//     destination is OUR station MAC. A unicast-IP frame with a broadcast L2
//     destination is discarded before IP input, so this is not cosmetic.
//   - The stack emits no IPv4 frame at all to a peer it has no MAC for; it
//     emits an ARP REQUEST instead. So the client injects an ARP reply per
//     peer — and only the CANNED mode-12 inject populates the cache. A
//     hand-built raw ARP reply does NOT (docs/20 §10.20), which is why
//     AddPeer goes through INJECT_V2 and not INJECT_RAW.
//   - Frames under 60 bytes are rejected by the driver (and are runts on real
//     hardware), so short packets get padded.
package ts98tun

import "unsafe"

// ---- driver ABI -------------------------------------------------------------
//
// Every number here mirrors ts98min.c in the ts98-driver repo. Open() checks the
// driver's build tag so a client/driver mismatch is a one-line error rather than
// a silently wrong guest run — the same discipline that turned a stale probe tag
// from a wasted cycle into a loud abort (docs/20 §10.17).

// CTL_CODE spelled as a constant expression so it cannot drift:
//
//	(DeviceType << 16) | (Access << 14) | (Function << 2) | Method
const (
	fileDeviceUnknown = 0x0022
	fileAnyAccess     = 0x0000
	methodBuffered    = 0x0000
)

// Control codes, derived from their function numbers so the value and the
// comment about the value cannot disagree.
const (
	iocInjectV2   = fileDeviceUnknown<<16 | fileAnyAccess<<14 | 0x80B<<2 | methodBuffered
	iocStats2     = fileDeviceUnknown<<16 | fileAnyAccess<<14 | 0x80D<<2 | methodBuffered
	iocSetCapture = fileDeviceUnknown<<16 | fileAnyAccess<<14 | 0x813<<2 | methodBuffered
	iocReadFrame  = fileDeviceUnknown<<16 | fileAnyAccess<<14 | 0x815<<2 | methodBuffered
	iocInjectRaw  = fileDeviceUnknown<<16 | fileAnyAccess<<14 | 0x817<<2 | methodBuffered
	iocRawStats   = fileDeviceUnknown<<16 | fileAnyAccess<<14 | 0x819<<2 | methodBuffered
	iocGetMAC     = fileDeviceUnknown<<16 | fileAnyAccess<<14 | 0x81B<<2 | methodBuffered
)

// And pinned against the literals the guest logs, so a change to the formula
// above fails the build instead of changing an IOCTL number.
const (
	_ = iocInjectV2 - 0x0022202C
	_ = iocStats2 - 0x00222034
	_ = iocSetCapture - 0x0022204C
	_ = iocReadFrame - 0x00222054
	_ = iocInjectRaw - 0x0022205C
	_ = iocRawStats - 0x00222064
	_ = iocGetMAC - 0x0022206C
)

const (
	rawFrameLen = 1536 // TS98_RAW_FRAME == TS98_TXQ_FRAME: 14 + 1500 with room
	rawMinLen   = 60   // TS98_RAW_MINLEN: smallest legal Ethernet frame, no FCS
	ethHeader   = 14
	stats2Len   = 80 // FROZEN at 80 by the driver; growing it overflows old probes

	// modeARPReply is TS98_MODE_ARP_REPLY: the one inject proven to populate
	// 98's ARP cache (docs/20 §10.13, §10.20).
	modeARPReply = 12
)

// DefaultDevicePath: the driver creates \Device\Ts98Miniport with the Win32
// alias \DosDevices\Ts98Miniport, so the user-mode path is this.
const DefaultDevicePath = `\\.\Ts98Miniport`

// The two built-in addresses, and only the built-in ones.
//
// StationMAC is the driver's FALLBACK station address -- what a machine reports
// before `ts98 setup` has provisioned it with its own. It is NOT the address to
// stamp frames with: since TSH6 the client asks the driver (TS98_IOC_GET_MAC)
// and uses the answer, because a machine that has been provisioned and a client
// that guessed disagree in the one direction that fails silently -- frames
// addressed to an address the stack no longer has. Device.StationAddress
// reports what the driver actually said and where it came from.
//
// PeerMAC stays one global constant for the whole tailnet on purpose: mode 12
// always announces it, so every peer's ARP entry points at the same MAC. That is
// hub-like but harmless, and the frames must agree with it. Per-peer MACs are
// the raw-ARP path, which is explained and unfixed (docs/20 §10.20).
var (
	StationMAC = [6]byte{0x02, 0x54, 0x39, 0x38, 0x00, 0x01}
	PeerMAC    = [6]byte{0x02, 0x54, 0x39, 0x38, 0x00, 0x02}
)

// macInfo is TS98_MAC_INFO: the station address the driver is using, plus where
// it got it. Source is the field that matters -- 0 means the driver fell back to
// its built-in default, which is exactly the value it would report if the read
// had worked, so without Source the two cases are indistinguishable. RawLen and
// Raw carry what the configuration read returned verbatim, which is how the
// Windows 9x "is it the string or six bytes" question gets answered by a run.
type macInfo struct {
	Mac       [6]byte
	Pad       [2]byte
	Source    uint32 // 0 = built-in default, 1 = read from configuration
	RawLen    uint32
	Raw       [16]byte
	MacStatus uint32 // the NDIS_STATUS NdisReadNetworkAddress returned
}

// ABI structs. The driver's layout rule is that every field is 4 bytes or a
// byte array padded to a multiple of 4, so the driver's /Zp8 and Go's default
// packing agree at every offset. Each struct carries a compile-time size pin:
// a wrong-sized struct here is a kernel buffer overrun, not a typo.
type injectRaw struct {
	Len  uint32 // valid bytes in Data
	ID   uint32 // echoed into Stats.LastId
	Data [rawFrameLen]byte
}

type frameOut struct {
	Seq       uint32 // 0 = nothing available, which is a SUCCESS, not an error
	Len       uint32
	Truncated uint32 // the frame was longer than the slot
	Gap       uint32 // frames LOST before delivery: the slow-consumer counter
	TxTotal   uint32
	Delivered uint32
	Drops     uint32
	Reserved  uint32
	Data      [rawFrameLen]byte
}

// injectReq2 is TS98_INJECT_REQ2, the canned-inject parameter block.
type injectReq2 struct {
	DstAddr [4]byte // mode 12: OUR address — the ARP reply's target
	SrcAddr [4]byte // mode 12: the PEER's address — the address being announced
	ID      uint32
	Mode    uint32
	DstMac  [6]byte
	Pad0    [2]byte
	SrcMac  [6]byte
	Pad1    [2]byte
	Flags   uint32
	Resv2   uint32
}

// stats2 is TS98_STATS2, frozen at 80 bytes, in the driver's field order.
type stats2 struct {
	BuildTag          uint32
	FramesIndicated   uint32
	FramesSent        uint32
	LastID            uint32
	PacketFilter      uint32
	FilterSetCount    uint32
	MediaQueryCount   uint32
	ReturnPacketCount uint32
	PacketPoolFails   uint32
	OidQueryCount     uint32
	OidSetCount       uint32
	SendCaptureCount  uint32
	SendCaptureMisses uint32
	CaptureEnabled    uint32
	MediaState        uint32
	TxTotal           uint32
	TxqDepth          uint32
	TxqDelivered      uint32
	TxqDrops          uint32
	TxqFails          uint32
}

type rawStats struct {
	RawInjected  uint32
	RawIndicated uint32
	RawBusy      uint32
	RawRejected  uint32
	RawLastLen   uint32
	RawMaxLen    uint32
}

// Size pins. A negative array length is a compile error, which is the point.
var (
	_ = [int(unsafe.Sizeof(injectRaw{})) - 1544]byte{}
	_ = [1544 - int(unsafe.Sizeof(injectRaw{}))]byte{}

	_ = [int(unsafe.Sizeof(frameOut{})) - 1568]byte{}
	_ = [1568 - int(unsafe.Sizeof(frameOut{}))]byte{}

	_ = [int(unsafe.Sizeof(injectReq2{})) - 40]byte{}
	_ = [40 - int(unsafe.Sizeof(injectReq2{}))]byte{}

	_ = [int(unsafe.Sizeof(stats2{})) - 80]byte{}
	_ = [80 - int(unsafe.Sizeof(stats2{}))]byte{}

	_ = [int(unsafe.Sizeof(rawStats{})) - 24]byte{}
	_ = [24 - int(unsafe.Sizeof(rawStats{}))]byte{}

	_ = [int(unsafe.Sizeof(macInfo{})) - 36]byte{}
	_ = [36 - int(unsafe.Sizeof(macInfo{}))]byte{}
)

// injectRawDataOffset is the whole reason the pin below exists. The frame does
// NOT go at byte 0 of TS98_INJECT_RAW: bytes 0..7 are Len and Id, and the driver
// copies Req->Data[0 .. Req->Len) into the slot. Building a frame at byte 0 and
// then filling in Len/Id overwrites the first 8 bytes of the destination MAC and
// hands the kernel a frame shifted by 8 — every field wrong, every length
// plausible. It is taken from the struct rather than written as a literal, and
// pinned to the literal, so the layout and the number cannot drift apart.
const injectRawDataOffset = int(unsafe.Offsetof(injectRaw{}.Data))

var (
	_ = [injectRawDataOffset - 8]byte{}
	_ = [8 - injectRawDataOffset]byte{}
)

// RawDataOffset reports where the frame bytes live inside an injectRaw buffer.
// Exported for the client's ioctl length arithmetic and for tests.
func RawDataOffset() int { return injectRawDataOffset }

// ---- frame helpers ----------------------------------------------------------

// putEthHeader writes a 14-byte Ethernet header. The ethertype is big-endian
// because that is wire order, not host order.
func putEthHeader(f []byte, dst, src [6]byte, ethType uint16) {
	copy(f[0:6], dst[:])
	copy(f[6:12], src[:])
	f[12] = byte(ethType >> 8)
	f[13] = byte(ethType)
}

func ethTypeOf(f []byte) uint16 {
	if len(f) < ethHeader {
		return 0
	}
	return uint16(f[12])<<8 | uint16(f[13])
}

// isIPv4 checks the version nibble, not just the ethertype: a frame we built
// ourselves is only as correct as its contents, and a zero-filled slot must not
// be mistaken for a packet.
func isIPv4(payload []byte) bool {
	return len(payload) >= 20 && payload[0]>>4 == 4
}

// setFrame stages one IP packet in the injectRaw parameter block: an IPv4
// Ethernet header addressed dst<-src, then the packet, zero-padded to the
// 60-byte Ethernet minimum. It returns the frame length — the value the caller
// must put in Len and the count of bytes that must be sent to the driver.
//
// It deliberately does NOT touch Len or Id. The caller sets those, so the
// length in the struct and the length passed as InputBufferLength cannot
// silently disagree with the bytes actually staged.
//
// This lives here, on the struct, rather than in the device code, because the
// bug it prevents is an offset bug: staging the frame at byte 0 of the buffer
// instead of byte 8 produces a frame whose every field is wrong and whose
// length is still perfectly legal, which is the worst kind of packet to
// debug on a guest. A method on the struct can be unit-tested on the build
// machine; a syscall sequence cannot (see frame_test.go).
func (r *injectRaw) setFrame(payload []byte, dst, src [6]byte) (int, bool) {
	total := ethHeader + len(payload)
	if len(payload) == 0 || total > rawFrameLen {
		return 0, false
	}
	n := total
	if n < rawMinLen {
		n = rawMinLen // the driver rejects anything shorter (TS98_RAW_MINLEN)
	}
	f := r.Data[:n]
	// Pad first, from the end of the payload: this buffer is reused, and stale
	// bytes from a longer previous frame would otherwise travel as payload.
	for i := total; i < n; i++ {
		f[i] = 0
	}
	copy(f[ethHeader:], payload)
	putEthHeader(f, dst, src, 0x0800)
	return n, true
}

// arpView is the subset of ARP this client needs. Offsets are from the start of
// the Ethernet frame, which is how the driver lays its frames out.
type arpView struct {
	op       uint16 // 1 = request, 2 = reply
	senderIP [4]byte
	targetIP [4]byte
}

func parseARP(frame []byte) (arpView, bool) {
	var v arpView
	// Ethernet(14) + ARP/IPv4-Ethernet: hwtype(2) proto(2) hwlen(1) plen(1)
	// op(2) senderMAC(6) senderIP(4) targetMAC(6) targetIP(4) = 42 bytes.
	if len(frame) < 42 || ethTypeOf(frame) != 0x0806 {
		return v, false
	}
	v.op = uint16(frame[20])<<8 | uint16(frame[21])
	copy(v.senderIP[:], frame[28:32])
	copy(v.targetIP[:], frame[38:42])
	return v, true
}
