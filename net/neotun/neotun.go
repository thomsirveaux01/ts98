// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

package neotun

// neotun.go — a tun.Device backed by SoftEther's Neo9x virtual adapter.
//
// This is the Win98 SE path: instead of Wintun (Windows 7+), packet I/O goes
// through SoftEther's NDIS 5.0 miniport, which is the only virtual adapter
// proven to install and run on Windows 98 SE. The driver protocol is
// documented in docs/19-neo9x-virtual-adapter.md; the short version:
//
//	device   \\.\NEO_NEOADAPTER_VPN_DEVICE
//	SET_EVENT  0x80000000  in = DWORD event handle      (info = 4)
//	PUT_PACKET 0x80000004  in = 412236-byte ring        (info = 412236)
//	GET_PACKET 0x80000008  out= 412236-byte ring        (info = 412236)
//
// No IRP_MJ_READ/WRITE on the WIN9X build — do not use ReadFile/WriteFile.
// An unrecognised CTL_CODE returns SUCCESS having done nothing, so every call
// MUST validate IoStatus.Information; the BOOL is meaningless.
//
// Direction (docs/19 §11, read out of src/Neo/Neo.c):
//
//	GET_PACKET -> NeoRead()  "Read the packet data from the transmit packet
//	                          queue"  = frames the OS sent
//	PUT_PACKET -> NeoWrite() "Process the received packet"
//	                          = frames delivered up into the OS stack
//
// So the adapter is a two-ended virtual cable: the OS protocol stack on one
// end, us on the other. There is no external peer.
//
// The adapter is L2 (Ethernet). tstun speaks L3, so this shim adds/strips the
// 14-byte header (Neo.h: NEO_PACKET_HEADER_SIZE). Because it is L2, the OS
// ARPs for every on-link destination — see ProxyARP below.
//
// A tun.Device implementation does not belong inside tstun: importing tstun
// drags the entire crypto stack (fips140, AES-NI, ML-KEM, SHA-3) into any
// program that merely opens the adapter — huge, and full of SSE. This package
// imports only wireguard-go/tun, so a probe linking it stays small and free of
// crypto assembly. Measured 2026-12-07: reached through tailscale.com/net/tstun
// the same shim produced a 7.1 MB probe with 1047 SSE hits that died during
// package init on a Klamath, printing nothing at all.

import (
	"encoding/binary"
	"errors"
	"os"
	"syscall"
	"unsafe"

	"github.com/tailscale/wireguard-go/tun"
)

const (
	neoMaxExchange = 256
	neoSlotSize    = 4 + 1600
	neoRingSize    = 4 + 4 + neoSlotSize*(neoMaxExchange+1) // 412236
	neoEthLen      = 14
	neoMaxFrame    = 1600 // driver's NEO_MAX_PACKET_SIZE

	neoIOSetEvent = 0x80000000
	neoIOPut      = 0x80000004
	neoIOGet      = 0x80000008

	neoDevName = `\\.\NEO_NEOADAPTER_VPN_DEVICE`

	neoEtherARP = 0x0806
	neoEtherIP  = 0x0800

	// Byte-wise halves, because a constant 0x0806 does not fit in a byte.
	neoArpHi = 0x08
	neoArpLo = 0x06
)

var errNeoClosed = errors.New("neotun: device closed")

// Compile-time assertion: catch every missing method here rather than one per
// build. tsnet.Server.Tun is this exact interface.
var _ tun.Device = (*neoTUN)(nil)

// neoQueue is the (single) read queue.
type neoQueue struct{ d *neoTUN }

func (q *neoQueue) File() *os.File { return nil }

func (q *neoQueue) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	return q.d.read(slab, packets)
}

type neoTUN struct {
	h      uintptr
	evh    uintptr // Win32 event handle given to SET_EVENT (0 if none)
	put    []byte  // ring handed to the driver (OS-bound)
	get    []byte  // ring filled by the driver (OS-sent)
	getCur int     // next unread slot
	getN   int     // packets present in get
	closed chan struct{}
	ev     chan tun.Event
}

var (
	neoK32    = syscall.NewLazyDLL("kernel32.dll")
	neoPFile  = neoK32.NewProc("CreateFileA")
	neoPIoctl = neoK32.NewProc("DeviceIoControl")
	neoPEvent = neoK32.NewProc("CreateEventA")
	neoPWait  = neoK32.NewProc("WaitForSingleObject")
)

func neoCStr(s string) *byte {
	b := make([]byte, len(s)+1)
	copy(b, s)
	return &b[0]
}

// OpenNeo opens the Neo virtual adapter and registers an RX event.
func OpenNeo() (*neoTUN, error) {
	r1, _, er := syscall.SyscallN(neoPFile.Addr(),
		uintptr(unsafe.Pointer(neoCStr(neoDevName))), 0xC0000000,
		uintptr(0), uintptr(0), uintptr(3), uintptr(0), uintptr(0))
	if r1 == ^uintptr(0) {
		return nil, er
	}
	t := &neoTUN{
		h:      r1,
		put:    make([]byte, neoRingSize),
		get:    make([]byte, neoRingSize),
		closed: make(chan struct{}),
	}
	eh, _, _ := syscall.SyscallN(neoPEvent.Addr(),
		uintptr(0), uintptr(1), uintptr(0), uintptr(unsafe.Pointer(neoCStr("TSTUN_NEO"))))
	if eh != 0 {
		t.evh = eh
		in := make([]byte, 4)
		binary.LittleEndian.PutUint32(in, uint32(eh))
		if err := t.ioctl(neoIOSetEvent, in, nil, 4); err != nil {
			return nil, err
		}
	}
	return t, nil
}

// ioctl requires the documented IoStatus.Information back. A fall-through the
// driver's switch also returns TRUE, so the BOOL proves nothing.
func (t *neoTUN) ioctl(code uint32, in, out []byte, want uint32) error {
	var ret uint32
	var ip, op uintptr
	if len(in) > 0 {
		ip = uintptr(unsafe.Pointer(&in[0]))
	}
	if len(out) > 0 {
		op = uintptr(unsafe.Pointer(&out[0]))
	}
	r1, _, er := syscall.SyscallN(neoPIoctl.Addr(),
		t.h, uintptr(code), ip, uintptr(uint32(len(in))),
		op, uintptr(uint32(len(out))),
		uintptr(unsafe.Pointer(&ret)), uintptr(0))
	if r1 == 0 {
		return er
	}
	if ret != want {
		return errNeoClosed // placeholder: wrong information == handler did not run
	}
	return nil
}

func (t *neoTUN) fill() error {
	// GET_PACKET needs a non-empty input so SystemBuffer is allocated.
	return t.ioctl(neoIOGet, make([]byte, 4), t.get, neoRingSize)
}

func (t *neoTUN) flush() error {
	if binary.LittleEndian.Uint32(t.put[0:4]) == 0 {
		return nil
	}
	if err := t.ioctl(neoIOPut, t.put, nil, neoRingSize); err != nil {
		return err
	}
	binary.LittleEndian.PutUint32(t.put[0:4], 0)
	return nil
}

// refill performs one GET_PACKET and resets the cursor. It never blocks: the
// driver copies whatever is queued (possibly nothing) and returns.
func (t *neoTUN) refill() error {
	if err := t.fill(); err != nil {
		return err
	}
	t.getN = int(binary.LittleEndian.Uint32(t.get[0:4]))
	if t.getN > neoMaxExchange {
		t.getN = neoMaxExchange
	}
	t.getCur = 0
	return nil
}

// ---------------------------------------------------------------------------
// Proxy ARP
//
// The adapter is Ethernet, so Win98 will ARP for every destination it considers
// on-link — and with a 255.192.0.0 mask that is the whole 100.64.0.0/10 the
// tailnet lives in. Nothing used to answer, so the OS never sent a single real
// IP frame and the adapter looked dead. We answer for our own block and hand
// everything else up untouched.
//
// Win98 has no route.exe, so "one wide on-link mask + proxy ARP" is not a
// shortcut, it is the only shape available.
// ---------------------------------------------------------------------------

// NeoMAC is the hardware address this shim answers ARP with. Locally
// administered, unicast, and fixed so captures are readable.
var NeoMAC = [6]byte{0x02, 0x53, 0x98, 0x00, 0x00, 0x01}

var neoBroadcast = [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

// OnLink is the block this adapter claims: Tailscale's CGNAT range.
var OnLink = struct {
	Net  [4]byte
	Mask [4]byte
}{
	Net:  [4]byte{100, 64, 0, 0},
	Mask: [4]byte{255, 192, 0, 0},
}

// Counters, for probes and logs.
var (
	NeoArpSeen   int // well-formed ARP frames observed
	NeoArpRepl   int // replies we sent
	NeoFramesUp  int // non-ARP frames handed to the caller
	NeoFramesPut int // frames handed to the OS
)

// NeoOnARP, when set, is called for every well-formed ARP frame before the shim
// decides whether to answer it. For probes and captures; nil by default.
var NeoOnARP func(op uint16, senderIP, targetIP [4]byte, senderMAC [6]byte)

func neoInOnLink(ip [4]byte) bool {
	for i := range ip {
		if ip[i]&OnLink.Mask[i] != OnLink.Net[i] {
			return false
		}
	}
	return true
}

// putRaw queues one complete Ethernet frame toward the OS. Oversized frames
// are dropped silently, matching the driver's own send path.
func (t *neoTUN) putRaw(dst, src [6]byte, ethertype uint16, payload []byte) error {
	if neoEthLen+len(payload) > neoMaxFrame {
		return nil
	}
	cur := int(binary.LittleEndian.Uint32(t.put[0:4]))
	if cur >= neoMaxExchange {
		if err := t.flush(); err != nil {
			return err
		}
		cur = 0
	}
	slot := 8 + cur*neoSlotSize
	d := t.put[slot+4 : slot+4+neoEthLen+len(payload)]
	for j := range d {
		d[j] = 0
	}
	copy(d[0:6], dst[:])
	copy(d[6:12], src[:])
	d[12] = byte(ethertype >> 8)
	d[13] = byte(ethertype)
	copy(d[neoEthLen:], payload)
	binary.LittleEndian.PutUint32(t.put[slot:slot+4], uint32(neoEthLen+len(payload)))
	binary.LittleEndian.PutUint32(t.put[0:4], uint32(cur+1))
	NeoFramesPut++
	return nil
}

// handleARP consumes ARP frames. It returns true when the caller must NOT pass
// the frame up: ARP is not IP, and tstun has nothing to do with it.
//
// Requests for an address inside OnLink get a unicast reply naming that
// address, which is what makes the OS cache "tailnet IP -> our MAC" and start
// sending real frames.
func (t *neoTUN) handleARP(frame []byte) bool {
	if len(frame) < neoEthLen+2 {
		return false
	}
	if frame[12] != neoArpHi || frame[13] != neoArpLo {
		return false
	}
	// Any ARP is consumed here, even a malformed one.
	if len(frame) < neoEthLen+28 {
		return true
	}
	a := frame[neoEthLen:]
	if binary.BigEndian.Uint16(a[0:2]) != 1 { // htype Ethernet
		return true
	}
	if binary.BigEndian.Uint16(a[2:4]) != neoEtherIP { // ptype IPv4
		return true
	}
	if a[4] != 6 || a[5] != 4 { // hlen, plen
		return true
	}
	var target, senderIP [4]byte
	copy(target[:], a[24:28])
	copy(senderIP[:], a[14:18])
	var senderMAC [6]byte
	copy(senderMAC[:], a[8:14])
	op := binary.BigEndian.Uint16(a[6:8])
	NeoArpSeen++
	if NeoOnARP != nil {
		NeoOnARP(op, senderIP, target, senderMAC)
	}
	if op != 1 { // request only
		return true
	}
	if !neoInOnLink(target) {
		return true // not ours to answer
	}
	r := make([]byte, 28)
	binary.BigEndian.PutUint16(r[0:2], 1) // htype
	binary.BigEndian.PutUint16(r[2:4], neoEtherIP)
	r[4], r[5] = 6, 4
	binary.BigEndian.PutUint16(r[6:8], 2) // op: reply
	copy(r[8:14], NeoMAC[:])              // sender MAC = us
	copy(r[14:18], target[:])             // sender IP = the address they asked for
	copy(r[18:24], senderMAC[:])          // target MAC = the asker
	copy(r[24:28], senderIP[:])           // target IP = the asker
	if err := t.putRaw(senderMAC, NeoMAC, neoEtherARP, r); err == nil {
		NeoArpRepl++
	}
	return true
}

// read drains the driver ring into the caller's slab, stripping the Ethernet
// header. Layout follows tun.ReadPacketSpacing.
func (t *neoTUN) read(slab []byte, packets []tun.ReadPacket) (int, error) {
	select {
	case <-t.closed:
		return 0, errNeoClosed
	default:
	}
	for t.getCur >= t.getN {
		select {
		case <-t.closed:
			return 0, errNeoClosed
		default:
		}
		if err := t.refill(); err != nil {
			return 0, err
		}
		if t.getN > 0 {
			break
		}
		// Empty. The driver sets the registered event when the transmit queue
		// changes, so wait on it instead of spinning. Bounded so Close() stays
		// responsive.
		if t.evh != 0 {
			syscall.SyscallN(neoPWait.Addr(), t.evh, 250)
		}
	}
	n := 0
	off := 0
	for t.getCur < t.getN && n < len(packets) {
		slot := 8 + t.getCur*neoSlotSize
		l := int(binary.LittleEndian.Uint32(t.get[slot : slot+4]))
		t.getCur++
		if l <= neoEthLen || l > neoMaxFrame {
			continue
		}
		frame := t.get[slot+4 : slot+4+l]
		if t.handleARP(frame) {
			continue
		}
		payload := l - neoEthLen
		need := tun.ReadPacketSpacing + payload
		if off+need > len(slab) {
			break
		}
		off += tun.ReadPacketSpacing
		copy(slab[off:off+payload], frame[neoEthLen:])
		packets[n] = tun.ReadPacket{Offset: off, Size: payload}
		n++
		off += payload
	}
	if n == 0 {
		return 0, nil
	}
	NeoFramesUp += n
	return n, nil
}

// Write hands L3 packets to the driver, adding the Ethernet header.
func (t *neoTUN) Write(b [][]byte, n int) (int, error) {
	select {
	case <-t.closed:
		return 0, errNeoClosed
	default:
	}
	w := 0
	for i := 0; i < n; i++ {
		p := b[i]
		if neoEthLen+len(p) > neoMaxFrame {
			continue
		}
		if err := t.putRaw(neoBroadcast, NeoMAC, neoEtherIP, p); err != nil {
			return w, err
		}
		w++
	}
	if err := t.flush(); err != nil {
		return w, err
	}
	return w, nil
}

// Frame is one Ethernet frame taken out of the driver. Payload aliases the
// internal ring and is only valid for the duration of the callback.
type Frame struct {
	Dst, Src  [6]byte
	EtherType uint16
	Payload   []byte // after the 14-byte Ethernet header
}

// PollOnce performs ONE non-blocking GET_PACKET and reports every frame to fn.
// ARP frames are answered inline and not reported. Returns the frame count the
// driver had, which may be zero. This is the probe API: unlike read() it never
// blocks and never waits on the event.
func (t *neoTUN) PollOnce(fn func(Frame)) (int, error) {
	select {
	case <-t.closed:
		return 0, errNeoClosed
	default:
	}
	if err := t.refill(); err != nil {
		return 0, err
	}
	for i := 0; i < t.getN; i++ {
		slot := 8 + i*neoSlotSize
		l := int(binary.LittleEndian.Uint32(t.get[slot : slot+4]))
		if l <= neoEthLen || l > neoMaxFrame {
			continue
		}
		f := t.get[slot+4 : slot+4+l]
		if t.handleARP(f) {
			continue
		}
		if fn == nil {
			continue
		}
		var fr Frame
		copy(fr.Dst[:], f[0:6])
		copy(fr.Src[:], f[6:12])
		fr.EtherType = binary.BigEndian.Uint16(f[12:14])
		fr.Payload = f[neoEthLen:]
		fn(fr)
	}
	return t.getN, nil
}

// BatchSize: one GET_PACKET hands us up to neoMaxExchange frames, so that is
// the honest upper bound on a single batch.
func (t *neoTUN) BatchSize() int { return neoMaxExchange }

// MTU: standard Ethernet. The Neo ring carries 1600 bytes including the
// 14-byte header (1586 usable), so 1500 is safely inside the driver's limit.
func (t *neoTUN) MTU() (int, error) { return 1500, nil }

func (t *neoTUN) Name() (string, error) { return "NeoTUN", nil }

// Events exists only to satisfy the interface. The Neo shim is poll-driven —
// read() waits on the Win32 event directly — so nothing is ever sent on this
// channel. If tsnet ever blocks waiting for a link event, this is where it
// would hang.
func (t *neoTUN) Events() <-chan tun.Event {
	if t.ev == nil {
		t.ev = make(chan tun.Event, 1)
	}
	return t.ev
}

func (t *neoTUN) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	return t.read(slab, packets)
}

func (t *neoTUN) WriteTo(_ int, b [][]byte, n int) (int, error) { return t.Write(b, n) }

func (t *neoTUN) File() *os.File { return nil }

func (t *neoTUN) Queues() []tun.Queue { return []tun.Queue{&neoQueue{d: t}} }

func (t *neoTUN) Close() error {
	select {
	case <-t.closed:
	default:
		close(t.closed)
	}
	syscall.SyscallN(neoK32.NewProc("CloseHandle").Addr(), t.h)
	return nil
}