// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

// Command t98mac reads two adapter FACTS and prints them. Both questions have
// been open a while; both are answerable in one read-only guest run.
//
//  1. GET_MAC's raw form (to-do: "GET_MAC's raw form is never printed").
//     The driver has captured what NdisReadNetworkAddress handed it since
//     TSH6 — TS98_MAC_INFO.RawLen/Raw/MacStatus ride out on
//     TS98_IOC_GET_MAC — but the only printer was the full sweep, and the
//     sweep injects raw frames: too invasive next to a live node. This reads
//     the same ioctl and dumps it, so we can see whether 9x hands the
//     miniport six binary bytes or the dashed string the registry holds.
//
//  2. Where a contaminated DefaultGateway LIVES (to-do: unattributed writer).
//     Every value under every HKLM\System\CurrentControlSet\Services\Class\
//     NetTrans\* subkey is enumerated and dumped — name, type, data — so a
//     tailnet-range gateway can be seen in the registry it came from, next
//     to the physical adapter's own values, instead of inferred from
//     ipconfig. No code in any repo writes a gateway (grep, 2026-12-16), so
//     whatever is there was written by 98 itself or by hand.
//
// READ-ONLY: one query ioctl, registry opens with KEY_READ. Nothing is
// written anywhere. Log: C:\T98MAC.TXT (read it back from the host).
package main

import (
	"fmt"
	"syscall"
	"time"
	"unsafe"

	"ts98/internal/uplog"
)

const logPath = `C:\T98MAC.TXT`

// ts98min.c: TS98_IOC_GET_MAC =
//
//	CTL_CODE(FILE_DEVICE_UNKNOWN /*0x22*/, 0x81B, METHOD_BUFFERED, FILE_ANY_ACCESS)
//
// ts98sweep.c pins the same number with a #error guard; keep them in step.
const iocGetMac = 0x22206C

// ts98min.c: TS98_MAC_INFO — field for field.
type macInfo struct {
	mac       [6]byte
	pad       [2]byte
	source    uint32 // 0 = built-in default, 1 = from configuration
	rawLen    uint32 // bytes NdisReadNetworkAddress reported
	raw       [16]byte
	macStatus uint32 // the NDIS_STATUS it returned
}

const errorNoMoreItems = 259

func say(format string, a ...any) {
	line := fmt.Sprintf(format, a...)
	fmt.Println(line)
	uplog.Append(line)
}

func main() {
	uplog.SetDest(logPath)
	say("t98mac (GET_MAC raw form + NetTrans dump) -- %s",
		time.Now().Format("2006-01-02 15:04:05"))

	// ---- 1. GET_MAC --------------------------------------------------------
	k32 := syscall.NewLazyDLL("kernel32.dll")
	createFile := k32.NewProc("CreateFileA")
	deviceIoControl := k32.NewProc("DeviceIoControl")
	closeHandle := k32.NewProc("CloseHandle")

	dev, _ := syscall.BytePtrFromString(`\\.\Ts98Miniport`)
	h, _, _ := createFile.Call(uintptr(unsafe.Pointer(dev)),
		0x80000000, /* GENERIC_READ */
		3,           /* FILE_SHARE_READ|WRITE */
		0, 3 /* OPEN_EXISTING */, 0, 0)
	if h == ^uintptr(0) {
		say("GET_MAC: CreateFile FAILED err=%v (driver loaded?)",
			syscall.GetLastError())
	} else {
		var mi macInfo
		var ret uint32
		ok, _, _ := deviceIoControl.Call(h, iocGetMac,
			0, 0,
			uintptr(unsafe.Pointer(&mi)), uintptr(unsafe.Sizeof(mi)),
			uintptr(unsafe.Pointer(&ret)), 0)
		if ok == 0 {
			say("GET_MAC: ioctl FAILED err=%v", syscall.GetLastError())
		} else {
			say("station MAC  %02X-%02X-%02X-%02X-%02X-%02X  source=%d (0=builtin, 1=config)",
				mi.mac[0], mi.mac[1], mi.mac[2], mi.mac[3], mi.mac[4], mi.mac[5],
				mi.source)
			hex, asc := "", ""
			for i := 0; i < 16 && uint32(i) < mi.rawLen; i++ {
				hex += fmt.Sprintf("%02X ", mi.raw[i])
				c := mi.raw[i]
				if c >= 0x20 && c < 0x7f {
					asc += string(rune(c))
				} else {
					asc += "."
				}
			}
			say("config read  status=%08X rawLen=%d", mi.macStatus, mi.rawLen)
			say("config read  raw hex    [%s]", hex)
			say("config read  raw ascii  [%s]", asc)
		}
		closeHandle.Call(h)
	}

	// ---- 2. NetTrans dump ---------------------------------------------------
	say("---- HKLM\\System\\CurrentControlSet\\Services\\Class\\NetTrans ----")
	nt, e := openKey(syscall.HKEY_LOCAL_MACHINE,
		`System\CurrentControlSet\Services\Class\NetTrans`)
	if e != nil {
		say("NetTrans: open FAILED err=%v", e)
		say("---- done ----")
		return
	}
	defer syscall.RegCloseKey(nt)

	for i := uint32(0); ; i++ {
		buf := make([]uint16, 512)
		n := uint32(len(buf))
		e := syscall.RegEnumKeyEx(nt, i, &buf[0], &n, nil, nil, nil, nil)
		if e != nil {
			break // 259 = no more items; anything else ends the walk too
		}
		sub := syscall.UTF16ToString(buf[:n])
		say("NetTrans\\%s", sub)
		dumpValues(sub)
	}
	say("---- done ----")
}

// dumpValues opens HKLM\...\NetTrans\<sub> read-only and prints every value:
// name, type, and the data (REG_SZ decoded; anything else hex).
func dumpValues(sub string) {
	path := `System\CurrentControlSet\Services\Class\NetTrans\` + sub
	k, e := openKey(syscall.HKEY_LOCAL_MACHINE, path)
	if e != nil {
		say("  open FAILED err=%v", e)
		return
	}
	defer syscall.RegCloseKey(k)
	for i := uint32(0); ; i++ {
		nameBuf := make([]uint16, 512)
		nl := uint32(len(nameBuf))
		data := make([]byte, 4096)
		dl := uint32(len(data))
		var vt uint32
		e := syscall.Win9xRegEnumValue(k, i, &nameBuf[0], &nl, nil, &vt,
			&data[0], &dl)
		if e == syscall.Errno(errorNoMoreItems) {
			return
		}
		if e != 0 {
			say("  enum FAILED at %d err=%v", i, e)
			return
		}
		name := syscall.UTF16ToString(nameBuf[:nl])
		switch vt {
		case 1: /* REG_SZ */
			b := data[:dl]
			if len(b) >= 2 {
				u := make([]uint16, 0, len(b)/2)
				for j := 0; j+1 < len(b); j += 2 {
					u = append(u, uint16(b[j])|uint16(b[j+1])<<8)
				}
				say("  %-16s type=%d [%s]", name, vt, syscall.UTF16ToString(u))
			} else {
				say("  %-16s type=%d []", name, vt)
			}
		default:
			hex := ""
			for j := 0; j < int(dl) && j < 64; j++ {
				hex += fmt.Sprintf("%02X ", data[j])
			}
			say("  %-16s type=%d len=%d [%s]", name, vt, dl, hex)
		}
	}
}

func openKey(h syscall.Handle, sub string) (syscall.Handle, error) {
	p, err := syscall.UTF16PtrFromString(sub)
	if err != nil {
		return 0, err
	}
	var out syscall.Handle
	if e := syscall.RegOpenKeyEx(h, p, 0, syscall.KEY_READ, &out); e != nil {
		return 0, e
	}
	return out, nil
}