// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

// Reading and writing the adapter's station address in the registry.

package netconf

import "fmt"

// valueNetworkAddress is the value name NDIS reads for a miniport's station
// address. The INF writes it (HKR,,NetworkAddress,0,%DefaultAddress%) and the
// adapter's Advanced page edits it (Ndi\Params\NetworkAddress, type "edit",
// LimitText 12, UpperCase 1), so this is a supported configuration point and not
// a private registry location we happened to find.
const valueNetworkAddress = "NetworkAddress"

// AdapterMac reports our adapter's Class\Net instance, its DriverDesc, and the
// station address it currently carries ("" when the value is absent). The order
// matches findClassNet, which is where these three come from.
//
// "Ours" is decided by DeviceVxDs naming TS98MIN.SYS -- the discriminator the
// audit uses -- not by the description, which is a string the INF happens to
// write and a person can rename in the Network applet.
func AdapterMac() (inst, desc, mac string, err error) {
	if err := openReg(); err != nil {
		return "", "", "", err
	}
	return findClassNet()
}

// SetAdapterMac writes the station address on our adapter's Class\Net instance
// and reads it back through a fresh lookup. old is whatever was stored before.
//
// The write is REG_SZ in the dashed form, because that is the form the INF
// writes and the form the guest's registry actually holds (measured:
// Class\Net\0005\NetworkAddress = "02-54-39-38-00-01"). Writing six raw bytes
// instead would be a bet that NDIS wants the NT layout on 9x, and a wrong bet
// here costs a reboot to discover.
//
// It takes effect when the adapter is next read -- that is, at the next reboot.
func SetAdapterMac(mac string) (inst, old string, err error) {
	want := NormaliseMac(mac)
	if want == "" {
		return "", "", fmt.Errorf("refusing to write %q as a station address: it does not parse", mac)
	}
	if err := openReg(); err != nil {
		return "", "", err
	}
	inst, _, old, err = findClassNet()
	if err != nil {
		return "", "", err
	}
	key := pathClassNet + `\` + inst
	h, err := regOpen(hklm, key, keyWrite)
	if err != nil {
		return "", old, fmt.Errorf("open %s for write: %w", key, err)
	}
	if err := regSetString(h, valueNetworkAddress, want); err != nil {
		regClose(h)
		return "", old, fmt.Errorf("write %s on %s: %w", valueNetworkAddress, key, err)
	}
	regClose(h)

	// Read back through findClassNet, which reopens the key by content instead of
	// reusing the handle just written. A write that reports success and is not
	// there is a failure mode this project has already paid for once.
	_, _, back, err := findClassNet()
	if err != nil {
		return inst, old, fmt.Errorf("wrote %s=%s but the adapter key cannot be re-read: %w",
			valueNetworkAddress, want, err)
	}
	if NormaliseMac(back) != want {
		return inst, old, fmt.Errorf("wrote %s=%s on Class\\Net\\%s and it reads back %q",
			valueNetworkAddress, want, inst, back)
	}
	return inst, old, nil
}
