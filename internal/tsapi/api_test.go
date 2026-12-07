// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

package tsapi

import (
	"encoding/json"
	"testing"
)

// These tests exist because the wire format is a CONTRACT between the node
// (`ts98 up`), the CLI (`ts98 status`) and the GUI. Nothing else exercises it:
// the node only runs on the guest, and a VM cycle is expensive, so a silent
// change to a JSON tag would not be caught until somebody looked at a window
// on a 233 MHz PII and wondered why the device list was empty.
//
// A renamed field does not fail to compile. It just quietly stops working.

func TestStatusRoundTrips(t *testing.T) {
	in := Status{
		Version:   "ts98 0.1",
		State:     "Running",
		HostName:  "TS98-1",
		IPs:       []string{"100.119.199.51", "fd7a:115c:a1e0::1"},
		UptimeSec: 1234,
		AuthURL:   "https://login.tailscale.com/a/abcdef",
		Self: Peer{
			HostName: "TS98-1",
			DNSName:  "ts98-1.tailnet.ts.net.",
			OS:       "windows",
			IPs:      []string{"100.119.199.51"},
			Online:   true,
			Tags:     []string{"tag:win98"},
		},
		Peers: []Peer{
			{HostName: "mac", IPs: []string{"100.75.112.84"}, Online: true},
		},
	}

	b, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out Status
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if out.State != in.State || out.HostName != in.HostName || out.UptimeSec != in.UptimeSec {
		t.Errorf("scalar fields did not survive: %+v", out)
	}
	if len(out.IPs) != 2 || out.IPs[0] != in.IPs[0] {
		t.Errorf("IPs did not survive: %v", out.IPs)
	}
	if out.AuthURL != in.AuthURL {
		t.Errorf("AuthURL did not survive: %q", out.AuthURL)
	}
	if out.Self.HostName != in.Self.HostName || out.Self.DNSName != in.Self.DNSName {
		t.Errorf("Self did not survive: %+v", out.Self)
	}
	if len(out.Peers) != 1 || out.Peers[0].HostName != "mac" {
		t.Errorf("Peers did not survive: %+v", out.Peers)
	}
}

// TestJSONFieldNamesArePinned is the actual regression guard. If a struct tag
// is renamed, this fails even though the code still compiles and still
// round-trips through itself.
func TestJSONFieldNamesArePinned(t *testing.T) {
	b, err := json.Marshal(Status{
		Version: "v", State: "Running", HostName: "h",
		IPs: []string{"1.2.3.4"}, UptimeSec: 7, AuthURL: "u",
		Self:  Peer{HostName: "s", DNSName: "d", OS: "o", IPs: []string{"i"}, Online: true, Tags: []string{"t"}},
		Peers: []Peer{{HostName: "p"}},
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	want := []string{
		"version", "backendState", "hostName", "ips", "uptimeSec",
		"authUrl", "self", "peers",
	}
	for _, k := range want {
		if _, ok := m[k]; !ok {
			t.Errorf("Status is missing JSON key %q; the GUI and CLI both read it by name", k)
		}
	}

	self, ok := m["self"].(map[string]any)
	if !ok {
		t.Fatal("self is not an object")
	}
	for _, k := range []string{"hostName", "dnsName", "os", "ips", "online", "tags"} {
		if _, ok := self[k]; !ok {
			t.Errorf("Peer is missing JSON key %q", k)
		}
	}
}

// TestEmptyStatusIsRepresentable guards the "node not running" case the GUI
// renders. omitempty behaviour is load-bearing for that view.
func TestEmptyStatusIsRepresentable(t *testing.T) {
	b, err := json.Marshal(Status{})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]any
	json.Unmarshal(b, &m)
	if _, ok := m["authUrl"]; ok {
		t.Error("authUrl should be omitted when empty; the GUI keys off its absence")
	}
	if _, ok := m["backendState"]; !ok {
		t.Error("backendState must always be present, even when empty")
	}
}

func TestDefaultAddr(t *testing.T) {
	// tailscaled's own port. A change here breaks `tailscale status` against
	// a running ts98 node, which is the whole point of using it.
	if DefaultAddr != "127.0.0.1:41112" {
		t.Errorf("DefaultAddr = %q, want 127.0.0.1:41112", DefaultAddr)
	}
	if New("").Addr != DefaultAddr {
		t.Error(`New("") should fall back to DefaultAddr`)
	}
	if New("1.2.3.4:9").Addr != "1.2.3.4:9" {
		t.Error("New(addr) should use addr")
	}
}