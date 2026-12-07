// probe/wgprobe — Phase 3.0 compile-surface probe: narrow fallback path.
//
// Phase 3.3 may skip tsnet entirely and drive wireguard-go directly from
// userspace over a plain UDP socket (Win98 has no TUN). This probe force-builds
// the wireguard-go device + conn packages under the fork so we know whether
// *that* narrower surface compiles, independent of all of Tailscale.
//
// References are taken as function values rather than calls on purpose: we
// want the packages compiled, not an API-accuracy exercise.
package main

import (
	"fmt"
	"net"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
)

var (
	_ device.Logger
	_ = device.NewLogger
	_ = device.NewDevice
	_ = conn.NewDefaultBind
	_ = conn.NewStdNetBind
	_ conn.Bind
	_ = net.ListenUDP
)

func main() {
	fmt.Println("wgprobe: wireguard-go device+conn types resolved")
}
