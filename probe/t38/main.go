// probe/t38 — OS-stack reachability, with CONTROLS.
//
// The first version only tried a tailnet address and failed, which proved
// nothing: without a control we could not tell "the guest cannot route" from
// "nothing was listening at the other end". So this version tries three things
// in one run, in increasing order of specificity:
//
//	1. DNS        — does name resolution work at all?
//	2. 1.1.1.1:443 — TCP to a public IP. NO DNS involved, so this isolates
//	                  pure IP routing through SLiRP. If this fails, nothing
//	                  else can be concluded.
//	3. tailnet    — the human's Mac. Only meaningful if 1 and 2 succeeded.
//
// Uses the OS network stack (plain Winsock), NOT tsnet, so this is exactly what
// a real Win9x application would experience.
package main

import (
	"fmt"
	"net"
	"os"
	"time"
)

const logPath = "C:\\T38LOG.TXT"

var logf *os.File

func say(s string) {
	fmt.Println(s)
	if logf != nil {
		logf.Write(append([]byte(s), '\r', '\n'))
	}
}

func tryDial(label, addr string) {
	c, err := net.DialTimeout("tcp", addr, 8*time.Second)
	if err != nil {
		say(label + " FAIL " + addr + " : " + err.Error())
		return
	}
	say(label + " OK   " + addr + " (local " + c.LocalAddr().String() + ")")
	c.Close()
}

func main() {
	if f, err := os.OpenFile(logPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644); err == nil {
		logf = f
	}
	say("T38 start - OS-stack reachability WITH CONTROLS")

	if as, err := net.InterfaceAddrs(); err != nil {
		say("InterfaceAddrs ERR " + err.Error())
	} else {
		for _, a := range as {
			say("  addr " + a.String())
		}
	}

	// 1. DNS
	if ips, err := net.LookupHost("controlplane.tailscale.com"); err != nil {
		say("DNS FAIL controlplane.tailscale.com : " + err.Error())
	} else {
		say("DNS OK   controlplane.tailscale.com -> " + fmt.Sprint(ips))
	}

	// 2. Pure IP routing, no DNS in the path.
	tryDial("PUBLIC", "1.1.1.1:443")

	// 3. DNS + a named host.
	tryDial("TSCTL", "controlplane.tailscale.com:443")

	// 4. The tailnet target. Only meaningful if the above worked.
	tryDial("TAILNET", "100.75.112.84:8080")

	say("T38 done")
}