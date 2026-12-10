// probe/t37 — GATE F: application bytes through the tailnet, deliberately
// WITHOUT the virtual adapter.
//
// Why this matters: everything up to now has assumed the Neo adapter is
// load-bearing. It is not, for this test. `tsnet.Server` always builds an
// in-process gVisor netstack (tsnet.go:1035 `netstack.Create(...)`), and
// `Server.Listen` is served by that netstack (tsnet.go:2280
// `s.netstack.ListenTCP`). An incoming connection therefore arrives as:
//
//	DERP/UDP -> magicsock -> WireGuard decrypt -> netstack -> our listener
//
// and the reply leaves the same way. **The OS tun device is never in that
// path** — it only matters for making the guest's OWN applications send into
// the tunnel. So a no-op tun is fine here.
//
// This probe therefore does NOT set srv.Tun. If a request arrives, Gate F is
// closed and the adapter stops being a prerequisite for "real Tailscale
// traffic on Win98" — it only becomes necessary for routing OS apps through
// the tunnel.
//
// It reuses the EXISTING node identity in c:\tsnet-recon (Gate E). That
// directory holds the authorized node key and MUST NOT be wiped: no MkdirAll
// with removal, no O_TRUNC on anything under it. The only file truncated here
// is the log.
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"tailscale.com/tsnet"
)

const (
	logPath  = "C:\\T37LOG.TXT"
	stateDir = "c:\\tsnet-recon" // holds the authorized node key — never wipe
)

var logf *os.File

func logLine(s string) {
	if logf == nil {
		return
	}
	buf := make([]byte, 0, len(s)+2)
	buf = append(buf, s...)
	buf = append(buf, '\r', '\n')
	logf.Write(buf)
}

// say goes to the console AND the log. Both, always: console output is the
// only thing visible when a run dies early, and the file is the only thing
// that survives a window closing.
func say(s string) {
	fmt.Println(s)
	logLine(s)
}

func main() {
	f, err := os.OpenFile(logPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		fmt.Println("CREATEFILE FAILED:", err)
	} else {
		logf = f
	}

	say("T37 start — Gate F, no custom Tun (deliberate)")

	srv := &tsnet.Server{
		Dir:      stateDir,
		Hostname: "TS98-1",
		Logf: func(format string, args ...interface{}) {
			say("tsnet: " + fmt.Sprintf(format, args...))
		},
	}

	st, err := srv.Up(context.Background())
	if err != nil {
		say("srv.Up FAILED: " + err.Error())
		say("T37 done (up failed)")
		return
	}
	say("srv.Up OK backend=" + string(st.BackendState))
	if st.Self != nil {
		// Printed with fmt.Sprint rather than a field access: the concrete type
		// of Addrs has changed across tailscale versions and this probe must not
		// fail to compile over a log line.
		say("self: " + fmt.Sprint(st.Self.Addrs))
	}

	ln, err := srv.Listen("tcp", ":80")
	if err != nil {
		say("srv.Listen(:80) FAILED: " + err.Error())
		say("T37 done (listen failed)")
		return
	}
	say("srv.Listen OK — serving http://<tailnet-ip>/ on :80")
	say("WAITING FOR A REQUEST — curl http://100.119.199.51/ from any tailnet machine")

	// ---- UDP: the decisive test. A classic LAN game is UDP, and ICMP to this
	// same node already fails (21 sent, 0 received), so TCP working proves very
	// little about the game path. Echo server so an external sender sees a reply.
	udpHits := 0
	// WORKAROUND for an upstream bug: tsnet's resolveListenAddr normalises an
	// unspecified bind ("", 0.0.0.0, ::) to a zero netip.Addr, and ListenPacket then
	// rejects it with "address must be a valid IP" -- so an unspecified UDP bind can
	// never work in this version, while TCP's Listen() takes a different code path
	// and is fine with ":80". Bind the node's own tailnet address instead. The IP is
	// stable for this node (Gate E and F both used it); revisit if it ever moves.
	udp, uerr := srv.ListenPacket("udp", "100.119.199.51:9999")
	if uerr != nil {
		say("srv.ListenPacket(:9999) FAILED: " + uerr.Error())
	} else {
		say("srv.ListenPacket OK - echoing on udp/100.119.199.51:9999")
		go func() {
			buf := make([]byte, 2048)
			for {
				n, addr, rerr := udp.ReadFrom(buf)
				if rerr != nil {
					say("UDP read ended: " + rerr.Error())
					return
				}
				udpHits++
				say(fmt.Sprintf("UDP HIT #%d from %v len=%d: %q",
					udpHits, addr, n, string(buf[:n])))
				if _, werr := udp.WriteTo(buf[:n], addr); werr != nil {
					say("UDP echo FAILED: " + werr.Error())
				} else {
					say("UDP echo sent back to " + fmt.Sprint(addr))
				}
			}
		}()
	}

	// Self-test: dial our OWN tailnet address. If those datagrams come back to
	// the listener above, UDP through the tunnel is proven with no external
	// sender. If they do not, that alone is NOT proof UDP is broken - hairpinning
	// to self may simply not be supported - which is why an external send is
	// still wanted.
	go func() {
		time.Sleep(20 * time.Second)
		c, derr := srv.Dial(context.Background(), "udp", "100.119.199.51:9999")
		if derr != nil {
			say("SELFTEST dial FAILED: " + derr.Error())
			return
		}
		say("SELFTEST dial OK - sending 3 datagrams to our own tailnet IP")
		for i := 0; i < 3; i++ {
			if _, werr := c.Write([]byte(fmt.Sprintf("t37-selftest-%d", i))); werr != nil {
				say("SELFTEST write FAILED: " + werr.Error())
				return
			}
			say(fmt.Sprintf("SELFTEST sent #%d", i))
			time.Sleep(2 * time.Second)
		}
		say("SELFTEST done - check above for UDP HIT lines")
	}()

	hits := 0
	srv2 := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		say(fmt.Sprintf("HIT #%d %s %s from %s proto=%s", hits, r.Method, r.URL.Path, r.RemoteAddr, r.Proto))
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "hello from Windows 98 SE over tailscale\r\n")
	})}

	// Serve in the background so we can keep logging liveness.
	go func() { _ = srv2.Serve(ln) }()

	deadline := time.Now().Add(10 * time.Minute)
	beat := time.Now()
	for time.Now().Before(deadline) {
		time.Sleep(500 * time.Millisecond)
		if time.Since(beat) > 30*time.Second {
			beat = time.Now()
			say(fmt.Sprintf("...alive tcpHits=%d udpHits=%d", hits, udpHits))
		}
	}

	say(fmt.Sprintf("SUMMARY tcpHits=%d udpHits=%d", hits, udpHits))
	say("T37 done")
	_ = srv.Close()
}