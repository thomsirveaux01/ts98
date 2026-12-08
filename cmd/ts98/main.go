// cmd/ts98 — the Windows 98 Tailscale client.
//
// Two-process design, deliberately mirroring tailscale(1)/tailscaled:
//
//	ts98 up          start the node and stay in the foreground
//	ts98 down        ask the running node to stop
//	ts98 status      print node status (--json, or --watch to stream)
//	ts98 version
//
// `up` serves a tiny LocalAPI on 127.0.0.1:41112 — the same port tailscaled
// uses — and every other subcommand is a thin client of it. That is what makes
// the GUI "a frontend for the CLI" rather than a second implementation: the
// GUI knows nothing about tailscale.com, it only knows how to run `ts98`.
//
// WHY THIS SHAPE (the same arguments core Tailscale uses for splitting the
// client from the daemon):
//
//   - One node, many readers. `status` can be run any number of times, by a
//     human or by a GUI, without starting or stopping anything.
//   - The GUI can crash, be killed, or never exist. The node keeps running.
//   - Everything the GUI shows is available on a terminal, so the demo works
//     headless and the GUI is genuinely a view, not a feature.
//   - Restarting the UI must not re-register the node or drop the tailnet.
//
// SUBSYSTEM: built with `-H windowsgui` so it can run from the Startup folder
// with no window. See console.go. Autostart needs NO CreateProcess — the shell
// does the spawning — which matters because CreateProcessW on Win98 is still
// unmeasured (docs/18 does not contain it).
//
// STATUS SCOPE — read this before adding a field. v1 reports the LOCAL node
// only (hostname, tailnet IPs, backend state, uptime). The peer/device list
// that the GUI's main view is built around is NOT here yet; getting the netmap
// out of tsnet is the next increment. Do not let the GUI invent data the CLI
// does not report.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"ts98/internal/tsapi"

	"tailscale.com/client/local"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

const (
	apiAddr = tsapi.DefaultAddr
	version = "ts98 0.1 (Go-98 fork)"
)

var (
	logf   *os.File
	started time.Time
)

func logLine(s string) {
	if logf == nil {
		return
	}
	buf := append([]byte(time.Now().Format("15:04:05")+" "), s...)
	logf.Write(append(buf, '\r', '\n'))
}

// say goes to the console and the log. Console output is the only thing visible
// when a run dies early; the file survives the window closing.
func say(s string) {
	fmt.Println(s)
	logLine(s)
}


// peerOf maps an ipnstate peer onto the wire format.
//
// NOTE the field: TailscaleIPs, NOT Addrs. PeerStatus.Addrs holds endpoint
// AddrPorts (ip:port), which is not the tailnet address -- reading Addrs as the
// IP produced a wrong answer once already (docs/17 §8). TailscaleIPs is
// []netip.Addr and is the one the GUI wants.
func peerOf(p *ipnstate.PeerStatus) tsapi.Peer {
	out := tsapi.Peer{}
	if p == nil {
		return out
	}
	out.HostName = p.HostName
	out.DNSName = p.DNSName
	out.OS = p.OS
	out.Online = p.Online
	for _, a := range p.TailscaleIPs {
		out.IPs = append(out.IPs, a.String())
	}
	if !p.LastSeen.IsZero() {
		out.LastSeen = p.LastSeen.Format(time.RFC3339)
	}
	// Tags is a views.Slice whose All() is an iterator, not a slice.
	if p.Tags != nil {
		for _, t := range p.Tags.All() {
			out.Tags = append(out.Tags, t)
		}
	}
	return out
}

// localClient talks to the node's own LocalBackend IN PROCESS. tsnet exposes it
// via Server.LocalClient(), and its Status() re-reads the netmap on every call,
// which is what makes `ts98 status` (and therefore the GUI) live rather than a
// snapshot frozen at `up` time.
//
// It was previously assumed tsnet had no way to re-read a running server; that
// was wrong and cost the GUI its liveness. Verified present at
// tsnet/tsnet.go:495 in the win9x branch.
var localClient *local.Client

// hostName is the -hostname flag, remembered so liveStatus can label the
// node even before the backend exists.
var hostName string

// liveStatus reads the current state straight from the backend.
//
// Uptime and the version are ours; everything else comes from the backend, so a
// peer joining or dropping shows up on the next call without restarting `up`.
func liveStatus() tsapi.Status {
	s := tsapi.Status{Version: version, State: "Running", UptimeSec: int64(time.Since(started).Seconds())}
	if localClient == nil {
		s.State = "Starting"
		s.HostName = hostName
		return s
	}
	st, err := localClient.Status(context.Background())
	if err != nil {
		// The node is up but the backend cannot answer. Report that rather than
		// serving a stale list, which is the lie this function exists to avoid.
		s.State = "Error"
		return s
	}

	s.State = st.BackendState
	s.AuthURL = st.AuthURL
	var ips []string
	for _, a := range st.TailscaleIPs {
		ips = append(ips, a.String())
	}
	s.IPs = ips
	if st.Self != nil {
		s.Self = peerOf(st.Self)
		s.HostName = s.Self.HostName
	}
	for _, p := range st.Peer {
		s.Peers = append(s.Peers, peerOf(p))
	}
	sort.Slice(s.Peers, func(i, j int) bool {
		return strings.ToLower(s.Peers[i].HostName) < strings.ToLower(s.Peers[j].HostName)
	})
	return s
}

// ---- `ts98 up` -------------------------------------------------------------

func cmdUp(args []string) int {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	dir := fs.String("state", "c:\\ts98", "state directory (node key lives here)")
	host := fs.String("hostname", "TS98-1", "tailnet hostname")
	logPath := fs.String("log", "c:\\ts98log.txt", "log file")
	con := fs.Bool("console", false, "allocate a console so a background node can be watched")
	fs.Parse(args)

	if *con {
		if allocConsole() {
			say("console allocated")
		} else {
			fmt.Println("AllocConsole failed; continuing without one")
		}
	}

	if f, err := os.OpenFile(*logPath, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0); err == nil {
		logf = f
	} else {
		fmt.Println("log file unavailable:", err)
	}

	say(version + " up")
	say("state=" + *dir + " hostname=" + *host)

	hostName = *host

	// LocalAPI binds BEFORE the node starts, and `/status` answers
	// immediately at every phase: "Starting" while registration is in
	// flight, then live backend data. Before this, /status only existed
	// after srv.Up() returned -- and on Win98 a query into a port that
	// never answers hangs FOREVER (client timeouts never fire), which is
	// how the GUI froze at "not connected" for hours on 2026-12-07.
	var srv *tsnet.Server

	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(liveStatus())
	})
	mux.HandleFunc("/shutdown", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		fmt.Fprint(w, "shutting down\n")
		say("shutdown requested")
		go func() {
			if srv != nil {
				time.Sleep(500 * time.Millisecond)
				srv.Close()
			}
			os.Exit(0)
		}()
	})

	ln, lerr := net.Listen("tcp", apiAddr)
	if lerr != nil {
		say("LocalAPI bind FAILED on " + apiAddr + ": " + lerr.Error())
		return 1
	}
	say("LocalAPI on http://" + apiAddr + "/status (serving from t=0)")
	go func() {
		say("LocalAPI serve ended: " + fmt.Sprint(http.Serve(ln, mux)))
	}()

	srv = &tsnet.Server{
		Dir:      *dir,
		Hostname: *host,
		Logf:     func(f string, a ...interface{}) { say("tsnet: " + fmt.Sprintf(f, a...)) },
	}

	st, err := srv.Up(context.Background())
	if err != nil {
		say("UP FAILED: " + err.Error())
		return 1
	}
	started = time.Now()
	say("backend=" + string(st.BackendState))

	// The honest way to get this node's address. ipnstate.Self.Addrs carries
	// endpoint AddrPorts, NOT the tailnet IP — reading it as the IP produced a
	// wrong answer once already (docs/17 §8).
	ip4, ip6 := srv.TailscaleIPs()
	var ips []string
	if ip4.IsValid() {
		ips = append(ips, ip4.String())
	}
	if ip6.IsValid() {
		ips = append(ips, ip6.String())
	}
	say("tailscaleIPs=" + strings.Join(ips, ","))

	// From here on the device list is read LIVE on every request. See liveStatus.
	lc, err := srv.LocalClient()
	if err != nil {
		say("LocalClient unavailable; status will report Starting: " + err.Error())
	} else {
		localClient = lc
	}
	say("peers=" + fmt.Sprint(len(liveStatus().Peers)))

	say("ready")
	// LocalAPI is already serving (it bound before srv.Up). Block this
	// goroutine forever; tsnet owns the node's lifetime.
	<-make(chan struct{})
	return 0
}

// ---- `ts98 status` ---------------------------------------------------------

func printStatus(s *tsapi.Status) {
	fmt.Printf("%s\n", s.HostName)
	fmt.Printf("  state   %s\n", s.State)
	fmt.Printf("  ips     %s\n", strings.Join(s.IPs, ", "))
	fmt.Printf("  uptime  %ds\n", s.UptimeSec)
	fmt.Printf("\n%s peer(s):\n", len(s.Peers))
	for _, p := range s.Peers {
		st := "offline"
		if p.Online {
			st = "online"
		}
		fmt.Printf("  %-24s %-14s %s\n", p.HostName, st, strings.Join(p.IPs, ", "))
		if p.DNSName != "" {
			fmt.Printf("  %-24s %s\n", "", p.DNSName)
		}
	}
}

func cmdStatus(args []string) int {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "emit JSON")
	watch := fs.Bool("watch", false, "stream one JSON object per refresh")
	fs.Parse(args)

	c := tsapi.New("")
	for {
		s, err := c.Status()
		if err != nil {
			fmt.Fprintln(os.Stderr, "ts98: cannot reach the node - is `ts98 up` running?", err)
			return 1
		}
		if *asJSON || *watch {
			b, _ := json.Marshal(s)
			fmt.Println(string(b))
		} else {
			printStatus(s)
		}
		if !*watch {
			return 0
		}
		// Stream interval. Cheap: one in-process HTTP GET against the running
		// node, no subprocess per tick.
		time.Sleep(5 * time.Second)
	}
}

// ---- `ts98 down` -----------------------------------------------------------

func cmdDown(args []string) int {
	if err := tsapi.New("").Shutdown(); err != nil {
		fmt.Fprintln(os.Stderr, "ts98: cannot reach the node - is `ts98 up` running?", err)
		return 1
	}
	fmt.Println("node stopping")
	return 0
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, "usage: ts98 <up|down|status|version>\n")
		os.Exit(2)
	}
	var code int
	switch os.Args[1] {
	case "up":
		code = cmdUp(os.Args[2:])
	case "down":
		code = cmdDown(os.Args[2:])
	case "status":
		code = cmdStatus(os.Args[2:])
	case "version":
		fmt.Println(version)
	default:
		fmt.Fprintf(os.Stderr, "ts98: unknown command %q\n", os.Args[1])
		code = 2
	}
	os.Exit(code)
}