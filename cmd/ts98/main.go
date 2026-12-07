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
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

const (
	// Mirrors tailscaled's default LocalAPI port.
	apiAddr = "127.0.0.1:41112"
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

// peerJSON is what the GUI's device list is built from. Field names mirror the
// Win11 Tailscale GUI's information architecture: name, addresses, status.
type peerJSON struct {
	HostName string   `json:"hostName"`
	DNSName  string   `json:"dnsName"`
	OS       string   `json:"os"`
	IPs      []string `json:"ips"`
	Online   bool     `json:"online"`
	LastSeen string   `json:"lastSeen,omitempty"`
	Tags     []string `json:"tags,omitempty"`
}

// peerOf maps an ipnstate peer onto the wire format.
//
// NOTE the field: TailscaleIPs, NOT Addrs. PeerStatus.Addrs holds endpoint
// AddrPorts (ip:port), which is not the tailnet address -- reading Addrs as the
// IP produced a wrong answer once already (docs/17 §8). TailscaleIPs is
// []netip.Addr and is the one the GUI wants.
func peerOf(p *ipnstate.PeerStatus) peerJSON {
	out := peerJSON{}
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

type statusJSON struct {
	Version   string     `json:"version"`
	State     string     `json:"backendState"`
	HostName  string     `json:"hostName"`
	IPs       []string   `json:"ips"`
	UptimeSec int64      `json:"uptimeSec"`
	Self      peerJSON   `json:"self"`
	Peers     []peerJSON `json:"peers"`
}

// snap is the device list served by the LocalAPI. It is a SNAPSHOT taken when
// `up` came online: tsnet's public API exposes no status/watch accessor, so
// there is currently no way to re-read the netmap from a running server.
// Refreshing the peer list therefore requires restarting the node. Do not let
// the GUI imply this is live -- see rules.md.
var snap statusJSON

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

	srv := &tsnet.Server{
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

	// The device list. Status.Peer is keyed by public key and holds POINTERS.
	snap = statusJSON{Version: version, State: "Running", HostName: *host, IPs: ips}
	snap.Self = peerOf(st.Self)
	for _, p := range st.Peer {
		snap.Peers = append(snap.Peers, peerOf(p))
	}
	sort.Slice(snap.Peers, func(i, j int) bool {
		return strings.ToLower(snap.Peers[i].HostName) < strings.ToLower(snap.Peers[j].HostName)
	})
	say("peers=" + fmt.Sprint(len(snap.Peers)))

	mux := http.NewServeMux()
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		snap.UptimeSec = int64(time.Since(started).Seconds())
		json.NewEncoder(w).Encode(snap)
	})
	mux.HandleFunc("/shutdown", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			http.Error(w, "POST only", 405)
			return
		}
		fmt.Fprint(w, "shutting down\n")
		say("shutdown requested")
		go func() { time.Sleep(500 * time.Millisecond); srv.Close(); os.Exit(0) }()
	})

	say("LocalAPI on http://" + apiAddr + "/status")
	say("ready")
	if err := http.ListenAndServe(apiAddr, mux); err != nil {
		say("LocalAPI FAILED: " + err.Error())
		return 1
	}
	return 0
}

// ---- `ts98 status` ---------------------------------------------------------

func getJSON(path string, out interface{}) error {
	c := &http.Client{Timeout: 5 * time.Second}
	resp, err := c.Get("http://" + apiAddr + path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return json.NewDecoder(resp.Body).Decode(out)
}

func printStatus(s statusJSON) {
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

	for {
		var s statusJSON
		if err := getJSON("/status", &s); err != nil {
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
		// Stream interval. The GUI spawns ONE of these and reads lines, so this
		// is the only per-refresh cost - no process respawn per tick.
		time.Sleep(6 * time.Second)
	}
}

// ---- `ts98 down` -----------------------------------------------------------

func cmdDown(args []string) int {
	c := &http.Client{Timeout: 5 * time.Second}
	resp, err := c.Post("http://"+apiAddr+"/shutdown", "", nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ts98: cannot reach the node - is `ts98 up` running?", err)
		return 1
	}
	defer resp.Body.Close()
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