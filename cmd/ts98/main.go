// cmd/ts98 — the Windows 98 Tailscale client.
//
// Two-process design, deliberately mirroring tailscale(1)/tailscaled:
//
//	ts98 setup       register this node and put its tailnet address on the
//	                 ts98 adapter (URL-primary auth, TS_AUTHKEY fallback,
//	                 reboot at the end -- see cmd/ts98/setup.go)
//	ts98 up          start the node and stay in the foreground
//	                 (-tun: route real IP traffic through the ts98 miniport
//	                 adapter instead of the in-process fake TUN; see net/ts98tun)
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
// STATUS SCOPE — read this before adding a field. Status reports the local
// node (hostname, tailnet IPs, backend state, uptime) AND the live peer list,
// read from the backend on every request — not a snapshot taken at `up` time.
// Do not let the GUI invent data the CLI does not report, and do not add a
// field to the GUI that this file cannot answer (there is no key-expiry field
// in ipnstate.PeerStatus, for example).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"ts98/internal/tsapi"
	"ts98/internal/tsconf"
	"ts98/internal/uplog"
	"tailscale.com/net/ts98tun"

	"tailscale.com/client/local"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
)

const (
	apiAddr = tsapi.DefaultAddr
	version = "ts98 0.1 (Go-98 fork)"

	// defaultStateDir is where the node key lives, and BOTH subcommands use this
	// one constant. It used to be "c:\\ts98" spelled twice: the parent folder, not
	// a state folder. A bare `setup` therefore wrote its key somewhere `up` would
	// not look, and the second command quietly registered a SECOND node under the
	// same hostname. c:\\ts98\\state is also what the launcher batch file passes,
	// and "nothing on C:\\ root" is a standing rule.
	defaultStateDir = "c:\\ts98\\state"
	// defaultUpLog lives with the state, off the C:\\ root. It used to be
	// c:\\ts98log.txt, which also broke that rule.
	defaultUpLog = "c:\\ts98\\up.log"
)

var started time.Time

// logLine appends one timestamped line to the log. The writer itself is
// internal/uplog: open, write, CLOSE, per line, with an in-place size cap.
// That package's header carries the two measured reasons the handle is never
// held -- the sharing check is bidirectional, so our open handle is what made
// `find` fail on up.log, and FAT writes a file's size on close, which is what
// made the file read back short at the host.
//
// The timestamp is formatted here because it is presentation; the package
// deals in lines it knows nothing about.
func logLine(s string) {
	if err := uplog.Append(time.Now().Format("15:04:05") + " " + s); err != nil {
		// A log failure must not kill the node and must not be silent either.
		// The error already names the path, which is the whole point of wrapping
		// it in uplog: a guest has no console and no second place to look.
		fmt.Println("log write failed:", err)
	}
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
//
// cmdUp is `ts98 up`. It holds no file open at all: logLine hands every line
// to internal/uplog, which opens, writes and closes per line.
func cmdUp(args []string) int {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	dir := fs.String("state", defaultStateDir, "state directory (node key lives here)")
	host := fs.String("hostname", "TS98-1", "tailnet hostname")
	logPath := fs.String("log", defaultUpLog, "log file")
	logMaxKB := fs.Int("log-max-kb", int(uplog.DefaultMaxBytes/1024),
		"truncate the log once it exceeds this many KiB (0 = unlimited)")
	con := fs.Bool("console", false, "allocate a console so a background node can be watched")
	useTun := fs.Bool("tun", false, "route real IP traffic through the ts98 miniport adapter")
	tunPath := fs.String("tun-device", ts98tun.DefaultDevicePath, "ts98 miniport device path")
	tunMTU := fs.Int("tun-mtu", ts98tun.DefaultMTU, "tunnel MTU (why not 1500: see ts98tun.DefaultMTU)")
	tunARP := fs.Int("tun-arp-secs", 60, "re-inject each peer's ARP reply at least this often")
	tunDiag := fs.Int("tun-diag-secs", 30, "log tunnel counters every N seconds (0 to disable)")
	cfgPath := fs.String("cfg", tsconf.DefaultPath, "per-machine settings file (hostname lives here; see internal/tsconf)")
	fs.Parse(args)

	if *con {
		if allocConsole() {
			say("console allocated")
		} else {
			fmt.Println("AllocConsole failed; continuing without one")
		}
	}

	// LOGGING: open, write, CLOSE, one line at a time. logLine explains why
	// the handle is never held; in short, holding it is what made `find` fail
	// on up.log (the sharing check is bidirectional) and what made the file
	// read back at the host with a stale size (FAT writes size on close).
	//
	// NO O_APPEND ANYWHERE, AND THAT IS NOT AN OVERSIGHT. Measured on the
	// Win98 SE guest 2026-12-10 (docs/20 §10.23): 98’s CreateFileA rejects
	// the FILE_APPEND_DATA access right outright with ERROR_INVALID_PARAMETER
	// (#87) — alone, with SYNCHRONIZE, combined with GENERIC_WRITE, and in
	// the exact mask Go’s syscall.Open builds for O_APPEND, at all three
	// dispositions. Any Go program here that opens with O_APPEND cannot create
	// its file at all; that is why this node’s -log and tsnet’s
	// tailscaled.log[12].txt were empty while tailscaled.state (opened O_TRUNC)
	// was written on the same boot. The append primitive here is open +
	// Seek(0, END), which internal/uplog does once per line. Do not "restore"
	// O_APPEND on the theory that it is more correct: on this platform it is a
	// guaranteed failure.
	if err := uplog.SetDest(*logPath); err != nil {
		fmt.Println("log file unavailable:", err)
	}
	uplog.SetMaxBytes(int64(*logMaxKB) * 1024)

	// Resolve identity and paths BEFORE anything uses them: explicit flag, then
	// TS98.CFG, then the built-in default (cfgfile.go explains why a default that
	// silently mislabels a node is the bug worth designing against).
	//
	// The resolved values are written BACK into the flag variables on purpose.
	// *dir and *host each have several downstream uses -- tsnet.Server.Dir, its
	// Hostname, the log path default -- and reassigning here means a later use
	// site cannot quietly read the unresolved default.
	ncfg := tsconf.Load(*cfgPath)
	hostVal, hostSrc := tsconf.Resolve(fs, "hostname", *host, tsconf.Hostname, ncfg)
	dirVal, dirSrc := tsconf.Resolve(fs, "state", *dir, tsconf.State, ncfg)
	*host, *dir = hostVal, dirVal

	say(version + " up")
	say(rootsNote)
	say("state=" + *dir + "  (" + dirSrc + ")")
	say("hostname=" + *host + "  (" + hostSrc + ")")
	if !ncfg.Found {
		say("note: no " + ncfg.Path + " on this machine, so the defaults above are")
		say("      in use. `ts98 setup` records this machine's own name and paths.")
	}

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

	// The tunnel device. tsnet reads Server.Tun exactly once, inside Up, and
	// "must be set before calling Start" is a hard requirement (tsnet.go:358).
	// With a Tun set, tsnet does NOT build its fake netstack TUN and instead
	// leaves ProcessLocalIPs/ProcessSubnets false with
	// CheckLocalTransportEndpoints true (tsnet.go:952-958): tunnel packets that
	// no gVisor endpoint claims are written to OUR device — injected into the 98
	// stack, into the game's socket — and frames the stack sends are read back
	// out and routed to peers. That is the tailscaled-shaped data path, and it
	// is the entire reason the driver exists.
	var dev *ts98tun.Device
	if *useTun {
		d, derr := ts98tun.Open(ts98tun.Config{
			DevicePath: *tunPath,
			MTU:        *tunMTU,
			Logf:       func(f string, a ...interface{}) { say("tun: " + fmt.Sprintf(f, a...)) },
		})
		if derr != nil {
			// Fail loudly. Falling back to the fake TUN here would produce a node
			// that reports Running and looks perfectly healthy while carrying no
			// traffic at all — the single most confusing failure mode this project
			// has chased, so it is not an available outcome.
			say("TUN OPEN FAILED: " + derr.Error())
			say("not starting: -tun was asked for, and a node without the adapter " +
				"looks exactly like a node that is merely not connected")
			return 1
		}
		dev = d
	}

	srv = &tsnet.Server{
		Dir:      *dir,
		Hostname: *host,
		Logf:     func(f string, a ...interface{}) { say("tsnet: " + fmt.Sprintf(f, a...)) },
	}
	// Assigned conditionally, NOT as `Tun: dev` in the literal above. A nil
	// *ts98tun.Device stored in a tun.Device field is a NON-NIL interface holding
	// a nil pointer, so tsnet's `s.Tun == nil` test would be false and it would
	// skip its fake TUN in favour of a device that does not exist: the no-flag
	// path would silently become the broken path.
	if dev != nil {
		srv.Tun = dev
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

	// The device needs our own address in order to answer ARP for ourselves, and
	// tsnet only knows it after Up() — which is why it is a setter and not a
	// Config field (Tun must be set before Up, the address cannot be).
	if dev != nil {
		dev.SetOurIPv4(ip4)
	}

	// From here on the device list is read LIVE on every request. See liveStatus.
	lc, err := srv.LocalClient()
	if err != nil {
		say("LocalClient unavailable; status will report Starting: " + err.Error())
	} else {
		localClient = lc
	}
	say("peers=" + fmt.Sprint(len(liveStatus().Peers)))

	if dev != nil {
		go tunPump(dev, time.Duration(*tunARP)*time.Second, time.Duration(*tunDiag)*time.Second)
	}

	say("ready")
	// LocalAPI is already serving (it bound before srv.Up). Block this
	// goroutine forever; tsnet owns the node's lifetime.
	<-make(chan struct{})
	return 0
}

// tunPump keeps the guest's ARP cache populated with one entry per peer, and
// prints the tunnel counters on a timer.
//
// WHY THIS LOOP IS load-bearing AND NOT HOUSEKEEPING: Windows 98 emits no IPv4
// frame at all to a peer it has no MAC for — it ARPs, gets nothing, and the
// packet dies (docs/20 §10.13). The driver's canned mode-12 inject is the only
// measured way to put those entries in the cache (§10.20), and 98 expires them,
// so "do it once at startup" is not a design that works.
//
// The counters print on the same loop because on this guest a log file is the
// only instrument available: a tunnel that is quietly dropping frames has to
// show it in a number, or it reads exactly like a tunnel that is idle.
func tunPump(dev *ts98tun.Device, minARP, diagEvery time.Duration) {
	if minARP <= 0 {
		minARP = 60 * time.Second
	}
	// 5 s: short enough that a peer that just joined is reachable almost at once,
	// long enough that the idle cost is nothing on a single 300 MHz core.
	// time.Tick is deliberate — this loop lives as long as the process, and `up`
	// ends by process exit rather than by unwinding goroutines.
	for range time.Tick(5 * time.Second) {
		if localClient != nil {
			st, err := localClient.Status(context.Background())
			if err != nil {
				say("tun: status failed: " + err.Error())
			} else {
				var peers []netip.Addr
				for _, p := range st.Peer {
					if p == nil {
						continue
					}
					for _, a := range p.TailscaleIPs {
						if a.Is4() {
							peers = append(peers, a)
						}
					}
				}
				n, serr := dev.SyncPeers(peers, minARP)
				if n > 0 || serr != nil {
					say(fmt.Sprintf("tun: peers=%d arp-injected=%d err=%v", len(peers), n, serr))
				}
			}
		}
		if diagEvery > 0 {
			say(dev.Diag())
		}
	}
}

// ---- `ts98 status` ---------------------------------------------------------

func printStatus(s *tsapi.Status) {
	fmt.Printf("%s\n", s.HostName)
	fmt.Printf("  state   %s\n", s.State)
	fmt.Printf("  ips     %s\n", strings.Join(s.IPs, ", "))
	fmt.Printf("  uptime  %ds\n", s.UptimeSec)
	fmt.Printf("\n%d peer(s):\n", len(s.Peers))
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
	// FIRST ACTION, before any subcommand runs: locate the TLS trust anchors.
	// This is the only point reliably earlier than the first TLS handshake, which
	// is what crypto/x509's lazy root load needs. See cmd/ts98/roots.go.
	rootsNote = ensureTLSRoots()

	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, "usage: ts98 <setup|up|down|status|version|roots-check>\n")
		os.Exit(2)
	}
	var code int
	switch os.Args[1] {
	case "setup":
		code = cmdSetup(os.Args[2:])
	case "up":
		code = cmdUp(os.Args[2:])
	case "down":
		code = cmdDown(os.Args[2:])
	case "status":
		code = cmdStatus(os.Args[2:])
	case "roots-check":
		code = cmdRootsCheck(os.Args[2:])
	case "version":
		fmt.Println(version)
	default:
		fmt.Fprintf(os.Stderr, "ts98: unknown command %q\n", os.Args[1])
		code = 2
	}
	os.Exit(code)
}
