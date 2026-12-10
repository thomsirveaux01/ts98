// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

// Command ts98gui is the Tailscale window for Windows 98.
//
// IT IS A VIEW, NOT ANOTHER IMPLEMENTATION. It has no knowledge of
// tailscale.com. It reads the same LocalAPI that `ts98 status` reads, on the
// same port, and draws it. If `ts98 up` is not running there is nothing to
// show, and that is reported honestly rather than papered over.
//
// Two processes, deliberately:
//
//	ts98 up     the node. Long-lived, headless, owns the tailnet connection.
//	ts98gui     this. Disposable. Closing it must not drop the tunnel.
//
// NOT YET DONE: the system-tray icon. Until it lands, closing the window
// quits the GUI. The node is unaffected either way.
package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	"sync"
	"time"

	"ts98/internal/tsapi"
	"ts98/internal/win32"
)

const (
	className = "Ts98MainWindow"
	timerID   = uintptr(1)
	// Refresh interval. Five seconds is what the CLI's --watch uses. On a
	// 233 MHz PII this is one local HTTP GET and a repaint; it is not the
	// expensive part of anything.
	refreshMS = 5000
)

// appState is everything the window draws from.
type appState struct {
	status   *tsapi.Status
	err      string
	selected int
	client   *tsapi.Client
}

// row is one line in the sidebar.
type row struct{ label string }

// rows builds the sidebar list: this device first, then every peer.
func (s *appState) rows() []row {
	out := make([]row, 0, 8)
	name := s.status.Self.HostName
	if name == "" {
		name = "This device"
	}
	out = append(out, row{label: name})
	for _, p := range s.status.Peers {
		l := p.HostName
		if l == "" {
			l = "(unnamed)"
		}
		out = append(out, row{label: l})
	}
	return out
}

// logPath is where the GUI records how far it got.
//
// A GUI-subsystem binary has no console, so a Go panic at startup vanishes
// without a trace -- which is exactly what happened on the first VM run of
// ts98gui: the batch file returned to a prompt with no output and no error.
// A log file written BEFORE the first Win32 call is the only way to see where
// a silent startup dies.
const logPath = `C:\TS98GUI.LOG`

var (
	logf *os.File
	// logMu serialises mark(). The fetch goroutine calls it too, so without
	// this two goroutines can interleave a timestamp with another goroutine's
	// text and the log lies about the order events happened in -- which is the
	// only thing the log is for.
	logMu sync.Mutex
)

// echoStdout turns on progress tracing to stdout. OFF BY DEFAULT.
//
// A console write can BLOCK when the console window is in a bad state, and a
// GUI that blocks its own message loop shows the animated-flag busy cursor --
// which is what the human saw. Diagnostics must never be able to hang the
// product; pass -trace when you want the noise.
var echoStdout bool

// noFetch disables the status-polling goroutine. See main().
var noFetch bool

func mark(s string) {
	if echoStdout {
		fmt.Fprint(os.Stdout, s+"\n")
	}
	logMu.Lock()
	defer logMu.Unlock()
	if logf == nil {
		return
	}
	logf.Write(append([]byte(time.Now().Format("15:04:05 ")+"\n"), append([]byte(s), '\r', '\n')...))
}

// app holds everything the window draws. mu guards the fields a fetch
// goroutine writes; the message-loop thread reads them while painting.
var (
	app appState
	mu  sync.Mutex
)

// FETCH WATCHDOG (2026-12-07).
//
// The old gate was a TryLock mutex: one hung GET blocked every later fetch
// forever, and on Win98 GETs CAN hang forever (client timeouts never fire,
// and a query into a not-yet-serving port used to block until `up`
// finished). The GUI sat at "not connected" permanently because of it.
//
// New design: generations. Every fetch gets an id; results come back keyed
// by id; the message loop applies only the newest generation and abandons
// older ones after fetchAbandonAfter. A hung fetch leaks one goroutine,
// capped at maxOutstanding -- the UI can never be wedged by it again.
//
// All of this state is touched ONLY by the message-loop thread; fetch
// goroutines communicate through the results map (mutex) and the generation
// id carried in WM_REFRESH's wParam.
type fetchResult struct {
	s   *tsapi.Status
	err string
}

var (
	fetchSeq    uint32 // id of the most recently started fetch
	outstanding int    // started, not yet collected
	lastFetchAt time.Time
	results     = map[uint32]fetchResult{}
	resultsMu   sync.Mutex
)

const (
	fetchAbandonAfter = 12 * time.Second
	maxOutstanding    = 3
)

func main() {
	// Open the log first and recover around everything. Without this a crash
	// is invisible: no console, no dialog, no trace.
	if f, err := os.OpenFile(logPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644); err == nil {
		logf = f
		defer logf.Close()
	} else {
		mark("cannot open " + logPath + ": " + err.Error())
	}
	defer func() {
		if r := recover(); r != nil {
			mark(fmt.Sprintf("PANIC: %v", r))
			mark(fmt.Sprintf("stack: %s", debugStack()))
		}
	}()

	mark("ts98gui starting")
	fs := flag.NewFlagSet("ts98gui", flag.ContinueOnError)
	addr := fs.String("api", "", "LocalAPI address (default 127.0.0.1:41112)")
	trace := fs.Bool("trace", false, "also echo progress to stdout (console builds only)")
	nofetch := fs.Bool("nofetch", false, "do not poll the node; draw an empty window")
	fs.Parse(os.Args[1:])
	echoStdout = *trace
	// BISECT SWITCH. The window crashes on the guest and the only concurrency
	// in this program is the fetch goroutine, so this flag isolates it: if the
	// window runs stably with -nofetch, the fetch is implicated.
	noFetch = *nofetch

	app.client = tsapi.New(*addr)
	mark("api client ready")

	// Name every entry point the guest lacks BEFORE using any of them. If one
	// is missing the window will not appear, and this is the only place that
	// says which one.
	if m := win32.Missing(); len(m) > 0 {
		mark(fmt.Sprintf("MISSING WIN32 API: %v", m))
	} else {
		mark("all win32 entry points resolve")
	}

	win32.SetClass(wndProc)
	win32.RegisterClass(win32.Class{
		Name:       className,
		WndProc:    wndProc,
		Background: win32.SysColorBrush(win32.COLOR_3DFACE),
	})
	mark("class registered")

	hwnd := win32.CreateWindow(className, "Tailscale",
		win32.WS_OVERLAPPED, win32.CW_USEDEFAULT, win32.CW_USEDEFAULT, 660, 440)
	if hwnd == 0 {
		mark("CreateWindow FAILED")
		fmt.Fprintln(os.Stderr, "ts98gui: CreateWindow failed")
		os.Exit(1)
	}
	mark(fmt.Sprintf("window created hwnd=%#x", uint32(hwnd)))

	// Marked individually: the first VM run died somewhere in here and the
	// log stopped at "window created" with no further word.
	win32.SetTimer(hwnd, timerID, refreshMS)
	mark("timer set")
	win32.ShowWindow(hwnd, win32.SW_SHOWNORMAL)
	mark("shown")
	win32.UpdateWindow(hwnd)
	mark("updated")

	// Do NOT fetch before entering the loop. The first VM run did, and the
	// process died inside poll() -- the netpoll HTTP path -- with the window
	// never drawn and the message loop never entered. The window should appear
	// immediately and the timer should fetch; a slow or broken node must not
	// be able to stop the UI from existing.
	if !noFetch {
		startFetch(hwnd)
	}
	mark("entering message loop")

	var msg win32.MSG
	for {
		r := win32.GetMessage(&msg)
		if r == 0 {
			break // WM_QUIT
		}
		if r == -1 {
			// GetMessage failed. Nothing sensible to do; exiting beats spinning.
			break
		}
		win32.TranslateMessage(&msg)
		win32.DispatchMessage(&msg)
	}
	win32.KillTimer(hwnd, timerID)
	mark("message loop exited")
}

// debugStack returns the current goroutine stack, for the panic log only.
func debugStack() string {
	buf := make([]byte, 8192)
	n := runtime.Stack(buf, false)
	return string(buf[:n])
}

func wndProc(hwnd win32.HWND, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case win32.WM_CREATE:
		return 0

	case win32.WM_TIMER:
		if wParam == timerID && !noFetch {
			startFetch(hwnd)
		}
		return 0

	case win32.WM_REFRESH:
		// A fetch goroutine finished; wParam is its generation. Collect its
		// own result, and apply it only if it is still the newest fetch.
		gen := uint32(wParam)
		resultsMu.Lock()
		res, ok := results[gen]
		delete(results, gen)
		resultsMu.Unlock()
		if !ok {
			mark(fmt.Sprintf("wm_refresh: gen %d has no result (ignored)", gen))
			return 0
		}
		if outstanding > 0 {
			outstanding--
		}
		if gen != fetchSeq {
			mark(fmt.Sprintf("wm_refresh: gen %d stale (current %d), dropped", gen, fetchSeq))
			return 0
		}
		mark("wm_refresh: applying result")
		mu.Lock()
		app.status = res.s
		app.err = res.err
		mu.Unlock()
		win32.SetWindowText(hwnd, titleFor(app.status))
		win32.InvalidateRect(hwnd, true)
		return 0

	case win32.WM_CLOSE:
		// TODO(tray): hide instead of quitting once the tray icon exists.
		// Hiding with no tray would leave the user unable to get the window back.
		win32.PostQuitMessage(0)
		return 0

	case win32.WM_PAINT:
		drawClient(hwnd, &app)
		return 0

	case win32.WM_DESTROY:
		win32.PostQuitMessage(0)
		return 0
	}
	return win32.DefWindowProc(hwnd, msg, wParam, lParam)
}

// startFetch begins a status fetch on its OWN goroutine.
//
// The fetch must NOT happen on the thread running the message loop. It used
// to, and that is a bug with a very specific symptom: the HTTP GET blocks for
// up to the client timeout whenever the node is not answering, so the message
// loop stops servicing WM_PAINT and the window sits there half-drawn --
// sidebar text clipped mid-word, detail pane blank. That is what the first VM
// run showed after the window was uncovered.
//
// The fetch posts WM_REFRESH when it is done; the repaint happens on the
// message-loop thread, where it belongs.
func startFetch(hwnd win32.HWND) {
	if outstanding > 0 && time.Since(lastFetchAt) < fetchAbandonAfter {
		return // a fetch is in flight and not yet old enough to abandon
	}
	if outstanding >= maxOutstanding {
		mark(fmt.Sprintf("fetch: %d hung fetches outstanding, standing down", outstanding))
		return
	}
	if outstanding > 0 {
		mark(fmt.Sprintf("fetch: abandoning gen %d after %s, starting a new one",
			fetchSeq, time.Since(lastFetchAt).Truncate(time.Second)))
	}
	fetchSeq++
	gen := fetchSeq
	outstanding++
	lastFetchAt = time.Now()
	mark(fmt.Sprintf("fetch: gen %d GET http://%s/status (outstanding %d)", gen, app.client.Addr, outstanding))
	go func() {
		defer func() {
			if r := recover(); r != nil {
				mark(fmt.Sprintf("fetch gen %d recovered: %v", gen, r))
			}
		}()
		s, err := app.client.Status()
		mark(fmt.Sprintf("fetch: gen %d Status returned, err=%v", gen, err))
		res := fetchResult{}
		if err == nil {
			res.s = s
		} else {
			res.err = "Not connected - run: ts98 up"
		}
		resultsMu.Lock()
		results[gen] = res
		resultsMu.Unlock()
		r := win32.PostMessage(hwnd, win32.WM_REFRESH, uintptr(gen), 0)
		mark(fmt.Sprintf("fetch: gen %d PostMessage -> %d", gen, r))
	}()
}

func titleFor(s *tsapi.Status) string {
	if s == nil {
		return "Tailscale - not connected"
	}
	if len(s.IPs) > 0 {
		return "Tailscale - " + s.IPs[0]
	}
	return "Tailscale - " + stateLine(s)
}

var _ = time.Second