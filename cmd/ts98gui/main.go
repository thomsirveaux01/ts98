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

var logf *os.File

func mark(s string) {
	// Also go to stdout. Harmless no-op when the binary is built -H windowsgui
	// (stdout is a dead handle there), and it is the ONLY way to see progress
	// when it is built as a console program -- which is how we bisect a
	// silent startup failure.
	fmt.Fprint(os.Stdout, s+"\n")
	if logf == nil {
		return
	}
	logf.Write(append([]byte(time.Now().Format("15:04:05 ")+"\n"), append([]byte(s), '\r', '\n')...))
}

var app appState

func main() {
	// Open the log first and recover around everything. Without this a crash
	// is invisible: no console, no dialog, no trace.
	if f, err := os.OpenFile(logPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0); err == nil {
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
	fs.Parse(os.Args[1:])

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
		if wParam == timerID {
			poll(hwnd)
		}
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

// poll fetches status and repaints.
//
// A failed fetch is shown as a failed fetch. The window must never keep
// drawing a stale device list as though it were current -- that is the exact
// lie the LocalAPI liveness work removed.
func poll(hwnd win32.HWND) {
	// Guarded: a fault in the HTTP path must not take the window down with
	// it. The window is the product; the fetch is decoration.
	defer func() {
		if r := recover(); r != nil {
			mark(fmt.Sprintf("poll recovered: %v", r))
			app.err = "status fetch failed"
			app.status = nil
			win32.InvalidateRect(hwnd, true)
		}
	}()
	s, err := app.client.Status()
	if err != nil {
		app.status = nil
		app.err = "Not connected - run: ts98 up"
		_ = err
	} else {
		app.status = s
		app.err = ""
	}
	if app.selected >= len(app.rows()) {
		app.selected = 0
	}
	win32.SetWindowText(hwnd, titleFor(app.status))
	win32.InvalidateRect(hwnd, true)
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