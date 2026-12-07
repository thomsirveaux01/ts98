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

var app appState

func main() {
	fs := flag.NewFlagSet("ts98gui", flag.ContinueOnError)
	addr := fs.String("api", "", "LocalAPI address (default 127.0.0.1:41112)")
	fs.Parse(os.Args[1:])

	app.client = tsapi.New(*addr)

	win32.SetClass(wndProc)
	win32.RegisterClass(win32.Class{
		Name:       className,
		WndProc:    wndProc,
		Background: win32.SysColorBrush(win32.COLOR_3DFACE),
	})

	hwnd := win32.CreateWindow(className, "Tailscale",
		win32.WS_OVERLAPPED, win32.CW_USEDEFAULT, win32.CW_USEDEFAULT, 660, 440)
	if hwnd == 0 {
		fmt.Fprintln(os.Stderr, "ts98gui: CreateWindow failed")
		os.Exit(1)
	}

	win32.SetTimer(hwnd, timerID, refreshMS)
	win32.ShowWindow(hwnd, win32.SW_SHOWNORMAL)
	win32.UpdateWindow(hwnd)

	// First fetch before the loop starts, so the window is never blank on
	// arrival.
	poll(hwnd)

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