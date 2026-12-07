// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

package main

// paint.go — drawing the window.
//
// The look target is an IE6-era window with the Favorites sidebar: a plain
// title-barred Win98 window (free, from WS_OVERLAPPED and DefWindowProc), a
// panel down the left listing devices, and a detail pane on the right. The
// layout is borrowed from the Win11 Tailscale GUI; the chrome is Win98's.
//
// Everything comes from system colours and the system font, so the window
// follows the user's theme instead of hard-coding RGB. No common controls, and
// bevels are FillRect rather than DrawEdge -- see the note in internal/win32.

import (
	"fmt"

	"ts98/internal/tsapi"
	"ts98/internal/win32"
)

const (
	sideW   = 210 // sidebar width
	headH   = 26  // sidebar header band
	statusH = 22  // bottom status bar
	padX    = 10
	lineH   = 18  // one text row
	labelW  = 96  // detail pane label column
)

// theme holds one paint's worth of system colours.
//
// Each entry appears twice on purpose: a BRUSH for filling and a COLOURREF for
// text. They are different handles for the same colour and Win32 will not
// convert between them for you -- passing a brush to SetTextColor draws garbage.
type theme struct {
	face, hi, shadow, light win32.HBRUSH
	fg, hiText              uintptr
}

// loadTheme re-reads the system colours. Cheap, and it keeps the window correct
// if the theme changes while it is open.
func loadTheme() theme {
	return theme{
		face:   win32.SysColorBrush(win32.COLOR_3DFACE),
		hi:     win32.SysColorBrush(win32.COLOR_HIGHLIGHT),
		shadow: win32.SysColorBrush(win32.COLOR_3DSHADOW),
		light:  win32.SysColorBrush(win32.COLOR_3DLIGHT),
		fg:     win32.SysColor(win32.COLOR_BTNTEXT),
		hiText: win32.SysColor(win32.COLOR_HIGHLIGHTTXT),
	}
}

// fill paints one rectangle.
func (t theme) fill(hdc win32.HDC, l, top, r, b int32, brush win32.HBRUSH) {
	if r <= l || b <= top {
		return
	}
	win32.FillRect(hdc, &win32.RECT{Left: l, Top: top, Right: r, Bottom: b}, brush)
}

// text draws one line, clipped to a box.
func (t theme) text(hdc win32.HDC, s string, l, top, r, b int32) {
	t.textIn(hdc, s, t.fg, l, top, r, b)
}

// textIn draws one line in a specific colour.
func (t theme) textIn(hdc win32.HDC, s string, color uintptr, l, top, r, b int32) {
	win32.SetTextColor(hdc, color)
	win32.SetBkMode(hdc, win32.BK_TRANSPARENT)
	win32.DrawText(hdc, s, &win32.RECT{Left: l, Top: top, Right: r, Bottom: b},
		// DT_CALCRECT would MEASURE and not draw. See win32.go.
		uint32(win32.DT_SINGLELINE|win32.DT_NOPREFIX))
}

// bevel draws a 1px raised or sunken edge, the way Win98 draws panels.
func (t theme) bevel(hdc win32.HDC, l, top, r, b int32, raised bool) {
	if raised {
		t.fill(hdc, l, top, r, top+1, t.light)
		t.fill(hdc, l, top, l+1, b, t.light)
		t.fill(hdc, l, b-1, r, b, t.shadow)
		t.fill(hdc, r-1, top, r, b, t.shadow)
	} else {
		t.fill(hdc, l, top, r, top+1, t.shadow)
		t.fill(hdc, l, top, l+1, b, t.shadow)
		t.fill(hdc, l, b-1, r, b, t.light)
		t.fill(hdc, r-1, top, r, b, t.light)
	}
}

// drawClient paints the whole client area.
func drawClient(hwnd win32.HWND, s *appState) {
	// Snapshot under the lock. A fetch goroutine may be writing
	// app.status while we paint, and a torn read here is a crash.
	mu.Lock()
	st := *s
	mu.Unlock()
	s = &st

	var ps win32.PAINTSTRUCT
	hdc := win32.BeginPaint(hwnd, &ps)
	defer win32.EndPaint(hwnd, &ps)

	// The system GUI font, so metrics follow the theme.
	if f := win32.StockObject(win32.GUI_FONT); f != 0 {
		win32.SelectObject(hdc, f)
	}

	cr := win32.GetClientRect(hwnd)
	W, H := cr.Right, cr.Bottom
	th := loadTheme()

	th.fill(hdc, 0, 0, W, H, th.face)

	bodyH := H - statusH

	// ---- sidebar ----------------------------------------------------------
	th.fill(hdc, 0, 0, sideW, bodyH, th.face)
	th.fill(hdc, 1, 1, sideW-1, headH, th.hi)
	th.textIn(hdc, "Tailscale", th.hiText, padX, 3, sideW-padX, headH)

	if s.status == nil {
		th.text(hdc, "not connected", padX, headH+6, sideW-padX, headH+6+lineH)
	} else {
		rows := s.rows()
		for i, rw := range rows {
			y := headH + 4 + int32(i)*lineH
			if y+lineH > bodyH {
				break // no scrolling yet; clip
			}
			if i == s.selected {
				th.fill(hdc, 4, y, sideW-5, y+lineH-1, th.hi)
				th.textIn(hdc, rw.label, th.hiText, padX, y, sideW-padX, y+lineH-1)
			} else {
				th.text(hdc, rw.label, padX, y, sideW-padX, y+lineH-1)
			}
		}
	}

	// Divider.
	th.bevel(hdc, sideW-1, 0, sideW, bodyH, true)

	// ---- detail pane ------------------------------------------------------
	dl := int32(sideW + 1)
	if s.status == nil {
		th.text(hdc, "Tailscale is not running.", dl+padX, bodyH/2-lineH, W-padX, bodyH/2)
		th.text(hdc, "Start it with:  ts98 up", dl+padX, bodyH/2, W-padX, bodyH/2+lineH)
	} else {
		st := s.status
		y := int32(padX)

		name := st.Self.HostName
		if name == "" {
			name = st.HostName
		}
		th.text(hdc, name, dl+padX, y, W-padX, y+lineH)
		y += lineH + 6

		y = detailRow(th, hdc, dl, W, y, "Status", stateLine(st))
		y = detailRow(th, hdc, dl, W, y, "Host name", st.Self.HostName)
		y = detailRow(th, hdc, dl, W, y, "MagicDNS", st.Self.DNSName)
		y = detailRow(th, hdc, dl, W, y, "IPv4", joinIPs(st.Self.IPs))
		y = detailRow(th, hdc, dl, W, y, "Devices", fmt.Sprint(len(st.Peers)))

		if st.AuthURL != "" {
			y += 8
			th.text(hdc, "This device needs authorization:", dl+padX, y, W-padX, y+lineH)
			y += lineH
			th.text(hdc, st.AuthURL, dl+padX, y, W-padX, y+lineH)
		}
	}

	// ---- status bar -------------------------------------------------------
	sb := H - statusH
	th.fill(hdc, 0, sb, W, H, th.face)
	th.bevel(hdc, 0, sb, W, H, false)
	msg := s.err
	if msg == "" && s.status != nil {
		msg = stateLine(s.status)
		if len(s.status.IPs) > 0 {
			msg += "  -  " + s.status.IPs[0]
		}
	}
	th.text(hdc, msg, padX, sb+2, W-padX, H-2)
}

func detailRow(th theme, hdc win32.HDC, dl, W, y int32, label, value string) int32 {
	th.text(hdc, label, dl+padX, y, dl+padX+labelW, y+lineH)
	th.text(hdc, value, dl+padX+labelW, y, W-padX, y+lineH)
	return y + lineH
}

func joinIPs(ips []string) string {
	out := ""
	for i, ip := range ips {
		if i > 0 {
			out += ", "
		}
		out += ip
	}
	if out == "" {
		out = "(none)"
	}
	return out
}

func stateLine(s *tsapi.Status) string {
	switch s.State {
	case "Running":
		return "Connected"
	case "NeedsLogin":
		return "Needs login"
	case "Stopped":
		return "Stopped"
	case "Starting":
		return "Starting..."
	case "Error":
		return "Error"
	case "":
		return "Not connected"
	}
	return s.State
}