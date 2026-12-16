// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

// Command t98api pokes the daemon's tray endpoint (127.0.0.1:41112) from the
// guest itself, so the /status /up /down paths can be exercised without a
// mouse on the tray icon. Usage:
//
//	t98api status   GET  /status    print the status code + body
//	t98api down     POST /down      node offline, daemon stays up
//	t98api up       POST /up        node online again
//	t98api shutdown POST /shutdown  the daemon process exits
//
// shutdown was added for g98#59 (Taildrop phase 2): the tray Exit menu
// remains the everyday path; this is the maintenance swap route — stop a
// running daemon cleanly from a console so a new build can be started,
// with no mouse on the tray icon.
//
// Every line ALSO goes to C:\T98API.TXT (uplog): Go stdout does not reach a
// command.com redirect, and the batch that runs this is read back from the
// host, not from a console window that has already closed (g98#99).
package main

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"ts98/internal/uplog"
)

func say(format string, a ...any) {
	line := fmt.Sprintf(format, a...)
	fmt.Println(line)
	uplog.Append(line)
}

func main() {
	uplog.SetDest(`C:\T98API.TXT`)
	cmd := "status"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	method, path := "GET", "/status"
	switch cmd {
	case "status":
	case "get": // g98#91: any tray-API path, for reading new endpoints
		if len(os.Args) < 3 {
			fmt.Println("usage: t98api get <path>")
			os.Exit(2)
		}
		path = os.Args[2]
	case "down":
		method, path = "POST", "/down"
	case "up":
		method, path = "POST", "/up"
	case "shutdown":
		method, path = "POST", "/shutdown"
	default:
		fmt.Println("usage: t98api status|down|up|shutdown")
		os.Exit(2)
	}
	say("t98api %s %s %s", time.Now().Format("15:04:05"), method, path)
	u, err := url.Parse("http://127.0.0.1:41112" + path)
	if err != nil {
		fmt.Println("ERR", err)
		os.Exit(1)
	}
	c := &http.Client{Timeout: 10 * time.Second}
	resp, err := c.Do(&http.Request{Method: method, URL: u})
	if err != nil {
		fmt.Println("ERR", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	body := strings.TrimSpace(string(b))
	if len(body) > 400 && cmd != "get" {
		body = body[:400] + "..."
	}
	fmt.Println("status-code:", resp.StatusCode)
	fmt.Println("body:", body)
	uplog.Append(fmt.Sprintf("  status-code: %d", resp.StatusCode))
	uplog.Append("  body: " + body)
}