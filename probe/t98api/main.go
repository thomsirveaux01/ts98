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
//
// /shutdown is deliberately absent: it exits the daemon, which is the tray
// Exit menu's job to exercise last.
package main

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func main() {
	cmd := "status"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	method, path := "GET", "/status"
	switch cmd {
	case "status":
	case "down":
		method, path = "POST", "/down"
	case "up":
		method, path = "POST", "/up"
	default:
		fmt.Println("usage: t98api status|down|up")
		os.Exit(2)
	}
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
	if len(body) > 400 {
		body = body[:400] + "..."
	}
	fmt.Println("status-code:", resp.StatusCode)
	fmt.Println("body:", body)
}