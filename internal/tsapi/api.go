// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

// Package tsapi is the wire format spoken between `ts98 up` and everything that
// reads it -- the `ts98 status` subcommand and the GUI.
//
// It is a separate package so the producer and the consumers cannot drift. The
// GUI has no knowledge of tailscale.com; it only knows this format and how to
// reach 127.0.0.1:41112. That is what makes it "a frontend for the CLI" rather
// than a second implementation.
package tsapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// DefaultAddr is the LocalAPI address. It is tailscaled's own port, so a
// human can also point the real tailscale CLI at it.
const DefaultAddr = "127.0.0.1:41112"

// Peer is one device on the tailnet.
type Peer struct {
	HostName string   `json:"hostName"`
	DNSName  string   `json:"dnsName"`
	OS       string   `json:"os"`
	IPs      []string `json:"ips"`
	Online   bool     `json:"online"`
	LastSeen string   `json:"lastSeen,omitempty"`
	Tags     []string `json:"tags,omitempty"`
}

// Status is the whole report.
type Status struct {
	Version   string   `json:"version"`
	State     string   `json:"backendState"`
	HostName  string   `json:"hostName"`
	IPs       []string `json:"ips"`
	UptimeSec int64    `json:"uptimeSec"`
	// AuthURL is non-empty when the node needs a browser to authorize. There
	// is no device list yet, so the GUI shows this instead.
	AuthURL string `json:"authUrl,omitempty"`
	Self    Peer   `json:"self"`
	Peers   []Peer `json:"peers"`
}

// Client talks to a running node.
type Client struct {
	Addr string
	HC   *http.Client
}

// New returns a client for the node at addr ("" means DefaultAddr).
func New(addr string) *Client {
	if addr == "" {
		addr = DefaultAddr
	}
	return &Client{
		Addr: addr,
		HC:   &http.Client{Timeout: 5 * time.Second},
	}
}

// Status fetches the current state. It returns an error when nothing is
// listening, which is how a caller tells "node not running" from "node broken".
func (c *Client) Status() (*Status, error) {
	resp, err := c.HC.Get("http://" + c.Addr + "/status")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tsapi: %s returned %d", c.Addr, resp.StatusCode)
	}
	var s Status
	if err := json.NewDecoder(resp.Body).Decode(&s); err != nil {
		return nil, err
	}
	return &s, nil
}

// Shutdown asks the node to stop.
func (c *Client) Shutdown() error {
	resp, err := c.HC.Post("http://"+c.Addr+"/shutdown", "", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}