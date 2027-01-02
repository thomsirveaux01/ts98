// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

// Command ts98upd checks GitHub Releases for a newer TS98 and reports what it
// found. Check mode only: it names the newest release and whether this build
// is behind, then exits. It never downloads or installs anything yet.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"ts98/internal/quit98"
	"ts98/internal/report"
)

//go:embed roots/*.pem
var rootFS embed.FS

// currentTag is the release this build belongs to; the updater compares it
// against the newest tag on the repo.
const currentTag = "v1.0.0"

const (
	releasesURL = "https://api.github.com/repos/thomsirveaux01/ts98/releases/latest"
	userAgent   = "TS98-Updater/1.1"
	dialTimeout = 20 * time.Second
)

// release is the slice of the releases/latest JSON this tool reads.
type release struct {
	TagName string `json:"tag_name"`
	Assets  []struct {
		Name string `json:"name"`
		Size int    `json:"size"`
	} `json:"assets"`
}

func main() {
	out := flag.String("out", "", "also append the report to this file")
	flag.Parse()

	// A console EXE that cannot answer the session-end query is the reason a
	// reboot hangs; the watchdog makes sure no failed check outlives it.
	quit98.Start(quit98.Options{Name: "TS98UPD", Watchdog: 2 * time.Minute})

	log := report.New(*out)
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()

	log.F("TS98 update check, local clock %s", time.Now().Format(time.RFC3339))

	roots, err := rootPool()
	if err != nil {
		log.F("FATAL roots: %v", err)
		os.Exit(1)
	}

	ip, err := resolve(ctx, log, roots)
	if err != nil {
		log.F("RESULT FAIL: resolve: %v", err)
		os.Exit(1)
	}

	if err := handshake(ctx, log, roots, ip); err != nil {
		log.F("RESULT FAIL: tls: %v", err)
		os.Exit(1)
	}

	rel, serverDate, err := fetch(ctx, log, roots)
	if err != nil {
		log.F("RESULT FAIL: http: %v", err)
		os.Exit(1)
	}

	if serverDate, perr := time.Parse(time.RFC1123, serverDate); perr == nil {
		log.F("server date %s, local clock off by %s",
			serverDate.UTC().Format(time.RFC1123),
			time.Since(serverDate.UTC()).Truncate(time.Second))
	}

	log.F("latest release: %s (%d assets)", rel.TagName, len(rel.Assets))
	for _, a := range rel.Assets {
		log.F("  asset %s (%d bytes)", a.Name, a.Size)
	}
	if rel.TagName == currentTag {
		log.F("RESULT OK: up to date at %s", currentTag)
	} else {
		log.F("RESULT UPDATE: newest is %s, this build is %s", rel.TagName, currentTag)
	}
	fmt.Println(log.Summary())
}

// rootPool builds the trust store from the compiled-in ISRG roots so the check
// never depends on the (empty or stale) system store.
func rootPool() (*x509.CertPool, error) {
	files, err := rootFS.ReadDir("roots")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	for _, f := range files {
		pem, err := rootFS.ReadFile("roots/" + f.Name())
		if err != nil {
			return nil, err
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("bad PEM: %s", f.Name())
		}
	}
	return pool, nil
}

func tlsConfig(roots *x509.CertPool) *tls.Config {
	return &tls.Config{RootCAs: roots, ServerName: "api.github.com", MinVersion: tls.VersionTLS12}
}

// resolve isolates name resolution from the rest so a failure names its stage.
func resolve(ctx context.Context, log *report.Log, roots *x509.CertPool) (string, error) {
	t0 := time.Now()
	addrs, err := net.DefaultResolver.LookupHost(ctx, "api.github.com")
	if err != nil {
		return "", err
	}
	log.F("resolved api.github.com -> %v in %s", addrs, time.Since(t0).Truncate(time.Millisecond))
	return addrs[0], nil
}

// handshake proves the compiled-in roots validate GitHub's chain and reports
// what the guest's TLS stack actually negotiated.
func handshake(ctx context.Context, log *report.Log, roots *x509.CertPool, ip string) error {
	t0 := time.Now()
	d := net.Dialer{Timeout: dialTimeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
	if err != nil {
		return err
	}
	defer conn.Close()
	tc := tls.Config{RootCAs: roots, ServerName: "api.github.com", MinVersion: tls.VersionTLS12}
	tconn := tls.Client(conn, &tc)
	if err := tconn.HandshakeContext(ctx); err != nil {
		return err
	}
	defer tconn.Close()
	st := tconn.ConnectionState()
	leaf := ""
	if len(st.PeerCertificates) > 0 {
		leaf = st.PeerCertificates[0].Issuer.CommonName
	}
	log.F("TLS %s cipher 0x%04x, %d chain certs, leaf issued by %q, in %s",
		tlsVersionName(st.Version), st.CipherSuite, len(st.PeerCertificates), leaf,
		time.Since(t0).Truncate(time.Millisecond))
	return nil
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS13:
		return "1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

// fetch does the real HTTPS request and reads the newest-release JSON.
func fetch(ctx context.Context, log *report.Log, roots *x509.CertPool) (release, string, error) {
	var rel release
	client := &http.Client{
		Timeout:   dialTimeout,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}},
	}
	t0 := time.Now()
	req, err := http.NewRequestWithContext(ctx, "GET", releasesURL, nil)
	if err != nil {
		return rel, "", err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return rel, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return rel, "", err
	}
	log.F("GET %s -> %d in %s", releasesURL, resp.StatusCode, time.Since(t0).Truncate(time.Millisecond))
	if resp.StatusCode != 200 {
		return rel, "", fmt.Errorf("status %d: %s", resp.StatusCode, truncate(string(body), 200))
	}
	if err := json.Unmarshal(body, &rel); err != nil {
		return rel, "", err
	}
	return rel, resp.Header.Get("Date"), nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}