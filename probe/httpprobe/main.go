// probe/httpprobe — Phase 3.0 control probe.
//
// Plain net/http over TLS to the real Tailscale control plane, using only what
// the fork already proved it can do in Phase 2 (fork#20/#21). If this compiles
// and tsnetprobe does not, the failures below are dependency-surface problems,
// not toolchain problems.
package main

import (
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	log.SetFlags(log.Ltime)
	url := "https://controlplane.tailscale.com/healthz"
	cli := &http.Client{Timeout: 15 * time.Second}
	t0 := time.Now()
	resp, err := cli.Get(url)
	if err != nil {
		log.Printf("GET %s -> %v", url, err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
	log.Printf("GET %s -> %d %q in %v", url, resp.StatusCode,
		strings.TrimSpace(string(body)), time.Since(t0).Round(time.Millisecond))
}
