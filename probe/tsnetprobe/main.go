// probe/tsnetprobe — Phase 3.0 compile-surface probe: the REAL target.
//
// This is the shape of code a future Win98 client will need. We are not
// expecting it to run on 98 yet; we want the complete list of compile
// failures it produces under the Go-98 fork.
package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"

	"tailscale.com/tsnet"
)

func main() {
	log.SetFlags(log.Ltime | log.Lmicroseconds)
	log.Printf("tsnetprobe start pid=%d", os.Getpid())

	dir := os.Getenv("TS_STATE")
	if dir == "" {
		dir = "tsnet-state"
	}

	ts := &tsnet.Server{
		Dir:      dir,
		Hostname: "win98-probe",
		AuthKey:  os.Getenv("TS_AUTHKEY"), // never baked in; env only
		Ephemeral: true,
		Logf: func(f string, a ...any) {
			log.Printf("[ts] "+f, a...)
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	log.Printf("calling Start()")
	if err := ts.Start(); err != nil {
		log.Printf("Start failed: %v", err)
		os.Exit(1)
	}
	defer ts.Close()

	log.Printf("calling Up()")
	st, err := ts.Up(ctx)
	if err != nil {
		log.Printf("Up failed: %v", err)
		os.Exit(1)
	}
	v4, v6 := ts.TailscaleIPs()
	log.Printf("UP: name=%q tailscaleIPs=%v,%v peers=%d", st.Self.HostName, v4, v6, len(st.Peer))

	// Tunnel-path proof: dial a peer over the tunnel using tsnet's dialer.
	log.Printf("dialing example.com:80 via tsnet")
	c, err := ts.Dial(ctx, "tcp", "example.com:80")
	if err != nil {
		log.Printf("ts.Dial: %v", err)
	} else {
		fmt.Fprintf(c, "GET / HTTP/1.0\r\nHost: example.com\r\n\r\n")
		buf := make([]byte, 64)
		n, _ := io.ReadFull(c, buf)
		log.Printf("ts.Dial got %d bytes: %q", n, buf)
		c.Close()
	}

	// Local listener proof (tsnet serves on a virtual interface).
	ln, err := ts.Listen("tcp", ":8080")
	if err != nil {
		log.Printf("ts.Listen: %v", err)
	} else {
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				io.WriteString(c, "hello from win98-probe\n")
				c.Close()
			}
		}()
		log.Printf("listening on :8080")
	}

	// Also prove the self-check path: reach our own listener through the
	// ordinary net stack (this is what a browser on 98 would do).
	time.Sleep(200 * time.Millisecond)
	if c, err := net.Dial("tcp", "127.0.0.1:8080"); err == nil {
		b := make([]byte, 64)
		n, _ := c.Read(b)
		log.Printf("loopback read %d: %q", n, b)
		c.Close()
	}

	log.Printf("done")
}
