// probe/t42 — can this guest reach the internet AT ALL?
//
// Why this exists: `ts98 up` sits forever at `client.Login(8)` with no error,
// and the node shows offline on the tailnet while the node key is still valid.
// Login not failing fast means the request goes out and nothing comes back,
// which is a reachability symptom, not a credentials symptom.
//
// The guest has no nslookup and no findstr, so this has to be a program.
// It answers three things, in the order that isolates them:
//
//  1. Does DNS resolve?
//  2. Does a TCP connect succeed, and to what local address?
//  3. What does the OS think this machine's interfaces look like?
//
// Every line goes to stdout AND to C:\T42LOG.TXT, because a console window
// scrolls and the log does not.
package main

import (
	"fmt"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

var logf *os.File

func log(s string) {
	fmt.Println(s)
	if logf != nil {
		logf.WriteString(s + "\r\n")
	}
}

func main() {
	if f, err := os.OpenFile(`C:\T42LOG.TXT`, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644); err == nil {
		logf = f
		defer logf.Close()
	}
	log("T42 outbound reachability probe")
	log("---- 1. DNS ----")

	for _, host := range []string{
		"controlplane.tailscale.com",
		"login.tailscale.com",
		"example.com",
	} {
		t0 := time.Now()
		addrs, err := net.LookupHost(host)
		log(fmt.Sprintf("  DNS %-32s -> %v err=%v (%v)", host, addrs, err, time.Since(t0).Round(time.Millisecond)))
	}

	log("---- 2. TCP connect ----")
	// Each of these failing tells us something different:
	//   controlplane  -> the thing we actually need
	//   1.1.1.1:443   -> raw IP, no DNS, no TLS: is outbound TCP alive at all
	//   10.0.2.2:53   -> the SLiRP gateway
	for _, tgt := range []string{
		"controlplane.tailscale.com:443",
		"1.1.1.1:443",
		"10.0.2.2:53",
	} {
		t0 := time.Now()
		c, err := net.DialTimeout("tcp", tgt, 8*time.Second)
		if err != nil {
			log(fmt.Sprintf("  TCP %-34s FAIL %v (%v)", tgt, err, time.Since(t0).Round(time.Millisecond)))
			continue
		}
		log(fmt.Sprintf("  TCP %-34s OK local=%s remote=%s (%v)",
			tgt, c.LocalAddr(), c.RemoteAddr(), time.Since(t0).Round(time.Millisecond)))
		c.Close()
	}

	log("---- 3. TLS ----")
	// TCP to :443 succeeds, so whatever is breaking the login lives ABOVE the
	// socket. A TLS handshake failure would make the control client retry
	// Login() forever without surfacing anything, which is the observed
	// symptom exactly. Do the real thing: verify the chain, then say why not.
	t0 := time.Now()
	conn, err := tls.Dial("tcp", "controlplane.tailscale.com:443", &tls.Config{
		ServerName:         "controlplane.tailscale.com",
	})
	if err != nil {
		log("  TLS controlplane.tailscale.com:443  FAIL " + err.Error())
		log(fmt.Sprintf("        (%v)", time.Since(t0).Round(time.Millisecond)))
	} else {
		st := conn.ConnectionState()
		log(fmt.Sprintf("  TLS controlplane.tailscale.com:443  OK ver=0x%x cipher=%x", st.Version, st.CipherSuite))
		log(fmt.Sprintf("        negotiated=%q peer=%v", st.NegotiatedProtocol, st.NegotiatedProtocolIsMutual))
		for i, ch := range st.PeerCertificates {
			log(fmt.Sprintf("        cert[%d] subj=%q iss=%q notafter=%v", i, ch.Subject, ch.Issuer, ch.NotAfter))
		}
		conn.Close()
	}

	log("---- 4. HTTP over TLS ----")
	// The handshake verifying proves nothing about the HTTP layer above it.
	// The node gets `url=false` from StartLoginInteractive, i.e. it can shake
	// hands but cannot complete a request. Any HTTP status at all -- even 404
	// -- proves the layer works; an error proves it does not and says why.
	httpClient := &http.Client{Timeout: 20 * time.Second}
	for _, u := range []string{
		"https://controlplane.tailscale.com/",
		"https://login.tailscale.com/",
	} {
		t0 := time.Now()
		resp, err := httpClient.Get(u)
		if err != nil {
			log(fmt.Sprintf("  HTTP %-40s FAIL %v (%v)", u, err, time.Since(t0).Round(time.Millisecond)))
			continue
		}
		log(fmt.Sprintf("  HTTP %-40s OK status=%d proto=%s (%v)",
			u, resp.StatusCode, resp.Proto, time.Since(t0).Round(time.Millisecond)))
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
	}

	// Same request with HTTP/2 forced off, to separate "HTTPS is broken" from
	// "ALPN/HTTP2 negotiation is broken".
	h1 := &http.Client{
		Timeout:   20 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{NextProtos: []string{"http/1.1"}}},
	}
	log("  HTTP forced http/1.1 (no h2 ALPN):")
	t1 := time.Now()
	// Fresh names: the loop above scoped its own resp/err, and reusing them
	// here is what broke the build last time.
	r1, e1 := h1.Get("https://controlplane.tailscale.com/")
	if e1 != nil {
		log("    FAIL " + e1.Error())
	} else {
		log(fmt.Sprintf("    OK status=%d proto=%s", r1.StatusCode, r1.Proto))
		r1.Body.Close()
	}
	log(fmt.Sprintf("        (%v)", time.Since(t1).Round(time.Millisecond)))

	log("---- 5. interfaces ----")
	ifs, err := net.Interfaces()
	if err != nil {
		log("  Interfaces() failed: " + err.Error())
	}
	for _, i := range ifs {
		as, _ := i.Addrs()
		log(fmt.Sprintf("  IFACE %s flags=%v addrs=%v", i.Name, i.Flags, as))
	}

	log("T42 done")
}