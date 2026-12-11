// Package rootsbattery is the ROOTS.PEM trust-anchor battery: the host list,
// the checks and the controls, in one place.
//
// WHY A PACKAGE AND NOT TWO COPIES. The battery started life in
// tools/rootscheck, a host tool that answers "is this bundle the right set of
// roots?". The same battery is now also needed INSIDE the client process on the
// guest (`ts98 roots-check`), because that is the only place that can answer the
// other question: "does the x509 in the process that has to trust this bundle
// actually load it?". Duplicating the checks would mean two definitions of what
// "verified" means, and the whole value of this code is that its verdicts can
// fail. One definition, two runners.
//
// THE ONE TRAP THAT SHAPES THE ORDER OF EVERYTHING: crypto/x509 loads its root
// pool once per process (systemRootsPool -> sync.Once) and caches it forever.
// Handshakes() and Verify() go through that pool; VerifyChain() does not (its
// pool is passed in). So a caller that wants to test what the ENVIRONMENT
// produces must call SystemPool() before it dials anything, and a negative
// control on the environment needs a second process. Full write-up: rules.md
// "crypto/x509's root pool is a sync.Once".
package rootsbattery

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

// CertFileEnv is crypto/x509's override (go-fork src/crypto/x509/root.go). It is
// named here so the client, this battery and the tool cannot drift apart.
const CertFileEnv = "SSL_CERT_FILE"

// DialHosts are the TLS endpoints a ts98 node actually reaches: control plane,
// login, API, DERP. A named list, not a wildcard -- the value of the battery is
// that the list is a claim somebody checked. If the tailnet ever gains a non-
// Let's-Encrypt endpoint (a DoH resolver would do it), add it here AND add its
// root to ROOTS.PEM, or the bundle silently stops covering the node.
var DialHosts = []string{
	"controlplane.tailscale.com",
	"login.tailscale.com",
	"api.tailscale.com",
	"derp.tailscale.com",
}

// ForeignHost serves a certificate that is NOT under the four roots in
// ROOTS.PEM (Google Trust Services). It is the control that cannot be faked:
// the only pool that rejects Google while accepting Tailscale is a pool equal to
// our bundle. A platform store, or a Mozilla bundle, or a fallback pool, accepts
// it -- and every "ok" in the battery then means nothing.
const ForeignHost = "www.google.com"

// dialTimeout: generous enough for a 300 MHz PII doing software TLS over an
// emulated NIC, short enough that a dead network is reported rather than hung.
const dialTimeout = 25 * time.Second

// Bundle is one parsed PEM file: the pool, how many certificates went into it,
// and the names inside it for the report.
type Bundle struct {
	Path     string
	Pool     *x509.CertPool
	Count    int
	Subjects []string
}

// Load parses a PEM bundle the way x509's own on-disk loader does: walk the PEM
// blocks, keep the CERTIFICATE ones. A truncated or hand-edited bundle shows up
// as a smaller Count here instead of as a mystery later.
func Load(path string) (*Bundle, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b := &Bundle{Path: path, Pool: x509.NewCertPool()}
	rest := data
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: block rejected: %w", path, err)
		}
		b.Count++
		name := c.Subject.CommonName
		if name == "" {
			name = "(no CN)"
		}
		b.Subjects = append(b.Subjects, fmt.Sprintf("%s  notAfter=%s", name, c.NotAfter.Format("2006-01-02")))
		b.Pool.AddCert(c)
	}
	if b.Count == 0 {
		return nil, fmt.Errorf("%s: parsed ZERO certificates", path)
	}
	return b, nil
}

// SystemPool returns the pool THIS process will verify with, i.e. exactly what
// crypto/x509 built from SSL_CERT_FILE. It latches the sync.Once: call it once,
// and call it before anything else touches the pool.
func SystemPool() (*x509.CertPool, error) {
	return x509.SystemCertPool()
}

// Handshake does a TLS handshake using the STANDARD verification path -- no
// RootCAs, no InsecureSkipVerify -- which is the path the node's own connections
// take and the path that reads the system pool. A nil error means the pool
// accepted the chain; an unknown-authority error means it did not.
func Handshake(host string) error {
	d := &net.Dialer{Timeout: dialTimeout}
	conn, err := tls.DialWithDialer(d, "tcp", host+":443", &tls.Config{ServerName: host})
	if err != nil {
		return err
	}
	return conn.Close()
}

// PeerChain dials host and returns the certificates the server sent, WITHOUT
// verifying them. InsecureSkipVerify is required, not a shortcut: leaving it
// false makes the standard library fetch the system pool during the handshake,
// which would latch the once-guarded pool as a side effect of a diagnostic.
func PeerChain(host string) ([]*x509.Certificate, error) {
	var got []*x509.Certificate
	d := &net.Dialer{Timeout: dialTimeout}
	conn, err := tls.DialWithDialer(d, "tcp", host+":443", &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			got = cs.PeerCertificates
			return nil
		},
	})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if len(got) == 0 {
		return nil, fmt.Errorf("dial %s: no peer certificates", host)
	}
	return got, nil
}

// VerifyChain checks a captured chain against a pool handed in. It never touches
// the system pool, so it is safe to call after the Once has latched.
func VerifyChain(host string, chain []*x509.Certificate, roots *x509.CertPool) error {
	if len(chain) == 0 {
		return fmt.Errorf("no chain for %s", host)
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err
}

// IsUnknownAuthority reports whether err is specifically "the pool did not
// contain a path to a trusted root" -- as opposed to a DNS failure, a refused
// connection or a timeout. In the poison leg this distinction is the whole
// result: a network error would look identical to a correct rejection.
//
// Go's crypto/tls wraps the x509 error (*tls.CertificateVerificationError, which
// Unwraps to x509.UnknownAuthorityError), so errors.As is the primary test and
// the string match is the belt: if a future Go wraps differently the check would
// otherwise start reporting "not an unknown-authority failure" for exactly the
// error it exists to catch.
func IsUnknownAuthority(err error) bool {
	if err == nil {
		return false
	}
	var ua x509.UnknownAuthorityError
	if errors.As(err, &ua) {
		return true
	}
	return strings.Contains(err.Error(), "unknown authority")
}

// Diagnose turns a failed handshake into lines that say WHY it failed, so one
// guest run is enough to tell "the trust bundle rejected it" from "this machine
// has no network". Cheap: two extra lookups, only on the failure path.
func Diagnose(host string, err error) []string {
	out := []string{"      error: " + FirstLine(err)}
	if IsUnknownAuthority(err) {
		out = append(out, "      classified: trust decision (the pool rejected the chain)")
		return out
	}
	addrs, derr := net.LookupHost(host)
	if derr != nil {
		out = append(out, "      DNS "+host+" FAILED: "+FirstLine(derr))
	} else {
		shown := strings.Join(addrs, ",")
		if len(addrs) > 4 {
			shown = strings.Join(addrs[:4], ",") + fmt.Sprintf(" (+%d more)", len(addrs)-4)
		}
		out = append(out, "      DNS "+host+" -> "+shown)
	}
	c, cerr := net.DialTimeout("tcp", host+":443", dialTimeout)
	if cerr != nil {
		out = append(out, "      TCP "+host+":443 FAILED: "+FirstLine(cerr))
		return out
	}
	c.Close()
	out = append(out, "      TCP "+host+":443 connected -- the failure is above the TCP layer")
	return out
}

// GeneratePoisonRoot returns a PEM holding ONE self-signed certificate: a
// syntactically valid CA root that signs nothing the node dials.
//
// WHY A VALID CERTIFICATE AND NOT AN EMPTY FILE. The point of the poison leg is
// to tell "x509 read the file the variable names" apart from "x509 ignored the
// variable and fell back to an empty pool" -- and on Win9x an ignored variable
// also produces an empty pool. An empty or corrupt poison file is therefore
// self-negating: both hypotheses give the same result. A pool holding one real,
// unrelated root is only explainable by the file having been read.
//
// The key is generated fresh on every call and only the public certificate is
// returned, so there is no private key in the repo and no key worth having.
func GeneratePoisonRoot() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate poison key: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject: pkix.Name{
			CommonName:   "ts98 SELF-TEST POISON ROOT - NOT A TRUST ANCHOR",
			Organization: []string{"ts98 roots-check"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("self-sign poison root: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

// FirstLine flattens an error for a single-column report: the guest console and
// OCR both mangle multi-line output, and a report line must be one line.
func FirstLine(err error) string {
	if err == nil {
		return ""
	}
	return strings.SplitN(strings.ReplaceAll(err.Error(), "\n", " | "), "\r", 2)[0]
}
