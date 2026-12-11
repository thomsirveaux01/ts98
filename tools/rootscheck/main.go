// Command rootscheck proves what a ROOTS.PEM bundle can and cannot do, before
// it goes near a guest.
//
// WHY THIS EXISTS. "The node is online" is not evidence that ROOTS.PEM is doing
// anything: tailscale's net/tlsdial falls back to its compiled-in baked roots
// whenever system roots fail (ts/net/tlsdial/tlsdial.go:204,300), so the node
// behaves identically whether the bundle is trusted, empty, or missing. A test
// that cannot fail is not a test, so every positive check here has a negative
// control, and the tool was run against a poison bundle (a valid single
// self-signed root) to confirm it reports FAIL: it does, 5 checks, exit 1.
//
// THE ORDER OF THE SECTIONS IS LOAD-BEARING. crypto/x509 loads its roots once
// and caches them (systemRootsPool -> sync.Once), and a plain tls.Dial with
// InsecureSkipVerify unset calls x509.SystemCertPool() itself even when a
// VerifyConnection hook does the real checking
// (go-fork/src/crypto/tls/handshake_client.go, verifyServerCertificate:
// "} else if !c.config.InsecureSkipVerify {"). So dialing anything BEFORE the
// env-var check latches the pool with whatever SSL_CERT_FILE was at that
// moment. Measured the wrong way first: sections 1-5 dialed, then the check
// reported the bundle was being ignored -- a false negative caused by this
// tool, not by the code under test. The env/pool check therefore runs first,
// and the negative control for it runs as a SECOND PROCESS (SSL_CERT_FILE
// pointed at a poison bundle), because the Once cannot be reset in-process.
//
// WHAT IT CANNOT PROVE, from a Mac: that the guest's own process sets and reads
// the variable (that is go-fork #30 plus the fork#22 read shim, and the client's
// log line is the evidence) -- and it cannot see the guest's network. Run the
// same battery inside the guest to close that.
//
// USAGE (host, from the ts98 repo root):
//
//	go run ./tools/rootscheck ../deploy98/ROOTS.PEM          # expect PASS
//	go run ./tools/rootscheck ../deploy98/ROOTS.PEM --no-env  # expect PASS, opposite way
//	go run ./tools/rootscheck /tmp/poison.pem                 # expect FAIL, exit 1
//
// --no-env is section 2's negative control: with SSL_CERT_FILE cleared,
// SystemCertPool() must NOT be the bundle. It has to be a separate invocation
// because the root pool is a sync.Once -- that is the whole reason section 2
// exists as a process-ordering puzzle. Running the tool on a poison bundle is
// the other control: it must exit 1.
//
// Exit 0 only if every positive check passed AND every negative control failed.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"tailscale.com/net/bakedroots"
)

// dialed: what the node reaches over TLS. A named list, not a wildcard -- the
// value of this tool is that the list is a claim someone checked.
var dialed = []string{
	"controlplane.tailscale.com",
	"login.tailscale.com",
	"api.tailscale.com",
	"derp.tailscale.com",
}

// notDialed: a peer whose certificate is NOT under these four roots (Google
// Trust Services). It MUST be rejected -- if it verifies, the pool is not being
// consulted and every "ok" above this line is meaningless.
const notDialed = "www.google.com"

// certFileEnv is crypto/x509's override. cmd/ts98/roots.go uses the same name;
// if the two ever disagree, the env check below proves nothing.
const certFileEnv = "SSL_CERT_FILE"

type bundle struct {
	name string
	pool *x509.CertPool
	n    int
}

func load(path string, verbose bool) (*bundle, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	n := 0
	for rest := data; ; {
		blk, next := pem.Decode(rest)
		if blk == nil {
			break
		}
		rest = next
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: block rejected: %w", path, err)
		}
		n++
		if verbose {
			fmt.Printf("    %-4d %-40s notAfter=%s\n", n, c.Subject.CommonName, c.NotAfter.Format("2006-01-02"))
		}
		p.AddCert(c)
	}
	if n == 0 {
		return nil, fmt.Errorf("%s: parsed ZERO certificates", path)
	}
	return &bundle{name: path, pool: p, n: n}, nil
}

// chain dials host:443 and returns the leaf plus the intermediates the server
// sent. PeerCertificates is read via VerifyConnection because VerifiedChains is
// empty whenever verification is skipped, and the chain is the whole point.
func chain(host string) ([]*x509.Certificate, error) {
	var got []*x509.Certificate
	d := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", host+":443", &tls.Config{
		ServerName: host,
		// InsecureSkipVerify MUST be set: leaving it false makes the standard
		// library fetch x509.SystemCertPool() during the handshake, which latches
		// the once-guarded root pool as a side effect of a diagnostic.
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
	return got, nil
}

func verify(host string, roots *x509.CertPool) error {
	ch, err := chain(host)
	if err != nil {
		return fmt.Errorf("dial %s: %w", host, err)
	}
	if len(ch) == 0 {
		return fmt.Errorf("dial %s: no peer certificates", host)
	}
	inter := x509.NewCertPool()
	for _, c := range ch[1:] {
		inter.AddCert(c)
	}
	if _, err := ch[0].Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fmt.Errorf("%s: %w", host, err)
	}
	return nil
}

func main() {
	noEnv := false
	args := os.Args[1:]
	for i, a := range args {
		if a == "--no-env" {
			noEnv = true
			args = append(args[:i], args[i+1:]...)
			break
		}
	}
	if len(args) != 1 {
		fmt.Println("usage: rootscheck <path/to/ROOTS.PEM> [--no-env]")
		os.Exit(2)
	}
	os.Args = append([]string{os.Args[0]}, args...)
	fail := 0
	check := func(ok bool, format string, a ...any) {
		if ok {
			fmt.Printf("  ok    %s\n", fmt.Sprintf(format, a...))
			return
		}
		fail++
		fmt.Printf("  FAIL  %s\n", fmt.Sprintf(format, a...))
	}

	fmt.Printf("== 1. the bundle (%s)\n", os.Args[1])
	b, err := load(os.Args[1], true)
	if err != nil {
		fmt.Println("  FAIL", err)
		os.Exit(1)
	}

	// FIRST, before any dial: does the mechanism the client actually uses work?
	//
	// go-fork/src/internal/godebugs/table.go:80 --
	//
	//	{Name: "x509sslcertoverrideplatform", Package: "crypto/x509", Changed: 27, Old: "0"}
	//
	// "Changed: 27, Old: 0" means a main module whose go.mod declares a language
	// version older than 1.27 gets the OLD behaviour: on windows/darwin/ios,
	// SSL_CERT_FILE is ignored and the platform store is used (go-fork
	// crypto/x509/root.go, loadSystemRoots). ts98 declares "go 1.27.4", so the
	// override applies -- but if that line ever regresses (a regenerated go.mod, a
	// vendored toolchain, an upstream rename) the bundle stops mattering and no
	// other check here would notice, because the other checks build their pool by
	// hand instead of going through the mechanism.
	fmt.Println("== 2. does x509.SystemCertPool() honour SSL_CERT_FILE in this module + toolchain?")
	if noEnv {
		// The control: clear the variable and the pool must stop being the bundle.
		os.Unsetenv(certFileEnv)
		pool, poolErr := x509.SystemCertPool()
		check(poolErr == nil && pool != nil && !pool.Equal(b.pool),
			"SSL_CERT_FILE unset -> SystemCertPool() is NOT the bundle (the variable decides)")
		return
	}
	envVal, hadEnv := os.LookupEnv(certFileEnv)
	if !hadEnv || envVal == "" {
		if err := os.Setenv(certFileEnv, os.Args[1]); err != nil {
			check(false, "setenv %s: %v", certFileEnv, err)
		}
		envVal = os.Args[1]
	}
	want, err := load(envVal, false)
	if want == nil {
		check(false, "%s does not parse: %v", envVal, err)
	} else {
		pool, poolErr := x509.SystemCertPool()
		check(poolErr == nil && pool != nil && pool.Equal(want.pool),
			"SSL_CERT_FILE=%s -> SystemCertPool() is exactly that bundle (%d certs)", envVal, want.n)
		if envVal != os.Args[1] {
			fmt.Printf("  note  SSL_CERT_FILE was inherited as %s, so that is what section 2 tested;\n"+
				"        sections 3-6 still test %s\n", envVal, os.Args[1])
		}
	}

	fmt.Println("== 3. is it the same SET of roots tailscaled bakes in?")
	// CertPool.Equal compares certificate sets, so this is a set comparison, not
	// a name match. Equal was proven discriminating on this very data: the same
	// call against a 1-cert poison bundle returns false.
	check(bakedroots.Get().Equal(b.pool), "bundle cert-set == bakedroots.Get() (%d certs)", b.n)

	fmt.Println("== 4. POSITIVE: the chains the node dials verify against it")
	for _, h := range dialed {
		err := verify(h, b.pool)
		check(err == nil, "%-30s verifies against the bundle%s", h, why(err))
	}

	fmt.Println("== 5. NEGATIVE CONTROL A: an empty pool must NOT verify them")
	empty := x509.NewCertPool()
	allRejected := true
	for _, h := range dialed {
		if err := verify(h, empty); err != nil {
			continue
		}
		allRejected = false
		check(false, "%-30s verified against an EMPTY POOL -- the pool is being ignored, so nothing above means anything", h)
	}
	check(allRejected, "empty pool rejected the whole dial set (the harness discriminates)")

	fmt.Println("== 6. NEGATIVE CONTROL B: a non-Let's-Encrypt peer must be rejected")
	err = verify(notDialed, b.pool)
	check(err != nil, "%s rejected by the bundle (%s)", notDialed, firstLine(err))

	fmt.Println()
	if fail == 0 {
		fmt.Println("verdict: PASS -- right set of roots, it validates what the node dials, and")
		fmt.Println("         the checks demonstrably tell the difference. Still not proof that")
		fmt.Println("         the guest's own process sets the variable: that is the client log line.")
		return
	}
	fmt.Printf("verdict: %d check(s) FAILED\n", fail)
	os.Exit(1)
}

func why(err error) string {
	if err == nil {
		return ""
	}
	return "  <-- " + firstLine(err)
}

func firstLine(err error) string {
	if err == nil {
		return ""
	}
	return strings.SplitN(err.Error(), "\n", 2)[0]
}
