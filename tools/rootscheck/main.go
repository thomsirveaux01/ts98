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
// THE CHECKS LIVE IN internal/rootsbattery, shared with `ts98 roots-check`,
// which runs the same battery inside the client process on the guest. This tool
// answers "is the bundle right?"; that one answers "does the process that has to
// trust it actually load it?" -- a question a Mac cannot answer.
//
// THE ORDER OF THE SECTIONS IS LOAD-BEARING. crypto/x509 loads its roots once
// and caches them (systemRootsPool -> sync.Once), and a plain tls.Dial with
// InsecureSkipVerify unset calls x509.SystemCertPool() itself even when a
// VerifyConnection hook does the real checking
// (go-fork/src/crypto/tls/handshake_client.go, verifyServerCertificate:
// "} else if !c.config.InsecureSkipVerify {"). So dialing anything BEFORE the
// env-var check latches the pool with whatever SSL_CERT_FILE was at that
// moment. Measured the wrong way first: sections 1-5 dialed, then the check
// reported the bundle being ignored -- a false negative caused by this tool, not
// by the code under test. The env/pool check therefore runs first, and the
// negative control for it runs as a SECOND PROCESS (--no-env), because the Once
// cannot be reset in-process.
//
// USAGE (host, from the ts98 repo root):
//
//	go run ./tools/rootscheck ../deploy98/ROOTS.PEM          # expect PASS
//	go run ./tools/rootscheck ../deploy98/ROOTS.PEM --no-env  # expect PASS, opposite way
//	go run ./tools/rootscheck /tmp/poison.pem                 # expect FAIL, exit 1
//
// --no-env is section 2's negative control: with SSL_CERT_FILE cleared,
// SystemCertPool() must NOT be the bundle. It has to be a separate invocation
// because the root pool is a sync.Once. Running the tool on a poison bundle is
// the other control: it must exit 1.
//
// Exit 0 only if every positive check passed AND every negative control failed.
package main

import (
	"crypto/x509"
	"fmt"
	"os"
	"strings"

	"tailscale.com/net/bakedroots"

	"ts98/internal/rootsbattery"
)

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
	b, err := rootsbattery.Load(os.Args[1])
	if err != nil {
		fmt.Println("  FAIL", err)
		os.Exit(1)
	}
	for i, s := range b.Subjects {
		fmt.Printf("    %-4d %s\n", i+1, s)
	}

	// FIRST, before any dial: does the mechanism the client actually use work?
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
	fmt.Printf("== 2. does x509.SystemCertPool() honour %s in this module + toolchain?\n", rootsbattery.CertFileEnv)
	if noEnv {
		// The control: clear the variable and the pool must stop being the bundle.
		os.Unsetenv(rootsbattery.CertFileEnv)
		pool, poolErr := rootsbattery.SystemPool()
		check(poolErr == nil && pool != nil && !pool.Equal(b.Pool),
			"%s unset -> SystemCertPool() is NOT the bundle (the variable decides)", rootsbattery.CertFileEnv)
		fmt.Println()
		if fail == 0 {
			fmt.Println("verdict: PASS (control leg)")
			return
		}
		fmt.Printf("verdict: %d check(s) FAILED\n", fail)
		os.Exit(1)
	}
	envVal, hadEnv := os.LookupEnv(rootsbattery.CertFileEnv)
	if !hadEnv || envVal == "" {
		if err := os.Setenv(rootsbattery.CertFileEnv, os.Args[1]); err != nil {
			check(false, "setenv %s: %v", rootsbattery.CertFileEnv, err)
		}
		envVal = os.Args[1]
	}
	want, err := rootsbattery.Load(envVal)
	if want == nil {
		check(false, "%s does not parse: %v", envVal, err)
	} else {
		pool, poolErr := rootsbattery.SystemPool()
		check(poolErr == nil && pool != nil && pool.Equal(want.Pool),
			"%s=%s -> SystemCertPool() is exactly that bundle (%d certs)", rootsbattery.CertFileEnv, envVal, want.Count)
		if envVal != os.Args[1] {
			fmt.Printf("  note  %s was inherited as %s, so that is what section 2 tested;\n"+
				"        sections 3-6 still test %s\n", rootsbattery.CertFileEnv, envVal, os.Args[1])
		}
	}

	fmt.Println("== 3. is it the same SET of roots tailscaled bakes in?")
	// CertPool.Equal compares certificate sets, so this is a set comparison, not
	// a name match. Equal was proven discriminating on this very data: the same
	// call against a 1-cert poison bundle returns false.
	check(bakedroots.Get().Equal(b.Pool), "bundle cert-set == bakedroots.Get() (%d certs)", b.Count)

	fmt.Println("== 4. POSITIVE: the chains the node dials verify against it")
	for _, h := range rootsbattery.DialHosts {
		err := verify(h, b.Pool)
		check(err == nil, "%-30s verifies against the bundle%s", h, why(err))
	}

	fmt.Println("== 5. NEGATIVE CONTROL A: an empty pool must NOT verify them")
	empty := x509.NewCertPool()
	allRejected := true
	for _, h := range rootsbattery.DialHosts {
		if err := verify(h, empty); err != nil {
			continue
		}
		allRejected = false
		check(false, "%-30s verified against an EMPTY POOL -- the pool is being ignored, so nothing above means anything", h)
	}
	check(allRejected, "empty pool rejected the whole dial set (the harness discriminates)")

	fmt.Println("== 6. NEGATIVE CONTROL B: a non-Let's-Encrypt peer must be rejected")
	err = verify(rootsbattery.ForeignHost, b.Pool)
	check(err != nil, "%s rejected by the bundle (%s)", rootsbattery.ForeignHost, firstLine(err))

	fmt.Println()
	if fail == 0 {
		fmt.Println("verdict: PASS -- right set of roots, it validates what the node dials, and")
		fmt.Println("         the checks demonstrably tell the difference. What this host run")
		fmt.Println("         cannot prove is anything about the guest: that is `ts98 roots-check`.")
		return
	}
	fmt.Printf("verdict: %d check(s) FAILED\n", fail)
	os.Exit(1)
}

// verify dials host and checks the chain it sent against a pool handed in. It
// deliberately does NOT go through the system pool -- these sections test the
// bundle, not the environment (section 2 does that, before any dial).
func verify(host string, roots *x509.CertPool) error {
	ch, err := rootsbattery.PeerChain(host)
	if err != nil {
		return fmt.Errorf("dial %s: %w", host, err)
	}
	if err := rootsbattery.VerifyChain(host, ch, roots); err != nil {
		return fmt.Errorf("%s: %w", host, err)
	}
	return nil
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
