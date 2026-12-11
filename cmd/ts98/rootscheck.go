// `ts98 roots-check` — prove that ROOTS.PEM is the thing THIS process trusts,
// on the machine that has to trust it.
//
// WHY THIS EXISTS. tools/rootscheck runs on the Mac and proves the BUNDLE is
// right. It cannot prove anything about the guest, and the guest is where the
// trust decision happens. What was unproven after go-fork #30: the client logs
// "trust anchors: C:\TS98\ROOTS.PEM (4 certificates)", which shows Setenv
// succeeded and that OUR parser read the file -- it does not show that
// crypto/x509 in that process read it. Two reasons that is a real gap:
//
//   - tailscale's net/tlsdial falls back to its compiled-in baked roots whenever
//     system roots fail, so a node can be online and healthy with the bundle
//     completely ignored (rules.md, docs/20).
//   - x509 silently ignores SSL_CERT_FILE unless the main module declares go
//     >= 1.27 (internal/godebugs x509sslcertoverrideplatform); on Windows the
//     old behaviour never reads the file at all.
//
// WHAT MAKES THIS A TEST RATHER THAN A REASSURANCE. Two legs, run as two
// processes, and each leg contains a check that fails if the variable is being
// ignored:
//
//   leg A (normal)     the process's own SystemCertPool() is exactly the bundle
//                      named by SSL_CERT_FILE; the four Tailscale hosts verify
//                      through the STANDARD verification path; and
//                      www.google.com -- a Google Trust Services certificate,
//                      under none of these four roots -- must be REJECTED. Only
//                      a pool equal to our bundle both accepts Tailscale and
//                      rejects Google.
//   leg B (poison)     a second process whose SSL_CERT_FILE points at a
//                      self-signed single-root CA that signs nothing. The pool
//                      must equal THAT bundle (an empty pool -- what an ignored
//                      variable produces on 9x -- is not equal to a one-cert
//                      pool), and every Tailscale dial must now fail with
//                      unknown-authority specifically, not with a network error.
//
// The legs cannot be merged into one process because the root pool is a
// sync.Once: whoever touches it first wins for the life of the process. So the
// launcher batch runs this command twice, with SET SSL_CERT_FILE between them.
//
// WHY THE REPORT GOES TO A FILE. Go stdout does not reach a command.com
// redirect on this guest, and a console program launched from Run closes its
// window on exit (docs/04 §8). The file is the result; stdout is a courtesy to
// whoever is watching.

package main

import (
	"crypto/md5"
	"crypto/x509"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"time"

	"ts98/internal/rootsbattery"
)

func cmdRootsCheck(args []string) int {
	fs := flag.NewFlagSet("roots-check", flag.ExitOnError)
	outPath := fs.String("out", `c:\ts98\rchk.txt`, "report file; use an 8.3 name on the guest")
	poisonPath := fs.String("make-poison", "", "write a self-signed single-root PEM here before running the battery (for the next run's poison leg)")
	expectPoison := fs.Bool("expect-poison", false, "this run's SSL_CERT_FILE names a NON-Tailscale bundle: the dials must fail with unknown-authority")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	rep, err := newReport(*outPath)
	if err != nil {
		// No report and no console means the run left nothing behind, which is
		// indistinguishable from never having run. Say it loudly where we can.
		fmt.Printf("roots-check: CANNOT OPEN REPORT %s: %v\n", *outPath, err)
		return 1
	}
	defer rep.close()

	rep.line("ts98 roots-check -- is ROOTS.PEM the pool this process verifies with?")
	rep.line("build: %s%s", version, buildStamp())
	rep.line("time:  %s", time.Now().Format("2006-01-02 15:04:05"))
	if exe, err := os.Executable(); err == nil {
		rep.line("exe:   %s", exe)
	}
	if wd, err := os.Getwd(); err == nil {
		rep.line("cwd:   %s", wd)
	}
	rep.line("mode:  %s", map[bool]string{true: "POISON (dials must be rejected)", false: "NORMAL"}[*expectPoison])

	// ---- 1. what the client's own startup did, and what the environment says now
	//
	// rootsNote is the return value of ensureTLSRoots(), which main() calls as
	// its first statement -- so this is the client's own decision, not a
	// reimplementation of it.
	rep.line("")
	rep.line("== 1. the trust path this process took, in its own words")
	rep.line("   ensureTLSRoots: %s", rootsNote)
	rep.line("   candidates it looked at:")
	for _, c := range rootsCandidates() {
		rep.line("     %s", c)
	}
	val, had := os.LookupEnv(rootsbattery.CertFileEnv)
	if !had {
		rep.check(false, "%s is NOT set in this process's environment", rootsbattery.CertFileEnv)
		rep.line("")
		rep.line("verdict: FAIL -- nothing to check; the variable the whole mechanism runs on is absent")
		return 1
	}
	rep.check(true, "%s read back in this process = %s", rootsbattery.CertFileEnv, val)
	fi, err := os.Stat(val)
	if err != nil {
		rep.check(false, "stat %s: %v", val, err)
		return 1
	}
	rep.line("   file: %d bytes  md5=%s", fi.Size(), fileMD5(val))

	poisonFile := ""
	if *poisonPath != "" {
		poisonFile = *poisonPath
		writePoison(rep, *poisonPath)
	}

	// ---- 2. the decisive check, and it must happen BEFORE any dial
	//
	// x509.SystemCertPool() latches the process-wide root pool (sync.Once). Every
	// handshake below reads that latched pool, so if this comparison is done
	// after a dial, the dial decided what "the system pool" means. Order here is
	// the test being valid; do not reorder it.
	rep.line("")
	rep.line("== 2. does THIS process's x509 use that file? (checked before any dial)")
	named, err := rootsbattery.Load(val)
	if err != nil {
		rep.check(false, "parse %s: %v", val, err)
		return 1
	}
	for i, s := range named.Subjects {
		rep.line("   cert %d: %s", i+1, s)
	}
	pool, poolErr := rootsbattery.SystemPool()
	if poolErr != nil {
		rep.check(false, "x509.SystemCertPool() returned an error: %v", poolErr)
	}
	if pool == nil {
		rep.check(false, "x509.SystemCertPool() returned a nil pool -- nothing can verify")
		return 1
	}
	// Equal compares certificate SETS, so this is not a name match. It is the
	// check that carries both legs: in the normal leg it says the pool IS the
	// bundle; in the poison leg it says the pool IS THE POISON -- and a pool
	// produced by an ignored variable (empty on Win9x) is not equal to a
	// one-certificate pool, so the leg cannot pass vacuously.
	rep.check(pool.Equal(named.Pool),
		"SystemCertPool() is exactly the %d certificate(s) named by %s", named.Count, rootsbattery.CertFileEnv)
	rep.check(!pool.Equal(x509.NewCertPool()), "SystemCertPool() is not the empty pool")

	// ---- 3. the node's own verification path
	//
	// rootsbattery.Handshake passes no RootCAs and no InsecureSkipVerify, so
	// crypto/tls reaches for the pool latched above -- the same path every real
	// connection this node makes takes.
	rep.line("")
	rep.line("== 3. real handshakes through the standard verification path")
	for _, h := range rootsbattery.DialHosts {
		err := rootsbattery.Handshake(h)
		if *expectPoison {
			ok := rootsbattery.IsUnknownAuthority(err)
			rep.check(ok, "%-28s rejected as a trust decision (want unknown-authority)", h)
			if !ok {
				for _, l := range rootsbattery.Diagnose(h, err) {
					rep.line("%s", l)
				}
				if err == nil {
					rep.line("      it VERIFIED -- the poison bundle is not being used")
				}
			}
			continue
		}
		rep.check(err == nil, "%-28s verified against this process's pool%s", h, errSuffix(err))
		if err != nil {
			for _, l := range rootsbattery.Diagnose(h, err) {
				rep.line("%s", l)
			}
		}
	}
	foreignErr := rootsbattery.Handshake(rootsbattery.ForeignHost)
	if *expectPoison {
		rep.line("   note  %s: %s (no expectation in the poison leg)", rootsbattery.ForeignHost, orNone(foreignErr))
	} else {
		// The control that cannot be faked. A platform store, a Mozilla bundle or
		// tailscale's baked fallback all accept Google; only our four roots reject
		// it while still accepting Tailscale.
		rep.check(rootsbattery.IsUnknownAuthority(foreignErr),
			"%s REJECTED by this process's pool (%s) -- the pool is our bundle, not a general one",
			rootsbattery.ForeignHost, orNone(foreignErr))
	}

	// ---- 4. controls that prove the harness can fail
	//
	// These pass a pool in explicitly, so they do not touch the latched Once and
	// are safe to run at this point in the process.
	rep.line("")
	rep.line("== 4. controls: the checks demonstrably tell two pools apart")
	chain, err := rootsbattery.PeerChain("api.tailscale.com")
	if err != nil {
		rep.check(false, "capture api.tailscale.com chain: %v", err)
	} else {
		rep.line("   chain from api.tailscale.com: %d certificate(s)", len(chain))
		got := rootsbattery.VerifyChain("api.tailscale.com", chain, named.Pool)
		if *expectPoison {
			rep.check(got != nil, "captured chain REJECTED by the poison pool%s", errSuffix(got))
		} else {
			rep.check(got == nil, "captured chain ACCEPTED by the bundle%s", errSuffix(got))
		}
		rep.check(rootsbattery.VerifyChain("api.tailscale.com", chain, x509.NewCertPool()) != nil,
			"captured chain REJECTED by an empty pool")
		pz, perr := rootsbattery.GeneratePoisonRoot()
		if perr != nil {
			rep.check(false, "generate poison root: %v", perr)
		} else if poisonFile == "" {
			rep.check(rootsbattery.VerifyChain("api.tailscale.com", chain, poolOfPEM(pz)) != nil,
				"captured chain REJECTED by a fresh self-signed root")
		}
	}

	rep.line("")
	if rep.fail == 0 {
		if *expectPoison {
			rep.line("verdict: PASS (poison leg) -- this process's trust pool IS the file SSL_CERT_FILE")
			rep.line("         names: pointing it at an unrelated root changed which handshakes pass.")
		} else {
			rep.line("verdict: PASS -- inside this process, on this machine, x509 verifies")
			rep.line("         against %s:", named.Path)
			rep.line("         Tailscale accepted, Google rejected, an unrelated root would be")
			rep.line("         rejected too. The poison leg is the other half of this proof.")
		}
		return 0
	}
	rep.line("verdict: FAIL -- %d check(s) failed", rep.fail)
	return 1
}

// writePoison stages the bundle the NEXT process will be pointed at. It is a
// separate file, never ROOTS.PEM, so a failed run cannot leave the machine
// without working trust anchors.
func writePoison(rep *reportWriter, path string) {
	rep.line("")
	rep.line("== 0. staging the poison bundle for the next run")
	pemBytes, err := rootsbattery.GeneratePoisonRoot()
	if err != nil {
		rep.check(false, "%v", err)
		return
	}
	_ = os.Remove(path)
	f, err := os.Create(path)
	if err != nil {
		rep.check(false, "create %s: %v", path, err)
		return
	}
	_, werr := f.Write(pemBytes)
	cerr := f.Close() // FAT records the size on close: close before anything reads it.
	if werr != nil || cerr != nil {
		rep.check(false, "write %s: write=%v close=%v", path, werr, cerr)
		return
	}
	p, err := rootsbattery.Load(path)
	if err != nil {
		rep.check(false, "read %s back: %v", path, err)
		return
	}
	rep.check(p.Count == 1, "%s written and re-read: %d certificate, md5=%s", path, p.Count, fileMD5(path))
}

// ---- report plumbing

type reportWriter struct {
	f    *os.File
	path string
	fail int
}

func newReport(path string) (*reportWriter, error) {
	// Delete before creating. os.Create's truncation on 9x depends on go-fork
	// #29, and a report is exactly the file nobody should mistake for a previous
	// run's. If the remove fails because it does not exist, that is fine; any
	// other failure still gets a chance at Create.
	_ = os.Remove(path)
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	return &reportWriter{f: f, path: path}, nil
}

func (r *reportWriter) line(format string, a ...any) {
	s := fmt.Sprintf(format, a...)
	fmt.Println(s)
	if _, err := r.f.WriteString(s + "\r\n"); err != nil {
		fmt.Printf("(report write to %s failed: %v)\n", r.path, err)
	}
}

func (r *reportWriter) check(ok bool, format string, a ...any) {
	if ok {
		r.line("  ok    %s", fmt.Sprintf(format, a...))
		return
	}
	r.fail++
	r.line("  FAIL  %s", fmt.Sprintf(format, a...))
}

func (r *reportWriter) close() {
	if r.f == nil {
		return
	}
	if err := r.f.Sync(); err != nil {
		fmt.Printf("(report sync failed: %v)\n", err)
	}
	if err := r.f.Close(); err != nil {
		fmt.Printf("(report close failed: %v)\n", err)
	}
}

// ---- small helpers, kept local so this file stays readable as a procedure

func fileMD5(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return "unreadable: " + err.Error()
	}
	defer f.Close()
	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return "read error: " + err.Error()
	}
	return hex.EncodeToString(h.Sum(nil))
}

func poolOfPEM(pemBytes []byte) *x509.CertPool {
	p := x509.NewCertPool()
	p.AppendCertsFromPEM(pemBytes)
	return p
}

func errSuffix(err error) string {
	if err == nil {
		return ""
	}
	return "  <-- " + rootsbattery.FirstLine(err)
}

func orNone(err error) string {
	if err == nil {
		return "verified"
	}
	return rootsbattery.FirstLine(err)
}

// buildStamp reports the commit this binary was built from, so a report can
// never be attributed to the wrong build. Empty when built without VCS info.
func buildStamp() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	var rev, modified string
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			modified = s.Value
		}
	}
	if rev == "" {
		return ""
	}
	if modified == "true" {
		rev += "-dirty"
	}
	return "  commit " + rev
}
