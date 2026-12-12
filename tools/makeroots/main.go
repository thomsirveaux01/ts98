// Command makeroots builds ROOTS.PEM — the TLS trust-anchor bundle the Windows
// 98 node is handed — out of the CA roots Tailscale itself bakes into
// tailscaled. It writes a file; it never copies one.
//
// WHY THIS EXISTS. Windows 98 has no usable certificate store for modern TLS
// (the fork gates CryptoAPI out: go-fork/src/crypto/x509/root_win9x_gate.go),
// so crypto/x509 has to be pointed at a PEM bundle by SSL_CERT_FILE — see
// cmd/ts98/roots.go. The bundle that had been on the install media was a copy
// of the build machine's own /etc/ssl/cert.pem: 123 roots, undocumented
// provenance, and it changed whenever the host OS did. That is not a shippable
// artefact, and it was also WRONG in a way nobody noticed:
//
//	leaf(controlplane.tailscale.com) -> YE2 -> Root YE -> cross-signed by
//	ISRG Root X2 -> cross-signed by ISRG Root X1
//
// Measured 2026-12-11 against the live endpoints: control plane, login, api and
// four DERP servers all present Let's Encrypt chains whose ROOT is "Root YE",
// reaching the old bundle only by following two cross-signatures down to
// ISRG Root X1. Cross-signatures are short-lived by design, so "it works" was a
// loan from a deadline. Tailscale's own baked roots contain Root YE directly.
//
// WHY BAKED ROOTS RATHER THAN A BIGGER LIST. These are the exact roots
// tailscaled trusts when a platform store lets it down (net/tlsdial sets
// opts.Roots = bakedroots.Get() as its last-ditch verification, and
// net/dnscache does the same). Matching them means our trust anchors are the
// vendor's, are version-pinned with the vendored tree, and are reproducible
// from this repo alone.
//
// THE TRADE-OFF, STATED SO IT IS NOT REDISCOVERED AS A MYSTERY. Four roots
// fail where 123 would not, if a TLS peer we ever have to reach stops being
// Let's Encrypt. Checked on 2026-12-11: nothing the node dials is. The control
// plane and DERP are LE (above), and this tailnet has no DoH or DoT resolver in
// its netmap (tailscale debug netmap -> DNS.Resolvers empty), which matters
// because dns.google serves a Google Trust Services cert that these four do NOT
// cover. If a future build enables DoH or reaches a non-LE endpoint, this file
// is the thing to revisit — add the specific missing root, do not go back to
// dumping the host's store.
//
// WHAT IT READS. ts/net/bakedroots/bakedroots.go, the vendored
// BSD-3-Clause Tailscale file, at the pinned release (v1.106.4). It takes the
// four raw string constants in the same order and with the same concatenation
// as that package's Get():
//
//	roots.parsePEM([]byte(letsEncryptX1 + letsEncryptX2 + letsEncryptYE + letsEncryptYR))
//
// Parsing the Go source (rather than retyping base64) is the point: the cert
// bytes here are byte-for-byte the upstream bytes, and if upstream renames or
// adds a constant this command fails loudly instead of shipping a silently
// stale bundle. Every certificate emitted is parsed and its expiry checked
// before the file is written.
//
// USAGE (from the ts98 repo root; the default -src is relative to it):
//
//	go run ./tools/makeroots -out ../deploy98/ROOTS.PEM
//
// The PEM body is emitted with upstream line endings and upstream base64,
// untouched. The only thing added is the provenance banner above the first
// BEGIN line, which encoding/pem skips — crypto/x509 loads this with
// CertPool.AppendCertsFromPEM (go-fork root.go loadOnDiskRoots), whose decoder
// ignores anything before the first PEM block.
package main

import (
	"crypto/x509"
	"encoding/pem"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"time"
)

// rootConsts mirrors Get() in bakedroots.go, in order. If upstream adds a fifth
// root, this list and that function drift apart — which is exactly the failure
// this program is built to make loud, so -check reports the consts present in
// the source but not listed here.
var rootConsts = []string{"letsEncryptX1", "letsEncryptX2", "letsEncryptYE", "letsEncryptYR"}

// banner is provenance, not data. Keep it ASCII: this file lands on FAT.
const banner = `; ROOTS.PEM - TLS trust anchors for the ts98 Windows 98 node.
;
; GENERATED, DO NOT EDIT AND DO NOT COPY A BUNDLE IN FROM SOMEWHERE.
; Built by: ts98> go run ./tools/makeroots -out ROOTS.PEM
; Source:   tailscale.com ts/net/bakedroots/bakedroots.go (BSD-3-Clause),
;           the same roots tailscaled bakes in and falls back to in
;           net/tlsdial and net/dnscache.
; Contents: the Let's Encrypt Generation X and Generation Y roots listed
;           below, and nothing else. See tools/makeroots/main.go for why
;           four is the right number and what it would take to change it.
;
`

func main() {
	src := flag.String("src", "../tailscale-98/net/bakedroots/bakedroots.go", "path to bakedroots.go in the vendored tailscale tree")
	out := flag.String("out", "", "file to write (empty: stdout)")
	flag.Parse()

	if err := run(*src, *out); err != nil {
		fmt.Fprintln(os.Stderr, "makeroots: "+err.Error())
		os.Exit(1)
	}
}

func run(srcPath, outPath string) error {
	consts, err := stringConsts(srcPath)
	if err != nil {
		return err
	}

	// Report anything upstream has that we are not emitting. This is the drift
	// alarm: a new root appears in the source and silently does not reach the
	// guest is the one way this design fails quietly.
	var extra []string
	for name := range consts {
		if !strings.HasPrefix(name, "letsEncrypt") {
			continue
		}
		known := false
		for _, want := range rootConsts {
			if name == want {
				known = true
			}
		}
		if !known {
			extra = append(extra, name)
		}
	}
	if len(extra) > 0 {
		return fmt.Errorf("%s defines %d letsEncrypt* constant(s) this program does not emit (%s); update rootConsts and Get()'s order in main.go",
			srcPath, len(extra), strings.Join(extra, ", "))
	}

	var body strings.Builder
	for _, name := range rootConsts {
		pemText, ok := consts[name]
		if !ok {
			return fmt.Errorf("%s: constant %s not found -- upstream renamed or removed it; do not guess a replacement, re-read the pinned tree", srcPath, name)
		}
		if err := describe(name, pemText); err != nil {
			return err
		}
		body.WriteString(pemText)
	}

	out := banner + body.String()
	if outPath == "" {
		fmt.Print(out)
		return nil
	}
	if err := os.WriteFile(outPath, []byte(out), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", outPath, err)
	}
	fmt.Printf("wrote %s (%d bytes, %d roots)\n", outPath, len(out), len(rootConsts))
	return nil
}

// stringConsts parses a Go file and returns every top-level string constant as
// literal text, with Go quoting removed. Raw strings in backquotes come back as
// their contents, which is what bakedroots.go uses.
func stringConsts(path string) (map[string]string, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	out := map[string]string{}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok || len(vs.Values) != 1 {
				continue
			}
			lit, ok := vs.Values[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				continue
			}
			val, err := strconv.Unquote(lit.Value)
			if err != nil {
				return nil, fmt.Errorf("%s: unquote %s: %w", path, vs.Names[0].Name, err)
			}
			for _, n := range vs.Names {
				out[n.Name] = val
			}
		}
	}
	return out, nil
}

// describe parses one constant's PEM text and refuses to emit it unless it is
// exactly one well-formed, currently-valid X.509 certificate.
func describe(name, pemText string) error {
	var got int
	rest := []byte(pemText)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			return fmt.Errorf("%s: PEM block of type %q", name, block.Type)
		}
		got++
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("%s: parse: %w", name, err)
		}
		now := time.Now()
		expired := now.After(cert.NotAfter)
		status := "ok"
		if expired {
			status = "EXPIRED"
		}
		fmt.Printf("%-14s %-34s notAfter %s  %s\n", name, cert.Subject.CommonName,
			cert.NotAfter.UTC().Format("2006-01-02"), status)
		if expired {
			return fmt.Errorf("%s: %s expired %s -- the pinned tree is too old to ship", name, cert.Subject.CommonName, cert.NotAfter.UTC())
		}
		if cert.NotBefore.After(now) {
			return fmt.Errorf("%s: %s is not valid until %s", name, cert.Subject.CommonName, cert.NotBefore.UTC())
		}
	}
	if got != 1 {
		return fmt.Errorf("%s: contains %d certificates, expected 1", name, got)
	}
	return nil
}
