// cmd/ts98/roots.go — finding the TLS trust anchors without being told.
//
// WHY THIS EXISTS. Windows 98 has no usable certificate store for modern TLS:
// its CryptoAPI chain verifier is a hard fault on 9x — the fork gates it out in
// go-fork/src/crypto/x509/root_win9x_gate.go — so the node has to be handed a
// PEM bundle instead. That bundle is ROOTS.PEM. Until now the only way to point
// at it was SSL_CERT_FILE, set by the launcher batch file, so `ts98 setup` run
// by hand — or any launcher that forgot the SET — got "unknown authority" from
// the control plane and looked like a broken node rather than a mis-staged one.
// That is exactly the failure a fresh install is most likely to hit, so the
// program now finds its own roots.
//
// WHY Setenv AT THE TOP OF main() IS EARLY ENOUGH. crypto/x509 loads its roots
// lazily: systemRootsPool() does once.Do(initSystemRoots), initSystemRoots calls
// loadSystemRoots(), and loadSystemRoots() reads SSL_CERT_FILE with os.Getenv at
// that moment (go-fork/src/crypto/x509/root.go — systemRootsPool at :36,
// initSystemRoots at :43, loadSystemRoots at :137). Nothing in x509 forces that
// once during package init, so a Setenv before the first TLS handshake still
// wins.
//
// The one way this breaks is a package-level `var x = f()` that does TLS before
// main() runs — Go runs those first (rules.md). So: after adding any import,
// re-run g2/vmprobes/audit_init_vars.py before trusting this.
//
// An explicit SSL_CERT_FILE in the environment always wins. A setting someone
// made is a decision; a guess should not override one.

package main

import (
	"os"
	"path/filepath"
)

// certFileEnvVar is crypto/x509's override (go-fork root.go:127). Named here so
// the string appears once.
const certFileEnvVar = "SSL_CERT_FILE"

// rootsFileName is the PEM bundle. UPPER + 8.3 on purpose: it lives on FAT
// alongside the driver, and COMMAND.COM cannot argument-match a long base name
// (docs/04).
const rootsFileName = "ROOTS.PEM"

// rootsNote remembers what ensureTLSRoots decided, so the line can be written
// once a log file exists. main() runs before one does.
var rootsNote string

// ensureTLSRoots points crypto/x509 at a ROOTS.PEM if one can be found and
// returns one line about what it did. Never fatal: a missing bundle produces a
// clear TLS error a moment later, and this function's job is to make that error
// name its cause.
func ensureTLSRoots() string {
	if v := os.Getenv(certFileEnvVar); v != "" {
		if _, err := os.Stat(v); err == nil {
			return certFileEnvVar + " already set to " + v
		}
		return certFileEnvVar + "=" + v + " does not exist; looking for " + rootsFileName
	}
	for _, cand := range rootsCandidates() {
		if _, err := os.Stat(cand); err != nil {
			continue
		}
		if err := os.Setenv(certFileEnvVar, cand); err != nil {
			return "could not set " + certFileEnvVar + ": " + err.Error()
		}
		return "trust anchors: " + cand
	}
	return "WARNING: no " + rootsFileName + " found beside ts98 or in c:\\ts98 — " +
		"TLS to the control plane will fail with an unknown-authority error"
}

// rootsCandidates, ordered by "most likely to be the bundle belonging to THIS
// copy of ts98": beside the executable, then its parent (the exe may run from a
// subfolder), then the standing install folder c:\ts98, then the current
// directory. Duplicates removed, so running from c:\ts98 does not report the
// same file three times.
func rootsCandidates() []string {
	seen := map[string]bool{}
	var out []string
	add := func(dir, name string) {
		if dir == "" {
			return
		}
		p := filepath.Join(dir, name)
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if exe, err := os.Executable(); err == nil {
		d := filepath.Dir(exe)
		add(d, rootsFileName)
		add(filepath.Dir(d), rootsFileName)
	}
	add(`c:\ts98`, rootsFileName)
	if wd, err := os.Getwd(); err == nil {
		add(wd, rootsFileName)
	}
	return out
}
