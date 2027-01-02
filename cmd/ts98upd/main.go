// Copyright (c) 2026 Andrew Cunningham. MIT licensed -- see LICENSE.
// SPDX-License-Identifier: MIT

//go:build windows

// Command ts98upd is TS98's update checker and downloader. The tray spawns
// it; it never touches the UI itself and its whole output contract is the
// status file it writes (see statusFile).
//
//	check [-current vX.Y.Z]  compare the newest GitHub release against -current
//	fetch                    download the newest release's update package and
//	                         verify its size and SHA-256, then stage it
//	setup                    download the release's setup.exe, verify it, and
//	                         hand off to the installer (one-click path for
//	                         releases with no update package)
//	install                  stop the daemon and app, copy the staged files
//	                         over the install, and restart the tray
//
// -repo names the GitHub repo whose latest release is the feed (default:
// the shipping repo); a test or staging feed is just another repo.
//
// The status file is line-based key=value, written whole on every transition:
//
//	state=uptodate|available|noasset|downloading|downloaded|setupdownloading|fail
//	latest=v1.1.0          newest release tag seen
//	current=v1.1.0          the -current this run compared against
//	asset=NAME              the update package asset
//	assetbytes=N            its announced size
//	checkedat=RFC3339       last SUCCESSFUL API contact; the tray's 24 h
//	                         window keys off this, so failures retry sooner
//	err=MESSAGE             why state=fail
package main

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"ts98/internal/quit98"
	"ts98/internal/report"
)

//go:embed roots/*.pem
var rootFS embed.FS

const (
	defaultRepo       = "thomsirveaux01/ts98"
	userAgent         = "TS98-Updater/1.1"
	updateAssetPrefix = "ts98-update-"
	sumsAssetName     = "SHA256SUMS.txt"
	apiTimeout        = 30 * time.Second
	stageSubdir       = "TS98UPD"
)

// updateFiles is the complete set a package may carry; staging entries
// outside this list are ignored, so leftovers from an older package can
// never install themselves.
var updateFiles = []string{
	"TS98.EXE", "TS98WIN.EXE", "TS98CLI.EXE", "TS98FIX.EXE",
	"3RDPARTY.TXT", "LICENSE.TXT",
}

// release is the slice of the releases/latest JSON this tool reads.
type release struct {
	TagName string  `json:"tag_name"`
	Assets  []asset `json:"assets"`
}

type asset struct {
	Name               string `json:"name"`
	Size               int    `json:"size"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

func main() {
	mode := flag.String("mode", "check", "check or fetch")
	current := flag.String("current", "", "the version this install reports (check)")
	repo := flag.String("repo", defaultRepo, "GitHub repo whose latest release is the update feed")
	status := flag.String("status", "", "status file path (default: next to this EXE)")
	out := flag.String("out", "", "also append the report to this file")
	force := flag.Bool("force", false, "check even if the last success is under 24 h old")
	flag.Parse()

	// The fetch download can legitimately run for minutes on a slow link, so
	// the watchdog is a hung-process backstop, not a speed limit.
	watchdog := 2 * time.Minute
	switch *mode {
	case "fetch", "setup":
		watchdog = 30 * time.Minute
	case "install":
		watchdog = 10 * time.Minute
	}
	quit98.Start(quit98.Options{Name: "TS98UPD", Watchdog: watchdog})

	log := report.New(*out)
	statusPath := *status
	if statusPath == "" {
		statusPath = filepath.Join(exeDir(), "TS98UPD.ST")
	}

	feedURL := "https://api.github.com/repos/" + *repo + "/releases/latest"
	var err error
	switch *mode {
	case "check":
		err = runCheck(log, statusPath, *current, feedURL, *force)
	case "fetch":
		err = runFetch(log, statusPath, feedURL)
	case "setup":
		err = runSetup(log, statusPath, feedURL)
	case "install":
		err = runInstall(log, statusPath)
	default:
		err = fmt.Errorf("unknown mode %q", *mode)
	}
	if err != nil {
		log.F("ERROR %v", err)
		writeStatus(statusPath, map[string]string{"state": "fail", "err": err.Error()})
	}
	fmt.Println(log.Summary())
	if err != nil {
		os.Exit(1)
	}
}

func exeDir() string {
	if exe, err := os.Executable(); err == nil {
		return filepath.Dir(exe)
	}
	return "."
}

func runCheck(log *report.Log, statusPath, current, feedURL string, force bool) error {
	if current == "" {
		return fmt.Errorf("check needs -current")
	}
	if !force && statusFresh(statusPath) {
		log.F("check skipped: last successful check is under 24 h old")
		return nil
	}
	rel, err := fetchLatest(log, feedURL)
	if err != nil {
		return err
	}
	fields := map[string]string{
		"latest":    rel.TagName,
		"current":   current,
		"checkedat": time.Now().Format(time.RFC3339),
	}
	switch {
	case compareVersions(rel.TagName, current) <= 0:
		fields["state"] = "uptodate"
		log.F("%s is up to date with %s", current, rel.TagName)
	case updateAsset(rel) == nil:
		// A release without an update package is a manual-install release
		// (driver changes among them); the tray points at setup.exe instead.
		fields["state"] = "noasset"
		log.F("%s is newer but carries no %s* asset", rel.TagName, updateAssetPrefix)
	default:
		a := updateAsset(rel)
		fields["state"] = "available"
		fields["asset"] = a.Name
		fields["assetbytes"] = strconv.Itoa(a.Size)
		log.F("update available: %s (%s)", rel.TagName, a.Name)
	}
	writeStatus(statusPath, fields)
	return nil
}

func runFetch(log *report.Log, statusPath, feedURL string) error {
	rel, err := fetchLatest(log, feedURL)
	if err != nil {
		return err
	}
	a := updateAsset(rel)
	if a == nil {
		return fmt.Errorf("release %s carries no %s* asset", rel.TagName, updateAssetPrefix)
	}
	writeStatus(statusPath, map[string]string{
		"state": "downloading", "latest": rel.TagName,
		"asset": a.Name, "assetbytes": strconv.Itoa(a.Size),
		"checkedat": time.Now().Format(time.RFC3339),
	})

	sums, err := fetchSums(log, rel)
	if err != nil {
		return err
	}
	wantHash, ok := sums[a.Name]
	if !ok {
		return fmt.Errorf("%s has no %s line for %s", sumsAssetName, sumsAssetName, a.Name)
	}

	dest := filepath.Join(exeDir(), a.Name)
	if err := download(log, a, dest, wantHash); err != nil {
		// A partial package must never sit next to a good one: the tray keys
		// "ready to install" off state=downloaded, and a stale file would lie.
		os.Remove(dest)
		return err
	}
	if err := extractUpdate(log, dest, filepath.Join(exeDir(), stageSubdir)); err != nil {
		os.Remove(dest)
		return err
	}
	writeStatus(statusPath, map[string]string{
		"state": "downloaded", "latest": rel.TagName,
		"asset": a.Name, "assetbytes": strconv.Itoa(a.Size),
		"checkedat": time.Now().Format(time.RFC3339),
	})
	log.F("downloaded and verified %s", a.Name)
	return nil
}

// runSetup is the one-click handoff for releases that carry no update
// package: download setup.exe, verify it against the manifest, and start it.
func runSetup(log *report.Log, statusPath, feedURL string) error {
	rel, err := fetchLatest(log, feedURL)
	if err != nil {
		return err
	}
	a := setupAsset(rel)
	if a == nil {
		return fmt.Errorf("release %s carries no setup.exe asset", rel.TagName)
	}
	writeStatus(statusPath, map[string]string{
		"state": "setupdownloading", "latest": rel.TagName,
		"asset": a.Name, "assetbytes": strconv.Itoa(a.Size),
		"checkedat": time.Now().Format(time.RFC3339),
	})
	sums, err := fetchSums(log, rel)
	if err != nil {
		return err
	}
	wantHash, ok := sums["setup.exe"]
	if !ok {
		return fmt.Errorf("%s has no line for setup.exe", sumsAssetName)
	}
	stage := filepath.Join(exeDir(), stageSubdir)
	if err := os.MkdirAll(stage, 0777); err != nil {
		return err
	}
	dest := filepath.Join(stage, "setup.exe")
	if err := download(log, a, dest, wantHash); err != nil {
		// A partial installer must never sit where the next run looks: the
		// download rewrites by name, but a failed verify leaves trash.
		os.Remove(dest)
		return err
	}
	cmd := exec.Command(dest)
	cmd.Dir = exeDir()
	if err := cmd.Start(); err != nil {
		os.Remove(dest)
		return fmt.Errorf("starting the installer: %v", err)
	}
	// The status file must not survive the handoff: a stale noasset would
	// re-offer a download that already happened once the installer is done.
	os.Remove(statusPath)
	log.F("installer started, handing off")
	return nil
}

func setupAsset(rel *release) *asset {
	for i := range rel.Assets {
		if strings.EqualFold(rel.Assets[i].Name, "setup.exe") {
			return &rel.Assets[i]
		}
	}
	return nil
}

func updateAsset(rel *release) *asset {
	for i := range rel.Assets {
		if strings.HasPrefix(strings.ToLower(rel.Assets[i].Name), updateAssetPrefix) {
			return &rel.Assets[i]
		}
	}
	return nil
}

func client(roots *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout: apiTimeout,
		Transport: &http.Transport{
			// The compiled-in roots cover every host in the flow, including
			// the redirect target that serves release assets.
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		},
	}
}

func fetchLatest(log *report.Log, feedURL string) (*release, error) {
	roots, err := rootPool()
	if err != nil {
		return nil, err
	}
	t0 := time.Now()
	req, err := http.NewRequestWithContext(context.Background(), "GET", feedURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client(roots).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GET %s: status %d", feedURL, resp.StatusCode)
	}
	var rel release
	if err := json.Unmarshal(body, &rel); err != nil {
		return nil, fmt.Errorf("parsing release JSON: %v", err)
	}
	log.F("latest release %s (%d assets) in %s", rel.TagName, len(rel.Assets),
		time.Since(t0).Truncate(time.Millisecond))
	return &rel, nil
}

// fetchSums reads the release's SHA-256 manifest. It rides the same TLS
// connection and release as the package, so it guards against corruption,
// not against a compromised release.
func fetchSums(log *report.Log, rel *release) (map[string]string, error) {
	roots, err := rootPool()
	if err != nil {
		return nil, err
	}
	for _, a := range rel.Assets {
		if a.Name != sumsAssetName {
			continue
		}
		req, err := http.NewRequestWithContext(context.Background(), "GET", a.BrowserDownloadURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", userAgent)
		resp, err := client(roots).Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		if err != nil {
			return nil, err
		}
		sums := map[string]string{}
		for _, line := range strings.Split(string(body), "\n") {
			f := strings.Fields(line)
			if len(f) == 2 {
				sums[f[1]] = strings.ToLower(f[0])
			}
		}
		log.F("read %s (%d entries)", sumsAssetName, len(sums))
		return sums, nil
	}
	return nil, fmt.Errorf("release %s carries no %s", rel.TagName, sumsAssetName)
}

func download(log *report.Log, a *asset, dest, wantHash string) error {
	t0 := time.Now()
	roots, err := rootPool()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(context.Background(), "GET", a.BrowserDownloadURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client(roots).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("GET %s: status %d", a.Name, resp.StatusCode)
	}
	// 98's CreateFileA rejects the append right, so the package goes down as
	// one sequential write through a plain create-truncate handle.
	f, err := os.OpenFile(dest, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), resp.Body)
	if err != nil {
		return fmt.Errorf("writing %s: %v", a.Name, err)
	}
	f.Sync()
	if a.Size > 0 && n != int64(a.Size) {
		return fmt.Errorf("%s: got %d bytes, release says %d", a.Name, n, a.Size)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != wantHash {
		return fmt.Errorf("%s: SHA-256 %s, manifest says %s", a.Name, got, wantHash)
	}
	log.F("downloaded %d bytes in %s", n, time.Since(t0).Truncate(time.Millisecond))
	return nil
}

// rootPool builds the trust store from the compiled-in ISRG roots so the
// updater never depends on the guest's (empty or stale) system store.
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

// writeStatus writes the whole file in one shot; a torn write reads back as
// an unparseable file, which the tray treats as "no update information".
func writeStatus(path string, fields map[string]string) {
	var b strings.Builder
	for _, k := range []string{"state", "latest", "current", "asset", "assetbytes", "checkedat", "err"} {
		if v, ok := fields[k]; ok {
			b.WriteString(k)
			b.WriteByte('=')
			b.WriteString(v)
			b.WriteString("\n")
		}
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return
	}
	f.WriteString(b.String())
	f.Close()
}

// statusFresh reports whether the status file's last successful check is
// under 24 h old; a failed state is never fresh, so failures retry.
func statusFresh(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	var state, checked string
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "state="); ok {
			state = v
		} else if v, ok := strings.CutPrefix(line, "checkedat="); ok {
			checked = v
		}
	}
	if state == "fail" {
		return false
	}
	t, err := time.Parse(time.RFC3339, checked)
	if err != nil {
		return false
	}
	return time.Since(t) < 24*time.Hour
}

// extractUpdate copies the package's known files into dir (created if
// needed), overwriting by name; the zip's own paths never leave dir.
func extractUpdate(log *report.Log, zipPath, dir string) error {
	f, err := os.Open(zipPath)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	zr, err := zip.NewReader(&seekReaderAt{f: f}, fi.Size())
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0777); err != nil {
		return err
	}
	n := 0
	for _, f := range zr.File {
		base := path.Base(strings.ReplaceAll(f.Name, "\\", "/"))
		if !isUpdateFile(base) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(filepath.Join(dir, base),
			os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644)
		if err != nil {
			rc.Close()
			return err
		}
		_, err = io.Copy(out, rc)
		out.Close()
		rc.Close()
		if err != nil {
			return err
		}
		n++
	}
	if n == 0 {
		return fmt.Errorf("package carries none of the known update files")
	}
	log.F("staged %d file(s) in %s", n, dir)
	return nil
}

// seekReaderAt gives archive/zip its ReaderAt using only Seek + Read, the two
// file primitives proven on 9x: os.File.ReadAt goes through Pread, which hands
// ReadFile a non-NULL OVERLAPPED for a non-overlapped handle, and 9x rejects
// that with #87 (measured on the Win98 guest, 2027-01-01).
type seekReaderAt struct {
	f  *os.File
	mu sync.Mutex
}

func (s *seekReaderAt) ReadAt(p []byte, off int64) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.f.Seek(off, io.SeekStart); err != nil {
		return 0, err
	}
	n, err := io.ReadFull(s.f, p)
	if err == io.ErrUnexpectedEOF {
		err = io.EOF
	}
	return n, err
}

func isUpdateFile(name string) bool {
	for _, u := range updateFiles {
		if name == u {
			return true
		}
	}
	return false
}

// runInstall replaces the install's files from the staging dir. It runs only
// after the tray has exited itself, and it stops the daemon through the same
// /shutdown endpoint the tray uses.
func runInstall(log *report.Log, statusPath string) error {
	dir := exeDir()
	stage := filepath.Join(dir, stageSubdir)

	shutdownDaemon()
	if !waitUnlocked(filepath.Join(dir, "TS98.EXE"), 60*time.Second) {
		return fmt.Errorf("the node daemon did not stop; install aborted")
	}
	if !waitUnlocked(filepath.Join(dir, "TS98WIN.EXE"), 30*time.Second) {
		return fmt.Errorf("TS98WIN did not exit; install aborted")
	}

	n := 0
	for _, name := range updateFiles {
		src := filepath.Join(stage, name)
		if !fileExists(src) {
			continue
		}
		if err := copyFileTo(src, filepath.Join(dir, name)); err != nil {
			return fmt.Errorf("installing %s: %v", name, err)
		}
		os.Remove(src)
		n++
		log.F("installed %s", name)
	}
	if n == 0 {
		return fmt.Errorf("staging dir %s holds nothing to install", stage)
	}
	// The status file must not survive the update: the restarted tray would
	// read a stale state=downloaded and offer to reinstall.
	os.Remove(statusPath)

	tray := filepath.Join(dir, "TS98WIN.EXE")
	cmd := exec.Command(tray)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("files installed, but restarting TS98WIN failed: %v", err)
	}
	log.F("install complete, tray restarted")
	return nil
}

func shutdownDaemon() {
	client := &http.Client{Timeout: 3 * time.Second}
	req, err := http.NewRequest("POST", "http://127.0.0.1:41112/shutdown", nil)
	if err != nil {
		return
	}
	if resp, err := client.Do(req); err == nil {
		resp.Body.Close()
	}
}

var (
	createFileA = syscall.NewLazyDLL("kernel32.dll").NewProc("CreateFileA")
	closeHandle = syscall.NewLazyDLL("kernel32.dll").NewProc("CloseHandle")
)

// waitUnlocked polls until path can be opened for writing with no sharing --
// a running EXE's image file refuses it on both 9x and NT, and this is the
// one lock test that means the same thing on both.
func waitUnlocked(p string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	p8, err := syscall.BytePtrFromString(p)
	if err != nil {
		return false
	}
	for {
		h, _, _ := createFileA.Call(
			uintptr(unsafe.Pointer(p8)),
			0x40000000, // GENERIC_WRITE
			0,          // share mode 0: fails while any handle is open
			0, 3, 0x80, 0) // OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL
		if h != ^uintptr(0) {
			closeHandle.Call(h)
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func copyFileTo(src, dst string) error {
	sf, err := os.Open(src)
	if err != nil {
		return err
	}
	defer sf.Close()
	df, err := os.OpenFile(dst, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(df, sf); err != nil {
		df.Close()
		return err
	}
	if err := df.Close(); err != nil {
		return err
	}
	// FAT records a file's size at close; a stat right after would lie.
	return nil
}

// compareVersions orders dotted version tags with an optional leading v.
func compareVersions(a, b string) int {
	pa, pb := parseVersion(a), parseVersion(b)
	for i := 0; i < 4; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func parseVersion(s string) [4]int {
	var out [4]int
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	for i, part := range strings.SplitN(s, ".", 4) {
		if i > 3 {
			break
		}
		out[i], _ = strconv.Atoi(part)
	}
	return out
}