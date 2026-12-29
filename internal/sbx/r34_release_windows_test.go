package sbx

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func r34write(t *testing.T, p string, v any) []byte {
	t.Helper()
	b, e := json.Marshal(v)
	r34must(t, e)
	r34must(t, os.WriteFile(p, b, 0600))
	return b
}
func r34files(t *testing.T, dir string) []updateManifestFile {
	var list []updateManifestFile
	err := filepath.Walk(dir, func(path string, inf os.FileInfo, e error) error {
		if e != nil {
			return e
		}
		if inf.IsDir() {
			return nil
		}
		p, e := filepath.Rel(dir, path)
		if e != nil {
			return e
		}
		p = filepath.ToSlash(p)
		if p == updateManifestName {
			return nil
		}
		sum, size, e := hashFile(path)
		if e != nil {
			return e
		}
		list = append(list, updateManifestFile{Path: p, Size: size, SHA256: sum})
		return nil
	})
	r34must(t, err)
	return list
}
func r34package(t *testing.T, app, assets, version, commit string) {
	t.Helper()
	r34must(t, os.MkdirAll(app, 0700))
	for _, name := range []string{"sandbox.cmd", "LICENSE.txt"} {
		r34must(t, copyFileBytes(filepath.Join(assets, name), filepath.Join(app, name)))
	}
	// The asset seed may be an older release with a different CLI entry point.
	wrapper, err := os.ReadFile(filepath.Join(testRepoRoot(t), "scripts", "claude-sandbox.cmd"))
	r34must(t, err)
	windowsText := strings.ReplaceAll(strings.ReplaceAll(string(wrapper), "\r\n", "\n"), "\n", "\r\n")
	r34must(t, os.WriteFile(filepath.Join(app, "claude-sandbox.cmd"), []byte(windowsText), 0644))
	r34must(t, copyTree(filepath.Join(assets, "runtime-assets"), filepath.Join(app, "runtime-assets")))
	// The offline asset directory supplies external engines, not the agent.
	// Build it from this same tree before hashing manifests or signing fixtures.
	guest := filepath.Join(app, "runtime-assets", "guestd-linux-amd64")
	build := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w", "-o", guest, "./cmd/sbx-guestd")
	build.Dir = testRepoRoot(t)
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("cross-build guestd: %s %v", output, err)
	}
	unit, err := os.ReadFile(filepath.Join(build.Dir, "scripts", "sbx-guestd.service"))
	r34must(t, err)
	if string(unit) != GuestAgentUnit {
		t.Fatal("service file differs from runtime")
	}
	r34must(t, os.WriteFile(filepath.Join(app, "runtime-assets", "sbx-guestd.service"), unit, 0644))
	digest, n, err := hashFile(guest)
	r34must(t, err)
	t.Logf("guestd built from current source, linux/amd64 bytes=%d sha256=%s", n, digest)
	ld := "-s -w -X github.com/leevir7777/Lee-sandbox/internal/sbx.BuildVersion=" + version + " -X github.com/leevir7777/Lee-sandbox/internal/sbx.BuildCommit=" + commit
	for _, c := range []struct{ name, dir string }{{"LeeSandbox.exe", "./cmd/leesandbox"}, {"sandbox.exe", "./cmd/sbx"}} {
		flags := ld
		if c.name == "LeeSandbox.exe" {
			flags += " -H windowsgui"
		}
		cmd := exec.Command("go", "build", "-trimpath", "-ldflags", flags, "-o", filepath.Join(app, c.name), c.dir)
		cmd.Dir = testRepoRoot(t)
		if b, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("build: %s %v", b, e)
		}
	}
	var files []updateManifestFile
	for _, f := range r34files(t, app) {
		if strings.HasPrefix(f.Path, "runtime-assets/") && f.Path != runtimeManifestPath {
			files = append(files, f)
		}
	}
	manifest := r34write(t, filepath.Join(app, runtimeManifestPath), runtimeAssetManifest{Schema: 1, Version: version, Files: files})
	r34write(t, filepath.Join(app, "build-info.json"), map[string]any{"git_commit": commit, "version": version, "manifest": runtimeManifestPath, "manifest_sha256": sha256HexString(string(manifest)), "goos": "windows", "goarch": "amd64", "built_at": now(), "go_version": runtime.Version(), "git_dirty": commit != os.Getenv("LEE_INTEGRATION_COMMIT")})
	r34write(t, filepath.Join(app, updateManifestName), updateReleaseManifest{Schema: 1, Version: version, GitCommit: commit, Files: r34files(t, app)})
	_, err = validateUpdateCandidate(app, version, commit, true)
	r34must(t, err)
}
func r34feed(t *testing.T, feed, app, ver, commit string, seq int64, priv ed25519.PrivateKey) {
	t.Helper()
	name := "LeeSandbox.zip"
	z := filepath.Join(feed, name)
	f, e := os.Create(z)
	r34must(t, e)
	zw := zip.NewWriter(f)
	for _, item := range append(r34files(t, app), updateManifestFile{Path: updateManifestName}) {
		w, e := zw.CreateHeader(&zip.FileHeader{Name: item.Path, Method: zip.Store})
		r34must(t, e)
		src, e := os.Open(filepath.Join(app, item.Path))
		r34must(t, e)
		_, e = io.Copy(w, src)
		src.Close()
		r34must(t, e)
	}
	r34must(t, zw.Close())
	r34must(t, f.Close())
	sha, n, e := hashFile(z)
	r34must(t, e)
	man, _, e := hashFile(filepath.Join(app, updateManifestName))
	r34must(t, e)
	env := ReleaseEnvelope{Schema: releaseEnvelopeSchemaVersion, KeyID: "local-r34", Channel: BuildChannel, Version: ver, GitCommit: commit, OS: "windows", Arch: "amd64", ReleaseSeq: seq, IssuedAt: time.Now().UTC().Add(-time.Minute).Format(time.RFC3339), ExpiresAt: time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339), ZIPSize: n, ZIPSHA256: sha, ManifestSHA256: man, MinUpdater: "0.2.30"}
	raw := r34write(t, filepath.Join(feed, releaseEnvelopeFileName), env)
	r34must(t, os.WriteFile(filepath.Join(feed, releaseEnvelopeSigFileName), []byte(hex.EncodeToString(ed25519.Sign(priv, raw))), 0600))
	r34write(t, filepath.Join(feed, "release.json"), map[string]any{"version": ver, "url": "/" + name, "size": n, "sha256": sha, "git_commit": commit})
	t.Logf("signed test release %s seq=%d zip=%d bytes", ver, seq, n)
}

// Read only the instance record of this test's own temporary application.
type r34Instance struct{ base, auth string }

func r34desktop(r string) r34Instance {
	f, e := os.Open(filepath.Join(r, "leesandbox.lock"))
	if e != nil {
		return r34Instance{}
	}
	defer f.Close()
	b := make([]byte, 496)
	n, _ := f.ReadAt(b, 16)
	u, e := url.Parse(strings.Trim(string(b[:n]), "\x00 \n\r\t"))
	if e != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || !strings.HasPrefix(u.Fragment, "token=") {
		return r34Instance{}
	}
	val, _ := url.QueryUnescape(strings.TrimPrefix(u.Fragment, "token="))
	return r34Instance{"http://" + u.Host, val}
}
func (c r34Instance) call(method, path, body string) (map[string]any, error) {
	if c.auth == "" {
		return nil, fmt.Errorf("no instance")
	}
	req, e := http.NewRequest(method, c.base+path, strings.NewReader(body))
	if e != nil {
		return nil, e
	}
	req.Header.Set("X-Lee-Token", c.auth)
	req.Header.Set("Content-Type", "application/json")
	cl := http.Client{Timeout: 120 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := cl.Do(req)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	var obj map[string]any
	e = json.NewDecoder(res.Body).Decode(&obj)
	if e != nil {
		return nil, e
	}
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("%s %d: %v", path, res.StatusCode, obj["error"])
	}
	return obj, nil
}
func r34waitDesktop(t *testing.T, r, old string) r34Instance {
	t.Helper()
	for end := time.Now().Add(75 * time.Second); time.Now().Before(end); {
		c := r34desktop(r)
		if c.base != "" && c.base != old {
			if o, e := c.call("GET", "/api/recovery", ""); e == nil {
				if o["recovery_required"] == true {
					t.Fatalf("unexpected recovery %v", o["reason"])
				}
				return c
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("application did not open")
	return r34Instance{}
}
func r34step(t *testing.T, c r34Instance, path string) map[string]any {
	t.Helper()
	o, e := c.call("POST", "/api/update/"+path, "{}")
	r34must(t, e)
	t.Log(path, "ok")
	return o
}

func TestR34FullWindowsRelease(t *testing.T) {
	assets := os.Getenv("LEE_INTEGRATION_RELEASE")
	if assets == "" {
		t.Skip("opt-in portable release lifecycle")
	}
	sha, _, e := hashFile(filepath.Join(assets, "LeeSandbox.exe"))
	r34must(t, e)
	r7 := os.Getenv("LEE_INTEGRATION_FROM_R7") == "1"
	if r7 {
		cli, _, e := hashFile(filepath.Join(assets, "sandbox.exe"))
		r34must(t, e)
		if sha != "f1b57ad18ef2a5415d4ba64fc56177d6f08a6e5d5079f52194019eb0c652a449" || cli != "5af6ae9443be99b005adc68f8d458e434a64f2876fb6363feea66b273d33f1c7" {
			t.Fatal("unexpected R7 baseline")
		}
	} else if sha != "c9049b6aa7b9b31f27e426a08d633ae6dd6d1ec72496a11a7c5c72e82971bd10" {
		t.Fatal("unexpected baseline")
	}
	r34must(t, VerifyRuntimeAssets(assets))
	root, e := os.MkdirTemp(os.Getenv("LEE_INTEGRATION_ROOT"), "release-")
	r34must(t, e)
	t.Logf("working=%s", root)
	local, roam := filepath.Join(root, "local"), filepath.Join(root, "roaming")
	app, feed := filepath.Join(root, "app"), filepath.Join(root, "feed")
	stop := filepath.Join(root, "close-test-application")
	for _, p := range []string{local, roam, feed, app} {
		r34must(t, os.MkdirAll(p, 0700))
	}
	// No installer registry or real profile is used.
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	r34must(t, e)
	trust := filepath.Join(root, "public.json")
	r34write(t, trust, map[string]any{"keys": []any{map[string]string{"key_id": "local-r34", "public_key_hex": hex.EncodeToString(pub)}}})
	var cut, resumed atomic.Bool
	fileServer := http.FileServer(http.Dir(feed))
	httpSeed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/LeeSandbox.zip" {
			if cut.CompareAndSwap(false, true) {
				f, e := os.Open(filepath.Join(feed, "LeeSandbox.zip"))
				if e != nil {
					http.Error(w, "missing test zip", 500)
					return
				}
				defer f.Close()
				st, e := f.Stat()
				if e != nil {
					http.Error(w, "missing test stat", 500)
					return
				}
				w.Header().Set("Content-Length", fmt.Sprint(st.Size()))
				_, _ = io.CopyN(w, f, 65536)
				return
			}
			if r.Header.Get("Range") == "bytes=65536-" {
				resumed.Store(true)
			}
		}
		fileServer.ServeHTTP(w, r)
	}))
	defer httpSeed.Close()
	baseVer := "0.2.34-rc.1"
	rollbackTarget := "0.2.35"
	fromUser := os.Getenv("LEE_INTEGRATION_RC5")
	if fromUser != "" {
		assets = fromUser
		baseVer = "0.2.33-rc.5"
		rollbackTarget = "0.2.34-rc.1"
		for f, want := range map[string]string{"LeeSandbox.exe": "115f028a754dddd857e5063290d3d5cc53c456b1fe6521c3775dee06e1b9ef2f", "sandbox.exe": "fb1d38da7610d7256956e2942df5d87882617e26494355b9647413e8338a626c"} {
			got, _, err := hashFile(filepath.Join(assets, f))
			if err != nil || !strings.EqualFold(got, want) {
				t.Fatal("unexpected RC5 build", f)
			}
		}
		r34must(t, VerifyRuntimeAssets(assets))
	}
	if r7 {
		if fromUser != "" {
			t.Fatal("ambiguous baseline")
		}
		if os.Getenv("LEE_INTEGRATION_REBUILD_BASE") == "1" {
			// Use the old distribution only as a checked source of runtime assets.
			// Start the freshly rebuilt shell so that no prior updater is executed.
			baseVer = "0.2.34-test.61"
		} else {
			fromUser = assets
			baseVer = "0.2.34-rc.4"
			rollbackTarget = "0.2.34-test.61"
		}
	}
	baseCommit := firstNonEmpty(os.Getenv("LEE_INTEGRATION_COMMIT"), strings.Repeat("3", 40))
	original := os.Getenv("LEE_INTEGRATION_ORIGINAL") == "1" && fromUser == ""
	if original || fromUser != "" {
		for _, f := range r34files(t, assets) {
			if strings.HasPrefix(strings.ToLower(f.Path), "uninstall") || strings.Contains(f.Path, "install-id") {
				continue
			}
			dst := filepath.Join(app, f.Path)
			r34must(t, os.MkdirAll(filepath.Dir(dst), 0700))
			r34must(t, copyFileBytes(filepath.Join(assets, f.Path), dst))
		}
		r34must(t, copyFileBytes(filepath.Join(assets, updateManifestName), filepath.Join(app, updateManifestName)))
	} else {
		r34package(t, app, assets, baseVer, baseCommit)
	}
	store, e := OpenStore(filepath.Join(roam, "state.db"))
	r34must(t, e)
	r34must(t, store.SetSetting("r34-keep-marker", "before-upgrade"))
	r34must(t, store.Close())
	exe := filepath.Join(app, "LeeSandbox.exe")
	cmd := exec.Command(exe)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "LEE_SANDBOX_ROAMING="+roam, "LEE_SANDBOX_LOCAL="+local, "LEE_SANDBOX_TEST_HEADLESS=1", "LEE_SANDBOX_TEST_SHUTDOWN_FILE="+stop, "LEE_SANDBOX_RELEASE_TRUST="+trust, "LEE_SANDBOX_UPDATE_URL="+httpSeed.URL+"/release.json", "LEE_SANDBOX_CANDIDATE=", "LEE_SANDBOX_STATE_DB=")
	if original {
		readyFile := filepath.Join(root, "bootstrap-ready.json")
		token := randomHex(24)
		before := exec.Command(exe, "--update-ready-file", readyFile, "--update-ready-token", token, "--update-operation-id", "op-bootstrap")
		before.Dir = root
		before.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		before.Env = append(cmd.Env, "WEBVIEW2_USER_DATA_FOLDER="+filepath.Join(root, "old-webview"))
		r34must(t, before.Start())
		defer func() {
			if before.ProcessState == nil {
				_ = before.Process.Kill()
				_ = before.Wait()
			}
		}()
		waitRealReadyHTTP(t, readyFile, token, "op-bootstrap", "0.2.32", "012fccabac73c63b53a2079f3076e9e15181e64b", before.Process.Pid)
		r34must(t, os.WriteFile(stop, []byte("exit"), 0600))
		r34must(t, before.Wait())
		r34must(t, os.Rename(app, filepath.Join(root, "previous-032")))
		r34package(t, app, assets, baseVer, baseCommit)
		t.Log("verified stock 0.2.32 startup, orderly exit and offline portable replacement")
	}
	r34must(t, cmd.Start())
	go cmd.Wait()
	defer func() { _ = os.WriteFile(stop, []byte("stop"), 0600); time.Sleep(750 * time.Millisecond) }()
	c := r34waitDesktop(t, roam, "")
	if expected := os.Getenv("LEE_INTEGRATION_EXPECT_BASE"); expected != "" {
		for _, file := range []string{"LeeSandbox.exe", "sandbox.exe", "runtime-assets/guestd-linux-amd64", "runtime-assets/sbx-guestd.service"} {
			a, _, e := hashFile(filepath.Join(app, file))
			r34must(t, e)
			b, _, e := hashFile(filepath.Join(expected, file))
			r34must(t, e)
			if a != b {
				t.Fatal("baseline differs from local build", file)
			}
		}
		t.Log("GUI and CLI match local build including guestd and service unit")
	}
	t.Log("source ready", baseVer)
	version := func() string { bi, e := readBuildInfo(app); r34must(t, e); return fmt.Sprint(bi["version"]) }
	paths := Paths{Roaming: roam, Local: local}
	checkDB := func(marker, next string) {
		resolved, e := paths.ResolveStateDB()
		r34must(t, e)
		db, e := OpenStore(resolved.Path)
		r34must(t, e)
		defer db.Close()
		v, e := db.Setting("r34-keep-marker")
		r34must(t, e)
		if v != marker {
			t.Fatalf("marker lost: %q expected %q", v, marker)
		}
		if next != "" {
			r34must(t, db.SetSetting("r34-keep-marker", next))
		}
		t.Logf("verified marker %s in %s", marker, resolved.GenerationID)
	}
	waitSwap := func(expected, kind string) {
		t.Helper()
		old := c.base
		r34must(t, os.WriteFile(stop, []byte("switch"), 0600))
		c = r34waitDesktop(t, roam, old)
		s := &Service{Paths: paths}
		for until := time.Now().Add(70 * time.Second); time.Now().Before(until); {
			j := s.latestUpdateOp()
			if j != nil && j.Phase == "failed" {
				t.Fatalf("journal failed: %.300s", j.Error)
			}
			if j != nil && j.Committed && j.Kind == kind && j.Phase == "committed" && version() == expected {
				t.Logf("journal %s %s version=%s", kind, j.Phase, expected)
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
		j := s.latestUpdateOp()
		if j != nil {
			t.Fatalf("unexpected journal %s phase=%s ver=%s %.220s", j.Kind, j.Phase, version(), j.Error)
		}
		t.Fatal("missing journal")
	}
	for n := 1; n <= 2; n++ {
		ver := fmt.Sprintf("0.2.%d", 34+n)
		commit := strings.Repeat(fmt.Sprint(3+n), 40)
		if fromUser != "" {
			if n == 1 {
				ver, commit = rollbackTarget, baseCommit
			} else {
				ver = "0.2.35"
			}
		}
		next := filepath.Join(root, ver)
		r34package(t, next, assets, ver, commit)
		r34feed(t, feed, next, ver, commit, int64(40+n), priv)
		r34step(t, c, "check")
		r34step(t, c, "download")
		if n == 1 {
			if !cut.Load() || !resumed.Load() {
				t.Fatal("interrupted package did not resume at durable offset")
			}
			t.Log("interrupted signed ZIP after 65536 bytes, Range retry resumed and SHA-256 passed")
		}
		r34step(t, c, "apply")
		r34step(t, c, "launch")
		waitSwap(ver, "apply")
		raw, e := os.ReadFile(paths.ActiveDBPointer())
		r34must(t, e)
		if !bytes.Contains(raw, []byte("gen-")) {
			t.Fatal("active generation missing")
		}
		s := &Service{Paths: paths}
		ctl, e := s.UpdateControl()
		r34must(t, e)
		active, e := ctl.GetActiveDeployment()
		r34must(t, e)
		accepted, e := ctl.AcceptedReleaseSeq(BuildChannel)
		r34must(t, e)
		if active == nil || !bytes.Contains(raw, []byte(active.GenerationID)) || accepted != int64(40+n) {
			t.Fatal("control mismatch", accepted)
		}
		t.Logf("control seq=%d revision=%d pointer matches active generation", accepted, active.Revision)
		r34must(t, s.Close())
		if n == 1 {
			checkDB("before-upgrade", "after-first")
		} else {
			checkDB("after-first", "after-second")
		}
	}
	// Exercise the production recovery CLI against a deliberately damaged
	// pointer in this isolated profile, while no desktop has its DB open.
	beforeRepair := c.base
	r34must(t, os.WriteFile(stop, []byte("exit"), 0600))
	for end := time.Now().Add(20 * time.Second); ; {
		if _, e := os.Stat(stop); os.IsNotExist(e) {
			break
		}
		if time.Now().After(end) {
			t.Fatal("application did not stop before repair")
		}
		time.Sleep(150 * time.Millisecond)
	}
	r34must(t, os.WriteFile(paths.ActiveDBPointer(), []byte("{incomplete"), 0600))
	inspect := exec.Command(filepath.Join(app, "sandbox.exe"), "recover")
	inspect.Dir, inspect.Env = root, cmd.Env
	diag, e := inspect.Output()
	r34must(t, e)
	var result map[string]any
	r34must(t, json.Unmarshal(diag, &result))
	if result["recovery_required"] != true {
		t.Fatal("corrupt pointer was not detected")
	}
	repair := exec.Command(filepath.Join(app, "sandbox.exe"), "recover", "--repair-active")
	repair.Dir, repair.Env = root, cmd.Env
	if out, err := repair.CombinedOutput(); err != nil {
		t.Fatalf("repair: %v %.450s", err, out)
	}
	checkDB("after-second", "")
	t.Log("real CLI detected pointer corruption, verified backup and repaired active DB")
	normal := exec.Command(exe)
	normal.Dir, normal.Env = root, cmd.Env
	r34must(t, normal.Start())
	go normal.Wait()
	c = r34waitDesktop(t, roam, beforeRepair)
	r34step(t, c, "rollback")
	waitSwap(rollbackTarget, "rollback")
	checkDB("after-second", "")
	old := c.base
	r34must(t, os.WriteFile(stop, []byte("exit"), 0600))
	for deadline := time.Now().Add(20 * time.Second); ; {
		if _, err := os.Stat(stop); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("rollback process did not stop")
		}
		time.Sleep(150 * time.Millisecond)
	}
	restart := exec.Command(exe)
	restart.Dir, restart.Env = root, cmd.Env
	r34must(t, restart.Start())
	defer func() {
		if restart.ProcessState == nil {
			_ = restart.Process.Kill()
			_ = restart.Wait()
		}
	}()
	c = r34waitDesktop(t, roam, old)
	if version() != rollbackTarget {
		t.Fatal("rollback not durable")
	}
	checkDB("after-second", "")
	r34must(t, os.WriteFile(stop, []byte("exit"), 0600))
	r34must(t, restart.Wait())
	t.Log("cold restart after rollback: HTTP available and post-upgrade writes preserved")
	finalSvc := &Service{Paths: paths}
	defer finalSvc.Close()
	last := finalSvc.latestUpdateOp()
	if last == nil || last.Kind != "rollback" || last.OwnerIdentity == "" || last.LeaseEpoch < 2 {
		t.Fatal("rollback fence not durable")
	}
	control, e := finalSvc.UpdateControl()
	r34must(t, e)
	job, e := control.GetJob(last.ID)
	r34must(t, e)
	seq, e := control.AcceptedReleaseSeq(BuildChannel)
	r34must(t, e)
	if job.Phase != jobPhaseCommitted || job.LeaseEpoch != last.LeaseEpoch || job.TargetVersion != rollbackTarget || seq != 42 {
		t.Fatalf("rollback state mismatch phase=%s epoch=%d seq=%d", job.Phase, job.LeaseEpoch, seq)
	}
	t.Logf("rollback durable lease epoch=%d phase=%s high-water mark=%d", job.LeaseEpoch, job.Phase, seq)
	r34must(t, os.WriteFile(paths.ActiveDBPointer(), []byte("{incomplete"), 0600))
	repairAgain := exec.Command(filepath.Join(app, "sandbox.exe"), "recover", "--repair-active")
	repairAgain.Dir, repairAgain.Env = root, cmd.Env
	if out, err := repairAgain.CombinedOutput(); err != nil {
		t.Fatalf("repair after rollback: %v %.450s", err, out)
	}
	checkDB("after-second", "")
	t.Log("active DB repaired again from the rolled-back binary, backed by the matching rollback job")
}

func TestR34StaleArtifactAfterCommit(t *testing.T) {
	s := newV030Service(t)
	op := newUpdateOperation("apply", "0.2.34", "0.2.33", "")
	op.Phase, op.Committed = "committed", true
	r34must(t, s.saveUpdateOp(op))
	r34must(t, s.saveUpdateInfo(UpdateInfo{State: "applying", OperationID: op.ID, ApplyOpID: op.ID, LatestVersion: op.TargetVersion, SHA256: "old", ReleaseSeq: 41, DBRestoreConfirmed: true, DBConfirmToken: "old"}))
	r34must(t, s.saveReleaseCache(UpdateInfo{LatestVersion: "0.2.35", SHA256: "new", ReleaseSeq: 42, Available: true, Trusted: true}))
	got := s.LoadUpdateInfo()
	if got.OperationID != "" || got.SHA256 != "new" || got.ReleaseSeq != 42 || got.DBRestoreConfirmed || got.DBConfirmToken != "" {
		t.Fatal("completed artifact leaked into next operation")
	}
}

func TestR34TaskTransitionFence(t *testing.T) {
	s := newV030Service(t)
	if s.taskLaunchAllowed() != nil {
		t.Fatal("initial state")
	}
	op := newUpdateOperation("apply", "0.2.34", "0.2.33", "")
	r34must(t, s.acquireUpdateLock(op))
	defer s.releaseUpdateLock(op.ID)
	if s.taskLaunchAllowed() == nil {
		t.Fatal("task admitted during update")
	}
	r34must(t, s.updateTask(AITask{ID: "task_demo", Status: "queued", SandboxID: "sb1", OwnerInstance: fmt.Sprintf("pid-%d-1", os.Getpid()), OwnerCreated: 1}))
	if s.requireIdleTasks("") == nil || s.requireIdleTasks("sb1") == nil || s.requireIdleTasks("sb2") != nil {
		t.Fatal("bad transition fence")
	}
	if s.ReconcileTasks() != 1 {
		t.Fatal("reused pid kept fake owner alive")
	}
	if _, err := s.TaskEvents("../outside"); err == nil {
		t.Fatal("unsafe events path")
	}
}

func TestR34OfflineRecoveryRejectsForeignGeneration(t *testing.T) {
	for _, key := range []string{"LEE_SANDBOX_STATE_DB", "LEE_SANDBOX_DB_PATH"} {
		t.Setenv(key, "")
	}
	root := t.TempDir()
	s := &Service{Paths: Paths{Local: filepath.Join(root, "local"), Roaming: filepath.Join(root, "roam")}}
	rec := &StateDBRecovery{BackupDir: filepath.Join(root, "backup")}
	s.setDBRecovery(rec)
	rel := filepath.Join(dbGenerationsDir, "gen-test", candidateDBSubdir, "state.db")
	file := filepath.Join(s.Paths.Roaming, rel)
	backup := filepath.Join(rec.BackupDir, rel)
	r34must(t, os.MkdirAll(filepath.Dir(file), 0700))
	r34must(t, os.MkdirAll(filepath.Dir(backup), 0700))
	db, err := OpenStore(file)
	r34must(t, err)
	tmp := &Service{Store: db}
	r34must(t, tmp.EnsureDatabaseSchema())
	r34must(t, db.SetSetting(activeGenerationSetting, "gen-different"))
	r34must(t, db.Close())
	r34must(t, copyFileBytes(file, backup))
	_, ver, digest, _, e := VerifyDBSnapshot(file)
	r34must(t, e)
	sum, n, e := hashFile(file)
	r34must(t, e)
	g := &DeploymentGeneration{GenerationID: "gen-test", Phase: "committed", CandidateDBPath: file, SchemaVersion: ver, SchemaDigest: digest}
	if s.verifiedRecoverySnapshot(g, sum, n) {
		t.Fatal("same-schema database from another generation accepted")
	}
}

func TestR34BuildPilot(t *testing.T) {
	dest := os.Getenv("LEE_INTEGRATION_PILOT")
	if dest == "" {
		t.Skip("opt-in clean build destination")
	}
	commit := os.Getenv("LEE_INTEGRATION_COMMIT")
	assets := os.Getenv("LEE_INTEGRATION_RELEASE")
	if len(commit) != 40 || filepath.Base(dest) != "LeeSandbox" {
		t.Fatal("unexpected build identity")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("fresh output directory required")
	}
	r34must(t, VerifyRuntimeAssets(assets))
	version := "0.2.34-rc.1"
	if os.Getenv("LEE_INTEGRATION_FROM_R7") == "1" {
		version = "0.2.34-test.62"
	}
	if os.Getenv("LEE_INTEGRATION_PILOT_63") == "1" {
		version = "0.2.34-test.63"
	}
	if os.Getenv("LEE_INTEGRATION_PILOT_64") == "1" {
		version = "0.2.34-test.64"
	}
	if os.Getenv("LEE_INTEGRATION_PILOT_65") == "1" {
		version = "0.2.34-test.65"
	}
	if os.Getenv("LEE_INTEGRATION_PILOT_66") == "1" {
		version = "0.2.34-test.66"
	}
	if os.Getenv("LEE_INTEGRATION_PILOT_67") == "1" {
		version = "0.2.34-test.67"
	}
	if os.Getenv("LEE_INTEGRATION_PILOT_68") == "1" {
		version = "0.2.34-test.68"
	}
	if os.Getenv("LEE_INTEGRATION_PILOT_69") == "1" {
		version = "0.2.34-test.69"
	}
	if os.Getenv("LEE_INTEGRATION_PILOT_70") == "1" {
		version = "0.2.34-test.70"
	}
	if os.Getenv("LEE_BUILD_050") == "1" {
		version = "0.5.0"
	}
	r34package(t, dest, assets, version, commit)
	t.Log("portable assets and full candidate verified")
}
