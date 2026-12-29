package sbx

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func qaRead51(t *testing.T, p string) []byte {
	t.Helper()
	b, e := os.ReadFile(p)
	r34must(t, e)
	return b
}
func qaManifest51(t *testing.T, dir string) string {
	t.Helper()
	var m struct {
		Background struct {
			ServiceWorker string `json:"service_worker"`
		}
	}
	r34must(t, json.Unmarshal(qaRead51(t, filepath.Join(dir, "manifest.json")), &m))
	name := m.Background.ServiceWorker
	if !strings.HasPrefix(name, "lee-worker-") || name != filepath.Base(name) {
		t.Fatal("bad guard worker declaration")
	}
	return name
}
func qaReady51(t *testing.T, b *workflowBox42, name string) {
	t.Helper()
	for until := time.Now().Add(5 * time.Second); time.Now().Before(until); time.Sleep(50 * time.Millisecond) {
		var got struct{ TargetInfos []checkTab }
		r34must(t, json.Unmarshal(b.cdp.send("Target.getTargets", nil), &got))
		for _, tab := range got.TargetInfos {
			if tab.Type == "service_worker" && strings.HasPrefix(tab.URL, "chrome-extension://") && strings.HasSuffix(tab.URL, "/"+name) {
				return
			}
		}
	}
	t.Fatal("versioned worker not present in the live diagnostic browser")
}

const qaStatus51 = "location.hostname==='lee-check.invalid' && document.readyState==='complete' && globalThis.__LEE_FP__?.seed ? [document.title,localStorage.getItem('qa51'),globalThis.__LEE_FP__.seed,navigator.language,Intl.DateTimeFormat().resolvedOptions().timeZone].join('|') : ''"
const qaExpected51 = "local49|preserved|4912|en-US|Asia/Tokyo"

// Opt-in Windows QA. Build the current verifier as upgrade51.test.exe and
// set LEE_QA_VERIFY51 to its full path. Run this test with a Go build overlay
// selecting the previous release's unmodified embedded extension files.
func TestUpgrade51Prior(t *testing.T) {
	verify := os.Getenv("LEE_QA_VERIFY51")
	if !filepath.IsAbs(verify) || filepath.Base(verify) != "upgrade51.test.exe" {
		t.Skip("requires a separate release verifier")
	}
	for _, mode := range []string{"normal", "interrupted", "stamp"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			b := openLocalBrowser49(t, ctx)
			dir := b.s.Paths.BrowserDir(b.sb.ID)
			guard := guardExtensionDir(dir)
			if !browserExtensionsCurrent(dir) {
				t.Fatal("unexpected initial extension state")
			}
			oldWorker := qaManifest51(t, guard)
			qaReady51(t, b, oldWorker)
			for id := range b.windows(t, 1) {
				session := b.attach(t, id)
				value := b.read(t, session, "location.hostname==='lee-check.invalid' && document.readyState==='complete' ? (localStorage.setItem('qa51','preserved'),'done'):''")
				if value != "done" || b.read(t, session, qaStatus51) != qaExpected51 {
					t.Fatal("initial fixture state failed")
				}
				b.bookmark(t, session, true, 1)
			}
			b.close(t)
			if processAlive(b.req.PID) {
				t.Fatal("old browser did not exit")
			}
			rep, err := b.s.GetBookmarks(b.sb.ID)
			r34must(t, err)
			if !rep.Available || rep.Count != 4 || b.hits.Load() != 1 {
				t.Fatalf("old native state was not flushed: available=%t count=%d h=%d", rep.Available, rep.Count, b.hits.Load())
			}
			t.Log("old release: real guard worker", oldWorker, "one native test bookmark added, localStorage marker set, normal Browser.close completed")
			host := b.tls.URL
			cert := base64.StdEncoding.EncodeToString(b.tls.Certificate().Raw)
			cmd := exec.CommandContext(ctx, verify, "-test.run=^TestUpgrade51New$", "-test.v", "-test.timeout=65s")
			cmd.Dir = b.s.Paths.Local
			cmd.SysProcAttr = hideWindow()
			cmd.Env = append(os.Environ(), "LEE_QA_ID51="+b.sb.ID, "LEE_QA_MODE51="+mode, "LEE_QA_TLS51="+host, "LEE_QA_LOOP_CERT51="+cert)
			out, err := cmd.CombinedOutput()
			t.Log(strings.TrimSpace(string(out)))
			r34must(t, err)
			if !strings.Contains(string(out), "new release verified") || b.hits.Load() != 3 {
				t.Fatalf("unexpected loopback page count=%d", b.hits.Load())
			}
			if browserExtensionsCurrent(dir) || qaManifest51(t, guard) == oldWorker {
				t.Fatal("old release still recognized the installed extension as current")
			}
			t.Log("old release sees newer extension, total three fixture page requests, both temporary browsers closed")
		})
	}
}
func TestUpgrade51New(t *testing.T) {
	if os.Getenv("LEE_QA_ID51") == "" {
		t.Skip("private verifier subprocess")
	}
	root, err := os.Getwd()
	r34must(t, err)
	if !strings.HasPrefix(filepath.Base(filepath.Dir(root)), "TestUpgrade51Prior") {
		t.Fatal("not QA workdir")
	}
	store, err := OpenStore(filepath.Join(root, "state.db"))
	r34must(t, err)
	defer store.Close()
	s := &Service{Store: store, Paths: Paths{Local: root, Roaming: root}}
	sb, err := store.GetSandbox(os.Getenv("LEE_QA_ID51"))
	r34must(t, err)
	if sb.Name != "local49" || sb.FingerprintSeed != "4912" {
		t.Fatal("not an upgrade fixture")
	}
	p, err := s.Paths.LookupPorts(sb.ID)
	r34must(t, err)
	dir := s.Paths.BrowserDir(sb.ID)
	gd := guardExtensionDir(dir)
	if browserExtensionsCurrent(dir) {
		t.Fatal("need a distinct genuine old extension")
	}
	oldWorker := qaManifest51(t, gd)
	raw, err := base64.StdEncoding.DecodeString(os.Getenv("LEE_QA_LOOP_CERT51"))
	r34must(t, err)
	cert, err := x509.ParseCertificate(raw)
	r34must(t, err)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	endpoint, err := url.Parse(os.Getenv("LEE_QA_TLS51"))
	r34must(t, err)
	if endpoint.Scheme != "https" || endpoint.Hostname() != "127.0.0.1" {
		t.Fatal("not loopback")
	}
	s.runtime = &Runtime{Paths: s.Paths, runningFn: func(name string) (bool, error) { return name == sb.DistroName(), nil }}
	LaunchURLs = []string{workflowPage42}
	r07BrowserDataPlaneHook = func(ctx context.Context, x *Sandbox, ports Ports) GuestDataPlaneResult {
		if x.ID != sb.ID || p != ports {
			return GuestDataPlaneResult{Status: GuestDataPlaneFailed}
		}
		return probeSOCKS5HTTPS(ctx, fmt.Sprintf("127.0.0.1:%d", p.BrowserSocks), "", "", endpoint.String(), sb.Name, &tls.Config{RootCAs: pool}, 4*time.Second)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	rt := filepath.Join(gd, "fingerprint-runtime.js")
	popup := filepath.Join(gd, "popup.js")
	mf := filepath.Join(gd, "manifest.json")
	stamp := filepath.Join(dir, extensionStampFile)
	savedRuntime := qaRead51(t, rt)
	if mode := os.Getenv("LEE_QA_MODE51"); mode == "interrupted" || mode == "stamp" {
		files := []string{stamp, rt, mf, popup, filepath.Join(gd, "isolation-indicator.js"), filepath.Join(gd, oldWorker), filepath.Join(dir, "fingerprint-profile", "Default", "Preferences"), filepath.Join(dir, "fingerprint-profile", "Default", "Bookmarks"), filepath.Join(gd, GuardExpectedFile)}
		saved := make([][]byte, len(files))
		for i, f := range files {
			saved[i] = qaRead51(t, f)
		}
		blocked := popup
		if mode == "stamp" {
			blocked = stamp
		}
		ptr, err := syscall.UTF16PtrFromString(blocked)
		r34must(t, err)
		h, e := syscall.CreateFile(ptr, syscall.GENERIC_READ, syscall.FILE_SHARE_READ, nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
		r34must(t, e)
		_, err = s.OpenBrowser(ctx, sb.ID, nil)
		r34must(t, syscall.CloseHandle(h))
		if err == nil || debugPortOwnerPID(p.Debug) > 0 || browserExtensionsCurrent(dir) {
			t.Fatal("interrupted upgrade launched or published a usable build")
		}
		if !strings.Contains(err.Error(), filepath.Base(blocked)) {
			t.Fatalf("unexpected interruption: %v", err)
		}
		for i, f := range files {
			same := bytes.Equal(saved[i], qaRead51(t, f))
			t.Logf("after rejected write: %s unchanged=%t", filepath.Base(f), same)
			if !same {
				t.Fatal("interruption changed protected file")
			}
		}
		if qaManifest51(t, gd) != oldWorker {
			t.Fatal("worker was replaced on partial upgrade")
		}
		t.Log("after rejected write: manifest still points to old worker")
	}
	b := &workflowBox42{s: s, sb: sb, ports: p}
	defer b.close(t)
	b.open(t, ctx)
	if !browserExtensionsCurrent(dir) {
		t.Fatal("new release not installed")
	}
	curWorker := qaManifest51(t, gd)
	if curWorker == oldWorker || !bytes.Equal(savedRuntime, qaRead51(t, rt)) {
		t.Fatal("failed to update guard or preserve runtime identity")
	}
	qaReady51(t, b, curWorker)
	current := b.windows(t, 1)
	var original string
	for id := range current {
		original = b.attach(t, id)
		if b.read(t, original, qaStatus51) != qaExpected51 {
			t.Fatal("failed to recover storage and identity")
		}
	}
	b.open(t, ctx)
	opened := b.windows(t, 2)
	for id, win := range opened {
		if current[id] == win {
			continue
		}
		session := b.attach(t, id)
		b.navigate(t, session, workflowPage42+"?second")
		if b.read(t, session, qaStatus51) != qaExpected51 {
			t.Fatal("new window storage/settings drifted")
		}
		b.bookmark(t, session, false, 1)
	}
	if b.read(t, original, qaStatus51) != qaExpected51 {
		t.Fatal("old window changed after open")
	}
	b.bookmark(t, original, false, 1)
	b.close(t)
	rep, e := s.GetBookmarks(sb.ID)
	r34must(t, e)
	if !rep.Available || rep.Count != 4 {
		t.Fatal("bookmark count changed")
	}
	t.Log("new release verified: worker", curWorker, "two distinct native windows, one PID, marker and fingerprint, locale/timezone, original four bookmarks, clean exit")
}
