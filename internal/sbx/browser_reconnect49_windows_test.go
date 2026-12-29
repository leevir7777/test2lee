package sbx

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openLocalBrowser49(t *testing.T, ctx context.Context) *workflowBox42 {
	t.Helper()
	source := Paths{Local: filepath.Join(os.Getenv("LOCALAPPDATA"), "LeeSandbox")}
	engine, err := FindEngine(source)
	r34must(t, err)
	r34must(t, checkBrowserLaunchEngine(engine))
	if !strings.EqualFold(filepath.Base(filepath.Dir(engine.Exe)), "Lee-Chromium") {
		t.Fatal("independent Lee browser required")
	}
	s := newV030Service(t)
	if sameBrowserProfilePath(s.Paths.Local, source.Local) {
		t.Fatal("test directory is not isolated")
	}
	r34must(t, installEngine(s.Paths, filepath.Dir(engine.Exe), engine.Version))
	core := filepath.Join(source.Local, "host-tools", "sing-box", "sing-box.exe")
	b := newWorkflowBox42(t, ctx, s, core, "local49", "4912")
	s.runtime = &Runtime{Paths: s.Paths, runningFn: func(name string) (bool, error) { return name == b.sb.DistroName(), nil }}
	prev, pages := r07BrowserDataPlaneHook, LaunchURLs
	t.Cleanup(func() { r07BrowserDataPlaneHook, LaunchURLs = prev, pages })
	LaunchURLs = []string{workflowPage42}
	r07BrowserDataPlaneHook = func(ctx context.Context, sb *Sandbox, p Ports) GuestDataPlaneResult {
		if sb.ID != b.sb.ID || p != b.ports {
			return GuestDataPlaneResult{Status: GuestDataPlaneFailed}
		}
		conf := b.tls.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		return probeSOCKS5HTTPS(ctx, fmt.Sprintf("127.0.0.1:%d", p.BrowserSocks), "", "", b.tls.URL, b.sb.Name, conf, 4*time.Second)
	}
	b.open(t, ctx)
	return b
}

func TestBrowserReconnect49(t *testing.T) {
	if os.Getenv("LEE_QA_RECONNECT49") != "1" {
		t.Skip("opt in to isolated browser and strictly loopback fixture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	b := openLocalBrowser49(t, ctx)
	// A matching legacy record and a live PID must never recreate authority.
	dir := b.s.Paths.BrowserDir(b.sb.ID)
	old := b.req
	prior := old.control()
	if prior == nil {
		t.Fatal("missing private session")
	}
	record := browserLocaleOwner{BrowserPID: old.PID, BrowserCreated: old.Created, Debug: old.Debug, WorkerPID: os.Getpid(), WorkerCreated: processCreationMS(os.Getpid())}
	raw, err := json.Marshal(record)
	r34must(t, err)
	r34must(t, os.WriteFile(filepath.Join(dir, browserLocaleFile), raw, 0600))
	browserControls.CompareAndDelete(old.PID, prior)
	defer func() {
		if !prior.session.isClosed() {
			browserControls.Store(old.PID, prior)
		}
	}()
	if old.verify() == nil || old.openBlankWindow(ctx) == nil || browserLocaleReady(dir, old.PID, old.Debug) {
		t.Fatal("recovered control from disk")
	}
	if _, err := b.s.OpenBrowser(ctx, b.sb.ID, nil); err == nil {
		t.Fatal("unverified live profile was reopened")
	}
	browserControls.Store(old.PID, prior)
	b.windows(t, 1)
	b.close(t)
	b.open(t, ctx)
	b.windows(t, 1)
	if b.req.control() == prior || old.verify() == nil {
		t.Fatal("stale session reused after relaunch")
	}
}
