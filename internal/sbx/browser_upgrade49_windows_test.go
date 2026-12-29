package sbx

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Compile the verifier from the current tree, then run this fixture from
// a test build embedding the preceding release's actual extension assets.
// Each build computes its own digest. Never edit or synthesize a stamp.
func TestBrowserUpgrade49(t *testing.T) {
	verify := os.Getenv("LEE_QA_UPGRADE49_VERIFY")
	if !filepath.IsAbs(verify) || filepath.Base(verify) != "browser-upgrade49.test.exe" {
		t.Skip("opt in with the second test build")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	b := openLocalBrowser49(t, ctx)
	dir := b.s.Paths.BrowserDir(b.sb.ID)
	stamp := filepath.Join(dir, extensionStampFile)
	prev, err := os.ReadFile(stamp)
	r34must(t, err)
	if !browserExtensionsCurrent(dir) || b.s.runningBrowserNeedsExtensionUpdate(b.sb, b.ports, dir) {
		t.Fatal("first build rejected its own live extension")
	}
	before := b.windows(t, 1)
	cmd := exec.CommandContext(ctx, verify, "-test.run=^TestBrowserUpgrade49Verifier$", "-test.v")
	cmd.Dir = b.s.Paths.Local
	cmd.SysProcAttr = hideWindow()
	cmd.Env = append(os.Environ(), "LEE_QA_UPGRADE49_ID="+b.sb.ID)
	out, err := cmd.CombinedOutput()
	t.Log(strings.TrimSpace(string(out)))
	r34must(t, err)
	if !strings.Contains(string(out), "old extension refused before HTTPS") {
		t.Fatal("verifier did not run")
	}
	after, err := os.ReadFile(stamp)
	r34must(t, err)
	if !bytes.Equal(prev, after) || !browserLocaleReady(dir, b.req.PID, b.ports.Debug) {
		t.Fatal("active profile or worker changed")
	}
	r34must(t, b.req.verify())
	for id, win := range b.windows(t, 1) {
		if before[id] != win {
			t.Fatal("prior window changed")
		}
	}
	t.Log("same browser, original worker, window and extension digest retained")
}

func TestBrowserUpgrade49Verifier(t *testing.T) {
	id := os.Getenv("LEE_QA_UPGRADE49_ID")
	if id == "" {
		t.Skip("child verifier only")
	}
	root, err := os.Getwd()
	r34must(t, err)
	if !strings.HasPrefix(filepath.Base(filepath.Dir(root)), "TestBrowserUpgrade49") {
		t.Fatal("not a dedicated test fixture")
	}
	store, err := OpenStore(filepath.Join(root, "state.db"))
	r34must(t, err)
	defer store.Close()
	s := &Service{Store: store, Paths: Paths{Local: root, Roaming: root}}
	sb, err := store.GetSandbox(id)
	r34must(t, err)
	dir := s.Paths.BrowserDir(id)
	if sb.Name != "local49" || sb.FingerprintSeed != "4912" || browserExtensionsCurrent(dir) {
		t.Fatal("expected a separate, older local fixture")
	}
	s.runtime = &Runtime{Paths: s.Paths, runningFn: func(name string) (bool, error) { return name == sb.DistroName(), nil }}
	old := r07BrowserDataPlaneHook
	defer func() { r07BrowserDataPlaneHook = old }()
	calls := 0
	r07BrowserDataPlaneHook = func(context.Context, *Sandbox, Ports) GuestDataPlaneResult {
		calls++
		return GuestDataPlaneResult{Status: GuestDataPlaneFailed}
	}
	start := time.Now()
	p, err := s.OpenBrowser(t.Context(), id, nil)
	if !errors.Is(err, errBrowserExtensionUpdate) || calls != 0 {
		t.Fatalf("wrong preflight refusal or %d unexpected HTTPS calls: %v", calls, err)
	}
	t.Logf("old extension refused before HTTPS in %s with %d probes", time.Since(start), calls)
	other := *sb
	other.FingerprintSeed += "1"
	if s.runningBrowserNeedsExtensionUpdate(&other, p, dir) {
		t.Fatal("wrong fingerprint matched")
	}
	p.Debug = 0
	if s.runningBrowserNeedsExtensionUpdate(sb, p, dir) {
		t.Fatal("missing debug port matched")
	}
}
