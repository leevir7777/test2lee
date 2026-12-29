//go:build windows

package sbx

import (
	"context"
	"fmt"
	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestObserveDesktopClientsLive(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	if len(ids) != 2 {
		t.Skip("two running test desktops required")
	}
	s, e := OpenWorker()
	if e != nil {
		t.Fatal("open state")
	}
	defer s.Close()
	profiles := map[string]bool{}
	listeners := map[int]bool{}
	for i, id := range ids {
		sb, e := s.Store.GetSandbox(id)
		if e != nil {
			t.Fatal("unknown sandbox")
		}
		profile := filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(sb.ID)), "user-data")
		ports, e := s.Paths.LookupPorts(sb.ID)
		if e != nil || profiles[profile] || listeners[ports.BrowserSocks] {
			t.Fatal("missing or reused profile/port")
		}
		profiles[profile] = true
		listeners[ports.BrowserSocks] = true
		if err := s.verifyLaunchRoute(sb, ports); err != nil {
			t.Error(err)
		}
		tag, _ := browserLanguage(sb.Locale)
		ev := s.observeDesktopRoute(sb)

		t.Logf("instance %d configured=%s port=%d actual=%s running=%v conflict=%v external=%d other_local=%d matched_vendor_connections=%d", i+1, tag, ports.BrowserSocks, ev.Locale, ev.Running, ev.Conflict, ev.Outside, ev.OtherLocal, ev.Matches)
		if !ev.Running || ev.Conflict || ev.Outside > 0 || ev.OtherLocal > 0 || ev.Matches == 0 || ev.Locale != tag {
			t.Errorf("instance %d not verified", i+1)
		}
	}
}
func TestTransportPolicyR8(t *testing.T) {
	for _, tc := range []struct {
		fail  string
		calls int
	}{{ErrClassTimeout, 2}, {ErrClassUpstream, 2}, {ErrClassTLS, 1}, {ErrClassAuth, 1}, {ErrClassResponseMismatch, 1}, {ErrClassCancelled, 1}, {ErrClassProxyAbsent, 1}} {
		i := 0
		retrySandboxTransport(context.Background(), func(ctx context.Context) GuestDataPlaneResult {
			i++
			if i == 1 {
				return GuestDataPlaneResult{ErrorClass: tc.fail, Status: GuestDataPlaneFailed}
			}
			return GuestDataPlaneResult{Status: GuestDataPlaneOK, ResponseMatched: true}
		})
		if i != tc.calls {
			t.Errorf("%s %d attempts", tc.fail, i)
		}
	}
	c, cancel := context.WithCancel(context.Background())
	cancel()
	result := retrySandboxTransport(c, func(ctx context.Context) GuestDataPlaneResult {
		t.Fatal("called after cancellation")
		return GuestDataPlaneResult{}
	})
	if result.OK() {
		t.Fatal("cancel was successful")
	}
	for _, name := range []string{"notclaude.ai", "claude.ai.example", "bad.anthropic.com.test"} {
		if desktopVendorName(name) {
			t.Error("vendor boundary")
		}
	}
	if !desktopVendorName("api.anthropic.com") || !desktopVendorName("CLAUDE.AI.") {
		t.Fatal("missing known vendor")
	}
}
func TestXrayPoolR8(t *testing.T) {
	pool := []*Egress{}
	for i, n := range []string{"test", "test", "test (2)", "DIRECT"} {
		pool = append(pool, &Egress{ID: fmt.Sprint(i), Name: n, NodeLink: "vless://00000000-0000-4000-8000-000000000001@test.invalid:23456?security=tls&type=tcp&alpn=h2%2Chttp%2F1.1"})
	}
	if err := validateNodeLink(pool[0].NodeLink); err != nil {
		t.Fatal(err)
	}
	plan, err := planXrayRoutes(pool)
	if err != nil || len(plan) != len(pool) {
		t.Fatal("plan", err)
	}
	seen := map[string]bool{}
	for _, v := range plan {
		if seen[v.name] || v.name == "DIRECT" {
			t.Fatal("ambiguous name")
		}
		seen[v.name] = true
	}
	if _, err := planXrayRoutes(append(pool, pool[0])); err == nil {
		t.Fatal("duplicate accepted")
	}
	s := newV030Service(t)
	sb := NewSandbox("local")
	sb.CustomEgressID = pool[0].ID
	_, err = s.Paths.EnsurePorts(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEE_SANDBOX_XRAY", filepath.Join(t.TempDir(), "missing.exe"))
	if _, _, err = WriteClashConfig(s.Paths, sb, pool); err == nil {
		t.Fatal("silently changed engine")
	}
	bin := filepath.Join(os.Getenv("LEE_TEST_RUNTIME_BIN"), "xray-windows-amd64.exe")
	if !filepath.IsAbs(bin) {
		return
	}
	t.Setenv("LEE_SANDBOX_XRAY", bin)
	dir := s.Paths.BrowserDir(sb.ID)
	defer stopXraySidecars(dir)
	ports, processes, err := WriteXraySidecar(s.Paths, sb, pool)
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 4 || len(processes) != 4 || !xraySidecarsHealthy(dir, pool) {
		t.Fatal("listener identity or route health")
	}
	stale := *pool[1]
	stale.NodeLink = strings.Replace(stale.NodeLink, "23456", "23459", 1)
	pool[1] = &stale
	if xraySidecarsHealthy(dir, pool) {
		t.Fatal("stale configuration accepted")
	}
	if err = processes[1].Process.Kill(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(350 * time.Millisecond)
	if err = stopXraySidecars(dir); err != nil {
		t.Fatal(err)
	}
}

func TestHostEditorPrefersNativeCode(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Microsoft VS Code")
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	if err := os.WriteFile(filepath.Join(bin, "code.cmd"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, e := hostEditorBinary(); e == nil {
		t.Fatal("batch wrapper accepted as GUI")
	}
	exe := filepath.Join(dir, "Code.exe")
	if err := os.WriteFile(exe, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if p, e := hostEditorBinary(); e != nil || p != exe {
		t.Fatalf("expected native editor, got %s %v", p, e)
	}
}
