package sbx

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestCLI57VersionBanners(t *testing.T) {
	svc := rc7TestService(t)
	svc.Paths.Roaming = t.TempDir()
	sb := NewSandbox("cli-check")
	sb.Status = StatusRunning
	if err := svc.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, curl, version, want string }{
		{"present without banner", "PRESENT", "2.1.0", "ready"},
		{"required missing", "MISSING", "2.1.0", "broken"},
		{"no reliable CLI version", "PRESENT", "UNVERIFIED", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc.runtime.rootExecFn = func(_ *Sandbox, script string) (string, error) {
				if !strings.Contains(script, "@@CLAUDE@@") || !strings.Contains(script, "-ls -- 0") ||
					strings.Count(script, "runuser -u workspace") != 1 || strings.Contains(script, "curl --version") {
					t.Fatal("unexpected guest command")
				}
				return strings.NewReplacer("8.0", tc.curl, "2.1.0", tc.version).Replace(aiVersionFixture), nil
			}
			st, e := svc.aiComponentStatus(t.Context(), sb.ID, false)
			if e != nil || st.State != tc.want {
				t.Fatalf("got %s %v", st.State, e)
			}
			if tc.want == "ready" && (!st.Dependencies[0].Installed || st.Dependencies[0].Version != "") {
				t.Fatal("banner treated as installation evidence")
			}
			if tc.want == "unknown" && (st.CanInstall || st.Probe != nil) {
				t.Fatal("failed version authorized network or installation")
			}
		})
	}
}

func TestCLI57LongTLSOnlyManualVLESS(t *testing.T) {
	svc := newV030Service(t)
	sb := NewSandbox("network-check")
	node := &Egress{ID: "eg_" + randomHex(8), Name: "slow", NodeLink: "vless://example.invalid", CreatedAt: now(), UpdatedAt: now()}
	if err := svc.Store.CreateEgress(node); err != nil {
		t.Fatal(err)
	}
	if d, n := svc.claudeLaunchBudget(sb, false); d != claudeRouteBudget || n != 20 {
		t.Fatal("no node")
	}
	sb.CustomEgressID = node.ID
	if d, n := svc.claudeLaunchBudget(sb, true); d != claudeRouteBudget || n != 20 {
		t.Fatal("automatic check changed")
	}
	d, n := svc.claudeLaunchBudget(sb, false)
	if d+aiVersionBudget >= aiStatusBudget || d < 64*time.Second || n != 40 {
		t.Fatal("unexpected interactive timing")
	}
	cmd := claudeCheckCommand("http://127.0.0.1:1", "https://test.invalid", n)
	if !strings.Contains(cmd, "budget=40") || !strings.Contains(cmd, "max_attempts=4") || strings.Contains(claudeCheckCommand("http://localhost", "https://test.invalid", 20), "budget=40") {
		t.Fatal("retry plan")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e := svc.aiComponentStatus(ctx, sb.ID, false); e != context.Canceled {
		t.Fatal("cancel ignored")
	}
}
