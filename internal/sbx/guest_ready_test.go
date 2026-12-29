package sbx

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/sbxguest"
)

func TestGuestLiveHeartbeat23(t *testing.T) {
	sb := &Sandbox{ID: "sbx_current0001"}
	r := &Runtime{Paths: Paths{Local: t.TempDir(), Roaming: t.TempDir()}}
	p, err := r.Paths.EnsurePorts(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	cfg := NewGuestConfig(sb, p, "192.0.2.1")
	cfg.StateDirectory = "/tmp/qa state 'marked'"
	original := sbxguest.NewState(cfg, "boot-a", 25)
	fresh := original
	var scriptFailure bool
	r.rootExecFn = func(_ *Sandbox, script string) (string, error) {
		if strings.Contains(script, "cat "+GuestRuntimeConfigPath) {
			data, e := cfg.JSON()
			return string(data), e
		}
		if scriptFailure {
			return "not for display", errors.New("command failed")
		}
		if !strings.Contains(script, "cat -- "+shQuote(sbxguest.StatePath(cfg))) || !strings.Contains(script, "systemctl is-active") || !strings.Contains(script, "/exe\" -ef ") {
			t.Fatal("missing process or path check")
		}
		return "boot-a\r\n25\r\n" + string(sbxguest.RenderState(fresh)), nil
	}
	if _, e := r.GuestAgentState(sb); e != nil {
		t.Fatal(e)
	}
	for name, edit := range map[string]func(*sbxguest.State){
		"boot":    func(s *sbxguest.State) { s.BootID = "old" },
		"pid":     func(s *sbxguest.State) { s.PID++ },
		"peer":    func(s *sbxguest.State) { s.ProxyHost = "192.0.2.2" },
		"port":    func(s *sbxguest.State) { s.ProxyPort++ },
		"sandbox": func(s *sbxguest.State) { s.SandboxID = "other" },
	} {
		fresh = original
		edit(&fresh)
		if _, e := r.GuestAgentState(sb); e == nil {
			t.Fatal("accepted stale " + name)
		}
	}
	fresh = original
	scriptFailure = true
	if _, e := r.GuestAgentState(sb); e == nil || strings.Contains(e.Error(), "not for display") {
		t.Fatal("failed probe not handled safely")
	}
	scriptFailure = false
	cfg.ProxyPort++
	fresh.ProxyPort++
	if _, e := r.GuestAgentState(sb); e == nil {
		t.Fatal("wrong sandbox route accepted")
	}
}

func TestGuestReadyRequiresCurrentGenerationAndFreshHeartbeat(t *testing.T) {
	sb := &Sandbox{ID: "sbx_current0001"}
	now := time.Now().UTC()
	good := sbxguest.State{
		SchemaVersion: sbxguest.SchemaVersion,
		SandboxID:     sb.ID,
		State:         sbxguest.StateRunning,
		Firewall:      sbxguest.FirewallSynced,
		UpdatedAt:     now.Format(time.RFC3339),
	}
	if reason := guestAgentReady(sb, good, now); reason != "" {
		t.Fatalf("healthy state rejected: %s", reason)
	}
	bad := good
	bad.SandboxID = "sbx_other"
	if guestAgentReady(sb, bad, now) == "" {
		t.Fatal("state from another sandbox must be rejected")
	}
	bad = good
	bad.Firewall = sbxguest.FirewallUnsynced
	if guestAgentReady(sb, bad, now) == "" {
		t.Fatal("unsynced firewall must be rejected")
	}
	bad = good
	bad.UpdatedAt = now.Add(-10 * time.Minute).Format(time.RFC3339)
	if guestAgentReady(sb, bad, now) == "" {
		t.Fatal("stale heartbeat must be rejected")
	}
	bad = good
	bad.SchemaVersion = sbxguest.SchemaVersion - 1
	if guestAgentReady(sb, bad, now) == "" {
		t.Fatal("old schema must be rejected")
	}
	if guestAgentReady(sb, sbxguest.State{SchemaVersion: sbxguest.SchemaVersion}, now) == "" {
		t.Fatal("empty state must be rejected")
	}
}
