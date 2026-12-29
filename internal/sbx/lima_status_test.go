package sbx

import (
	"context"
	"strings"
	"testing"
)

func TestLimaListKeepsTransientStatus(t *testing.T) {
	s := newV030Service(t)
	sb := NewSandbox("workspace")
	sb.Status = StatusRunning
	sb.LastError = "previous"
	if err := s.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	s.runtime = &Runtime{runningContextFn: func(ctx context.Context, name string) (bool, error) {
		if name != sb.DistroName() {
			t.Fatal("wrong VM")
		}
		return false, context.DeadlineExceeded
	}}
	observe := func(want Status) {
		t.Helper()
		rows, err := s.ListWithMeta()
		if err != nil || len(rows) != 1 || rows[0].Status != want {
			t.Fatal("unexpected state", rows, err)
		}
		if want == "starting" && rows[0].LastError != "" {
			t.Fatal("stale error during startup")
		}
		persisted, err := s.Store.GetSandbox(sb.ID)
		if err != nil || persisted.Status != StatusRunning || persisted.LastError != "previous" {
			t.Fatal("transient status persisted", err)
		}
	}
	observe(StatusUnknown)
	s.limaStarting.Store(sb.ID, "previous instance")
	observe(StatusUnknown)
	s.limaStarting.Store(sb.ID, sb.CreatedAt)
	observe("starting")
	s.limaStarting.Delete(sb.ID)
	observe(StatusUnknown)
	s.runtime.runningContextFn = func(context.Context, string) (bool, error) { return true, nil }
	observe(StatusRunning)
}

func TestLimaRecoveryLoginChecks(t *testing.T) {
	script := limaLoginReadiness(22543)
	for _, want := range []string{"is-active", "MainPID", "lee-login.service", "/proc/$pid/exe", "/usr/sbin/sshd", "127.0.0.1:22543", "sport = :22543", "NR==1", "/etc/ssh/ssh_host_ed25519_key.pub"} {
		if !strings.Contains(script, want) {
			t.Fatal("incomplete SSH readiness check", want)
		}
	}
	for _, forbidden := range []string{"restart ", "daemon-reload", "systemctl start", "ssh-keygen"} {
		if strings.Contains(script, forbidden) {
			t.Fatal("changed guest on read", forbidden)
		}
	}
}
