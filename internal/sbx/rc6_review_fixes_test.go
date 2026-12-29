package sbx

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestRC6StopTransitionsToStoppedAndAllowsRestart(t *testing.T) {
	s := &Service{}
	sess := s.reserveDesktop("sbx-stop", "/managed")
	if sess == nil {
		t.Fatal("reserve failed")
	}
	// Simulate a waiter that has already closed done while the state was stopping.
	s.desktopMu.Lock()
	sess.State = DesktopStateStopping
	close(sess.done)
	s.desktopMu.Unlock()
	if err := s.StopClaudeDesktop("sbx-stop"); err != nil {
		t.Fatalf("StopClaudeDesktop: %v", err)
	}
	st, ok := s.DesktopInstanceStatusFor("sbx-stop")
	if !ok || st.State != DesktopStateStopped {
		t.Fatalf("after successful stop state=%q want %q (%+v)", st.State, DesktopStateStopped, st)
	}
	if s.activeDesktop("sbx-stop") != nil {
		t.Fatal("stopped session still active")
	}
	if next := s.reserveDesktop("sbx-stop", "/managed"); next == nil || next == sess {
		t.Fatal("stopped session blocks a fresh launch")
	}

	// Real waiter path: Running -> Stop -> process exits -> done -> Stopped.
	s2 := &Service{}
	cmd := exec.Command("cmd.exe", "/c", "ping", "-n", "2", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start helper process: %v", err)
	}
	sess2 := s2.reserveDesktop("sbx-wait", "/managed")
	sess2.PID = cmd.Process.Pid
	sess2.State = DesktopStateStopping
	s2.waitDesktop("sbx-wait", sess2, cmd, nopCloser{})
	st2, ok := s2.DesktopInstanceStatusFor("sbx-wait")
	if !ok || st2.State != DesktopStateStopped || st2.StoppedAt == nil {
		t.Fatalf("waiter exit state=%q stoppedAt=%v", st2.State, st2.StoppedAt)
	}
	if s2.activeDesktop("sbx-wait") != nil {
		t.Fatal("waiter-exited session still active")
	}
}

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

func TestRC6LegacyHookPathValidationIsNotIgnored(t *testing.T) {
	if strings.Contains(claudeSettingsTemplate, `lee_validate_guest_path "$legacy_file" || true`) {
		t.Fatal("legacy hook path validation is still ignored with || true")
	}
	for _, want := range []string{
		`if ! lee_validate_guest_path "$legacy_file"; then`,
		`"$(basename -- "$legacy_file")" != "lee-env.sh"`,
		`跳过不安全的旧 Claude env 路径`,
	} {
		if !strings.Contains(claudeSettingsTemplate, want) {
			t.Fatalf("claude settings template missing guard %q", want)
		}
	}
}

func TestRC6FingerprintRollbackRestoresProfileJSON(t *testing.T) {
	svc := newFeatureService(t)
	const oldProfile = `{"old":"profile-json"}`
	sb := &Sandbox{ID: "sbx_fp_json", Name: "FPJSON", Status: StatusStopped, FingerprintSeed: "old-seed", BrowserProfileJSON: oldProfile, Timezone: "Asia/Shanghai"}
	if err := svc.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	dir := svc.Paths.BrowserDir(sb.ID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	failIO := fingerprintRotationIO{
		writeFingerprint: func(*Sandbox) (bool, error) { return true, errors.New("write fingerprint injected failure") },
	}
	if _, err := svc.rotateBrowserFingerprintWithIO(sb, false, failIO); err == nil {
		t.Fatal("expected rotation failure")
	}
	got, err := svc.Store.GetSandbox(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.FingerprintSeed != "old-seed" {
		t.Fatalf("seed not restored: %q", got.FingerprintSeed)
	}
	if got.BrowserProfileJSON != oldProfile {
		t.Fatalf("profile JSON not restored: got %q want %q", got.BrowserProfileJSON, oldProfile)
	}
}
