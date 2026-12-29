//go:build windows

package claudeinject

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// The child uses the actual Go test image, with no renamed executable,
// scripting host, window flags, or access to unrelated Windows processes.
func TestMaintenanceImageScope(t *testing.T) {
	if slices.Equal(os.Args[1:], []string{"-test.run=^TestMaintenanceImageScope$", "--", "maintenance-child"}) {
		_, _ = io.Copy(io.Discard, os.Stdin)
		if marker := os.Getenv("LEE_TEST_MAINTENANCE_FLUSH"); marker != "" {
			time.Sleep(40 * time.Millisecond)
			if err := os.WriteFile(marker, []byte("flushed"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		return
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	inputs := make(map[int]io.WriteCloser)
	spawn := func(marker string) maintenanceTarget {
		t.Helper()
		cmd := exec.Command(self, "-test.run=^TestMaintenanceImageScope$", "--", "maintenance-child")
		cmd.Env = append(os.Environ(), "LEE_TEST_MAINTENANCE_FLUSH="+marker)
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			in.Close()
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = in.Close(); _ = cmd.Wait() })
		inputs[cmd.Process.Pid] = in
		h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { windows.CloseHandle(h) })
		return maintenanceTarget{h, cmd.Process.Pid}
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	var session uint32
	if err := windows.ProcessIdToSessionId(uint32(os.Getpid()), &session); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Second)
	marker := filepath.Join(t.TempDir(), "flushed.txt")
	a, b, c := spawn(""), spawn(""), spawn(marker)
	now := time.Now()
	owner := user.User.Sid
	expectAlive := func(target maintenanceTarget) {
		t.Helper()
		if state, err := windows.WaitForSingleObject(target.h, 0); err != nil || state != uint32(windows.WAIT_TIMEOUT) {
			t.Fatalf("test child not running: %d %v", state, err)
		}
	}
	official := filepath.Join(t.TempDir(), "claude.exe")
	claims := []RunningClaudeProcess{{PID: a.pid, Name: "claude.exe", Path: official}}
	if got, err := stopInstalledProcesses(official, claims, now, &DesktopExitReport{}); !errors.Is(err, ErrClaudeDesktopRunning) || len(got) != 0 {
		t.Fatal("trusted enumerator over actual Windows image")
	}
	if got, err := stopInstalledProcesses(self, []RunningClaudeProcess{{PID: b.pid, Name: filepath.Base(self), Path: self}}, now, &DesktopExitReport{}); !errors.Is(err, ErrClaudeDesktopRunning) || len(got) != 0 {
		t.Fatal("allowed a non-Claude image")
	}
	if a.matches(self, old, owner, session) || a.matches(official, now, owner, session) ||
		a.matches(self, now, owner, session+1) || a.matches(self, now, nil, session) {
		t.Fatal("accepted newer process, different path, another session, or unknown owner")
	}
	expectAlive(a)
	expectAlive(b)
	if !a.matches(self, now, owner, session) {
		t.Fatal("could not verify test child image, creation time, user and session")
	}
	verify := func(live []maintenanceTarget) error {
		for _, entry := range live {
			if !entry.matches(self, now, owner, session) {
				return errUnverifiedProcess
			}
		}
		return nil
	}
	// Use a pipe in place of a GUI window. The child flushes its test data
	// after receiving EOF. No desktop window is enumerated during this test.
	var graceful DesktopExitReport
	stopped, err := closeCheckedTargets([]maintenanceTarget{c}, &graceful, 5*time.Second, func(live []maintenanceTarget) ([]int, error) {
		return []int{c.pid}, inputs[live[0].pid].Close()
	}, verify)
	if err != nil || !slices.Equal(stopped, []int{c.pid}) || !slices.Equal(graceful.ExitedWithoutForcePIDs, stopped) || len(graceful.ForcedPIDs) != 0 {
		t.Fatal("expected a fully observed normal exit")
	}
	if data, err := os.ReadFile(marker); err != nil || string(data) != "flushed" {
		t.Fatal("returned before test child completed its write")
	}
	t.Log("normal exit waited for test child write; no forced termination")
	ignored := func([]maintenanceTarget) ([]int, error) { return []int{a.pid}, nil }
	checks := 0
	if got, err := closeCheckedTargets([]maintenanceTarget{a}, &DesktopExitReport{}, 20*time.Millisecond, ignored, func(live []maintenanceTarget) error {
		checks++
		if checks > 1 {
			return errUnverifiedProcess
		}
		return verify(live)
	}); !errors.Is(err, ErrClaudeDesktopRunning) || len(got) != 0 || checks != 2 {
		t.Fatal("did not reject changed identity before escalation")
	}
	expectAlive(a)
	t.Log("changed identity refused after grace period")
	var forced DesktopExitReport
	begin := time.Now()
	limit := 120 * time.Millisecond
	stopped, err = closeCheckedTargets([]maintenanceTarget{a}, &forced, limit, ignored, verify)
	if err != nil || !slices.Equal(stopped, []int{a.pid}) || !slices.Equal(forced.ForcedPIDs, stopped) || time.Since(begin) < limit {
		t.Fatalf("controlled child stop failed or shortened grace: %v / %d", err, len(stopped))
	}
	if got, err := closeCheckedTargets([]maintenanceTarget{a}, &DesktopExitReport{}, limit, ignored, verify); err != nil || len(got) != 0 {
		t.Fatal("reported an already exited child as stopped")
	}
	expectAlive(b)
	t.Log("unresponsive test child stopped after grace; unrelated sibling left alive")
}
