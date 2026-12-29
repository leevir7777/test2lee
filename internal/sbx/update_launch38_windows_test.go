//go:build windows

package sbx

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The only child runs this test binary. It has no application DB, script,
// network or user profile dependency. Its lifetime is always bounded.
func TestUpdateLaunch38Child(t *testing.T) {
	if os.Getenv("LEE_TEST_LAUNCH38") != "1" {
		t.Skip("test child only")
	}
	if len(os.Args) != 5 || os.Args[2] != "--" {
		t.Fatal("unexpected test child invocation")
	}
	dir, mode := os.Args[3], os.Args[4]
	if mode == "exit7" {
		os.Exit(7)
	}
	if mode == "exit0" {
		return
	}
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); {
		if _, err := os.Stat(filepath.Join(dir, "end")); err == nil {
			r34must(t, os.WriteFile(filepath.Join(dir, "done"), nil, 0600))
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("test child timeout")
}

func launch38Starter(t *testing.T, svc *Service, mode string) func(string) (*exec.Cmd, error) {
	t.Helper()
	dir := t.TempDir()
	started := false
	t.Cleanup(func() {
		if !started || mode == "exit0" || mode == "exit7" {
			return
		}
		r34must(t, os.WriteFile(filepath.Join(dir, "end"), nil, 0600))
		for end := time.Now().Add(8 * time.Second); time.Now().Before(end); {
			if _, err := os.Stat(filepath.Join(dir, "done")); err == nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Error("test child did not finish")
	})
	return func(string) (*exec.Cmd, error) {
		if mode == "start-error" {
			return nil, errors.New("private-start-detail")
		}
		if mode == "unknown" {
			return nil, nil
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestUpdateLaunch38Child$", "--", dir, mode)
		cmd.Env = append(os.Environ(), "LEE_TEST_LAUNCH38=1")
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		started = true
		if mode == "exit0" || mode == "exit7" || mode == "stall" {
			return cmd, nil
		}
		// Simulate the external atomic journal publication, including a
		// stale or misrouted write, while the test child is still alive.
		op := svc.latestUpdateOp()
		if op == nil || op.Phase != "launching" {
			return cmd, errors.New("missing claim")
		}
		path := svc.updateOpPath(op.ID)
		op.Phase = "waiting_exit"
		op.Revision++
		switch mode {
		case "stale":
			op.Revision--
		case "wrong-id":
			op.ID = "different"
		case "wrong-lease":
			op.LeaseID = "other"
		case "wrong-phase":
			op.Phase = "swapping"
		}
		if err := writeJSONAtomic(path, op); err != nil {
			return cmd, err
		}
		return cmd, nil
	}
}

func launch38Stage(t *testing.T, kind, mode string) (*Service, *UpdateOperation) {
	t.Helper()
	s := newR0TestService(t)
	op := newUpdateOperation(kind, "0.2.29", BuildVersion, "")
	op.Phase = "staged"
	op.Revision = 7
	r34must(t, s.acquireUpdateLock(op))
	r34must(t, s.saveUpdateOp(op))
	info := UpdateInfo{LatestVersion: op.TargetVersion, OperationID: op.ID, State: "staged"}
	if kind == "apply" {
		info.ApplyOpID = op.ID
		dir := s.updateDir(op.TargetVersion)
		r34must(t, os.MkdirAll(dir, 0700))
		r34must(t, os.WriteFile(filepath.Join(dir, "apply-update.ps1"), nil, 0600))
	} else {
		info.RollbackOpID = op.ID
	}
	r34must(t, s.saveUpdateInfo(info))
	previous := startUpdateScriptProcess
	startUpdateScriptProcess = launch38Starter(t, s, mode)
	t.Cleanup(func() { startUpdateScriptProcess = previous })
	return s, op
}

func TestUpdateLaunch38Confirmation(t *testing.T) {
	for _, kind := range []string{"apply", "rollback"} {
		for _, mode := range []string{"ready", "start-error", "exit7", "exit0", "unknown", "stall", "stale", "wrong-id", "wrong-lease", "wrong-phase"} {
			t.Run(kind+"-"+mode, func(t *testing.T) {
				s, op := launch38Stage(t, kind, mode)
				limit := 300 * time.Millisecond
				if mode == "exit7" || mode == "exit0" {
					limit = 8 * time.Second
				}
				err := s.launchUpdateAndConfirm(op, "test-only", limit)
				actual, e := s.loadUpdateOp(op.ID)
				r34must(t, e)
				_, lockErr := os.Stat(s.updateLockPath())
				t.Logf("phase=%s revision=%d lock=%t accepted=%t", actual.Phase, actual.Revision, lockErr == nil, err == nil)
				if mode == "ready" {
					if err != nil || actual.Phase != "waiting_exit" || actual.Revision != 9 || lockErr != nil {
						t.Fatalf("handoff not acknowledged: %v", err)
					}
					return
				}
				if err == nil || strings.Contains(err.Error(), "private-start-detail") || strings.Contains(actual.Error, "private-start-detail") {
					t.Fatal("invalid handoff accepted or sensitive detail exposed")
				}
				if mode == "start-error" || mode == "exit0" || mode == "exit7" {
					if actual.Phase != "failed" || !errors.Is(lockErr, os.ErrNotExist) || (mode == "exit7" && !strings.Contains(err.Error(), "退出码 7")) {
						t.Fatalf("early exit not handled: %v", err)
					}
				} else {
					if lockErr != nil || actual.Phase == "failed" {
						t.Fatal("uncertain operation lost its lock")
					}
					if mode == "stall" || mode == "unknown" {
						if _, e := s.claimUpdateLaunch(op); !errors.Is(e, ErrUpdateAlreadyRunning) {
							t.Fatalf("unconfirmed process relaunched: %v", e)
						}
					}
				}
			})
		}
	}
}

func TestUpdateLaunch38ApplyAPI(t *testing.T) {
	for _, mode := range []string{"ready", "exit7"} {
		t.Run(mode, func(t *testing.T) {
			s, op := launch38Stage(t, "apply", mode)
			if updateActionResultFromOp(op, "", false).NeedsRestart {
				t.Fatal("staged operation advertised as ready to exit")
			}
			err := s.LaunchUpdateScript()
			if (err == nil) != (mode == "ready") || (s.LoadUpdateInfo().State == "applying") != (mode == "ready") {
				t.Fatalf("public apply incorrectly announced handoff: %v", err)
			}
		})
	}
}

func TestUpdateLaunch38RollbackAPI(t *testing.T) {
	for _, mode := range []string{"ready", "exit7"} {
		t.Run(mode, func(t *testing.T) {
			s := newR0TestService(t)
			app := filepath.Join(s.Paths.Local, "app")
			writeR0AppTree(t, app, "0.2.29", "source")
			writeR0AppTree(t, filepath.Join(s.Paths.Roaming, "updates", "backups", "fixture", "app"), "0.2.26", "target")
			oldStart, oldExe := startUpdateScriptProcess, currentExecutablePath
			oldVersion, oldCommit := BuildVersion, BuildCommit
			t.Cleanup(func() {
				startUpdateScriptProcess, currentExecutablePath = oldStart, oldExe
				BuildVersion, BuildCommit = oldVersion, oldCommit
			})
			BuildVersion, BuildCommit = "0.2.29", ""
			startUpdateScriptProcess = launch38Starter(t, s, mode)
			currentExecutablePath = func() (string, error) { return filepath.Join(app, "LeeSandbox.exe"), nil }
			res, err := s.RollbackNow()
			ok := mode == "ready"
			if res.OperationID == "" || (err == nil) != ok || res.NeedsRestart != ok || (s.LoadUpdateInfo().State == "rolling_back") != ok {
				t.Fatalf("rollback handoff not reflected in API: %v", err)
			}
			if ok {
				again, err := s.RollbackNow()
				if err != nil || !again.AlreadyRunning || !again.NeedsRestart || again.OperationID != res.OperationID {
					t.Fatalf("rollback repeated instead of reusing handoff: %v", err)
				}
			}
		})
	}
}
