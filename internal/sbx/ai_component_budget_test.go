package sbx

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const aiVersionFixture = "@@CLAUDE@@\n2.1.0\n@@DEP:curl@@\n8.0\n@@DEP:tar@@\n1.0\n@@DEP:git@@\n2.0\n@@DEP:node@@\nMISSING\n@@DEP:npm@@\nMISSING\n"

func TestAIComponentBudget23Deadlines(t *testing.T) {
	if aiVersionBudget+claudeRouteBudget+guestIPBudget > aiStatusBudget || aiStatusBudget+guestExecKillWait >= 80*time.Second {
		t.Fatal("component checks and guest cleanup must fit the detail panel budget")
	}
	synctest.Test(t, func(t *testing.T) {
		parent, cancel := context.WithTimeout(t.Context(), aiStatusBudget)
		defer cancel()
		start := time.Now()
		out, err := readAIVersions(parent, func(check context.Context) (string, error) {
			<-check.Done()
			// A process can finish as its deadline fires.
			return aiVersionFixture, nil
		})
		if !errors.Is(err, context.DeadlineExceeded) || out != "" || time.Since(start) != aiVersionBudget || parent.Err() != nil {
			t.Fatalf("wrong version deadline or accepted late output: %v", err)
		}
		end, _ := parent.Deadline()
		if time.Until(end) < claudeRouteBudget+guestIPBudget {
			t.Fatal("network stages no longer have independent time")
		}
		short, stop := context.WithTimeout(parent, 100*time.Millisecond)
		defer stop()
		start = time.Now()
		out, err = readAIVersions(short, func(check context.Context) (string, error) {
			<-check.Done()
			return aiVersionFixture, check.Err()
		})
		if out != "" || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 100*time.Millisecond {
			t.Fatal("a shorter outer deadline must always win")
		}
		caller, abort := context.WithCancel(parent)
		out, err = readAIVersions(caller, func(check context.Context) (string, error) {
			abort()
			<-check.Done()
			return aiVersionFixture, nil
		})
		if out != "" || !errors.Is(err, context.Canceled) {
			t.Fatal("did not cancel the running version check")
		}
		_, err = readAIVersions(caller, func(context.Context) (string, error) {
			t.Fatal("already cancelled request must never start a guest command")
			return "", nil
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatal("lost caller cancellation")
		}
	})
}

func TestAIComponentBudget23Status(t *testing.T) {
	svc := rc7TestService(t)
	svc.Paths.Roaming = t.TempDir()
	// No ports are allocated. Any successful local check ends at the
	// missing-port check, before a guest gateway lookup or network request.
	sb := NewSandbox("budget-status")
	sb.Status = StatusRunning
	if err := svc.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, want string
		execErr    error
	}{
		{"timed-out-with-output", "unknown", context.DeadlineExceeded},
		{"failed-with-output", "broken", errors.New("guest failed")},
		{"version-and-dependencies", "ready", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc.runtime.rootExecFn = func(_ *Sandbox, script string) (string, error) {
				if !strings.Contains(script, "@@CLAUDE@@") || !strings.Contains(script, "@@DEP:") {
					t.Fatal("unexpected guest action")
				}
				return aiVersionFixture, tc.execErr
			}
			st, err := svc.AIComponentStatus(t.Context(), sb.ID)
			if err != nil || st.State != tc.want {
				t.Fatalf("state=%s err=%v", st.State, err)
			}
			if tc.execErr != nil {
				if st.Installed || st.CanInstall || st.CanUpgrade || st.Version != "" || st.Probe != nil || st.Error == "" {
					t.Fatal("partial output used as version evidence or route check started")
				}
			} else if !st.Installed || !st.CanUpgrade || st.Version != "2.1.0" || len(st.Dependencies) != 5 || st.ProxyState != "proxy_absent" {
				t.Fatal("successful dependency check was conflated with the independent route check")
			}
		})
	}
}

func TestAIComponentBudget23NoChangesOnTimeout(t *testing.T) {
	svc := rc7TestService(t)
	svc.Paths.Roaming = t.TempDir()
	sb := NewSandbox("budget-maintenance")
	sb.Status = StatusRunning
	if err := svc.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"install", "upgrade", "uninstall"} {
		t.Run(action, func(t *testing.T) {
			svc.runtime.rootExecFn = func(_ *Sandbox, script string) (string, error) {
				if strings.Contains(script, "&& echo exists || echo missing") {
					if action == "install" {
						return "missing", nil
					}
					return "exists", nil
				}
				if strings.Contains(script, "@@CLAUDE@@") {
					return aiVersionFixture, context.DeadlineExceeded
				}
				t.Fatal("maintenance must stop before any change when version evidence is missing")
				return "", nil
			}
			var st AIComponentStatus
			var err error
			if action == "uninstall" {
				st, err = svc.UninstallAICLI(t.Context(), sb.ID)
			} else {
				st, err = svc.InstallOrUpgradeAICLI(t.Context(), sb.ID, action)
			}
			if !errors.Is(err, ErrInvalid) || st.State != "unknown" || !strings.Contains(st.Error, "超时") {
				t.Fatalf("missing timeout guard: state=%s err=%v", st.State, err)
			}
		})
	}
}

func TestAIComponentBudget23CancelledDuringStatus(t *testing.T) {
	svc := rc7TestService(t)
	svc.Paths.Roaming = t.TempDir()
	sb := NewSandbox("budget-cancel")
	sb.Status = StatusRunning
	if err := svc.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	checked := false
	svc.runtime.rootExecFn = func(_ *Sandbox, script string) (string, error) {
		if !strings.Contains(script, "@@CLAUDE@@") {
			t.Fatal("unexpected maintenance action after cancellation")
		}
		checked = true
		return aiVersionFixture, nil
	}
	svc.runtime.runningFn = func(string) (bool, error) {
		if checked {
			cancel()
		}
		return true, nil
	}
	st, err := svc.UninstallAICLI(ctx, sb.ID)
	if !checked || !st.Installed || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation after local version check was lost: state=%s err=%v", st.State, err)
	}
}
