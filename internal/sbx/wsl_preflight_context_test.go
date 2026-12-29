package sbx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestWSL24GuestQueryDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sb := &Sandbox{ID: "offline-wsl", Status: StatusRunning}
		r := &Runtime{
			runningContextFn: func(ctx context.Context, _ string) (bool, error) {
				<-ctx.Done()
				return true, nil // Late success is not evidence.
			},
			guestContextFn: func(ctx context.Context, _ *Sandbox, user, script string) (string, error) {
				if user != "root" || !strings.Contains(script, "wslinfo") {
					t.Fatal("unexpected command")
				}
				<-ctx.Done()
				return "mode=mirrored\ngateway=\n", nil
			},
		}
		for _, span := range []time.Duration{guestQueryBudget, 50 * time.Millisecond} {
			for _, stage := range []string{"state", "gateway"} {
				ctx := t.Context()
				if span < guestQueryBudget {
					var stop context.CancelFunc
					ctx, stop = context.WithTimeout(ctx, span)
					defer stop()
				}
				start := time.Now()
				if stage == "state" {
					up, err := r.ObserveContext(ctx, sb)
					if up || !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("accepted late WSL status: %v", err)
					}
				} else {
					host, err := r.GuestHostAddressContext(ctx, sb)
					if host != "" || !errors.Is(err, context.DeadlineExceeded) {
						t.Fatalf("accepted late gateway: %q %v", host, err)
					}
				}
				if time.Since(start) != span {
					t.Fatalf("%s deadline = %v, want %v", stage, time.Since(start), span)
				}
			}
		}
	})
}

func TestWSL24GatewayResponses(t *testing.T) {
	sb := &Sandbox{ID: "offline-network"}
	for _, tc := range []struct{ reply, want string }{
		{"mode=nat\ngateway=172.20.0.1\n", "172.20.0.1"},
		{"mode=mirrored\ngateway=192.168.0.1\n", "127.0.0.1"},
		{"mode=\ngateway=\n", ""},
		{"mode=\ngateway=172.20.0.1\n", "172.20.0.1"},
		{"mode=nat\n", ""},
		{"mode=nat\ngateway=oops\n", ""},
		{"mode=nat\ngateway=172.20.0.1\ngateway=\n", ""},
	} {
		r := &Runtime{guestContextFn: func(context.Context, *Sandbox, string, string) (string, error) {
			return tc.reply, nil
		}}
		host, err := r.GuestHostAddress(sb)
		if host != tc.want || (err != nil) != (tc.want == "") {
			t.Fatalf("gateway=%q err=%v", host, err)
		}
	}
	if !strings.Contains(guestNetworkProbe, "ip -4 route show default 2>/dev/null)\" || exit 1") ||
		!strings.Contains(guestNetworkProbe, "wslinfo --networking-mode 2>/dev/null)\" || exit 1") {
		t.Fatal("a failed guest command must not look like an absent default route")
	}
}

func TestWSL24FailedObservationNeverReusesSuccess(t *testing.T) {
	s := rc7TestService(t)
	s.Paths.Roaming = t.TempDir()
	sb := rc7RunningSandbox(t, s, "offline-status")
	rc7SetHooks(t, s)
	rc7DesktopRunningHook = func(*Service, string) bool { return false }
	rc7BrowserExitHook = func(context.Context, *Service, *Sandbox) ExitIPInfo {
		return ExitIPInfo{OK: true, IP: "192.0.2.24", Source: "sandbox-strict", CheckedAt: now()}
	}
	previous, err := s.CheckSandboxExitNow(t.Context(), sb.ID)
	if err != nil || previous.BySandbox[sb.ID].SampleOrder == 0 {
		t.Fatalf("failed to create prior sample: %v", err)
	}
	s.runtime.runningContextFn = func(ctx context.Context, _ string) (bool, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("unbounded WSL status query")
		}
		return false, context.DeadlineExceeded
	}
	s.runtime.guestContextFn = func(context.Context, *Sandbox, string, string) (string, error) {
		t.Fatal("unconfirmed WSL state must stop the probe")
		return "", nil
	}
	ordinary, err := s.List()
	if err != nil || len(ordinary) != 1 || ordinary[0].Status != StatusUnknown {
		t.Fatalf("ordinary listing lost compatibility: %v", err)
	}
	if report, err := s.CheckAllExitNow(t.Context()); !errors.Is(err, context.DeadlineExceeded) || report == nil ||
		report.BySandbox[sb.ID].SampleOrder != previous.BySandbox[sb.ID].SampleOrder ||
		report.BySandbox[sb.ID].CheckedAt != previous.BySandbox[sb.ID].CheckedAt {
		t.Fatalf("batch must fail without refreshing the prior sample: %v", err)
	}
	if report, err := s.CheckSandboxExitNow(t.Context(), sb.ID); report != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("single check reused stale status after failed WSL query: %v", err)
	}
	if p := s.probeClaudeGuestNetwork(t.Context(), sb); p.State != "guest_unavailable" || p.ErrorClass != ErrClassTimeout || p.ProxyAuthOK {
		t.Fatal("Claude route status misclassified a WSL timeout")
	}
	if st, err := s.AIComponentStatus(t.Context(), sb.ID); err != nil || st.State != "unknown" || st.Installed || st.Probe != nil {
		t.Fatalf("component status misclassified a WSL timeout: %v", err)
	}
	if err := s.OpenClaudeCodeTerminal(t.Context(), sb.ID, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("launch must stop before any terminal: %v", err)
	}
	if saved, err := s.Store.GetSandbox(sb.ID); err != nil || saved.Status != StatusRunning {
		t.Fatal("a query error must not persist a stopped sandbox")
	}
}

func TestWSL24CancelDuringGuestPreparations(t *testing.T) {
	s := rc7TestService(t)
	s.Paths.Roaming = t.TempDir()
	sb := rc7RunningSandbox(t, s, "offline-guest")
	s.runtime.scriptFn = nil
	for _, stage := range []string{"claude-gateway", "terminal-gateway", "working-directory", "proxy-profile"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			s.runtime.guestContextFn = func(check context.Context, _ *Sandbox, user, script string) (string, error) {
				calls++
				if _, ok := check.Deadline(); !ok {
					t.Fatal("preparation has no deadline")
				}
				cancel()
				<-check.Done()
				if stage == "working-directory" {
					if user != "workspace" || !strings.Contains(script, "realpath") {
						t.Fatal("wrong account or directory check")
					}
					return "/workspace\n", nil
				}
				if stage == "proxy-profile" {
					if user != "root" || !strings.Contains(script, guestProxyEnvFile) {
						t.Fatal("unexpected proxy setup")
					}
					return "", nil
				}
				return "mode=nat\ngateway=172.20.0.1\n", nil
			}
			switch stage {
			case "claude-gateway":
				p := s.checkClaudeRoute(ctx, sb, true)
				if p.State != "guest_unavailable" || p.ErrorClass != ErrClassCancelled || p.ProxyAuthOK || p.APIHTTPStatus != 0 {
					t.Fatal("Claude accepted a cancelled gateway")
				}
			case "terminal-gateway":
				p := s.probeGuestAuthenticatedExit(ctx, sb, rc7SurfaceTerminal)
				if p.OK || p.ErrorClass != ErrClassCancelled || p.IP != "" {
					t.Fatal("terminal accepted a cancelled gateway")
				}
			case "working-directory":
				if err := s.validateGuestCwdRealContext(ctx, sb, "/workspace"); !errors.Is(err, context.Canceled) {
					t.Fatalf("directory cancellation lost: %v", err)
				}
			case "proxy-profile":
				if err := s.installGuestProxyEnv(ctx, sb, rc7TestGuestSpec()); !errors.Is(err, context.Canceled) {
					t.Fatalf("profile cancellation lost: %v", err)
				}
			}
			if calls != 1 {
				t.Fatalf("expected one guest call, got %d", calls)
			}
		})
	}
}

// Run only this test in a child copy of the Go test executable. Neither end
// invokes a shell, runs wsl.exe or accesses a user's sandbox.
func TestWSL24ReapCancelledGuestCommand(t *testing.T) {
	if os.Getenv("LEE_WSL24_TEST_CHILD") == "1" {
		fmt.Println("mode=mirrored\ngateway=")
		time.Sleep(30 * time.Second)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestWSL24ReapCancelledGuestCommand$")
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "LEE_WSL24_TEST_CHILD=1")
	start := time.Now()
	out, err := runGuestCommand(ctx, cmd)
	if !errors.Is(err, context.DeadlineExceeded) || out != "" || cmd.ProcessState == nil || cmd.ProcessState.Success() || time.Since(start) > time.Second+guestExecKillWait {
		t.Fatalf("child not reaped or partial output accepted: %v", err)
	}
	t.Log("hung local test child reaped, no returned output")
}
