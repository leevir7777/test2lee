package sbx

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestGuestReadPlan25(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), sandboxExitBudget)
	defer cancel()
	long, slow := guestReadPlan(ctx)
	short, stop := context.WithTimeout(ctx, guestIPBudget)
	defer stop()
	fast, normal := guestReadPlan(short)
	if fast != guestIPBudget || normal != guestIPReads || slow[2].seconds < 19 || slow[0] != normal[0] || slow[1] != normal[1] || slow[2].url != normal[2].url {
		t.Fatal("incorrect deadline plan")
	}
	sum := time.Duration(0)
	for _, r := range slow {
		sum += time.Duration(r.seconds) * time.Second
	}
	if sum+3*time.Second > long || long+browserExitDiagnosticBudget+guestExecKillWait >= sandboxExitBudget {
		t.Fatal("plan exceeds diagnostic budget")
	}
	cancel()
	if _, reads := guestReadPlan(ctx); reads != normal {
		t.Fatal("extended cancelled probe")
	}
}
func TestGuestRead25Fallback(t *testing.T) {
	s := rc7TestService(t)
	rc7SetHooks(t, s)
	sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
	for _, which := range []string{"CLI", "terminal"} {
		t.Run(which, func(t *testing.T) {
			calls := 0
			s.runtime.scriptFn = func(_ *Sandbox, script string) (string, error) {
				calls++
				if calls < 3 {
					return "", context.DeadlineExceeded
				}
				if !strings.Contains(script, "--max-time 20 ") || !strings.Contains(script, "ipinfo.io/ip") {
					t.Fatal("missing long final attempt")
				}
				return "203.0.113.18", nil
			}
			ctx, cancel := context.WithTimeout(t.Context(), sandboxExitBudget)
			defer cancel()
			if which == "CLI" {
				ip, class := s.readClaudeGuestExitIP(ctx, sb, rc7TestGuestSpec())
				if class != "" || ip != "203.0.113.18" {
					t.Fatal(class)
				}
			} else {
				out := s.probeGuestAuthenticatedExit(ctx, sb, rc7SurfaceTerminal)
				if !out.OK || out.IP != "203.0.113.18" {
					t.Fatal(out.ErrorClass)
				}
			}
			if calls != 3 {
				t.Fatal("wrong call count")
			}
		})
	}
}
