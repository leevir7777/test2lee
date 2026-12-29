package sbx

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// A fake WSL call returns valid but late output. Virtual time exercises
// the actual context timers without sleeping or starting any subprocess.
func TestGuestRead32Budget(t *testing.T) {
	for _, tc := range []struct {
		name           string
		parent, spent  time.Duration
		limits         []int
		recover, abort bool
	}{
		{"first-stalled", sandboxExitBudget, 6 * time.Second, []int{6, 8}, true, false},
		{"short-plan", 30 * time.Second, 26 * time.Second, []int{6, 8, 12}, false, false},
		{"extended-plan", sandboxExitBudget, 35 * time.Second, []int{6, 8, 21}, false, false},
		{"before-fallback", 6 * time.Second, 6 * time.Second, []int{6}, false, false},
		{"short-final-read", 15 * time.Second, 15 * time.Second, []int{6, 8, 1}, false, false},
		{"cancel-during-read", sandboxExitBudget, 0, []int{6}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				parent, cancel := context.WithTimeout(t.Context(), tc.parent)
				defer cancel()
				s := &Service{runtime: &Runtime{}}
				calls := 0
				s.runtime.guestContextFn = func(ctx context.Context, _ *Sandbox, user, script string) (string, error) {
					if calls >= len(tc.limits) || user != "workspace" || !strings.Contains(script, guestIPReads[calls].url) {
						t.Fatal("unexpected guest invocation or provider")
					}
					end, ok := ctx.Deadline()
					if !ok || time.Until(end) != time.Duration(tc.limits[calls])*time.Second {
						t.Fatalf("read %d has incorrect lifetime: %v", calls+1, time.Until(end))
					}
					calls++
					if tc.abort {
						cancel()
					}
					if tc.recover && calls == 2 {
						return "203.0.113.32", nil
					}
					<-ctx.Done()
					return "203.0.113.99", nil
				}
				start := time.Now()
				r := s.readGuestExitAddress(parent, &Sandbox{}, rc7TestGuestSpec())
				if calls != len(tc.limits) || r.attempts != calls || time.Since(start) != tc.spent {
					t.Fatalf("calls=%d attempts=%d spent=%v", calls, r.attempts, time.Since(start))
				}
				if tc.recover {
					if r.ip != "203.0.113.32" || r.class != "" || r.firstError != ErrClassTimeout {
						t.Fatal("stalled read consumed fallback or was accepted as success")
					}
					return
				}
				want := ErrClassTimeout
				if tc.abort {
					want = ErrClassCancelled
				}
				if r.ip != "" || r.class != want {
					t.Fatalf("accepted late output or misclassified cancellation: %q", r.class)
				}
			})
		})
	}
}

func TestGuestRead32BothSurfaces(t *testing.T) {
	s := rc7TestService(t)
	rc7SetHooks(t, s)
	sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
	s.runtime.scriptFn = nil
	for _, surface := range []string{"terminal", "CLI"} {
		for _, tc := range []struct {
			name, first, class string
			calls              int
		}{
			{"timeout", "curl: (28) timed out", "", 2},
			{"certificate", "curl: (60) certificate failure", ErrClassTLS, 1},
			{"authentication", "curl: (56) CONNECT failed 407", ErrClassAuth, 1},
			{"cancelled", "", ErrClassCancelled, 0},
		} {
			t.Run(surface+"/"+tc.name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.calls == 0 {
					cancel()
				}
				calls := 0
				s.runtime.guestContextFn = func(read context.Context, _ *Sandbox, user, script string) (string, error) {
					if calls >= tc.calls || user != "workspace" {
						t.Fatal("unexpected retry or guest account")
					}
					seconds := guestIPReads[calls].seconds
					end, ok := read.Deadline()
					if !ok || time.Until(end) > time.Duration(seconds+1)*time.Second ||
						!strings.Contains(script, fmt.Sprintf("--max-time %d ", seconds)) {
						t.Fatal("guest and host read deadlines not aligned")
					}
					calls++
					if calls == 1 {
						return tc.first, errors.New("local fixture")
					}
					return "203.0.113.32", nil
				}
				var ip, class string
				var attempts int
				if surface == "CLI" {
					ip, class = s.measureClaudeGuestExitIP(ctx, sb, rc7TestGuestSpec(), &attempts)
				} else {
					st := s.probeGuestAuthenticatedExit(ctx, sb, rc7SurfaceTerminal)
					if st.OK != (tc.class == "") || (st.OK && st.FirstErrorClass != ErrClassTimeout) {
						t.Fatal("incorrect terminal status")
					}
					ip, class, attempts = st.IP, st.ErrorClass, st.Attempts
				}
				if class != tc.class || attempts != calls || calls != tc.calls ||
					(tc.class == "" && ip != "203.0.113.32") || (tc.class != "" && ip != "") {
					t.Fatalf("attempts=%d calls=%d class=%s", attempts, calls, class)
				}
			})
		}
	}
}
