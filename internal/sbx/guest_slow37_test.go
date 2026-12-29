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

func TestGuestSlow37(t *testing.T) {
	for _, surface := range []string{rc7SurfaceClaudeCLI, rc7SurfaceTerminal} {
		for _, mode := range []string{"redial", "last-fast", "short-caller", "rejected", "cancelled", "no-connect"} {
			t.Run(surface+"/"+mode, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					s := &Service{runtime: &Runtime{}}
					budget := sandboxExitBudget
					if mode == "short-caller" {
						budget = guestIPBudget
					}
					ctx, cancel := context.WithTimeout(t.Context(), budget)
					defer cancel()
					calls := 0
					s.runtime.guestContextFn = func(read context.Context, _ *Sandbox, user, script string) (string, error) {
						calls++
						end, _ := read.Deadline()
						secs := int(time.Until(end)/time.Second) - 1
						if user != "workspace" || secs < 1 || !strings.Contains(script, fmt.Sprintf("--max-time %d ", secs)) {
							t.Fatal("mismatched curl and outer limits")
						}
						if calls == 1 {
							time.Sleep(5 * time.Second)
							if mode == "no-connect" {
								return strings.Replace(slowIPMeasurement, "000 200", "000 000", 1), nil
							}
							return strings.Replace(slowIPMeasurement, "0.001000", "0.000000", 1), nil
						}
						if calls == 2 {
							if mode == "short-caller" || mode == "no-connect" {
								if secs != 7 {
									t.Fatal("unexpected change to fast plan")
								}
								return goodIPMeasurement + "203.0.113.32", nil
							}
							if mode == "cancelled" {
								cancel()
								return goodIPMeasurement + "203.0.113.32", nil
							}
							if mode == "rejected" {
								return strings.Replace(goodIPMeasurement, "200", "403", 1) + "203.0.113.32", nil
							}
							if mode == "redial" && secs >= 19 {
								time.Sleep(18400 * time.Millisecond)
								return "LEE_IP 200 200 0.001000 18.100000 18.350000 18.400000 RC=0\n203.0.113.32", nil
							}
							time.Sleep(time.Duration(secs) * time.Second)
							return slowIPMeasurement, nil
						}
						if mode == "last-fast" && secs >= 6 {
							return goodIPMeasurement + "203.0.113.32", nil
						}
						return "", errors.New("unavailable")
					}
					start := time.Now()
					r := s.readGuestExitForSurface(ctx, &Sandbox{}, rc7TestGuestSpec(), surface)
					if time.Since(start) > min(budget, 35*time.Second) || calls != r.attempts || r.firstError != ErrClassTimeout {
						t.Fatal("lost prior event or deadline")
					}
					switch mode {
					case "rejected", "cancelled":
						if calls != 2 || r.ip != "" || r.class == "" {
							t.Fatal("rejected response accepted or retried")
						}
					case "last-fast":
						if calls != 3 || r.ip != "203.0.113.32" || r.reads[1].Limit < 19 || r.reads[2].Limit > 9 {
							t.Fatal("last attempt did not retain its own bounded window")
						}
					default:
						if calls != 2 || r.ip != "203.0.113.32" || r.class != "" {
							t.Fatal("second service could not complete within the original budget")
						}
					}
				})
			})
		}
	}
}
