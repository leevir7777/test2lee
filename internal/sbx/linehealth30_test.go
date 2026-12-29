package sbx

import (
	"context"
	"testing"
)

func TestLineHealth30Overlapping(t *testing.T) {
	s, eg, _ := editFixture27(t)
	ctx := t.Context()
	newer := func(context.Context, string) (EgressResult, error) {
		return EgressResult{OK: true, IP: "203.0.113.8"}, nil
	}
	older := s.measureLineHealth(ctx, eg.ID, func(context.Context, string) (EgressResult, error) {
		if h := s.measureLineHealth(ctx, eg.ID, newer); !h.OK || h.LatencyMs < 1 {
			t.Fatal("newer result not saved")
		}
		return EgressResult{Error: "late timeout"}, nil
	})
	if older.OK || older.ConsecutiveFailures != 0 || older.Error == "" || !s.LineHealthOf(eg.ID).OK || !s.EgressMeta(eg.ID).LastCheckOK {
		t.Fatal("old check displaced a newer success")
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.measureLineHealth(cancelCtx, eg.ID, func(context.Context, string) (EgressResult, error) { cancel(); return EgressResult{Error: "late"}, nil })
	if !s.LineHealthOf(eg.ID).OK {
		t.Fatal("cancellation counted as failure")
	}
	h := s.measureLineHealth(ctx, eg.ID, func(context.Context, string) (EgressResult, error) { return EgressResult{OK: true}, nil })
	if h.OK || h.ConsecutiveFailures != 1 || h.IP != "" || h.Error == "" {
		t.Fatal("missing exit accepted")
	}
}

func TestLineHealth30Monitor(t *testing.T) {
	for _, sc := range []string{"recovered", "shared", "missing", "cancelled", "revision", "manual", "mode-change", "failed", "empty", "runtime-ok", "denied", "quota", "tls", "unverified", "node-only-ok"} {
		t.Run(sc, func(t *testing.T) {
			s, eg, sb := editFixture27(t)
			mode := LineModeAuto
			if sc == "manual" || sc == "shared" {
				mode = LineModeManual
			}
			r34must(t, s.Store.SetLineMode(sb.ID, mode))
			if sc == "shared" {
				faultDeletePoolSandbox(t, s, "second", eg.ID, []string{eg.ID}, mode, true)
			}
			if sc == "empty" {
				r34must(t, s.Store.removeLine(sb.ID, eg.ID))
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls, checks := 0, 0
			node := func(ctx context.Context, id string) LineHealth {
				calls++
				if sc == "missing" {
					return LineHealth{EgressID: id, Error: "not saved"}
				}
				h := s.measureLineHealth(ctx, id, func(context.Context, string) (EgressResult, error) {
					if sc == "node-only-ok" {
						return EgressResult{OK: true, IP: "203.0.113.8"}, nil
					}
					return EgressResult{Error: "timeout"}, nil
				})
				if sc == "cancelled" {
					cancel()
				}
				if sc == "revision" {
					r34must(t, s.Store.SetSetting("line_rev:"+sb.ID, "42"))
				}
				return h
			}
			path := func(_ context.Context, box *Sandbox) ExitIPInfo {
				checks++
				if sc == "mode-change" && checks == 3 {
					_, err := s.SetLineMode(sb.ID, LineModeManual)
					r34must(t, err)
				}
				if sc == "recovered" && checks == 3 || sc == "shared" && box.ID != sb.ID || sc == "runtime-ok" {
					return ExitIPInfo{OK: true, IP: "203.0.113.8"}
				}
				if sc == "denied" {
					return ExitIPInfo{ErrorClass: ErrClassUpstream, Diagnostics: &NodeDiagnostics{HTTPStatus: 403}}
				}
				if sc == "quota" {
					return ExitIPInfo{ErrorClass: ErrClassTimeout, Diagnostics: &NodeDiagnostics{ProviderLimited: true}}
				}
				if sc == "tls" {
					return ExitIPInfo{ErrorClass: ErrClassTLS}
				}
				if sc == "unverified" {
					return ExitIPInfo{ErrorClass: ErrClassProxyUnverified}
				}
				return ExitIPInfo{ErrorClass: ErrClassTimeout}
			}
			for i := 0; i < 2; i++ {
				s.checkRunningLines(ctx, node, path)
			}
			if sc == "shared" && (checks != 4 || calls != 2) {
				t.Fatal("shared node must have distinct sandbox checks")
			}
			if sc == "recovered" && (len(s.lineFailures) != 0 || checks != 3) {
				t.Fatal("recheck recovery")
			}
			notes := s.Notices(20)
			switch sc {
			case "manual", "shared":
				if len(notes) != 1 || notes[0].Title != "线路异常" || notes[0].SandboxID != sb.ID {
					t.Fatal("manual notification")
				}
			case "failed", "node-only-ok":
				if len(notes) != 1 || notes[0].Title != "线路故障转移失败" {
					t.Fatal("failure notification")
				}
			default:
				if len(notes) != 0 {
					t.Fatal("stale failover or spurious notification")
				}
			}
			if got, err := s.Store.GetSandbox(sb.ID); err != nil || got.CustomEgressID != eg.ID {
				t.Fatal("selection changed")
			}
		})
	}
}

func TestLineHealth30ModeCAS(t *testing.T) {
	s, eg, sb := editFixture27(t)
	_, err := s.SetLineMode(sb.ID, LineModeAuto)
	r34must(t, err)
	rev := s.expectedLineRevision(sb.ID)
	_, err = s.SetLineMode(sb.ID, LineModeAuto)
	r34must(t, err)
	if rev != s.expectedLineRevision(sb.ID) {
		t.Fatal("no-op advanced revision")
	}
	_, err = s.SetLineMode(sb.ID, LineModeManual)
	r34must(t, err)
	if rev+1 != s.expectedLineRevision(sb.ID) {
		t.Fatal("manual choice not fenced")
	}
	if _, err = s.applyLineSwitchAt(t.Context(), sb, eg, LineModeAuto, rev, nil); err != ErrLineRevisionConflict {
		t.Fatal("stale runtime switch")
	}
	if err = s.commitLineSelection(sb, LineModeAuto, rev); err != ErrLineRevisionConflict {
		t.Fatal("stale commit")
	}
}

func TestLineHealth30StartRead(t *testing.T) {
	s, _, sb := editFixture27(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.autoSelectLine(ctx, sb, nil); err != context.Canceled {
		t.Fatal("cancel not honored")
	}
	_, err := s.SetLineMode(sb.ID, LineModeAuto)
	r34must(t, err)
	_, err = s.Store.db.Exec("ALTER TABLE settings RENAME TO unavailable_settings")
	r34must(t, err)
	if _, err := s.autoSelectLine(t.Context(), sb, nil); err == nil {
		t.Fatal("missing mode accepted")
	}
}
