package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func editFixture27(t *testing.T) (*Service, *Egress, *Sandbox) {
	t.Helper()
	s := rc7TestService(t)
	s.Paths.Roaming = s.Paths.Local
	sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
	eg, err := NewEgress("sample", import20Link("sample", 0, ""))
	r34must(t, err)
	eg.ID = sb.CustomEgressID
	r34must(t, s.Store.CreateEgress(eg))
	r34must(t, s.Store.addLine(sb.ID, eg.ID, 0))
	r34must(t, s.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash))
	sb.BypassRulesJSON = "[]"
	sb.ProxyConfigJSON, sb.EgressLabel = eg.ProxyConfigJSON, eg.EgressLabel
	r34must(t, s.Store.SaveSandbox(sb))
	data, err := json.Marshal(Ports{BrowserSocks: 8111, VMSocks: 8112, SSH: 8113, ClashAPI: 8114})
	r34must(t, err)
	r34must(t, os.WriteFile(s.Paths.portsPath(sb.ID), data, 0600))
	s.startProxyHook = func(context.Context, *Sandbox, func(string)) error { return nil }
	return s, eg, sb
}

func TestEgressEdit27Runtime(t *testing.T) {
	for _, scenario := range []string{"success", "node-only", "wrong-port", "start-failure", "commit-failure", "metadata-failure", "restore-failure", "replaced", "foreign", "stop-failure", "busy", "new-member", "new-selection"} {
		t.Run(scenario, func(t *testing.T) {
			s, eg, sb := editFixture27(t)
			other, err := OpenStore(filepath.Join(s.Paths.Local, "state.db"))
			r34must(t, err)
			defer other.Close()
			newLink := import20Link("replacement", 12, "/fixture")
			if scenario == "busy" {
				unlock, err := s.acquireSandboxOpLock(sb.ID, "another-operation", "")
				r34must(t, err)
				defer unlock()
			}
			if scenario == "commit-failure" {
				_, err := other.db.Exec(`CREATE TRIGGER refuse_commit BEFORE UPDATE OF proxy_config_json ON sandboxes BEGIN SELECT RAISE(ABORT, 'fixture'); END`)
				r34must(t, err)
			}
			if scenario == "metadata-failure" {
				_, err := other.db.Exec(`CREATE TRIGGER refuse_metadata BEFORE INSERT ON settings WHEN NEW.key LIKE 'egress_meta:%' BEGIN SELECT RAISE(ABORT, 'fixture'); END`)
				r34must(t, err)
			}
			starts, probes, stops, generation := 0, 0, 0, 1
			s.startProxyHook = func(_ context.Context, _ *Sandbox, _ func(string)) error {
				starts++
				generation++
				if scenario == "start-failure" && starts == 1 {
					return errors.New("synthetic start error")
				}
				return nil
			}
			ops := egressEditOps{
				owner: func(*Service, *Sandbox) (liveProxyIdentity, error) {
					if scenario == "foreign" {
						return liveProxyIdentity{}, errEditOwner
					}
					return liveProxyIdentity{ActualKernel: KernelClash, Socks: 8111, Process: trafficInstance{PID: generation, StartedMS: 123}}, nil
				},
				stop: func(*Service, *Sandbox, liveProxyIdentity) error {
					stops++
					if scenario == "stop-failure" {
						return errors.New("synthetic stop error")
					}
					return nil
				},
				probe: func(svc *Service, _ context.Context, box *Sandbox) ExitIPInfo {
					probes++
					original, err := other.GetEgress(eg.ID)
					if err != nil || *original != *eg {
						t.Fatal("another DB connection observed uncommitted edits")
					}
					_, err = other.db.Exec("UPDATE sandboxes SET name=? WHERE id=?", "concurrent-title", box.ID)
					r34must(t, err)
					read, err := svc.Store.GetEgress(eg.ID)
					if err != nil || (svc == s && read.NodeLink != eg.NodeLink) || (svc != s && read.NodeLink != newLink) {
						t.Fatal("probe used the wrong egress source")
					}
					info := guard24Probe(box)
					if scenario == "replaced" {
						generation++
					}
					if scenario == "wrong-port" && svc != s {
						info.Endpoint = "127.0.0.1:8112"
					}
					if scenario == "new-member" && svc != s {
						another := *sb
						another.ID = "additional"
						another.Status = StatusStopped
						r34must(t, other.CreateSandbox(&another))
					}
					if scenario == "new-selection" && svc != s {
						_, err = other.db.Exec("UPDATE sandboxes SET custom_egress_id='another' WHERE id=?", sb.ID)
						r34must(t, err)
					}
					if scenario == "restore-failure" || (scenario == "node-only" && svc != s) {
						info.Source = "egress_node"
					}
					return info
				},
			}
			_, err = s.updateEgress(eg.ID, "replacement", newLink, "", ops)
			if (err == nil) != (scenario == "success") {
				t.Fatalf("unexpected edit result: %v", err)
			}
			stored, readErr := s.Store.GetEgress(eg.ID)
			r34must(t, readErr)
			box, readErr := s.Store.GetSandbox(sb.ID)
			r34must(t, readErr)
			if probes > 0 && box.Name != "concurrent-title" {
				t.Fatal("unrelated concurrent metadata overwritten")
			}
			if scenario == "success" {
				if stored.NodeLink != newLink || box.ProxyConfigJSON != stored.ProxyConfigJSON || starts != 1 || probes != 1 || stops != 1 {
					t.Fatalf("unexpected activation starts=%d probes=%d stops=%d", starts, probes, stops)
				}
				return
			}
			if *stored != *eg || box.ProxyConfigJSON != sb.ProxyConfigJSON {
				t.Fatal("failed edit changed committed configuration")
			}
			switch scenario {
			case "new-selection":
				if starts != 1 || stops != 1 || probes != 1 || box.Status != StatusRunning || box.CustomEgressID != "another" {
					t.Fatal("a newer route was stopped or overwritten")
				}
			case "busy", "foreign":
				if starts+probes+stops != 0 {
					t.Fatal("touched a busy or unowned proxy")
				}
			case "stop-failure", "replaced":
				if stops != 1 || starts > 1 || box.Status != StatusError {
					t.Fatalf("unexpected stop or restart of replacement: starts=%d stops=%d", starts, stops)
				}
			case "restore-failure":
				if starts != 2 || probes != 2 || box.Status != StatusError || !strings.Contains(err.Error(), "degraded") {
					t.Fatal("unverified restoration was reported as recovered")
				}
			default:
				if starts != 2 || probes < 1 || box.Status != StatusRunning || !strings.Contains(err.Error(), "已恢复并确认") {
					t.Fatalf("did not restore and verify old route: starts=%d probes=%d", starts, probes)
				}
			}
		})
	}
}

func TestEgressEdit27ConcurrentProbe(t *testing.T) {
	s, eg, sb := editFixture27(t)
	sb.Status = StatusStopped
	r34must(t, s.Store.SaveSandbox(sb))
	other, err := OpenStore(filepath.Join(s.Paths.Local, "state.db"))
	r34must(t, err)
	defer other.Close()
	editor := &Service{Paths: s.Paths, Store: other}
	rc7SetHooks(t, s)
	entered := make(chan struct{})
	resume := make(chan struct{})
	probe := make(chan ExitIPInfo, 1)
	calls := 0
	rc7EgressNodeProbeHook = func(ctx context.Context, _ *Service, _ string) ExitIPInfo {
		calls++
		if calls == 2 {
			close(entered)
			select {
			case <-ctx.Done():
			case <-resume:
			}
		}
		return ExitIPInfo{OK: true, IP: "synthetic"}
	}
	if !s.probeEgressExit(t.Context(), eg.ID).OK {
		t.Fatal("fixture did not cache its initial result")
	}
	go func() {
		probe <- s.probeEgressExit(context.WithValue(t.Context(), freshEgressProbeKey{}, true), eg.ID)
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		close(resume)
		t.Fatal("fixture did not start its concurrent check")
	}
	updated, editErr := editor.UpdateEgress(eg.ID, "", import20Link("updated", 12, "/new"), "")
	close(resume)
	late := <-probe
	r34must(t, editErr)
	if late.OK || late.IP != "" || late.Error == "" {
		t.Fatal("accepted a late response from a replaced node")
	}
	if !s.probeEgressExit(t.Context(), eg.ID).OK || calls != 3 {
		t.Fatal("second process reused the cache for a replaced link")
	}
	h := LineHealth{EgressID: eg.ID, CheckedAt: now(), OK: true, IP: "synthetic"}
	if !errors.Is(s.saveLineHealth(eg, h), errEditChanged) || s.EgressMeta(eg.ID).LastExitIP != "" || s.LineHealthOf(eg.ID).OK {
		t.Fatal("old health results repopulated the new row")
	}
	r34must(t, s.saveLineHealth(updated, h))
	if !s.EgressMeta(eg.ID).LastCheckOK || !s.LineHealthOf(eg.ID).OK {
		t.Fatal("valid current health result missing")
	}
	_, err = other.db.Exec(`CREATE TRIGGER refuse_health BEFORE UPDATE ON settings WHEN NEW.key LIKE 'egress_meta:%' BEGIN SELECT RAISE(ABORT, 'fixture'); END`)
	r34must(t, err)
	h.OK = false
	if s.saveLineHealth(updated, h) == nil || !s.LineHealthOf(eg.ID).OK || !s.EgressMeta(eg.ID).LastCheckOK {
		t.Fatal("failed probe commit left inconsistent records")
	}
}

func TestEgressEdit27SharedNode(t *testing.T) {
	for _, scenario := range []string{"success", "reject-second"} {
		t.Run(scenario, func(t *testing.T) {
			s, eg, first := editFixture27(t)
			second := rc7RunningSandbox(t, s, "shared-running")
			idle := rc7RunningSandbox(t, s, "shared-idle")
			idle.Status, idle.LastError = StatusError, "preserve this"
			for _, sb := range []*Sandbox{second, idle} {
				sb.ProxyConfigJSON, sb.EgressLabel = eg.ProxyConfigJSON, eg.EgressLabel
				r34must(t, s.Store.SaveSandbox(sb))
				r34must(t, s.Store.addLine(sb.ID, eg.ID, 0))
				r34must(t, s.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash))
			}
			r34must(t, os.Remove(s.Paths.portsPath(idle.ID)))
			s.runtime.runningFn = func(string) (bool, error) { return false, nil }
			generation := map[string]int{first.ID: 1, second.ID: 2}
			var order []string
			editOps := egressEditOps{
				owner: func(_ *Service, box *Sandbox) (liveProxyIdentity, error) {
					if box.ID == idle.ID {
						t.Fatal("attempted to own an offline proxy")
					}
					return liveProxyIdentity{ActualKernel: KernelClash, Socks: 8111, Process: trafficInstance{PID: generation[box.ID], StartedMS: 123}}, nil
				},
				stop: func(_ *Service, box *Sandbox, expected liveProxyIdentity) error {
					if generation[box.ID] != expected.Process.PID {
						t.Fatal("stale owner")
					}
					generation[box.ID] += 10
					return nil
				},
				probe: func(service *Service, _ context.Context, box *Sandbox) ExitIPInfo {
					order = append(order, box.ID)
					if scenario == "reject-second" && service != s && box.ID == second.ID {
						return ExitIPInfo{Error: "fixture"}
					}
					return guard24Probe(box)
				},
			}
			link := import20Link("shared", 12, "/replace")
			_, err := s.updateEgress(eg.ID, "replacement", link, "", editOps)
			if (err == nil) != (scenario == "success") {
				t.Fatalf("unexpected shared edit result: %v", err)
			}
			want := []string{first.ID, second.ID}
			if scenario == "reject-second" {
				want = append(want, second.ID, first.ID)
			}
			if strings.Join(order, ",") != strings.Join(want, ",") {
				t.Fatal("unexpected activation or recovery order")
			}
			stored, readErr := s.Store.GetEgress(eg.ID)
			r34must(t, readErr)
			if (stored.NodeLink == link) != (scenario == "success") {
				t.Fatal("wrong final shared node")
			}
			for _, old := range []*Sandbox{first, second, idle} {
				current, readErr := s.Store.GetSandbox(old.ID)
				r34must(t, readErr)
				if current.Status != old.Status || current.LastError != old.LastError || current.ProxyConfigJSON != stored.ProxyConfigJSON || current.GuestProxyPassword != old.GuestProxyPassword {
					t.Fatal("inconsistent state across shared node references")
				}
			}
		})
	}
}

func TestEgressEdit27OfflineError(t *testing.T) {
	for _, scenario := range []string{"idle", "running", "unknown", "operating", "pid-evidence", "partial-ports", "became-active"} {
		t.Run(scenario, func(t *testing.T) {
			s, eg, sb := editFixture27(t)
			sb.Status, sb.LastError = StatusError, "missing installation"
			sb.RootPassword = "synthetic-preserved"
			r34must(t, s.Store.SaveSandbox(sb))
			if scenario == "operating" {
				unlock, err := s.acquireSandboxOpLock(sb.ID, "another-operation", "")
				r34must(t, err)
				defer unlock()
			}
			if scenario == "partial-ports" {
				r34must(t, os.WriteFile(s.Paths.portsPath(sb.ID), []byte(`{"ssh":2222}`), 0600))
			} else {
				r34must(t, os.Remove(s.Paths.portsPath(sb.ID)))
			}
			if scenario == "pid-evidence" {
				r34must(t, os.WriteFile(proxyPIDPath(s.Paths.BrowserDir(sb.ID)), []byte("malformed"), 0600))
			}
			checks := 0
			s.runtime.runningFn = func(string) (bool, error) {
				checks++
				if scenario == "unknown" {
					return false, errors.New("synthetic observation failure")
				}
				return scenario == "running" || (scenario == "became-active" && checks > 1), nil
			}
			s.startProxyHook = func(context.Context, *Sandbox, func(string)) error {
				t.Fatal("attempted to start offline instance")
				return nil
			}
			link := import20Link("updated", 12, "/offline")
			_, err := s.UpdateEgress(eg.ID, "updated", link, "")
			if (err == nil) != (scenario == "idle") {
				t.Fatalf("unexpected result: %v", err)
			}
			got, err := s.Store.GetSandbox(sb.ID)
			r34must(t, err)
			node, err := s.Store.GetEgress(eg.ID)
			r34must(t, err)
			if got.Status != StatusError || got.RootPassword != sb.RootPassword || got.LastError != sb.LastError || got.GuestProxyPassword != sb.GuestProxyPassword {
				t.Fatal("changed authentication or error state")
			}
			if scenario == "idle" {
				if checks != 2 || node.NodeLink != link || got.ProxyConfigJSON != node.ProxyConfigJSON {
					t.Fatal("idle error instance did not receive updated configuration")
				}
			} else if *node != *eg || got.ProxyConfigJSON != sb.ProxyConfigJSON {
				t.Fatal("unconfirmed inactivity changed configuration")
			}
		})
	}
}

func TestEgressEdit27MissingPool(t *testing.T) {
	s, eg, sb := editFixture27(t)
	sb.Status = StatusStopped
	r34must(t, s.Store.SaveSandbox(sb))
	_, err := s.Store.db.Exec("DROP TABLE sandbox_lines")
	r34must(t, err)
	if _, err = s.UpdateEgress(eg.ID, "", import20Link("new", 12, "/sample"), ""); err == nil {
		t.Fatal("accepted a node change with unreadable line memberships")
	}
	row, err := s.Store.GetEgress(eg.ID)
	if err != nil || *row != *eg {
		t.Fatal("previous node lost")
	}
}

func TestEgressEdit27AdminAtomic(t *testing.T) {
	for _, scenario := range []string{"disable-active", "expire-active", "meta-failure", "clear-expiry", "preserve-health", "damaged-meta"} {
		t.Run(scenario, func(t *testing.T) {
			s, eg, sb := editFixture27(t)
			sb.Status = StatusStopped
			r34must(t, s.Store.SaveSandbox(sb))
			eg.ExpiresAt = "2099-06-20"
			r34must(t, s.saveEgressRow(eg))
			old := EgressMeta{Tags: []string{"existing"}, ExpiresAt: eg.ExpiresAt, LastCheckedAt: "old-sample", LastCheckOK: true, LastCheckError: "old-error", LastExitIP: "old-exit", SubscriptionID: "fixture"}
			r34must(t, s.saveEgressMeta(eg.ID, old))
			r34must(t, s.Store.SetSetting(lineHealthKey(eg.ID), `{"checked_at":"old-sample","ok":true}`))
			link := import20Link("new", 12, "/replace")
			body := map[string]any{"name": "replacement", "node_link": link, "expires_at": "", "tags": []string{" updated ", "updated"}}
			switch scenario {
			case "disable-active":
				body["disabled"] = true
			case "expire-active":
				body["expires_at"] = "2000-01-01"
			case "meta-failure":
				_, err := s.Store.db.Exec(`CREATE TRIGGER reject_metadata BEFORE UPDATE ON settings WHEN NEW.key LIKE 'egress_meta:%' BEGIN SELECT RAISE(ABORT, 'fixture'); END`)
				r34must(t, err)
			case "preserve-health":
				body["node_link"] = ""
				delete(body, "tags")
			case "damaged-meta":
				r34must(t, s.Store.SetSetting(egressMetaKey(eg.ID), "{"))
			}
			rawBefore, err := s.Store.Setting(egressMetaKey(eg.ID))
			r34must(t, err)
			input, err := json.Marshal(body)
			r34must(t, err)
			req := httptest.NewRequest(http.MethodPost, "/local", strings.NewReader(string(input)))
			req.SetPathValue("id", eg.ID)
			w := httptest.NewRecorder()
			(&Server{backend: s}).updateEgressAdmin(w, req)
			row, err := s.Store.GetEgress(eg.ID)
			r34must(t, err)
			box, err := s.Store.GetSandbox(sb.ID)
			r34must(t, err)
			health := s.LineHealthOf(eg.ID)
			if scenario != "clear-expiry" && scenario != "preserve-health" {
				raw, err := s.Store.Setting(egressMetaKey(eg.ID))
				r34must(t, err)
				if w.Code < 400 || *row != *eg || box.ProxyConfigJSON != sb.ProxyConfigJSON || raw != rawBefore || !health.OK {
					t.Fatalf("rejected or invalid edit left partial data (HTTP %d)", w.Code)
				}
				return
			}
			m := s.EgressMeta(eg.ID)
			var response struct {
				Egress EgressView2 `json:"egress"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &response) != nil || response.Egress.References != 1 || response.Egress.Name != "replacement" ||
				strings.Contains(w.Body.String(), "node_link") || m.ExpiresAt != "" || row.ExpiresAt != "" || m.SubscriptionID != old.SubscriptionID {
				t.Fatalf("unexpected saved metadata or response (HTTP %d)", w.Code)
			}
			if scenario == "preserve-health" {
				if !health.OK || !m.LastCheckOK || len(m.Tags) != 1 || m.Tags[0] != "existing" {
					t.Fatal("renaming discarded unrelated metadata")
				}
				return
			}
			if len(m.Tags) != 1 || m.Tags[0] != "updated" || row.NodeLink != link || m.LastCheckOK || m.LastCheckedAt != "" || m.LastExitIP != "" || m.LastCheckError != "" || health.CheckedAt != "" {
				t.Fatal("new node inherited old probe data or lost edited tags")
			}
		})
	}
}

func TestEgressEdit27ExpiryOnly(t *testing.T) {
	s, eg, _ := editFixture27(t)
	starts := 0
	s.startProxyHook = func(context.Context, *Sandbox, func(string)) error { starts++; return nil }
	if _, err := s.UpdateEgress(eg.ID, eg.Name, "", "2099-04-12"); err != nil || starts != 0 {
		t.Fatal("editing only the expiry disturbed a running proxy")
	}
}

func TestEgressEdit27RelayWriteFailure(t *testing.T) {
	s, eg, sb := editFixture27(t)
	r34must(t, os.MkdirAll(filepath.Join(s.Paths.BrowserDir(sb.ID), "host-singbox.json"), 0700))
	calls, stops := 0, 0
	stopErr := errors.New("injected relay cleanup failure")
	_, _, err := writeProxyConfigWithRelay(s.Paths, sb, eg, func() (map[string]int, func() error, error) {
		calls++
		return map[string]int{"sample": 8115}, func() error { stops++; return stopErr }, nil
	})
	if calls != 1 || stops != 1 || !errors.Is(err, stopErr) {
		t.Fatalf("failed config write: relay starts=%d cleanups=%d, cleanup error returned=%t", calls, stops, errors.Is(err, stopErr))
	}
}
