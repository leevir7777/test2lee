package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

const offlineNode52 = "vless://00000000-0000-4000-8000-000000000052@test.invalid:23456?security=tls&type=tcp"

func restartMust52(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// The port numbers are inert fixture metadata. No bind, WSL invocation,
// proxy binary, user profile, HTTP listener or external service is needed.
func restartFixture52(t *testing.T, status Status) (*Service, *Sandbox, Ports) {
	t.Helper()
	s := newFeatureService(t)
	s.instanceID = "restart-owner"
	for _, id := range []string{"egr_52", "egr_spare", "egr_new"} {
		e, err := NewEgress(id, offlineNode52)
		restartMust52(t, err)
		e.ID = id
		restartMust52(t, s.Store.CreateEgress(e))
	}
	sb := newFeatureSandbox(t, s, "egr_52")
	sb.Status = status
	sb.BypassMode = BypassModeCustom
	sb.BypassRulesJSON = "[]"
	sb.TelemetryBlockRulesJSON = "[]"
	sb.FingerprintSeed = "" // A rejected operation must not initialize legacy rows.
	restartMust52(t, s.Store.SaveSandbox(sb))
	restartMust52(t, s.Store.addLine(sb.ID, "egr_spare", 1))
	restartMust52(t, s.Store.SetLineMode(sb.ID, LineModeAuto))
	restartMust52(t, s.Store.SetSetting(guestProxyCredentialSettingPrefix+sb.ID, jsonText(guestProxyCredentialRecord{Password: "fixture-only"})))
	fresh, err := s.Store.GetSandbox(sb.ID)
	restartMust52(t, err)
	p := Ports{SSH: 42151, BrowserSocks: 42152, VMSocks: 42153, ClashAPI: 42154, Debug: 42155}
	file := s.Paths.portsPath(sb.ID)
	restartMust52(t, os.MkdirAll(filepath.Dir(file), 0700))
	restartMust52(t, os.WriteFile(file, []byte(jsonText(p)), 0600))
	return s, fresh, p
}

func TestNetworkRestart52StaleSettings(t *testing.T) {
	s, sb, p := restartFixture52(t, StatusRunning)
	for _, tc := range []struct {
		name   string
		change func(*Sandbox)
	}{
		{"custom-bypass", func(b *Sandbox) { b.BypassRulesJSON = `["bypass.invalid"]` }},
		{"telemetry", func(b *Sandbox) {
			b.TelemetryBlockRulesJSON = jsonText([]TelemetryRule{{Domain: "metrics.invalid", Enabled: true}})
		}},
		{"bypass-mode", func(b *Sandbox) { b.BypassMode = BypassModeInherit }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, err := s.networkSelection(t.Context(), sb, p)
			restartMust52(t, err)
			next := *sb
			tc.change(&next)
			restartMust52(t, s.Store.SaveSandbox(&next))
			if _, err := s.networkSelection(t.Context(), sb, p); !errors.Is(err, ErrLineRevisionConflict) {
				t.Fatalf("stale launch snapshot accepted: %v", err)
			}
			cur, err := s.Store.GetSandbox(sb.ID)
			restartMust52(t, err)
			key, err := s.networkSelection(t.Context(), cur, p)
			restartMust52(t, err)
			if old == key {
				t.Fatal("runtime-affecting change missing from selection identity")
			}
			restartMust52(t, s.Store.SaveSandbox(sb))
		})
	}
}

func TestNetworkRestart52Preflight(t *testing.T) {
	good, err := NewEgress("test", offlineNode52)
	restartMust52(t, err)
	bad := &Egress{ID: "bad", NodeLink: "unrecognized-node", ProxyConfigJSON: "{}"}
	brokenRelay := &Egress{ID: "relay", NodeLink: "vless://bad", ProxyConfigJSON: good.ProxyConfigJSON}
	for _, kernel := range []string{KernelClash, KernelSingbox} {
		t.Run(kernel, func(t *testing.T) {
			for _, tc := range []struct {
				id   string
				pool []*Egress
			}{
				{good.ID, nil}, {"missing", []*Egress{good}},
				{bad.ID, []*Egress{good, bad}}, {brokenRelay.ID, []*Egress{good, brokenRelay}},
			} {
				if ok, err := preflightRestartPool(kernel, tc.id, tc.pool); err == nil || ok {
					t.Fatal("invalid selected node accepted")
				}
			}
			relay, err := preflightRestartPool(kernel, good.ID, []*Egress{good})
			if err != nil || !relay {
				t.Fatalf("valid offline relay not recognized: %v", err)
			}
		})
	}
	for _, raw := range []string{"", "null", "{", "[]"} {
		bad.ProxyConfigJSON = raw
		if _, err := preflightRestartPool(KernelSingbox, bad.ID, []*Egress{bad}); err == nil {
			t.Fatal("broken sing-box outbound accepted")
		}
	}
	// Mihomo has to materialize the entire pool. A single sing-box route
	// does not launch sibling relays or depend on their health.
	pool := []*Egress{good, brokenRelay}
	if _, err := preflightRestartPool(KernelClash, good.ID, pool); err == nil {
		t.Fatal("bad sibling relay would prevent a successful mihomo restart")
	}
	if _, err := preflightRestartPool(KernelSingbox, good.ID, pool); err != nil {
		t.Fatal("sing-box attempted to launch an unused sibling")
	}
}

func TestNetworkRestart52OperationLock(t *testing.T) {
	// Keep this fixture stopped. Even a regression cannot start a proxy.
	owner, sb, _ := restartFixture52(t, StatusStopped)
	otherStore, err := OpenStore(filepath.Join(owner.Paths.Local, "state.db"))
	restartMust52(t, err)
	other := &Service{Paths: owner.Paths, Store: otherStore, instanceID: "restart-other"}
	defer other.Close()
	if sb.FingerprintSeed != "" {
		t.Fatal("expected old sandbox with an uninitialized seed")
	}
	held, err := owner.acquireSandboxOpLock(sb.ID, "restart-network", "")
	restartMust52(t, err)
	defer held()
	// data_version on one connection observes writes committed by the other
	// Service, including otherwise invisible metadata or compensating writes.
	owner.Store.db.SetMaxOpenConns(1)
	version := func() int {
		var n int
		restartMust52(t, owner.Store.db.QueryRow("PRAGMA data_version").Scan(&n))
		return n
	}
	initial := version()
	mode := BypassModeInherit
	for _, tc := range []struct {
		name string
		edit func() error
	}{
		{"mode", func() error { _, e := other.SetLineMode(sb.ID, LineModeManual); return e }},
		{"add", func() error { _, e := other.AddLine(sb.Name, "egr_new"); return e }},
		{"remove", func() error { _, e := other.RemoveLine(sb.ID, "egr_spare"); return e }},
		{"settings", func() error {
			_, e := other.UpdateSettings(sb.Name, SettingsPatch{BypassMode: &mode}, nil)
			return e
		}},
		{"kernel", func() error { _, e := other.SetKernel(t.Context(), sb.ID, KernelSingbox, nil); return e }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.edit(); !errors.Is(err, ErrSandboxOpBusy) {
				t.Fatalf("expected cross-service conflict, got %v", err)
			}
			cur, err := owner.Store.GetSandbox(sb.ID)
			restartMust52(t, err)
			if version() != initial || !reflect.DeepEqual(cur, sb) {
				t.Fatal("refused operation changed state")
			}
		})
	}
}

type legacyLines52 struct {
	Backend
	FeatureBackend
}

type restartHTTP52 struct {
	legacyLines52
	calls int
}

func (b *restartHTTP52) RestartSandboxNetwork(_ context.Context, id, expected string) (LinesReport, error) {
	b.calls++
	return LinesReport{SandboxID: id, Mode: LineModeAuto, Active: expected, RouteState: "verified", Verification: &LineVerification{Valid: 2, Attempts: 2}}, nil
}

func TestNetworkRestart52HTTP(t *testing.T) {
	const valid = `{"action":"restart-network","egress_id":"egr_52"}`
	post := func(b Backend, body string, token bool, want int) string {
		t.Helper()
		server := NewServer(b)
		server.port = 31522
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:31522/api/sandboxes/sbx_test0001/lines", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if token {
			req.Header.Set(apiTokenHeader, server.Token())
		}
		resp := httptest.NewRecorder()
		server.buildHandler().ServeHTTP(resp, req)
		if resp.Code != want {
			t.Fatalf("line action returned %d, expected %d", resp.Code, want)
		}
		return resp.Body.String()
	}
	fake := &restartHTTP52{}
	post(fake, valid, false, http.StatusUnauthorized)
	post(legacyLines52{}, valid, true, http.StatusNotImplemented)
	for _, invalid := range []string{
		`{"action":"restart-network"}`,
		`{"action":"restart-network","egress_id":"   "}`,
		`{"action":"restart-network","egress_id":"egr_52","mode":"auto"}`,
		`{"action":"restart-network","egress_id":null}`,
		`{"action":"restart-network","egress_id":{"id":"egr_52"}}`,
		`{"action":"restart-network","egress_id":"old","egress_id":"egr_52"}`,
		`{"action":"select","action":"restart-network","egress_id":"egr_52"}`,
		`{"action":"restart-network","egress_id":"egr_52","extra":true}`,
		valid + " {}", valid + " trailing", "[]",
	} {
		post(fake, invalid, true, http.StatusBadRequest)
	}
	if fake.calls != 0 {
		t.Fatal("invalid request reached restart implementation")
	}
	result := post(fake, valid, true, http.StatusOK)
	var reply struct{ Lines LinesReport }
	restartMust52(t, json.Unmarshal([]byte(result), &reply))
	if fake.calls != 1 || reply.Lines.Active != "egr_52" || reply.Lines.SandboxID != "sbx_test0001" ||
		reply.Lines.Mode != LineModeAuto || reply.Lines.RouteState != "verified" ||
		reply.Lines.Verification == nil || reply.Lines.Verification.Valid != 2 {
		t.Fatal("incorrect network restart response")
	}
	t.Run("conflicts", func(t *testing.T) {
		if runtime.GOOS != "windows" {
			t.Skip("restart is a Windows operation")
		}
		// Keep the lifecycle lock held, even for the stale target case. The
		// real handler must never make it to proxy discovery or startup.
		s, sb, _ := restartFixture52(t, StatusRunning)
		held, err := s.acquireSandboxOpLock(sb.ID, "fixture", "")
		restartMust52(t, err)
		defer held()
		stale := post(s, strings.Replace(valid, "egr_52", "egr_spare", 1), true, http.StatusConflict)
		busy := post(s, valid, true, http.StatusConflict)
		if !strings.Contains(stale, ErrLineRevisionConflict.Error()) || !strings.Contains(busy, ErrSandboxOpBusy.Error()) {
			t.Fatal("stale selection and operation lock conflict were not distinguished")
		}
		got, err := s.Store.GetSandbox(sb.ID)
		restartMust52(t, err)
		if !reflect.DeepEqual(got, sb) {
			t.Fatal("rejected HTTP request mutated the sandbox")
		}
	})
}
