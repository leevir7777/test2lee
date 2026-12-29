package sbx

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime/debug"
	"strings"
	"testing"
)

// A fail-closed state-DB recovery service intentionally has Store == nil.
// Normal API handlers must answer with a controlled 503 JSON (and diagnostics
// must stay readable), never panic inside net/http.
func TestStateDBRecoveryServerGuardNoPanic(t *testing.T) {
	p := Paths{Local: t.TempDir(), Roaming: t.TempDir()}
	svc := &Service{Paths: p, dbRecovery: &StateDBRecovery{Reason: "pointer_corrupt", Detail: "test corrupt pointer"}}
	srv := NewServer(svc)
	srv.desktop = &desktopGate{}
	srv.desktop.peer.Store(&desktopPeer{accepts: func(*http.Request) bool { return true }})
	srv.SetToken("guard-test-token")
	srv.port = 12345
	h := srv.buildHandler()

	for _, path := range []string{"/api/sandboxes", "/api/egresses", "/api/projects", "/api/sandboxes/any/tasks"} {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:12345"+path, nil)
		req.Host = "127.0.0.1:12345"
		req.Header.Set("X-Lee-Token", "guard-test-token")
		rr := httptest.NewRecorder()
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("%s panicked during recovery mode: %v", path, r)
				}
			}()
			h.ServeHTTP(rr, req)
		}()
		if rr.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s status = %d, want 503, body=%s", path, rr.Code, rr.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s body not JSON: %v (%s)", path, err, rr.Body.String())
		}
		if body["recovery_required"] != true || body["code"] != "state_db_recovery_required" {
			t.Fatalf("%s missing recovery marker: %v", path, body)
		}
		if !strings.Contains(body["error"].(string), "恢复") {
			t.Fatalf("%s error message not actionable: %v", path, body["error"])
		}
	}

	// Diagnostics is allowed and must not dereference the nil Store.
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:12345/api/diagnostics", nil)
	req.Host = "127.0.0.1:12345"
	req.Header.Set("X-Lee-Token", "guard-test-token")
	rr := httptest.NewRecorder()
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("/api/diagnostics panicked during recovery mode: %v\n%s", r, debug.Stack())
			}
		}()
		h.ServeHTTP(rr, req)
	}()
	if rr.Code != http.StatusOK {
		t.Fatalf("/api/diagnostics status = %d, want 200 body=%s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "状态数据库") {
		t.Fatalf("diagnostics does not mention state DB recovery: %s", rr.Body.String())
	}

	// R35-02: the remaining recovery whitelist routes must not dereference the
	// nil Store either. GET /api/prefs returns defaults, GET /api/env-assets
	// lists filesystem assets without sandbox reference counts, and
	// POST /api/prefs fails closed with a controlled 503 before touching the
	// registry or mirror files.
	for _, tc := range []struct {
		name       string
		method     string
		path       string
		body       string
		wantStatus int
		wantBody   string
	}{
		{"prefs_get_defaults", http.MethodGet, "/api/prefs", "", http.StatusOK, `"theme":"light"`},
		{"prefs_post_503", http.MethodPost, "/api/prefs", `{"theme":"dark"}`, http.StatusServiceUnavailable, "状态数据库需要恢复"},
		{"env_assets_get", http.MethodGet, "/api/env-assets", "", http.StatusOK, `"assets"`},
		// R35-04: destructive env-assets subroutes must be blocked by the guard.
		{"env_assets_delete_503", http.MethodPost, "/api/env-assets/delete", `{"id":"rootfs:x.tar","confirm":true}`, http.StatusServiceUnavailable, `"code":"state_db_recovery_required"`},
		{"env_assets_clear_cache_503", http.MethodPost, "/api/env-assets/clear-cache", `{"id":""}`, http.StatusServiceUnavailable, `"code":"state_db_recovery_required"`},
	} {
		req := httptest.NewRequest(tc.method, "http://127.0.0.1:12345"+tc.path, strings.NewReader(tc.body))
		req.Host = "127.0.0.1:12345"
		req.Header.Set("X-Lee-Token", "guard-test-token")
		if tc.method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("%s %s panicked during recovery mode: %v\n%s", tc.method, tc.path, r, debug.Stack())
				}
			}()
			h.ServeHTTP(rr, req)
		}()
		if rr.Code != tc.wantStatus {
			t.Fatalf("%s %s status = %d, want %d, body=%s", tc.method, tc.path, rr.Code, tc.wantStatus, rr.Body.String())
		}
		if !strings.Contains(rr.Body.String(), tc.wantBody) {
			t.Fatalf("%s %s body missing %q: %s", tc.method, tc.path, tc.wantBody, rr.Body.String())
		}
	}
	// Direct service-level calls used outside HTTP must also stay safe.
	if got := svc.Prefs(); got.Theme != "light" {
		t.Fatalf("Prefs() in recovery = %+v, want defaults", got)
	}
	if _, err := svc.UpdatePrefs(Prefs{Theme: "dark"}); !errors.Is(err, ErrStateDBRecoveryRequired) {
		t.Fatalf("UpdatePrefs() in recovery err = %v, want ErrStateDBRecoveryRequired", err)
	}
	if rep := svc.EnvAssets(); rep.Assets == nil || rep.Caches == nil {
		t.Fatalf("EnvAssets() in recovery returned nil slices: %+v", rep)
	}
	if err := svc.DeleteEnvAsset("rootfs:x.tar"); !errors.Is(err, ErrStateDBRecoveryRequired) {
		t.Fatalf("DeleteEnvAsset() in recovery err = %v, want ErrStateDBRecoveryRequired", err)
	}
	if _, err := svc.ClearEnvCache(""); !errors.Is(err, ErrStateDBRecoveryRequired) {
		t.Fatalf("ClearEnvCache() in recovery err = %v, want ErrStateDBRecoveryRequired", err)
	}
}
