package sbx

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAdminHTTPRoutesWithService(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	svc.AddNotice("info", "测试通知", "body", sb.ID)
	h := NewServer(svc)
	h.desktop = &desktopGate{}
	h.desktop.peer.Store(&desktopPeer{accepts: func(*http.Request) bool { return true }})
	h.SetToken("test-token")
	h.port = 41234
	handler := h.buildHandler()

	do := func(method, path string, body any) (*httptest.ResponseRecorder, map[string]any) {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Host = "127.0.0.1:41234"
		req.RemoteAddr = "127.0.0.1:12345"
		req.Header.Set(apiTokenHeader, "test-token")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec, out
	}
	for _, path := range []string{
		"/api/sandboxes", "/api/egresses",
		"/api/subscriptions", "/api/projects", "/api/templates", "/api/prefs",
		"/api/operations", "/api/notices", "/api/diagnostics", "/api/env-assets",
		"/api/update", "/api/usage/aggregate?days=7", "/api/sandboxes/" + sb.ID + "/meta",
		"/api/sandboxes/" + sb.ID + "/backups", "/api/sandboxes/" + sb.ID + "/delete-preview",
		"/api/sandboxes/" + sb.ID + "/resources", "/api/sandboxes/" + sb.ID + "/lines/health",
		"/api/sandboxes/" + sb.ID + "/tasks", "/api/sandboxes/" + sb.ID + "/browser",
		"/api/sandboxes/" + sb.ID + "/bookmarks",
	} {
		rec, _ := do(http.MethodGet, path, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, rec.Code, rec.Body.String())
		}
	}

	rec, out := do(http.MethodPost, "/api/prefs", map[string]any{"close_behavior": "exit", "language": "zh-CN", "theme": "light", "default_timezone": "Asia/Shanghai", "default_locale": "zh_CN.UTF-8", "confirm_destructive": true})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "exit") {
		t.Fatalf("post prefs = %d %v", rec.Code, out)
	}
	rec, out = do(http.MethodPost, "/api/egresses/import", map[string]any{"name_prefix": "T", "content": "vless://11111111-2222-3333-4444-555555555555@example.com:61012?security=reality&sni=dl.google.com&fp=chrome&pbk=PUBKEY&sid=0123&type=tcp#T1\nbad", "save": false})
	if rec.Code != http.StatusOK {
		t.Fatalf("import preview = %d %s", rec.Code, rec.Body.String())
	}
	if rep, _ := out["report"].(map[string]any); rep == nil || rep["valid"].(float64) != 1 {
		t.Fatalf("import preview report = %v", out)
	}
	rec, _ = do(http.MethodPost, "/api/sandboxes/"+sb.ID+"/meta", map[string]any{"tags": []string{"a", "b"}, "favorite": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("set meta = %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = do(http.MethodPost, "/api/sandboxes/"+sb.ID+"/rename", map[string]any{"name": "改名成功"})
	if rec.Code != http.StatusOK {
		t.Fatalf("rename = %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = do(http.MethodPost, "/api/sandboxes/"+sb.ID+"/browser/clean", map[string]any{"mode": "cache", "keep_bookmarks": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("browser clean = %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = do(http.MethodPost, "/api/templates", map[string]any{"sandbox_id": sb.ID, "name": "tpl", "description": "d"})
	if rec.Code != http.StatusOK {
		t.Fatalf("template create = %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = do(http.MethodPost, "/api/notices/read", map[string]any{"id": "nope"})
	if rec.Code != http.StatusOK {
		t.Fatalf("notices read = %d %s", rec.Code, rec.Body.String())
	}
	// Embedded front-end assets are served and the 0.2.19 admin layer is present.
	req := httptest.NewRequest(http.MethodGet, "/admin.js", nil)
	req.Host = "127.0.0.1:41234"
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "renderLifecycle") {
		t.Fatalf("admin.js not served: %d", w.Code)
	}
	idxReq := httptest.NewRequest(http.MethodGet, "/", nil)
	idxReq.Host = "127.0.0.1:41234"
	idx := httptest.NewRecorder()
	handler.ServeHTTP(idx, idxReq)
	if !strings.Contains(idx.Body.String(), "admin.js") || !strings.Contains(idx.Body.String(), "admin.css") {
		t.Fatalf("index missing admin assets")
	}
}
