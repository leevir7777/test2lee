package sbx

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDesktopGateControl(t *testing.T) {
	srv, focus := NewDesktopServer(newFakeBackend(t))
	srv.SetReadyIdentity(51783, "")
	srv.SetUpdateReadyToken("update-only")
	srv.SetReadyChecker(func() UpdateReadyStatus { return UpdateReadyStatus{OK: true, OperationID: "fixture"} })
	if srv.Token() == focus || strings.Contains(srv.PageURL(), "#") {
		t.Fatal("unexpected bearer credential")
	}
	handler := srv.buildHandler()
	request := func(method, path, token string, want int) {
		t.Helper()
		req := httptest.NewRequest(method, srv.URL()+path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", srv.URL())
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set(apiTokenHeader, token)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != want {
			t.Errorf("%s %s status=%d, want %d", method, path, res.Code, want)
		}
		if strings.Contains(res.Body.String(), srv.Token()) || strings.Contains(res.Body.String(), focus) {
			t.Fatal("credential echoed")
		}
	}
	// Before bind, including headless update candidates, no UI controls.
	for _, path := range []string{"/api/sandboxes/probe/start", "/api/sandboxes/probe/restart", "/api/sandboxes/probe/browser", "/api/sandboxes/probe/browser/restart", "/api/sandboxes/probe/browser-update", "/api/batch", "/api/sandboxes", "/api/focus/../sandboxes", "/api%2fsandboxes", "/api/dialog"} {
		for _, key := range []string{"", focus, srv.Token(), "update-only"} {
			request("POST", path, key, 403)
		}
	}
	request("GET", "/app.js", srv.Token(), 403)
	request("GET", "/api/sandboxes", srv.Token(), 403)
	request("POST", "/api/focus", focus, 200)
	request("POST", "/api/focus", srv.Token(), 401)
	request("GET", "/api/update/ready", "update-only", 200)
	request("GET", "/api/update/ready", focus, 401)
	srv.desktop.peer.Store(&desktopPeer{accepts: func(*http.Request) bool { return true }})
	request("GET", "/api/sandboxes", focus, 401)
	request("GET", "/api/sandboxes", srv.Token(), 200)
	request("GET", "/api/sandboxes", "update-only", 401)
}

func TestDesktopGateService(t *testing.T) {
	svc := &Service{launchDisabled: true}
	ctx := t.Context()
	check := func(err error) {
		t.Helper()
		if !errors.Is(err, ErrDesktopRequired) {
			t.Fatal(err)
		}
	}
	_, err := svc.Create(ctx, "test", "", nil)
	check(err)
	check(svc.Start(ctx, "test", nil))
	check(svc.Restart(ctx, "test", nil))
	_, err = svc.Rebuild(ctx, "test", "", nil)
	check(err)
	check(svc.RestoreBackup(ctx, "test", "", nil))
	_, err = svc.OpenBrowser(ctx, "test", nil)
	check(err)
	_, err = svc.RestartBrowser(ctx, "test", nil)
	check(err)
	_, err = svc.CheckBrowser(ctx, "test")
	check(err)
	_, err = svc.CheckBrowserExtended(ctx, "test")
	check(err)
	_, err = svc.OpenClaudeDesktop("test", nil)
	check(err)
	_, err = svc.StartTask(ctx, "test", StartTaskRequest{})
	check(err)
}
