package sbx

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDesktopWebViewPrivateStore(t *testing.T) {
	srv, focus := NewDesktopServer(newFakeBackend(t))
	srv.SetReadyIdentity(51515, "")
	valid := strings.Repeat("b", 64)
	for _, bad := range []string{"", valid[1:], strings.Repeat("x", 64), focus, srv.Token()} {
		if srv.bindPrivateWebView("lee_app", bad) == nil {
			t.Fatal("weak cookie")
		}
	}
	if srv.bindPrivateWebView("bad name", valid) == nil || srv.bindPrivateWebView("lee_app", valid) != nil || srv.bindPrivateWebView("lee_app", valid) == nil {
		t.Fatal("bind")
	}
	ctx := desktopConnection(context.Background(), nil)
	h := srv.buildHandler()
	for _, c := range []struct {
		cookie, token string
		want          int
	}{
		{valid, srv.Token(), 200}, {"", srv.Token(), 403}, {valid + "; lee_app=" + valid, srv.Token(), 403},
		{strings.Repeat("c", 64), srv.Token(), 403}, {valid, focus, 401}, {valid, srv.Token(), 200},
	} {
		req := httptest.NewRequestWithContext(ctx, "GET", srv.URL()+"/api/sandboxes", nil)
		if c.cookie != "" {
			req.Header.Set("Cookie", "lee_app="+c.cookie)
		}
		req.Header.Set(apiTokenHeader, c.token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != c.want {
			t.Fatalf("HTTP %d expected %d", w.Code, c.want)
		}
		if strings.Contains(w.Body.String(), valid) {
			t.Fatal("private cookie echoed")
		}
	}
}
