package sbx

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
)

var ErrDesktopRequired = errors.New("请在 Lee Sandbox 桌面工作台中执行此操作。命令行只能连接已启动的沙箱")

// The lock contains only a focus capability. Even a copied API credential
// is insufficient without the current native WebView's second credential.
type desktopGate struct {
	focus string
	peer  atomic.Pointer[desktopPeer]
}
type desktopPeer struct {
	accepts    func(*http.Request) bool
	perRequest bool
}

// net/http processes HTTP/1.x requests on a connection sequentially. The
// kernel owner need only be established once per accepted connection.
type desktopConnKey struct{}

func desktopConnection(ctx context.Context, _ net.Conn) context.Context {
	return context.WithValue(ctx, desktopConnKey{}, new(atomic.Pointer[desktopPeer]))
}
func (peer *desktopPeer) verified(r *http.Request) bool {
	// A WKWebView cookie belongs to the request, never the keep-alive
	// connection. Only Windows' kernel check can be reused per connection.
	if peer.perRequest {
		return peer.accepts(r)
	}
	known, _ := r.Context().Value(desktopConnKey{}).(*atomic.Pointer[desktopPeer])
	if known != nil && known.Load() == peer {
		return true
	}
	if !peer.accepts(r) {
		return false
	}
	if known != nil {
		known.Store(peer)
	}
	return true
}

func NewDesktopServer(backend Backend) (*Server, string) {
	s := NewServer(backend)
	if svc, ok := backend.(*Service); ok && svc != nil {
		svc.resumeClientJobs()
	}
	s.desktop = &desktopGate{focus: newAPIToken()}
	return s, s.desktop.focus
}

// Check before ServeMux dispatch, for every verb and every path. Only three
// narrowly scoped routes can be used before or without a native window.
// Each still requires its own credential in guard.
func (s *Server) desktopRequest(w http.ResponseWriter, r *http.Request) bool {
	if r.Host == "127.0.0.1:"+strconv.Itoa(s.port) && s.token != "" {
		// Match literal, canonical paths. Never exempt an escaped separator,
		// a redirect or an alternate form that may dispatch to a different route.
		switch r.Method + " " + r.URL.EscapedPath() {
		case "POST /api/focus", "GET /api/update/ready", "POST /api/update/commit":
			return true
		}
		if peer := s.desktop.peer.Load(); peer != nil && peer.verified(r) {
			return true
		}
		if r.Method == http.MethodGet && r.URL.EscapedPath() == "/" {
			// Second launches (including older installers) only need a version marker.
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, "<!doctype html><html><title>Lee Sandbox</title><span class=\"brand-version\" id=\"brand-version\">v%s</span></html>", html.EscapeString(BuildVersion))
			return false
		}
	}
	writeError(w, http.StatusForbidden, ErrDesktopRequired.Error())
	return false
}
