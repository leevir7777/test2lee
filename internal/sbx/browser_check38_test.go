package sbx

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestBrowserCheck38Navigation(t *testing.T) {
	for _, test := range []struct{ code, phase, class string }{
		{"ERR_EMPTY_RESPONSE", "response", "empty_response"},
		{"ERR_CONNECTION_TIMED_OUT", "navigation", "timeout"},
		{"ERR_CERT_AUTHORITY_INVALID", "tls", "certificate_error"},
		{"ERR_SSL_PROTOCOL_ERROR", "tls", "tls_failed"},
		{"ERR_TUNNEL_CONNECTION_FAILED", "proxy", "proxy_failed"},
		{"ERR_SOCKS_CONNECTION_FAILED", "proxy", "proxy_failed"},
		{"ERR_PROXY_AUTH_REQUESTED", "proxy", "auth_failed"},
		{"ERR_NAME_NOT_RESOLVED", "dns", "dns_failed"},
		{"ERR_CONNECTION_RESET", "connection", "connection_failed"},
		{"ERR_BLOCKED_BY_CLIENT", "navigation", "blocked"},
		{"ERR_ABORTED", "navigation", "cancelled"},
		{"ERR_HTTP_RESPONSE_CODE_FAILURE", "response", "http_error"},
		{"UNKNOWN_WITH_PRIVATE_DATA", "navigation", "navigation_failed"},
	} {
		t.Run(test.class, func(t *testing.T) {
			raw, _ := json.Marshal(map[string]any{"errorText": "net::" + test.code, "frameId": "private-id", "url": "https://private.invalid/"})
			w := browserDocumentWatch{expired: true}
			w.events[1] = browserPageEvent{Index: 1, Code: browserNavigationCode(raw, nil), ElapsedMS: 18222}
			check := browserCheckSummary(ExitIPInfo{}, make([]*checkDocument, 2), "en-US", "Asia/Tokyo")
			if err := w.applyDiagnostics(&check); err != nil {
				t.Fatal(err)
			}
			p := check.Pages[1]
			if check.OK || p.State != "no_document" || p.Phase != test.phase || p.ErrorClass != test.class || p.NavigationMS != 18222 || p.HTTP != 0 || check.Pages[0].ErrorClass != "observation_timeout" {
				t.Fatal("wrong cause, page or timing")
			}
			out, _ := json.Marshal(check)
			for _, word := range []string{"PRIVATE", "private", "net::", "ERR_", "https:", "Tokyo"} {
				if bytes.Contains(out, []byte(word)) {
					t.Fatal("unexpected raw diagnostic data")
				}
			}
		})
	}
}

func TestBrowserCheck38Evidence(t *testing.T) {
	baseline := ExitIPInfo{OK: true, Source: "sandbox-strict", IP: "203.0.113.12"}
	doc := &checkDocument{Origin: 1234, Status: 200, Plain: true, IP: baseline.IP, Locale: "en-US", Zone: "Asia/Tokyo"}
	loading := *doc
	loading.Loading = true
	w := browserDocumentWatch{expired: true}
	w.events[0].Code = pageCommitted
	w.events[1].Code = pageTimedOut
	w.events[2].Code = pageCommitted
	w.headers[1], w.headers[2], w.headers[3] = 403, 200, 429
	w.inspecting[4] = true
	check := browserCheckSummary(baseline, []*checkDocument{doc, nil, &loading, nil, nil}, doc.Locale, doc.Zone)
	if err := w.applyDiagnostics(&check); err != nil {
		t.Fatal(err)
	}
	if check.OK || check.Pages[0].State != "matched" || check.Pages[2].State != "no_document" || check.Pages[2].ErrorClass != "document_unavailable" ||
		check.Pages[4].ErrorClass != "inspection_failed" {
		t.Fatal("missing documents must not count as success")
	}
	for i, status := range map[int]int{1: 403, 3: 429} {
		p := check.Pages[i]
		if p.State != "http_error" || p.Phase != "response" || p.HTTP != status || p.ErrorClass != "http_error" {
			t.Fatal("HTTP refusal was masked")
		}
	}
	w = browserDocumentWatch{}
	w.events[1].Code = pageCertificate
	both := browserCheckSummary(baseline, []*checkDocument{doc, doc}, doc.Locale, doc.Zone)
	if !errors.Is(w.applyDiagnostics(&both), errCheckDocumentChanged) {
		t.Fatal("accepted a conflicting navigation")
	}
	if !isBrowserCheckSet(browserCheckTargets(false)) || !isBrowserCheckSet(browserCheckTargets(true)) ||
		isBrowserCheckSet([]string{"first", "second"}) || isBrowserCheckSet(browserCheckTargets(true)[:4]) {
		t.Fatal("invalid diagnostic scope")
	}
}

// Simulate two pending navigations and a late Chromium error via loopback.
// The server does not open a browser or forward a request.
func TestBrowserCheck38LateReply(t *testing.T) {
	var navigations atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := websocket.Upgrader{}
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
		type command struct {
			ID                int
			Method, SessionID string
		}
		var first int
		for {
			var c command
			if conn.ReadJSON(&c) != nil {
				return
			}
			if c.Method != "Page.navigate" {
				t.Error("unexpected command")
				return
			}
			switch navigations.Add(1) {
			case 1:
				first = c.ID
			case 2:
				_ = conn.WriteJSON(map[string]any{"id": c.ID, "result": map[string]any{"frameId": "private-frame"}})
				time.Sleep(2700 * time.Millisecond)
				_ = conn.WriteJSON(map[string]any{"id": first, "result": map[string]any{"errorText": "net::ERR_CERT_DATE_INVALID", "loaderId": "private-loader"}})
			default:
				t.Error("replayed a navigation")
				return
			}
		}
	}))
	defer server.Close()
	s, err := dialTZCDP("ws"+strings.TrimPrefix(server.URL, "http"), "", "", "")
	if err != nil {
		t.Fatal("synthetic CDP connection failed")
	}
	defer s.close()
	reports := make(chan browserPageEvent, 2)
	for i, id := range []string{"a", "b"} {
		if err := s.observeCheckNavigation(i, id, "https://example.invalid/", reports); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for range 2 {
		select {
		case e := <-reports:
			if err := enc.Encode(e); err != nil {
				t.Fatal(err)
			}
		case <-time.After(6 * time.Second):
			t.Fatal("lost navigation reply")
		}
	}
	if navigations.Load() != 2 || bytes.Contains(buf.Bytes(), []byte("private")) || bytes.Contains(buf.Bytes(), []byte("ERR_")) {
		t.Fatal("duplicate request or sensitive pipe output")
	}
	in := make(chan browserPageEvent, 2)
	readBrowserPageEvents(json.NewDecoder(&buf), 2, in)
	w := browserDocumentWatch{reports: in}
	w.collectEvents()
	if w.events[0].Code != pageCertificate || w.events[0].ElapsedMS < 2500 || w.events[1].Code != pageCommitted {
		t.Fatal("late reply lost, misattributed, or treated as timeout")
	}
}
