package sbx

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestBrowserTransport29(t *testing.T) {
	proxy := startR07SOCKS5(t, "", "")
	for _, tc := range []struct {
		name   string
		code   int
		length string
		body   string
		class  string
	}{
		{"complete", 200, "", "ready", ""},
		{"truncated", 200, "25", "ready", ErrClassUpstream},
		{"large", 200, "", "ready" + strings.Repeat("a", 1<<20), ErrClassResponseMismatch},
		{"proxy-denial", 407, "", "ready", ErrClassAuth},
		{"forbidden", 403, "", "ready", "origin_rejected"},
		{"limited", 429, "", "ready", "origin_rejected"},
		{"busy", 503, "", "ready", ErrClassUpstream},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.length != "" {
					w.Header().Set("Content-Length", tc.length)
				}
				w.WriteHeader(tc.code)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			got := probeSOCKS5HTTPS(t.Context(), proxy, "", "", srv.URL, "ready", r07CertPool(t, srv), 3*time.Second)
			if got.ErrorClass != tc.class || got.OK() != (tc.class == "") || got.ResponseMatched != got.OK() {
				t.Errorf("status %d class %q ok=%v matched=%v", tc.code, got.ErrorClass, got.OK(), got.ResponseMatched)
			}
		})
	}
}

func TestBrowserTransport29NoPlaintextOrCredentials(t *testing.T) {
	for _, target := range []string{"http://example.invalid/", "https://private:fixture@localhost/", "https://localhost/#private"} {
		got := probeSOCKS5HTTPS(t.Context(), "127.0.0.1:0", "", "", target, "", nil, time.Second)
		if got.ErrorClass != ErrClassProtocol || strings.Contains(got.Target+got.Detail, "private") {
			t.Errorf("expected safe protocol failure, got %q", got.ErrorClass)
		}
	}
}

func TestBrowserTransport29Counts(t *testing.T) {
	calls := 0
	got := retrySandboxTransport(t.Context(), func(ctx context.Context) GuestDataPlaneResult {
		calls++
		if calls == 1 {
			return GuestDataPlaneResult{Status: GuestDataPlaneFailed, ErrorClass: ErrClassTimeout}
		}
		return GuestDataPlaneResult{Status: GuestDataPlaneOK, ResponseMatched: true}
	})
	if !got.OK() || got.Attempts != 2 || calls != 2 || got.FirstErrorClass != ErrClassTimeout {
		t.Fatalf("calls=%d counted=%d", calls, got.Attempts)
	}
	for _, lang := range []string{"zh-CN", "en-US"} {
		if !strings.Contains(got.launchNotice(lang), "2") {
			t.Error("hidden retry")
		}
	}
}

func TestBrowserTransport29Interactive(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("cf-mitigated", "challenge")
		w.WriteHeader(403)
		_, _ = w.Write([]byte("ignored"))
	}))
	defer srv.Close()
	proxy := startR07SOCKS5(t, "", "")
	for _, nonce := range []string{"", "ignored"} {
		dp := retrySandboxTransport(t.Context(), func(ctx context.Context) GuestDataPlaneResult {
			return probeSOCKS5HTTPS(ctx, proxy, "", "", srv.URL, nonce, r07CertPool(t, srv), 2*time.Second)
		})
		if dp.OK() != (nonce == "") || dp.InteractiveChallenge != dp.OK() || dp.Attempts != 1 || dp.HTTPStatus != 403 {
			t.Fatalf("challenge verdict %+v", dp)
		}
		if dp.OK() {
			if !strings.Contains(dp.launchNotice("en-US"), "interactive") || !strings.Contains(dp.launchNotice("zh-CN"), "交互") {
				t.Fatal("missing notice")
			}
		} else if e := browserDataPlaneGateError(dp); e == nil || !strings.Contains(e.Error(), "origin_rejected") {
			t.Fatal("denial misreported")
		}
	}
}
