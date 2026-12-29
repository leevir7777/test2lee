package sbx

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type exitRound12 func(*http.Request) (*http.Response, error)

func (f exitRound12) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func exitBody12(text string) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(text))}, nil
}
func TestStrictExitRead12(t *testing.T) {
	t.Run("fast-first-only", func(t *testing.T) {
		client := &http.Client{Transport: exitRound12(func(r *http.Request) (*http.Response, error) {
			if r.Method != "GET" || r.URL.Host != "ipinfo.io" {
				t.Errorf("unexpected provider %s", r.URL.Host)
			}
			return exitBody12(`{"ip":"203.0.113.1","country":"US"}`)
		})}
		out, n, e := strictExitRead(t.Context(), client, time.Second)
		if e != nil || n != 1 || out.IP != "203.0.113.1" {
			t.Fatalf("first response %v n=%d", e, n)
		}
	})
	t.Run("two-stalls-and-third-answer", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		var first, ended atomic.Int32
		client := &http.Client{Transport: exitRound12(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == "ip.me" {
				return exitBody12("203.0.113.2")
			}
			if r.URL.Host == "ipinfo.io" && first.Add(1) > 1 {
				return exitBody12(`{"ip":"203.0.113.7","country":"JP"}`)
			}
			<-r.Context().Done()
			ended.Add(1)
			return nil, r.Context().Err()
		})}
		out, n, e := strictExitRead(ctx, client, 30*time.Millisecond)
		if e != nil || n != 3 || out.IP != "203.0.113.2" || ended.Load() != 2 || out.CountryCode != "" {
			t.Fatalf("third response %v n=%d joined=%d", e, n, ended.Load())
		}
	})
	for _, reason := range []string{"HTTP 407", "x509: unknown certificate", "proxy authentication failed"} {
		client := &http.Client{Transport: exitRound12(func(*http.Request) (*http.Response, error) { return nil, errors.New(reason) })}
		if _, n, e := strictExitRead(t.Context(), client, time.Second); e == nil || n != 1 {
			t.Errorf("retried %q", reason)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, n, e := strictExitRead(ctx, &http.Client{}, time.Second); !errors.Is(e, context.Canceled) || n != 0 {
		t.Error("canceled work was sent")
	}
	var calls atomic.Int32
	client := &http.Client{Transport: exitRound12(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, errors.New("TLS handshake timeout")
	})}
	if _, n, e := strictExitRead(t.Context(), client, time.Second); e == nil || n != 3 || calls.Load() != 3 {
		t.Error("unbounded attempts or timeout was hidden")
	}
}
func TestControllerRedirectDenied12(t *testing.T) {
	var received atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		io.WriteString(w, `{"version":"sing-box","now":"wrong","downloadTotal":1}`)
	}))
	defer other.Close()
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, 307) }))
	defer control.Close()
	u, _ := url.Parse(control.URL)
	port, _ := strconv.Atoi(u.Port())
	p := Ports{ClashAPI: port}
	if _, ok := proxyVersion(p, "fixture"); ok {
		t.Error("version accepted redirect")
	}
	if _, _, ok := readClashTotals(port, "fixture"); ok {
		t.Error("traffic accepted redirect")
	}
	if _, e := ClashSelected(p, "fixture"); e == nil {
		t.Error("selector accepted redirect")
	}
	if ProxyRunning(p) || received.Load() != 0 {
		t.Fatal("control redirect followed")
	}
}
