package sbx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

type r9Sequence func(*http.Request) (*http.Response, error)

func (r r9Sequence) RoundTrip(req *http.Request) (*http.Response, error) { return r(req) }
func r9response(n int, body string) *http.Response {
	return &http.Response{StatusCode: n, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func TestScopedExitFallbackR9(t *testing.T) {
	const ip = "203.0.113.7"
	for _, tc := range []struct{ geoIP, country string }{{ip, "US"}, {"203.0.113.8", ""}, {"", ""}} {
		var seen []string
		client := &http.Client{Transport: r9Sequence(func(req *http.Request) (*http.Response, error) {
			seen = append(seen, req.URL.String())
			switch len(seen) {
			case 1:
				return r9response(503, ""), nil
			case 2:
				return r9response(200, ip), nil
			case 3:
				return r9response(200, fmt.Sprintf(`{"country":"US","ip":"%s"}`, tc.geoIP)), nil
			default:
				t.Fatal("extra lookup")
				return nil, nil
			}
		})}
		got, err := queryExitViaClient(context.Background(), client)
		if err != nil || got.IP != ip || got.CountryCode != tc.country || strings.Join(seen, " ") != "https://ipinfo.io/json https://api.ipify.org https://ipinfo.io/json" {
			t.Fatalf("exit=%+v calls=%v err=%v", got, seen, err)
		}
	}
}

func TestNoUnscopedExitOrRedirectR9(t *testing.T) {
	const url = "https://example.invalid/"
	for _, client := range []*http.Client{nil, {}, {Transport: http.DefaultTransport}, {Transport: &http.Transport{}}} {
		if _, err := fetch(context.Background(), client, url); err == nil || !strings.Contains(err.Error(), "出口检查") {
			t.Fatal("accepted unscoped client")
		}
	}
	count := 0
	client := &http.Client{Transport: r9Sequence(func(req *http.Request) (*http.Response, error) {
		count++
		r := r9response(302, "")
		r.Header.Set("Location", "https://another.invalid/")
		return r, nil
	})}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fetch(ctx, client, url); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled request")
	}
	if _, err := fetch(context.Background(), client, url); err == nil || count != 1 {
		t.Fatal("followed redirect")
	}
}

func TestVerifiedGeoOnlyR9(t *testing.T) {
	browser := ExitSurfaceStatus{OK: true, IP: "203.0.113.7", Geo: "US", EgressID: "a"}
	target := browser
	target.Geo = ""
	for _, tc := range []struct {
		ip, id       string
		ok, degraded bool
		want         string
	}{
		{target.IP, "a", true, false, "US"}, {"203.0.113.8", "a", true, false, ""}, {target.IP, "b", true, false, ""}, {target.IP, "a", false, false, ""}, {target.IP, "a", true, true, ""},
	} {
		got := ExitSurfaceStatus{IP: tc.ip, EgressID: tc.id, OK: tc.ok, Degraded: tc.degraded}
		inheritVerifiedGeo(&got, browser)
		if got.Geo != tc.want {
			t.Fatal("unverified metadata", tc)
		}
	}
	browser.Degraded = true
	inheritVerifiedGeo(&target, browser)
	if target.Geo != "" {
		t.Fatal("degraded reference")
	}
	browser.Degraded = false
	browser.EgressID = ""
	target.EgressID = ""
	inheritVerifiedGeo(&target, browser)
	if target.Geo != "" {
		t.Fatal("no egress identity")
	}
}

func TestNodeProbeFailureClassesR9(t *testing.T) {
	for _, tc := range []struct {
		message, class string
		retry          bool
	}{
		{"net/http: TLS handshake timeout", ErrClassTimeout, true}, {"x509: certificate signed by unknown authority", ErrClassTLS, false}, {"REALITY authentication failed", ErrClassAuth, false}, {"HTTP 503", ErrClassUpstream, true}, {"no such host", ErrClassDNS, false},
	} {
		c := classifyProxyTransportError(errors.New(tc.message), "")
		if c != tc.class || retryNodeProbe(c) != tc.retry {
			t.Fatalf("%s -> %s", tc.message, c)
		}
	}
}

func TestLiveVlessCompatibilityR9(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	alternate := os.Getenv("LEE_QA_ALT_XRAY")
	if len(ids) != 2 || alternate == "" {
		t.Skip("opt-in two live routes and an alternate engine")
	}
	s, err := OpenWorker()
	if err != nil {
		t.Fatal("worker")
	}
	defer s.Close()
	current, e := XrayCore(s.Paths)
	if e != nil {
		t.Fatal("missing shipped core")
	}
	for i, id := range ids {
		sb, e := s.get(id)
		if e != nil {
			t.Fatal("route lookup")
		}
		eg, e := s.Store.GetEgress(sb.CustomEgressID)
		if e != nil {
			t.Fatal("missing exit")
		}
		ob, e := vlessOutbound(eg.NodeLink)
		if e != nil {
			t.Fatal("parse")
		}
		for index, core := range []string{current, alternate} {
			for schema, conf := range []map[string]any{ob, previousVlessSettings(ob)} {
				ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
				cmd := exec.CommandContext(ctx, core, "run", "-test", "-c", "stdin:")
				cmd.SysProcAttr = hideWindow()
				cmd.Stdin = bytes.NewReader(renderXrayConfig(20412, conf))
				buf, err := cmd.CombinedOutput()
				cancel()
				removed := strings.Contains(strings.ToLower(string(buf)), "removed") && bytes.Contains(buf, []byte("vnext"))
				t.Logf("route=%d alt=%t legacy=%t accepted=%t schema_removed=%t", i+1, index == 1, schema == 1, err == nil, removed)
				if err != nil && !(schema == 1 && removed) {
					t.Fatal("configuration unrecognized")
				}
			}
		}
	}
}
func TestLiveNodeHealthR9(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	if len(ids) != 2 || os.Getenv("LEE_QA_PROBE_NODES") != "1" {
		t.Skip("opt-in live probes")
	}
	s, err := OpenWorker()
	if err != nil {
		t.Fatal("worker")
	}
	defer s.Close()
	for i, id := range ids {
		sb, e := s.get(id)
		if e != nil {
			t.Fatal("route lookup")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 29*time.Second)
		start := time.Now()
		r, e := s.CheckEgress(ctx, sb.CustomEgressID)
		cancel()
		countryOK := r.CountryCode == []string{"US", "JP"}[i]
		t.Logf("route=%d reachable=%t expected_country=%t metadata=%t class=%s attempts=%d ms=%d", i+1, r.OK, countryOK, r.CountryCode != "", r.ErrorClass, r.Attempts, time.Since(start).Milliseconds())
		if e != nil || !r.OK || r.IP == "" || !countryOK {
			t.Error("exit unconfirmed")
		}
	}
}

func TestForcedExitRecheckR9(t *testing.T) {
	s := newV030Service(t)
	rc7SetHooks(t, s)
	calls := 0
	rc7EgressNodeProbeHook = func(_ context.Context, _ *Service, id string) ExitIPInfo {
		calls++
		if calls == 2 {
			return ExitIPInfo{Error: "timeout", ErrorClass: ErrClassTimeout}
		}
		return ExitIPInfo{OK: true, IP: "203.0.113.7"}
	}
	ctx := context.Background()
	manual := context.WithValue(ctx, freshEgressProbeKey{}, true)
	for i, check := range []struct {
		c         context.Context
		ok        bool
		wantCalls int
	}{{ctx, true, 1}, {ctx, true, 1}, {manual, false, 2}, {ctx, false, 2}, {manual, true, 3}, {ctx, true, 3}} {
		got, err := s.ExitIP(check.c, "", "fixture")
		if err != nil || got.OK != check.ok || calls != check.wantCalls {
			t.Fatalf("step %d: got %t, calls=%d", i, got.OK, calls)
		}
	}
}

type r9IdleTracking struct {
	calls, closed int
	success       bool
}

func (tr *r9IdleTracking) CloseIdleConnections() { tr.closed++ }
func (tr *r9IdleTracking) RoundTrip(req *http.Request) (*http.Response, error) {
	tr.calls++
	if tr.success {
		return r9response(200, `{"ip":"203.0.113.2","country":"US"}`), nil
	}
	return r9response(503, ""), nil
}
func TestExitProbesReleaseIdleConnectionsR9(t *testing.T) {
	for _, success := range []bool{true, false} {
		tr := &r9IdleTracking{success: success}
		_, e := queryExitViaClient(context.Background(), &http.Client{Transport: tr})
		if (e == nil) != success || tr.calls == 0 || tr.closed != 1 {
			t.Fatalf("probe release: %+v", tr)
		}
	}
}
