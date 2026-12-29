package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const rc7TestSandboxID = "rc7-sbx-0001"

func rc7TestService(t *testing.T) *Service {
	t.Helper()
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	svc := &Service{
		Paths: Paths{Local: dir},
		Store: store,

		desktops: map[string]*DesktopSession{},
	}
	svc.runtime = &Runtime{
		Paths:     svc.Paths,
		runningFn: func(string) (bool, error) { return true, nil },
		scriptFn:  func(*Sandbox, string) (string, error) { return "203.0.113.99\n", nil },
	}
	return svc
}

func rc7RunningSandbox(t *testing.T, svc *Service, id string) *Sandbox {
	t.Helper()
	sb := &Sandbox{
		ID:                 id,
		Name:               "RC7 测试沙箱",
		Status:             StatusRunning,
		Timezone:           "Asia/Shanghai",
		CustomEgressID:     "egr_rc7",
		GuestProxyPassword: "probe-fixture",
		EgressLabel:        "RC7 节点",
		CreatedAt:          now(),
		UpdatedAt:          now(),
	}
	if err := svc.Store.CreateSandbox(sb); err != nil {
		t.Fatalf("create sandbox: %v", err)
	}
	if err := svc.Store.SetSetting(guestProxyCredentialSettingPrefix+sb.ID, `{"username":"sbx","password":"probe-fixture"}`); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.SaveSandbox(sb); err != nil {
		t.Fatalf("save running sandbox: %v", err)
	}
	portsPath := svc.Paths.portsPath(id)
	if err := os.MkdirAll(filepath.Dir(portsPath), 0o755); err != nil {
		t.Fatalf("mkdir ports dir: %v", err)
	}
	portsJSON, err := json.Marshal(Ports{SSH: 2222, VMSocks: 21001})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(portsPath, portsJSON, 0o600); err != nil {
		t.Fatalf("write ports: %v", err)
	}
	return sb
}

func rc7SetHooks(t *testing.T, svc *Service) {
	t.Helper()
	oldHost := rc7GuestHostHook
	oldGuest := rc7GuestEgressHook
	oldBrowser := rc7BrowserExitHook
	oldAI := rc7AIProbeHook
	oldDesktop := rc7DesktopRunningHook
	oldEgress := rc7EgressNodeProbeHook
	oldGeo := rc7GeoLookupHook
	rc7GuestHostHook = func(*Service, *Sandbox) (string, error) { return "172.17.0.1", nil }
	rc7GuestEgressHook = nil
	rc7BrowserExitHook = nil
	rc7AIProbeHook = func(context.Context, *Service, *Sandbox) *ClaudeNetworkProbe {
		return &ClaudeNetworkProbe{State: "proxy_ok", ProxyAuthRequired: true, ProxyAuthOK: true, APIHTTPStatus: 405, EgressIP: "203.0.113.24"}
	}
	rc7DesktopRunningHook = nil
	rc7EgressNodeProbeHook = nil
	rc7GeoLookupHook = func(context.Context, *ExitIPInfo) {}
	t.Cleanup(func() {
		rc7GuestHostHook = oldHost
		rc7GuestEgressHook = oldGuest
		rc7BrowserExitHook = oldBrowser
		rc7AIProbeHook = oldAI
		rc7DesktopRunningHook = oldDesktop
		rc7EgressNodeProbeHook = oldEgress
		rc7GeoLookupHook = oldGeo
	})
}

func TestRC7MissingProxyNeverQueriesGuestDirectly(t *testing.T) {
	svc := rc7TestService(t)
	rc7SetHooks(t, svc)
	sb := rc7RunningSandbox(t, svc, rc7TestSandboxID)
	calls := make(chan struct{}, 1)
	svc.runtime.scriptFn = func(*Sandbox, string) (string, error) {
		select {
		case calls <- struct{}{}:
		default:
		}
		return "203.0.113.10", nil
	}
	rc7EgressNodeProbeHook = func(context.Context, *Service, string) ExitIPInfo { return ExitIPInfo{} }
	info := svc.probeSandboxExit(context.Background(), sb)
	if len(calls) > 0 || info.OK || !info.Degraded || info.Status != "degraded" || info.IP != "" || info.ErrorClass != ErrClassProxyAbsent {
		t.Fatalf("missing proxy must fail closed: %#v", info)
	}
	if cached, ok := svc.cachedExit("sb:" + sb.ID); ok && (cached.OK || cached.IP != "") {
		t.Fatal("cached a direct address")
	}
}

func TestRC7EgressNodeSuccessDoesNotProveSandbox(t *testing.T) {
	svc := rc7TestService(t)
	rc7SetHooks(t, svc)
	sb := rc7RunningSandbox(t, svc, rc7TestSandboxID)
	svc.runtime.scriptFn = func(*Sandbox, string) (string, error) {
		return "", errors.New("guest direct probe unavailable")
	}
	rc7EgressNodeProbeHook = func(_ context.Context, _ *Service, egressID string) ExitIPInfo {
		if egressID != "egr_rc7" {
			t.Fatalf("egressID = %q", egressID)
		}
		return ExitIPInfo{
			OK:        true,
			IP:        "198.51.100.7",
			Source:    "egress_node",
			EgressID:  egressID,
			Label:     "RC7 节点",
			CheckedAt: now(),
		}
	}

	info := svc.probeSandboxExit(context.Background(), sb)
	if info.OK {
		t.Fatalf("sandbox data plane must not be OK just because egress node is reachable: %+v", info)
	}
	if info.Source == "egress_node" {
		t.Fatalf("sandbox result source must not be egress_node: %+v", info)
	}
	if !info.Degraded || info.ErrorClass == "" {
		t.Fatalf("expected degraded sandbox failure with classification, got %+v", info)
	}
	if !info.NodeReachable || info.NodeIP != "198.51.100.7" || info.NodeSource != "egress_node" {
		t.Fatalf("node reachability should be separate, got %+v", info)
	}
	if cached, ok := svc.cachedExit("sb:" + sb.ID); ok && cached.OK {
		t.Fatalf("sandbox cache must not contain node success: %+v", cached)
	}
}

func TestRC7EgressStrictBrowserAndGuestSurfaces(t *testing.T) {
	svc := rc7TestService(t)
	rc7SetHooks(t, svc)
	sb := rc7RunningSandbox(t, svc, rc7TestSandboxID)

	rc7BrowserExitHook = func(_ context.Context, _ *Service, got *Sandbox) ExitIPInfo {
		if got.ID != sb.ID {
			t.Fatalf("unexpected sandbox %q", got.ID)
		}
		return ExitIPInfo{
			OK: true, IP: "203.0.113.20", Source: "sandbox-strict",
			ProxyKind: "socks5", Endpoint: "127.0.0.1:21000", CheckedAt: now(),
		}
	}
	svc.runtime.scriptFn = func(_ *Sandbox, script string) (string, error) {
		if !strings.Contains(script, "--config -") || !strings.Contains(script, "--noproxy ''") || !strings.Contains(script, "proxy = \"http://") {
			t.Fatal("terminal probe must authenticate via stdin and disable noproxy")
		}
		if strings.Contains(strings.SplitN(script, "\n", 2)[0], "http://") {
			t.Fatal("proxy URL exposed in command line")
		}
		return "203.0.113.21\n", nil
	}

	report, err := svc.CheckSandboxExitNow(context.Background(), sb.ID)
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	got := report.BySandbox[sb.ID]
	if got.SandboxID != sb.ID || got.OK || !got.Degraded || got.ErrorClass != "exit_mismatch" || got.IP != "" {
		t.Fatalf("different addresses must keep their own evidence without claiming one verified exit, got %+v", got)
	}
	browser := got.Surfaces["browser"]
	if !browser.OK || browser.Source != "sandbox-strict" || browser.IP != "203.0.113.20" || browser.ProxyKind != "socks5" {
		t.Fatalf("browser surface wrong: %+v", browser)
	}
	terminal := got.Surfaces["terminal"]
	if !terminal.OK || terminal.Source != "guest_authenticated_proxy" || terminal.IP != "203.0.113.21" {
		t.Fatalf("terminal surface wrong: %+v", terminal)
	}
	cli := got.Surfaces["claude-cli"]
	if !cli.OK || cli.Source != rc7SourceClaudePreflight || cli.IP != "203.0.113.24" || cli.APIHTTPStatus != 405 {
		t.Fatalf("claude-cli requires its own API and address evidence: %+v", cli)
	}
	desktop := got.Surfaces["claude-desktop"]
	if desktop.OK || desktop.Status != "not_verified" || desktop.ErrorClass != "not_running" {
		t.Fatalf("stopped Desktop must be not_verified, got %+v", desktop)
	}
	if got.NextCheckAt == "" || report.IntervalSec != 180 {
		t.Fatalf("expected schedule and default interval, got %+v", got)
	}
}

func TestRC7EgressClaudeDesktopOnlyOKWhenRunningAndBrowserStrict(t *testing.T) {
	svc := rc7TestService(t)
	rc7SetHooks(t, svc)
	sb := rc7RunningSandbox(t, svc, rc7TestSandboxID)
	rc7DesktopRunningHook = func(_ *Service, id string) bool { return id == sb.ID }
	rc7BrowserExitHook = func(context.Context, *Service, *Sandbox) ExitIPInfo {
		return ExitIPInfo{OK: false, Degraded: true, Status: "degraded", ErrorClass: ErrClassAuth, Error: "407"}
	}

	report, err := svc.CheckSandboxExitNow(context.Background(), sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := report.BySandbox[sb.ID]
	desktop := got.Surfaces["claude-desktop"]
	if desktop.OK || desktop.Status != "degraded" || desktop.ErrorClass != ErrClassAuth {
		t.Fatalf("running Desktop with failed strict browser path must be degraded: %+v", desktop)
	}
	if !got.Degraded {
		t.Fatalf("overall report should be degraded: %+v", got)
	}
}

func TestRC7EgressErrorClassificationAndRemediation(t *testing.T) {
	svc := rc7TestService(t)
	rc7SetHooks(t, svc)
	sb := rc7RunningSandbox(t, svc, rc7TestSandboxID)
	svc.runtime.scriptFn = func(*Sandbox, string) (string, error) {
		return "curl: (7) Failed to connect to 172.17.0.1 port 21001: Connection refused", errors.New("exit status 7")
	}

	surface := svc.probeGuestAuthenticatedExit(context.Background(), sb, "terminal")
	if surface.OK || surface.ErrorClass != ErrClassProxyAbsent {
		t.Fatalf("expected proxy_absent, got %+v", surface)
	}
	if surface.ConsecutiveFailures != 1 || surface.Remediation == "" {
		t.Fatalf("failure should carry count and remediation: %+v", surface)
	}

	svc.runtime.scriptFn = func(*Sandbox, string) (string, error) {
		return "curl: (56) Proxy CONNECT aborted: 407 Proxy Authentication Required", errors.New("exit status 56")
	}
	auth := svc.probeGuestAuthenticatedExit(context.Background(), sb, "claude-cli")
	if auth.ErrorClass != ErrClassAuth || auth.Remediation == "" {
		t.Fatalf("expected auth_failed and remediation, got %+v", auth)
	}
}

func TestGuestProxyConnectAndOrigin(t *testing.T) {
	for _, check := range []struct {
		anon, wrong, origin, rc, expected string
	}{
		{"407", "403", "000", "56", "proxy_ok"},
		{"407", "407", "000", "56", "proxy_ok"},
		{"407", "200", "403", "0", "proxy_auth_open"},
		{"407", "200", "200", "0", "proxy_auth_open"},
		{"407", "403", "403", "0", "proxy_auth_open"},
		{"407", "000", "000", "56", "proxy_auth_open"},
		{"000", "403", "000", "56", "proxy_auth_open"},
		{"200", "407", "000", "56", "proxy_auth_open"},
	} {
		v := classifyGuestProbe(guestProbeInput{
			NoCode: "000", NoRC: "56", NoConnect: check.anon,
			WrongCode: check.origin, WrongRC: check.rc, WrongConnect: check.wrong, WrongProbeRan: true,
			AuthCode: "405", AuthRC: "0", AuthErr: "curl: (28) Connection timed out",
		})
		if v.State != check.expected || v.AuthOK != (check.expected == "proxy_ok") {
			t.Errorf("control %+v verdict %+v", check, v)
		}
	}
	if controlConnectCode("000 CONNECT=403 RC=56 ERR=failed") != "403" ||
		controlConnectCode("000 RC=56 ERR=CONNECT=403") != "" ||
		proxyAuthChallenge("000", "failed to connect to port 40723") {
		t.Fatal("untrusted error text interpreted as proxy status")
	}
}

func TestGuestExitReadPolicy(t *testing.T) {
	svc := rc7TestService(t)
	rc7SetHooks(t, svc)
	sb := rc7RunningSandbox(t, svc, rc7TestSandboxID)
	for _, tc := range []struct {
		name, response, class string
		transportError, retry bool
	}{
		{"timeout", "curl: (28) Operation timed out", ErrClassTimeout, true, true},
		{"upstream", "curl: (22) status 503", ErrClassUpstream, true, true},
		{"auth", "curl: (56) CONNECT failed 407", ErrClassAuth, true, false},
		{"certificate", "curl: (60) certificate failure", ErrClassTLS, true, false},
		{"denied", "curl: (22) status 403", ErrClassUpstream, true, false},
		{"banner", "error: connect 203.0.113.24 failed", ErrClassProtocol, false, false},
		{"loopback", "127.0.0.1", ErrClassProtocol, false, false},
		{"private", "192.168.1.1", ErrClassProtocol, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			var proxy string
			svc.runtime.scriptFn = func(_ *Sandbox, script string) (string, error) {
				calls++
				_, script, found := strings.Cut(script, "reply=$(env ")
				lines := strings.Split(script, "\n")
				if !found || len(lines) < 2 || !strings.Contains(lines[0], "--config -") || !strings.Contains(lines[0], "--noproxy ''") ||
					strings.Contains(lines[0], "probe-fixture") || !strings.Contains(lines[1], "probe-fixture") {
					t.Error("proxy not passed solely through config stdin")
					return "", errors.New("invalid invocation")
				}
				if calls == 1 {
					proxy = lines[1]
					if !strings.Contains(lines[0], "https://api.ipify.org") {
						t.Error("unexpected first service")
					}
					if tc.transportError {
						return tc.response, errors.New("diagnostic with probe-fixture")
					}
					return tc.response, nil
				}
				if proxy != lines[1] || !strings.Contains(lines[0], "https://ip.me/") {
					t.Error("changed proxy or reused first destination")
				}
				return "203.0.113.45\n", nil
			}
			st := svc.probeGuestAuthenticatedExit(t.Context(), sb, rc7SurfaceTerminal)
			if st.Attempts != calls || strings.Contains(st.Error, "probe-fixture") {
				t.Fatal("missing count or leaked diagnostic")
			}
			if tc.retry {
				if !st.OK || st.IP != "203.0.113.45" || st.FirstErrorClass != tc.class || calls != 2 {
					t.Fatalf("retry not reported: %+v", st)
				}
			} else if st.OK || st.ErrorClass != tc.class || calls != 1 {
				t.Fatalf("unsafe acceptance or retry: %+v", st)
			}
		})
	}
	sb.GuestProxyPassword = ""
	svc.runtime.scriptFn = func(*Sandbox, string) (string, error) { t.Error("missing login"); return "", nil }
	if st := svc.probeGuestAuthenticatedExit(t.Context(), sb, rc7SurfaceTerminal); st.OK || st.ErrorClass != ErrClassAuthRequired {
		t.Fatal("accepted missing credential")
	}
}

func TestRC7EgressConsecutiveFailuresAndPersistence(t *testing.T) {
	svc := rc7TestService(t)
	rc7SetHooks(t, svc)
	sb := rc7RunningSandbox(t, svc, rc7TestSandboxID)
	rc7BrowserExitHook = func(context.Context, *Service, *Sandbox) ExitIPInfo {
		return ExitIPInfo{OK: false, Degraded: true, ErrorClass: ErrClassTimeout, Error: "timeout"}
	}

	first, err := svc.CheckSandboxExitNow(context.Background(), sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	firstReport := first.BySandbox[sb.ID]
	if firstReport.Surfaces["browser"].ConsecutiveFailures != 1 {
		t.Fatalf("first failure count = %d", firstReport.Surfaces["browser"].ConsecutiveFailures)
	}
	second, err := svc.CheckSandboxExitNow(context.Background(), sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	secondReport := second.BySandbox[sb.ID]
	if secondReport.Surfaces["browser"].ConsecutiveFailures != 2 || !secondReport.Degraded {
		t.Fatalf("second failure should increment and persist degraded: %+v", secondReport)
	}

	raw, err := svc.Store.Setting(exitMonitorStateKey)
	if err != nil || raw == "" {
		t.Fatalf("persist monitor state: %v raw=%q", err, raw)
	}
	var stored ExitMonitorReport
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		t.Fatalf("unmarshal persisted state: %v", err)
	}
	if stored.BySandbox[sb.ID].Surfaces["browser"].ConsecutiveFailures != 2 {
		t.Fatalf("persisted count mismatch: %+v", stored.BySandbox[sb.ID])
	}

	// 重启：新 Service 复用同一个 state DB，不执行真实探测也能读到最近状态。
	store2, err := OpenStore(filepath.Join(svc.Paths.Local, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store2.Close()
	reloaded := &Service{Paths: svc.Paths, Store: store2}
	got := reloaded.GetExitMonitorReport()
	if got.BySandbox[sb.ID].Surfaces["browser"].ConsecutiveFailures != 2 {
		t.Fatalf("reloaded state missing failures: %+v", got)
	}
}

func TestRC7EgressTickPersistsAndManualAll(t *testing.T) {
	svc := rc7TestService(t)
	rc7SetHooks(t, svc)
	sb := rc7RunningSandbox(t, svc, rc7TestSandboxID)
	rc7BrowserExitHook = func(context.Context, *Service, *Sandbox) ExitIPInfo {
		return ExitIPInfo{OK: true, IP: "203.0.113.30", Source: "sandbox-strict", CheckedAt: now()}
	}

	if err := svc.exitMonitorTick(context.Background()); err != nil {
		t.Fatalf("tick: %v", err)
	}
	all, err := svc.CheckAllExitNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if all.BySandbox[sb.ID].Surfaces["browser"].IP != "203.0.113.30" {
		t.Fatalf("all check did not use tick state: %+v", all)
	}
	if all.IntervalSec != 180 || all.CheckedAt == "" || all.NextCheckAt == "" {
		t.Fatalf("report missing schedule: %+v", all)
	}
}

func TestRC7EgressMonitorIntervalBounds(t *testing.T) {
	svc := rc7TestService(t)
	rc7SetHooks(t, svc)
	cases := map[string]int{
		"":             180,
		"0":            60,
		"30":           60,
		"59":           60,
		"60":           60,
		"3600":         3600,
		"99999":        3600,
		"not-a-number": 180,
	}
	for raw, want := range cases {
		if raw != "" {
			if err := svc.Store.SetSetting(exitCheckIntervalKey, raw); err != nil {
				t.Fatal(err)
			}
		} else {
			_ = svc.Store.SetSetting(exitCheckIntervalKey, "")
		}
		if got := svc.ExitCheckIntervalSec(); got != want {
			t.Fatalf("raw=%q interval=%d want %d", raw, got, want)
		}
	}
}

func TestRC7EgressMonitorAPI(t *testing.T) {
	svc := rc7TestService(t)
	rc7SetHooks(t, svc)
	sb := rc7RunningSandbox(t, svc, rc7TestSandboxID)
	rc7BrowserExitHook = func(context.Context, *Service, *Sandbox) ExitIPInfo {
		return ExitIPInfo{OK: true, IP: "203.0.113.40", Source: "sandbox-strict", CheckedAt: now()}
	}
	srv := NewServer(svc)
	srv.SetToken("rc7-token")
	h := srv.buildHandler()
	if _, err := svc.CheckSandboxExitNow(context.Background(), sb.ID); err != nil {
		t.Fatal(err)
	}

	getReq := httptest.NewRequest(http.MethodGet, "/api/exit-monitor?sandbox="+sb.ID, nil)
	getReq.Host = "127.0.0.1:" + strconv.Itoa(srv.port)
	getReq.Header.Set("X-Lee-Token", "rc7-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, getReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status=%d body=%s", rec.Code, rec.Body.String())
	}
	var getReport ExitMonitorReport
	if err := json.Unmarshal(rec.Body.Bytes(), &getReport); err != nil {
		t.Fatal(err)
	}
	if getReport.BySandbox[sb.ID].Surfaces["browser"].IP != "203.0.113.40" {
		t.Fatalf("GET did not return report: %s", rec.Body.String())
	}

	postReq := httptest.NewRequest(http.MethodPost, "/api/exit-monitor/check?sandbox="+sb.ID, nil)
	postReq.Host = "127.0.0.1:" + strconv.Itoa(srv.port)
	postReq.Header.Set("Content-Type", "application/json")
	postReq.Header.Set("X-Lee-Token", "rc7-token")
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusOK {
		t.Fatalf("POST query status=%d body=%s", postRec.Code, postRec.Body.String())
	}
	var postReport ExitMonitorReport
	if err := json.Unmarshal(postRec.Body.Bytes(), &postReport); err != nil {
		t.Fatal(err)
	}
	if postReport.BySandbox[sb.ID].SandboxID != sb.ID {
		t.Fatalf("POST response wrong: %s", postRec.Body.String())
	}

	bodyReq := httptest.NewRequest(http.MethodPost, "/api/exit-monitor/check", strings.NewReader(`{"sandbox":"`+sb.ID+`"}`))
	bodyReq.Host = "127.0.0.1:" + strconv.Itoa(srv.port)
	bodyReq.Header.Set("Content-Type", "application/json")
	bodyReq.Header.Set("X-Lee-Token", "rc7-token")
	bodyRec := httptest.NewRecorder()
	h.ServeHTTP(bodyRec, bodyReq)
	if bodyRec.Code != http.StatusOK {
		t.Fatalf("POST body status=%d body=%s", bodyRec.Code, bodyRec.Body.String())
	}
}

func TestRC7EgressStartMonitorPeriodic(t *testing.T) {
	svc := rc7TestService(t)
	rc7SetHooks(t, svc)
	rc7BrowserExitHook = func(context.Context, *Service, *Sandbox) ExitIPInfo {
		return ExitIPInfo{OK: true, IP: "203.0.113.50", Source: "sandbox-strict", CheckedAt: now()}
	}
	svc.runtime.scriptFn = func(*Sandbox, string) (string, error) { return "203.0.113.51\n", nil }
	rc7RunningSandbox(t, svc, rc7TestSandboxID)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	svc.StartExitMonitor(ctx, 20*time.Millisecond)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := svc.Store.Setting(exitMonitorStateKey); err == nil && strings.Contains(raw, "203.0.113.50") {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	report := svc.GetExitMonitorReport()
	t.Fatalf("periodic monitor did not persist a successful tick: %+v", report)
}
