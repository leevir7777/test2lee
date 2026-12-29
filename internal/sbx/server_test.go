package sbx

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeBackend is a Backend that keeps everything in memory: the server is
// tested without a WSL2 runtime.
type fakeBackend struct {
	mu        sync.Mutex
	sandboxes []*Sandbox
	egresses  []*Egress
	failWith  error // returned by every operation when set
	logs      []string
	paths     Paths // where the setup installs files; a temporary directory
	focused   int   // how often /api/focus was asked for
}

// newFakeBackend returns a backend whose setup writes into a temporary data
// root, with no Code Sandbox install to propose.
func newFakeBackend(t *testing.T) *fakeBackend {
	t.Helper()
	local := t.TempDir()
	t.Setenv("LOCALAPPDATA", t.TempDir())
	return &fakeBackend{paths: Paths{Local: local, Roaming: t.TempDir()}}
}

func (f *fakeBackend) SetupPaths() Paths { return f.paths }

func (f *fakeBackend) List() ([]*Sandbox, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*Sandbox(nil), f.sandboxes...), nil
}

func (f *fakeBackend) ListEgresses() ([]*Egress, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*Egress(nil), f.egresses...), nil
}

func (f *fakeBackend) AddEgress(name, nodeLink string) (*Egress, error) {
	e, err := NewEgress(name, nodeLink)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrInvalidLink, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.egresses = append(f.egresses, e)
	return e, nil
}

func (f *fakeBackend) get(id string) (*Sandbox, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, sb := range f.sandboxes {
		if sb.ID == id {
			return sb, nil
		}
	}
	return nil, fmt.Errorf("%w: sandbox %q", ErrNotFound, id)
}

func (f *fakeBackend) check() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.failWith
}

func (f *fakeBackend) Create(ctx context.Context, name, egressID string, log func(string)) (*Sandbox, error) {
	if err := f.check(); err != nil {
		return nil, err
	}
	egresses, _ := f.ListEgresses()
	var egress *Egress
	for _, e := range egresses {
		if e.ID == egressID {
			egress = e
		}
	}
	if egress == nil {
		return nil, fmt.Errorf("%w: egress %q", ErrNotFound, egressID)
	}
	if name == "" {
		return nil, fmt.Errorf("%w: empty name", ErrInvalid)
	}
	sb := NewSandbox(name)
	sb.CustomEgressID, sb.EgressLabel = egress.ID, egress.Name
	log("importing rootfs")
	log("provisioned")
	f.mu.Lock()
	f.sandboxes = append(f.sandboxes, sb)
	f.mu.Unlock()
	return sb, nil
}

func (f *fakeBackend) Start(ctx context.Context, id string, log func(string)) error {
	sb, err := f.get(id)
	if err != nil {
		return err
	}
	log("starting distribution")
	if err := f.check(); err != nil {
		return err
	}
	log("ssh: 127.0.0.1:2222 (user workspace)")
	sb.Status = StatusRunning
	return nil
}

func (f *fakeBackend) Stop(ctx context.Context, id string, log func(string)) error {
	sb, err := f.get(id)
	if err != nil {
		return err
	}
	if err := f.check(); err != nil {
		return err
	}
	log("stopped")
	sb.Status = StatusStopped
	return nil
}

func (f *fakeBackend) Delete(ctx context.Context, id string, log func(string)) error {
	sb, err := f.get(id)
	if err != nil {
		return err
	}
	if err := f.check(); err != nil {
		return err
	}
	log("deleted")
	f.mu.Lock()
	defer f.mu.Unlock()
	var kept []*Sandbox
	for _, s := range f.sandboxes {
		if s != sb {
			kept = append(kept, s)
		}
	}
	f.sandboxes = kept
	return nil
}

func (f *fakeBackend) OpenBrowser(ctx context.Context, id string, log func(string)) (Ports, error) {
	sb, err := f.get(id)
	if err != nil {
		return Ports{}, err
	}
	if err := f.check(); err != nil {
		return Ports{}, err
	}
	if sb.Status != StatusRunning {
		return Ports{}, errors.New("sbx: sandbox is not running; start it first")
	}
	log("browser opened (debug port 9222)")
	return Ports{Debug: 9222, BrowserSocks: 1080, SSH: 2222}, nil
}

func (f *fakeBackend) OpenClaude(ctx context.Context, id string, log func(string)) error {
	sb, err := f.get(id)
	if err != nil {
		return err
	}
	if err := f.check(); err != nil {
		return err
	}
	if sb.Status != StatusRunning {
		return errors.New("sbx: the proxy of the sandbox is not running; start it first")
	}
	log("claude code opened")
	return nil
}

func (f *fakeBackend) LaunchClaudeDesktop(ctx context.Context, id string, log func(string)) error {
	sb, err := f.get(id)
	if err != nil {
		return err
	}
	if err := f.check(); err != nil {
		return err
	}
	if sb.Status != StatusRunning {
		return errors.New("sbx: the proxy of the sandbox is not running; start it first")
	}
	log("claude desktop opened")
	return nil
}

func (f *fakeBackend) SSHAccess(id string) (SSHAccessConfig, error) {
	if _, err := f.get(id); err != nil {
		return SSHAccessConfig{}, err
	}
	return SSHAccessConfig{Alias: "lee-sandbox-" + id, Command: `ssh -F "C:\ssh\config" lee-sandbox-` + id, Port: 2222, User: "workspace"}, nil
}

func (f *fakeBackend) SandboxSettings(id string) (SandboxSettings, error) {
	sb, err := f.get(id)
	if err != nil {
		return SandboxSettings{}, err
	}
	return SandboxSettingsOf(sb, sb.Status == StatusRunning), nil
}

func (f *fakeBackend) Stats(id string) (Stats, error) {
	sb, err := f.get(id)
	if err != nil {
		return Stats{}, err
	}
	return Stats{Running: sb.Status == StatusRunning}, nil
}

func (f *fakeBackend) UpdateSettings(id string, patch SettingsPatch, _ func(string)) (SandboxSettings, error) {
	if err := f.check(); err != nil {
		return SandboxSettings{}, err
	}
	sb, err := f.get(id)
	if err != nil {
		return SandboxSettings{}, err
	}
	if _, err := applySettingsPatch(sb, patch); err != nil {
		return SandboxSettings{}, err
	}
	return SandboxSettingsOf(sb, sb.Status == StatusRunning), nil
}

const testLink = "vless://11111111-2222-3333-4444-555555555555@example.com:61012?security=reality&sni=dl.google.com&fp=chrome&pbk=PUBKEY&sid=0123456789abcdef&type=tcp#US-Test"

func TestUnauthorizedRequestRejected(t *testing.T) {
	backend := newFakeBackend(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(backend)
	srv.SetToken("secret-token-for-test")
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { ln.Close() })
	base := "http://" + ln.Addr().String()

	get := func(token string) int {
		req, err := http.NewRequest("GET", base+"/api/sandboxes", nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set(apiTokenHeader, token)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if got := get(""); got != http.StatusUnauthorized {
		t.Fatalf("missing token status = %d, want 401", got)
	}
	if got := get("wrong"); got != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", got)
	}
	if got := get("secret-token-for-test"); got != http.StatusOK {
		t.Fatalf("valid token status = %d, want 200", got)
	}
}

// startTestServer serves the fake backend on a loopback listener and returns
// the client's base URL.
func startTestServer(t *testing.T, backend Backend) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(backend)
	// Existing endpoint tests exercise the handler surface; auth is tested
	// separately by TestUnauthorizedRequestRejected with a real token.
	srv.SetToken("")
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { ln.Close() })
	return "http://" + ln.Addr().String()
}

func jsonRequest(t *testing.T, method, url string, body string) (*http.Response, map[string]any) {
	t.Helper()
	return jsonRequestWithToken(t, method, url, body, "")
}

func jsonRequestWithToken(t *testing.T, method, url, body, token string) (*http.Response, map[string]any) {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rd)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set(apiTokenHeader, token)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { res.Body.Close() })
	out := map[string]any{}
	if strings.HasPrefix(res.Header.Get("Content-Type"), "application/json") {
		if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
			t.Fatalf("%s %s: decode body: %v", method, url, err)
		}
	}
	return res, out
}

// readStream returns the log lines and the final object of an action response.
func readStream(t *testing.T, res *http.Response) ([]string, map[string]any) {
	t.Helper()
	defer res.Body.Close()
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/x-ndjson") {
		t.Fatalf("content type = %q, want an ndjson stream", ct)
	}
	var logs []string
	var final map[string]any
	sc := bufio.NewScanner(res.Body)
	lines := 0
	for sc.Scan() {
		lines++
		var obj map[string]any
		if err := json.Unmarshal(sc.Bytes(), &obj); err != nil {
			t.Fatalf("line %d is not JSON: %v", lines, err)
		}
		if text, ok := obj["log"].(string); ok {
			logs = append(logs, text)
			continue
		}
		final = obj
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("read stream: %v", err)
	}
	if final == nil {
		t.Fatal("stream has no final object")
	}
	return logs, final
}

func wantStatus(t *testing.T, res *http.Response, status int) {
	t.Helper()
	if res.StatusCode != status {
		t.Fatalf("status = %d %s, want %d", res.StatusCode, res.Status, status)
	}
	if cc := res.Header.Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
}

func wantError(t *testing.T, body map[string]any, contains string) {
	t.Helper()
	msg, _ := body["error"].(string)
	if !strings.Contains(msg, contains) {
		t.Errorf("error = %q, want it to contain %q", msg, contains)
	}
}

func TestServerServesPageAndAssets(t *testing.T) {
	base := startTestServer(t, &fakeBackend{})
	for path, want := range map[string]string{"/": "Lee Sandbox · 工作台", "/app.js": "postStream", "/style.css": "--chrome: #f7f7f7"} {
		res, err := http.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status %d", path, res.StatusCode)
		}
		if !strings.Contains(string(b), want) {
			t.Errorf("GET %s: body lacks %q", path, want)
		}
		if res.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("GET %s: Cache-Control = %q", path, res.Header.Get("Cache-Control"))
		}
	}
	res, body := jsonRequest(t, "GET", base+"/api/nothing", "")
	wantStatus(t, res, http.StatusNotFound)
	wantError(t, body, "接口不存在")
	res, _ = jsonRequest(t, "GET", base+"/../internal/sbx/server.go", "")
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d", res.StatusCode)
	}
}

func TestServerSandboxLifecycle(t *testing.T) {
	f := &fakeBackend{}
	egress, err := f.AddEgress("US", testLink)
	if err != nil {
		t.Fatal(err)
	}
	base := startTestServer(t, f)

	res, body := jsonRequest(t, "GET", base+"/api/sandboxes", "")
	wantStatus(t, res, http.StatusOK)
	if n := len(body["sandboxes"].([]any)); n != 0 {
		t.Errorf("sandboxes = %d, want 0", n)
	}

	res, _ = jsonRequest(t, "POST", base+"/api/sandboxes", fmt.Sprintf(`{"name":"work-a","egress_id":%q}`, egress.ID))
	wantStatus(t, res, http.StatusOK)
	logs, final := readStream(t, res)
	if final["ok"] != true || len(logs) != 2 || logs[0] != "importing rootfs" {
		t.Fatalf("create: logs = %v, final = %v", logs, final)
	}
	sb := final["sandbox"].(map[string]any)
	id := sb["id"].(string)
	if sb["name"] != "work-a" || sb["egress"] != "US" || sb["status"] != "stopped" || sb["timezone"] != DefaultTimezone || sb["locale"] != DefaultLocale {
		t.Errorf("sandbox view = %v", sb)
	}
	if _, leak := sb["root_password"]; leak {
		t.Error("the view must not carry passwords")
	}

	res, body = jsonRequest(t, "GET", base+"/api/sandboxes", "")
	list := body["sandboxes"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["id"] != id {
		t.Fatalf("list = %v", list)
	}

	res, _ = jsonRequest(t, "POST", base+"/api/sandboxes/"+id+"/start", "{}")
	wantStatus(t, res, http.StatusOK)
	// Two lines for the start, then the browser announcement and its confirmation.
	if logs, final = readStream(t, res); final["ok"] != true || len(logs) != 4 {
		t.Fatalf("start: logs = %v, final = %v", logs, final)
	}

	res, body = jsonRequest(t, "GET", base+"/api/sandboxes/"+id+"/ssh", "")
	wantStatus(t, res, http.StatusOK)
	if body["command"] == "" || body["port"] != float64(2222) || body["user"] != "workspace" {
		t.Errorf("ssh = %v", body)
	}

	res, _ = jsonRequest(t, "POST", base+"/api/sandboxes/"+id+"/browser", "{}")
	wantStatus(t, res, http.StatusOK)
	if _, final = readStream(t, res); final["ok"] != true || final["browser_opened"] != true || final["debug_port"] != nil {
		t.Fatalf("browser: final = %v", final)
	}

	// 打开 Claude Code 客户端走 /claude-code：/claude 是 settings.json 设置接口，
	// 两条路由不能混用，否则客户端按钮会被设置接口当成未知 action 拒绝。
	res, _ = jsonRequest(t, "POST", base+"/api/sandboxes/"+id+"/claude-code", "{}")
	wantStatus(t, res, http.StatusOK)
	if logs, final = readStream(t, res); final["ok"] != true || len(logs) != 1 || logs[0] != "claude code opened" {
		t.Fatalf("claude-code: logs = %v, final = %v", logs, final)
	}

	// 原生 Claude Desktop 是独立可选入口。
	res, _ = jsonRequest(t, "POST", base+"/api/sandboxes/"+id+"/claude-desktop", "{}")
	wantStatus(t, res, http.StatusOK)
	if logs, final = readStream(t, res); final["ok"] != true || len(logs) != 1 || logs[0] != "claude desktop opened" {
		t.Fatalf("claude-desktop: logs = %v, final = %v", logs, final)
	}

	res, body = jsonRequest(t, "GET", base+"/api/sandboxes", "")
	if status := body["sandboxes"].([]any)[0].(map[string]any)["status"]; status != "running" {
		t.Errorf("status after start = %v", status)
	}

	res, _ = jsonRequest(t, "POST", base+"/api/sandboxes/"+id+"/stop", "{}")
	wantStatus(t, res, http.StatusOK)
	if _, final = readStream(t, res); final["ok"] != true {
		t.Fatalf("stop: final = %v", final)
	}

	res, _ = jsonRequest(t, "POST", base+"/api/sandboxes/"+id+"/delete", "{}")
	wantStatus(t, res, http.StatusOK)
	if _, final = readStream(t, res); final["ok"] != true {
		t.Fatalf("delete: final = %v", final)
	}
	res, body = jsonRequest(t, "GET", base+"/api/sandboxes", "")
	if n := len(body["sandboxes"].([]any)); n != 0 {
		t.Errorf("sandboxes after delete = %d", n)
	}
	res, _ = jsonRequest(t, "GET", base+"/api/sandboxes/"+id+"/ssh", "")
	wantStatus(t, res, http.StatusNotFound)
}

func TestServerEgresses(t *testing.T) {
	f := &fakeBackend{}
	base := startTestServer(t, f)

	res, body := jsonRequest(t, "POST", base+"/api/egresses", `{"name":"JP","node_link":"`+testLink+`"}`)
	wantStatus(t, res, http.StatusCreated)
	e := body
	if e["id"] == "" || e["name"] != "JP" || e["created_at"] == "" {
		t.Errorf("egress = %v", e)
	}
	if _, leak := e["node_link"]; leak {
		t.Error("the view must not carry the share link")
	}

	// No name: the link's own label is used.
	res, body = jsonRequest(t, "POST", base+"/api/egresses", `{"node_link":"`+testLink+`"}`)
	wantStatus(t, res, http.StatusCreated)
	if body["name"] != "US-Test" {
		t.Errorf("name = %v, want the link's label", body["name"])
	}

	res, body = jsonRequest(t, "GET", base+"/api/egresses", "")
	wantStatus(t, res, http.StatusOK)
	if n := len(body["egresses"].([]any)); n != 2 {
		t.Errorf("egresses = %d, want 2", n)
	}

	// A create with a link adds the egress and uses it.
	res, _ = jsonRequest(t, "POST", base+"/api/sandboxes", `{"name":"work-b","node_link":"`+testLink+`","egress_name":"HK"}`)
	wantStatus(t, res, http.StatusOK)
	_, final := readStream(t, res)
	if sb := final["sandbox"].(map[string]any); sb["egress"] != "HK" {
		t.Errorf("sandbox egress = %v", sb["egress"])
	}
	res, body = jsonRequest(t, "GET", base+"/api/egresses", "")
	if n := len(body["egresses"].([]any)); n != 3 {
		t.Errorf("egresses after create = %d, want 3", n)
	}
}

func TestServerRejectsBadInput(t *testing.T) {
	f := &fakeBackend{}
	egress, _ := f.AddEgress("US", testLink)
	sb, err := f.Create(context.Background(), "work-a", egress.ID, func(string) {})
	if err != nil {
		t.Fatal(err)
	}
	base := startTestServer(t, f)

	cases := []struct {
		name, method, path, body string
		status                   int
		want                     string
	}{
		{"empty name", "POST", "/api/sandboxes", `{"name":"  ","egress_id":"` + egress.ID + `"}`, 400, "名称不能为空"},
		{"no egress", "POST", "/api/sandboxes", `{"name":"a"}`, 400, "请选择一个出口"},
		{"unknown egress", "POST", "/api/sandboxes", `{"name":"a","egress_id":"cegr_missing"}`, 404, "出口不存在"},
		{"both egress kinds", "POST", "/api/sandboxes", `{"name":"a","egress_id":"x","node_link":"vless://"}`, 400, "只能选择一种"},
		{"invalid link on create", "POST", "/api/sandboxes", `{"name":"a","node_link":"ss://abc"}`, 400, "分享链接无效"},
		{"malformed json", "POST", "/api/sandboxes", `{"name":`, 400, "请求内容无效"},
		{"unknown field", "POST", "/api/sandboxes", `{"name":"a","bogus":1}`, 400, "请求内容无效"},
		{"empty link", "POST", "/api/egresses", `{"name":"x","node_link":""}`, 400, "分享链接不能为空"},
		{"invalid link", "POST", "/api/egresses", `{"node_link":"vless://u@host"}`, 400, "分享链接无效"},
		{"unknown sandbox start", "POST", "/api/sandboxes/sbx_missing/start", "{}", 404, "沙箱不存在"},
		{"unknown sandbox delete", "POST", "/api/sandboxes/sbx_missing/delete", "{}", 404, "沙箱不存在"},
		{"unknown sandbox ssh", "GET", "/api/sandboxes/sbx_missing/ssh", "", 404, "沙箱不存在"},
		{"unknown action", "POST", "/api/sandboxes/" + sb.ID + "/reboot", "{}", 404, "未知操作"},
		{"wrong content type", "POST", "/api/sandboxes/" + sb.ID + "/stop", `name=x`, 415, "application/json"},
		{"get on action", "GET", "/api/sandboxes/" + sb.ID + "/stop", "", 404, ""},
	}
	for _, c := range cases {
		req, err := http.NewRequest(c.method, base+c.path, strings.NewReader(c.body))
		if err != nil {
			t.Fatal(err)
		}
		if c.body != "" && c.name != "wrong content type" {
			req.Header.Set("Content-Type", "application/json")
		} else if c.name == "wrong content type" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var body map[string]any
		_ = json.NewDecoder(res.Body).Decode(&body)
		res.Body.Close()
		if res.StatusCode != c.status {
			t.Errorf("%s: status = %d, want %d (%v)", c.name, res.StatusCode, c.status, body)
			continue
		}
		if c.want != "" {
			wantError(t, body, c.want)
		}
	}
	if _, err := http.Get(base + "/api/sandboxes/" + sb.ID + "/ssh"); err != nil {
		t.Fatal(err)
	}
	res, body := jsonRequest(t, "GET", base+"/api/sandboxes/"+sb.ID+"/ssh", "")
	wantStatus(t, res, http.StatusOK)
	if body["port"] != float64(2222) {
		t.Errorf("ssh = %v", body)
	}
}

func TestServerRejectsForeignHost(t *testing.T) {
	base := startTestServer(t, &fakeBackend{})
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(base, "http://"))
	for host, want := range map[string]int{
		"evil.example:" + port:           http.StatusForbidden,
		"127.0.0.1:1":                    http.StatusForbidden,
		"127.0.0.1.evil.example:" + port: http.StatusForbidden,
		"[::1]:" + port:                  http.StatusForbidden,
		"127.0.0.1:" + port:              http.StatusOK,
		"LOCALHOST:" + port:              http.StatusOK,
	} {
		for _, path := range []string{"/", "/api/sandboxes"} {
			req, _ := http.NewRequest("GET", base+path, nil)
			req.Host = host
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if res.StatusCode != want {
				t.Errorf("Host %q GET %s: status = %d, want %d: %s", host, path, res.StatusCode, want, b)
			}
			if want == http.StatusForbidden && !strings.Contains(string(b), "回环") {
				t.Errorf("Host %q: body = %s", host, b)
			}
		}
	}
	// A cross-site form post is refused before it reaches the API.
	res, err := http.PostForm(base+"/api/egresses", url.Values{"node_link": {testLink}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("form post: status = %d, want 415", res.StatusCode)
	}
}

func TestServerReportsOperationFailures(t *testing.T) {
	// A failure before any output keeps the error's status.
	f := &fakeBackend{failWith: errors.New("wsl.exe: import failed")}
	egress, _ := f.AddEgress("US", testLink)
	f.failWith = nil
	sb, _ := f.Create(context.Background(), "work-a", egress.ID, func(string) {})
	f.failWith = errors.New("wsl.exe: import failed")
	base := startTestServer(t, f)
	res, body := jsonRequest(t, "POST", base+"/api/sandboxes/"+sb.ID+"/stop", "{}")
	wantStatus(t, res, http.StatusBadRequest)
	wantError(t, body, "操作失败")
	wantError(t, body, "wsl.exe: import failed")
	if strings.Contains(body["error"].(string), "goroutine") {
		t.Error("a stack trace leaked")
	}

	// A failure after progress was written ends the stream with ok:false.
	res, _ = jsonRequest(t, "POST", base+"/api/sandboxes/"+sb.ID+"/start", "{}")
	wantStatus(t, res, http.StatusOK)
	logs, final := readStream(t, res)
	if final["ok"] != false || len(logs) != 1 || !strings.Contains(final["error"].(string), "wsl.exe: import failed") {
		t.Fatalf("failed start: logs = %v, final = %v", logs, final)
	}

	// A failure the backend raises before any output keeps its own status.
	f.mu.Lock()
	f.failWith = nil
	f.mu.Unlock()
	res, body = jsonRequest(t, "POST", base+"/api/sandboxes/"+sb.ID+"/browser", "{}")
	wantStatus(t, res, http.StatusBadRequest)
	wantError(t, body, "not running")

	// The sandbox disappears between the check and the operation.
	f.mu.Lock()
	f.sandboxes = nil
	f.mu.Unlock()
	req, _ := http.NewRequest("POST", base+"/api/sandboxes/"+sb.ID+"/stop", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, res, http.StatusNotFound)
	res.Body.Close()
}

func TestServerCreateLinkFailureLeavesNoSandbox(t *testing.T) {
	f := &fakeBackend{}
	base := startTestServer(t, f)
	before, _ := f.List()
	res, body := jsonRequest(t, "POST", base+"/api/sandboxes", `{"name":"a","node_link":"not a link"}`)
	wantStatus(t, res, http.StatusBadRequest)
	wantError(t, body, "分享链接无效")
	after, _ := f.List()
	if len(after) != len(before) || len(f.egresses) != 0 {
		t.Errorf("a failed create left a sandbox or egress behind: %d %d", len(after), len(f.egresses))
	}
}

func TestServerSetup(t *testing.T) {
	f := newFakeBackend(t)
	base := startTestServer(t, f)
	t.Setenv("LEE_SANDBOX_ROOTFS", "")
	t.Setenv("LEE_SANDBOX_SINGBOX", "")
	t.Setenv("LEE_SANDBOX_GUESTD", "")
	res, body := jsonRequest(t, "GET", base+"/api/setup", "")
	var err error
	wantStatus(t, res, http.StatusOK)
	setup, _ := body["setup"].(map[string]any)
	if setup["ready"] != false {
		t.Errorf("a fresh data root reports ready: %v", setup)
	}
	items, _ := setup["items"].([]any)
	if len(items) != 4 {
		t.Fatalf("items = %d, want 4", len(items))
	}
	keys := []string{}
	for _, it := range items {
		m := it.(map[string]any)
		keys = append(keys, m["key"].(string))
		if m["present"] != false || m["path"] != "" || m["target"] == "" {
			t.Errorf("item = %v", m)
		}
	}
	if strings.Join(keys, ",") != "rootfs,sing_box,guest_agent,browser_engine" {
		t.Errorf("keys = %v", keys)
	}

	// A wrong source is refused before anything is copied.
	bogus := filepath.Join(t.TempDir(), "rootfs.tar")
	if err := os.WriteFile(bogus, []byte("not a tar"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, body = jsonRequest(t, "POST", base+"/api/setup", `{"rootfs":`+jsonString(bogus)+`}`)
	wantStatus(t, res, http.StatusBadRequest)
	wantError(t, body, "设置失败")
	if entries, _ := os.ReadDir(f.paths.RootfsDir()); len(entries) != 0 {
		t.Errorf("a refused request still wrote %v", entries)
	}
	res, body = jsonRequest(t, "POST", base+"/api/setup", `{"use_code_sandbox":true}`)
	wantStatus(t, res, http.StatusBadRequest)
	wantError(t, body, "本机组件")
	res, _ = jsonRequest(t, "POST", base+"/api/setup", `{"bogus":1}`)
	wantStatus(t, res, http.StatusBadRequest)
	req, _ := http.NewRequest("POST", base+"/api/setup", strings.NewReader("rootfs=x"))
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	wantStatus(t, res, http.StatusUnsupportedMediaType)
	res.Body.Close()

	// A valid rootfs and proxy core are installed and reported.
	tar := filepath.Join(t.TempDir(), "rootfs-linux-amd64.tar")
	if err := os.WriteFile(tar, tarBytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	singbox := filepath.Join(t.TempDir(), "sing-box-windows-amd64.exe")
	if err := os.WriteFile(singbox, []byte("MZ\x00\x00fake"), 0o644); err != nil {
		t.Fatal(err)
	}
	guestd := filepath.Join(t.TempDir(), "guestd-linux-amd64")
	if err := os.WriteFile(guestd, []byte("\x7fELFfake"), 0o755); err != nil {
		t.Fatal(err)
	}
	res, body = jsonRequest(t, "POST", base+"/api/setup", fmt.Sprintf(`{"rootfs":%s,"sing_box":%s,"guest_agent":%s}`,
		jsonString(tar), jsonString(singbox), jsonString(guestd)))
	wantStatus(t, res, http.StatusOK)
	setup, _ = body["setup"].(map[string]any)
	if setup["ready"] != true {
		t.Errorf("base setup should be ready without the optional browser: %v", setup)
	}
	missing, _ := setup["missing"].([]any)
	if len(missing) != 1 || missing[0] != "browser_engine" {
		t.Errorf("missing = %v", missing)
	}
	for _, want := range []string{
		filepath.Join(f.paths.RootfsDir(), "rootfs-linux-amd64.tar"),
		filepath.Join(f.paths.HostToolsDir(), "sing-box.exe"),
		f.paths.GuestAgentPath(),
	} {
		if !fileExists(want) {
			t.Errorf("%s was not installed", want)
		}
	}
	if _, err := f.paths.Rootfs(); err != nil {
		t.Errorf("Rootfs after setup: %v", err)
	}
	if core, err := ProxyCore(f.paths); err != nil || !strings.HasSuffix(core, "sing-box.exe") {
		t.Errorf("ProxyCore after setup = %q, %v", core, err)
	}
	if path, err := f.paths.GuestAgent(); err != nil || path != f.paths.GuestAgentPath() {
		t.Errorf("GuestAgent after setup = %q, %v", path, err)
	}

	// A browser engine folder becomes browser-engines/fingerprint-chromium/<version>.
	engine := filepath.Join(installTestEngine(t, filepath.Join(t.TempDir(), "engine"), "148.0.7778.215"), "148.0.7778.215")
	res, body = jsonRequest(t, "POST", base+"/api/setup", `{"browser_engine":`+jsonString(engine)+`}`)
	wantStatus(t, res, http.StatusOK)
	setup, _ = body["setup"].(map[string]any)
	if setup["ready"] != true {
		t.Errorf("setup after everything = %v", setup)
	}
	if eng, err := FindEngine(f.paths); err != nil || eng.Version != "148.0.7778.215" {
		t.Errorf("FindEngine = %v, %v", eng, err)
	}

	// Focus is a no-op without a window and calls the hook with one.
	res, _ = jsonRequest(t, "POST", base+"/api/focus", "{}")
	wantStatus(t, res, http.StatusOK)
	if f.focused != 0 {
		t.Errorf("focused without a hook: %d", f.focused)
	}
	srv := NewServer(f)
	srv.Focus = func() { f.focused++ }
	rec := httptest.NewRecorder()
	srv.focus(rec, httptest.NewRequest("POST", "/api/focus", nil))
	if rec.Code != http.StatusOK || f.focused != 1 {
		t.Errorf("focus with a hook: status %d, focused %d", rec.Code, f.focused)
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// tarBytes is a minimal but complete rootfs tar: it has the /bin/sh and
// /etc/passwd entries that CheckSetup looks for.
func tarBytes() []byte {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range []struct {
		name string
		body string
	}{
		{"bin/sh", "\x7fELF"},
		{"etc/passwd", "root:x:0:0:root:/root:/bin/sh\n"},
	} {
		_ = tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o755, Size: int64(len(e.body))})
		_, _ = tw.Write([]byte(e.body))
	}
	_ = tw.Close()
	return buf.Bytes()
}

// installTestEngine writes a chrome.exe under dir/<version>/bin and returns dir.
func installTestEngine(t *testing.T, dir, version string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, version, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, version, "bin", "chrome.exe"), []byte("MZchrome"), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestServerListenAndServeChoosesFreePort(t *testing.T) {
	srv := NewServer(&fakeBackend{})
	srv.SetToken("")
	urls := make(chan string, 1)
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe(0, func(url string) { urls <- url }) }()
	var url string
	select {
	case url = <-urls:
	case <-time.After(5 * time.Second):
		t.Fatal("ListenAndServe did not report its URL")
	}
	if !strings.HasPrefix(url, "http://127.0.0.1:") {
		t.Fatalf("url = %q", url)
	}
	res, err := http.Get(url + "/api/egresses")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Errorf("status = %d", res.StatusCode)
	}
	// The same port cannot be taken twice.
	if _, err := net.Listen("tcp", strings.TrimPrefix(url, "http://")); err == nil {
		t.Error("the listener is not bound to the reported port")
	}
	select {
	case err := <-errc:
		t.Fatalf("ListenAndServe returned early: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
}
