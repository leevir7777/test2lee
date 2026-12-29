//go:build windows

package sbx

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// Only the test profile owns the automatically allocated debugger endpoint.
// Its proxy serves the fixtures locally and rejects every other request.
func TestLeeBrowserTimezone20(t *testing.T) {
	if os.Getenv("LEE_QA_TZ20") != "1" {
		t.Skip("opt in with LEE_QA_TZ20=1")
	}
	engine, err := FindEngine(Paths{Local: filepath.Join(os.Getenv("LOCALAPPDATA"), "LeeSandbox")})
	if err != nil || !strings.EqualFold(filepath.Base(filepath.Dir(engine.Exe)), "Lee-Chromium") || browserBinary(engine.Exe) == "" {
		t.Fatal("independent Lee-Chromium required")
	}
	const origin = "http://lee-time.invalid/"
	const read = `[Intl.DateTimeFormat().resolvedOptions().timeZone, new Date("2024-01-15T12:00:00Z").getTimezoneOffset(), Intl.DateTimeFormat().resolvedOptions().locale].join("|")`
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || !strings.HasPrefix(r.URL.String(), origin+"page") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprintf(w, "<!doctype html><script>window.firstSnapshot=%s</script><body>offline</body>", read)
	}))
	defer proxy.Close()
	for _, mode := range []string{"native", "extensions"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			profile := filepath.Join(dir, "profile")
			const seed = "1210456"
			if err := ensureBrowserPreferences(profile, filepath.Join(dir, "Downloads"), "zh-CN,zh"); err != nil {
				t.Fatal("temporary preferences unavailable")
			}
			if mode == "extensions" {
				cfg := guardRuntimeConfigFor(seed, "zh_CN.UTF-8", "Asia/Shanghai", fingerprintDeviceForSeed(seed))
				if InstallExtensions(dir) != nil || writeGuardRuntimeConfig(filepath.Join(dir, "fingerprint-guard-extension"), cfg) != nil {
					t.Fatal("temporary extensions unavailable")
				}
			}
			args := []string{"--headless=new", "--disable-gpu"}
			for _, arg := range buildFingerprintArgs(dir, profile, 0, proxy.URL, seed, engine, "zh-CN", "zh-CN,zh", "Asia/Shanghai") {
				if !strings.HasPrefix(arg, "--") || arg == "--new-window" ||
					mode == "native" && (strings.HasPrefix(arg, "--load-extension=") || strings.HasPrefix(arg, "--disable-extensions-except=")) {
					continue
				}
				args = append(args, arg)
			}
			browser := startTempLeeBrowser(t, engine, dir, profile, args, origin+"page0")
			defer browser.close()
			snapshot := func(index int) (string, string) {
				t.Helper()
				var value [2]string
				browser.readPage(t, origin+"page"+strconv.Itoa(index), "[window.firstSnapshot || '',"+read+"]", &value)
				return value[0], value[1]
			}
			waitPage := func(index int, want string, fresh bool) {
				t.Helper()
				var first, current string
				for until := time.Now().Add(2 * time.Second); time.Now().Before(until); time.Sleep(120 * time.Millisecond) {
					first, current = snapshot(index)
					if first != "" && (current == want || want == "") {
						break
					}
				}
				t.Logf("page=%d first=%s current=%s want=%s", index, first, current, want)
				if first == "" || (want != "" && (current != want || fresh && first != want)) {
					t.Errorf("page %d override missing or late", index)
				}
			}
			waitPage(0, "", false)
			for i, tc := range []struct{ tz, lang, want string }{
				{"Asia/Tokyo", "ja-JP", "Asia/Tokyo|-540|ja-JP"},
				{"Europe/Berlin", "de-DE", "Europe/Berlin|-60|de-DE"},
			} {
				if err := ApplyBrowserOverrides(browser.ports, tc.tz, tc.lang); err != nil {
					t.Fatal("override call failed")
				}
				browser.newPage(t, origin+"page"+strconv.Itoa(i+1))
				for index := 0; index <= i+1; index++ {
					waitPage(index, tc.want, index == i+1)
				}
			}
		})
	}
}

// tempLeeBrowser controls only the process started with this test's temporary
// profile. A dynamic port and browser UUID must match DevToolsActivePort.
type tempLeeBrowser struct {
	cmd     *exec.Cmd
	done    chan struct{}
	control *websocket.Conn
	client  *http.Client
	ports   Ports
	addr    string
}

type tempLeePage struct {
	URL string
	WS  string `json:"webSocketDebuggerUrl"`
}

func startTempLeeBrowser(t *testing.T, engine *Engine, dir, profile string, args []string, initial string) *tempLeeBrowser {
	t.Helper()
	flags := browserFlagValues(args)
	if !sameBrowserProfilePath(flags["user-data-dir"], profile) || flags["remote-debugging-port"] != "0" ||
		flags["remote-debugging-address"] != "127.0.0.1" || !strings.HasPrefix(flags["proxy-server"], "http://127.0.0.1:") {
		t.Fatal("expected temporary profile, loopback debugger and local test proxy")
	}
	// The language test reuses its own profile across restarts. Never accept
	// a debugger address left behind by the preceding Chromium process.
	portFile := filepath.Join(profile, "DevToolsActivePort")
	if err := os.Remove(portFile); err != nil && !os.IsNotExist(err) {
		t.Fatal("cannot clear previous test debugger address")
	}
	b := &tempLeeBrowser{
		cmd:  exec.Command(engine.Exe, append(args, initial)...),
		done: make(chan struct{}),
		client: &http.Client{
			Timeout: 3 * time.Second, Transport: &http.Transport{},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	b.cmd.Dir = dir
	if err := b.cmd.Start(); err != nil {
		t.Fatalf("headless startup failed: %v", err)
	}
	go func() { _ = b.cmd.Wait(); close(b.done) }()
	dialer := websocket.Dialer{HandshakeTimeout: 3 * time.Second}
	for until := time.Now().Add(12 * time.Second); time.Now().Before(until); time.Sleep(80 * time.Millisecond) {
		select {
		case <-b.done:
			t.Fatal("test browser exited during startup")
		default:
		}
		raw, err := os.ReadFile(portFile)
		fields := strings.Fields(string(raw))
		if err != nil || len(fields) != 2 || !strings.HasPrefix(fields[1], "/devtools/browser/") {
			continue
		}
		b.ports.Debug, err = strconv.Atoi(fields[0])
		if err != nil || b.ports.Debug <= 0 || b.ports.Debug > 65535 {
			continue
		}
		b.addr = "127.0.0.1:" + fields[0]
		ws, err := browserWSURL(b.ports.Debug)
		if err == nil && ws == "ws://"+b.addr+fields[1] {
			b.control, _, _ = dialer.Dial(ws, nil)
			if b.control != nil {
				return b
			}
		}
	}
	b.close()
	t.Fatal("no matching debugger for temporary profile")
	return nil
}

func (b *tempLeeBrowser) close() {
	b.client.CloseIdleConnections()
	if b.control != nil {
		_ = b.control.SetWriteDeadline(time.Now().Add(time.Second))
		_ = b.control.WriteJSON(map[string]any{"id": 1, "method": "Browser.close"})
		_ = b.control.Close()
	}
	select {
	case <-b.done:
	case <-time.After(4 * time.Second):
		_ = b.cmd.Process.Kill()
		<-b.done
	}
}

func (b *tempLeeBrowser) call(t *testing.T, method, path string, dst any) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+b.addr+"/json/"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := b.client.Do(req)
	if err != nil {
		t.Fatal("test debugger request failed")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(dst) != nil {
		t.Fatal("invalid debugger response")
	}
}

func (b *tempLeeBrowser) newPage(t *testing.T, target string) {
	t.Helper()
	var created tempLeePage
	b.call(t, http.MethodPut, "new?"+target, &created)
	if !strings.HasPrefix(created.WS, "ws://"+b.addr+"/devtools/page/") {
		t.Fatal("unexpected test debugger page address")
	}
}

func (b *tempLeeBrowser) readPage(t *testing.T, target, expression string, dst any) {
	t.Helper()
	var tabs []tempLeePage
	b.call(t, http.MethodGet, "list", &tabs)
	for _, tab := range tabs {
		if tab.URL != target || !strings.HasPrefix(tab.WS, "ws://"+b.addr+"/devtools/page/") {
			continue
		}
		dialer := websocket.Dialer{HandshakeTimeout: 3 * time.Second}
		ws, _, err := dialer.Dial(tab.WS, nil)
		if err != nil {
			t.Fatal("unable to inspect temporary page")
		}
		defer ws.Close()
		_ = ws.SetReadDeadline(time.Now().Add(3 * time.Second))
		if ws.WriteJSON(map[string]any{"id": 1, "method": "Runtime.evaluate", "params": map[string]any{
			"expression": expression, "returnByValue": true,
		}}) != nil {
			t.Fatal("unable to evaluate page")
		}
		var msg struct {
			Result struct {
				Result struct{ Value json.RawMessage }
			}
		}
		if ws.ReadJSON(&msg) != nil || json.Unmarshal(msg.Result.Result.Value, dst) != nil {
			t.Fatal("unreadable temporary page")
		}
		return
	}
}
