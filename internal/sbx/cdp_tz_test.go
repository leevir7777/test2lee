package sbx

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func findTestBrowser() string {
	if p := os.Getenv("LEE_SANDBOX_TEST_BROWSER"); filepath.IsAbs(p) {
		return browserBinary(p)
	}
	for _, p := range []string{
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
	} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func TestApplyBrowserTimezoneRealBrowser(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows only")
	}
	bin := findTestBrowser()
	if bin == "" {
		t.Skip("no Chromium browser installed")
	}
	port, err := FreePort()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cmd := exec.Command(bin, "--headless=new", "--disable-gpu", "--no-first-run",
		"--remote-debugging-port="+strconv.Itoa(port), "--user-data-dir="+filepath.Join(dir, "profile"), "about:blank")
	cmd.SysProcAttr = hideWindow()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() }()

	deadline := time.Now().Add(15 * time.Second)
	for {
		resp, err := http.Get("http://127.0.0.1:" + strconv.Itoa(port) + "/json/version")
		if err == nil {
			resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("browser debug port did not open")
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err := ApplyBrowserTimezone(Ports{Debug: port}, "Asia/Tokyo"); err != nil {
		t.Fatalf("ApplyBrowserTimezone: %v", err)
	}
	// 新开的标签页也必须被覆盖（auto-attach）。
	time.Sleep(500 * time.Millisecond)
	if resp, err := http.Post("http://127.0.0.1:"+strconv.Itoa(port)+"/json/new?about:blank", "", nil); err == nil {
		resp.Body.Close()
	}
	time.Sleep(800 * time.Millisecond)

	tabs := []struct {
		Type string `json:"type"`
		WS   string `json:"webSocketDebuggerUrl"`
	}{}
	resp, err := http.Get("http://127.0.0.1:" + strconv.Itoa(port) + "/json/list")
	if err != nil {
		t.Fatal(err)
	}
	_ = json.NewDecoder(resp.Body).Decode(&tabs)
	resp.Body.Close()
	pages := 0
	for _, tab := range tabs {
		if tab.Type != "page" || tab.WS == "" {
			continue
		}
		pages++
		ws, _, err := websocket.DefaultDialer.Dial(tab.WS, nil)
		if err != nil {
			t.Fatalf("dial page: %v", err)
		}
		_ = ws.WriteJSON(map[string]any{"id": 1, "method": "Runtime.evaluate", "params": map[string]any{
			"expression":    "Intl.DateTimeFormat().resolvedOptions().timeZone + '|' + new Date().getTimezoneOffset()",
			"returnByValue": true,
		}})
		_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
		var msg struct {
			Result struct {
				Result struct {
					Value string `json:"value"`
				} `json:"result"`
			} `json:"result"`
		}
		for {
			if err := ws.ReadJSON(&msg); err != nil {
				t.Fatalf("evaluate timezone: %v", err)
			}
			if msg.Result.Result.Value != "" {
				break
			}
		}
		ws.Close()
		got := msg.Result.Result.Value
		if got != "Asia/Tokyo|-540" {
			t.Errorf("page timezone = %q, want Asia/Tokyo|-540", got)
		}
	}
	if pages == 0 {
		t.Fatal("no page targets found")
	}
}
