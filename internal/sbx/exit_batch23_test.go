package sbx

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestExitBatch23TranslatedTimeout(t *testing.T) {
	for lang, want := range map[string]string{
		"zh-CN": "请求超时（${Math.ceil(budget / 1000)} 秒）",
		"en-US": "Request timed out after ${Math.ceil(budget / 1000)} seconds.",
	} {
		src, err := workspaceAsset("app.js", lang)
		if err != nil || !strings.Contains(string(src), want) {
			t.Fatalf("timeout rendering for %s: %v", lang, err)
		}
	}
}

func TestExitBatch23Deadlines(t *testing.T) {
	for n, seconds := range map[int]int{0: 120, 1: 120, 2: 120, 3: 155, 4: 155, 5: 230, 15: 605} {
		if d := exitBatchBudget(n); d != time.Duration(seconds)*time.Second {
			t.Fatalf("batch %d got %v", n, d)
		}
	}
}

func TestExitBatch23InterruptedSnapshot(t *testing.T) {
	svc := rc7TestService(t)
	rc7SetHooks(t, svc)
	sb := rc7RunningSandbox(t, svc, "rc7-sbx-0231")
	rc7DesktopRunningHook = func(*Service, string) bool { return false }
	rc7BrowserExitHook = func(context.Context, *Service, *Sandbox) ExitIPInfo {
		return ExitIPInfo{OK: true, IP: "192.0.2.41", Source: "sandbox-strict", CheckedAt: now()}
	}
	old, err := svc.CheckSandboxExitNow(t.Context(), sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	rc7RunningSandbox(t, svc, "rc7-sbx-0232")
	rc7RunningSandbox(t, svc, "rc7-sbx-0233")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/exit-monitor/check", nil)
	rec := httptest.NewRecorder()
	NewServer(svc).checkExitMonitor(rec, req)
	var data struct {
		Partial bool
		Report  ExitMonitorReport
	}
	if rec.Code < 400 || json.Unmarshal(rec.Body.Bytes(), &data) != nil || !data.Partial {
		t.Fatalf("interrupted report not flagged: %d", rec.Code)
	}
	entry := data.Report.BySandbox[sb.ID]
	if entry.CheckedAt == "" || entry.CheckedAt != old.BySandbox[sb.ID].CheckedAt || entry.Surfaces["browser"].IP != "192.0.2.41" {
		t.Fatal("prior observations lost or presented with a new timestamp")
	}
}
