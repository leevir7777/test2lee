package sbx

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRC7ExitMonitorEnabledReflectsRunning(t *testing.T) {
	svc := rc7TestService(t)
	rc7SetHooks(t, svc)
	ctx, cancel := context.WithCancel(context.Background())
	svc.StartExitMonitor(ctx, 3*time.Minute)
	deadline := time.Now().Add(2 * time.Second)
	for !svc.GetExitMonitorReport().Enabled && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !svc.GetExitMonitorReport().Enabled {
		t.Fatal("exit monitor should report enabled=true while running")
	}
	cancel()
	deadline = time.Now().Add(2 * time.Second)
	for svc.GetExitMonitorReport().Enabled && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if svc.GetExitMonitorReport().Enabled {
		t.Fatal("exit monitor should report enabled=false after context cancellation")
	}
}

func TestRC7ExitMonitorConfigAPI(t *testing.T) {
	svc := rc7TestService(t)
	srv := NewServer(svc)
	srv.SetToken("rc7-token")
	h := srv.buildHandler()

	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/exit-monitor/config", strings.NewReader(body))
		req.Host = "127.0.0.1:" + strconv.Itoa(srv.port)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Lee-Token", "rc7-token")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if rec := post(`{"interval_sec":300}`); rec.Code != http.StatusOK {
		t.Fatalf("valid config status=%d body=%s", rec.Code, rec.Body.String())
	} else {
		var report ExitMonitorReport
		if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		if report.IntervalSec != 300 {
			t.Fatalf("response interval=%d want 300", report.IntervalSec)
		}
	}
	if got := svc.ExitCheckIntervalSec(); got != 300 {
		t.Fatalf("persisted interval=%d want 300", got)
	}
	if rec := post(`{"minutes":10}`); rec.Code != http.StatusOK {
		t.Fatalf("minutes config status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := svc.ExitCheckIntervalSec(); got != 600 {
		t.Fatalf("persisted interval=%d want 600", got)
	}
	for _, bad := range []string{`{"interval_sec":30}`, `{"interval_sec":7200}`, `{"interval_sec":0}`, `not json`} {
		if rec := post(bad); rec.Code != http.StatusBadRequest {
			t.Fatalf("bad config %q status=%d want 400 body=%s", bad, rec.Code, rec.Body.String())
		}
	}
	if got := svc.ExitCheckIntervalSec(); got != 600 {
		t.Fatalf("bad config changed interval to %d", got)
	}
}
