package sbx

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func restartTarget57() desktopRestartTarget {
	return desktopRestartTarget{
		Record: desktopStartRecord{Sandbox: "demo", PID: 101, CreatedMS: 9999, Language: "zh-CN", Timezone: "Asia/Shanghai", SOCKS: 42001, RouteKey: "private-old-route"},
		Name:   "测试沙箱", Created: "test-created", Exe: "private-path", Route: "private-new-route", Reason: "settings_changed",
	}
}

func TestDesktopRestart57Reasons(t *testing.T) {
	rec := restartTarget57().Record
	base := desktopLaunchSettings{lang: rec.Language, timezone: rec.Timezone, socks: rec.SOCKS, routeKey: rec.RouteKey}
	for _, tc := range []struct {
		name, want string
		edit       func(*desktopLaunchSettings)
	}{
		{"same", "", func(x *desktopLaunchSettings) {}},
		{"language", "settings_changed", func(x *desktopLaunchSettings) { x.lang = "en-US" }},
		{"time zone", "settings_changed", func(x *desktopLaunchSettings) { x.timezone = "Europe/London" }},
		{"port", "settings_changed", func(x *desktopLaunchSettings) { x.socks++ }},
		{"core replaced", "route_changed", func(x *desktopLaunchSettings) { x.routeKey = "replacement" }},
		{"language before route", "settings_changed", func(x *desktopLaunchSettings) { x.lang = "ja-JP"; x.routeKey = "other" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := base
			tc.edit(&l)
			if got := desktopRestartReason(rec, &l); got != tc.want {
				t.Fatal(got)
			}
		})
	}
}

func TestDesktopRestart57Record(t *testing.T) {
	s := newV030Service(t)
	rec := restartTarget57().Record
	if _, err := s.desktopRestartRecord("demo"); err == nil {
		t.Fatal("missing record")
	}
	for _, raw := range []string{"{}", "bad", jsonText(rec)} {
		if err := s.Store.SetSetting(desktopStartKey("other"), raw); err != nil {
			t.Fatal(err)
		}
		if _, err := s.desktopRestartRecord("other"); err == nil {
			t.Fatal("foreign or malformed record accepted")
		}
	}
	if err := s.rememberDesktopStart(rec.Sandbox, &desktopLaunchSettings{lang: rec.Language, timezone: rec.Timezone, socks: rec.SOCKS, routeKey: rec.RouteKey}, rec.PID, rec.CreatedMS); err != nil {
		t.Fatal(err)
	}
	if got, err := s.desktopRestartRecord("demo"); err != nil || got != rec {
		t.Fatal("record missing after open")
	}
}

func TestDesktopRestart57OneShot(t *testing.T) {
	s := newV030Service(t)
	target := restartTarget57()
	offer := func() string {
		var ask *desktopRestartRequiredError
		if !errors.As(s.offerDesktopRestart(target), &ask) || !validDesktopRestartToken(ask.Token) || strings.Contains(ask.Error(), ask.Token) {
			t.Fatal("invalid confirmation")
		}
		return ask.Token
	}
	first := offer()
	second := offer()
	if _, ok := s.takeDesktopRestart("demo", first); ok {
		t.Fatal("superseded confirmation")
	}
	if _, ok := s.takeDesktopRestart("other", second); ok {
		t.Fatal("different sandbox")
	}
	if _, ok := (&Service{}).takeDesktopRestart("demo", second); ok {
		t.Fatal("different workbench")
	}
	var wg sync.WaitGroup
	var winners atomic.Int32
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if g, ok := s.takeDesktopRestart("demo", second); ok {
				if g.Target != target {
					t.Error("binding changed")
				}
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatal("replayed restart")
	}
	next := offer()
	g := s.desktopRestarts["demo"]
	g.Until = time.Now().Add(-time.Second)
	s.desktopRestarts["demo"] = g
	if _, ok := s.takeDesktopRestart("demo", next); ok {
		t.Fatal("expired confirmation")
	}
}

type confirmBackend57 struct {
	*fakeBackend
	svc             *Service
	opens, restarts atomic.Int32
}

func (b *confirmBackend57) LaunchClaudeDesktop(ctx context.Context, id string, log func(string)) error {
	b.opens.Add(1)
	return b.svc.offerDesktopRestart(restartTarget57())
}
func (b *confirmBackend57) RestartClaudeDesktop(ctx context.Context, id, token string, log func(string)) error {
	if _, ok := b.svc.takeDesktopRestart(id, token); !ok {
		return errors.New("invalid confirmation")
	}
	b.restarts.Add(1)
	log("confirmed")
	return nil
}

func TestDesktopRestart57API(t *testing.T) {
	b := &confirmBackend57{fakeBackend: newFakeBackend(t), svc: newV030Service(t)}
	b.sandboxes = []*Sandbox{{ID: "demo"}, {ID: "other"}}
	root := startTestServer(t, b) + "/api/sandboxes/"
	post := func(id, body string) *http.Response {
		res, _ := jsonRequest(t, "POST", root+id+"/claude-desktop", body)
		return res
	}
	res := post("demo", "{}")
	wantStatus(t, res, http.StatusOK)
	logs, final := readStream(t, res)
	ask, ok := final["desktop_restart"].(map[string]any)
	if !ok || len(ask) != 4 || ask["sandbox_id"] != "demo" || ask["reason"] != "settings_changed" || ask["name"] != "测试沙箱" ||
		len(logs) != 0 || final["ok"] != true || strings.Contains(jsonText(final), "private-") || b.restarts.Load() != 0 {
		t.Fatal("unexpected prompt or side effect")
	}
	token, _ := ask["token"].(string)
	if !validDesktopRestartToken(token) {
		t.Fatal("token format")
	}
	for _, body := range []string{"{", jsonText(map[string]any{"force": true}), jsonText(map[string]any{"restart_token": ""}), jsonText(map[string]any{"restart_token": 123}), jsonText(map[string]any{"restart_token": strings.Repeat("Z", 64)}), "{} {}"} {
		wantStatus(t, post("demo", body), http.StatusBadRequest)
	}
	body := fmt.Sprintf("{\"restart_token\":%q}", token)
	wantStatus(t, post("other", body), http.StatusBadRequest)
	if b.opens.Load() != 1 || b.restarts.Load() != 0 {
		t.Fatal("malformed request reached launch")
	}
	logs, final = readStream(t, post("demo", body))
	if len(logs) != 1 || logs[0] != "confirmed" || final["ok"] != true || len(final) != 1 {
		t.Fatal("restart response")
	}
	wantStatus(t, post("demo", body), http.StatusBadRequest)
	if b.opens.Load() != 1 || b.restarts.Load() != 1 {
		t.Fatal("replay")
	}
}
