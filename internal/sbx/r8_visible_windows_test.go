//go:build windows

package sbx

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Run against a disposable profile, not a user's current browser or a live site.
func TestLeeVisibleStandaloneWindows(t *testing.T) {
	if os.Getenv("LEE_VERIFY_WINDOWS") != "1" {
		t.Skip("visible standalone opt-in")
	}
	src := os.Getenv("LEE_SANDBOX_TEST_BROWSER")
	if browserBinary(src) == "" {
		t.Fatal("independent browser required")
	}
	s := newV030Service(t)
	sb := NewSandbox("visible-test")
	sb.FingerprintSeed = "1234"
	sb.Timezone = "Asia/Tokyo"
	sb.Locale = "en_US.UTF-8"
	r34must(t, s.Store.CreateSandbox(sb))
	r34must(t, installEngine(s.Paths, filepath.Dir(src), "148.0.7778.215"))
	engine, e := s.selectedEngine(sb)
	r34must(t, e)
	dir := s.Paths.BrowserDir(sb.ID)
	r34must(t, os.MkdirAll(dir, 0700))
	r34must(t, InstallExtensions(dir))

	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	r34must(t, e)
	defer ln.Close()
	p := &routeObserver{site: "<title>Lee Sandbox - local check</title>Lee Sandbox"}
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go p.accept(c)
		}
	}()
	dbg, e := FreePort()
	r34must(t, e)
	ports := Ports{BrowserSocks: ln.Addr().(*net.TCPAddr).Port, Debug: dbg}
	args, e := writeFingerprintWithGuard(s.Paths, sb, ports, engine, nil, nil, KernelClash)
	r34must(t, e)
	args = append(args[:len(args)-len(LaunchURLs)], "http://lee-check.invalid/route")
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	b, e := LaunchBrowser(ctx, engine, args, ports, dir)
	r34must(t, e)
	defer func() { b.Stop(); time.Sleep(750 * time.Millisecond) }()
	pid := b.cmd.Process.Pid
	if !sameBrowserProfilePath(processExecutablePath(pid), engine.Exe) || strings.Contains(rc7ProcessCommandLine(pid), "host-resolver-rules") {
		t.Fatal("unexpected process or warning switch")
	}
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{Proxy: nil}}
	defer client.CloseIdleConnections()
	check := func(blank bool) {
		t.Helper()
		for ctx.Err() == nil {
			res, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/json/list", dbg))
			if err == nil {
				var pages []struct{ Title, URL, Type string }
				err = json.NewDecoder(res.Body).Decode(&pages)
				res.Body.Close()
				seen, extra := false, false
				for _, pg := range pages {
					if pg.Type != "page" {
						continue
					}
					if strings.Contains(pg.Title, "Code Sandbox") || strings.Contains(pg.URL, "codesandbox-launcher") {
						t.Fatal("unexpected launch page")
					}
					if pg.URL == "http://lee-check.invalid/route" && strings.Contains(pg.Title, "Lee Sandbox") {
						seen = true
					}
					if pg.URL == "about:blank" {
						extra = true
					}
				}
				if err == nil && seen && (!blank || extra) && p.hit.Load() > 0 {
					return
				}
			}
			time.Sleep(time.Millisecond * 150)
		}
		t.Fatal("visible page verification failed")
	}
	check(false)
	// This browser and all pages were created for this test. Never attach
	// to a user-owned session or navigate any existing user tab.
	ws, err := browserWSURL(dbg)
	r34must(t, err)
	inspector, err := dialTZCDP(ws, "", "", "")
	r34must(t, err)
	defer inspector.close()
	fixture := tempLeeBrowser{addr: fmt.Sprintf("127.0.0.1:%d", dbg), client: client}
	const origin = "http://lee-check.invalid/route"
	const expr = `[localStorage.getItem("lee-window40"),navigator.language,Intl.DateTimeFormat().resolvedOptions().timeZone,globalThis.__LEE_FP__?.seed, navigator.hardwareConcurrency,screen.width,screen.height].join("|")`
	var expected string
	fixture.readPage(t, origin, `(localStorage.setItem("lee-window40","fixture"),`+expr+`)`, &expected)
	if !strings.HasPrefix(expected, "fixture|en-US|Asia/Tokyo|"+sb.FingerprintSeed+"|") {
		t.Fatal("unexpected sandbox profile on initial page")
	}
	for j := 1; j <= 2; j++ {
		r34must(t, s.openBrowserNewWindow(ctx, sb, ports, pid, nil))
		check(true)
		if debugPortOwnerPID(dbg) != pid || !browserLocaleReady(dir, pid, dbg) {
			t.Fatal("browser or locale owner changed")
		}
		var listing struct {
			TargetInfos []struct{ TargetID, Type, URL string }
		}
		r34must(t, json.Unmarshal(inspector.send("Target.getTargets", nil), &listing))
		ids := map[int]bool{}
		blank := ""
		for _, target := range listing.TargetInfos {
			if target.Type != "page" {
				continue
			}
			var v struct{ WindowID int }
			r34must(t, json.Unmarshal(inspector.send("Browser.getWindowForTarget", map[string]any{"targetId": target.TargetID}), &v))
			if v.WindowID == 0 || ids[v.WindowID] {
				t.Fatal("new tab instead of new browser window")
			}
			ids[v.WindowID] = true
			if target.URL == "about:blank" {
				blank = target.TargetID
			}
		}
		if len(ids) != j+1 || blank == "" {
			t.Fatalf("wanted %d windows, got %d", j+1, len(ids))
		}
		var attached struct{ SessionID string }
		r34must(t, json.Unmarshal(inspector.send("Target.attachToTarget", map[string]any{"targetId": blank, "flatten": true}), &attached))
		target := fmt.Sprintf("%s?page=%d", origin, j)
		if attached.SessionID == "" || inspector.sendSession(attached.SessionID, "Page.navigate", map[string]any{"url": target}) == nil {
			t.Fatal("fixture navigation failed")
		}
		inspector.send("Target.detachFromTarget", map[string]any{"sessionId": attached.SessionID})
		var got string
		for end := time.Now().Add(6 * time.Second); got != expected && time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			fixture.readPage(t, target, expr, &got)
		}
		if got != expected {
			t.Fatalf("profile mismatch in new window %d", j+1)
		}
		t.Logf("verified distinct native windows=%d, same browser PID, local storage, fingerprint seed, CPU, screen, language and timezone", len(ids))
	}
	check(false)
	var first string
	fixture.readPage(t, origin, expr, &first)
	if first != expected || p.hit.Load() < 3 {
		t.Fatal("first page changed or missing independent SOCKS requests")
	}
	if debugPortOwnerPID(dbg) != pid {
		t.Fatal("unexpected debug owner")
	}
	t.Log("visible primary and new window checked using Lee engine path, selected profile and SOCKS response, no third-party page or resolver warning flag")
}
