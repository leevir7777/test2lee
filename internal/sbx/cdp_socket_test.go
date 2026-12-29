package sbx

// WebSocket fixtures for older protocol tests only. Production never discovers a debugger URL.
import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

var (
	tzMu       sync.Mutex
	tzSessions = map[string]*tzCDP{}
)

// ApplyBrowserTimezone attaches to the browser on ports.Debug and overrides
// the timezone for all existing and future pages. Calling it again updates
// the timezone of the same browser. Failures are returned but harmless: the
// browser still works, only the timezone comes from Windows.
func ApplyBrowserTimezone(ports Ports, timezone string) error {
	// 只更新时区；已设置的 locale 由 ApplyBrowserOverrides 合并保留。
	return ApplyBrowserOverrides(ports, timezone, "")
}

// ApplyBrowserLocale 通过 CDP Emulation.setLocaleOverride 热更新浏览器语言，
// 与时区一起在不重启浏览器的情况下生效（R7-P1-08）。
func ApplyBrowserLocale(ports Ports, locale string) error {
	return ApplyBrowserOverrides(ports, "", locale)
}

// ApplyBrowserOverrides 同时覆盖时区与语言。传入空串的字段保持已有值；
// 已生效的字段不重复下发。失败返回错误但不阻断浏览器打开。
func ApplyBrowserOverrides(ports Ports, timezone, locale string) error {
	timezone = strings.TrimSpace(timezone)
	locale = strings.TrimSpace(locale)
	if ports.Debug <= 0 || (timezone == "" && locale == "") {
		return nil
	}
	if timezone != "" {
		if _, err := time.LoadLocation(timezone); err != nil {
			return fmt.Errorf("sbx: unknown timezone %q", timezone)
		}
	}
	key := fmt.Sprintf("dbg:%d", ports.Debug)

	// Retain the current browser session. Disconnecting an older DevTools
	// session after reconfiguration clears the new renderer settings.
	tzMu.Lock()
	s := tzSessions[key]
	if s != nil && !s.isClosed() {
		tzMu.Unlock()
		<-s.ready
		return s.update(timezone, locale)
	}
	tzMu.Unlock()
	wsURL, err := browserWSURL(ports.Debug)
	if err != nil {
		return err
	}
	fresh, err := dialTZCDP(wsURL, key, timezone, locale)
	if err != nil {
		return err
	}
	tzMu.Lock()
	if s = tzSessions[key]; s != nil && !s.isClosed() {
		tzMu.Unlock()
		fresh.close()
		<-s.ready
		return s.update(timezone, locale)
	}
	if fresh.isClosed() {
		tzMu.Unlock()
		return fmt.Errorf("sbx: browser closed")
	}
	fresh.ready = make(chan struct{})
	tzSessions[key] = fresh
	tzMu.Unlock()
	defer close(fresh.ready)
	if err := fresh.applyInitial(); err != nil {
		fresh.close()
		return err
	}
	return nil
}

func browserWSURL(debugPort int) (string, error) {
	client := &http.Client{Timeout: 1500 * time.Millisecond, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/json/version", debugPort))
	if err != nil {
		return "", fmt.Errorf("sbx: read browser debug endpoint: %w", err)
	}
	defer resp.Body.Close()
	var v struct {
		WS string `json:"webSocketDebuggerUrl"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&v); resp.StatusCode != 200 || err != nil || v.WS == "" {
		return "", fmt.Errorf("sbx: browser debug endpoint has no websocket url")
	}
	u, err := url.Parse(v.WS)
	if err != nil || u.Scheme != "ws" || u.Host != fmt.Sprintf("127.0.0.1:%d", debugPort) || u.User != nil || !strings.HasPrefix(u.Path, "/devtools/browser/") {
		return "", fmt.Errorf("sbx: invalid local browser endpoint")
	}
	return v.WS, nil
}

func dialTZCDP(wsURL, key, timezone, locale string) (*tzCDP, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dialer := websocket.Dialer{}
	ws, _, err := dialer.DialContext(ctx, wsURL, nil)
	if err != nil {
		return nil, fmt.Errorf("sbx: connect browser devtools: %w", err)
	}
	s := &tzCDP{ws: ws, done: make(chan struct{}), pages: make(map[string]*tzPage), pending: map[int]chan tzReply{}, key: key, tz: timezone, locale: locale}
	go s.readLoop()
	return s, nil
}
