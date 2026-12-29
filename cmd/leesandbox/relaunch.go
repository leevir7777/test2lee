package main

import (
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

// The lock record is external input. Only the local workbench address and
// its per-launch token are valid, never credentials in a redirect or proxy.
func focusTarget(record string) (base, token string) {
	u, err := url.Parse(record)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.ForceQuery ||
		(u.EscapedPath() != "" && u.EscapedPath() != "/") {
		return "", ""
	}
	port, err := strconv.ParseUint(u.Port(), 10, 16)
	if err != nil || port == 0 || u.Host != "127.0.0.1:"+strconv.FormatUint(port, 10) {
		return "", ""
	}
	if u.Fragment != "" {
		q, e := url.ParseQuery(u.Fragment)
		if e != nil || len(q) != 1 {
			return "", ""
		}
		switch {
		case len(q["focus"]) == 1 && len(q.Get("focus")) == 64:
			token = q.Get("focus")
		case len(q["token"]) == 1:
			token = q.Get("token") // pre-0.2.61 lock record
		default:
			return "", ""
		}
		if !focusToken.MatchString(token) {
			return "", ""
		}
	}
	return "http://" + u.Host, token
}

var focusToken = regexp.MustCompile(`^[0-9a-f]{1,64}$`)

// Focus first. Older releases expose their actual BuildVersion in the
// static workbench header. Do not run the updater readiness checks just
// to identify a window. The version request carries no credentials.
func focusRunning(record, version string) string {
	base, token := focusTarget(record)
	if base == "" {
		return ""
	}
	client := &http.Client{
		Timeout:       3 * time.Second,
		Transport:     &http.Transport{DisableCompression: true, MaxResponseHeaderBytes: 16 << 10},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequest(http.MethodPost, base+"/api/focus", http.NoBody)
	if err != nil {
		return ""
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("X-Lee-Token", token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if version == "" || token == "" || resp.StatusCode != http.StatusOK {
		return ""
	}
	ok, err := io.ReadAll(io.LimitReader(resp.Body, 65))
	if err != nil || len(ok) > 64 || strings.TrimSpace(string(ok)) != `{"ok":true}` {
		return ""
	}
	client.Timeout = 750 * time.Millisecond
	page, err := client.Get(base + "/")
	if err != nil {
		return ""
	}
	defer page.Body.Close()
	if page.StatusCode != http.StatusOK || !strings.HasPrefix(page.Header.Get("Content-Type"), "text/html") {
		return ""
	}
	const maxPage = 64 << 10
	buf, err := io.ReadAll(io.LimitReader(page.Body, maxPage+1))
	if err != nil || len(buf) > maxPage {
		return ""
	}
	return olderWorkbenchNotice(string(buf), version)
}

// Never copy arbitrary markup, prerelease labels or metadata into a native
// window. Limit display to known Lee version forms and compare numerically.
var displayVersion = regexp.MustCompile(`^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}(-(test|rc|beta|alpha|dev)(\.[0-9]{1,8})?)?$`)

func olderWorkbenchNotice(page, version string) string {
	const marker = `<span class="brand-version" id="brand-version">v`
	if strings.Count(page, `id="brand-version"`) != 1 {
		return ""
	}
	_, tail, found := strings.Cut(page, marker)
	end := "</span>"
	if !found {
		_, tail, found = strings.Cut(page, `<button class="brand-version" id="brand-version" type="button">v`)
		end = "</button>"
	}
	raw, _, closed := strings.Cut(tail, end)
	if !found || !closed || !displayVersion.MatchString(raw) {
		return ""
	}
	running, e := sbx.ParseStrictSemVer(raw)
	next, err := sbx.ParseStrictSemVer(version)
	if e != nil || err != nil || !displayVersion.MatchString(next.String()) || next.Compare(running) <= 0 {
		return ""
	}
	if strings.Contains(page, `<html lang="en-US">`) {
		return "Lee Sandbox " + running.String() + " is still running.\r\nClose the current workbench and open the shortcut again to use " + next.String() + "."
	}
	return "正在使用 Lee Sandbox " + running.String() + "\r\n请先退出当前工作台，再打开快捷方式以使用 " + next.String() + "。"
}
