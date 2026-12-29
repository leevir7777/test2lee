package main

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

func TestWebKitBoundSession(t *testing.T) {
	const origin = "http://127.0.0.1:52103"
	const page = origin + "/"
	token := strings.Repeat("ab", 32)
	s, e := newWebKitSession(page, origin, token)
	if e != nil {
		t.Fatal(e)
	}
	other, e := newWebKitSession(page, origin, token)
	if e != nil {
		t.Fatal(e)
	}
	if s.cookieName == other.cookieName || s.cookieValue == other.cookieValue || !regexp.MustCompile("^lee_[0-9a-f]{32}$").MatchString(s.cookieName) || !regexp.MustCompile("^[0-9a-f]{64}$").MatchString(s.cookieValue) {
		t.Fatal("per-session random cookie required")
	}
	if strings.Contains(s.rules, token) || strings.Contains(s.script, s.cookieValue) || strings.Contains(s.script, s.cookieName) || !strings.Contains(s.script, "window===window.top") || !strings.Contains(s.script, page) || !strings.Contains(s.script, token) {
		t.Fatal("session injection scope")
	}
	type rule struct {
		Trigger map[string]string
		Action  map[string]string
	}
	var rules []rule
	if err := json.Unmarshal([]byte(s.rules), &rules); err != nil {
		t.Fatal(err)
	}
	allowed := func(raw string) bool {
		blocked := false
		for _, r := range rules {
			if regexp.MustCompile(r.Trigger["url-filter"]).MatchString(raw) {
				blocked = r.Action["type"] == "block"
			}
		}
		return !blocked
	}
	for _, okURL := range []string{page, page + "api/prefs", page + "app.js", "blob:" + page + "test", "data:image/png;base64,a"} {
		if !allowed(okURL) {
			t.Fatalf("blocked asset %q", okURL)
		}
	}
	for _, bad := range []string{"http://127.0.0.1:52102/api", "http://127.0.0.1:521031/", "http://127x0x0x1:52103/", "http://127.0.0.1:52103@example.com/", "blob:http://127.0.0.1:56789/test", "http://localhost:52103/", "https://example.org/?q=" + page, "file:///test", "javascript:void(0)"} {
		if allowed(bad) {
			t.Fatalf("allowed %q", bad)
		}
	}
	for _, bad := range []string{"http://localhost:52103/", "http://127.0.0.1:0/", "http://127.0.0.1:52103/?q=1", page + "#fragment", page + "index.html", "https://127.0.0.1:52103/", "http://127.0.0.1:65536/", "http://127.0.0.1:052103/", "http://user@127.0.0.1:52103/"} {
		if _, err := newWebKitSession(bad, strings.TrimSuffix(bad, "/"), token); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
	for _, bad := range []string{"", token[:62], strings.Repeat("x", 64), strings.ToUpper(token)} {
		if _, err := newWebKitSession(page, origin, bad); err == nil {
			t.Fatal("accepted invalid credential")
		}
	}
	if _, err := newWebKitSession(page, origin+"0", token); err == nil {
		t.Fatal("origin mismatch")
	}
}
