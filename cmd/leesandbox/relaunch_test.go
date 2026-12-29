package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRelaunchNotice(t *testing.T) {
	index, e := os.ReadFile("../../internal/sbx/web/index.html")
	if e != nil {
		t.Fatal(e)
	}
	page := func(v string) string { return strings.ReplaceAll(string(index), "{{VERSION}}", v) }
	const older, newer = "0.2.34-test.43", "0.2.34-test.45"
	for _, tc := range []struct {
		old, new string
		warn     bool
	}{
		{older, newer, true}, {newer, newer, false}, {newer, older, false},
		{"0.2.34-test.9", "0.2.34-test.10", true},
		{newer, "0.2.34", true}, {"0.2.34", newer, false},
		{newer, newer + "+local", false}, {older, "", false},
		{"0.2.34-test.01", newer, false}, {"0.1.0-foo", newer, false},
		{"0.1.0-test.1\r\nspoof", newer, false}, {"0.1.0<img>", newer, false},
	} {
		got := olderWorkbenchNotice(page(tc.old), tc.new)
		if (got != "") != tc.warn {
			t.Fatalf("old=%q new=%q unexpected notice", tc.old, tc.new)
		}
	}
	if olderWorkbenchNotice(`<span class="brand-version" id="brand-version">v0.2.34-test.70</span>`, "0.5.0") == "" {
		t.Fatal("missing upgrade notice for legacy version label")
	}
	zh := olderWorkbenchNotice(page(older), newer)
	en := olderWorkbenchNotice(strings.Replace(page(older), `<html lang="zh-CN">`, `<html lang="en-US">`, 1), newer)
	if !strings.Contains(zh, older) || !strings.Contains(zh, newer) || !strings.Contains(zh, "退出当前工作台") || !strings.Contains(en, "Close the current workbench") {
		t.Fatal("incomplete relaunch instructions")
	}
	if olderWorkbenchNotice(page(older)+page(older), newer) != "" {
		t.Fatal("accepted ambiguous response")
	}
}

func TestRelaunchTarget(t *testing.T) {
	const base = "http://127.0.0.1:43210"
	for _, bad := range []string{
		"", "http://example.invalid:43210/", "http://localhost:43210/",
		"http://127.0.0.1:0", "http://127.0.0.1:99999", "http://x@127.0.0.1:43210/",
		"https://127.0.0.1:43210/", "http://127.0.0.1:43210@elsewhere.invalid/",
		base + "/other", base + "?token=abc", base + "/#token=abc&token=def", base + "/#token=abc%0A",
	} {
		if addr, _ := focusTarget(bad); addr != "" {
			t.Fatalf("accepted invalid record %q", bad)
		}
	}
	if addr, token := focusTarget(base + "/#focus=" + strings.Repeat("a", 64)); addr != base || token != strings.Repeat("a", 64) {
		t.Fatal("failed to read focus-only lock")
	}
	if addr, token := focusTarget(base); addr != base || token != "" {
		t.Fatal("legacy focus rejected")
	}
}

// Loopback fixture only. No actual workbench, UI or worker is started.
func TestRelaunchFocus(t *testing.T) {
	const token = "abcdef1234567890"
	for _, tc := range []struct {
		name, version string
		reads         int32
		warn          bool
	}{
		{"older", "0.2.34-test.43", 1, true},
		{"same", "0.2.34-test.45", 1, false},
		{"newer", "0.2.34-test.46", 1, false},
		{"bad-focus", "0.2.34-test.43", 0, false},
		{"no-redirect", "0.2.34-test.43", 0, false},
		{"oversize", "0.2.34-test.43", 1, false},
		{"unattended", "0.2.34-test.43", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var focused, read atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/api/focus":
					if r.Method != http.MethodPost || r.Header.Get("X-Lee-Token") != token || r.Header.Get("Content-Type") != "application/json" {
						t.Error("missing focus credentials")
					}
					focused.Add(1)
					if tc.name == "bad-focus" {
						w.WriteHeader(403)
						return
					}
					if tc.name == "no-redirect" {
						http.Redirect(w, r, "/redirect", 307)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					io.WriteString(w, `{"ok":true}`)
				case "/":
					if focused.Load() != 1 || r.Method != http.MethodGet || r.Header.Get("X-Lee-Token") != "" {
						t.Error("version read before focus or token forwarded")
					}
					read.Add(1)
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					io.WriteString(w, `<span class="brand-version" id="brand-version">v`+tc.version+`</span>`)
					if tc.name == "oversize" {
						io.WriteString(w, strings.Repeat("x", 65<<10))
					}
				default:
					t.Error("unexpected redirect or endpoint")
				}
			}))
			defer srv.Close()
			next := "0.2.34-test.45"
			if tc.name == "unattended" {
				next = ""
			}
			got := focusRunning(srv.URL+"/#token="+token, next)
			if focused.Load() != 1 || read.Load() != tc.reads || (got != "") != tc.warn {
				t.Fatal("incorrect focus or notice behavior")
			}
		})
	}
}
