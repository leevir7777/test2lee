package sbx

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type english17Backend struct {
	*fakeBackend
	prefs Prefs
}

func (b *english17Backend) Prefs() Prefs { return b.prefs }

func TestWorkspace17Language(t *testing.T) {
	for _, lang := range []string{"en-US", "zh-CN"} {
		t.Run(lang, func(t *testing.T) {
			b := &english17Backend{fakeBackend: &fakeBackend{}, prefs: Prefs{Language: lang}}
			base := startTestServer(t, b)
			get := func(path string) string {
				t.Helper()
				res, e := http.Get(base + path)
				if e != nil {
					t.Fatal(e)
				}
				defer res.Body.Close()
				data, e := io.ReadAll(res.Body)
				if e != nil || res.StatusCode != http.StatusOK {
					t.Fatal(path, res.StatusCode, e)
				}
				return string(data)
			}
			html := get("/")
			suffix := ""
			if lang == "en-US" {
				suffix = "?lang=en-US"
			}
			if !strings.Contains(html, `<html lang="`+lang+`">`) || strings.Contains(html, "{{VERSION}}") {
				t.Fatal("wrong page language or build")
			}
			if (lang == "en-US") != strings.Contains(html, "Lee Sandbox · Dashboard") {
				t.Fatal("dashboard title")
			}
			if lang == "en-US" && strings.ContainsAny(html, "新建沙箱工作台") {
				t.Fatal("untranslated markup")
			}
			node, e := exec.LookPath("node")
			if e != nil {
				t.Fatal("node required to validate the rendered workspace")
			}
			for _, asset := range []string{"app.js", "detail.js", "admin.js"} {
				if !strings.Contains(html, `src="/`+asset+suffix+`"`) {
					t.Fatal("mixed asset language", asset)
				}
				js := get("/" + asset + suffix)
				if lang == "en-US" {
					switch asset {
					case "admin.js":
						if !strings.Contains(js, "m.includes('身份')") || !strings.Contains(js, "location.reload()") {
							t.Fatal("localized diagnostics or save behavior")
						}
					case "app.js":
						if !strings.Contains(js, "Open browser") || !strings.Contains(js, "info.error.includes('探测中')") {
							t.Fatal("dashboard labels or server diagnostic changed")
						}
					case "detail.js":
						if !strings.Contains(js, "Overview") {
							t.Fatal("detail labels")
						}
					}
				}
				if dir := os.Getenv("LEE_QA_RENDER17"); dir != "" && lang == "en-US" {
					if e := os.WriteFile(filepath.Join(dir, asset), []byte(js), 0600); e != nil {
						t.Fatal(e)
					}
					if e := os.WriteFile(filepath.Join(dir, "index.html"), []byte(html), 0600); e != nil {
						t.Fatal(e)
					}
				}
				cmd := exec.Command(node, "--check", "-")
				cmd.Stdin = strings.NewReader(js)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("%s: %s", asset, out)
				}
			}
		})
	}
}

func TestRoute17SharedSequence(t *testing.T) {
	s := rc7TestService(t)
	rc7SetHooks(t, s)
	matchGuestExits28(s, "192.0.2.23")
	sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
	peer, err := OpenStore(filepath.Join(s.Paths.Local, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	ctx := context.Background()
	first, err := peer.nextMonitorOrder(ctx)
	if err != nil || first != 1 {
		t.Fatal("first writer", first, err)
	}
	// A system clock correction may put a previous probe years in the future.
	old := ExitMonitorReport{BySandbox: map[string]ExitSandboxReport{sb.ID: {SampleStarted: "2099-01-01T00:00:00Z", SampleOrder: first, CheckedLocale: sb.Locale, CheckedTimezone: sb.Timezone, EgressID: sb.CustomEgressID, IP: "192.0.2.22"}}}
	data, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if err = peer.SetSetting(exitMonitorStateKey, string(data)); err != nil {
		t.Fatal(err)
	}
	rc7DesktopRunningHook = func(*Service, string) bool { return false }
	rc7BrowserExitHook = func(context.Context, *Service, *Sandbox) ExitIPInfo { return ExitIPInfo{OK: true, IP: "192.0.2.23"} }
	if _, err = s.CheckSandboxExitNow(ctx, sb.ID); err != nil {
		t.Fatal(err)
	}
	latest := s.GetExitMonitorReport().BySandbox[sb.ID]
	if latest.SampleOrder != 2 || latest.IP != "192.0.2.23" {
		t.Fatalf("stale after clock correction: %d %q", latest.SampleOrder, latest.IP)
	}
	next, err := peer.nextMonitorOrder(ctx)
	if err != nil || next != 3 {
		t.Fatal("second connection", next, err)
	}
}
