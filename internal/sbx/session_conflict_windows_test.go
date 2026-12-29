//go:build windows

package sbx

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise two independently rendered copies of the real session editor.
// Only the temporary database handles session reads and writes.
func TestSessionEditorBrowser22(t *testing.T) {
	if os.Getenv("LEE_TEST_WORKSPACE_BROWSER") != "1" {
		t.Skip("opt-in renderer")
	}
	engine, err := FindEngine(Paths{Local: filepath.Join(os.Getenv("LOCALAPPDATA"), "LeeSandbox")})
	if err != nil || !strings.EqualFold(filepath.Base(filepath.Dir(engine.Exe)), "Lee-Chromium") || browserBinary(engine.Exe) == "" {
		t.Fatal("independent client required")
	}
	deny := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }))
	defer deny.Close()
	for _, lang := range []string{"zh-CN", "en-US"} {
		t.Run(lang, func(t *testing.T) {
			svc := newFeatureService(t)
			sb := newFeatureSandbox(t, svc, "")
			group, err := svc.CreateSessionGroup(sb.ID, "Before", "#123456")
			if err != nil {
				t.Fatal(err)
			}
			b := &workspace17Backend{fakeBackend: newFakeBackend(t)}
			b.english.Store(lang == "en-US")
			app := NewServer(b)
			app.SetToken("")
			srv := httptest.NewUnstartedServer(nil)
			app.port = srv.Listener.Addr().(*net.TCPAddr).Port
			assets := app.buildHandler()
			api := &Server{backend: svc}
			srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				p := r.URL.Path
				r.SetPathValue("id", sb.ID)
				switch p {
				case "/api/sandboxes/" + sb.ID + "/sessions":
					if r.Method == http.MethodPost {
						api.sessionAction(w, r)
					} else {
						api.getSandboxSessions(w, r)
					}
				case "/api/sandboxes/" + sb.ID + "/session-view":
					api.sessionViewHTTP(w, r)
				case "/api/prefs":
					writeJSON(w, 200, map[string]any{"prefs": b.Prefs()})
				default:
					if strings.HasPrefix(p, "/api/") && p != "/api/recovery" && p != "/api/sandboxes" && p != "/api/egresses" {
						writeJSON(w, 200, map[string]any{})
						return
					}
					assets.ServeHTTP(w, r)
				}
			})
			srv.Start()
			defer srv.Close()
			dir := t.TempDir()
			profile := filepath.Join(dir, "profile")
			target := srv.URL + "/"
			args := []string{"--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--user-data-dir=" + profile, "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0", "--proxy-server=" + deny.URL}
			page := startTempLeeBrowser(t, engine, dir, profile, args, target)
			defer page.close()
			run := func(expr string) string {
				t.Helper()
				var v string
				page.readPage(t, target, "String((()=>{"+expr+"})())", &v)
				return v
			}
			wait := func(label, expr string) {
				t.Helper()
				for until := time.Now().Add(6 * time.Second); time.Now().Before(until); time.Sleep(60 * time.Millisecond) {
					if run("return Boolean("+expr+")") == "true" {
						t.Log("PASS", label)
						return
					}
				}
				t.Fatalf("missing %s", label)
			}
			wait("renderer loaded", "typeof renderSessionsTab==='function' && document.readyState==='complete'")
			run("detail.sb={id:'" + sb.ID + "'}; for(const id of ['left22','right22']){const panel=document.createElement('section');panel.id=id;document.body.append(panel);renderSessionsTab(panel)};return true")
			const left = "document.querySelector('#left22 .line-row input[value=Before]')"
			const right = "document.querySelector('#right22 .line-row input[value=Before]')"
			wait("two independent editors", left+" && "+right)
			run(left + ".value='Latest';" + left + ".parentElement.querySelector('button').click();return true")
			wait("new name displayed", "document.querySelector('#left22 input[value=Latest]')")
			run(right + ".value='Draft';" + right + ".parentElement.querySelector('button').click();return true")
			const notice = "document.querySelector('#right22 [role=alert]')"
			warning := "其他窗口"
			if lang == "en-US" {
				warning = "Another window"
			}
			wait("localized conflict keeps draft", notice+"?.textContent.includes('"+warning+"') && "+right+".value==='Draft' && !"+right+".disabled && "+right+".parentElement.querySelector('button').disabled")
			run(notice + ".querySelector('button').click();return true")
			wait("manual refresh recovers latest name", "document.querySelector('#right22 input[value=Latest]')")
			got, err := svc.Store.getSessionGroup(sb.ID, group.ID)
			if err != nil || got.Name != "Latest" {
				t.Fatal("stale editor overwrote current name")
			}
		})
	}
}
