//go:build windows

package sbx

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Drive real localized UI assets through a fixture. The fixture never
// switches a user's route or contacts a public service.
func TestPoolBrowser21(t *testing.T) {
	if os.Getenv("LEE_TEST_WORKSPACE_BROWSER") != "1" {
		t.Skip("opt-in local renderer")
	}
	engine, err := FindEngine(Paths{Local: filepath.Join(os.Getenv("LOCALAPPDATA"), "LeeSandbox")})
	if err != nil || !strings.EqualFold(filepath.Base(filepath.Dir(engine.Exe)), "Lee-Chromium") || browserBinary(engine.Exe) == "" {
		t.Fatal("independent client required")
	}
	block := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }))
	defer block.Close()
	for _, lang := range []string{"zh-CN", "en-US"} {
		t.Run(lang, func(t *testing.T) {
			b := &workspace17Backend{fakeBackend: newFakeBackend(t)}
			b.english.Store(lang == "en-US")
			app := NewServer(b)
			app.SetToken("")
			srv := httptest.NewUnstartedServer(nil)
			app.port = srv.Listener.Addr().(*net.TCPAddr).Port
			assets := app.buildHandler()
			var gets, posts atomic.Int32
			srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				p := r.URL.Path
				if !strings.HasPrefix(p, "/api/") || p == "/api/recovery" || p == "/api/sandboxes" || p == "/api/egresses" {
					assets.ServeHTTP(w, r)
					return
				}
				var result any = map[string]any{}
				if p == "/api/prefs" {
					result = map[string]any{"prefs": b.Prefs()}
				}
				if strings.HasSuffix(p, "/nodes") {
					parts := strings.Split(p, "/")
					id := parts[len(parts)-2]
					report := NodesReport{SandboxID: id, Kernel: KernelClash, Running: true, Selected: "sample", Nodes: []Node{{Name: "sample", Active: true, Delay: -1}, {Name: "sample (2)", Delay: -1}}}
					if id == "fixtureB" {
						report.Kernel = KernelSingbox
					}
					if r.Method == http.MethodPost {
						posts.Add(1)
						time.Sleep(300 * time.Millisecond)
						report.Nodes[0].ProbeState = "ok"
						report.Nodes[0].Delay = 1275
						report.Nodes[1].ProbeState = "timeout"
					} else {
						gets.Add(1)
					}
					result = map[string]any{"nodes": report}
				}
				writeJSON(w, 200, result)
			})
			srv.Start()
			defer srv.Close()
			dir := t.TempDir()
			profile := filepath.Join(dir, "profile")
			args := []string{"--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--user-data-dir=" + profile, "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0", "--proxy-server=" + block.URL}
			target := srv.URL + "/"
			page := startTempLeeBrowser(t, engine, dir, profile, args, target)
			defer page.close()
			read := func(expr string) string {
				t.Helper()
				var v string
				page.readPage(t, target, "String((()=>{"+expr+"})())", &v)
				return v
			}
			wait := func(label, expr string) {
				t.Helper()
				for until := time.Now().Add(6 * time.Second); time.Now().Before(until); time.Sleep(80 * time.Millisecond) {
					if read("return Boolean("+expr+")") == "true" {
						t.Log("PASS", label)
						return
					}
				}
				t.Fatalf("missing %s GET=%d POST=%d", label, gets.Load(), posts.Load())
			}
			wait("localized workspace ready", "typeof renderNodesTab==='function' && document.readyState==='complete'")
			open := func(id string) {
				t.Helper()
				read("detailSeq++; detail.sb={id:'" + id + "'};detail.tab='nodes';renderDetail();return true")
				wait("two rows", "document.querySelectorAll('#detail-body .latency').length===2")
			}
			const action = "document.querySelector('#detail-body .detail-actions button')"
			const row = "document.querySelector('#detail-body .latency')"
			open("fixtureA")
			read(action + ".click();" + action + ".click();return true")
			wait("in-progress button disabled", action+".disabled")
			wait("measured value retained", row+".textContent==='1275 ms'")
			want := "检测超时"
			if lang == "en-US" {
				want = "Timed out"
			}
			wait("timeout distinguished from untested", "document.querySelectorAll('#detail-body .latency')[1].textContent==='"+want+"'")
			if gets.Load() != 1 || posts.Load() != 1 {
				t.Fatal("measurements discarded or duplicate test")
			}
			read(action + ".click();return true")
			open("fixtureB")
			time.Sleep(410 * time.Millisecond)
			if read("return "+row+".textContent") == "1275 ms" || posts.Load() != 2 {
				t.Fatal("late response crossed sandbox")
			}
			read(action + ".click();return true")
			wait("single-route result also visible", row+".textContent==='1275 ms'")
			if gets.Load() != 2 || posts.Load() != 3 {
				t.Fatal("unexpected extra operations")
			}
			t.Log("PASS stale response isolation, duplicate click prevention, no reload")
		})
	}
}
