package sbx

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestLiveBrowserCheck31(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	if os.Getenv("LEE_QA_PAGE31") != "1" || len(ids) != 2 || ids[0] == ids[1] {
		t.Skip("opt in with two running sandboxes")
	}
	s, e := OpenForCompletion()
	if e != nil {
		t.Fatal("reader")
	}
	defer s.Close()
	for i, id := range ids {
		t.Run([]string{"US", "JP"}[i], func(t *testing.T) {
			check, n := s.CheckBrowser, 2
			if os.Getenv("LEE_QA_EXTENDED33") == "1" {
				check, n = s.CheckBrowserExtended, 5
			}
			r, err := check(t.Context(), id)
			if err != nil {
				t.Fatalf("managed browser verification failed: %v", err)
			}
			t.Logf("matched=%t state=%s baseline=%t class=%s attempts=%d elapsed=%d", r.OK, r.State, r.BaselineOK, r.BaselineError, r.BaselineAttempts, r.ElapsedMS)
			for k, p := range r.Pages {
				t.Logf("page=%d state=%s http=%d first_ms=%d phase=%s class=%s navigation_ms=%d", k+1, p.State, p.HTTP, p.FirstMS, p.Phase, p.ErrorClass, p.NavigationMS)
				if p.Site == "" || p.State != "matched" || p.HTTP != 200 {
					t.Errorf("page %d incomplete", k+1)
				}
			}
			if !r.OK || len(r.Pages) != n {
				t.Errorf("missing full %d-page evidence", n)
			}
		})
	}
}

func TestBrowserCheck33FiveSitesRequired(t *testing.T) {
	base := ExitIPInfo{OK: true, IP: "203.0.113.17", Source: "sandbox-strict"}
	ok := &checkDocument{Status: 200, IP: base.IP, Plain: true, Locale: "en-US", Zone: "Asia/Tokyo"}
	docs := []*checkDocument{ok, ok, ok, ok, ok}
	check := func(d []*checkDocument, want string) {
		t.Helper()
		r := browserCheckSummary(base, d, ok.Locale, ok.Zone)
		if r.OK != (want == "matched") || r.State != want || len(r.Pages) != len(d) {
			t.Fatalf("unexpected summary: %+v", r)
		}
	}
	check(docs, "matched")
	check(docs[:4], "incomplete")
	check(nil, "incomplete")
	for i := range docs {
		docs[i] = nil
		check(docs, "incomplete")
		changed := *ok
		changed.IP = "203.0.113.18"
		docs[i] = &changed
		check(docs, "different")
		docs[i] = ok
	}
	base.Degraded = true
	check(docs, "incomplete")
}

func TestBrowserCheck31BothRequired(t *testing.T) {
	for _, name := range []string{"both", "timeout", "redirect", "not_plain", "403", "other", "missing_baseline", "stale", "mixed", "locale", "timezone", "private", "double_disagree", "trailing"} {
		t.Run(name, func(t *testing.T) {
			ip := "203.0.113.17"
			a := checkDocument{Status: 200, IP: ip, Plain: true, Locale: "en-US", Zone: "Asia/Tokyo"}
			b := a
			ds := []*checkDocument{&a, &b}
			base := ExitIPInfo{OK: true, IP: ip, Source: "sandbox-strict"}
			want := "incomplete"
			switch name {
			case "both":
				want = "matched"
			case "timeout":
				ds[1] = nil
			case "redirect":
				b.Status = 302
			case "not_plain":
				b.Plain = false
			case "403":
				b.Status = 403
			case "other":
				b.IP = "203.0.113.88"
				want = "different"
			case "missing_baseline":
				base.OK = false
			case "stale":
				base.Source = "egress"
			case "mixed":
				b.IP = "2001:db8::4"
				want = "mixed_family"
			case "locale":
				b.Locale = "zh-CN"
			case "timezone":
				b.Zone = "Asia/Shanghai"
			case "private":
				a.IP = "192.168.0.2"
			case "double_disagree":
				base.OK = false
				b.IP = "203.0.113.88"
				want = "different"
			case "trailing":
				b.IP += "\nother"
			}
			r := browserCheckSummary(base, ds, "en-US", "Asia/Tokyo")
			if r.OK != (name == "both") || r.State != want {
				t.Fatalf("unexpected %v", r)
			}
			raw, _ := json.Marshal(r)
			if strings.Contains(string(raw), "203.") || strings.Contains(string(raw), "Tokyo") || strings.Contains(string(raw), "zh-CN") {
				t.Fatal("private diagnostic data")
			}
		})
	}
}

type checkBrowserBackend31 struct {
	*fakeBackend
	calls int
}

func (b *checkBrowserBackend31) CheckBrowser(ctx context.Context, id string) (BrowserCheck, error) {
	b.calls++
	return BrowserCheck{Engine: "demo", State: "incomplete"}, nil
}
func TestBrowserCheck31HTTP(t *testing.T) {
	b := &checkBrowserBackend31{fakeBackend: &fakeBackend{}}
	s := &Server{backend: b}
	for _, tc := range []struct {
		body string
		code int
	}{{"{}", 400}, {"broken", 400}, {`{"confirm":true}`, 200}} {
		req := httptest.NewRequest("POST", "/api/sandboxes/box/browser/check", strings.NewReader(tc.body))
		w := httptest.NewRecorder()
		s.checkBrowserPages(w, req)
		if w.Code != tc.code {
			t.Errorf("HTTP %d", w.Code)
		}
		if w.Code == http.StatusOK && !strings.Contains(w.Body.String(), `"ok":false`) {
			t.Error("incomplete report lost")
		}
	}
	if b.calls != 1 {
		t.Fatal("missing consent")
	}
}

func TestBrowserCheck31Snapshot(t *testing.T) {
	a := checkTab{"page", "p1", "first"}
	b := checkTab{"page", "p2", "second"}
	for name, list := range map[string][]checkTab{
		"closed": {b}, "redirected": {{"page", "p1", "elsewhere"}, b}, "duplicate": {a, a, b},
		"replaced": {{"page", "new", "first"}, b}, "stable": {b, a}, "same target": {a, {"page", "p1", "second"}},
	} {
		t.Run(name, func(t *testing.T) {
			w := browserDocumentWatch{targets: []string{"first", "second"}}
			if _, err := w.index([]checkTab{a}); err != nil {
				t.Fatal(err)
			}
			_, err := w.index(list)
			if (err == nil) != (name == "stable") {
				t.Fatalf("unexpected result %v", err)
			}
		})
	}
	w := browserDocumentWatch{}
	d := checkDocument{Origin: 10, IP: "1.1.1.1"}
	if w.observe(0, &d) != nil || w.observe(0, &d) != nil {
		t.Fatal("stable document rejected")
	}
	for _, other := range []checkDocument{{Origin: 10, IP: "8.8.8.8"}, {Origin: 11, IP: d.IP}, {IP: d.IP}} {
		if w.observe(0, &other) == nil {
			t.Fatal("document change missed")
		}
	}
}
func TestBrowserCheck31Zone(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node required for ICU")
	}
	for _, tz := range []string{"Etc/UTC", "UTC", "Africa/Abidjan", "invalid"} {
		script := `globalThis.location={href:"target"};globalThis.document={contentType:"text/plain",body:{textContent:"1.1.1.1"}};
globalThis.performance={getEntriesByType:()=>[{name:"target",responseStatus:200,redirectCount:0}],timeOrigin:1};if(!globalThis.navigator)globalThis.navigator={language:"en-US"};
console.log(JSON.stringify(` + checkDocumentExpression("target", tz) + `));`
		c := exec.Command(node, "-e", script)
		c.Env = append(os.Environ(), "TZ=UTC")
		out, err := c.Output()
		var doc checkDocument
		if err != nil || json.Unmarshal(out, &doc) != nil || (doc.Zone == tz) != (tz == "Etc/UTC" || tz == "UTC") {
			t.Fatalf("timezone %s: %v", tz, err)
		}
	}
}
