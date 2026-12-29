package sbx

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

type checkCommand42 struct {
	ID                int
	Method, SessionID string
	Params            struct{ TargetID string }
}

// Simulate the inspection socket only. No real pages are opened or fetched.
func checkFixture42(t *testing.T, extended bool) (*browserDocumentWatch, func(string) checkCommand42, func(int, any)) {
	t.Helper()
	sock := make(chan *websocket.Conn, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := websocket.Upgrader{}
		if c, err := up.Upgrade(w, r, nil); err == nil {
			sock <- c
		}
	}))
	t.Cleanup(server.Close)
	s, err := dialTZCDP("ws"+strings.TrimPrefix(server.URL, "http"), "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.close)
	c := <-sock
	t.Cleanup(func() { _ = c.Close() })
	read := func(method string) checkCommand42 {
		t.Helper()
		var cmd checkCommand42
		_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
		if err := c.ReadJSON(&cmd); err != nil || cmd.Method != method {
			t.Fatalf("expected %s, received %s, err=%v", method, cmd.Method, err)
		}
		return cmd
	}
	reply := func(id int, v any) {
		t.Helper()
		if err := c.WriteJSON(map[string]any{"id": id, "result": v}); err != nil {
			t.Fatal(err)
		}
	}
	return &browserDocumentWatch{session: s, targets: browserCheckTargets(extended), zone: "Asia/Tokyo"}, read, reply
}

func TestBrowserCheck42Concurrent(t *testing.T) {
	w, read, reply := checkFixture42(t, true)
	reports := make(chan browserPageEvent, 5)
	w.reports = reports
	w.expired = true
	// A: pending navigation even though its URL already shows up.
	// B: stuck inspector. C: good. D: proxy failure. E: blank document.
	var list []checkTab
	for i, id := range []string{"A", "B", "C", "D", "E"} {
		list = append(list, checkTab{"page", id, w.targets[i]})
		if i > 0 {
			code := pageCommitted
			if id == "D" {
				code = pageProxy
			}
			reports <- browserPageEvent{Index: i, Code: code, ElapsedMS: 100 + int64(i)}
		}
	}
	var docs []*checkDocument
	done := make(chan error, 1)
	go func() {
		var err error
		docs, err = w.snapshot(t.Context())
		done <- err
	}()
	reply(read("Target.getTargets").ID, map[string]any{"targetInfos": list})
	// Hold all replies until the three eligible requests arrive. Sequential
	// handling will time out and lose even the healthy page.
	var attach [3]checkCommand42
	for i := range attach {
		attach[i] = read("Target.attachToTarget")
	}
	for i := len(attach) - 1; i >= 0; i-- {
		reply(attach[i].ID, map[string]string{"sessionId": attach[i].Params.TargetID})
	}
	doc := checkDocument{Origin: 1, Status: 200, Plain: true, IP: "203.0.113.17", Locale: "en-US", Zone: w.zone}
	for range attach {
		cmd := read("Runtime.evaluate")
		switch cmd.SessionID {
		case "B":
			// Let its real per-command deadline expire.
		case "C":
			reply(cmd.ID, map[string]any{"result": map[string]any{"value": doc}})
		case "E":
			reply(cmd.ID, map[string]any{"result": map[string]any{"value": nil}})
		default:
			t.Fatal("read a pending or failed page")
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	check := browserCheckSummary(ExitIPInfo{OK: true, Source: "sandbox-strict", IP: doc.IP}, docs, doc.Locale, doc.Zone)
	if err := w.applyDiagnostics(&check); err != nil {
		t.Fatal(err)
	}
	if check.OK || check.Pages[2].State != "matched" || check.Pages[2].HTTP != 200 || check.Pages[3].NavigationMS != 103 {
		t.Fatal("cross-page contamination or missing HTTP evidence")
	}
	for i, want := range []string{"observation_timeout", "inspection_failed", "", "proxy_failed", "document_unavailable"} {
		if check.Pages[i].ErrorClass != want {
			t.Fatalf("page %d got %s want %s", i, check.Pages[i].ErrorClass, want)
		}
	}
}

func TestBrowserCheck42FreshOnly(t *testing.T) {
	w, read, reply := checkFixture42(t, false)
	w.attached = [5]string{"A", "B"}
	list := []checkTab{{"page", "A", w.targets[0]}, {"page", "B", w.targets[1]}}
	for step := range 3 {
		var docs []*checkDocument
		done := make(chan error, 1)
		go func() {
			var err error
			docs, err = w.snapshot(t.Context())
			done <- err
		}()
		reply(read("Target.getTargets").ID, map[string]any{"targetInfos": list})
		for range list {
			cmd := read("Runtime.evaluate")
			payload := map[string]any{}
			if cmd.SessionID == "A" {
				// A status-free placeholder must not pin a stale time origin.
				payload["value"] = checkDocument{Origin: 10 + float64(step), Status: []int{0, 200, 200}[step]}
			}
			// B returns no "value" at all, distinct from an explicit null.
			reply(cmd.ID, map[string]any{"result": payload})
		}
		err := <-done
		if step == 2 {
			if !errors.Is(err, errCheckDocumentChanged) {
				t.Fatal("changed origin was accepted")
			}
			continue
		}
		if err != nil || !w.inspecting[1] || w.inspecting[0] || (docs[0] != nil) != (step == 1) || (w.first[0] != nil) != (step == 1) {
			t.Fatal("invalid early pin or an unreadable result treated as a blank document")
		}
	}
}

func TestBrowserCheck42BrokenStream(t *testing.T) {
	for _, tail := range []string{"", "bad-json", `{"Index":0,"Code":1}`} {
		in := make(chan browserPageEvent, 2)
		readBrowserPageEvents(json.NewDecoder(strings.NewReader(`{"Index":0,"Code":3,"ElapsedMS":31000}`+tail)), 2, in)
		w := browserDocumentWatch{targets: browserCheckTargets(false), reports: in, expired: true}
		c := browserCheckSummary(ExitIPInfo{}, make([]*checkDocument, 2), "", "")
		if w.applyDiagnostics(&c) != nil || c.OK || c.Pages[0].ErrorClass != "timeout" || c.Pages[0].NavigationMS != 31000 || c.Pages[1].ErrorClass != "inspection_failed" {
			t.Fatal("lost a valid navigation or treated a broken stream as a timeout")
		}
	}
}
