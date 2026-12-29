package sbx

import (
	"errors"
	"slices"
	"testing"
)

func errorFrame47(target string) any {
	return map[string]any{"frameTree": map[string]any{"frame": map[string]string{
		"url": chromiumCheckErrorURL, "unreachableUrl": target,
	}}}
}

// Use the local CDP socket only. Two of five targets switch to the same
// error URL. Neither order nor that common URL identifies the failed page.
func TestBrowserCheck47ConcurrentTimeoutTabs(t *testing.T) {
	w, read, reply := checkFixture42(t, true)
	reports := make(chan browserPageEvent, 5)
	w.reports = reports
	var tabs []checkTab
	for i, id := range []string{"A", "B", "C", "D", "E"} {
		tabs = append(tabs, checkTab{"page", id, w.targets[i]})
		if i != 0 && i != 3 {
			w.attached[i] = id
			reports <- browserPageEvent{Index: i, Code: pageCommitted, ElapsedMS: 2001}
		}
	}
	if _, err := w.index(tabs); err != nil {
		t.Fatal(err)
	}
	tabs[0].URL, tabs[3].URL = chromiumCheckErrorURL, chromiumCheckErrorURL
	tabs[0], tabs[3] = tabs[3], tabs[0]
	list := func() { reply(read("Target.getTargets").ID, map[string]any{"targetInfos": tabs}) }
	frame := func(i int) {
		t.Helper()
		cmd := read("Page.getFrameTree")
		if cmd.SessionID != w.ids[i] {
			t.Fatalf("wrong frame session %s", cmd.SessionID)
		}
		reply(cmd.ID, errorFrame47(w.targets[i]))
	}
	doc := checkDocument{Origin: 1, Status: 200, Plain: true, IP: "203.0.113.17", Locale: "en-US", Zone: w.zone}
	good := func() {
		t.Helper()
		for range 3 {
			cmd := read("Runtime.evaluate")
			if cmd.SessionID != "B" && cmd.SessionID != "C" && cmd.SessionID != "E" {
				t.Fatalf("evaluated an error page: %s", cmd.SessionID)
			}
			reply(cmd.ID, map[string]any{"result": map[string]any{"value": doc}})
		}
	}
	done := make(chan error, 1)
	var docs []*checkDocument
	go func() {
		var err error
		docs, err = w.snapshot(t.Context())
		done <- err
	}()
	list()
	for _, i := range []int{3, 0} {
		cmd := read("Target.attachToTarget")
		if cmd.Params.TargetID != w.ids[i] {
			t.Fatal("failed target matched by list order")
		}
		reply(cmd.ID, map[string]string{"sessionId": w.ids[i]})
		frame(i)
		if i == 3 {
			// The worker channel lags the target list. A's event cannot
			// substitute for D's, and must not be dropped while waiting.
			reports <- browserPageEvent{Index: 0, Code: pageTimedOut, ElapsedMS: 30123}
			reports <- browserPageEvent{Index: 3, Code: pageTimedOut, ElapsedMS: 30034}
		}
	}
	good()
	if err := <-done; err != nil || docs[0] != nil || docs[3] != nil || !slices.Equal(w.timeoutCandidates(), []int{0, 3}) {
		t.Fatalf("lost simultaneous timeouts: %v", err)
	}

	go func() { done <- w.retryTimedOut(t.Context(), func() bool { return true }) }()
	list()
	frame(3)
	frame(0)
	var nav []int
	for _, i := range []int{0, 3} {
		frame(i)
		cmd := read("Page.navigate")
		if cmd.SessionID != w.ids[i] {
			t.Fatalf("retry on wrong session %s", cmd.SessionID)
		}
		nav = append(nav, cmd.ID)
	}
	// Both original error frames are still visible during the retry.
	list()
	frame(3)
	frame(0)
	good()
	second := read("Target.getTargets")
	for _, id := range nav {
		reply(id, map[string]string{"errorText": "net::ERR_TIMED_OUT"})
	}
	reply(second.ID, map[string]any{"targetInfos": tabs})
	frame(3)
	frame(0)
	good()
	if err := <-done; err != nil || len(w.timeoutCandidates()) != 0 || !w.retried[0] || !w.retried[3] {
		t.Fatalf("invalid second timeout: %v", err)
	}
	r := browserCheckSummary(ExitIPInfo{Source: "sandbox-strict", OK: true, IP: doc.IP}, docs, doc.Locale, doc.Zone)
	if err := w.applyDiagnostics(&r); err != nil || r.OK || r.Pages[0].FirstTimeoutMS != 30123 || r.Pages[3].FirstTimeoutMS != 30034 ||
		r.Pages[0].ErrorClass != "timeout" || r.Pages[3].ErrorClass != "timeout" {
		t.Fatalf("invalid failure evidence: %v", err)
	}
}

func TestBrowserCheck47RejectUnverifiedErrorTab(t *testing.T) {
	for _, name := range []string{"gone", "replacement", "duplicate", "redirect", "document", "status", "other-url", "tls", "committed", "zero-time", "closed-observer", "wrong-index"} {
		t.Run(name, func(t *testing.T) {
			w, read, reply := checkFixture42(t, false)
			reports := make(chan browserPageEvent)
			w.reports = reports
			w.ids[0], w.ids[1] = "A", "B"
			w.attached[0] = "A"
			w.events[0] = browserPageEvent{Index: 0, Code: pageTimedOut, ElapsedMS: 30123}
			tabs := []checkTab{{"page", "A", chromiumCheckErrorURL}, {"page", "B", w.targets[1]}}
			unreachable := w.targets[0]
			verify := true
			switch name {
			case "gone":
				tabs, verify = tabs[1:], false
			case "replacement":
				tabs[0].TargetID, verify = "new", false
			case "duplicate":
				tabs = append(tabs, checkTab{"page", "A", w.targets[0]})
			case "redirect":
				tabs[0].URL, verify = "https://example.invalid/", false
			case "document":
				w.first[0], verify = &checkDocument{Origin: 1}, false
			case "status":
				w.headers[0], verify = 403, false
			case "other-url":
				unreachable = w.targets[1]
			case "tls":
				w.events[0].Code = pageTLS
			case "committed":
				w.events[0].Code = pageCommitted
			case "zero-time":
				w.events[0].ElapsedMS = 0
			case "closed-observer":
				w.events[0] = browserPageEvent{}
				close(reports)
			case "wrong-index":
				w.events[0].Index = 1
			}
			done := make(chan error, 1)
			go func() {
				_, err := w.indexReadableTabs(t.Context(), tabs)
				done <- err
			}()
			if verify {
				reply(read("Page.getFrameTree").ID, errorFrame47(unreachable))
			}
			if err := <-done; !errors.Is(err, errCheckDocumentChanged) {
				t.Fatalf("unverified tab accepted: %v", err)
			}
		})
	}
}
