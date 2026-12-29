package sbx

import (
	"errors"
	"slices"
	"testing"
)

func TestBrowserRetry44(t *testing.T) {
	fresh := func() *browserDocumentWatch {
		w := &browserDocumentWatch{targets: browserCheckTargets(false), reports: make(chan browserPageEvent)}
		w.ids[0], w.ids[1] = "A", "B"
		w.events[0] = browserPageEvent{Index: 0, Code: pageTimedOut, ElapsedMS: 30123}
		w.events[1] = browserPageEvent{Index: 1, Code: pageCommitted, ElapsedMS: 2401}
		return w
	}
	t.Run("eligible", func(t *testing.T) {
		w := fresh()
		if !slices.Equal(w.timeoutCandidates(), []int{0}) {
			t.Fatal("wrong candidates")
		}
		if !errors.Is(w.retryTimedOut(t.Context(), func() bool { return false }), errCheckDocumentChanged) {
			t.Fatal("lost ownership ignored")
		}
	})
	for code := pageCommitted; code <= pageObserver; code++ {
		if code == pageTimedOut {
			continue
		}
		w := fresh()
		w.events[0].Code = code
		if len(w.timeoutCandidates()) != 0 {
			t.Fatalf("retried non-timeout %d", code)
		}
	}
	for name, change := range map[string]func(*browserDocumentWatch){
		"prior-document":  func(w *browserDocumentWatch) { w.first[0] = &checkDocument{Origin: 1} },
		"received-status": func(w *browserDocumentWatch) { w.headers[0] = 403 },
		"lost-target":     func(w *browserDocumentWatch) { w.ids[0] = "" },
		"foreign-url":     func(w *browserDocumentWatch) { w.targets[0] = "https://example.invalid/" },
		"user-tab":        func(w *browserDocumentWatch) { w.reports = nil },
		"repeat":          func(w *browserDocumentWatch) { w.retried[0] = true },
		"observer":        func(w *browserDocumentWatch) { w.expired = true },
		"incomplete":      func(w *browserDocumentWatch) { w.events[1].Code = 0 },
		"certificate":     func(w *browserDocumentWatch) { w.events[1].Code = pageCertificate },
		"lost-inspection": func(w *browserDocumentWatch) { w.inspecting[0] = true },
	} {
		t.Run(name, func(t *testing.T) {
			w := fresh()
			change(w)
			if len(w.timeoutCandidates()) != 0 {
				t.Fatal("retried ineligible page")
			}
		})
	}
	t.Run("redirect", func(t *testing.T) {
		w, read, reply := checkFixture42(t, false)
		state := fresh()
		w.reports, w.ids, w.events = state.reports, state.ids, state.events
		done := make(chan error, 1)
		go func() { done <- w.retryTimedOut(t.Context(), func() bool { return true }) }()
		reply(read("Target.getTargets").ID, map[string]any{"targetInfos": []checkTab{{"page", "A", w.targets[0]}, {"page", "B", w.targets[1]}}})
		cmd := read("Target.attachToTarget")
		if cmd.Params.TargetID != "A" {
			t.Fatal("wrong tab")
		}
		reply(cmd.ID, map[string]any{"sessionId": "pinned"})
		reply(read("Page.getFrameTree").ID, map[string]any{"frameTree": map[string]any{"frame": map[string]string{"url": "chrome-error://chromewebdata/", "unreachableUrl": w.targets[1]}}})
		if err := <-done; err != nil || w.retried[0] {
			t.Fatalf("unexpected retry or error %v", err)
		}
	})
	t.Run("first-error-preserved", func(t *testing.T) {
		w := fresh()
		w.retried[0], w.firstTimeout[0] = true, w.events[0].ElapsedMS
		w.events[0] = browserPageEvent{Index: 0, Code: pageCommitted, ElapsedMS: 2512}
		doc := &checkDocument{Origin: 3, Status: 200, Plain: true, IP: "203.0.113.10", Locale: "en-US", Zone: "Asia/Tokyo"}
		baseline := ExitIPInfo{Source: "sandbox-strict", OK: true, IP: doc.IP}
		result := browserCheckSummary(baseline, []*checkDocument{doc, doc}, doc.Locale, doc.Zone)
		if err := w.applyDiagnostics(&result); err != nil || !result.OK || !result.Pages[0].Retried || result.Pages[1].Retried || result.Pages[0].FirstTimeoutMS != 30123 || result.Pages[0].NavigationMS != 2512 {
			t.Fatal("retry evidence lost")
		}
		result = browserCheckSummary(baseline, []*checkDocument{nil, doc}, doc.Locale, doc.Zone)
		if err := w.applyDiagnostics(&result); err != nil || result.OK {
			t.Fatal("an event without a document was accepted")
		}
	})
}
