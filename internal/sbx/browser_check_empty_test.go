package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func fixedTabs54(w *browserDocumentWatch) []checkTab {
	var tabs []checkTab
	for i, u := range w.targets {
		tabs = append(tabs, checkTab{"page", string(rune('A' + i)), u})
	}
	return tabs
}

func frame54(url, unreachable string) any {
	return map[string]any{"frameTree": map[string]any{"frame": map[string]string{"id": "main", "url": url, "unreachableUrl": unreachable}}}
}

// Reproduce the cross-session ordering in the diagnostic browser: a target
// was pinned on its requested URL, then momentarily advertised an empty URL
// before the main process collected the worker's Page.navigate completion.
func TestBrowserCheck54EmptyAtCommit(t *testing.T) {
	for _, tc := range []struct {
		name     string
		extended bool
		page     int
	}{
		{"five-page-third", true, 2}, {"two-page-first", false, 0}, {"five-page-last", true, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, read, reply := checkFixture42(t, tc.extended)
			p := tc.page
			tabs := fixedTabs54(w)
			if _, err := w.index(tabs); err != nil {
				t.Fatal(err)
			}
			original := w.ids
			reports := make(chan browserPageEvent, len(tabs))
			w.reports = reports
			doc := checkDocument{Origin: 1, Status: 200, Plain: true, IP: "203.0.113.54", Locale: "en-US", Zone: w.zone}
			var docs []*checkDocument
			done := make(chan error, 1)
			go func() { var e error; docs, e = w.snapshot(t.Context()); done <- e }()
			cmd := read("Target.getTargets")
			empty := slices.Clone(tabs)
			empty[p].URL = ""
			reply(cmd.ID, map[string]any{"targetInfos": empty})
			reports <- browserPageEvent{Index: p, Code: pageCommitted, ElapsedMS: 1765}
			select {
			case e := <-done:
				t.Fatalf("lost original target during navigation commit: %v", e)
			case <-time.After(20 * time.Millisecond):
			}
			attach := read("Target.attachToTarget")
			if attach.Params.TargetID != tabs[p].TargetID {
				t.Fatal("attached to a replacement")
			}
			reply(attach.ID, map[string]string{"sessionId": "original"})
			frame := read("Page.getFrameTree")
			if frame.SessionID != "original" {
				t.Fatal("inspected another frame")
			}
			reply(frame.ID, frame54(w.targets[p], ""))
			ordered := slices.Clone(tabs)
			slices.Reverse(ordered)
			reply(read("Target.getTargets").ID, map[string]any{"targetInfos": ordered})
			cmd = read("Runtime.evaluate")
			if cmd.SessionID != "original" {
				t.Fatal("read a replacement document")
			}
			reply(cmd.ID, map[string]any{"result": map[string]any{"value": doc}})
			if e := <-done; e != nil || w.ids != original || docs[p] == nil || *docs[p] != doc || w.retried[p] {
				t.Fatalf("did not inspect the original document: %v", e)
			}
			base := ExitIPInfo{OK: true, Source: "sandbox-strict", IP: doc.IP}
			if browserCheckSummary(base, docs, doc.Locale, w.zone).OK {
				t.Fatal("a single document was accepted for all pages")
			}
			for i := range tabs {
				if i != p {
					reports <- browserPageEvent{Index: i, Code: pageCommitted, ElapsedMS: 2000}
					w.attached[i] = tabs[i].TargetID
				}
			}
			go func() { var e error; docs, e = w.snapshot(t.Context()); done <- e }()
			reply(read("Target.getTargets").ID, map[string]any{"targetInfos": tabs})
			for range tabs {
				reply(read("Runtime.evaluate").ID, map[string]any{"result": map[string]any{"value": doc}})
			}
			if e := <-done; e != nil {
				t.Fatal(e)
			}
			result := browserCheckSummary(base, docs, doc.Locale, w.zone)
			if e := w.applyDiagnostics(&result); e != nil || !result.OK || browserCheckSummary(ExitIPInfo{}, docs, doc.Locale, w.zone).OK {
				t.Fatalf("baseline or fresh document validation changed: %v", e)
			}
			if _, e := w.index(empty); !errors.Is(e, errCheckDocumentChanged) {
				t.Fatal("strict index accepted an empty URL")
			}
			if e := w.observe(p, &checkDocument{Origin: 2, Status: 200}); !errors.Is(e, errCheckDocumentChanged) {
				t.Fatal("changed document accepted")
			}
		})
	}
}

func TestBrowserCheck54CallerCancelled(t *testing.T) {
	w, _, _ := checkFixture42(t, false)
	tabs := fixedTabs54(w)
	if _, e := w.index(tabs); e != nil {
		t.Fatal(e)
	}
	tabs[0].URL = ""
	w.reports = make(chan browserPageEvent)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, e := w.indexReadableTabs(ctx, tabs); !errors.Is(e, errCheckDocumentChanged) {
		t.Fatal("cancelled snapshot passed")
	}
}

func TestBrowserCheck54RejectPriorEvidence(t *testing.T) {
	for _, name := range []string{"missing-field", "null-field", "blank-scheme", "space", "other-url", "trailing-slash", "duplicate", "missing", "replaced", "another-empty", "peer-redirect", "unexpected", "untrusted-set", "no-reports", "prior-doc", "prior-status", "previous-timeout", "retry", "check-expired", "wrong-event", "zero-ms", "bad-ms", "timeout", "certificate", "tls", "http", "stream-lost"} {
		t.Run(name, func(t *testing.T) {
			w, _, _ := checkFixture42(t, false)
			tabs := fixedTabs54(w)
			if _, e := w.index(tabs); e != nil {
				t.Fatal(e)
			}
			original := w.ids
			r := make(chan browserPageEvent, 2)
			w.reports = r
			w.events[0] = browserPageEvent{Index: 0, Code: pageCommitted, ElapsedMS: 90}
			tabs[0].URL = ""
			switch name {
			case "missing-field", "null-field":
				v := map[string]any{"type": "page", "targetId": "A"}
				if name == "null-field" {
					v["url"] = nil
				}
				raw, _ := json.Marshal(v)
				if e := json.Unmarshal(raw, &tabs[0]); e != nil {
					t.Fatal(e)
				}
			case "blank-scheme":
				tabs[0].URL = "about:blank"
			case "space":
				tabs[0].URL = " "
			case "other-url":
				tabs[0].URL = w.targets[1]
			case "trailing-slash":
				tabs[0].URL = w.targets[0] + "/"
			case "duplicate":
				tabs = append(tabs, tabs[0])
			case "missing":
				tabs = tabs[:1]
			case "replaced":
				tabs[0].TargetID = "X"
			case "another-empty":
				tabs[1].URL = ""
			case "peer-redirect":
				tabs[1].URL = "https://wrong.invalid/"
			case "unexpected":
				tabs = append(tabs, checkTab{"page", "X", "about:blank"})
			case "untrusted-set":
				w.targets[1] = "https://wrong.invalid/"
				tabs[1].URL = w.targets[1]
			case "no-reports":
				w.reports = nil
			case "prior-doc":
				w.first[0] = &checkDocument{Origin: 10, Status: 200}
			case "prior-status":
				w.headers[0] = 200
			case "previous-timeout":
				w.firstTimeout[0] = 19
			case "retry":
				w.retried[0] = true
			case "check-expired":
				w.expired = true
			case "wrong-event":
				w.events[0].Index = 1
			case "zero-ms":
				w.events[0].ElapsedMS = 0
			case "bad-ms":
				w.events[0].ElapsedMS = 70001
			case "timeout":
				w.events[0].Code = pageTimedOut
			case "certificate":
				w.events[0].Code = pageCertificate
			case "tls":
				w.events[0].Code = pageTLS
			case "http":
				w.events[0].Code = pageHTTP
			case "stream-lost":
				w.events[0] = browserPageEvent{}
				close(r)
			}
			if _, e := w.indexReadableTabs(t.Context(), tabs); !errors.Is(e, errCheckDocumentChanged) || w.ids != original || w.attached[0] != "" {
				t.Fatal("untrusted evidence entered recovery")
			}
		})
	}
}

func TestBrowserCheck54RejectRecheck(t *testing.T) {
	for _, name := range []string{"frame-empty", "frame-unreachable", "frame-error", "frame-redirect", "frame-subframe", "frame-fragment", "empty-again", "missing", "replaced", "redirect", "error", "duplicate", "peer-replaced", "late-certificate", "cancel"} {
		t.Run(name, func(t *testing.T) {
			w, read, reply := checkFixture42(t, false)
			list := fixedTabs54(w)
			if _, e := w.index(list); e != nil {
				t.Fatal(e)
			}
			ids := w.ids
			empty := slices.Clone(list)
			empty[1].URL = ""
			w.attached[1] = "owned"
			r := make(chan browserPageEvent, 2)
			w.reports = r
			w.events[1] = browserPageEvent{Index: 1, Code: pageCommitted, ElapsedMS: 90}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { _, err := w.indexReadableTabs(ctx, empty); done <- err }()
			command := read("Page.getFrameTree")
			if command.SessionID != "owned" {
				t.Fatal("changed session")
			}
			frame := map[string]string{"url": w.targets[1]}
			switch name {
			case "frame-empty":
				frame["url"] = ""
			case "frame-unreachable":
				frame["unreachableUrl"] = w.targets[1]
			case "frame-error":
				frame["url"] = chromiumCheckErrorURL
			case "frame-redirect":
				frame["url"] = w.targets[1] + "/"
			case "frame-subframe":
				frame["parentId"] = "nested"
			case "frame-fragment":
				frame["urlFragment"] = "#fragment"
			}
			reply(command.ID, map[string]any{"frameTree": map[string]any{"frame": frame}})
			if !strings.HasPrefix(name, "frame-") {
				cmd := read("Target.getTargets")
				switch name {
				case "empty-again":
					list[1].URL = ""
				case "missing":
					list = list[:1]
				case "replaced":
					list[1].TargetID = "X"
				case "redirect":
					list[1].URL = "https://wrong.invalid/"
				case "error":
					list[1].URL = chromiumCheckErrorURL
				case "duplicate":
					list = append(list, list[1])
				case "peer-replaced":
					list[0].TargetID = "X"
				case "late-certificate":
					r <- browserPageEvent{Index: 1, Code: pageCertificate, ElapsedMS: 92}
				case "cancel":
					cancel()
				}
				reply(cmd.ID, map[string]any{"targetInfos": list})
			}
			if e := <-done; !errors.Is(e, errCheckDocumentChanged) || w.ids != ids {
				t.Fatal("recheck accepted changed target or commit conflict")
			}
			if _, e := w.indexReadableTabs(t.Context(), empty); !errors.Is(e, errCheckDocumentChanged) {
				t.Fatal("second blank entered another grace window")
			}
		})
	}
}

func TestBrowserCheck54Deadline(t *testing.T) {
	for _, budget := range []time.Duration{45 * time.Millisecond, time.Second} {
		w, _, _ := checkFixture42(t, false)
		tabs := fixedTabs54(w)
		if _, e := w.index(tabs); e != nil {
			t.Fatal(e)
		}
		tabs[0].URL = ""
		w.reports = make(chan browserPageEvent)
		ctx, cancel := context.WithTimeout(t.Context(), budget)
		start := time.Now()
		_, e := w.indexReadableTabs(ctx, tabs)
		elapsed := time.Since(start)
		cancel()
		if !errors.Is(e, errCheckDocumentChanged) || elapsed > min(budget, 550*time.Millisecond)+150*time.Millisecond {
			t.Fatalf("unbounded observation %v", elapsed)
		}
	}
}
