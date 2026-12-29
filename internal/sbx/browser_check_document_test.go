package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func checkDocumentIssue53(t *testing.T, cause error, page int, reason, class string) {
	t.Helper()
	report, failure := failedBrowserCheck(time.Now(), "navigation", fmt.Errorf("%s: %w", browserFailureSecret, cause))
	assertFailedBrowserCheck(t, report, failure, "navigation", "document_changed")
	if !errors.Is(failure, errCheckDocumentChanged) || report.DocumentReason != reason ||
		report.FailedPage != page || report.NavigationErrorClass != class {
		t.Fatalf("wrong attribution: page=%d reason=%s class=%s", report.FailedPage, report.DocumentReason, report.NavigationErrorClass)
	}
	if page > 0 {
		host := []string{"api.ipify.org", "ipinfo.io", "ifconfig.me", "icanhazip.com", "ifconfig.co"}[page-1]
		if !strings.Contains(report.Error, host) {
			t.Fatal("fixed hostname missing")
		}
	}
	if class == "" && report.NavigationMS != 0 || class != "" && report.NavigationMS != 3361 {
		t.Fatal("incorrect navigation timing")
	}
	// CLI encodes the report, while HTTP must ignore any untrusted payload
	// from an alternate backend, including a maliciously wrapped error.
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{browserFailureSecret, "203.0.113.9", "host.invalid", "://", "net::", "ERR_", "PRIVATE", "user@"} {
		if strings.Contains(string(raw), value) || strings.Contains(failure.Error(), value) {
			t.Fatal("private input in public failure")
		}
	}
	if class == "" && strings.Contains(string(raw), "navigation_error_class") || page == 0 && strings.Contains(string(raw), "failed_page") {
		t.Fatal("unavailable evidence must be omitted")
	}
	backend := &checkFailureBackend46{fakeBackend: &fakeBackend{}, err: fmt.Errorf("%s: %w", browserFailureSecret, failure),
		result: BrowserCheck{OK: true, Error: browserFailureSecret, DocumentReason: browserFailureSecret}}
	req := httptest.NewRequest(http.MethodPost, "/api/sandboxes/fixture/browser/check",
		strings.NewReader(fmt.Sprintf(`{"confirm":true,"extended":%t}`, page > 2)))
	rec := httptest.NewRecorder()
	(&Server{backend: backend}).checkBrowserPages(rec, req)
	if rec.Code != http.StatusBadRequest || strings.TrimSpace(rec.Body.String()) != string(raw) {
		t.Fatal("HTTP did not emit the same safe failure as CLI")
	}
}

func TestBrowserCheck53PinnedIdentity(t *testing.T) {
	w := browserDocumentWatch{targets: browserCheckTargets(false)}
	a := checkTab{"page", browserFailureSecret, w.targets[0]}
	b := checkTab{"page", "PRIVATE", w.targets[1]}
	if _, err := w.index([]checkTab{b, a}); err != nil {
		t.Fatal(err)
	}
	redirect := checkTab{"page", a.TargetID, "https://user@host.invalid/?ip=203.0.113.9"}
	replacement := checkTab{"page", "PRIVATE-replacement", a.URL}
	for _, tc := range []struct {
		reason string
		tabs   []checkTab
		page   int
	}{
		{"target_missing", []checkTab{b}, 1},
		{"target_missing", []checkTab{a}, 2},
		{"target_changed", []checkTab{redirect, b}, 1},
		{"target_changed", []checkTab{replacement, b, redirect}, 1},
		{"target_changed", []checkTab{b, {"page", a.TargetID, b.URL}}, 1},
		{"target_replaced", []checkTab{b, replacement}, 1},
		{"duplicate_target", []checkTab{a, a, b}, 1},
		{"duplicate_target", []checkTab{a, replacement, b}, 1},
		{"duplicate_target", []checkTab{replacement, a, b}, 1},
		{"duplicate_target", []checkTab{b, a, {"page", "foreign", "about:blank"}, {"page", "foreign", "about:blank"}}, 0},
	} {
		before := w.ids
		_, err := w.index(tc.tabs)
		checkDocumentIssue53(t, err, tc.page, tc.reason, "")
		if w.ids != before {
			t.Fatal("rejected list changed pins")
		}
	}
	checkDocumentIssue53(t, w.observe(1, &checkDocument{}), 2, "document_invalid", "")
	if err := w.observe(1, &checkDocument{Origin: 123, IP: "203.0.113.9"}); err != nil {
		t.Fatal(err)
	}
	checkDocumentIssue53(t, w.observe(1, &checkDocument{Origin: 124, IP: "203.0.113.9"}), 2, "document_changed", "")
	w.events[0] = browserPageEvent{Code: pageCertificate, ElapsedMS: 3361}
	checkDocumentIssue53(t, w.applyDiagnostics(&BrowserCheck{Pages: []BrowserCheckPage{{State: "matched"}}}), 1, "navigation_conflict", "")
	w.targets[0] = redirect.URL
	checkDocumentIssue53(t, w.documentIssue(1, docTargetMissing), 0, "target_missing", "")
}

func TestBrowserCheck53ErrorPage(t *testing.T) {
	for _, tc := range []struct{ chromium, class string }{
		{"ERR_EMPTY_RESPONSE", "empty_response"}, {"ERR_CERT_AUTHORITY_INVALID", "certificate_error"},
		{"ERR_SSL_PROTOCOL_ERROR", "tls_failed"}, {"ERR_SOCKS_CONNECTION_FAILED", "proxy_failed"},
		{"ERR_PROXY_AUTH_REQUESTED", "auth_failed"}, {"ERR_NAME_NOT_RESOLVED", "dns_failed"},
		{"ERR_CONNECTION_RESET", "connection_failed"}, {"ERR_BLOCKED_BY_CLIENT", "blocked"},
		{"ERR_ABORTED", "cancelled"}, {"ERR_HTTP_RESPONSE_CODE_FAILURE", "http_error"},
	} {
		t.Run(tc.class, func(t *testing.T) {
			w, read, reply := checkFixture42(t, true)
			w.ids[3], w.attached[3] = browserFailureSecret, "PRIVATE-session"
			ch := make(chan browserPageEvent, 1)
			w.reports = ch
			done := make(chan error, 1)
			go func() { done <- w.wait(t.Context()) }()
			reply(read("Target.getTargets").ID, map[string]any{"targetInfos": []checkTab{{"page", w.ids[3], chromiumCheckErrorURL}}})
			cmd := read("Page.getFrameTree")
			if cmd.SessionID != "PRIVATE-session" {
				t.Fatal("wrong frame inspected")
			}
			reply(cmd.ID, errorFrame47(w.targets[3]))
			raw, _ := json.Marshal(map[string]string{"errorText": "net::" + tc.chromium, "frameId": browserFailureSecret})
			ch <- browserPageEvent{Index: 3, Code: browserNavigationCode(raw, nil), ElapsedMS: 3361}
			err := <-done
			checkDocumentIssue53(t, err, 4, "error_page", tc.class)
			if w.first[3] != nil || len(w.timeoutCandidates()) != 0 {
				t.Fatal("failed navigation was readable or retried")
			}
			if tc.class == "tls_failed" {
				got, _ := failedBrowserCheck(time.Now(), "navigation", err)
				if !strings.Contains(got.Error, "TLS 连接失败") {
					t.Fatal("TLS explanation missing")
				}
			}
		})
	}
}

func TestBrowserCheck53UntrustedErrorPage(t *testing.T) {
	for _, name := range []string{"other-url", "duplicate", "zero", "excess", "wrong-index", "unknown", "observer", "committed"} {
		t.Run(name, func(t *testing.T) {
			w, read, reply := checkFixture42(t, true)
			w.ids[4], w.attached[4] = browserFailureSecret, "PRIVATE-session"
			w.reports = make(chan browserPageEvent)
			w.events[4] = browserPageEvent{Index: 4, Code: pageTLS, ElapsedMS: 3361}
			tabs := []checkTab{{"page", w.ids[4], chromiumCheckErrorURL}}
			target, expected := w.targets[4], "error_page_unverified"
			switch name {
			case "other-url":
				target = "https://user@host.invalid/?ip=203.0.113.9"
			case "duplicate":
				tabs, expected = append(tabs, tabs[0]), "duplicate_target"
			case "zero":
				w.events[4].ElapsedMS = 0
			case "excess":
				w.events[4].ElapsedMS = 70001
			case "wrong-index":
				w.events[4].Index = 2
			case "unknown":
				w.events[4].Code = pageUnknown
			case "observer":
				w.events[4].Code = pageObserver
			case "committed":
				w.events[4].Code, expected = pageCommitted, "navigation_conflict"
			}
			done := make(chan error, 1)
			go func() { _, err := w.indexReadableTabs(t.Context(), tabs); done <- err }()
			reply(read("Page.getFrameTree").ID, errorFrame47(target))
			checkDocumentIssue53(t, <-done, 5, expected, "")
		})
	}
}

func TestBrowserCheck53StatusConflict(t *testing.T) {
	w, read, reply := checkFixture42(t, true)
	w.ids[2], w.attached[2], w.headers[2] = browserFailureSecret, "PRIVATE-session", 403
	done := make(chan error, 1)
	go func() { _, err := w.snapshot(t.Context()); done <- err }()
	reply(read("Target.getTargets").ID, map[string]any{"targetInfos": []checkTab{{"page", w.ids[2], w.targets[2]}}})
	reply(read("Runtime.evaluate").ID, map[string]any{"result": map[string]any{"value": checkDocument{Status: 200, IP: "203.0.113.9"}}})
	err := <-done
	checkDocumentIssue53(t, err, 3, "http_status_changed", "")
	out, _ := failedBrowserCheck(time.Now(), "snapshot", errors.Join(context.Canceled, err))
	if out.ErrorClass != ErrClassCancelled || out.DocumentReason != "" || out.FailedPage != 0 {
		t.Fatal("cancellation incorrectly attributed to navigation")
	}
}
