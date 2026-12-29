package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const browserFailureSecret = "private-fixture-46"

func assertFailedBrowserCheck(t *testing.T, report BrowserCheck, err error, phase, class string) {
	t.Helper()
	if err == nil || report.OK || report.State != "incomplete" || report.Phase != phase || report.ErrorClass != class || report.Error == "" || report.Error != err.Error() || report.CheckedAt == "" || report.ElapsedMS < 0 || report.Pages == nil || len(report.Pages) != 0 || report.BaselineOK {
		t.Fatalf("unexpected failure metadata: phase=%s class=%s state=%s hasError=%t", report.Phase, report.ErrorClass, report.State, err != nil)
	}
	raw, e := json.Marshal(report)
	if e != nil || strings.Contains(string(raw), browserFailureSecret) || strings.Contains(err.Error(), browserFailureSecret) || !strings.Contains(report.Error, phase) || !strings.Contains(report.Error, class) || !strings.Contains(report.Error, fmt.Sprintf("%d ms", report.ElapsedMS)) {
		t.Fatal("missing diagnostics or sensitive text in report")
	}
}

func TestBrowserCheckFailure46Classes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		time.Sleep(18712 * time.Millisecond)
		for _, tc := range []struct {
			input, phase, class string
			cause               error
		}{
			{"navigation", "navigation", "document_changed", errCheckDocumentChanged},
			{"navigation", "navigation", "browser_exited", errCheckBrowserExited},
			{"retry", "retry", ErrClassTimeout, context.DeadlineExceeded},
			{"snapshot", "snapshot", ErrClassCancelled, context.Canceled},
			{"profile", "profile", "access_denied", &os.PathError{Op: "open", Path: browserFailureSecret, Err: os.ErrPermission}},
			{"before_report", "before_report", "binding_changed", ErrLineRevisionConflict},
			{"after_launch", "after_launch", "binding_changed", ErrLineRevisionConflict},
			{browserFailureSecret, "check", ErrClassUnavailable, ErrInvalid},
		} {
			report, err := failedBrowserCheck(start, tc.input, fmt.Errorf("%s: %w", browserFailureSecret, tc.cause))
			assertFailedBrowserCheck(t, report, err, tc.phase, tc.class)
			if report.ElapsedMS != 18712 || !errors.Is(err, tc.cause) {
				t.Fatal("clock or error chain lost")
			}
			if tc.phase == "profile" {
				var path *os.PathError
				if !errors.As(err, &path) || path.Path != browserFailureSecret {
					t.Fatal("underlying error type lost")
				}
			}
		}
	})
}

// Stop before any browser process, listener, or network access.
func TestBrowserCheckFailure46Preflight(t *testing.T) {
	s := rc7TestService(t)
	for _, check := range []func(context.Context, string) (BrowserCheck, error){s.CheckBrowser, s.CheckBrowserExtended} {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		result, err := check(ctx, browserFailureSecret)
		assertFailedBrowserCheck(t, result, err, "check", ErrClassCancelled)
		if !errors.Is(err, context.Canceled) {
			t.Fatal("cancellation lost")
		}
		result, err = check(t.Context(), browserFailureSecret)
		if runtime.GOOS != "windows" {
			assertFailedBrowserCheck(t, result, err, "platform", "unsupported")
			continue
		}
		assertFailedBrowserCheck(t, result, err, "sandbox", "sandbox_unavailable")
		if !strings.Contains(errors.Unwrap(err).Error(), browserFailureSecret) {
			t.Fatal("lost original lookup error")
		}
	}
	if runtime.GOOS != "windows" {
		return
	}
	box := NewSandbox("offline")
	if err := s.Store.CreateSandbox(box); err != nil {
		t.Fatal(err)
	}
	checkingBrowsers.Store(box.ID, true)
	defer checkingBrowsers.Delete(box.ID)
	r, err := s.CheckBrowser(t.Context(), box.ID)
	assertFailedBrowserCheck(t, r, err, "busy", "busy")
	if !errors.Is(err, ErrInvalid) {
		t.Fatal("busy error not preserved")
	}
	checkingBrowsers.Delete(box.ID)
	r, err = s.CheckBrowserExtended(t.Context(), box.ID)
	assertFailedBrowserCheck(t, r, err, "ports", "ports_unavailable")
	if !errors.Is(err, ErrPortsNotAllocated) {
		t.Fatal("missing port cause lost")
	}
	if _, busy := checkingBrowsers.Load(box.ID); busy {
		t.Fatal("failed preflight blocked future checks")
	}
}

type checkFailureBackend46 struct {
	*fakeBackend
	result BrowserCheck
	err    error
}

func (b *checkFailureBackend46) CheckBrowser(context.Context, string) (BrowserCheck, error) {
	return b.result, b.err
}
func (b *checkFailureBackend46) CheckBrowserExtended(context.Context, string) (BrowserCheck, error) {
	return b.result, b.err
}

func TestBrowserCheckFailure46HTTP(t *testing.T) {
	report, cause := failedBrowserCheck(time.Now().Add(-3*time.Second), "snapshot", errCheckDocumentChanged)
	backend := &checkFailureBackend46{fakeBackend: &fakeBackend{}}
	server := &Server{backend: backend}
	for _, extended := range []bool{false, true} {
		for _, tc := range []struct {
			report       BrowserCheck
			err          error
			phase, class string
		}{
			{report, fmt.Errorf("%s: %w", browserFailureSecret, cause), "snapshot", "document_changed"},
			{BrowserCheck{OK: true, Error: browserFailureSecret, Engine: browserFailureSecret}, errors.New(browserFailureSecret), "check", ErrClassUnavailable},
			{BrowserCheck{OK: true, State: "matched", Pages: []BrowserCheckPage{}}, nil, "report", "invalid_report"},
			{BrowserCheck{OK: true, State: "matched", Pages: []BrowserCheckPage{{Site: browserFailureSecret}}}, nil, "report", "invalid_report"},
		} {
			backend.result, backend.err = tc.report, tc.err
			req := httptest.NewRequest("POST", "/api/sandboxes/fixture/browser/check", strings.NewReader(fmt.Sprintf("{\"confirm\":true,\"extended\":%t}", extended)))
			rec := httptest.NewRecorder()
			server.checkBrowserPages(rec, req)
			var got BrowserCheck
			if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), browserFailureSecret) || json.Unmarshal(rec.Body.Bytes(), &got) != nil {
				t.Fatal("wrong HTTP status, encoding or privacy")
			}
			assertFailedBrowserCheck(t, got, errors.New(got.Error), tc.phase, tc.class)
			if tc.phase == "snapshot" && got.ElapsedMS != report.ElapsedMS {
				t.Fatal("HTTP dropped original elapsed time")
			}
		}
	}
}
