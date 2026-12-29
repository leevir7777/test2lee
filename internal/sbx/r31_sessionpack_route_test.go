package sbx

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestR31SessionPackHTTPRoutesBindSandboxID(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	srv := NewServer(svc)
	h := srv.buildHandler()

	// Nested route must pass the path sandbox id into the service. With a real
	// sandbox and an unknown pack we expect the pack error, never `no sandbox ""`.
	req := httptest.NewRequest(http.MethodGet, "/api/sandboxes/"+sb.ID+"/session-packs/nope/preview", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code == http.StatusNotFound && strings.Contains(rec.Body.String(), "no sandbox") {
		t.Fatalf("nested route lost sandbox id: status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), `no sandbox ""`) {
		t.Fatalf("nested route produced empty sandbox error: %s", rec.Body.String())
	}

	// Legacy flat route without sandbox_id must fail validation, not silently
	// operate on an empty sandbox.
	req2 := httptest.NewRequest(http.MethodGet, "/api/session-packs/nope/preview", nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code == http.StatusOK {
		t.Fatalf("flat route without sandbox_id unexpectedly succeeded: %s", rec2.Body.String())
	}

	// Import route must bind the same way (empty selected body is still invalid
	// after sandbox resolution; ensure it does not fail as empty sandbox).
	req3 := httptest.NewRequest(http.MethodPost, "/api/sandboxes/"+sb.ID+"/session-packs/nope/import", strings.NewReader(`{"selected":["x"]}`))
	req3.Header.Set("Content-Type", "application/json")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if strings.Contains(rec3.Body.String(), `no sandbox ""`) {
		t.Fatalf("nested import route produced empty sandbox error: %s", rec3.Body.String())
	}
}
