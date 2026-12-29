package sbx

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeR3112PackArchive(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	defer gz.Close()
	tw := tar.NewWriter(gz)
	defer tw.Close()

	for _, name := range []string{"proj/aaa.jsonl", "proj/bbb.jsonl"} {
		content := []byte(`{"type":"user","message":{"content":"session ` + name + `"}}` + "\n")
		hdr := &tar.Header{Name: name, Mode: 0o644, Size: int64(len(content))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func r3112NewRequest(method, target string, body any) *http.Request {
	var reader io.Reader
	switch v := body.(type) {
	case string:
		reader = strings.NewReader(v)
	case io.Reader:
		reader = v
	}
	req := httptest.NewRequest(method, target, reader)
	req.RemoteAddr = "127.0.0.1:12345"
	req.Host = "127.0.0.1:39123"
	req.Header.Set(apiTokenHeader, "r3112-token")
	return req
}

func decodeR3112Response(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response %d: %v body=%s", rec.Code, err, rec.Body.String())
	}
	return out
}

func TestR3112SessionPackHTTPPositiveIDAndSelection(t *testing.T) {
	svc, sb, _ := taskGuestFixture51(t)

	packDir := svc.Paths.SessionPacksDir()
	if err := os.MkdirAll(packDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ref := "r31-positive.tar.gz"
	packPath := filepath.Join(packDir, ref)
	writeR3112PackArchive(t, packPath)
	pack := SessionPack{
		ID:        "r31-positive",
		SandboxID: sb.ID,
		Path:      packPath,
		Sessions:  2,
		Entries: []SessionPackEntry{
			{SessionID: "aaa", Project: "proj", Path: guestClaudeProjects + "/proj/aaa.jsonl"},
			{SessionID: "bbb", Project: "proj", Path: guestClaudeProjects + "/proj/bbb.jsonl"},
		},
	}
	if err := writePackManifest(packDir, pack); err != nil {
		t.Fatal(err)
	}

	origTarList := tarListFn
	origUpload := uploadToGuestFn
	origScript := svc.runtime.scriptFn
	t.Cleanup(func() {
		tarListFn = origTarList
		uploadToGuestFn = origUpload
		svc.runtime.scriptFn = origScript
	})

	tarListFn = func(_ *Sandbox, _ string) ([]string, error) {
		return []string{"proj/aaa.jsonl", "proj/bbb.jsonl"}, nil
	}
	var uploads []string
	uploadToGuestFn = func(_, localPath, remotePath string) error {
		if localPath != packPath {
			t.Fatalf("upload local path = %q, want %q", localPath, packPath)
		}
		uploads = append(uploads, remotePath)
		return nil
	}
	var scripts []string
	svc.runtime.scriptFn = func(_ *Sandbox, script string) (string, error) {
		scripts = append(scripts, script)
		if strings.Contains(script, "sort -t") {
			return "proj\x1fbbb\x1f1234\x1f222\x1f" + guestClaudeProjects + "/proj/bbb.jsonl\x1f\n", nil
		}
		if strings.Contains(script, `ONLY_IDS="aaa"`) {
			return "RESULT aaa imported\n", nil
		}
		return "RESULT aaa imported\nRESULT bbb conflict\n", nil
	}

	srv := NewServer(svc)
	srv.port = 39123
	srv.SetToken("r3112-token")
	h := srv.buildHandler()

	// Nested preview: real pack/manifest and path sandbox ID must reach service.
	req := r3112NewRequest(http.MethodGet,
		"/api/sandboxes/"+sb.ID+"/session-packs/"+ref+"/preview", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("nested preview status=%d body=%s", rec.Code, rec.Body.String())
	}
	preview := decodeR3112Response(t, rec)
	previewPack, _ := preview["pack"].(map[string]any)
	if previewPack["sandbox_id"] != sb.ID {
		t.Fatalf("preview sandbox_id = %v, want %q; body=%s", previewPack["sandbox_id"], sb.ID, rec.Body.String())
	}
	if entries, ok := previewPack["entries"].([]any); !ok || len(entries) != 2 {
		t.Fatalf("preview entries = %#v, want 2", previewPack["entries"])
	}

	// Nested import: legal selection reaches guest boundary and conflict
	// receipt is projected back through HTTP.
	revision, ok := previewPack["preview_revision"].(string)
	if !ok || revision == "" || previewPack["conflicted"] != float64(1) {
		t.Fatalf("preview incomplete: %v", previewPack)
	}
	for _, rev := range []string{"", "stale"} {
		bad := r3112NewRequest(http.MethodPost, "/api/sandboxes/"+sb.ID+"/session-packs/"+ref+"/import", strings.NewReader(`{"selected":["aaa"],"preview_revision":"`+rev+`"}`))
		bad.Header.Set("Content-Type", "application/json")
		out := httptest.NewRecorder()
		h.ServeHTTP(out, bad)
		if out.Code < 400 || out.Code >= 500 || len(uploads) != 0 {
			t.Fatalf("accepted invalid preview %q: %d", rev, out.Code)
		}
	}
	importBody := `{"selected":["aaa","bbb"],"preview_revision":"` + revision + `"}`
	req = r3112NewRequest(http.MethodPost,
		"/api/sandboxes/"+sb.ID+"/session-packs/"+ref+"/import", strings.NewReader(importBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("nested import status=%d body=%s", rec.Code, rec.Body.String())
	}
	importResp := decodeR3112Response(t, rec)
	importPack, _ := importResp["pack"].(map[string]any)
	if importPack["sandbox_id"] != sb.ID {
		t.Fatalf("import sandbox_id = %v, want %q", importPack["sandbox_id"], sb.ID)
	}
	if importPack["imported"] != float64(2) || importPack["conflicted"] != float64(1) {
		t.Fatalf("import counts = %#v, want imported=2 conflicted=1", importPack)
	}
	results, _ := importPack["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("results = %#v, want two receipts", importPack["results"])
	}
	if len(uploads) != 1 {
		t.Fatalf("uploads = %v, want one upload after valid selection", uploads)
	}
	if len(scripts) < 2 || !strings.Contains(strings.Join(scripts, "\n"), "ONLY_IDS=\"aaa bbb\"") {
		t.Fatalf("import script did not carry sorted allowlist: %v", scripts)
	}

	// Manifest-outside selection must be rejected before upload/guest script.
	uploads = nil
	scripts = nil
	outsideBody := `{"selected":["ccc"]}`
	req = r3112NewRequest(http.MethodPost,
		"/api/sandboxes/"+sb.ID+"/session-packs/"+ref+"/import", strings.NewReader(outsideBody))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("outside selection status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "不在该会话包中") {
		t.Fatalf("outside selection error body=%s", rec.Body.String())
	}
	if len(uploads) != 0 || len(scripts) != 0 {
		t.Fatalf("invalid selection must not upload/run guest: uploads=%v scripts=%v", uploads, scripts)
	}

	// Legacy flat GET route still accepts sandbox_id query fallback.
	req = r3112NewRequest(http.MethodGet,
		"/api/session-packs/"+ref+"/preview?sandbox_id="+sb.ID, nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("legacy query preview status=%d body=%s", rec.Code, rec.Body.String())
	}
	legacyPreview := decodeR3112Response(t, rec)
	if legacyPack, _ := legacyPreview["pack"].(map[string]any); legacyPack["sandbox_id"] != sb.ID {
		t.Fatalf("legacy query preview sandbox_id=%v", legacyPack["sandbox_id"])
	}

	// Legacy flat POST route accepts sandbox_id from JSON body fallback.
	req = r3112NewRequest(http.MethodPost,
		"/api/session-packs/"+ref+"/import",
		strings.NewReader(`{"sandbox_id":"`+sb.ID+`","selected":["aaa"],"preview_revision":"`+revision+`"}`))
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("legacy body import status=%d body=%s", rec.Code, rec.Body.String())
	}
	legacyImport := decodeR3112Response(t, rec)
	if legacyPack, _ := legacyImport["pack"].(map[string]any); legacyPack["sandbox_id"] != sb.ID {
		t.Fatalf("legacy body import sandbox_id=%v", legacyPack["sandbox_id"])
	}
}
