package sbx

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Inspect exactly the bytes delivered by the desktop download instead of
// assuming the platform-specific retention file is itself a clear ZIP.
func diagnosticTestZIP(t *testing.T, path string) (*zip.Reader, error) {
	t.Helper()
	f, e := verifiedDiagnosticDownload(path)
	if e != nil {
		return nil, e
	}
	t.Cleanup(func() { f.Close() })
	return zip.NewReader(f, f.Size())
}

func TestDiagnosticSecureRoutes(t *testing.T) {
	s := NewServer(nil)
	s.SetToken("fixture-token")
	s.port = 37666
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	handler := s.guard(next)
	peerOK := false
	request := func(method, path, token, origin string) int {
		r := httptest.NewRequest(method, s.URL()+path, nil)
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set(apiTokenHeader, token)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	if request("GET", "/api/diagnostics", s.token, "") != 403 {
		t.Fatal("token-only diagnostics")
	}
	s.desktop = &desktopGate{focus: "focus"}
	s.desktop.peer.Store(&desktopPeer{accepts: func(*http.Request) bool { return peerOK }})
	for _, path := range []string{"/api/diagnostics", "/api/diagnostics/file/file.zip", "/api/diagnostics/export", "/api/diagnostics/repair"} {
		method := "GET"
		if strings.HasSuffix(path, "/export") || strings.HasSuffix(path, "/repair") {
			method = "POST"
		}
		peerOK = false
		if request(method, path, s.token, s.URL()) != 403 {
			t.Fatal("unrelated process accepted", path)
		}
		peerOK = true
		for _, token := range []string{"", "focus", "wrong"} {
			if request(method, path, token, s.URL()) < 400 {
				t.Fatal("invalid credential accepted", path)
			}
		}
		if request(method, path+"?token=unexpected", s.token, s.URL()) != 403 || request(method, path, s.token, "http://localhost") != 403 {
			t.Fatal("accepted alternate authority", path)
		}
		if method == "POST" && request(method, path, s.token, "") != 403 {
			t.Fatal("missing origin", path)
		}
		if got := request(method, path, s.token, s.URL()); got != 204 {
			t.Fatal("rejected desktop", path, got)
		}
	}
	for _, path := range []string{"/debug/pprof/", "/api/debug", "/devtools/page/1", "/json/version", "/api/pprof", "/api/%64iagnostics"} {
		if request("GET", path, s.token, s.URL()) < 400 {
			t.Fatal("accepted hidden/alternate endpoint", path)
		}
	}
}

func TestDiagnosticSecureArchive(t *testing.T) {
	s := newFeatureService(t)
	path, _, err := s.writeDiagnosticBundle(DiagnosticsReport{GeneratedAt: now(), Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(path)
	if got, e := s.DiagnosticsFile(name); e != nil || got != path {
		t.Fatal("generated filename", e)
	}
	for _, denied := range []string{name + ".manifest.json", name + ":ads", "any.zip", "../" + name, "..\\" + name, ".staging.tmp"} {
		if _, e := s.DiagnosticsFile(denied); e == nil {
			t.Fatal("accepted unrelated file")
		}
	}
	want, protected, err := readDiagnosticFile(path, diagnosticArchiveLimit)
	if err != nil || protected != (runtime.GOOS == "windows" || runtime.GOOS == "darwin") || !bytes.HasPrefix(want, []byte("PK")) {
		t.Fatal(err)
	}
	defer clear(want)
	manifest, encrypted, err := readDiagnosticFile(path+".manifest.json", 16384)
	if err != nil || encrypted != protected {
		t.Fatal("manifest protection", err)
	}
	defer clear(manifest)
	if protected {
		onDisk, e := os.ReadFile(path)
		if e != nil || !bytes.HasPrefix(onDisk, []byte(diagnosticStoragePrefix)) || bytes.Contains(onDisk, []byte("report.json")) {
			t.Fatal("cleartext archive")
		}
		if _, e := unprotectDiagnosticFile("different.zip", onDisk[len(diagnosticStoragePrefix):]); e == nil {
			t.Fatal("accepted renamed archive")
		}
	}
	srv := NewServer(s)
	srv.port = 37031
	srv.desktop = &desktopGate{}
	srv.desktop.peer.Store(&desktopPeer{accepts: func(*http.Request) bool { return true }})
	r := httptest.NewRequest("GET", srv.URL()+"/api/diagnostics/file/"+name, nil)
	r.Header.Set(apiTokenHeader, srv.token)
	rec := httptest.NewRecorder()
	srv.buildHandler().ServeHTTP(rec, r)
	if rec.Code != 200 || !bytes.Equal(rec.Body.Bytes(), want) || rec.Header().Get("Content-Type") != "application/zip" {
		t.Fatal("generated archive unavailable", rec.Code, rec.Body.Len())
	}
	fail := func() {
		t.Helper()
		if f, e := verifiedDiagnosticDownload(path); e == nil {
			f.Close()
			t.Fatal("modified archive accepted")
		}
	}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		link := filepath.Join(filepath.Dir(path), "other")
		if err := os.Link(path, link); err == nil {
			fail()
			if err = os.Remove(link); err != nil {
				t.Fatal(err)
			}
		}
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(f, "bad"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	fail()
	// Previously exported clear archives remain downloadable without
	// rewriting the files. Mixed old and new storage formats must fail.
	if e := os.WriteFile(path, want, 0600); e != nil {
		t.Fatal(e)
	}
	if protected {
		fail()
	}
	if e := os.WriteFile(path+".manifest.json", manifest, 0600); e != nil {
		t.Fatal(e)
	}
	legacy, e := verifiedDiagnosticDownload(path)
	if e != nil {
		t.Fatal("legacy download", e)
	}
	legacy.Close()
	if b, e := os.ReadFile(path); e != nil || !bytes.Equal(b, want) {
		t.Fatal("legacy archive modified")
	}
}
