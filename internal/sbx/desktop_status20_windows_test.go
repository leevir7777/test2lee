//go:build windows

package sbx

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
)

func TestDesktopStatus20Route(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LOCALAPPDATA", filepath.Join(dir, "private-account"))
	t.Setenv("ProgramFiles", filepath.Join(dir, "programs"))
	s := NewServer(nil)
	s.port = 31337
	handler := s.buildHandler()
	query := func() map[string]any {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:31337/api/desktop/status", nil)
		req.Header.Set("X-Lee-Token", s.Token())
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "private-account") {
			t.Fatalf("status code %d or private path exposed", rec.Code)
		}
		var data map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &data); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"audit", "exe", "stage_root", "staged_path", "resources_dir", "path"} {
			if _, exists := data[key]; exists {
				t.Errorf("private field exposed: %s", key)
			}
		}
		return data
	}
	if got := query(); got["installed"] != false || got["version"] != "" || got["ready"] != false {
		t.Fatalf("unknown installation shown as a detected version")
	}
	app := filepath.Join(os.Getenv("LOCALAPPDATA"), "AnthropicClaude", "app-18.35363.2")
	if err := os.MkdirAll(filepath.Join(app, "resources"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, rel := range []string{"claude.exe", "resources/app.asar", "resources/app.asar.upstream"} {
		if err := os.WriteFile(filepath.Join(app, rel), []byte("inert API sample"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if got := query(); got["installed"] != true || got["version"] != "18.35363.2" ||
		got["ready"] != false || got["signature_valid"] != false || got["patched"] != false || got["legacy_asar_upstream"] != true {
		t.Fatal("status failed to distinguish detected version, invalid signature, and backup presence")
	}
}

func TestDesktopStatus20SanitizeErrors(t *testing.T) {
	const path = "private-account"
	st := DesktopStatus{
		Installed: true, Version: "18.35363.2", Exe: path, Error: path, StagedPath: path, StageRoot: path,
		Audit: &claudeinject.InstallAudit{Exe: claudeinject.FileAudit{Path: path, Error: path}, ResourcesDir: path, Notes: []string{path}},
	}
	b, err := json.Marshal(st.publicDesktopStatus())
	if err != nil || strings.Contains(string(b), path) {
		t.Fatal("public status exposed raw errors or nested audit fields")
	}
	if st.Exe != path || st.Audit.Exe.Path != path {
		t.Fatal("serialization mutated the private audit")
	}
}

func TestDesktopStatus20ComponentLabels(t *testing.T) {
	for _, lang := range []string{"zh-CN", "en-US"} {
		data, err := workspaceAsset("app.js", lang)
		if err != nil {
			t.Fatal(err)
		}
		js := string(data)
		if strings.Contains(js, "const DESKTOP_VERSION") || !strings.Contains(js, "desktop.version") ||
			!strings.Contains(js, "/api/desktop/status") || strings.Contains(js, "--force-stop") ||
			!strings.Contains(js, "/api/setup/desktop/download") || !strings.Contains(js, "package_ready") {
			t.Errorf("%s component lost detected version or pinned download controls", lang)
		}
		if lang == "en-US" && (!strings.Contains(js, "Install pinned version") || !strings.Contains(js, "Anthropic signature and version files verified")) {
			t.Fatal("English component labels missing")
		}
	}
}
