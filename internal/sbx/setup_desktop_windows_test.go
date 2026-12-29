package sbx

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
)

func TestSetupDesktopPin(t *testing.T) {
	asset, ok := releaseForURL(desktopMSIXURL)
	if !ok || asset.size != 318793000 || asset.digest != "e15bd89b5847bfb37f310eea81508a768a30c9156756bf9a1e3d44b93942b6d9" ||
		asset.previousURL != "" || desktopMSIXName != "Claude-20.3155.1.0-x64.msix" ||
		!strings.HasPrefix(desktopMSIXURL, "https://downloads.claude.ai/releases/win32/x64/20.3155.1/") {
		t.Fatal("unexpected desktop release")
	}
	for _, tc := range []struct {
		version     string
		ready, want bool
	}{
		{"20.3155.1", true, true}, {"20.3155.1.0", true, true},
		{"20.3155.1", false, false}, {"20.3155.1.1", true, false}, {"21.0.0", true, false},
	} {
		out := (DesktopStatus{Version: tc.version, Ready: tc.ready}).publicDesktopStatus()
		if out["package_ready"] != tc.want || out["package_size"] != 318793000 || out["package_version"] != "20.3155.1.0" {
			t.Fatal("incorrect desktop package status", tc.version)
		}
	}
	client := &http.Client{Transport: mirrorTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != desktopMSIXURL {
			t.Fatal("unexpected request URL")
		}
		return &http.Response{StatusCode: 200, ContentLength: 3, Body: io.NopCloser(strings.NewReader("bad"))}, nil
	})}
	cache := filepath.Join(t.TempDir(), desktopMSIXName)
	if err := downloadFile(t.Context(), client, desktopMSIXURL, cache, nil); !errors.Is(err, errReleaseDigest) {
		t.Fatal("bad package was not rejected", err)
	}
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Fatal("unverified file published")
	}
}

func postDesktopSetup(t *testing.T, s *Server, query, body string) *httptest.ResponseRecorder {
	t.Helper()
	s.port = 31337
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:31337/api/setup/desktop/download"+query, strings.NewReader(body))
	req.Header.Set("X-Lee-Token", s.Token())
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	s.buildHandler().ServeHTTP(rec, req)
	if strings.Contains(strings.ReplaceAll(rec.Body.String(), `\\`, `\`), s.backend.SetupPaths().Local) {
		t.Fatal("desktop API exposed a private directory")
	}
	return rec
}

func TestSetupDesktopRequest(t *testing.T) {
	f := newFakeBackend(t)
	t.Setenv("LEE_SANDBOX_LOCAL", f.paths.Local)
	t.Setenv("ProgramFiles", t.TempDir())
	s := NewServer(f)
	for _, body := range []string{`{"url":"https://invalid.example"}`, `{"path":"foreign.msix"}`, `{"egress_id":null}`, `{"egress_id":"","version":"latest"}`} {
		if got := postDesktopSetup(t, s, "", body); got.Code != 400 || got.Flushed {
			t.Fatal("invalid request accepted")
		}
	}
	if got := postDesktopSetup(t, s, "?url=external", "{}"); got.Code != 400 {
		t.Fatal("unexpected query accepted")
	}
	unlock, err := lockInstall("desktop")
	if err != nil {
		t.Fatal(err)
	}
	got := postDesktopSetup(t, s, "", "{}")
	unlock()
	if got.Code != 400 || !strings.Contains(got.Body.String(), "正在进行") {
		t.Fatal("concurrent installation not blocked")
	}
	if ClaudeDesktopStatus().packageReady() {
		t.Skip("this account already has the exact verified release")
	}
	const body = `{"egress_id":"missing"}`
	got = postDesktopSetup(t, s, "", body)
	if !got.Flushed || !strings.Contains(got.Body.String(), `"ok":false`) || !strings.Contains(got.Body.String(), "所选下载线路") {
		t.Fatal("missing exit was not rejected", got.Body.String())
	}
	offline := filepath.Join(f.paths.Local, desktopMSIXName)
	if err := os.WriteFile(offline, []byte("bad"), 0600); err != nil {
		t.Fatal(err)
	}
	got = postDesktopSetup(t, s, "", body)
	for _, want := range []string{`"phase":"verifying"`, "离线安装包", `"phase":"installing"`, `"ok":false`} {
		if !strings.Contains(got.Body.String(), want) {
			t.Fatal("bad offline file not rejected locally", got.Body.String())
		}
	}
	if data, err := os.ReadFile(offline); err != nil || string(data) != "bad" {
		t.Fatal("modified offline source")
	}
}

// Opt-in with a read-only official distribution. A nonexistent node makes
// the test fail if any attempt is made to create a network client.
func TestSetupDesktopRealPackage(t *testing.T) {
	source := os.Getenv("LEE_TEST_DESKTOP_MSIX")
	if source == "" {
		t.Skip("requires a locally supplied MSIX")
	}
	for _, dir := range []string{"", "desktop-assets"} {
		f := newFakeBackend(t)
		t.Setenv("LEE_SANDBOX_LOCAL", f.paths.Local)
		t.Setenv("ProgramFiles", t.TempDir())
		target := filepath.Join(f.paths.Local, dir, desktopMSIXName)
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			t.Fatal(err)
		}
		if err := copyFile(source, target); err != nil {
			t.Fatal(err)
		}
		s := NewServer(f)
		for _, step := range []string{`"phase":"installing"`, "直接复用"} {
			got := postDesktopSetup(t, s, "", `{"egress_id":"missing"}`)
			body := got.Body.String()
			if !strings.Contains(body, step) || !strings.Contains(body, `"package_ready":true`) || !strings.Contains(body, `"ok":true`) {
				t.Fatal("expected managed import and offline reuse", body)
			}
			st := ClaudeDesktopStatus()
			if !strings.HasPrefix(st.Exe, filepath.Join(f.paths.Local, "official-clients")+string(os.PathSeparator)) ||
				st.Audit == nil || !st.Audit.OriginalTreeValid || st.Audit.VerifiedFiles != 109 || st.Version+".0" != claudeinject.OfficialMSIXVersion {
				t.Fatal("managed client was not verified")
			}
		}
	}
}
