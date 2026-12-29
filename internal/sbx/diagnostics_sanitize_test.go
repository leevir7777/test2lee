package sbx

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 合成的“机密”只存在于本测试，不读取任何真实凭据。
const (
	synthSK       = "sk-testSANITIZEsecret9f8e7d6c5b4a"
	synthToken    = "tok_ABC123XYZ789secretvalue"
	synthPass     = "hunter2-pw-zzz"
	synthURLUser  = "https://dbuser:DbPass998877@10.0.0.1:5432/prod"
	synthProxyURL = "http://proxyuser:ProxyPass4242@127.0.0.1:10808"
	synthHome     = `C:\Users\secretuser-zhang\Documents\work`
)

func TestRedactSecretText(t *testing.T) {
	cases := []struct {
		name string
		in   string
		bad  []string
		good []string
	}{
		{"openai key", "key is " + synthSK + " done", []string{synthSK}, []string{"[REDACTED"}},
		{"token kv", "authorization token=" + synthToken, []string{synthToken}, []string{"token=[REDACTED]"}},
		{"password kv", "password=" + synthPass, []string{synthPass}, []string{"password=[REDACTED]"}},
		{"url userinfo", "connect " + synthURLUser, []string{"DbPass998877", "dbuser:DbPass", "dbuser"}, []string{"[REDACTED]@"}},
		{"proxy url", synthProxyURL, []string{"ProxyPass4242", "proxyuser"}, []string{"[REDACTED]@"}},
		{"bearer", "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig", []string{"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "payload.sig"}, []string{"Authorization"}},
		{"windows home", synthHome, []string{"secretuser-zhang"}, []string{"~"}},
		{"clean text untouched", "沙箱运行正常，已处理 3 个会话", nil, []string{"沙箱运行正常"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := redactSecretText(tc.in)
			for _, b := range tc.bad {
				if strings.Contains(got, b) {
					t.Fatalf("redaction leaked %q in %q", b, got)
				}
			}
			for _, g := range tc.good {
				if !strings.Contains(got, g) {
					t.Fatalf("expected %q in %q", g, got)
				}
			}
		})
	}
}

func TestSafeDiagnosticCollectionsDropFreeText(t *testing.T) {
	ops := []Operation{{
		ID: "op_1", Kind: "task", Target: "sbx_1", Title: "prompt with " + synthSK,
		Status: "failed", Detail: "command failed " + synthPass, Error: "token=" + synthToken,
		StartedAt: "2026-12-25T00:00:00Z", FinishedAt: "2026-12-25T00:01:00Z",
	}}
	notices := []Notice{{
		ID: "n_1", Level: "error", Title: "Claude: " + synthSK,
		Body:      "url " + synthURLUser,
		Message:   "token=" + synthToken,
		CreatedAt: "2026-12-25T00:00:00Z",
	}}
	tasks := []AITask{{
		ID: "task_1", SandboxID: "sbx_1", Kind: "shell", Title: "secret prompt " + synthSK,
		Command: "echo " + synthPass, Output: synthToken, Cwd: synthHome,
		Status: "failed", StartedAt: "2026-12-25T00:00:00Z", CreatedAt: "2026-12-25T00:00:00Z",
	}}
	safe := buildSafeDiagnosticPayload(ops, notices, tasks, nil, DiagnosticsReport{})

	raw, err := json.Marshal(safe)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{synthSK, synthToken, synthPass, synthURLUser, synthProxyURL, "DbPass998877", "secretuser-zhang", "echo " + synthPass} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("safe payload leaked %q: %s", secret, raw)
		}
	}
	// Structured status/id remain.
	if !bytes.Contains(raw, []byte(`"id":"op_1"`)) {
		t.Fatalf("operation id should remain: %s", raw)
	}
	if !bytes.Contains(raw, []byte(`"status":"failed"`)) {
		t.Fatalf("status should remain: %s", raw)
	}
}

func TestExportDiagnosticsZipIsSafeAndManifestMatches(t *testing.T) {
	svc := newFeatureService(t)
	svc.AddNotice("error", "Claude: "+synthSK, "token="+synthToken+" url="+synthURLUser, "sbx_1")
	if err := svc.updateTask(AITask{
		ID: "task_x", SandboxID: "sbx_1", Kind: "shell", Title: synthSK,
		Command: "curl " + synthProxyURL, Output: synthPass, Status: "failed",
		StartedAt: "2026-12-25T00:00:00Z", CreatedAt: "2026-12-25T00:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	path, _, err := svc.ExportDiagnostics(t.Context())
	if err != nil {
		t.Fatalf("export failed: %v", err)
	}
	if path == "" {
		t.Fatal("empty export path")
	}
	zf, err := diagnosticTestZIP(t, path)
	if err != nil {
		t.Fatal(err)
	}

	var all bytes.Buffer
	var manifest *DiagnosticsManifest
	for _, f := range zf.File {
		if f.Name == "diagnostics-manifest.json" {
			rc, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(rc)
			if err != nil {
				t.Fatal(err)
			}
			rc.Close()
			var m DiagnosticsManifest
			if err := json.Unmarshal(data, &m); err != nil {
				t.Fatalf("manifest invalid: %v", err)
			}
			manifest = &m
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		buf := &bytes.Buffer{}
		if _, err := buf.ReadFrom(rc); err != nil {
			rc.Close()
			t.Fatal(err)
		}
		rc.Close()
		all.Write(buf.Bytes())
		// Verify per-file digest in manifest.
		var listed *DiagnosticsFile
		for i := range manifest.Files {
			if manifest.Files[i].Name == f.Name {
				listed = &manifest.Files[i]
				break
			}
		}
		if listed == nil {
			t.Fatalf("file %s missing from manifest", f.Name)
		}
		sum := sha256.Sum256(buf.Bytes())
		if got := hex.EncodeToString(sum[:]); got != listed.SHA256 {
			t.Fatalf("digest mismatch for %s: got %s want %s", f.Name, got, listed.SHA256)
		}
	}
	if manifest == nil {
		t.Fatal("manifest entry missing")
	}
	for _, secret := range []string{synthSK, synthToken, synthPass, synthURLUser, synthProxyURL, "DbPass998877", "ProxyPass4242", "secretuser-zhang"} {
		if bytes.Contains(all.Bytes(), []byte(secret)) {
			t.Fatalf("zip leaked secret %q", secret)
		}
	}
	if len(manifest.Files) < 4 {
		t.Fatalf("expected at least report/ops/notices/prefs/tasks, got %d", len(manifest.Files))
	}
}

func TestExportDiagnosticsWriteFailureNotSuccess(t *testing.T) {
	svc := newFeatureService(t)
	// Block creation of the diagnostics directory with a regular file.
	blocker := filepath.Join(svc.Paths.Local, "diagnostics")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := svc.ExportDiagnostics(t.Context())
	if err == nil {
		t.Fatal("expected export failure when diagnostics dir cannot be created")
	}
	// No success operation should be recorded for a failed export.
	for _, op := range svc.Operations() {
		if op.Kind == "diagnostics-export" && op.Status == "done" {
			t.Fatalf("failed export must not be marked done: %+v", op)
		}
	}
}
