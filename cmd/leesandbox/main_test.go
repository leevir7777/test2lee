package main

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

func TestLockIsSingleInstanceAndRecordsURL(t *testing.T) {
	paths := sbx.Paths{Local: t.TempDir(), Roaming: filepath.Join(t.TempDir(), "roaming")}
	lock, err := acquireLock(paths)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acquireLock(paths); !errors.Is(err, errLocked) {
		t.Errorf("second acquire = %v, want errLocked", err)
	}
	if got := lockURL(paths); got != "" {
		t.Errorf("url before it is written = %q", got)
	}
	lock.writeURL("http://127.0.0.1:41234")
	if got := lockURL(paths); got != "http://127.0.0.1:41234" {
		t.Errorf("recorded url = %q", got)
	}
	if st, err := os.Stat(lockPath(paths)); err != nil || st.Size() < int64(lockRecordOffset) {
		t.Errorf("lock file = %v, %v", st, err)
	}
	lock.release()
	// The lock is gone with the handle; the file stays for the next launch.
	again, err := acquireLock(paths)
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	// The address of the instance that left is not left behind for the next
	// launch to call.
	if got := lockURL(paths); got != "" {
		t.Errorf("record after release = %q, want empty", got)
	}
	again.release()
}

func TestWorkbenchOpenFailure61(t *testing.T) {
	defer log.SetOutput(log.Writer())
	t.Setenv("LEE_SANDBOX_LOCAL", t.TempDir())
	t.Setenv("LEE_SANDBOX_ROAMING", t.TempDir())
	t.Setenv("LEE_SANDBOX_STATE_DB", t.TempDir()) // directory, never a database
	t.Setenv("LEE_SANDBOX_CANDIDATE", "")
	t.Setenv("LEE_SANDBOX_COMMIT_TOKEN", "")
	if err := run(); !sbx.IsExplicitStateDBInvalid(err) {
		t.Fatalf("startup failed without the database error: %v", err)
	}
}

func TestErrorPageShowsTheFailure(t *testing.T) {
	handler := errorPage(errors.New("WSL2 在此系统上不可用"))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("status %d, content type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	body, _ := io.ReadAll(rec.Body)
	if !strings.Contains(string(body), "WSL2 在此系统上不可用") || !strings.Contains(string(body), "prefers-color-scheme") {
		t.Errorf("page = %s", body)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/other", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", rec.Code)
	}
}

func TestTrimLockRecord(t *testing.T) {
	if got := trimLockRecord(nil); got != "" {
		t.Errorf("empty record = %q", got)
	}
	if got := trimLockRecord([]byte("\x00\x00\x00\x00 http://127.0.0.1:1 \n\x00\x00")); got != "http://127.0.0.1:1" {
		t.Errorf("record in a cleared-size buffer = %q", got)
	}
	if got := trimLockRecord(make([]byte, lockRecordSize)); got != "" {
		t.Errorf("cleared record = %q", got)
	}
}

func TestDeriveOperationIDFromCanonicalReadyFile(t *testing.T) {
	readyFile := filepath.Join(t.TempDir(), "updates", "op-legacy-0228", "ready.json")
	if got := deriveOperationIDFromReadyFile(readyFile); got != "op-legacy-0228" {
		t.Fatalf("derived operation ID = %q, want op-legacy-0228", got)
	}

	nonCanonical := []string{
		"",
		filepath.Join(t.TempDir(), "ready.json"),
		filepath.Join(t.TempDir(), "updates", "ready.json"),
		filepath.Join(t.TempDir(), "updates", "op-x", "other.json"),
		filepath.Join(t.TempDir(), "updates", "..", "ready.json"),
	}
	for _, path := range nonCanonical {
		if got := deriveOperationIDFromReadyFile(path); got != "" {
			t.Fatalf("derive(%q) = %q, want empty for non-canonical/unsafe path", path, got)
		}
	}
}

func TestParseUpdateReadyArgsLegacyTwoArguments(t *testing.T) {
	readyFile := filepath.Join(t.TempDir(), "updates", "op-from-ready-path", "ready.json")
	args := []string{"--update-ready-file", readyFile, "--update-ready-token", "legacy-token"}
	gotFile, gotToken, gotOp := parseUpdateReadyArgs(args)
	if gotFile != readyFile || gotToken != "legacy-token" || gotOp != "op-from-ready-path" {
		t.Fatalf("legacy parse = (%q,%q,%q), want (%q,legacy-token,op-from-ready-path)", gotFile, gotToken, gotOp, readyFile)
	}

	explicit := []string{
		"--update-ready-file=" + readyFile,
		"--update-ready-token=tok",
		"--update-operation-id=explicit-op",
	}
	_, _, gotOp = parseUpdateReadyArgs(explicit)
	if gotOp != "explicit-op" {
		t.Fatalf("explicit operation ID = %q, want explicit-op", gotOp)
	}

	blankExplicit := []string{
		"--update-ready-file", readyFile,
		"--update-ready-token", "tok",
		"--update-operation-id", "   ",
	}
	_, _, gotOp = parseUpdateReadyArgs(blankExplicit)
	if gotOp != "op-from-ready-path" {
		t.Fatalf("blank explicit operation ID should fall back to path derivation, got %q", gotOp)
	}
}

// R34-01/R32-01: a legacy finalize error must force OK=false in the payload
// that is both written to the ready file and served by the live HTTP checker.
func TestApplyLegacyFinalizeFailure(t *testing.T) {
	healthy := sbx.UpdateReadyStatus{OK: true, Version: "0.2.32", OperationID: "op-legacy"}
	got := applyLegacyFinalizeFailure(healthy, errors.New("pointer write failed"))
	if got.OK {
		t.Fatalf("failed finalize must force OK=false: %+v", got)
	}
	if !strings.Contains(got.Error, "pointer write failed") {
		t.Fatalf("error detail missing: %q", got.Error)
	}

	readyFile := filepath.Join(t.TempDir(), "ready.json")
	if err := sbx.WriteUpdateReadyFile(readyFile, got); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(readyFile)
	if err != nil {
		t.Fatal(err)
	}
	var onDisk sbx.UpdateReadyStatus
	if err := json.Unmarshal(raw, &onDisk); err != nil {
		t.Fatal(err)
	}
	if onDisk.OK {
		t.Fatalf("ready file must not publish OK=true after finalize failure: %s", raw)
	}
	if !strings.Contains(onDisk.Error, "pointer write failed") {
		t.Fatalf("ready file error missing detail: %q", onDisk.Error)
	}

	// No finalize error: the healthy payload is untouched.
	unchanged := applyLegacyFinalizeFailure(healthy, nil)
	if !unchanged.OK || unchanged.Error != "" {
		t.Fatalf("nil error must leave payload unchanged: %+v", unchanged)
	}

	// Already-failed payload keeps its original error and gains the finalize
	// failure instead of being silently replaced.
	already := sbx.UpdateReadyStatus{OK: false, Error: "database not ready"}
	combined := applyLegacyFinalizeFailure(already, errors.New("commit rejected"))
	if combined.OK {
		t.Fatalf("already-failed payload must stay not OK")
	}
	if !strings.Contains(combined.Error, "database not ready") ||
		!strings.Contains(combined.Error, "commit rejected") {
		t.Fatalf("both errors should be preserved: %q", combined.Error)
	}
}

func TestHeadlessShutdownGate64(t *testing.T) {
	root := t.TempDir()
	marker := filepath.Join(root, "shutdown")
	t.Setenv("LEE_SANDBOX_TEST_SHUTDOWN_FILE", marker)
	for mask := 0; mask < 8; mask++ {
		for i, key := range []string{"LEE_SANDBOX_TEST_HEADLESS", "LEE_SANDBOX_LOCAL", "LEE_SANDBOX_ROAMING"} {
			value := ""
			if mask&(1<<i) != 0 {
				value = []string{"1", filepath.Join(root, "local"), filepath.Join(root, "roaming")}[i]
			}
			t.Setenv(key, value)
		}
		if got := headlessShutdownFile(); (got == marker) != (mask == 7) {
			t.Fatal("unexpected test marker", mask, got)
		}
	}
}
