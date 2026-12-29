//go:build windows

package sbx

import (
	"archive/zip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// ---------- R3-14: min_updater is actually compared ----------

func r3ValidEnvelope(seq int64, version, minUpdater string) *ReleaseEnvelope {
	now := time.Now().UTC()
	return &ReleaseEnvelope{
		Schema: releaseEnvelopeSchemaVersion, KeyID: "k", Channel: BuildChannel,
		Version: version, GitCommit: strings.Repeat("a", 40), OS: runtime.GOOS, Arch: runtime.GOARCH,
		ReleaseSeq: seq, IssuedAt: now.Add(-time.Minute).Format(time.RFC3339),
		ExpiresAt: now.Add(time.Hour).Format(time.RFC3339),
		ZIPSize:   1, ZIPSHA256: strings.Repeat("b", 64), ManifestSHA256: strings.Repeat("c", 64),
		MinUpdater: minUpdater,
	}
}

func TestR3MinUpdaterVersionComparison(t *testing.T) {
	cases := []struct {
		name    string
		current string
		min     string
		wantErr bool
	}{
		{"current below min rejected", "0.2.29", "0.2.30", true},
		{"current equal min allowed", "0.2.30", "0.2.30", false},
		{"current above min allowed", "0.2.31", "0.2.30", false},
		{"prerelease below release min", "0.2.30-dev", "0.2.30", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := r3ValidEnvelope(1, "0.2.31", tc.min)
			err := validateEnvelopePolicyForVersion(env, time.Now(), 0, tc.current)
			if tc.wantErr && err == nil {
				t.Fatalf("expected rejection for current=%s min=%s", tc.current, tc.min)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for current=%s min=%s: %v", tc.current, tc.min, err)
			}
			if tc.wantErr && !errors.Is(err, ErrReleaseUntrusted) {
				t.Fatalf("error must wrap ErrReleaseUntrusted, got %v", err)
			}
		})
	}
}

// ---------- R3-16: actual extracted bytes / declared-zero mismatch ----------

func TestR3ZipDeclaredZeroActualBytesRejected(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "bomb.zip")
	content := []byte("actual-non-empty-payload")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("payload.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	// Patch the central-directory uncompressed size field (offset 24 of the
	// PK\x01\x02 header) to zero, lying that the entry is empty.
	raw, err := os.ReadFile(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	idx := bytesIndex(raw, []byte{0x50, 0x4b, 0x01, 0x02})
	if idx < 0 {
		t.Fatal("central directory not found")
	}
	raw[idx+24] = 0
	raw[idx+25] = 0
	raw[idx+26] = 0
	raw[idx+27] = 0
	if err := os.WriteFile(zipPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(dir, "out")
	err = extractUpdateZip(zipPath, dest)
	if err == nil {
		t.Fatal("declared-size corruption must be rejected during extraction")
	}
	if _, statErr := os.Stat(filepath.Join(dest, "payload.bin")); !os.IsNotExist(statErr) {
		t.Fatal("partial extracted file must be removed on size mismatch")
	}

	// Direct branch coverage for a declared-zero non-empty entry and truncation.
	if err := verifyExtractedEntrySize("payload.bin", 24, 0); !errors.Is(err, ErrZipDeclaredSizeMismatch) {
		t.Fatalf("declared zero with actual bytes must be ErrZipDeclaredSizeMismatch, got %v", err)
	}
	if err := verifyExtractedEntrySize("payload.bin", 10, 24); !errors.Is(err, ErrZipDeclaredSizeMismatch) {
		t.Fatalf("truncated entry must be ErrZipDeclaredSizeMismatch, got %v", err)
	}
	if err := verifyExtractedEntrySize("empty.bin", 0, 0); err != nil {
		t.Fatalf("genuine empty entry must pass: %v", err)
	}
}

func bytesIndex(haystack, needle []byte) int {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		match := true
		for j := range needle {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// ---------- R3-13: live foreign owner (same or different op id) is never deleted ----------

func TestR3LiveForeignPIDLockNotStolen(t *testing.T) {
	s := newV030Service(t)
	lockPath := s.updateLockPath()
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		t.Fatal(err)
	}

	// Spawn a real independent live process (ping) and fence its creation time.
	cmd := exec.Command("ping", "-n", "30", "127.0.0.1")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot spawn ping on this host: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	ownerPID := cmd.Process.Pid
	createdAt := processCreationUnix(ownerPID)
	if createdAt <= 0 {
		t.Skip("process creation time unavailable; fence check skipped")
	}

	meta := updateLockRecord{
		PID:              ownerPID,
		ProcessCreatedAt: createdAt,
		OperationID:      "op-live",
		Phase:            "applying",
		LeaseID:          "lease-live",
		OwnerIdentity:    "foreign",
	}
	if err := writeUpdateLock(lockPath, meta); err != nil {
		t.Fatal(err)
	}

	// A different operation id / same PID-independent caller must be rejected
	// and the lock retained.
	other := newUpdateOperation("apply", "0.2.31", "0.2.30", "c")
	other.ID = "op-other"
	if err := s.acquireUpdateLock(other); !errors.Is(err, ErrUpdateAlreadyRunning) {
		t.Fatalf("foreign live owner must block acquisition, got %v", err)
	}
	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("live owner lock must not be removed: %v", err)
	}

	// Same operation id but a different live PID is also a foreign owner:
	// the old code fell through and deleted the lock.
	sameOp := newUpdateOperation("apply", "0.2.31", "0.2.30", "c")
	sameOp.ID = "op-live"
	if err := s.acquireUpdateLock(sameOp); !errors.Is(err, ErrUpdateAlreadyRunning) {
		t.Fatalf("same op id but different live PID must not steal the lock, got %v", err)
	}
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"pid":`+fmt.Sprint(ownerPID)) {
		t.Fatalf("original owner lock content changed: %s", raw)
	}
}

// ---------- R3-01: generation commit authorization gate ----------

func r3GenAuthService(t *testing.T, opID, phase, targetVer, targetCommit, candidateDB string) (*Service, *DeploymentGeneration) {
	t.Helper()
	s := newV030Service(t)
	ctl, err := s.UpdateControl()
	if err != nil {
		t.Fatal(err)
	}
	genID := "gen-" + opID
	gen := &DeploymentGeneration{
		GenerationID:    genID,
		JobID:           opID,
		CandidateDBPath: candidateDB,
		DBPath:          candidateDB,
	}
	if err := ctl.CreateDeploymentGeneration(gen); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ctl.CreateOrGetJob(&UpdateJobRecord{
		ID: opID, IdempotencyKey: opID, Kind: "apply",
		TargetVersion: targetVer, TargetCommit: targetCommit,
		CandidateDBPath: candidateDB, Phase: phase, OwnerIdentity: "owner",
		OwnerPID: os.Getpid(), LeaseEpoch: 1,
	}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEE_SANDBOX_CANDIDATE", "1")
	t.Setenv("LEE_SANDBOX_STATE_DB", candidateDB)
	return s, gen
}

func TestR3CandidateCommitAuthorization(t *testing.T) {
	cand := filepath.Join(t.TempDir(), "candidate-state.db")
	oldVer, oldCommit := BuildVersion, BuildCommit
	BuildVersion = "0.2.31"
	BuildCommit = "target-commit-aaaa"
	t.Cleanup(func() { BuildVersion, BuildCommit = oldVer, oldCommit })

	t.Run("authorized matching ready job", func(t *testing.T) {
		s, gen := r3GenAuthService(t, "op-ok", jobPhaseCandidateReady, "0.2.31", "target-commit-aaaa", cand)
		if err := authorizeCandidateCommit(s, "op-ok", gen); err != nil {
			t.Fatalf("matching candidate should be authorized: %v", err)
		}
	})
	t.Run("wrong version rejected", func(t *testing.T) {
		s, gen := r3GenAuthService(t, "op-ver", jobPhaseCandidateReady, "0.2.30", "target-commit-aaaa", cand)
		if err := authorizeCandidateCommit(s, "op-ver", gen); err == nil {
			t.Fatal("version mismatch must reject commit")
		}
	})
	t.Run("wrong commit rejected", func(t *testing.T) {
		s, gen := r3GenAuthService(t, "op-commit", jobPhaseCandidateReady, "0.2.31", "other-commit", cand)
		if err := authorizeCandidateCommit(s, "op-commit", gen); err == nil {
			t.Fatal("commit mismatch must reject commit")
		}
	})
	t.Run("failed job rejected", func(t *testing.T) {
		s, gen := r3GenAuthService(t, "op-fail", jobPhaseFailed, "0.2.31", "target-commit-aaaa", cand)
		if err := authorizeCandidateCommit(s, "op-fail", gen); err == nil {
			t.Fatal("failed job must not commit")
		}
	})
	t.Run("candidate db path mismatch rejected", func(t *testing.T) {
		s, gen := r3GenAuthService(t, "op-db", jobPhaseCandidateReady, "0.2.31", "target-commit-aaaa", cand)
		t.Setenv("LEE_SANDBOX_STATE_DB", filepath.Join(t.TempDir(), "other.db"))
		if err := authorizeCandidateCommit(s, "op-db", gen); err == nil {
			t.Fatal("state DB mismatch must reject commit")
		}
	})
	t.Run("missing candidate env rejected", func(t *testing.T) {
		s, gen := r3GenAuthService(t, "op-env", jobPhaseCandidateReady, "0.2.31", "target-commit-aaaa", cand)
		t.Setenv("LEE_SANDBOX_CANDIDATE", "")
		if err := authorizeCandidateCommit(s, "op-env", gen); err == nil {
			t.Fatal("non-candidate process must not commit")
		}
	})
}

func TestR3CandidateCommitFallbackJSONOpFailureRejected(t *testing.T) {
	s := newV030Service(t)
	cand := filepath.Join(t.TempDir(), "candidate-state.db")
	oldVer, oldCommit := BuildVersion, BuildCommit
	BuildVersion = "0.2.31"
	BuildCommit = "c"
	t.Cleanup(func() { BuildVersion, BuildCommit = oldVer, oldCommit })
	t.Setenv("LEE_SANDBOX_CANDIDATE", "1")
	t.Setenv("LEE_SANDBOX_STATE_DB", cand)

	op := newUpdateOperation("apply", "0.2.31", "0.2.30", "c")
	op.ID = "op-json-failed"
	op.Phase = "failed"
	op.CandidateDBPath = cand
	if err := s.saveUpdateOp(op); err != nil {
		t.Fatal(err)
	}
	gen := &DeploymentGeneration{GenerationID: "gen-" + op.ID, JobID: op.ID, CandidateDBPath: cand}
	if err := authorizeCandidateCommit(s, op.ID, gen); err == nil {
		t.Fatal("terminal/failed JSON operation must not authorize commit")
	}
}

// ---------- R3-02: accepted release seq persists and replays after restart ----------

func TestR3AcceptedReleaseSeqPersistsAcrossControlReopen(t *testing.T) {
	s := newV030Service(t)
	s.markReleaseAccepted(11)

	ctl2, err := OpenUpdateControlDB(s.Paths.UpdateControlDB())
	if err != nil {
		t.Fatal(err)
	}
	defer ctl2.Close()
	got, err := ctl2.AcceptedReleaseSeq(BuildChannel)
	if err != nil {
		t.Fatal(err)
	}
	if got != 11 {
		t.Fatalf("accepted seq not persisted: %d", got)
	}
	// Older/equal envelope replay must be rejected by policy.
	env := r3ValidEnvelope(11, "0.2.31", "0.2.30")
	if err := validateEnvelopePolicyForVersion(env, time.Now(), 11, BuildVersion); err == nil {
		t.Fatal("release_seq <= accepted must be rejected")
	}
}

// ---------- R3-02: active job fields survive a release-cache refresh ----------

func TestR3CacheRefreshDoesNotOverwriteActiveJob(t *testing.T) {
	active := UpdateInfo{
		State: "applying", OperationID: "op-active", ApplyOpID: "op-active",
		LatestVersion: "0.2.31", DownloadURL: "http://x/a.zip",
	}
	fresh := UpdateInfo{
		Available: true, LatestVersion: "0.2.32", DownloadURL: "http://x/b.zip",
		ReleaseSeq: 99,
	}
	merged := mergeReleaseCache(active, fresh)
	if merged.OperationID != "op-active" || merged.State != "applying" {
		t.Fatalf("active operation/state overwritten by release refresh: %+v", merged)
	}
	if merged.LatestVersion != "0.2.32" {
		t.Fatalf("new release metadata should still be exposed: %q", merged.LatestVersion)
	}
	// An active download owns the URL; a refreshed release must not swap it.
	if merged.DownloadURL != "http://x/a.zip" {
		t.Fatalf("active download URL must be retained, got %q", merged.DownloadURL)
	}
}

// ---------- R3-02: real DownloadUpdate creates durable job + steps/events ----------

func TestR3DownloadUpdateWiresDurableJob(t *testing.T) {
	s := newV030Service(t)
	info := s.LoadUpdateInfo()
	info.Available = true
	info.Trusted = true
	info.LatestVersion = "0.2.31"
	info.DownloadURL = "http://127.0.0.1:1/refused.zip"
	info.SHA256 = strings.Repeat("0", 64)
	info.Size = 1
	info.ReleaseKeyID = "k"
	info.ReleaseSeq = 3
	if err := s.saveUpdateInfo(info); err != nil {
		t.Fatal(err)
	}
	// LoadUpdateInfo merges the release cache; Trusted is carried there.
	if err := s.saveReleaseCache(info); err != nil {
		t.Fatal(err)
	}

	_, dlErr := s.DownloadUpdate(context.Background())
	t.Logf("first download returned: %v", dlErr)
	// Network failure is expected; the durable job must already exist and
	// carry the downloading step and a failure transition.
	ctl, err := s.UpdateControl()
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := ctl.ListJobs("", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 1 {
		t.Fatalf("expected exactly one durable job, got %d", len(jobs))
	}
	job := jobs[0]
	if job.Kind != "download" || job.TargetVersion != "0.2.31" || job.ReleaseSeq != 3 {
		t.Fatalf("job immutable fields wrong: %+v", job)
	}
	if job.Phase != jobPhaseFailed && job.Phase != jobPhaseDownloading {
		t.Fatalf("expected downloading/failed phase, got %q", job.Phase)
	}
	var stepCount, eventCount int
	if err := ctl.db.QueryRow(`SELECT COUNT(*) FROM app_update_steps WHERE job_id=?`, job.ID).Scan(&stepCount); err != nil {
		t.Fatal(err)
	}
	if stepCount == 0 {
		t.Fatal("download must record at least one step")
	}
	if err := ctl.db.QueryRow(`SELECT COUNT(*) FROM app_update_events WHERE job_id=?`, job.ID).Scan(&eventCount); err != nil {
		t.Fatal(err)
	}
	if eventCount == 0 {
		t.Fatal("download must append timeline events")
	}

	// Idempotency: a repeated download for the same operation must not insert
	// a second job row.
	_, _ = s.DownloadUpdate(context.Background())
	jobs2, _ := ctl.ListJobs("", 10)
	if len(jobs2) != 1 {
		t.Fatalf("repeated download must reuse the same job, got %d rows", len(jobs2))
	}
}

// ---------- R3-05: GitHub release-asset envelope discovery ----------

func r3GitHubServer(t *testing.T, envBytes, sigBytes []byte, includeSig bool) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		assets := []map[string]any{
			{"name": "LeeSandbox-0.2.31.zip", "browser_download_url": "http://" + r.Host + "/dl/LeeSandbox.zip", "size": 1},
			{"name": "release-envelope.json", "browser_download_url": "http://" + r.Host + "/dl/release-envelope.json"},
		}
		if includeSig {
			assets = append(assets, map[string]any{
				"name":                 "release-envelope.sig",
				"browser_download_url": "http://" + r.Host + "/dl/release-envelope.sig",
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v0.2.31", "html_url": "http://github/x/y/releases/tag/v0.2.31",
			"assets": assets,
		})
	})
	mux.HandleFunc("/dl/release-envelope.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(envBytes)
	})
	mux.HandleFunc("/dl/release-envelope.sig", func(w http.ResponseWriter, r *http.Request) {
		if sigBytes == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(sigBytes)
	})
	mux.HandleFunc("/dl/LeeSandbox.zip", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("PK\x03\x04"))
	})
	return httptest.NewServer(mux)
}

func TestR3GitHubEnvelopeDiscovery(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubHex := hex.EncodeToString(pub)
	oldTrust := TrustedReleaseKeysJSON
	TrustedReleaseKeysJSON = fmt.Sprintf(`{"keys":[{"key_id":"gh","public_key_hex":%q}]}`, pubHex)
	t.Cleanup(func() { TrustedReleaseKeysJSON = oldTrust })

	oldVer := BuildVersion
	BuildVersion = "0.2.30"
	t.Cleanup(func() { BuildVersion = oldVer })

	env := r3ValidEnvelope(1, "0.2.31", "0.2.30")
	env.KeyID = "gh"
	env.GitCommit = strings.Repeat("b", 40)
	envBytes, _ := json.Marshal(env)
	sig := ed25519.Sign(priv, envBytes)
	sigHex := []byte(hex.EncodeToString(sig))

	t.Run("signed github assets accepted", func(t *testing.T) {
		srv := r3GitHubServer(t, envBytes, sigHex, true)
		defer srv.Close()
		t.Setenv("LEE_SANDBOX_UPDATE_URL", srv.URL+"/releases/latest")
		s := newV030Service(t)
		info, err := s.CheckUpdate(context.Background())
		if err != nil {
			t.Fatalf("valid GitHub envelope should be accepted: %v", err)
		}
		if !info.Trusted || info.GitCommit != strings.Repeat("b", 40) {
			t.Fatalf("envelope identity not adopted: trusted=%v commit=%q", info.Trusted, info.GitCommit)
		}
	})

	t.Run("missing signature hard rejects", func(t *testing.T) {
		srv := r3GitHubServer(t, envBytes, nil, false)
		defer srv.Close()
		t.Setenv("LEE_SANDBOX_UPDATE_URL", srv.URL+"/releases/latest")
		s := newV030Service(t)
		_, err := s.CheckUpdate(context.Background())
		if !errors.Is(err, ErrReleaseUntrusted) {
			t.Fatalf("missing GitHub signature must hard reject, got %v", err)
		}
	})

	t.Run("bad signature hard rejects", func(t *testing.T) {
		bad := []byte(hex.EncodeToString(make([]byte, 64)))
		srv := r3GitHubServer(t, envBytes, bad, true)
		defer srv.Close()
		t.Setenv("LEE_SANDBOX_UPDATE_URL", srv.URL+"/releases/latest")
		s := newV030Service(t)
		_, err := s.CheckUpdate(context.Background())
		if !errors.Is(err, ErrReleaseUntrusted) {
			t.Fatalf("bad GitHub signature must hard reject, got %v", err)
		}
	})
}

// TestR3RecoveryClearsCandidateEnvForChild drives the real Start-RecoveryOnce
// PowerShell function and a real child batch process. The failed candidate was
// launched with LEE_SANDBOX_CANDIDATE/STATE_DB/ACTIVE_POINTER; the recovered
// process must not inherit them, otherwise a same-source 0.2.30 recovery binary
// could run the ready hook and commit the candidate pointer / clear the
// maintenance barrier.
func TestR3RecoveryClearsCandidateEnvForChild(t *testing.T) {
	svc := newV030Service(t)
	scriptPath := r2RenderFunctionsScript(t, svc, "r3-env")
	dir := t.TempDir()
	outFile := filepath.Join(dir, "child-env.txt")
	probe := filepath.Join(dir, "probe.cmd")

	var b strings.Builder
	b.WriteString("@echo off\r\n")
	b.WriteString("set \"OUT=" + outFile + "\"\r\n")
	b.WriteString("echo CHILD_RAN=1 >>\"%OUT%\"\r\n")
	for _, name := range []string{
		"LEE_SANDBOX_CANDIDATE", "LEE_SANDBOX_STATE_DB",
		"LEE_SANDBOX_DB_PATH", "LEE_SANDBOX_ACTIVE_POINTER",
	} {
		fmt.Fprintf(&b, "if defined %s (echo %s=DEFINED>>\"%%OUT%%\") else (echo %s=UNDEFINED>>\"%%OUT%%\")\r\n",
			name, name, name)
	}
	if err := os.WriteFile(probe, []byte(b.String()), 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv("LEE_SANDBOX_CANDIDATE", "1")
	t.Setenv("LEE_SANDBOX_STATE_DB", filepath.Join(dir, "candidate.db"))
	t.Setenv("LEE_SANDBOX_DB_PATH", filepath.Join(dir, "candidate.db"))
	t.Setenv("LEE_SANDBOX_ACTIVE_POINTER", filepath.Join(dir, "active-pointer.json"))

	body := fmt.Sprintf(
		"$proc = Start-RecoveryOnce '%s' 'r3-env-probe' '' '' '' $false; "+
			"if (-not $proc) { throw 'Start-RecoveryOnce returned null' }; "+
			"Start-Sleep -Milliseconds 1500", probe)
	psOut, err := r2RunPowerShellBody(t, scriptPath, body)
	if err != nil {
		t.Fatalf("Start-RecoveryOnce failed: %v\n%s", err, psOut)
	}

	var raw string
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if data, rerr := os.ReadFile(outFile); rerr == nil {
			raw = string(data)
			if strings.Contains(raw, "CHILD_RAN=1") {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !strings.Contains(raw, "CHILD_RAN=1") {
		t.Fatalf("recovery child did not run / write env report:\n%s", raw)
	}
	for _, name := range []string{
		"LEE_SANDBOX_CANDIDATE", "LEE_SANDBOX_STATE_DB",
		"LEE_SANDBOX_DB_PATH", "LEE_SANDBOX_ACTIVE_POINTER",
	} {
		if strings.Contains(raw, name+"=DEFINED") {
			t.Fatalf("recovered child inherited candidate env %s:\n%s", name, raw)
		}
		if !strings.Contains(raw, name+"=UNDEFINED") {
			t.Fatalf("expected %s=UNDEFINED in child report:\n%s", name, raw)
		}
	}
}

// TestR3ClearMaintenanceMarkerAfterHealthyRecovery verifies the PowerShell
// barrier cleanup scans the default/current/candidate DB directories and
// removes update-maintenance.json only after a healthy start.
func TestR3ClearMaintenanceMarkerAfterHealthyRecovery(t *testing.T) {
	svc := newV030Service(t)
	scriptPath := r2RenderFunctionsScript(t, svc, "r3-maint")

	type dbFile struct {
		path string
		dir  string
	}
	var files []dbFile
	for _, sub := range []string{"roaming", "legacy", "cand"} {
		d := filepath.Join(t.TempDir(), sub)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		m := filepath.Join(d, "update-maintenance.json")
		if err := os.WriteFile(m, []byte(`{"phase":"draining_writers"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		files = append(files, dbFile{path: filepath.Join(d, "state.db"), dir: d})
	}

	body := fmt.Sprintf(
		"$dbPath='%s'; $legacyDefaultDB='%s'; $candidateDbPath='%s'; Clear-UpdateMaintenanceMarker",
		files[0].path, files[1].path, files[2].path)
	psOut, err := r2RunPowerShellBody(t, scriptPath, body)
	if err != nil {
		t.Fatalf("Clear-UpdateMaintenanceMarker failed: %v\n%s", err, psOut)
	}
	for _, f := range files {
		m := filepath.Join(f.dir, "update-maintenance.json")
		if _, err := os.Stat(m); !os.IsNotExist(err) {
			t.Fatalf("maintenance marker should be removed at %s (err=%v)", m, err)
		}
	}
}

// TestR3ApplyFailureWiresDurableJob drives the real ApplyUpdateWithOptions
// production path: a trusted, fully identity-pinned staged package whose
// extraction fails must create/claim the durable control job, record the
// prepared step, CAS it to failed, and append events. This is not a direct
// control-DB call.
func TestR3ApplyFailureWiresDurableJob(t *testing.T) {
	oldVer, oldCommit := BuildVersion, BuildCommit
	BuildVersion = "0.2.30"
	BuildCommit = "source-0230"
	t.Cleanup(func() { BuildVersion, BuildCommit = oldVer, oldCommit })

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldTrust := TrustedReleaseKeysJSON
	TrustedReleaseKeysJSON = fmt.Sprintf(`{"keys":[{"key_id":"gh","public_key_hex":%q}]}`, hex.EncodeToString(pub))
	t.Cleanup(func() { TrustedReleaseKeysJSON = oldTrust })

	s := newV030Service(t)
	dir := t.TempDir()
	staged := filepath.Join(dir, "staged.zip")
	// Structurally invalid ZIP: SHA matches the envelope, extraction is the
	// failure point, before any PowerShell launch.
	pkgBytes := []byte("this is not a zip archive")
	if err := os.WriteFile(staged, pkgBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pkgBytes)
	realSHA := hex.EncodeToString(sum[:])

	env := r3ValidEnvelope(7, "0.2.31", "0.2.29")
	env.KeyID = "gh"
	env.GitCommit = strings.Repeat("c", 40)
	env.ZIPSHA256 = realSHA
	env.ZIPSize = int64(len(pkgBytes))
	env.ManifestSHA256 = strings.Repeat("d", 64)
	envBytes, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, envBytes)
	id, err := VerifyEnvelope(envBytes, sig, 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.persistReleaseIdentity(id, envBytes, sig); err != nil {
		t.Fatal(err)
	}

	info := s.LoadUpdateInfo()
	info.Trusted = true
	info.State = "downloaded"
	info.LatestVersion = "0.2.31"
	info.GitCommit = env.GitCommit
	info.SHA256 = realSHA
	info.ManifestSHA256 = env.ManifestSHA256
	info.Size = int64(len(pkgBytes))
	info.StagedPath = staged
	info.ReleaseKeyID = env.KeyID
	info.ReleaseSeq = env.ReleaseSeq
	info.DownloadURL = "http://127.0.0.1:1/staged.zip"
	if err := s.saveUpdateInfo(info); err != nil {
		t.Fatal(err)
	}
	if err := s.saveReleaseCache(info); err != nil {
		t.Fatal(err)
	}

	_, applyErr := s.ApplyUpdateWithOptions(context.Background(), UpdateApplyOptions{})
	if applyErr == nil {
		t.Fatal("expected apply to fail on invalid archive")
	}

	ctl, err := s.UpdateControl()
	if err != nil {
		t.Fatal(err)
	}
	jobs, err := ctl.ListJobs("", 20)
	if err != nil {
		t.Fatal(err)
	}
	var job *UpdateJobRecord
	for _, j := range jobs {
		if j.TargetVersion == "0.2.31" {
			job = j
			break
		}
	}
	if job == nil {
		t.Fatalf("no durable apply job for 0.2.31; jobs=%d err=%v", len(jobs), applyErr)
	}
	if job.Phase != jobPhaseFailed {
		t.Fatalf("job phase=%q want failed (err=%s)", job.Phase, job.Error)
	}
	if job.OwnerIdentity == "" || job.OwnerPID == 0 {
		t.Fatalf("lease owner not recorded: identity=%q pid=%d", job.OwnerIdentity, job.OwnerPID)
	}
	if job.LeaseEpoch < 1 {
		t.Fatalf("lease epoch=%d, want >=1", job.LeaseEpoch)
	}

	var preparedSteps, failedSteps int
	rows, err := ctl.db.Query(
		`SELECT phase, state FROM app_update_steps WHERE job_id=?`, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var phase, state string
		if err := rows.Scan(&phase, &state); err != nil {
			t.Fatal(err)
		}
		if phase == jobPhasePrepared {
			preparedSteps++
		}
		if phase == jobPhaseFailed {
			failedSteps++
		}
	}
	_ = rows.Close()
	if preparedSteps == 0 {
		t.Fatal("expected a prepared audit step")
	}
	if failedSteps == 0 {
		t.Fatal("expected a failed transition audit step")
	}

	var events int
	erows, err := ctl.db.Query(`SELECT COUNT(*) FROM app_update_events WHERE job_id=?`, job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if erows.Next() {
		_ = erows.Scan(&events)
	}
	_ = erows.Close()
	if events == 0 {
		t.Fatal("expected audit events for the apply job")
	}
}

func TestR6SyncUpdateLockFencePublishesClaimedEpoch(t *testing.T) {
	s := newV030Service(t)
	op := newUpdateOperation("apply", "0.2.31", "0.2.30", strings.Repeat("a", 40))
	op.PID = os.Getpid()
	op.LeaseID = "lease-fence"
	op.OwnerIdentity = "owner-before"
	op.LeaseEpoch = 1
	if err := s.acquireUpdateLock(op); err != nil {
		t.Fatalf("acquire lock: %v", err)
	}
	t.Cleanup(func() { s.releaseUpdateLock(op.ID) })

	if err := s.syncUpdateLockFence(op.ID, op.LeaseID, "owner-after", 2); err != nil {
		t.Fatalf("sync fence: %v", err)
	}
	raw, err := os.ReadFile(s.updateLockPath())
	if err != nil {
		t.Fatalf("read lock: %v", err)
	}
	meta, err := parseUpdateLockFile(raw)
	if err != nil {
		t.Fatalf("parse lock: %v", err)
	}
	if meta.Epoch != 2 || meta.OwnerIdentity != "owner-after" {
		t.Fatalf("lock fence not updated: epoch=%d owner=%q", meta.Epoch, meta.OwnerIdentity)
	}
	if meta.OperationID != op.ID || meta.LeaseID != "lease-fence" {
		t.Fatalf("lock identity changed: %+v", meta)
	}
	if err := s.syncUpdateLockFence(op.ID, "wrong-lease", "owner", 3); err == nil {
		t.Fatalf("wrong lease must not update fence")
	}
	meta, _ = parseUpdateLockFile(mustReadFile(t, s.updateLockPath()))
	if meta.Epoch != 2 {
		t.Fatalf("failed sync mutated epoch: %d", meta.Epoch)
	}
}
func mustReadFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}
