package sbx

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// F09: strict SemVer, path safety, ZIP validation and Ed25519 envelopes.
// ---------------------------------------------------------------------------

func TestV030SemVerStrictOrdering(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.2.100", "0.2.99", 1},
		{"0.2.99", "0.2.100", -1},
		{"1.0.0", "0.9.9", 1},
		{"0.2.30", "0.2.30", 0},
		{"0.2.30-rc1", "0.2.30", -1},
		{"0.2.30", "0.2.30-rc1", 1},
	}
	for _, c := range cases {
		va, err := ParseStrictSemVer(c.a)
		if err != nil {
			t.Fatalf("parse %s: %v", c.a, err)
		}
		vb, err := ParseStrictSemVer(c.b)
		if err != nil {
			t.Fatalf("parse %s: %v", c.b, err)
		}
		if got := va.Compare(vb); got != c.want {
			t.Fatalf("Compare(%s,%s)=%d want %d", c.a, c.b, got, c.want)
		}
	}
	if !strictVersionNewer("0.2.100", "0.2.99") {
		t.Fatal("0.2.100 must be newer than 0.2.99")
	}
	if strictVersionNewer("0.2.99", "0.2.100") {
		t.Fatal("0.2.99 must not be newer than 0.2.100")
	}
	for _, bad := range []string{"01.2.3", "0.2.03", "v1.2", "1.2.3.4", "1.2.x", ""} {
		if _, err := ParseStrictSemVer(bad); err == nil {
			t.Fatalf("expected invalid SemVer for %q", bad)
		}
	}
}

func TestV030SafeVersionDirRejectsUnsafe(t *testing.T) {
	for _, bad := range []string{
		"../evil", "..\\evil", "a/b", "C:\\Windows", "evil:data", "CON", "nul",
		"COM1", "LPT9", "trailing.", "a\x00b",
	} {
		if _, err := safeVersionInstallDir(bad); err == nil {
			t.Fatalf("expected unsafe version dir %q to be rejected", bad)
		}
	}
	// Surrounding whitespace is trimmed for feed robustness; a trailing dot
	// (a Windows path normalization hazard) is still rejected.
	trimmed, err := safeVersionInstallDir(" 0.2.30 ")
	if err != nil || trimmed != "0.2.30" {
		t.Fatalf("surrounding whitespace should trim, got %q err=%v", trimmed, err)
	}
	got, err := safeVersionInstallDir("0.2.30")
	if err != nil || got != "0.2.30" {
		t.Fatalf("valid dir got %q err=%v", got, err)
	}
}

func TestV030ZipEntrySafety(t *testing.T) {
	for _, name := range []string{
		"../escape.txt", "/abs/path", "C:/x", "C:stream", "CON.txt", "PRN",
		"trailing.", "trailing ", "a\x01b",
	} {
		if _, err := validateZipEntryName(name); err == nil {
			t.Fatalf("expected zip entry %q rejected", name)
		}
	}
	if _, err := validateZipEntryName("LeeSandbox.exe"); err != nil {
		t.Fatalf("normal entry rejected: %v", err)
	}
}

func buildV030Zip(t *testing.T, path string, entries map[string]string, opts ...func(*zip.Writer)) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, content); err != nil {
			t.Fatal(err)
		}
	}
	for _, opt := range opts {
		opt(zw)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestV030ZipRejectsTraversalAndCaseCollision(t *testing.T) {
	dir := t.TempDir()
	// Traversal entry.
	bad1 := filepath.Join(dir, "trav.zip")
	buildV030Zip(t, bad1, map[string]string{"../evil.txt": "x"})
	if _, _, err := validateReleaseZip(bad1); err == nil {
		t.Fatal("traversal zip must be rejected")
	}
	// Case-insensitive collision.
	bad2 := filepath.Join(dir, "case.zip")
	buildV030Zip(t, bad2, map[string]string{"LeeSandbox.exe": "a", "leesandbox.exe": "b"})
	if _, _, err := validateReleaseZip(bad2); err == nil {
		t.Fatal("case-collision zip must be rejected")
	}
	// Clean archive passes.
	good := filepath.Join(dir, "good.zip")
	buildV030Zip(t, good, map[string]string{"LeeSandbox.exe": "ok", "update-manifest.json": "{}"})
	if n, total, err := validateReleaseZip(good); err != nil || n != 2 || total != 4 {
		t.Fatalf("good zip n=%d total=%d err=%v", n, total, err)
	}
}

func TestV030StrictManifestZeroSizeRules(t *testing.T) {
	dir := t.TempDir()
	// Zero-byte file declared with the empty-file digest and size 0 passes.
	if err := os.WriteFile(filepath.Join(dir, "empty.dat"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	files := []updateManifestFile{{Path: "empty.dat", SHA256: emptyFileSHA256, Size: 0}}
	if err := verifyManifestFiles(dir, files, true); err != nil {
		t.Fatalf("declared zero-size empty file should pass: %v", err)
	}
	// A zero-size declaration with a non-empty hash fails.
	bad := []updateManifestFile{{Path: "empty.dat", SHA256: strings.Repeat("a", 64), Size: 0}}
	if err := verifyManifestFiles(dir, bad, true); err == nil {
		t.Fatal("zero-size file with wrong digest must fail strict verification")
	}
	// Missing size mismatch fails even for normal files.
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	badSize := []updateManifestFile{{Path: "a.txt", SHA256: sha256HexString("hello"), Size: 99}}
	if err := verifyManifestFiles(dir, badSize, true); err == nil {
		t.Fatal("size mismatch must fail strict verification")
	}
}

func sha256HexString(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestV030EnvelopeSignVerifyTamperReplay(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyID := "test-key-1"
	pubHex := hex.EncodeToString(pub)
	oldTrust := TrustedReleaseKeysJSON
	TrustedReleaseKeysJSON = fmt.Sprintf(`{"keys":[{"key_id":%q,"public_key_hex":%q}]}`, keyID, pubHex)
	t.Cleanup(func() { TrustedReleaseKeysJSON = oldTrust })
	t.Setenv("LEE_SANDBOX_RELEASE_TRUST", "")
	oldBuildVer := BuildVersion
	BuildVersion = "0.2.30"
	t.Cleanup(func() { BuildVersion = oldBuildVer })

	now := time.Now().UTC()
	env := &ReleaseEnvelope{
		Schema: releaseEnvelopeSchemaVersion, KeyID: keyID, Channel: BuildChannel,
		Version: "0.2.31", GitCommit: strings.Repeat("a", 40), OS: runtime.GOOS, Arch: runtime.GOARCH,
		ReleaseSeq: 7, IssuedAt: now.Add(-time.Minute).Format(time.RFC3339),
		ExpiresAt: now.Add(time.Hour).Format(time.RFC3339),
		ZIPSize:   1234, ZIPSHA256: strings.Repeat("b", 64), ManifestSHA256: strings.Repeat("c", 64),
		MinUpdater: "0.2.30",
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, raw)

	id, err := VerifyEnvelope(raw, sig, 0, time.Now())
	if err != nil {
		t.Fatalf("valid envelope rejected: %v", err)
	}
	if id.Version != "0.2.31" || id.GitCommit != strings.Repeat("a", 40) || !id.Trusted {
		t.Fatalf("identity fields wrong: %+v", id)
	}

	// Tampered bytes invalidate the detached signature.
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-2] ^= 0x01
	if _, err := VerifyEnvelope(tampered, sig, 0, time.Now()); err == nil {
		t.Fatal("tampered envelope must fail signature verification")
	}
	// Unknown key id.
	other := &ReleaseEnvelope{}
	*other = *env
	other.KeyID = "unknown"
	raw2, _ := json.Marshal(other)
	if _, err := VerifyEnvelope(raw2, ed25519.Sign(priv, raw2), 0, time.Now()); err == nil {
		t.Fatal("unknown key id must fail")
	}
	// Expired.
	expired := *env
	expired.ExpiresAt = now.Add(-time.Minute).Format(time.RFC3339)
	rawE, _ := json.Marshal(&expired)
	if _, err := VerifyEnvelope(rawE, ed25519.Sign(priv, rawE), 0, time.Now()); err == nil {
		t.Fatal("expired envelope must fail policy")
	}
	// Replay / seq regression.
	if _, err := VerifyEnvelope(raw, sig, 7, time.Now()); err == nil {
		t.Fatal("release_seq <= accepted must be rejected as replay")
	}
	// Wrong platform.
	wrongOS := *env
	wrongOS.OS = "plan9"
	rawW, _ := json.Marshal(&wrongOS)
	if _, err := VerifyEnvelope(rawW, ed25519.Sign(priv, rawW), 0, time.Now()); err == nil {
		t.Fatal("wrong OS/arch must fail")
	}
}

func TestV030PackageBytesAndManifestPin(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "LeeSandbox.zip")
	content := []byte("zip-bytes")
	if err := os.WriteFile(zipPath, content, 0o644); err != nil {
		t.Fatal(err)
	}
	sum, size, err := hashFileWithSize(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	id := &ReleaseIdentity{
		Envelope:  &ReleaseEnvelope{ZIPSHA256: sum, ZIPSize: size},
		ZIPSHA256: sum, ZIPSize: size,
	}
	if err := verifyEnvelopePackageBytes(zipPath, id); err != nil {
		t.Fatalf("matching package bytes rejected: %v", err)
	}
	id.ZIPSize++
	if err := verifyEnvelopePackageBytes(zipPath, id); err == nil {
		t.Fatal("size mismatch must fail")
	}

	cand := filepath.Join(dir, "candidate")
	if err := os.MkdirAll(cand, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"files":[]}`)
	if err := os.WriteFile(filepath.Join(cand, updateManifestName), manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	msum := sha256HexString(string(manifest))
	id.ManifestSHA256 = msum
	if err := verifyInternalManifestHash(cand, id); err != nil {
		t.Fatalf("matching manifest rejected: %v", err)
	}
	id.ManifestSHA256 = strings.Repeat("0", 64)
	if err := verifyInternalManifestHash(cand, id); err == nil {
		t.Fatal("manifest hash mismatch must fail")
	}
}

// ---------------------------------------------------------------------------
// F02: independent control DB, idempotency, CAS and OS mutex.
// ---------------------------------------------------------------------------

func TestV030ControlJobIdempotencyAndCAS(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "update-control.db")
	c, err := OpenUpdateControlDB(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	job := &UpdateJobRecord{
		ID: "op-1", IdempotencyKey: "op-1", Kind: "apply", TargetVersion: "0.2.31",
		TargetCommit: strings.Repeat("a", 40), ZIPURL: "https://x/z.zip",
		ZIPSHA256: strings.Repeat("b", 64), ZIPSize: 10, ManifestSHA256: strings.Repeat("c", 64),
		OwnerIdentity: "pid-1", LeaseEpoch: 1, Phase: jobPhasePrepared,
	}
	created1, isNew1, err := c.CreateOrGetJob(job)
	if err != nil || !isNew1 {
		t.Fatalf("first create: %v new=%v", err, isNew1)
	}
	created2, isNew2, err := c.CreateOrGetJob(&UpdateJobRecord{
		IdempotencyKey: "op-1", Kind: "apply", TargetVersion: "9.9.9",
		TargetCommit: "different", OwnerIdentity: "pid-2", LeaseEpoch: 9,
	})
	if err != nil || isNew2 {
		t.Fatalf("idempotent retry must return existing, got err=%v new=%v", err, isNew2)
	}
	if created2.ID != created1.ID || created2.TargetVersion != "0.2.31" || created2.OwnerIdentity != "pid-1" {
		t.Fatalf("existing immutable release identity changed: %+v", created2)
	}

	// Correct CAS advances revision.
	advanced, err := c.CASPhase(created1.ID, created1.Revision, "pid-1", 1, jobPhaseDrainingWriters, "")
	if err != nil {
		t.Fatalf("CAS phase failed: %v", err)
	}
	if advanced.Revision != created1.Revision+1 || advanced.Phase != jobPhaseDrainingWriters {
		t.Fatalf("CAS result wrong: %+v", advanced)
	}
	// Stale revision / wrong owner / old epoch must all conflict.
	if _, err := c.CASPhase(created1.ID, created1.Revision, "pid-1", 1, jobPhaseSnapshotVerified, ""); !errors.Is(err, ErrUpdateCASConflict) {
		t.Fatalf("stale revision expected conflict, got %v", err)
	}
	if _, err := c.CASPhase(created1.ID, advanced.Revision, "pid-other", 1, jobPhaseSnapshotVerified, ""); !errors.Is(err, ErrUpdateCASConflict) {
		t.Fatalf("wrong owner expected conflict, got %v", err)
	}
	if _, err := c.CASPhase(created1.ID, advanced.Revision, "pid-1", 2, jobPhaseSnapshotVerified, ""); !errors.Is(err, ErrUpdateCASConflict) {
		t.Fatalf("wrong epoch expected conflict, got %v", err)
	}
	// Claim lease bumps epoch only for current owner/epoch.
	claimed, err := c.ClaimLease(created1.ID, "pid-1", advanced.LeaseEpoch, "2099-01-01T00:00:00Z")
	if err != nil {
		t.Fatalf("claim lease: %v", err)
	}
	if claimed.LeaseEpoch != advanced.LeaseEpoch+1 {
		t.Fatalf("epoch not bumped: %d", claimed.LeaseEpoch)
	}
	// Immutable fields cannot be CAS-updated.
	if _, err := c.CASUpdateFields(created1.ID, claimed.Revision, "pid-1", claimed.LeaseEpoch,
		map[string]any{"target_version": "1.0.0"}); err == nil {
		t.Fatal("immutable target_version update must be rejected")
	}
	// Allowed path bind.
	if err := c.BindJobPaths(created1.ID, "C:/script.ps1", "C:/cand", "C:/snap.db", "C:/cand-db/state.db", "gen-op-1"); err != nil {
		t.Fatal(err)
	}
	got, err := c.GetJob(created1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.ScriptPath != "C:/script.ps1" || got.CandidateDBPath != "C:/cand-db/state.db" || got.DBGenerationID != "gen-op-1" {
		t.Fatalf("paths not bound: %+v", got)
	}
	// Bind is once-only: a second non-empty value must not overwrite.
	if err := c.BindJobPaths(created1.ID, "C:/other.ps1", "", "", "", ""); err != nil {
		t.Fatal(err)
	}
	got2, _ := c.GetJob(created1.ID)
	if got2.ScriptPath != "C:/script.ps1" {
		t.Fatalf("script path overwritten: %s", got2.ScriptPath)
	}
}

func TestV030ReleaseCacheDoesNotTouchActiveJob(t *testing.T) {
	c, err := OpenUpdateControlDB(filepath.Join(t.TempDir(), "uc.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	job, _, err := c.CreateOrGetJob(&UpdateJobRecord{
		ID: "op-active", IdempotencyKey: "op-active", Kind: "apply", Phase: jobPhaseDownloading,
		OwnerIdentity: "p", LeaseEpoch: 1, TargetVersion: "0.2.31",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Repeated discovery refreshes cache only.
	for i := 0; i < 3; i++ {
		if err := c.UpsertReleaseCache(&ReleaseCacheRecord{
			Channel: BuildChannel, ReleaseID: "r1", Version: fmt.Sprintf("0.2.%d", 31+i),
			ReleaseSeq: int64(31 + i), ZIPURL: "u",
		}); err != nil {
			t.Fatal(err)
		}
	}
	cache, err := c.LatestReleaseCache(BuildChannel)
	if err != nil || cache == nil || cache.Version != "0.2.33" {
		t.Fatalf("cache refresh wrong: %+v err=%v", cache, err)
	}
	active, err := c.GetJob(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if active.Phase != jobPhaseDownloading || active.TargetVersion != "0.2.31" {
		t.Fatalf("active job mutated by discovery: %+v", active)
	}
	if err := c.SetAcceptedReleaseSeq(BuildChannel, 33); err != nil {
		t.Fatal(err)
	}
	seq, err := c.AcceptedReleaseSeq(BuildChannel)
	if err != nil || seq != 33 {
		t.Fatalf("accepted seq=%d err=%v", seq, err)
	}
}

func TestV030ConcurrentIdempotentJobsOneRow(t *testing.T) {
	c, err := OpenUpdateControlDB(filepath.Join(t.TempDir(), "uc.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	const n = 8
	var wg sync.WaitGroup
	ids := make(chan string, n)
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			j, _, e := c.CreateOrGetJob(&UpdateJobRecord{
				IdempotencyKey: "same-request", Kind: "apply", Phase: jobPhaseQueued,
				TargetVersion: "0.2.31", OwnerIdentity: "p", LeaseEpoch: 1,
			})
			if e != nil {
				errs <- e
				return
			}
			ids <- j.ID
		}()
	}
	wg.Wait()
	close(ids)
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent create error: %v", e)
	}
	first := ""
	for id := range ids {
		if first == "" {
			first = id
		} else if id != first {
			t.Fatalf("idempotency violated: %s != %s", id, first)
		}
	}
	jobs, _ := c.ListJobs("", 100)
	if len(jobs) != 1 {
		t.Fatalf("expected exactly one job row, got %d", len(jobs))
	}
}

func TestV030OSMutexCrossProcess(t *testing.T) {
	roaming := t.TempDir()
	if os.Getenv("V030_MUTEX_CHILD") == "1" {
		childRoot := os.Getenv("V030_MUTEX_ROAMING")
		rel, err := acquireUpdateOSMutex(childRoot)
		if err != nil {
			fmt.Println("ERR:" + err.Error())
			os.Exit(2)
		}
		fmt.Println("READY")
		_ = rel
		// Hold until the parent kills us; block on stdin so the Go runtime
		// does not detect an all-goroutines-asleep deadlock.
		buf := make([]byte, 1)
		_, _ = os.Stdin.Read(buf)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Skip("no test executable path")
	}
	cmd := exec.Command(exe, "-test.run=TestV030OSMutexCrossProcess")
	cmd.Env = append(os.Environ(), "V030_MUTEX_CHILD=1", "V030_MUTEX_ROAMING="+roaming)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill() }()
	// Wait for READY via a pipe is simpler with a scanner; instead poll the
	// mutex being held: attempt non-blocking acquire in a loop.
	deadline := time.Now().Add(10 * time.Second)
	held := false
	for time.Now().Before(deadline) {
		rel, err := acquireUpdateOSMutex(roaming)
		if err != nil && errors.Is(err, ErrUpdateAlreadyRunning) {
			held = true
			break
		}
		if rel != nil {
			rel()
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !held {
		t.Fatal("expected child process to hold the named OS mutex")
	}
	// After killing the owner, the OS releases the mutex and we can acquire.
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	deadline = time.Now().Add(5 * time.Second)
	var rel func() error
	for time.Now().Before(deadline) {
		r, err := acquireUpdateOSMutex(roaming)
		if err == nil {
			rel = r
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if rel == nil {
		t.Fatal("mutex not released after dead owner exit")
	}
	_ = rel()
}

// ---------------------------------------------------------------------------
// F03: writer barrier, isolated candidate DB and failure-recovery policy.
// ---------------------------------------------------------------------------

func TestV030FailureRestorePolicyDecoupledFromPreserve(t *testing.T) {
	// preserve_current must never disable candidate-failure recovery.
	if !failureDBRestoreEnabled(true, true) {
		t.Fatal("trusted switch with snapshot must restore DB on failure even with preserve_current")
	}
	if failureDBRestoreEnabled(false, true) {
		t.Fatal("legacy untrusted path keeps its explicit policy")
	}
	if failureDBRestoreEnabled(true, false) {
		t.Fatal("without a verified snapshot there is nothing to restore")
	}
}

func TestV030WriterBarrierRejectsStateWrites(t *testing.T) {
	root := t.TempDir()
	setMaintenanceRoot(root)
	t.Cleanup(clearMaintenanceMarker)
	store, err := OpenStore(filepath.Join(root, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	marker := &MaintenanceMarker{
		OperationID: "op-barrier", OwnerIdentity: "test", LeaseEpoch: 1,
		StartedAt: time.Now().UTC().Format(time.RFC3339Nano),
		ExpiresAt: time.Now().UTC().Add(15 * time.Minute).Format(time.RFC3339Nano),
	}
	if err := store.blockWrites(marker, 2*time.Second); err != nil {
		t.Fatalf("blockWrites: %v", err)
	}
	// A real business write must be rejected while the marker is active.
	if err := store.CreateSandbox(&Sandbox{ID: "sb-blocked", Name: "x"}); !errors.Is(err, ErrUpdateMaintenance) {
		t.Fatalf("expected ErrUpdateMaintenance, got %v", err)
	}
	// Cross-process marker file exists.
	if _, err := os.Stat(filepath.Join(root, maintenanceMarkerFile)); err != nil {
		t.Fatalf("maintenance marker not persisted: %v", err)
	}
	store.unblockWrites()
	if err := store.CreateSandbox(&Sandbox{ID: "sb-ok", Name: "x"}); err != nil && !errors.Is(err, ErrUpdateMaintenance) {
		t.Fatalf("write after unblock failed for a non-barrier reason: %v", err)
	}
}

func TestV030PrepareCandidateDatabaseIsolationAndPointer(t *testing.T) {
	root := t.TempDir()
	store, err := OpenStore(filepath.Join(root, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Paths: Paths{Local: root, Roaming: root}, Store: store}
	t.Cleanup(func() {
		if c, cerr := s.UpdateControl(); cerr == nil {
			_ = c.Close()
		}
		_ = store.Close()
	})

	// A verified switch snapshot (a real consistent file) is copied into the
	// generation dir; the original snapshot and current DB are untouched.
	snapPath := filepath.Join(root, "updates", "op-1", "db-snapshot.db")
	if err := os.MkdirAll(filepath.Dir(snapPath), 0o700); err != nil {
		t.Fatal(err)
	}
	snapshotBytes := []byte("consistent-sqlite-snapshot-bytes")
	if err := os.WriteFile(snapPath, snapshotBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	meta := &DBSnapshotMetadata{
		OperationID: "op-1", SnapshotPath: snapPath, SchemaVersion: 3,
		SHA256: sha256HexString(string(snapshotBytes)), SizeBytes: int64(len(snapshotBytes)),
		SchemaDigest: strings.Repeat("d", 64), QuickCheck: "ok",
	}
	gen, err := s.PrepareCandidateDatabase("op-1", meta)
	if err != nil {
		t.Fatalf("PrepareCandidateDatabase: %v", err)
	}
	if gen.CandidateDBPath == "" || !strings.Contains(gen.CandidateDBPath, "db-generations") {
		t.Fatalf("unexpected candidate path: %s", gen.CandidateDBPath)
	}
	got, err := os.ReadFile(gen.CandidateDBPath)
	if err != nil || string(got) != string(snapshotBytes) {
		t.Fatalf("candidate copy mismatch err=%v", err)
	}
	// Original snapshot remains byte-identical.
	orig, _ := os.ReadFile(snapPath)
	if string(orig) != string(snapshotBytes) {
		t.Fatal("original snapshot mutated")
	}
	// Generation persisted in the independent control DB.
	ctl, err := s.UpdateControl()
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := ctl.GetGeneration(gen.GenerationID)
	if err != nil || loaded.CandidateDBPath != gen.CandidateDBPath {
		t.Fatalf("generation not persisted: %+v err=%v", loaded, err)
	}
	// Pointer commit makes StateDB resolve to the candidate copy.
	if err := s.writeActiveDBPointer(&ActiveDBPointer{
		OperationID: "op-1", GenerationID: gen.GenerationID, DBPath: gen.CandidateDBPath,
		DBSHA256: gen.DBSHA256, DBSize: gen.DBSize, SchemaVersion: gen.SchemaVersion,
	}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEE_SANDBOX_STATE_DB", "")
	t.Setenv("LEE_SANDBOX_DB_PATH", "")
	if resolved := s.Paths.StateDB(); resolved != gen.CandidateDBPath {
		t.Fatalf("StateDB should follow committed pointer, got %s", resolved)
	}
}

// ---------------------------------------------------------------------------
// F01: loopback trusted discovery + immutable identity; legacy migration.
// ---------------------------------------------------------------------------

type v030Feed struct {
	server   *httptest.Server
	root     string
	priv     ed25519.PrivateKey
	pubHex   string
	keyID    string
	zipBytes []byte
	zipSHA   string
	zipSize  int64
	manifest []byte
	manSHA   string
}

func newV030Feed(t *testing.T, version, commit string, seq int64) *v030Feed {
	t.Helper()
	root := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	zipBytes := []byte("PK\x03\x04 fake-release-zip-bytes")
	zipSHA := sha256HexString(string(zipBytes))
	manifest := []byte(`{"schema":1,"files":[]}`)
	manSHA := sha256HexString(string(manifest))

	env := &ReleaseEnvelope{
		Schema: releaseEnvelopeSchemaVersion, KeyID: "v030-test", Channel: BuildChannel,
		Version: version, GitCommit: commit, OS: runtime.GOOS, Arch: runtime.GOARCH,
		ReleaseSeq: seq,
		IssuedAt:   time.Now().UTC().Add(-time.Minute).Format(time.RFC3339),
		ExpiresAt:  time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339),
		ZIPSize:    int64(len(zipBytes)), ZIPSHA256: zipSHA, ManifestSHA256: manSHA,
		MinUpdater: "0.2.30",
	}
	rawEnv, _ := json.Marshal(env)
	sig := ed25519.Sign(priv, rawEnv)

	feedDir := filepath.Join(root, "feed")
	if err := os.MkdirAll(feedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(feedDir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(releaseEnvelopeFileName, rawEnv)
	write(releaseEnvelopeSigFileName, []byte(hex.EncodeToString(sig)))
	write("LeeSandbox.zip", zipBytes)
	write(updateManifestName, manifest)
	// Envelope/signature are discovered as siblings of release.json via the
	// feed URL; no relative envelope_url is used (it would lack a host).
	releaseJSON := map[string]any{
		"version": version, "url": "/feed/LeeSandbox.zip", "sha256": zipSHA,
		"size": len(zipBytes), "git_commit": commit,
	}
	rj, _ := json.Marshal(releaseJSON)
	write("release.json", rj)

	// Unsigned legacy feed directory.
	legacyDir := filepath.Join(root, "legacy")
	_ = os.MkdirAll(legacyDir, 0o755)
	legacyJSON := map[string]any{
		"version": "0.2.31", "url": "/legacy/LeeSandbox.zip",
		"sha256": strings.Repeat("d", 64), "size": 1, "git_commit": strings.Repeat("e", 40),
	}
	lj, _ := json.Marshal(legacyJSON)
	_ = os.WriteFile(filepath.Join(legacyDir, "release.json"), lj, 0o644)

	mux := http.NewServeMux()
	mux.Handle("/feed/", http.StripPrefix("/feed/", http.FileServer(http.Dir(feedDir))))
	mux.Handle("/legacy/", http.StripPrefix("/legacy/", http.FileServer(http.Dir(legacyDir))))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	return &v030Feed{
		server: srv, root: root, priv: priv, pubHex: hex.EncodeToString(pub),
		keyID: "v030-test", zipBytes: zipBytes, zipSHA: zipSHA, zipSize: int64(len(zipBytes)),
		manifest: manifest, manSHA: manSHA,
	}
}

func (f *v030Feed) feedURL() string   { return f.server.URL + "/feed/release.json" }
func (f *v030Feed) legacyURL() string { return f.server.URL + "/legacy/release.json" }

func newV030Service(t *testing.T) *Service {
	t.Helper()
	root := t.TempDir()
	store, err := OpenStore(filepath.Join(root, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	s := &Service{Paths: Paths{Local: root, Roaming: root}, Store: store}
	t.Cleanup(func() {
		if c, cerr := s.UpdateControl(); cerr == nil {
			_ = c.Close()
		}
		_ = store.Close()
	})
	return s
}

func TestV030TrustedCheckDiscoversImmutableIdentity(t *testing.T) {
	oldVer := BuildVersion
	BuildVersion = "0.2.30"
	t.Cleanup(func() { BuildVersion = oldVer })

	f := newV030Feed(t, "0.2.31", strings.Repeat("a", 40), 1)
	oldTrust := TrustedReleaseKeysJSON
	TrustedReleaseKeysJSON = fmt.Sprintf(`{"keys":[{"key_id":%q,"public_key_hex":%q}]}`, f.keyID, f.pubHex)
	t.Cleanup(func() { TrustedReleaseKeysJSON = oldTrust })
	t.Setenv("LEE_SANDBOX_RELEASE_TRUST", "")
	t.Setenv("LEE_SANDBOX_UPDATE_URL", f.feedURL())

	s := newV030Service(t)
	info, err := s.CheckUpdate(context.Background())
	if err != nil {
		t.Fatalf("CheckUpdate trusted: %v", err)
	}
	if !info.Trusted || info.LegacyMigration {
		t.Fatalf("expected trusted identity, got trusted=%v legacy=%v", info.Trusted, info.LegacyMigration)
	}
	if info.LatestVersion != "0.2.31" || info.GitCommit != strings.Repeat("a", 40) {
		t.Fatalf("version/commit not from envelope: %+v", info)
	}
	if info.SHA256 != f.zipSHA || info.Size != f.zipSize || info.ManifestSHA256 != f.manSHA || info.ReleaseKeyID != f.keyID || info.ReleaseSeq != 1 {
		t.Fatalf("immutable fields wrong: %+v", info)
	}
	if info.DownloadURL != f.server.URL+"/feed/LeeSandbox.zip" {
		t.Fatal("relative download URL was not resolved")
	}
	// Identity persisted and reloadable; Download/Apply reuse it.
	id, err := s.LoadReleaseIdentity()
	if err != nil {
		t.Fatalf("LoadReleaseIdentity: %v", err)
	}
	if id.GitCommit != strings.Repeat("a", 40) || id.ZIPSHA256 != f.zipSHA || id.ManifestSHA256 != f.manSHA {
		t.Fatalf("persisted identity mismatch: %+v", id)
	}
	if err := verifyEnvelopePackageBytesFromBytes(f.zipBytes, id); err != nil {
		t.Fatalf("downloaded bytes would fail envelope check: %v", err)
	}
}

func TestR4TrustedCheckSameVersionSameSeqIsIdempotent(t *testing.T) {
	oldVer := BuildVersion
	BuildVersion = "0.2.30"
	t.Cleanup(func() { BuildVersion = oldVer })

	f := newV030Feed(t, "0.2.30", strings.Repeat("b", 40), 1)
	oldTrust := TrustedReleaseKeysJSON
	TrustedReleaseKeysJSON = fmt.Sprintf(`{"keys":[{"key_id":%q,"public_key_hex":%q}]}`, f.keyID, f.pubHex)
	t.Cleanup(func() { TrustedReleaseKeysJSON = oldTrust })
	t.Setenv("LEE_SANDBOX_RELEASE_TRUST", "")
	t.Setenv("LEE_SANDBOX_UPDATE_URL", f.feedURL())

	s := newV030Service(t)
	if _, err := s.CheckUpdate(context.Background()); err != nil {
		t.Fatalf("first check: %v", err)
	}
	s.markReleaseAccepted(1)
	info, err := s.CheckUpdate(context.Background())
	if err != nil {
		t.Fatalf("idempotent check after accepting current version failed: %v", err)
	}
	if !info.Trusted || info.LatestVersion != "0.2.30" || info.Available {
		t.Fatalf("expected trusted up-to-date result, got %+v", info)
	}

	// A newer version reusing the already accepted seq is still a replay.
	f2 := newV030Feed(t, "0.2.31", strings.Repeat("c", 40), 1)
	TrustedReleaseKeysJSON = fmt.Sprintf(`{"keys":[{"key_id":%q,"public_key_hex":%q}]}`, f2.keyID, f2.pubHex)
	t.Setenv("LEE_SANDBOX_UPDATE_URL", f2.feedURL())
	if _, err := s.CheckUpdate(context.Background()); !errors.Is(err, ErrReleaseUntrusted) {
		t.Fatalf("expected replay rejection for newer version with reused seq, got %v", err)
	}
}

func verifyEnvelopePackageBytesFromBytes(b []byte, id *ReleaseIdentity) error {
	tmp, err := os.CreateTemp("", "v030-zip-*.bin")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		return err
	}
	_ = tmp.Close()
	return verifyEnvelopePackageBytes(tmp.Name(), id)
}

func TestV030TrustedClientRejectsUnsignedFeed(t *testing.T) {
	oldVer := BuildVersion
	BuildVersion = "0.2.30"
	t.Cleanup(func() { BuildVersion = oldVer })

	f := newV030Feed(t, "0.2.31", strings.Repeat("a", 40), 1)
	TrustedReleaseKeysJSON = ""
	t.Setenv("LEE_SANDBOX_RELEASE_TRUST", filepath.Join(t.TempDir(), "none.json"))
	t.Setenv("LEE_SANDBOX_UPDATE_URL", f.legacyURL())

	s := newV030Service(t)
	_, err := s.CheckUpdate(context.Background())
	if !errors.Is(err, ErrReleaseUntrusted) {
		t.Fatalf("expected hard untrusted error for 0.2.30 unsigned feed, got %v", err)
	}
}

func TestV030Legacy0229MigrationMarked(t *testing.T) {
	oldVer := BuildVersion
	BuildVersion = "0.2.29"
	t.Cleanup(func() { BuildVersion = oldVer })

	f := newV030Feed(t, "0.2.31", strings.Repeat("a", 40), 1)
	t.Setenv("LEE_SANDBOX_UPDATE_URL", f.legacyURL())
	// No trust key needed for the legacy path; ensure trust file absent.
	TrustedReleaseKeysJSON = ""
	t.Setenv("LEE_SANDBOX_RELEASE_TRUST", filepath.Join(t.TempDir(), "absent.json"))

	s := newV030Service(t)
	info, err := s.CheckUpdate(context.Background())
	if err != nil {
		t.Fatalf("legacy CheckUpdate should not hard-fail: %v", err)
	}
	if !info.LegacyMigration || info.Trusted {
		t.Fatalf("expected legacy migration marker, got trusted=%v legacy=%v", info.Trusted, info.LegacyMigration)
	}
	if info.LatestVersion != "0.2.31" {
		t.Fatalf("legacy version parse wrong: %s", info.LatestVersion)
	}
}

func TestV030TrustedEnvelopeTamperHardFails(t *testing.T) {
	oldVer := BuildVersion
	BuildVersion = "0.2.30"
	t.Cleanup(func() { BuildVersion = oldVer })

	f := newV030Feed(t, "0.2.31", strings.Repeat("a", 40), 1)
	TrustedReleaseKeysJSON = fmt.Sprintf(`{"keys":[{"key_id":%q,"public_key_hex":%q}]}`, f.keyID, f.pubHex)
	t.Setenv("LEE_SANDBOX_RELEASE_TRUST", "")

	// Mutate the served envelope bytes while keeping the old signature.
	envPath := filepath.Join(f.root, "feed", releaseEnvelopeFileName)
	raw, _ := os.ReadFile(envPath)
	raw[len(raw)-3] ^= 0xFF
	_ = os.WriteFile(envPath, raw, 0o644)

	t.Setenv("LEE_SANDBOX_UPDATE_URL", f.feedURL())
	s := newV030Service(t)
	_, err := s.CheckUpdate(context.Background())
	if !errors.Is(err, ErrReleaseUntrusted) {
		t.Fatalf("tampered envelope must be a hard trust error, got %v", err)
	}
}

// F02: the durable file lock must carry the fenced owner/epoch so the
// PowerShell handoff can reject a stale foreign owner. Legacy locks without
// these fields must still parse (omitempty).
func TestV030LockOwnerEpochRoundTrip(t *testing.T) {
	meta := updateLockRecord{
		PID:           1234,
		OperationID:   "op-abc",
		Phase:         "applying",
		OwnerIdentity: "machine\\lee:pid-1234",
		Epoch:         7,
	}
	raw, err := jsonMarshalLock(meta)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := parseUpdateLockFile(raw)
	if err != nil {
		t.Fatalf("parse fenced lock: %v", err)
	}
	if parsed.OwnerIdentity != meta.OwnerIdentity || parsed.Epoch != meta.Epoch {
		t.Fatalf("owner/epoch not round-tripped: %+v (raw=%s)", parsed, raw)
	}

	legacy, err := jsonMarshalLock(updateLockRecord{PID: 4321, OperationID: "old", Phase: "download"})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(legacy, []byte("owner_identity")) || bytes.Contains(legacy, []byte(`"epoch"`)) {
		t.Fatalf("zero fencing fields must be omitted for legacy locks: %s", legacy)
	}
	parsedLegacy, err := parseUpdateLockFile(legacy)
	if err != nil {
		t.Fatalf("legacy lock must still parse: %v", err)
	}
	if parsedLegacy.OwnerIdentity != "" || parsedLegacy.Epoch != 0 {
		t.Fatalf("legacy lock got fencing fields: %+v", parsedLegacy)
	}
}
