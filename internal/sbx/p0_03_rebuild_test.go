package sbx

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// p003FakeDeps records phase order and injects faults for the hardened
// rebuild state machine. It never touches a real WSL runtime.
type p003FakeDeps struct {
	mu sync.Mutex

	calls []string

	stageFailFor  map[string]error // archive path -> error
	stageCalls    []string
	stageCleaned  int
	stageReadyErr error
	stageFn       func(info BackupInfo, archive, stageDir string) (string, func(), error)
	readyFn       func(staged string, info BackupInfo) error

	stopErr        error
	deleteErr      error
	deleteQueryErr error
	gone           bool
	goneErr        error
	candidateGone  *bool
	confirmCalls   int
	restartErr     error

	createErr      error
	restoreErr     error
	startErr       error
	waitErr        error
	cleanupCandErr error

	restoreFailTimes int // fail the first N restore calls
	restoreCalls     int
	createFailTimes  int // fail the first N create calls
	createCalls      int
	startCalls       int
	waitCalls        int
	cleanupCandCalls int

	movedDirs []string
	removed   []string
	saveErr   error

	restartCtxs   []context.Context
	createCtxs    []context.Context
	createCtxErrs []error
	startCtxs     []context.Context
}

func (f *p003FakeDeps) record(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, s)
}

func (f *p003FakeDeps) stage(info BackupInfo, archive, stageDir string) (string, func(), error) {
	f.mu.Lock()
	f.stageCalls = append(f.stageCalls, archive)
	fail := f.stageFailFor[archive]
	f.mu.Unlock()
	if fail != nil {
		return "", func() {}, fail
	}
	staged := filepath.Join(stageDir, "staged-"+filepath.Base(archive))
	_ = os.MkdirAll(stageDir, 0o700)
	_ = os.WriteFile(staged, []byte("staged"), 0o600)
	cleanup := func() {
		f.mu.Lock()
		f.stageCleaned++
		f.mu.Unlock()
		_ = os.Remove(staged)
	}
	return staged, cleanup, nil
}

func (f *p003FakeDeps) deps() rebuildDeps {
	stage := f.stageFn
	if stage == nil {
		stage = f.stage
	}
	ready := f.readyFn
	if ready == nil {
		ready = func(string, BackupInfo) error { return f.stageReadyErr }
	}
	return rebuildDeps{
		stage:      stage,
		stageReady: ready,
		stop: func(context.Context) error {
			f.record("stop")
			return f.stopErr
		},
		deleteOld: func() ([]string, error, error) {
			f.record("deleteOld")
			return []string{"/old/runtime"}, f.deleteQueryErr, f.deleteErr
		},
		moveAside: func(dirs []string) []string {
			f.record("moveAside")
			f.mu.Lock()
			f.movedDirs = append(f.movedDirs, dirs...)
			f.mu.Unlock()
			out := make([]string, len(dirs))
			for i, d := range dirs {
				out[i] = d + ".moved"
			}
			return out
		},
		confirmGone: func() (bool, error) {
			f.record("confirmGone")
			f.mu.Lock()
			f.confirmCalls++
			call := f.confirmCalls
			candidateGone := f.candidateGone
			f.mu.Unlock()
			// The first confirmation is the old runtime after delete; a later
			// confirmation is the failed candidate cleanup. Tests can model a
			// candidate that remains registered while the old box is gone.
			if call >= 2 && candidateGone != nil {
				return *candidateGone, nil
			}
			return f.gone, f.goneErr
		},
		restartOriginal: func(ctx context.Context) error {
			f.record("restartOriginal")
			f.mu.Lock()
			f.restartCtxs = append(f.restartCtxs, ctx)
			f.mu.Unlock()
			return f.restartErr
		},
		savePorts: func() error {
			f.record("savePorts")
			return f.saveErr
		},
		createCandidate: func(ctx context.Context) error {
			f.record("create")
			f.mu.Lock()
			f.createCalls++
			f.createCtxs = append(f.createCtxs, ctx)
			f.createCtxErrs = append(f.createCtxErrs, ctx.Err())
			err := f.createErr
			if f.createFailTimes > 0 {
				if f.createCalls <= f.createFailTimes {
					if err == nil {
						err = errors.New("injected create failure")
					}
					if f.createCalls == f.createFailTimes {
						f.createErr = nil
					}
				} else {
					err = nil
				}
			}
			f.mu.Unlock()
			return err
		},
		restoreCandidate: func(context.Context, string) error {
			f.record("restore")
			f.mu.Lock()
			f.restoreCalls++
			n := f.restoreCalls
			failTimes := f.restoreFailTimes
			err := f.restoreErr
			f.mu.Unlock()
			if failTimes > 0 && n <= failTimes {
				if err == nil {
					err = errors.New("injected restore failure")
				}
				return err
			}
			if err != nil {
				return err
			}
			return nil
		},
		startCandidate: func(ctx context.Context) error {
			f.record("start")
			f.mu.Lock()
			f.startCalls++
			f.startCtxs = append(f.startCtxs, ctx)
			err := f.startErr
			f.mu.Unlock()
			return err
		},
		waitGuest: func(context.Context) error {
			f.record("waitGuest")
			f.mu.Lock()
			f.waitCalls++
			err := f.waitErr
			f.mu.Unlock()
			return err
		},
		cleanupCandidate: func() error {
			f.record("cleanupCandidate")
			f.mu.Lock()
			f.cleanupCandCalls++
			err := f.cleanupCandErr
			f.mu.Unlock()
			return err
		},
		removePreserved: func(dirs []string) {
			f.record("removePreserved")
			f.mu.Lock()
			f.removed = append(f.removed, dirs...)
			f.mu.Unlock()
		},
	}
}

func p003Request(dir string) rebuildRequest {
	return rebuildRequest{
		SelectedInfo:    BackupInfo{ID: "bk-history", SHA256: "abc"},
		SelectedArchive: filepath.Join(dir, "history.tar.gz"),
		SafetyInfo:      BackupInfo{ID: "bk-safety", SHA256: "def"},
		SafetyArchive:   filepath.Join(dir, "safety.tar.gz"),
		StageDir:        filepath.Join(dir, ".staging"),
		Ports:           Ports{SSH: 2222},
	}
}

func p003HasCall(calls []string, want string) bool {
	for _, c := range calls {
		if c == want {
			return true
		}
	}
	return false
}

// A bad selected archive fails in prepare: no stop/delete, stage cleaned,
// and the original instance is never touched.
func TestP003PrepareBadSelectedArchiveZeroChange(t *testing.T) {
	dir := t.TempDir()
	f := &p003FakeDeps{stageFailFor: map[string]error{
		filepath.Join(dir, "history.tar.gz"): errors.New("SHA mismatch"),
	}}
	rep, err := runRebuild(context.Background(), p003Request(dir), f.deps())
	if err == nil {
		t.Fatal("expected prepare error")
	}
	var rf *RebuildFailure
	if !errors.As(err, &rf) || rf.Kind != "prepare" {
		t.Fatalf("expected prepare category, got %T %v", err, err)
	}
	if rep.Phase != RebuildPrepare {
		t.Fatalf("phase=%s want prepare", rep.Phase)
	}
	if p003HasCall(f.calls, "stop") || p003HasCall(f.calls, "deleteOld") {
		t.Fatalf("prepare failure must not stop/delete: %v", f.calls)
	}
	// The failed archive is removed by the stage function itself; no earlier
	// successful stage exists here, so there is nothing for the defer to clean.
	if f.stageCleaned != 0 {
		t.Fatalf("unexpected cleanup count: %d", f.stageCleaned)
	}
}

// A bad safety archive also fails prepare even though the selected history
// archive is valid; the original stays running.
func TestP003PrepareBadSafetyArchiveZeroChange(t *testing.T) {
	dir := t.TempDir()
	f := &p003FakeDeps{stageFailFor: map[string]error{
		filepath.Join(dir, "safety.tar.gz"): errors.New("safety SHA mismatch"),
	}}
	rep, err := runRebuild(context.Background(), p003Request(dir), f.deps())
	if err == nil {
		t.Fatal("expected safety stage failure")
	}
	if rep.Phase != RebuildPrepare {
		t.Fatalf("phase=%s", rep.Phase)
	}
	if p003HasCall(f.calls, "stop") || p003HasCall(f.calls, "deleteOld") {
		t.Fatalf("safety prepare failure must not stop/delete: %v", f.calls)
	}
	// Both archives were attempted (history first, safety second).
	if len(f.stageCalls) != 2 {
		t.Fatalf("expected 2 stage attempts, got %v", f.stageCalls)
	}
	// The successfully staged history copy must be cleaned when the later
	// safety stage fails and prepare aborts.
	if f.stageCleaned != 1 {
		t.Fatalf("earlier successful stage should be cleaned, cleaned=%d", f.stageCleaned)
	}
}

// Stage re-verification failure immediately before delete prevents deletion
// and restarts the original.
func TestP003StageRecheckFailureRestartsOriginal(t *testing.T) {
	dir := t.TempDir()
	f := &p003FakeDeps{stageReadyErr: errors.New("digest changed")}
	rep, err := runRebuild(context.Background(), p003Request(dir), f.deps())
	if err == nil {
		t.Fatal("expected error")
	}
	if !rep.OriginalRestarted {
		t.Fatalf("expected original restart report, got %+v", rep)
	}
	if p003HasCall(f.calls, "deleteOld") {
		t.Fatal("deleteOld must not run when stage recheck fails")
	}
	if !p003HasCall(f.calls, "restartOriginal") {
		t.Fatalf("original should be restarted: %v", f.calls)
	}
	if p003HasCall(f.calls, "create") {
		t.Fatal("candidate creation must not run before delete")
	}
}

// Stop succeeded but delete failed and the old entity is still registered:
// restart the original and never compensate from the archive.
func TestP003DeleteFailureOldPresentRestartsOriginal(t *testing.T) {
	dir := t.TempDir()
	f := &p003FakeDeps{deleteErr: errors.New("unregister denied"), gone: false}
	rep, err := runRebuild(context.Background(), p003Request(dir), f.deps())
	if err == nil {
		t.Fatal("expected error")
	}
	var rf *RebuildFailure
	if !errors.As(err, &rf) || rf.Kind != "original-restarted" {
		t.Fatalf("want original-restarted, got %v", err)
	}
	if !rep.OriginalRestarted || rep.Compensated {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if f.createCalls != 0 || f.restoreCalls != 0 {
		t.Fatalf("must not create/restore a candidate when old entity remains: create=%d restore=%d", f.createCalls, f.restoreCalls)
	}
	if !p003HasCall(f.calls, "restartOriginal") {
		t.Fatal("restart original not called")
	}
}

// Delete reported an error but the entity is confirmed gone (unregister
// succeeded, host cleanup partial): candidate runs, and a restore failure is
// compensated from the safety archive.
func TestP003OldGonePartialDeleteCompensatesFromSafety(t *testing.T) {
	dir := t.TempDir()
	f := &p003FakeDeps{
		deleteErr:        errors.New("remove dir busy"),
		gone:             true,
		restoreFailTimes: 1, // first (selected) restore fails
	}
	rep, err := runRebuild(context.Background(), p003Request(dir), f.deps())
	if err == nil {
		t.Fatal("expected compensated error")
	}
	var rf *RebuildFailure
	if !errors.As(err, &rf) || rf.Kind != "compensated" {
		t.Fatalf("want compensated, got %v", err)
	}
	if !rep.OldEntityDeleted || !rep.Compensated {
		t.Fatalf("report flags wrong: %+v", rep)
	}
	// First restore is the history target; the compensation restore is the
	// safety staged copy. The safety stage must be the same verified file.
	if f.restoreCalls != 2 {
		t.Fatalf("expected failed + compensated restore, got %d", f.restoreCalls)
	}
	if f.cleanupCandCalls != 1 {
		t.Fatalf("half candidate should be cleaned once, got %d", f.cleanupCandCalls)
	}
	if f.createCalls != 2 {
		t.Fatalf("expected 2 candidate creates, got %d", f.createCalls)
	}
	if !p003HasCall(f.calls, "savePorts") {
		t.Fatal("stable ports must be re-saved before create")
	}
}

// Old entity gone and compensation itself fails: degraded, stages kept,
// safety archive not cleaned up.
func TestP003CompensationFailureKeepsSafetyStage(t *testing.T) {
	dir := t.TempDir()
	f := &p003FakeDeps{
		gone:       true,
		restoreErr: errors.New("disk full"),
	}
	rep, err := runRebuild(context.Background(), p003Request(dir), f.deps())
	if err == nil {
		t.Fatal("expected degraded error")
	}
	var rf *RebuildFailure
	if !errors.As(err, &rf) || rf.Kind != "compensation-failed" {
		t.Fatalf("want compensation-failed, got %v", err)
	}
	if !rep.Degraded || !rep.StageKept {
		t.Fatalf("degraded report should keep stages: %+v", rep)
	}
	if f.stageCleaned != 0 {
		t.Fatalf("stages must not be cleaned on degraded compensation failure, cleaned=%d", f.stageCleaned)
	}
}

// WSL state unknown after a failed delete: degraded, no blind compensation.
func TestP003UnknownAfterDeleteDegrades(t *testing.T) {
	dir := t.TempDir()
	f := &p003FakeDeps{
		deleteErr: errors.New("unregister failed"),
		goneErr:   errors.New("wsl query broken"),
	}
	rep, err := runRebuild(context.Background(), p003Request(dir), f.deps())
	if err == nil {
		t.Fatal("expected error")
	}
	var rf *RebuildFailure
	if !errors.As(err, &rf) || rf.Kind != "degraded" {
		t.Fatalf("want degraded, got %v", err)
	}
	if !rep.Degraded {
		t.Fatal("report should be marked degraded")
	}
	if f.createCalls != 0 {
		t.Fatal("must not create candidate when old state is unknown")
	}
}

// Successful rebuild: delete old, move dirs aside, create/restore/health,
// then remove preserved diagnostics after commit.
func TestP003HappyPathPhasesAndOrder(t *testing.T) {
	dir := t.TempDir()
	f := &p003FakeDeps{gone: true}
	rep, err := runRebuild(context.Background(), p003Request(dir), f.deps())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !rep.Completed || rep.Compensated || rep.OriginalRestarted {
		t.Fatalf("unexpected report: %+v", rep)
	}
	wantOrder := []string{"stop", "deleteOld", "moveAside", "savePorts", "create", "restore", "start", "waitGuest", "removePreserved"}
	last := -1
	for _, w := range wantOrder {
		idx := -1
		for i, c := range f.calls {
			if c == w {
				idx = i
				break
			}
		}
		if idx < 0 {
			t.Fatalf("missing phase %s in %v", w, f.calls)
		}
		if idx < last {
			t.Fatalf("phase order wrong: %s after %d; %v", w, last, f.calls)
		}
		last = idx
	}
	if len(rep.PreservedDirs) != 1 {
		t.Fatalf("expected one preserved dir, got %v", rep.PreservedDirs)
	}
}

// The default rebuild (selected == safety snapshot) stages only once and the
// same verified file is used for both target and rollback.
func TestP003DefaultSnapshotStagedOnce(t *testing.T) {
	dir := t.TempDir()
	f := &p003FakeDeps{gone: true}
	req := p003Request(dir)
	req.SelectedArchive = req.SafetyArchive
	req.SelectedInfo = req.SafetyInfo
	rep, err := runRebuild(context.Background(), req, f.deps())
	if err != nil {
		t.Fatal(err)
	}
	if len(f.stageCalls) != 1 {
		t.Fatalf("same archive should stage once, got %v", f.stageCalls)
	}
	if rep.SelectedStage == "" || rep.SafetyStage == "" {
		t.Fatalf("both roles should resolve to staged file: %+v", rep)
	}
	if rep.SelectedStage != rep.SafetyStage {
		t.Fatal("selected and safety stage must be the same file")
	}
}

// verifyStagedDigest rejects a tampered staged copy.
func TestP003VerifyStagedDigestTampered(t *testing.T) {
	dir := t.TempDir()
	staged := filepath.Join(dir, "s.tar.gz")
	if err := os.WriteFile(staged, []byte("tampered"), 0o600); err != nil {
		t.Fatal(err)
	}
	info := BackupInfo{SHA256: "0000000000000000000000000000000000000000000000000000000000000000"}
	if err := verifyStagedDigest(staged, info); err == nil {
		t.Fatal("tampered stage must fail digest check")
	}
}

// Ensure the diagnostic writer does not error on a non-degraded report and
// writes a JSON file for degraded reports.
func TestP003DiagnosticsFileWritten(t *testing.T) {
	dir := t.TempDir()
	rep := &RebuildReport{Degraded: true, Phase: RebuildCompensate}
	path := writeRebuildDiagnostics(dir, "sbx_x", rep, errors.New("boom"))
	if path == "" {
		t.Fatal("expected diagnostic path")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "boom") {
		t.Fatalf("diagnostic missing cause: %s", data)
	}
}

func TestP003RebuildFailureCategories(t *testing.T) {
	rf := &RebuildFailure{Kind: "compensated", Err: fmt.Errorf("x")}
	if rf.Error() != "x" {
		t.Fatalf("error text: %s", rf.Error())
	}
}

// The safety ("recover") archive must pass the same digest+structure stage
// check as the selected history archive. A tampered recover copy fails in
// prepare: nothing is stopped or deleted and the staged file is removed.
func TestP003TamperedRecoverArchiveRejectedByUnifiedStage(t *testing.T) {
	dir := t.TempDir()
	hist := filepath.Join(dir, "history.tar.gz")
	safe := filepath.Join(dir, "safety.tar.gz")
	faultMakeWorkspaceArchive(t, hist, map[string]string{"a": "1"})
	faultMakeWorkspaceArchive(t, safe, map[string]string{"b": "2"})

	// History is valid; the safety metadata claims a wrong SHA.
	req := p003Request(dir)
	req.SelectedInfo = BackupInfo{ID: "hist", SHA256: faultSHA256File(t, hist)}
	req.SafetyInfo = BackupInfo{ID: "safe", SHA256: "0000000000000000000000000000000000000000000000000000000000000000"}
	req.SelectedArchive = hist
	req.SafetyArchive = safe

	f := &p003FakeDeps{
		stageFn: stageVerifiedBackup,
		readyFn: verifyStagedDigest,
	}
	rep, err := runRebuild(context.Background(), req, f.deps())
	if err == nil {
		t.Fatal("tampered recover archive must be rejected")
	}
	var rf *RebuildFailure
	if !errors.As(err, &rf) || rf.Kind != "prepare" {
		t.Fatalf("want prepare failure, got %v", err)
	}
	if p003HasCall(f.calls, "stop") || p003HasCall(f.calls, "deleteOld") {
		t.Fatalf("must not stop/delete on prepare failure: %v", f.calls)
	}
	entries, _ := os.ReadDir(req.StageDir)
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "restore-") {
			t.Fatalf("failed stage left behind: %s", e.Name())
		}
	}
	if rep.SafetyStage != "" {
		t.Fatal("failed safety stage must not be reported ready")
	}
}

// A structurally invalid history archive (path escape) is rejected by the
// same stage function even when its SHA matches the recorded bytes.
func TestP003InvalidStructureHistoryRejected(t *testing.T) {
	dir := t.TempDir()
	evil := filepath.Join(dir, "evil.tar.gz")
	f, err := os.Create(evil)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	hdr := &tar.Header{Name: "../evil.txt", Mode: 0o644, Size: 4}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write([]byte("evil"))
	_ = tw.Close()
	_ = gz.Close()
	_ = f.Close()

	req := p003Request(dir)
	req.SelectedArchive = evil
	req.SafetyArchive = filepath.Join(dir, "safety.tar.gz")
	faultMakeWorkspaceArchive(t, req.SafetyArchive, map[string]string{"b": "2"})
	req.SelectedInfo = BackupInfo{ID: "hist", SHA256: faultSHA256File(t, evil)}
	req.SafetyInfo = BackupInfo{ID: "safe", SHA256: faultSHA256File(t, req.SafetyArchive)}

	deps := (&p003FakeDeps{stageFn: stageVerifiedBackup, readyFn: verifyStagedDigest}).deps()
	if _, err := runRebuild(context.Background(), req, deps); err == nil {
		t.Fatal("path-escape archive must be rejected in prepare")
	}
}
