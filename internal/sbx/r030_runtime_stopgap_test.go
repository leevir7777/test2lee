package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeR030PortsAndLease(t *testing.T, svc *Service, id, generation string, ports Ports) *PortLease {
	t.Helper()
	if err := svc.Paths.savePorts(id, ports); err != nil {
		t.Fatalf("save ports: %v", err)
	}
	if err := svc.acquireSandboxLeases(id, generation, ports); err != nil {
		t.Fatalf("acquire lease: %v", err)
	}
	if err := svc.touchSandboxLeases(id, generation, ports, LeaseActive); err != nil {
		t.Fatalf("activate lease: %v", err)
	}
	l, err := svc.portLeaseManager().lease(ports.SSH)
	if err != nil {
		t.Fatalf("read lease: %v", err)
	}
	return l
}

func TestR030RuntimeObserveNilIsUnknownNotAbsent(t *testing.T) {
	var rt *Runtime
	state, _, err := rt.RuntimeObserve(&Sandbox{ID: "sbx"})
	if err == nil || state != RuntimeUnknown {
		t.Fatalf("nil runtime must be Unknown with error, state=%s err=%v", state, err)
	}
}

func TestR030RebuildSecondQueryUnknownAbortsBeforeSnapshotAndDestruction(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	sb := newFeatureSandbox(t, svc, "")
	ports := Ports{SSH: 37101}
	writeR030PortsAndLease(t, svc, sb.ID, "gen-rebuild-unknown", ports)

	historyDir := filepath.Join(svc.Paths.BackupsDir(sb.ID), "bkhistory")
	if err := os.MkdirAll(historyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	historyArchive := filepath.Join(historyDir, "workspace.tar.gz")
	if err := os.WriteFile(historyArchive, []byte("history"), 0o600); err != nil {
		t.Fatal(err)
	}

	queries := 0
	deleteCalls := 0
	svc.runtime = &Runtime{
		Paths: svc.Paths,
		installedDistroFn: func(string) (bool, error) {
			queries++
			if queries == 2 {
				return false, errors.New("injected WSL query failure")
			}
			return true, nil
		},
		deleteHook: func(*Sandbox, bool) error {
			deleteCalls++
			return nil
		},
	}

	backupCalls := 0
	oldBackup := rebuildBackupWorkspace
	rebuildBackupWorkspace = func(*Service, *Sandbox) (*BackupInfo, error) {
		backupCalls++
		return &BackupInfo{ID: "current"}, nil
	}
	t.Cleanup(func() { rebuildBackupWorkspace = oldBackup })

	_, err := svc.Rebuild(context.Background(), sb.ID, "bkhistory", func(string) {})
	if err == nil || !strings.Contains(err.Error(), "二次确认") {
		t.Fatalf("want second-query abort, got %v", err)
	}
	if queries != 2 {
		t.Fatalf("want exactly two registration queries, got %d", queries)
	}
	if backupCalls != 0 || deleteCalls != 0 {
		t.Fatalf("unknown second query must stop before snapshot/delete: backup=%d delete=%d", backupCalls, deleteCalls)
	}
	if _, err := os.Stat(svc.Paths.portsPath(sb.ID)); err != nil {
		t.Fatalf("ports record must remain: %v", err)
	}
	if _, err := svc.Store.GetSandbox(sb.ID); err != nil {
		t.Fatalf("business row must remain: %v", err)
	}
	l, err := svc.portLeaseManager().lease(ports.SSH)
	if err != nil {
		t.Fatalf("lease must remain: %v", err)
	}
	if l.Phase != LeaseActive {
		t.Fatalf("lease phase=%s, want active", l.Phase)
	}
	if _, err := os.Stat(historyArchive); err != nil {
		t.Fatalf("selected historical archive must remain untouched: %v", err)
	}
}

func TestR030RebuildMissingCurrentSnapshotDoesNotUseHistory(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	sb := newFeatureSandbox(t, svc, "")

	historyDir := filepath.Join(svc.Paths.BackupsDir(sb.ID), "bkhistory")
	if err := os.MkdirAll(historyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(historyDir, "workspace.tar.gz"), []byte("history"), 0o600); err != nil {
		t.Fatal(err)
	}

	deleteCalls := 0
	svc.runtime = &Runtime{
		Paths:             svc.Paths,
		installedDistroFn: func(string) (bool, error) { return true, nil },
		deleteHook: func(*Sandbox, bool) error {
			deleteCalls++
			return nil
		},
	}
	backupCalls := 0
	oldBackup := rebuildBackupWorkspace
	rebuildBackupWorkspace = func(*Service, *Sandbox) (*BackupInfo, error) {
		backupCalls++
		// A nil result means the current workspace safety snapshot was not
		// produced. A historical archive must not become the replacement.
		return nil, nil
	}
	t.Cleanup(func() { rebuildBackupWorkspace = oldBackup })

	_, err := svc.Rebuild(context.Background(), sb.ID, "bkhistory", func(string) {})
	if err == nil || !strings.Contains(err.Error(), "安全快照") {
		t.Fatalf("want current safety snapshot failure, got %v", err)
	}
	if backupCalls != 1 || deleteCalls != 0 {
		t.Fatalf("want one current snapshot attempt and no delete, backup=%d delete=%d", backupCalls, deleteCalls)
	}
	if _, err := svc.Store.GetSandbox(sb.ID); err != nil {
		t.Fatalf("business row must remain: %v", err)
	}
}

func TestR030DeleteAfterUnregisterStillRegisteredBlocksCleanup(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	sb := newFeatureSandbox(t, svc, "")
	ports := Ports{SSH: 37102}
	before := writeR030PortsAndLease(t, svc, sb.ID, "gen-delete-still-registered", ports)

	queries := 0
	unregisterCalls := 0
	removeAllCalls := 0
	svc.runtime = &Runtime{
		Paths: svc.Paths,
		installedDistroFn: func(string) (bool, error) {
			queries++
			return true, nil
		},
		runningFn: func(string) (bool, error) { return false, nil },
		unregisterFn: func(string) error {
			unregisterCalls++
			return nil
		},
		removeAllFn: func(string) error {
			removeAllCalls++
			return nil
		},
	}

	err := svc.DeleteWithOptions(context.Background(), sb.ID, DeleteOptions{Permanent: true}, func(string) {})
	if err == nil {
		t.Fatal("delete must fail when post-unregister registration cannot be confirmed gone")
	}
	if unregisterCalls != 1 {
		t.Fatalf("want one unregister attempt, got %d", unregisterCalls)
	}
	if removeAllCalls != 0 {
		t.Fatalf("zero RemoveAll allowed while still registered, got %d", removeAllCalls)
	}
	if _, statErr := os.Stat(svc.Paths.portsPath(sb.ID)); statErr != nil {
		t.Fatalf("ports record must remain: %v", statErr)
	}
	if _, getErr := svc.Store.GetSandbox(sb.ID); getErr != nil {
		t.Fatalf("business row must remain: %v", getErr)
	}
	after, lerr := svc.portLeaseManager().lease(ports.SSH)
	if lerr != nil {
		t.Fatalf("lease must remain: %v", lerr)
	}
	if after.AllocationID != before.AllocationID || after.Generation != before.Generation {
		t.Fatalf("lease identity changed: before=%+v after=%+v", before, after)
	}
	if after.Phase == LeaseReleased {
		t.Fatal("lease must not be released before gone confirmation")
	}
}

func TestR030OpLockCorruptAndDeadOwnerSemantics(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "sbx.op.lock")
	if err := os.WriteFile(lockPath, []byte(`{"op":"delete","pid":`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := acquireFileLock(lockPath, "delete", "op-corrupt", "")
	if !errors.Is(err, ErrSandboxOpLockCorrupt) {
		t.Fatalf("want corrupt lock fail-closed, got %v", err)
	}
	if _, statErr := os.Stat(lockPath); statErr != nil {
		t.Fatalf("corrupt lock must not be removed automatically: %v", statErr)
	}

	oldAlive := opLockProcessAlive
	opLockProcessAlive = func(int) bool { return false }
	t.Cleanup(func() { opLockProcessAlive = oldAlive })
	deadPath := filepath.Join(t.TempDir(), "dead.op.lock")
	deadOwner := opLockOwner{Op: "delete", OperationID: "dead-op", PID: 999999, AcquiredAt: "2026-01-01T00:00:00Z"}
	data, err := json.Marshal(deadOwner)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(deadPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	unlock, err := acquireFileLock(deadPath, "delete", "new-op", "")
	if err != nil {
		t.Fatalf("valid dead owner lock should be quarantined: %v", err)
	}
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
}

func TestR030OpLockLiveBusyAndReleaseCASIdentity(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "live.op.lock")
	unlock, err := acquireFileLock(lockPath, "start", "holder-op", "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = acquireFileLock(lockPath, "delete", "second-op", "")
	if !errors.Is(err, ErrSandboxOpBusy) {
		t.Fatalf("want busy lock, got %v", err)
	}

	// A delayed release must not remove a lock replaced by another owner.
	replacement := opLockOwner{Op: "rebuild", OperationID: "replacement-op", PID: os.Getpid(), AcquiredAt: "2026-01-01T00:00:00Z"}
	data, err := json.Marshal(replacement)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := unlock(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("replacement lock must remain: %v", err)
	}
	if !strings.Contains(string(raw), "replacement-op") {
		t.Fatalf("old holder release removed/replaced new owner lock: %s", raw)
	}
}

func TestR030TwoStoresOpLockAndBrowserProfileLock(t *testing.T) {
	svc1 := newFeatureService(t)
	svc1.Paths.Roaming = svc1.Paths.Local
	sb := newFeatureSandbox(t, svc1, "")
	svc2 := newSecondService(t, svc1)

	unlock, err := svc1.acquireSandboxOpLock(sb.ID, "delete", "cross-process")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unlock() }()
	if err := svc2.Start(context.Background(), sb.ID, func(string) {}); !errors.Is(err, ErrSandboxOpBusy) {
		t.Fatalf("second Store Start must be blocked by OS lock, got %v", err)
	}

	workDir := svc1.Paths.BrowserDir(sb.ID)
	browserUnlock, err := acquireBrowserProfileLock(workDir, "browser-clear", "profile-holder")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = browserUnlock() }()
	_, err = svc2.ClearBrowserData(sb.ID, "cache", false)
	if !errors.Is(err, ErrSandboxOpBusy) {
		t.Fatalf("second Store Clear must be blocked by profile lock, got %v", err)
	}
	_, err = svc2.OpenBrowser(context.Background(), sb.ID, func(string) {})
	if !errors.Is(err, ErrSandboxOpBusy) {
		t.Fatalf("second Store Open must be blocked by profile lock, got %v", err)
	}
}

func TestR030BrowserStatusGETIsReadOnlyAndPendingBlocksClear(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	sb := newFeatureSandbox(t, svc, "")
	overrideBrowserIdentity(t, 0)

	workDir := svc.Paths.BrowserDir(sb.ID)
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pidPath := filepath.Join(workDir, browserPIDFile)
	if err := os.WriteFile(pidPath, []byte("12345 1700000000"), 0o600); err != nil {
		t.Fatal(err)
	}
	state := &BrowserCloseState{
		SandboxID:   sb.ID,
		ProfileDir:  browserProfileDir(svc.Paths, sb.ID),
		OperationID: "close-op",
		Phase:       BrowserPhasePending,
		Revision:    3,
	}
	if err := saveBrowserCloseState(workDir, state); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(browserProfileDir(svc.Paths, sb.ID), "Default", "Cache")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cacheFile := filepath.Join(cacheDir, "data")
	if err := os.WriteFile(cacheFile, []byte("cached"), 0o600); err != nil {
		t.Fatal(err)
	}

	pidBefore, err := os.ReadFile(pidPath)
	if err != nil {
		t.Fatal(err)
	}
	stateBefore, err := os.ReadFile(browserStatePath(workDir))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		st, serr := svc.BrowserStatusFor(sb.ID)
		if serr != nil {
			t.Fatalf("GET status must not fail: %v", serr)
		}
		if !st.Pending || st.Phase != BrowserPhasePending || st.Revision != 3 {
			t.Fatalf("pending status not reported: %+v", st)
		}
	}
	pidAfter, _ := os.ReadFile(pidPath)
	stateAfter, _ := os.ReadFile(browserStatePath(workDir))
	if string(pidAfter) != string(pidBefore) || string(stateAfter) != string(stateBefore) {
		t.Fatal("GET status mutated browser PID/close-state files")
	}

	if _, err := svc.ClearBrowserData(sb.ID, "cache", false); err == nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("pending clear must be rejected, got %v", err)
	}
	if _, err := os.Stat(cacheFile); err != nil {
		t.Fatalf("pending browser cache must not be deleted: %v", err)
	}

	freed, err := svc.ClearEnvCache("browser-caches")
	if err == nil {
		t.Fatal("global browser cache cleanup must return a safety error for pending profile")
	}
	if freed != 0 {
		t.Fatalf("freed=%d, want zero when blocked", freed)
	}
	if _, err := os.Stat(cacheFile); err != nil {
		t.Fatalf("global cleanup must not delete pending cache: %v", err)
	}
}

func TestR030StaleBrowserCloseRequestCannotClearNewEvidence(t *testing.T) {
	workDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(workDir, browserPIDFile), []byte("222 1700000001"), 0o600); err != nil {
		t.Fatal(err)
	}
	current := &BrowserCloseState{
		SandboxID:          "sbx",
		ProfileDir:         "profile",
		OperationID:        "op-new",
		Phase:              BrowserPhasePending,
		Revision:           2,
		PID:                222,
		ProcessCreatedAtMS: 1700000001,
	}
	if err := saveBrowserCloseState(workDir, current); err != nil {
		t.Fatal(err)
	}

	// An old close request carries the previous PID and revision. Both
	// identity checks must fail before either evidence file is removed.
	err := clearBrowserEvidenceCAS(workDir, &browserProcessIdentity{PID: 111, CreatedAtMS: 1700000000}, "op-old", 1)
	if !errors.Is(err, ErrBrowserEvidenceSuperseded) {
		t.Fatalf("want PID identity conflict, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(workDir, browserPIDFile)); statErr != nil {
		t.Fatalf("new PID evidence must remain after stale PID request: %v", statErr)
	}
	if _, statErr := os.Stat(browserStatePath(workDir)); statErr != nil {
		t.Fatalf("new close state must remain after stale PID request: %v", statErr)
	}

	// PID identity matches, but the close operation/revision is old. The
	// revision CAS must also reject and leave both files in place.
	err = clearBrowserEvidenceCAS(workDir, &browserProcessIdentity{PID: 222, CreatedAtMS: 1700000001}, "op-old", 1)
	if !errors.Is(err, ErrBrowserEvidenceSuperseded) {
		t.Fatalf("want operation/revision conflict, got %v", err)
	}
	pidRaw, err := os.ReadFile(filepath.Join(workDir, browserPIDFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(pidRaw), "222") {
		t.Fatalf("PID file changed by stale revision request: %s", pidRaw)
	}
	stateRaw, err := os.ReadFile(browserStatePath(workDir))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stateRaw), `"revision": 2`) || !strings.Contains(string(stateRaw), "op-new") {
		t.Fatalf("close state changed by stale revision request: %s", stateRaw)
	}
}

func TestR030UnknownBrowserStateBlocksClear(t *testing.T) {
	svc := newFeatureService(t)
	svc.Paths.Roaming = svc.Paths.Local
	sb := newFeatureSandbox(t, svc, "")
	workDir := svc.Paths.BrowserDir(sb.ID)
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(browserStatePath(workDir), []byte("{broken-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	cacheDir := filepath.Join(browserProfileDir(svc.Paths, sb.ID), "Default", "Cache")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cacheFile := filepath.Join(cacheDir, "data")
	if err := os.WriteFile(cacheFile, []byte("cached"), 0o600); err != nil {
		t.Fatal(err)
	}

	st, err := svc.BrowserStatusFor(sb.ID)
	if err != nil || !st.Unknown {
		t.Fatalf("corrupt state must be Unknown, st=%+v err=%v", st, err)
	}
	if _, err := svc.ClearBrowserData(sb.ID, "cache", false); err == nil || !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown clear must be rejected, got %v", err)
	}
	if _, err := os.Stat(cacheFile); err != nil {
		t.Fatalf("unknown browser cache must remain: %v", err)
	}
}
