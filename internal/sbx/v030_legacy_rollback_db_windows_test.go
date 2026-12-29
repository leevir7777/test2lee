//go:build windows

package sbx

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const legacyMarkerTable = `legacy_data_marker`

func writeLegacyMarkerDB(t *testing.T, dbPath, marker string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatal(err)
	}
	st, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("open marker db %s: %v", dbPath, err)
	}
	defer st.Close()
	if _, err := st.db.Exec(`CREATE TABLE IF NOT EXISTS ` + legacyMarkerTable + ` (id INTEGER PRIMARY KEY, marker TEXT NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`DELETE FROM ` + legacyMarkerTable); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`INSERT INTO `+legacyMarkerTable+`(marker) VALUES(?)`, marker); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	// Ensure the modernc driver releases the file handle before an external
	// PowerShell process moves the DB files.
	runtime.GC()
	runtime.GC()
}

func writeHeaderDB(t *testing.T, dbPath, tag string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	copy(buf, "SQLite format 3\x00")
	copy(buf[16:], []byte(tag))
	if err := os.WriteFile(dbPath, buf, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readLegacyMarker(t *testing.T, dbPath string) string {
	t.Helper()
	st, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("open marker db for read %s: %v", dbPath, err)
	}
	defer st.Close()
	var marker string
	if err := st.db.QueryRow(`SELECT marker FROM ` + legacyMarkerTable + ` ORDER BY id LIMIT 1`).Scan(&marker); err != nil {
		t.Fatalf("query marker from %s: %v", dbPath, err)
	}
	return marker
}

func TestV030LegacyDBPointerTargetPredicate(t *testing.T) {
	legacy := []string{"0.2.28", "0.2.29", "0.2.29-rc1"}
	for _, v := range legacy {
		if !isLegacyDBPointerTarget(v) {
			t.Fatalf("%s must be treated as legacy DB-pointer target", v)
		}
	}
	newer := []string{"0.2.30", "0.2.31", "1.0.0"}
	for _, v := range newer {
		if isLegacyDBPointerTarget(v) {
			t.Fatalf("%s must not be treated as legacy DB-pointer target", v)
		}
	}
	if isLegacyDBPointerTarget("not-a-version") {
		t.Fatal("invalid version must not enable legacy materialization")
	}
}

func TestV030LegacyMaterializeScriptTokens(t *testing.T) {
	p := updateScriptParams{
		OpID:              "op-mat",
		Kind:              "rollback",
		LegacyMaterialize: true,
		LegacyCurrentDB:   `C:\roaming\db-generations\g1\candidate-db\state.db`,
		LegacyDefaultDB:   `C:\roaming\state.db`,
		LegacyPointerPath: `C:\roaming\active-db-pointer.json`,
		LegacyBackupDir:   `C:\roaming\update-snapshots\op-mat\legacy-default-db`,
		LegacySnapshotDir: `C:\roaming\update-snapshots\op-mat`,
	}
	script := renderUpdatePowerShell(p)
	for _, want := range []string{
		"$legacyMaterialize = $true",
		`$legacyCurrentDB = 'C:\roaming\db-generations\g1\candidate-db\state.db'`,
		`$legacyDefaultDB = 'C:\roaming\state.db'`,
		`$legacyPointerPath = 'C:\roaming\active-db-pointer.json'`,
		`$legacyBackupDir = 'C:\roaming\update-snapshots\op-mat\legacy-default-db'`,
		"function Invoke-LegacyCurrentDBMaterialization",
		"function Undo-LegacyDBMaterialization",
		"Invoke-LegacyCurrentDBMaterialization",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("rendered script missing %q", want)
		}
	}
	if strings.Contains(script, "__LEGACY") {
		t.Fatal("unreplaced legacy token remains")
	}

	off := renderUpdatePowerShell(updateScriptParams{LegacyMaterialize: false})
	if !strings.Contains(off, "$legacyMaterialize = $false") {
		t.Fatal("legacy materialization must default to false")
	}
}

func TestV030ActivePointerRelativePathSurvivesRestart(t *testing.T) {
	root := t.TempDir()
	roaming := filepath.Join(root, "roaming")
	candidate := filepath.Join(roaming, "db-generations", "g-restart", "candidate-db", "state.db")
	writeLegacyMarkerDB(t, candidate, "after-restart-marker")

	s := &Service{Paths: Paths{Local: filepath.Join(root, "local"), Roaming: roaming}}
	t.Setenv("LEE_SANDBOX_STATE_DB", "")
	t.Setenv("LEE_SANDBOX_DB_PATH", "")

	// A relative pointer (as an older/hand-edited record might carry) must be
	// normalized against Roaming and resolve to the candidate after restart.
	rel := filepath.ToSlash(filepath.Join("db-generations", "g-restart", "candidate-db", "state.db"))
	if err := s.writeActiveDBPointer(&ActiveDBPointer{
		OperationID: "op-restart", GenerationID: "g-restart", DBPath: rel,
	}); err != nil {
		t.Fatal(err)
	}
	// Simulate a full process restart: drop the in-memory pointer cache and
	// construct a brand-new Service whose StateDB() must resolve the
	// on-disk relative pointer without any prior process state.
	pointerCache.Delete(roaming)
	sRestart := &Service{Paths: Paths{Local: filepath.Join(root, "local"), Roaming: roaming}}
	resolved := sRestart.Paths.StateDB()
	if !sameFilePath(resolved, candidate) {
		t.Fatalf("relative pointer did not resolve after restart: got %s want %s", resolved, candidate)
	}
	if got := readLegacyMarker(t, resolved); got != "after-restart-marker" {
		t.Fatalf("marker via restart pointer = %q", got)
	}

	// Once the pointer is archived/removed (legacy rollback), startup falls
	// back to the default DB without following a stale candidate path.
	defaultDB := filepath.Join(roaming, "state.db")
	writeLegacyMarkerDB(t, defaultDB, "default-fallback-marker")
	if err := os.Remove(s.Paths.ActiveDBPointer()); err != nil {
		t.Fatal(err)
	}
	pointerCache.Delete(roaming)
	if got := s.Paths.StateDB(); !sameFilePath(got, defaultDB) {
		t.Fatalf("missing pointer must fall back to default, got %s", got)
	}
	if got := readLegacyMarker(t, defaultDB); got != "default-fallback-marker" {
		t.Fatalf("default fallback marker = %q", got)
	}
}

// TestV030LegacyRollbackMaterializesCurrentDB is the real PowerShell + EXE
// happy path: a 0.2.30 isolated candidate DB carrying a marker is materialized
// to the default state.db before a 0.2.28 legacy target launches; the original
// default trio and pointer are preserved/archived and no pointer fork remains.
func TestV030LegacyRollbackMaterializesCurrentDB(t *testing.T) {
	oldVersion, oldCommit := BuildVersion, BuildCommit
	BuildVersion = "0.2.30"
	BuildCommit = "source-0230"
	t.Cleanup(func() { BuildVersion, BuildCommit = oldVersion, oldCommit })

	fx := newFaultUpdateFixture(t, "0.2.30", "0.2.28", false)
	prepareRollbackTarget(t, fx, "0.2.30", "0.2.28", buildP0ReadyExeTo(t, fx.root, "legacy-ready-ok.exe"))
	setFaultBuildCommit(t, filepath.Join(fx.roamingDir, "updates", "backups", "0.2.28"), "oldcommit")
	readyExe := filepath.Join(fx.root, "legacy-ready-ok.exe")
	writeP0RuntimeAssets(t, filepath.Join(fx.roamingDir, "updates", "backups", "0.2.28"), readyExe)
	writeP0ManifestFiles(t, filepath.Join(fx.roamingDir, "updates", "backups", "0.2.28"), "0.2.28", "oldcommit")

	// Pre-upgrade default DB (old snapshot data) and current isolated DB.
	defaultDB := filepath.Join(fx.roamingDir, "state.db")
	writeLegacyMarkerDB(t, defaultDB, "pre030-default")
	genID := "gen-mat-001"
	candidateDB := filepath.Join(fx.roamingDir, "db-generations", genID, "candidate-db", "state.db")
	writeLegacyMarkerDB(t, candidateDB, "post030-new-marker")
	if err := fx.svc.writeActiveDBPointer(&ActiveDBPointer{
		OperationID: "op-mat", GenerationID: genID, DBPath: candidateDB,
	}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEE_SANDBOX_STATE_DB", "")
	t.Setenv("LEE_SANDBOX_DB_PATH", "")
	t.Setenv("P0_READY_MODE", "ok")
	t.Setenv("P0_LEGACY_ZERO_PID", "1")

	res, err := fx.svc.PrepareRollback()
	if err != nil {
		t.Fatal(err)
	}
	code, out := runFaultPowerShell(t, res.ScriptPath, fx.pidFile, faultRollbackLogPath(fx))
	if code != 0 {
		t.Fatalf("legacy rollback should commit, code=%d output:\n%s", code, out)
	}
	if got := readFaultAppVersion(t, fx.appDir); got != "0.2.28" {
		t.Fatalf("restored version=%q want 0.2.28", got)
	}

	info := fx.svc.LoadUpdateInfo()
	op, err := fx.svc.loadUpdateOp(info.RollbackOpID)
	if err != nil {
		t.Fatal(err)
	}
	if !op.Committed || op.Phase != "committed" {
		t.Fatalf("rollback op not committed: %+v", op)
	}

	// Default DB now carries the 0.2.30 marker, not the pre-upgrade snapshot.
	if got := readLegacyMarker(t, defaultDB); got != "post030-new-marker" {
		t.Fatalf("default state.db marker = %q, want post030-new-marker", got)
	}
	// Pointer archived, not left in place to fork the next 0.2.30 restart.
	if _, err := os.Stat(fx.svc.Paths.ActiveDBPointer()); !os.IsNotExist(err) {
		t.Fatalf("active pointer should be archived, stat err=%v", err)
	}
	archived := filepath.Join(fx.roamingDir, "update-snapshots", op.ID, "legacy-default-db", "active-db-pointer.json")
	if _, err := os.Stat(archived); err != nil {
		t.Fatalf("pointer archive missing at %s: %v", archived, err)
	}
	// Original default trio preserved in the op backup directory.
	origBackup := filepath.Join(fx.roamingDir, "update-snapshots", op.ID, "legacy-default-db", "state.db")
	if got := readLegacyMarker(t, origBackup); got != "pre030-default" {
		t.Fatalf("preserved original default marker = %q, want pre030-default", got)
	}
}

// TestV030LegacyRollbackFailureReversesMaterialization drives a legacy
// candidate ready failure after materialization and asserts the 0.2.30
// pointer and current candidate DB are restored and readable.
func TestV030LegacyRollbackFailureReversesMaterialization(t *testing.T) {
	oldVersion, oldCommit := BuildVersion, BuildCommit
	BuildVersion = "0.2.30"
	BuildCommit = "source-0230-fail"
	t.Cleanup(func() { BuildVersion, BuildCommit = oldVersion, oldCommit })

	fx := newFaultUpdateFixture(t, "0.2.30", "0.2.28", false)
	readyExe := buildP0ReadyExeTo(t, fx.root, "legacy-ready-fail.exe")
	prepareRollbackTarget(t, fx, "0.2.30", "0.2.28", readyExe)
	setFaultBuildCommit(t, filepath.Join(fx.roamingDir, "updates", "backups", "0.2.28"), "oldcommit")
	writeP0RuntimeAssets(t, filepath.Join(fx.roamingDir, "updates", "backups", "0.2.28"), readyExe)
	writeP0ManifestFiles(t, filepath.Join(fx.roamingDir, "updates", "backups", "0.2.28"), "0.2.28", "oldcommit")

	defaultDB := filepath.Join(fx.roamingDir, "state.db")
	writeLegacyMarkerDB(t, defaultDB, "pre030-default")
	genID := "gen-mat-fail"
	candidateDB := filepath.Join(fx.roamingDir, "db-generations", genID, "candidate-db", "state.db")
	writeLegacyMarkerDB(t, candidateDB, "post030-new-marker")
	if err := fx.svc.writeActiveDBPointer(&ActiveDBPointer{
		OperationID: "op-fail", GenerationID: genID, DBPath: candidateDB,
	}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEE_SANDBOX_STATE_DB", "")
	t.Setenv("LEE_SANDBOX_DB_PATH", "")
	t.Setenv("P0_READY_MODE", "notready")
	t.Setenv("P0_LEGACY_ZERO_PID", "1")

	res, err := fx.svc.PrepareRollback()
	if err != nil {
		t.Fatal(err)
	}
	code, out := runFaultPowerShell(t, res.ScriptPath, fx.pidFile, faultRollbackLogPath(fx))
	if code == 0 {
		t.Fatalf("expected failing legacy rollback, code=0 output:\n%s", out)
	}

	// Pointer restored and candidate data still readable.
	if _, err := os.Stat(fx.svc.Paths.ActiveDBPointer()); err != nil {
		t.Fatalf("active pointer must be restored after failure: %v", err)
	}
	if got := readLegacyMarker(t, candidateDB); got != "post030-new-marker" {
		t.Fatalf("candidate marker after failure = %q", got)
	}
	// Default DB reversed to the original pre-materialization data.
	if got := readLegacyMarker(t, defaultDB); got != "pre030-default" {
		t.Fatalf("default marker after reverse = %q, want pre030-default", got)
	}
	if got := readFaultAppVersion(t, fx.appDir); got != "0.2.30" {
		t.Fatalf("current 0.2.30 app not restored, version=%q", got)
	}
}

// TestV030LegacyMaterializeMidPreservationFailureReverses runs the real
// materialization PowerShell functions with a collision while preserving the
// original default trio; the journal inverse must restore the moved file and
// pointer, and the legacy launch path is never reached.
func TestV030LegacyMaterializeMidFailureReverses(t *testing.T) {
	svc := newV030Service(t)
	// newV030Service keeps its own state.db open under the same root; close
	// it so the external PowerShell process can move the default DB trio.
	if svc.Store != nil {
		_ = svc.Store.Close()
		svc.Store = nil
	}
	roaming := svc.Paths.Roaming
	defaultDB := filepath.Join(roaming, "state.db")
	candidateDB := filepath.Join(roaming, "candidate", "state.db")
	// The materialization fault is a file-move collision, not SQL content;
	// use header-valid byte files so the Go test process holds no SQLite
	// handle that could transiently lock the file under the external PS.
	writeHeaderDB(t, defaultDB, "original-default")
	writeHeaderDB(t, filepath.Join(roaming, "state.db-wal"), "original-wal")
	writeHeaderDB(t, candidateDB, "candidate-data")
	pointerPath := svc.Paths.ActiveDBPointer()
	if err := os.WriteFile(pointerPath, []byte(`{"db_path":"candidate/state.db","version":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	backupDir := filepath.Join(roaming, "update-snapshots", "op-midfail", "legacy-default-db")
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Collision: the first sidecar (state.db) moves fine; the second move
	// hits a pre-existing backup file and aborts preservation.
	if err := os.WriteFile(filepath.Join(backupDir, "state.db-wal"), []byte("decoy"), 0o600); err != nil {
		t.Fatal(err)
	}

	scriptPath := r2RenderFunctionsScript(t, svc, "legacy-midfail")
	body := `$ErrorActionPreference = 'Continue'
$legacyMaterialize = $true
$legacyCurrentDB = $using:__CUR__
$legacyDefaultDB = $using:__DEF__
$legacyPointerPath = $using:__PTR__
$legacyBackupDir = $using:__BAK__
$legacySnapshotDir = ''
$dbBackup = ''
$dbSnapshotMeta = ''
$opId = 'op-midfail'
try { Invoke-LegacyCurrentDBMaterialization | Out-Null; Write-Output 'MAT_OK' }
catch { Write-Output ('MAT_THREW:' + $_.Exception.Message) }`
	// r2RunPowerShellBody does not support $using; substitute literal paths.
	body = strings.ReplaceAll(body, "$using:__CUR__", "'"+candidateDB+"'")
	body = strings.ReplaceAll(body, "$using:__DEF__", "'"+defaultDB+"'")
	body = strings.ReplaceAll(body, "$using:__PTR__", "'"+pointerPath+"'")
	body = strings.ReplaceAll(body, "$using:__BAK__", "'"+backupDir+"'")
	out, err := r2RunPowerShellBody(t, scriptPath, body)
	if err != nil {
		t.Fatalf("powershell harness error: %v\n%s", err, out)
	}
	if !strings.Contains(out, "MAT_THREW") {
		t.Fatalf("expected materialization failure, output:\n%s", out)
	}
	restored, err := os.ReadFile(defaultDB)
	if err != nil {
		t.Fatalf("default DB not restored: %v", err)
	}
	if !strings.Contains(string(restored), "original-default") {
		t.Fatalf("default DB bytes not reversed:\n%s", string(restored))
	}
	if _, err := os.Stat(pointerPath); err != nil {
		t.Fatalf("pointer not restored after mid-failure: %v", err)
	}
	journal := filepath.Join(backupDir, "legacy-db-materialization-journal.json")
	raw, err := os.ReadFile(journal)
	if err != nil {
		t.Fatal(err)
	}
	var jmap map[string]any
	if err := json.Unmarshal(raw, &jmap); err != nil {
		t.Fatalf("journal is not valid JSON: %v\n%s", err, string(raw))
	}
	if jmap["phase"] != "rolled_back" {
		t.Fatalf("journal not marked rolled_back (phase=%v):\n%s\n--- PS OUTPUT ---\n%s",
			jmap["phase"], string(raw), out)
	}
}

// buildP0ReadyExeTo builds the legacy ready handshake executable at an
// explicit path (the helper normally chooses a temp source next to target).
func buildP0ReadyExeTo(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	buildP0ReadyExe(t, path)
	return path
}
