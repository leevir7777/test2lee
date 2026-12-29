package sbx

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A02: state DB resolution must distinguish missing/corrupt/I-O and must
// fail closed into RecoveryRequired instead of silently opening a fresh
// default database.

func a02WritePointer(t *testing.T, s *Service, ptr *ActiveDBPointer) {
	t.Helper()
	raw, err := json.Marshal(ptr)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.Paths.ActiveDBPointer(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func a02SQLiteFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append([]byte("SQLite format 3\x00"), make([]byte, 128)...), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestA02CorruptPointerFailsClosed(t *testing.T) {
	s := newV030Service(t)
	if err := os.WriteFile(s.Paths.ActiveDBPointer(), []byte("{not valid json"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := s.Paths.ResolveStateDB()
	if err == nil {
		t.Fatal("corrupt pointer must return an error")
	}
	if !IsStateDBRecovery(err) {
		t.Fatalf("expected typed StateDB recovery error, got %T: %v", err, err)
	}
	var re *StateDBResolveError
	if !errors.As(err, &re) || re.Recovery == nil {
		t.Fatalf("error must carry recovery: %v", err)
	}
	if re.Recovery.Reason != stateDBReasonPointerCorrupt {
		t.Fatalf("reason = %q want %q", re.Recovery.Reason, stateDBReasonPointerCorrupt)
	}
	// It must not report a clean default resolution.
	if res != nil && res.Recovery == nil {
		t.Fatal("resolution must carry recovery metadata")
	}
}

func TestA02MissingTargetDBFailsClosed(t *testing.T) {
	s := newV030Service(t)
	missing := filepath.Join(s.Paths.Roaming, "gens", "gen-x", "state.db")
	a02WritePointer(t, s, &ActiveDBPointer{GenerationID: "gen-x", DBPath: missing})

	_, err := s.Paths.ResolveStateDB()
	if err == nil || !IsStateDBRecovery(err) {
		t.Fatalf("missing target must be a recovery error, got %v", err)
	}
	var re *StateDBResolveError
	if !errors.As(err, &re) {
		t.Fatal(err)
	}
	if re.Recovery.Reason != stateDBReasonPointerTargetMissing {
		t.Fatalf("reason = %q want %q", re.Recovery.Reason, stateDBReasonPointerTargetMissing)
	}
}

func TestA02TargetIsDirectoryFailsClosed(t *testing.T) {
	s := newV030Service(t)
	dir := filepath.Join(s.Paths.Roaming, "gens", "gen-dir", "state.db")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	a02WritePointer(t, s, &ActiveDBPointer{GenerationID: "gen-dir", DBPath: dir})

	_, err := s.Paths.ResolveStateDB()
	if err == nil {
		t.Fatal("directory target must fail")
	}
	var re *StateDBResolveError
	if !errors.As(err, &re) || re.Recovery.Reason != stateDBReasonPointerTargetDir {
		t.Fatalf("want target-is-directory recovery, got %v", err)
	}
}

func TestA02EmptyDBPathInPointerIsCorrupt(t *testing.T) {
	s := newV030Service(t)
	if err := os.WriteFile(s.Paths.ActiveDBPointer(), []byte(`{"generation_id":"g","db_path":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := s.Paths.ResolveStateDB()
	if err == nil || !IsStateDBRecovery(err) {
		t.Fatalf("empty db_path must be corrupt recovery, got %v", err)
	}
}

func TestA02ValidPointerResolves(t *testing.T) {
	s := newV030Service(t)
	db := filepath.Join(s.Paths.Roaming, "gens", "gen-ok", "state.db")
	a02SQLiteFile(t, db)
	a02WritePointer(t, s, &ActiveDBPointer{GenerationID: "gen-ok", DBPath: db})

	res, err := s.Paths.ResolveStateDB()
	if err != nil {
		t.Fatalf("valid pointer should resolve: %v", err)
	}
	if res.Source != stateDBSourcePointer || res.GenerationID != "gen-ok" || res.Recovery != nil {
		t.Fatalf("unexpected resolution: %+v", res)
	}
}

func TestA02ActiveDeploymentMismatchEntersRecovery(t *testing.T) {
	s := newV030Service(t)
	ctl, err := s.UpdateControl()
	if err != nil {
		t.Fatal(err)
	}
	// A committed active deployment exists but there is no matching pointer.
	if _, err := ctl.db.Exec(`INSERT INTO active_deployment(id,app_id,db_id,generation_id,revision,updated_at)
		VALUES(1,'app-x','db-x','gen-committed',1,?)`, now()); err != nil {
		t.Fatal(err)
	}

	res, err := s.ResolveStateDBForService()
	if err == nil || !IsStateDBRecovery(err) {
		t.Fatalf("active deployment without pointer must be recovery, got %v res=%+v", err, res)
	}
	var re *StateDBResolveError
	if !errors.As(err, &re) || re.Recovery.Reason != stateDBReasonGenerationMismatch {
		t.Fatalf("want generation_mismatch, got %v", err)
	}
	if !s.StateDBRecoveryRequired() {
		t.Fatal("service must expose RecoveryRequired")
	}
	if s.StateDBRecoveryInfo() == nil || s.StateDBRecoveryInfo().GenerationID != "gen-committed" {
		t.Fatal("recovery info should carry expected generation")
	}
}

func TestA02RecoveryBackupAndRepair(t *testing.T) {
	s := newV030Service(t)
	db := filepath.Join(s.Paths.Roaming, "gens", "gen-bad", "state.db")
	// Target missing -> recovery.
	a02WritePointer(t, s, &ActiveDBPointer{GenerationID: "gen-bad", DBPath: db})
	if _, err := s.ResolveStateDBForService(); err == nil {
		t.Fatal("expected recovery")
	}
	backupDir, err := s.CreateRecoveryBackup()
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	if _, err := os.Stat(filepath.Join(backupDir, activeDBPointerFile)); err != nil {
		t.Fatalf("backup must preserve pointer: %v", err)
	}

	// Repair to a real verified generation DB.
	good := filepath.Join(s.Paths.Roaming, "gens", "gen-good", "state.db")
	a02SQLiteFile(t, good)
	if err := s.RepairActiveDBPointer("gen-good", good); err != nil {
		t.Fatalf("repair: %v", err)
	}
	if s.StateDBRecoveryRequired() {
		t.Fatal("repair should clear recovery flag")
	}
	res, err := s.ResolveStateDBForService()
	if err != nil {
		t.Fatalf("post-repair resolution: %v", err)
	}
	if res.GenerationID != "gen-good" {
		t.Fatalf("repaired generation = %q", res.GenerationID)
	}
}
