package sbx

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func completionFixture(t *testing.T) Paths {
	t.Helper()
	root := t.TempDir()
	p := Paths{Local: filepath.Join(root, "never-created"), Roaming: filepath.Join(root, "test profile #1")}
	t.Setenv("LEE_SANDBOX_LOCAL", p.Local)
	t.Setenv("LEE_SANDBOX_ROAMING", p.Roaming)
	for _, k := range []string{"LEE_SANDBOX_STATE_DB", "LEE_SANDBOX_DB_PATH", "LEE_SANDBOX_CANDIDATE", "LEE_SANDBOX_UPDATER"} {
		t.Setenv(k, "")
	}
	return p
}

func completionFixtureDB(t *testing.T, path, name string) *sql.DB {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	for _, stmt := range []string{
		"PRAGMA journal_mode=WAL",
		"CREATE TABLE sandboxes(id TEXT,name TEXT,status TEXT,created_at TEXT)",
		"CREATE TABLE settings(key TEXT,value TEXT)",
		`INSERT INTO settings VALUES('projects','[{"sandbox_id":"box","guest_path":"/workspace/my project"},{"sandbox_id":"peer","guest_path":"/workspace/other"}]')`,
	} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec("INSERT INTO sandboxes VALUES('box',?,'running','today')", name); err != nil {
		t.Fatal(err)
	}
	return db
}

func checkCompletion(t *testing.T, want string) {
	t.Helper()
	s, err := OpenForCompletion()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	boxes, err := s.CompletionSandboxes()
	if err != nil || len(boxes) != 1 || boxes[0].ID != "box" || boxes[0].Name != want || boxes[0].Status != "running" {
		t.Fatalf("incorrect sandbox selection: %+v %v", boxes, err)
	}
	if dirs := s.CompletionProjects("box"); len(dirs) != 1 || dirs[0].GuestPath != "/workspace/my project" {
		t.Fatalf("projects leaked or missing: %+v", dirs)
	}
	if _, err := s.Store.db.Exec("DELETE FROM sandboxes"); err == nil || s.runtime != nil {
		t.Fatal("completion initialized runtime or allowed SQL writes")
	}
}

func refuseCompletion(t *testing.T) {
	t.Helper()
	s, err := OpenForCompletion()
	if s != nil {
		_ = s.Close()
	}
	if err == nil || s != nil {
		t.Fatal("completion opened unsafe state")
	}
}

func TestCompletionNeverCreatesState(t *testing.T) {
	p := completionFixture(t)
	refuseCompletion(t)
	t.Setenv("LEE_SANDBOX_STATE_DB", filepath.Join(p.Roaming, "absent.db"))
	refuseCompletion(t)
	for _, dir := range []string{p.Local, p.Roaming} {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("unexpected directory: %s", dir)
		}
	}
}

func TestCompletionReadOnlyLiveAndClosed(t *testing.T) {
	p := completionFixture(t)
	path := filepath.Join(p.Roaming, "state.db")
	db := completionFixtureDB(t, path, "live")
	checkCompletion(t, "live")
	if _, err := db.Exec("UPDATE sandboxes SET name='updated'"); err != nil {
		t.Fatal(err)
	}
	checkCompletion(t, "updated")
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	checkCompletion(t, "updated")
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("completion changed the existing database: %v", err)
	}
	files, err := os.ReadDir(p.Roaming)
	if err != nil || len(files) != 1 || files[0].Name() != "state.db" {
		t.Fatalf("unexpected sidecars: %v %v", files, err)
	}
	if _, err := os.Stat(p.Local); !os.IsNotExist(err) {
		t.Fatal("created local runtime root")
	}
}

func TestCompletionRejectsIncompleteWAL(t *testing.T) {
	p := completionFixture(t)
	path := filepath.Join(p.Roaming, "state.db")
	if err := completionFixtureDB(t, path, "previous").Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+"-wal", []byte("unavailable without index"), 0600); err != nil {
		t.Fatal(err)
	}
	refuseCompletion(t)
	if _, err := os.Stat(path + "-shm"); !os.IsNotExist(err) {
		t.Fatal("completion attempted to recover a WAL")
	}
}

func TestCompletionRejectsInvalidOverrideAndControl(t *testing.T) {
	p := completionFixture(t)
	if err := completionFixtureDB(t, filepath.Join(p.Roaming, "state.db"), "legacy").Close(); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(p.Roaming, "invalid.db")
	t.Setenv("LEE_SANDBOX_STATE_DB", bad)
	refuseCompletion(t)
	if _, err := os.Stat(bad); !os.IsNotExist(err) {
		t.Fatal("completion created override DB")
	}
	if err := os.WriteFile(bad, []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	refuseCompletion(t)
	t.Setenv("LEE_SANDBOX_STATE_DB", "")
	if err := os.WriteFile(p.UpdateControlDB(), []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	refuseCompletion(t)
}

func TestCompletionStrictGeneration(t *testing.T) {
	p := completionFixture(t)
	legacy := filepath.Join(p.Roaming, "state.db")
	_ = completionFixtureDB(t, legacy, "legacy").Close()
	active := activeDBPathForGen(&Service{Paths: p}, "gen-active")
	_ = completionFixtureDB(t, active, "active").Close()
	t.Setenv("LEE_SANDBOX_DB_PATH", active)
	checkCompletion(t, "active")
	t.Setenv("LEE_SANDBOX_DB_PATH", "")
	ctl := completionFixtureDB(t, p.UpdateControlDB(), "control")
	if _, err := ctl.Exec("CREATE TABLE active_deployment(id,app_id,db_id,generation_id,revision,updated_at); INSERT INTO active_deployment VALUES(1,'app','db','gen-active',1,'now')"); err != nil {
		t.Fatal(err)
	}
	refuseCompletion(t)
	if err := os.WriteFile(p.ActiveDBPointer(), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	refuseCompletion(t)
	point := func(id, path string) {
		b, _ := json.Marshal(ActiveDBPointer{GenerationID: id, DBPath: path})
		if err := os.WriteFile(p.ActiveDBPointer(), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	point("gen-other", active)
	refuseCompletion(t)
	point("gen-active", legacy)
	refuseCompletion(t)
	point("gen-active", active)
	checkCompletion(t, "active")
	t.Setenv("LEE_SANDBOX_CANDIDATE", "1")
	refuseCompletion(t)
}
