package sbx

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestR3103ExplicitStateDBInvalidDoesNotFallback(t *testing.T) {
	root := t.TempDir()
	roaming := filepath.Join(root, "roaming")
	if err := os.MkdirAll(roaming, 0o700); err != nil {
		t.Fatal(err)
	}
	invalidDir := filepath.Join(root, "state-db-is-directory")
	if err := os.MkdirAll(invalidDir, 0o700); err != nil {
		t.Fatal(err)
	}
	defaultDB := filepath.Join(roaming, "state.db")
	t.Setenv("LEE_SANDBOX_STATE_DB", invalidDir)

	p := Paths{Local: root, Roaming: roaming}
	if _, err := p.StateDBResolved(); !IsExplicitStateDBInvalid(err) {
		t.Fatalf("StateDBResolved error = %v, want explicit invalid env", err)
	}
	if _, err := OpenAt(p); !IsExplicitStateDBInvalid(err) {
		t.Fatalf("OpenAt error = %v, want explicit invalid env", err)
	}
	if _, err := openWorkerAt(p); !IsExplicitStateDBInvalid(err) {
		t.Fatalf("openWorkerAt error = %v, want explicit invalid env", err)
	}
	if _, err := os.Stat(defaultDB); !os.IsNotExist(err) {
		t.Fatalf("default state.db must not be created for invalid env, stat err=%v", err)
	}
	if _, err := os.Stat(invalidDir); err != nil {
		t.Fatalf("invalid explicit directory must remain untouched: %v", err)
	}
}

func TestR3103ExplicitStateDBInvalidParentDoesNotFallback(t *testing.T) {
	root := t.TempDir()
	parentFile := filepath.Join(root, "parent-is-file")
	if err := os.WriteFile(parentFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	invalidPath := filepath.Join(parentFile, "state.db")
	t.Setenv("LEE_SANDBOX_STATE_DB", invalidPath)

	p := Paths{Local: root, Roaming: filepath.Join(root, "roaming")}
	_, err := p.StateDBResolved()
	if !IsExplicitStateDBInvalid(err) {
		t.Fatalf("StateDBResolved error = %v, want explicit invalid parent", err)
	}
	if _, statErr := os.Stat(filepath.Join(p.Roaming, "state.db")); !os.IsNotExist(statErr) {
		t.Fatalf("default state.db must not be created, stat err=%v", statErr)
	}
}

func TestR3103ReadOnlyExplicitStateDBRejectedWhenEnforced(t *testing.T) {
	root := t.TempDir()
	dbPath := filepath.Join(root, "readonly.db")
	if err := os.WriteFile(dbPath, []byte("not-sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dbPath, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dbPath, 0o600) })

	err := validateExplicitStateDBPath(dbPath)
	if err == nil {
		t.Skip("current platform/user does not enforce read-only file write access")
	}
	if !errors.Is(err, errExplicitStateDBInvalid) {
		t.Fatalf("validation error = %v, want explicit invalid DB", err)
	}
}

func TestR3103ValidExplicitStateDBStillOpens(t *testing.T) {
	root := t.TempDir()
	roaming := filepath.Join(root, "roaming")
	if err := os.MkdirAll(roaming, 0o700); err != nil {
		t.Fatal(err)
	}
	explicitDB := filepath.Join(root, "isolated", "state.db")
	if err := os.MkdirAll(filepath.Dir(explicitDB), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("LEE_SANDBOX_STATE_DB", explicitDB)

	p := Paths{Local: root, Roaming: roaming}
	resolved, err := p.StateDBResolved()
	if err != nil {
		t.Fatalf("valid explicit path should resolve: %v", err)
	}
	if resolved != explicitDB {
		t.Fatalf("resolved path = %q, want %q", resolved, explicitDB)
	}

	svc, err := OpenAt(p)
	if err != nil {
		t.Fatalf("OpenAt valid explicit path: %v", err)
	}
	if svc.Store == nil {
		t.Fatal("store must be opened")
	}
	if err := svc.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(explicitDB); err != nil {
		t.Fatalf("explicit database should be created by OpenStore: %v", err)
	}
	if _, err := os.Stat(filepath.Join(roaming, "state.db")); !os.IsNotExist(err) {
		t.Fatalf("default database must not be created, stat err=%v", err)
	}

	worker, err := openWorkerAt(p)
	if err != nil {
		t.Fatalf("openWorkerAt valid explicit path: %v", err)
	}
	if worker.Store == nil {
		t.Fatal("worker store must be opened")
	}
	_ = worker.Close()
}
