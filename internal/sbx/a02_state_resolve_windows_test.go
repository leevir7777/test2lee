//go:build windows

package sbx

import (
	"errors"
	"os"
	"os/exec"
	"testing"

	"golang.org/x/sys/windows"
)

// A02 real Windows file-lock / ACL permission failures. These exercise the
// actual sharing-violation and access-denied paths rather than a mocked
// error, and assert the service fails closed instead of falling back to a
// default/empty database.

// TestA02WindowsExclusiveLockBlocksPointerRead opens the pointer with no
// share mode, producing a real ERROR_SHARING_VIOLATION when the resolver
// tries to read it.
func TestA02WindowsExclusiveLockBlocksPointerRead(t *testing.T) {
	s := newV030Service(t)
	ptrPath := s.Paths.ActiveDBPointer()
	if err := os.WriteFile(ptrPath, []byte(`{"generation_id":"g-locked","db_path":"x.db"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(
		windows.StringToUTF16Ptr(ptrPath),
		windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatalf("exclusive CreateFile: %v", err)
	}
	defer windows.CloseHandle(handle)

	_, statErr := os.Stat(ptrPath)
	if statErr != nil {
		t.Fatalf("stat should still work under exclusive lock: %v", statErr)
	}

	_, resolveErr := s.ResolveStateDBForService()
	if resolveErr == nil {
		t.Fatal("exclusively locked pointer must fail resolution")
	}
	var re *StateDBResolveError
	if !errors.As(resolveErr, &re) || re.Recovery == nil {
		t.Fatalf("expected typed recovery, got %v", resolveErr)
	}
	if re.Recovery.Reason != stateDBReasonPointerUnreadable &&
		re.Recovery.Reason != stateDBReasonPointerPermission {
		t.Fatalf("expected unreadable/permission reason, got %q", re.Recovery.Reason)
	}
	if !s.StateDBRecoveryRequired() {
		t.Fatal("recovery must be exposed at service boundary")
	}
}

// TestA02WindowsACLDenyRead is a real ACL denial (icacls) of the current
// user on the pointer file. Stat succeeds but ReadFile is access denied and
// must be classified as a permission recovery, not a missing pointer.
func TestA02WindowsACLDenyRead(t *testing.T) {
	user := os.Getenv("USERNAME")
	if user == "" {
		t.Fatal("USERNAME unavailable; cannot exercise real ACL deny")
	}
	s := newV030Service(t)
	ptrPath := s.Paths.ActiveDBPointer()
	if err := os.WriteFile(ptrPath, []byte(`{"generation_id":"g-denied","db_path":"x.db"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Remove the deny ACE before the temp directory is torn down.
	t.Cleanup(func() {
		_ = exec.Command("icacls", ptrPath, "/remove:d", user).Run()
	})
	cmd := exec.Command("icacls", ptrPath, "/deny", user+":(R,W)")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("icacls deny failed: %v: %s", err, out)
	}

	_, resolveErr := s.Paths.ResolveStateDB()
	if resolveErr == nil {
		t.Fatal("ACL-denied pointer must fail resolution")
	}
	var re *StateDBResolveError
	if !errors.As(resolveErr, &re) || re.Recovery == nil {
		t.Fatalf("expected typed recovery, got %v", resolveErr)
	}
	if re.Recovery.Reason != stateDBReasonPointerPermission {
		t.Fatalf("expected pointer_permission_denied, got %q (err=%v)", re.Recovery.Reason, resolveErr)
	}
}

// TestA02WindowsMissingPointerWithActiveDeployment is a real absent file
// (not a permission/IO error) and must still trigger generation mismatch at
// the service boundary when a committed deployment exists.
func TestA02WindowsMissingPointerWithActiveDeployment(t *testing.T) {
	s := newV030Service(t)
	ptrPath := s.Paths.ActiveDBPointer()
	if err := os.Remove(ptrPath); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	ctl, err := s.UpdateControl()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.db.Exec(`INSERT INTO active_deployment(id,app_id,db_id,generation_id,revision,updated_at)
		VALUES(1,'a','d','gen-win',1,?)`, now()); err != nil {
		t.Fatal(err)
	}
	_, err = s.ResolveStateDBForService()
	if err == nil || !IsStateDBRecovery(err) {
		t.Fatalf("missing pointer + active deployment must be recovery, got %v", err)
	}
}
