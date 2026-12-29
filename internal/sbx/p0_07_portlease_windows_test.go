//go:build windows

package sbx

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestReleaseLegacyLockWithoutSidecarRemovalFailureReturnsReceipt(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "44555.lock")
	if err := os.WriteFile(lock, []byte("legacy-lock"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(lock)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	m := &PortLeaseManager{store: newFileLeaseStore(dir), now: time.Now}
	released, blocked, err := m.ReleaseOwnerConfirmed("owner-legacy", []int{44555}, func(int) bool { return true })
	if !errors.Is(err, ErrLeaseReleaseIncomplete) {
		t.Fatalf("want ErrLeaseReleaseIncomplete, got %v", err)
	}
	if len(released) != 0 {
		t.Fatalf("released=%v, want none when lock deletion fails", released)
	}
	if len(blocked) != 1 || blocked[0].Port != 44555 || blocked[0].Phase != LeaseDegraded {
		t.Fatalf("blocked=%+v, want one degraded synthetic receipt", blocked)
	}
	if _, err := os.Stat(lock); err != nil {
		t.Fatalf("lock must remain: %v", err)
	}
}

func TestReleaseLegacyLockWithoutSidecarGoneFalseReturnsReceipt(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, "44556.lock")
	if err := os.WriteFile(lock, []byte("legacy-lock"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &PortLeaseManager{store: newFileLeaseStore(dir), now: time.Now}
	released, blocked, err := m.ReleaseOwnerConfirmed("owner-legacy", []int{44556}, func(int) bool { return false })
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if len(released) != 0 {
		t.Fatalf("released=%v, want none", released)
	}
	if len(blocked) != 1 || blocked[0].Phase != LeaseDegraded {
		t.Fatalf("blocked=%+v, want degraded receipt", blocked)
	}
	if _, err := os.Stat(lock); err != nil {
		t.Fatalf("lock must remain: %v", err)
	}
}
