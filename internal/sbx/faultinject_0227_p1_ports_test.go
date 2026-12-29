package sbx

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func faultLockFiles(t *testing.T, p Paths) map[string]bool {
	t.Helper()
	entries, err := os.ReadDir(p.PortsDir())
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]bool{}
		}
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".lock" {
			out[e.Name()] = true
		}
	}
	return out
}

// Uninstalling a runtime must release global port locks and clear both
// persisted ports.json copies, so the next start allocates fresh ports and
// no reservation leaks.
func TestFaultInject0227UninstallReleasesPortsAndClearsRecords(t *testing.T) {
	svc := newFeatureService(t)
	p := svc.Paths
	id := "sbx_port_01"

	ports, err := p.AllocatePorts()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.savePorts(id, ports); err != nil {
		t.Fatal(err)
	}
	saved, has := p.readStoredPorts(id)
	if !has || saved.SSH != ports.SSH {
		t.Fatalf("stored ports not readable before uninstall: %+v ok=%v", saved, has)
	}
	for _, port := range ports.list() {
		if _, err := os.Stat(filepath.Join(p.PortsDir(), strconv.Itoa(port)+".lock")); err != nil {
			t.Fatalf("lock for %d missing before uninstall: %v", port, err)
		}
	}

	// Simulate DeleteRuntime removing the browser/runtime directories.
	_ = os.RemoveAll(p.BrowserDir(id))
	_ = os.RemoveAll(p.RuntimeDir(id))
	if _, ok := p.readStoredPorts(id); ok {
		t.Fatal("readStoredPorts should be false after directories removed")
	}
	// UninstallRuntime captured ports before deletion; use terminal owner-scoped
	// release and surface any file/lease deletion failure.
	if released, blocked, err := svc.releaseOwnerPortsAfterGone(id, saved, true); err != nil || len(blocked) > 0 {
		t.Fatalf("owner-scoped uninstall release failed: released=%v blocked=%d err=%v", released, len(blocked), err)
	}

	if locks := faultLockFiles(t, p); len(locks) != 0 {
		t.Fatalf("port locks leaked after uninstall: %v", locks)
	}
	for _, path := range []string{p.portsPath(id), p.portsMirrorPath(id)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("ports record %s not cleared (err=%v)", path, err)
		}
	}

	// Next explicit start/repair allocation: missing records are allocated
	// and persisted. Read-only LookupPorts must not perform this side effect.
	reloaded, err := p.EnsurePorts(id)
	if err != nil {
		t.Fatalf("EnsurePorts after uninstall: %v", err)
	}
	if reloaded.SSH == 0 || reloaded.BrowserSocks == 0 {
		t.Fatalf("reallocated ports invalid: %+v", reloaded)
	}
	for _, port := range reloaded.list() {
		if _, err := os.Stat(filepath.Join(p.PortsDir(), strconv.Itoa(port)+".lock")); err != nil {
			t.Fatalf("lock for reallocated %d missing: %v", port, err)
		}
	}
}

// Explicit cleanup also removes stale ports.json when DeleteRuntime left the
// directories behind, and must never remove another sandbox's locks.
func TestFaultInject0227UninstallClearsStaleRecordsAndKeepsForeignLocks(t *testing.T) {
	svc := newFeatureService(t)
	p := svc.Paths
	deadID := "sbx_port_dead"
	otherID := "sbx_port_other"

	deadPorts, err := p.AllocatePorts()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.savePorts(deadID, deadPorts); err != nil {
		t.Fatal(err)
	}
	otherPorts, err := p.AllocatePorts()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.savePorts(otherID, otherPorts); err != nil {
		t.Fatal(err)
	}

	// readStoredPorts is the pre-delete capture UninstallRuntime uses.
	saved, has := p.readStoredPorts(deadID)
	if !has {
		t.Fatal("expected stored dead ports")
	}
	if released, blocked, err := svc.releaseOwnerPortsAfterGone(deadID, saved, true); err != nil || len(blocked) > 0 {
		t.Fatalf("owner-scoped stale-record release failed: released=%v blocked=%d err=%v", released, len(blocked), err)
	}

	for _, path := range []string{p.portsPath(deadID), p.portsMirrorPath(deadID)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("stale record %s should be removed: %v", path, err)
		}
	}
	remaining := faultLockFiles(t, p)
	for _, port := range deadPorts.list() {
		if remaining[strconv.Itoa(port)+".lock"] {
			t.Fatalf("dead lock %d still present", port)
		}
	}
	for _, port := range otherPorts.list() {
		if !remaining[strconv.Itoa(port)+".lock"] {
			t.Fatalf("foreign sandbox lock %d was removed", port)
		}
	}
	// Other sandbox records untouched.
	if _, ok := p.readStoredPorts(otherID); !ok {
		t.Fatal("other sandbox ports.json must survive")
	}
}
