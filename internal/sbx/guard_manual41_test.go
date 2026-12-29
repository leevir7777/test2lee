package sbx

import (
	"os"
	"path/filepath"
	"testing"
)

func TestManualGuard41AfterCompensation(t *testing.T) {
	s := newFeatureService(t)
	sb := &Sandbox{ID: "sbx_fixture41", Status: StatusRunning, CustomEgressID: "original"}
	fresh := func() guardRefresh {
		candidate := *sb
		candidate.CustomEgressID = "rejected"
		g, err := beginGuardRefresh(s.Paths, &candidate, 8111)
		r34must(t, err)
		return g
	}
	g := fresh()
	get := func(ok bool) guardRefresh { return s.captureManualGuard(sb, 8111, func() bool { return ok }) }
	if _, _, ok := pendingGuard(g.dir, sb, 8111); ok {
		t.Fatal("automatic recovery was enabled on unbound generation")
	}
	release, e := s.acquireSandboxOpLock(sb.ID, "test", "")
	r34must(t, e)
	if get(true).generation != "" {
		t.Fatal("running edit allowed recovery")
	}
	r34must(t, release())
	unlock, e := acquireFileLock(filepath.Join(s.Paths.PortsDir(), sb.ID+".selector.lock"), "test", "", "")
	r34must(t, e)
	if get(true).generation != "" {
		t.Fatal("switch in progress")
	}
	r34must(t, unlock())
	if get(false).generation != "" {
		t.Fatal("invalid route")
	}
	pending := get(true)
	if pending.generation != g.generation {
		t.Fatal("unbound generation unavailable")
	}
	probe := guard24Probe(sb)
	next := fresh()
	if pending.complete(sb, probe) {
		t.Fatal("stale check accepted")
	}
	r34must(t, next.deferBaseline(liveGeoKey{1}))
	if get(true).generation != "" {
		t.Fatal("manual check bypassed bound generation")
	}
	fresh()
	current := get(true)
	if !current.complete(sb, probe) || get(true).generation != "" {
		t.Fatal("manual fresh check did not commit once")
	}
}
func TestExtensionStamp41(t *testing.T) {
	dir := t.TempDir()
	if browserExtensionsCurrent(dir) {
		t.Fatal("missing stamp accepted")
	}
	r34must(t, InstallExtensions(dir))
	if !browserExtensionsCurrent(dir) {
		t.Fatal("fresh install stale")
	}
	file := filepath.Join(dir, extensionStampFile)
	r34must(t, os.WriteFile(file, []byte("previous"), 0600))
	if browserExtensionsCurrent(dir) {
		t.Fatal("previous stamp accepted")
	}
	if b, e := os.ReadFile(file); e != nil || string(b) != "previous" {
		t.Fatal("read probe rewrote active profile")
	}
	r34must(t, InstallExtensions(dir))
	if !browserExtensionsCurrent(dir) {
		t.Fatal("restart did not renew extensions")
	}
}
