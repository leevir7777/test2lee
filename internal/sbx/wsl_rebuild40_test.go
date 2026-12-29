package sbx

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

// An operator choosing a historical backup still needs today's exact
// workspace to recover if a later import fails.
func TestRebuild40SafetyChangedDuringStop(t *testing.T) {
	req := p003Request(t.TempDir())
	faultMakeWorkspaceArchive(t, req.SelectedArchive, map[string]string{"file": "old"})
	faultMakeWorkspaceArchive(t, req.SafetyArchive, map[string]string{"file": "current"})
	req.SafetyInfo.SHA256 = faultSHA256File(t, req.SafetyArchive)
	req.SelectedInfo.SHA256 = faultSHA256File(t, req.SelectedArchive)
	f := &p003FakeDeps{gone: true}
	deps := f.deps()
	var safety string
	deps.stage = func(info BackupInfo, archive, dir string) (string, func(), error) {
		path, clean, err := stageVerifiedBackup(info, archive, dir)
		if archive == req.SafetyArchive {
			safety = path
		}
		return path, clean, err
	}
	deps.stageReady = verifyStagedDigest
	stop := deps.stop
	deps.stop = func(ctx context.Context) error {
		if err := stop(ctx); err != nil {
			return err
		}
		if safety == "" {
			t.Fatal("independent current snapshot was not staged")
		}
		if err := os.WriteFile(safety, []byte("interrupted copy"), 0600); err != nil {
			t.Fatal(err)
		}
		return nil
	}
	report, err := runRebuild(t.Context(), req, deps)
	var failure *RebuildFailure
	if !errors.As(err, &failure) || failure.Kind != "original-restarted" || !report.OriginalRestarted || p003HasCall(f.calls, "deleteOld") || f.createCalls != 0 {
		t.Fatalf("changed safety snapshot allowed deletion or no recovery: calls=%v", f.calls)
	}
}

func TestRebuild40IncompleteSafetyMetadata(t *testing.T) {
	req := p003Request(t.TempDir())
	req.SafetyInfo.SHA256 = ""
	f := &p003FakeDeps{gone: true}
	_, err := runRebuild(t.Context(), req, f.deps())
	var failure *RebuildFailure
	if !errors.As(err, &failure) || failure.Kind != "prepare" || len(f.calls) != 0 {
		t.Fatalf("missing snapshot allowed stop: %v", f.calls)
	}
}

func TestRebuild40RecoveryHealthContext(t *testing.T) {
	parent, cancel := context.WithCancel(t.Context())
	defer cancel()
	f := &p003FakeDeps{gone: true}
	d := f.deps()
	var waits, restores int
	req := p003Request(t.TempDir())
	d.restoreCandidate = func(ctx context.Context, path string) error {
		restores++
		if restores == 2 && (parent.Err() == nil || ctx.Err() != nil || !strings.HasSuffix(path, "safety.tar.gz")) {
			t.Fatal("recovery did not use live compensation context and safety archive")
		}
		return ctx.Err()
	}
	d.waitGuest = func(ctx context.Context) error {
		waits++
		if waits == 1 {
			cancel()
		} else if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil || parent.Err() == nil {
			t.Fatal("compensation health had no independent deadline")
		}
		return ctx.Err()
	}
	report, err := runRebuild(parent, req, d)
	var failure *RebuildFailure
	if !errors.As(err, &failure) || failure.Kind != "compensated" || !report.Compensated || !report.Completed || restores != 2 || waits != 2 {
		t.Fatalf("compensation health failed: %v", err)
	}
}
