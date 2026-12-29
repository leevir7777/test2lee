package sbx

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestR08PrepareCancellationDoesNotStopRunningOriginal(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	f := &p003FakeDeps{}
	f.stageFn = func(info BackupInfo, archive, stageDir string) (string, func(), error) {
		cancel()
		return f.stage(info, archive, stageDir)
	}
	rep, err := runRebuild(ctx, p003Request(dir), f.deps())
	if err == nil {
		t.Fatal("expected prepare cancellation error")
	}
	if rep.Phase != RebuildPrepare {
		t.Fatalf("phase=%s want prepare", rep.Phase)
	}
	if p003HasCall(f.calls, "stop") || p003HasCall(f.calls, "deleteOld") {
		t.Fatalf("cancellation during prepare must preserve running original: %v", f.calls)
	}
}

func TestR08CompensationUsesIndependentDeadlineContext(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &p003FakeDeps{
		createErr:       context.Canceled,
		createFailTimes: 1,
		cleanupCandErr:  errors.New("injected cleanup failure"),
		gone:            true,
	}
	deps := f.deps()
	originalDeleteOld := deps.deleteOld
	// Cancellation happens only after the old entity has been deleted and the
	// destructive phase has completed. The safety compensation must survive.
	deps.deleteOld = func() ([]string, error, error) {
		dirs, queryErr, deleteErr := originalDeleteOld()
		cancel()
		return dirs, queryErr, deleteErr
	}

	rep, err := runRebuild(ctx, p003Request(dir), deps)
	if err == nil {
		t.Fatal("expected compensated failure")
	}
	if !rep.Compensated {
		t.Fatalf("expected safety compensation report, got %+v", rep)
	}
	if len(f.createCtxs) != 2 || len(f.createCtxErrs) != 2 {
		t.Fatalf("expected normal + compensation create calls, got %d/%d: %v", len(f.createCtxs), len(f.createCtxErrs), f.calls)
	}
	second := f.createCtxs[1]
	if f.createCtxErrs[0] == nil {
		t.Fatal("first build should observe canceled request context")
	}
	if f.createCtxErrs[1] != nil {
		t.Fatalf("compensation context must survive request cancellation: %v", f.createCtxErrs[1])
	}
	deadline, ok := second.Deadline()
	if !ok || time.Until(deadline) <= 0 {
		t.Fatalf("compensation context needs finite 5m deadline, got %v ok=%v", deadline, ok)
	}
	if second == ctx {
		t.Fatal("compensation must not reuse the canceled request context")
	}
	if !p003HasCall(f.calls, "cleanupCandidate") || !p003HasCall(f.calls, "confirmGone") {
		t.Fatalf("cleanup/gone confirmation missing: %v", f.calls)
	}
}

func TestR030LongPrepareDoesNotConsumeCompensationDeadline(t *testing.T) {
	dir := t.TempDir()
	oldTimeout := rebuildRecoveryTimeout
	rebuildRecoveryTimeout = time.Second
	t.Cleanup(func() { rebuildRecoveryTimeout = oldTimeout })

	f := &p003FakeDeps{
		createErr:       context.Canceled,
		createFailTimes: 1,
		cleanupCandErr:  errors.New("injected cleanup failure"),
		gone:            true,
	}
	f.stageFn = func(info BackupInfo, archive, stageDir string) (string, func(), error) {
		time.Sleep(200 * time.Millisecond)
		return f.stage(info, archive, stageDir)
	}

	rep, err := runRebuild(context.Background(), p003Request(dir), f.deps())
	if err == nil {
		t.Fatal("expected failed candidate and compensation path")
	}
	if !rep.Compensated || rep.SafetyStage == "" {
		t.Fatalf("safety compensation must retain current snapshot: %+v", rep)
	}
	if len(f.createCtxs) != 2 {
		t.Fatalf("expected candidate + compensation create, got %d", len(f.createCtxs))
	}
	deadline, ok := f.createCtxs[1].Deadline()
	if !ok {
		t.Fatal("compensation context must have a deadline")
	}
	if remaining := time.Until(deadline); remaining < 800*time.Millisecond {
		t.Fatalf("compensation deadline remaining=%v; prepare time must not consume recovery budget", remaining)
	}
}

func TestR08UnconfirmedCandidateGoneBlocksSameNameCreate(t *testing.T) {
	dir := t.TempDir()
	candidateStillPresent := false
	f := &p003FakeDeps{
		createErr:      errors.New("first candidate failed"),
		cleanupCandErr: errors.New("cleanup failed"),
		gone:           true,
		candidateGone:  &candidateStillPresent,
	}
	rep, err := runRebuild(context.Background(), p003Request(dir), f.deps())
	if err == nil {
		t.Fatal("expected degraded failure")
	}
	if f.createCalls != 1 {
		t.Fatalf("same-name compensation create must be blocked, createCalls=%d", f.createCalls)
	}
	if !rep.StageKept || rep.SafetyStage == "" {
		t.Fatalf("safety stage must be retained: %+v", rep)
	}
	if rep.Phase != RebuildCompensate {
		t.Fatalf("phase=%s want compensate", rep.Phase)
	}
	if !strings.Contains(rep.Diagnostics, "未确认 Gone") {
		t.Fatalf("diagnostics should explain unconfirmed Gone: %s", rep.Diagnostics)
	}
	if filepath.Base(rep.SafetyStage) == "" {
		t.Fatal("safety stage path missing")
	}
}
