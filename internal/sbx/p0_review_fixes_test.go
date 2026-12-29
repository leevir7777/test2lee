package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestP0ReviewRetryEgressRestoresPersistedPoolOrder(t *testing.T) {
	svc := newFeatureService(t)
	first := faultInjectCreateEgress(t, svc, "线路A", "trojan://a-review@example.com:443#A", "")
	target := faultInjectCreateEgress(t, svc, "被删线路", "trojan://del-review@example.com:443#DEL", "")
	last := faultInjectCreateEgress(t, svc, "线路B", "trojan://b-review@example.com:443#B", "")
	sb := newFeatureSandbox(t, svc, target.ID)
	if err := svc.Store.addLine(sb.ID, first.ID, 0); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.addLine(sb.ID, last.ID, 2); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.reorderLinePositions(sb.ID, []string{first.ID, target.ID, last.ID}); err != nil {
		t.Fatal(err)
	}
	sb.CustomEgressID = target.ID
	if err := svc.Store.SaveSandbox(sb); err != nil {
		t.Fatal(err)
	}

	if err := svc.persistEgressDeleteRecovery(target.ID, map[string]*egressDeleteSnapshot{
		sb.ID: {
			sbID:   sb.ID,
			mode:   LineModeManual,
			pool:   []string{first.ID, target.ID, last.ID},
			active: target.ID,
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate the removed member being re-added at the end by an incomplete
	// compensation/retry path.
	if err := svc.Store.removeLine(sb.ID, target.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.addLine(sb.ID, target.ID, 99); err != nil {
		t.Fatal(err)
	}

	rep, err := svc.RetryEgressDeleteRecovery(context.Background(), target.ID, []string{sb.ID})
	if err != nil {
		t.Fatalf("retry recovery failed: %v", err)
	}
	if rep.Recovered != 1 || rep.Degraded != 0 || len(rep.Items) != 1 {
		t.Fatalf("unexpected retry report: %+v", rep)
	}
	item := rep.Items[0]
	if !item.PoolRestored || item.Status != "recovered" {
		t.Fatalf("item not marked pool-restored: %+v", item)
	}
	got, err := svc.Store.listLineIDs(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{first.ID, target.ID, last.ID}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("pool order=%v want %v", got, want)
	}
	if raw, err := svc.Store.Setting(egressDeleteRecoveryKey(target.ID)); err != nil || raw != "" {
		t.Fatalf("recovery state should be cleared after success, raw=%q err=%v", raw, err)
	}
}

func TestP0ReviewRetryRunningSingboxWithoutPortsIsDegraded(t *testing.T) {
	svc := newFeatureService(t)
	target := faultInjectCreateEgress(t, svc, "SingBox线路", "trojan://singbox-review@example.com:443#S", "")
	sb := newFeatureSandbox(t, svc, target.ID)
	sb.Status = StatusRunning
	if err := svc.Store.SaveSandbox(sb); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.SetSetting(kernelSettingKey(sb.ID), KernelSingbox); err != nil {
		t.Fatal(err)
	}
	svc.refreshPoolHook = func(*Sandbox) error { return nil }
	rev := svc.lineRevision(sb.ID)
	sn := &egressDeleteSnapshot{
		sbID:              sb.ID,
		before:            sb,
		oldEgress:         target,
		mode:              LineModeManual,
		pool:              []string{target.ID},
		active:            target.ID,
		activeSet:         true,
		running:           true,
		kernel:            KernelSingbox,
		beforeRevision:    rev,
		lastOwnedRevision: rev,
	}
	if _, err := svc.persistEgressDeleteRecoveryWithID(target.ID, map[string]*egressDeleteSnapshot{sb.ID: sn}); err != nil {
		t.Fatal(err)
	}

	_, err := svc.RetryEgressDeleteRecovery(context.Background(), target.ID, []string{sb.ID})
	if err == nil {
		t.Fatal("a running sing-box without ports must not be reported as fully recovered")
	}
	var comp *EgressDeleteCompensationError
	if !errors.As(err, &comp) || comp.Report == nil {
		t.Fatalf("expected structured compensation error, got %T %v", err, err)
	}
	if comp.Report.Degraded != 1 || comp.Report.Recovered != 0 {
		t.Fatalf("expected one degraded instance, got %+v", comp.Report)
	}
	item := comp.Report.Items[0]
	if item.Status != "degraded" || item.Phase != "runtime_pool" {
		t.Fatalf("wrong degradation phase: %+v", item)
	}
	if item.RuntimeReady || item.ActiveRestored || item.Reason != "读取 sing-box 端口失败" {
		t.Fatalf("missing ports must stop before runtime or active recovery: %+v", item)
	}
}

func TestP0ReviewBoundPreviewNotConsumedWhenIntentWriteFails(t *testing.T) {
	svc := newFeatureService(t)
	e1 := faultInjectBatchEgressForService(t, svc, "线路A", "trojan://a-batch-review@example.com:443#A")
	e2 := faultInjectBatchEgressForService(t, svc, "线路B", "trojan://b-batch-review@example.com:443#B")
	sb := newFeatureSandbox(t, svc, e1.ID)
	ctx := context.Background()

	prev, err := svc.BatchAssignLines(ctx, e2.ID, []string{sb.ID}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if prev.Status != "preview" || prev.PreviewID == "" {
		t.Fatalf("preview not persisted: %+v", prev)
	}

	intentErr := errors.New("injected intent receipt write failure")
	svc.saveBatchReportHook = func(rep *BatchAssignReport) error {
		if !rep.Preview {
			for _, item := range rep.Items {
				if item.Phase == "intent" {
					return intentErr
				}
			}
		}
		b, merr := json.Marshal(rep)
		if merr != nil {
			return merr
		}
		return svc.Store.SetSetting(batchAssignKey+rep.ID, string(b))
	}

	_, err = svc.BatchAssignLinesBound(ctx, e2.ID, []string{sb.ID}, prev.ID, nil)
	if !errors.Is(err, intentErr) {
		t.Fatalf("expected intent persistence error, got %v", err)
	}

	storedPreview, err := svc.GetBatchAssignReport(prev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if storedPreview.Status != "preview" || storedPreview.PreviewID == "" {
		t.Fatalf("failed intent must not consume preview: %+v", storedPreview)
	}
	cur, err := svc.Store.GetSandbox(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cur.CustomEgressID != e1.ID {
		t.Fatalf("execution must not start after intent failure, active=%s", cur.CustomEgressID)
	}

	svc.saveBatchReportHook = nil
	exec, err := svc.BatchAssignLinesBound(ctx, e2.ID, []string{sb.ID}, prev.ID, nil)
	if err != nil {
		t.Fatalf("preview should remain bindable after intent failure: %v", err)
	}
	if exec.Status != "completed" || exec.PreviewID != prev.ID {
		t.Fatalf("retry execution wrong: %+v", exec)
	}
	if _, err := svc.BatchAssignLinesBound(ctx, e2.ID, []string{sb.ID}, prev.ID, nil); err == nil {
		t.Fatal("consumed preview must be rejected after successful retry")
	}
}

func writeReviewManifestJSON(t *testing.T, path string, value any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func writeReviewManifestPackage(t *testing.T, dir string, withExtra bool) {
	t.Helper()
	files := map[string][]byte{
		"build-info.json":                     []byte(`{"version":"0.2.28","git_commit":"abc123"}`),
		"LeeSandbox.exe":                      []byte("review-main"),
		"sandbox.exe":                         []byte("review-sandbox"),
		"runtime-assets/guestd-linux-amd64":   []byte("guest"),
		"runtime-assets/sing-box-linux-amd64": []byte("core"),
	}
	for rel, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runtimeFiles := []updateManifestFile{}
	for rel := range files {
		if !strings.HasPrefix(rel, "runtime-assets/") {
			continue
		}
		sum, size, err := hashFileWithSize(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		runtimeFiles = append(runtimeFiles, updateManifestFile{Path: rel, SHA256: sum, Size: size})
	}
	writeReviewManifestJSON(t, filepath.Join(dir, runtimeManifestPath), runtimeAssetManifest{
		Schema: 1, Version: "0.2.28", Files: runtimeFiles,
	})

	releaseFiles := []updateManifestFile{}
	err := filepath.Walk(dir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() || filepath.Base(path) == updateManifestName {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		sum, size, err := hashFileWithSize(path)
		if err != nil {
			return err
		}
		releaseFiles = append(releaseFiles, updateManifestFile{Path: rel, SHA256: sum, Size: size})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	writeReviewManifestJSON(t, filepath.Join(dir, updateManifestName), updateReleaseManifest{
		Schema: 1, Version: "0.2.28", GitCommit: "abc123", Files: releaseFiles,
	})
	if withExtra {
		if err := os.WriteFile(filepath.Join(dir, "unexpected.txt"), []byte("extra"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestP0ReviewStrictManifestRejectsExtraFile(t *testing.T) {
	extraDir := t.TempDir()
	writeReviewManifestPackage(t, extraDir, true)
	if _, err := validateUpdateCandidate(extraDir, "0.2.28", "abc123", true); err == nil ||
		!strings.Contains(err.Error(), "清单之外的文件") {
		t.Fatalf("extra manifest file must be rejected, got %v", err)
	}

	exactDir := t.TempDir()
	writeReviewManifestPackage(t, exactDir, false)
	if _, err := validateUpdateCandidate(exactDir, "0.2.28", "abc123", true); err != nil {
		t.Fatalf("exact manifest package should validate: %v", err)
	}
}
