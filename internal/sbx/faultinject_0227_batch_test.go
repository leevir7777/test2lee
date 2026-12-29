package sbx

import (
	"context"
	"testing"
)

func TestFaultInject0227BatchPartialRollbackResumeAndRevisionScope(t *testing.T) {
	svc := newFeatureService(t)
	e1 := faultInjectBatchEgressForService(t, svc, "线路A", "trojan://pass@a.example:443#A")
	e2 := faultInjectBatchEgressForService(t, svc, "线路B", "trojan://pass@b.example:443#B")
	sb := newFeatureSandbox(t, svc, e1.ID)
	ctx := context.Background()

	rep, err := svc.BatchAssignLines(ctx, e2.ID, []string{sb.ID}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Status != "completed" || rep.Succeeded != 1 {
		t.Fatalf("unexpected execute report: %+v", rep)
	}
	item := rep.Items[0]
	if item.AfterRevision == "" || item.Undo == nil || !item.Undo.AddedLine {
		t.Fatalf("receipt missing revision/undo: %+v", item)
	}

	// Simulate a crash after the active-line and mode steps, but before pool
	// membership removal. RollbackRevision is the checkpoint from our own
	// partial rollback.
	if _, err := svc.SelectLine(ctx, sb.ID, e1.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.SetSetting("line_mode:"+sb.ID, LineModeManual); err != nil {
		t.Fatal(err)
	}
	item = rep.Items[0]
	item.RollbackPhase = "mode"
	item.RollbackRevision = svc.lineRevision(sb.ID)
	item.RollbackError = ""
	item.RolledBack = false
	rep.Items[0] = item
	if err := svc.saveBatchReport(&rep); err != nil {
		t.Fatal(err)
	}

	rb, err := svc.RollbackBatchAssign(ctx, rep.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !rb.RolledBack || rb.Status != "rolled_back" {
		t.Fatalf("resumed rollback should complete: status=%s rolled=%v items=%+v", rb.Status, rb.RolledBack, rb.Items)
	}
	got, err := svc.GetBatchAssignReport(rep.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Items[0].Conflict {
		t.Fatalf("own checkpoint must not be treated as third-party conflict: %+v", got.Items[0])
	}
	if got.Items[0].RollbackPhase != "done" || got.Items[0].RollbackRevision == "" {
		t.Fatalf("final checkpoint missing: %+v", got.Items[0])
	}
	cur, err := svc.Store.GetSandbox(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cur.CustomEgressID != e1.ID {
		t.Fatalf("active line = %s, want %s", cur.CustomEgressID, e1.ID)
	}
	ids, err := svc.Store.listLineIDs(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if containsString(ids, e2.ID) || !containsString(ids, e1.ID) {
		t.Fatalf("pool after resume = %v, want only %s", ids, e1.ID)
	}
}

func TestFaultInject0227BatchMissingRevisionRejectedAndRenameStatusIgnored(t *testing.T) {
	svc := newFeatureService(t)
	e1 := faultInjectBatchEgressForService(t, svc, "线路A", "trojan://pass@a.example:443#A")
	e2 := faultInjectBatchEgressForService(t, svc, "线路B", "trojan://pass@b.example:443#B")
	sb := newFeatureSandbox(t, svc, e1.ID)
	ctx := context.Background()

	rep, err := svc.BatchAssignLines(ctx, e2.ID, []string{sb.ID}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	before := svc.lineRevision(sb.ID)
	if before == "" {
		t.Fatal("revision empty after execution")
	}

	// Rename and ordinary start/stop state must not change lineRevision.
	cur, err := svc.Store.GetSandbox(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	cur.Name = "改名后的沙箱"
	cur.Status = StatusRunning
	if err := svc.Store.SaveSandbox(cur); err != nil {
		t.Fatal(err)
	}
	if got := svc.lineRevision(sb.ID); got != before {
		t.Fatalf("running/rename changed line revision: before=%q after=%q", before, got)
	}
	cur.Status = StatusStopped
	if err := svc.Store.SaveSandbox(cur); err != nil {
		t.Fatal(err)
	}
	if got := svc.lineRevision(sb.ID); got != before {
		t.Fatalf("stop changed line revision: before=%q after=%q", before, got)
	}

	// An old receipt without AfterRevision must not auto-overwrite.
	rep.Items[0].AfterRevision = ""
	rep.Items[0].RollbackRevision = ""
	rep.Items[0].RollbackPhase = ""
	rep.Items[0].RolledBack = false
	if err := svc.saveBatchReport(&rep); err != nil {
		t.Fatal(err)
	}
	rb, err := svc.RollbackBatchAssign(ctx, rep.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rb.RolledBack || rb.Status != "rollback_conflict" {
		t.Fatalf("missing revision should be conflict: status=%s rolled=%v", rb.Status, rb.RolledBack)
	}
	if !rb.Items[0].Conflict || rb.Items[0].RollbackError == "" {
		t.Fatalf("expected manual-review conflict evidence: %+v", rb.Items[0])
	}
	cur, err = svc.Store.GetSandbox(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cur.CustomEgressID != e2.ID {
		t.Fatalf("missing-revision rollback overwrote selection: %s", cur.CustomEgressID)
	}
}

func TestFaultInject0227BatchThirdPartyRevisionConflictAfterPartialCheckpoint(t *testing.T) {
	svc := newFeatureService(t)
	e1 := faultInjectBatchEgressForService(t, svc, "线路A", "trojan://pass@a.example:443#A")
	e2 := faultInjectBatchEgressForService(t, svc, "线路B", "trojan://pass@b.example:443#B")
	sb := newFeatureSandbox(t, svc, e1.ID)
	ctx := context.Background()

	rep, err := svc.BatchAssignLines(ctx, e2.ID, []string{sb.ID}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Our own partial rollback moved active line back, then the user changed
	// the pool independently. That post-checkpoint revision must conflict.
	if _, err := svc.SelectLine(ctx, sb.ID, e1.ID, nil); err != nil {
		t.Fatal(err)
	}
	ownRev := svc.lineRevision(sb.ID)
	rep.Items[0].RollbackPhase = "switched"
	rep.Items[0].RollbackRevision = ownRev
	if err := svc.saveBatchReport(&rep); err != nil {
		t.Fatal(err)
	}
	extra, err := NewEgress("线路C", "trojan://pass@c.example:443#C")
	if err != nil {
		t.Fatal(err)
	}
	extra.Name, extra.EgressLabel = "线路C", "线路C"
	if err := svc.Store.CreateEgress(extra); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.addLine(sb.ID, extra.ID, 1); err != nil {
		t.Fatal(err)
	}

	rb, err := svc.RollbackBatchAssign(ctx, rep.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rb.RolledBack {
		t.Fatal("third-party pool edit must block rollback")
	}
	if !rb.Items[0].Conflict || rb.Items[0].RollbackError == "" {
		t.Fatalf("expected conflict after external revision change: %+v", rb.Items[0])
	}
	ids, _ := svc.Store.listLineIDs(sb.ID)
	if !containsString(ids, extra.ID) {
		t.Fatalf("user-added pool line was removed: %v", ids)
	}
}

func faultInjectBatchEgressForService(t *testing.T, svc *Service, name, link string) *Egress {
	t.Helper()
	e, err := NewEgress(name, link)
	if err != nil {
		t.Fatal(err)
	}
	e.Name, e.EgressLabel = name, name
	if err := svc.Store.CreateEgress(e); err != nil {
		t.Fatal(err)
	}
	return e
}
