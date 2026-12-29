package sbx

import (
	"context"
	"testing"
)

func TestBatchAssignPreviewExecuteRollback(t *testing.T) {
	svc := newFeatureService(t)
	e1, err := NewEgress("", "vless://u@a.example:443#line-a")
	if err != nil {
		t.Fatal(err)
	}
	e1.Name, e1.EgressLabel = "线路A", "线路A"
	if err := svc.Store.CreateEgress(e1); err != nil {
		t.Fatal(err)
	}
	e2, err := NewEgress("", "vless://u@b.example:443#line-b")
	if err != nil {
		t.Fatal(err)
	}
	e2.Name, e2.EgressLabel = "线路B", "线路B"
	if err := svc.Store.CreateEgress(e2); err != nil {
		t.Fatal(err)
	}
	sb1 := newFeatureSandbox(t, svc, e1.ID)
	sb2 := &Sandbox{ID: "sbx_test0002", Name: "沙箱二", Status: StatusStopped, Timezone: "Asia/Shanghai", CustomEgressID: e1.ID, EgressLabel: e1.EgressLabel, CreatedAt: now(), UpdatedAt: now()}
	if err := svc.Store.CreateSandbox(sb2); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.addLine(sb2.ID, e1.ID, 0); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	preview, err := svc.BatchAssignLines(ctx, e2.ID, []string{sb1.ID, sb2.ID}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Executable != 2 || preview.Succeeded != 0 {
		t.Fatalf("preview executable=%d succeeded=%d", preview.Executable, preview.Succeeded)
	}
	rep, err := svc.BatchAssignLines(ctx, e2.ID, []string{sb1.ID, sb2.ID}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Succeeded != 2 || rep.Failed != 0 || rep.ID == "" {
		t.Fatalf("batch report unexpected: %+v", rep)
	}
	for _, id := range []string{sb1.ID, sb2.ID} {
		sb, _ := svc.Store.GetSandbox(id)
		if sb.CustomEgressID != e2.ID {
			t.Fatalf("%s active=%s want %s", id, sb.CustomEgressID, e2.ID)
		}
		ids, _ := svc.Store.listLineIDs(id)
		if !containsString(ids, e2.ID) || !containsString(ids, e1.ID) {
			t.Fatalf("%s pool=%v", id, ids)
		}
	}
	rb, err := svc.RollbackBatchAssign(ctx, rep.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !rb.RolledBack {
		t.Fatal("rollback not marked")
	}
	for _, id := range []string{sb1.ID, sb2.ID} {
		sb, _ := svc.Store.GetSandbox(id)
		if sb.CustomEgressID != e1.ID {
			t.Fatalf("after rollback %s active=%s want %s", id, sb.CustomEgressID, e1.ID)
		}
		ids, _ := svc.Store.listLineIDs(id)
		if containsString(ids, e2.ID) || !containsString(ids, e1.ID) {
			t.Fatalf("after rollback %s pool=%v", id, ids)
		}
	}
}

func TestBatchAssignRejectsEmptyAndDetectsConflict(t *testing.T) {
	svc := newFeatureService(t)
	e1, _ := NewEgress("", "vless://u@a.example:443#line-a")
	e1.Name, e1.EgressLabel = "线路A", "线路A"
	if err := svc.Store.CreateEgress(e1); err != nil {
		t.Fatal(err)
	}
	e2, _ := NewEgress("", "vless://u@b.example:443#line-b")
	e2.Name, e2.EgressLabel = "线路B", "线路B"
	if err := svc.Store.CreateEgress(e2); err != nil {
		t.Fatal(err)
	}
	sb1 := newFeatureSandbox(t, svc, e1.ID)
	sb2 := &Sandbox{ID: "sbx_test0002", Name: "沙箱二", Status: StatusStopped, Timezone: "Asia/Shanghai", CustomEgressID: e1.ID, EgressLabel: e1.EgressLabel, CreatedAt: now(), UpdatedAt: now()}
	if err := svc.Store.CreateSandbox(sb2); err != nil {
		t.Fatal(err)
	}
	_ = svc.Store.addLine(sb2.ID, e1.ID, 0)
	ctx := context.Background()
	if _, err := svc.BatchAssignLines(ctx, e2.ID, nil, true, nil); err == nil {
		t.Fatal("empty sandbox_ids must be rejected")
	}
	rep, err := svc.BatchAssignLines(ctx, e2.ID, []string{sb1.ID, sb2.ID}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Status != "completed" || rep.Executable != 2 {
		t.Fatalf("unexpected report: status=%s executable=%d", rep.Status, rep.Executable)
	}
	// User later manually changes sb1 to e1: old receipt must not overwrite it.
	if _, err := svc.SelectLine(ctx, sb1.ID, e1.ID, nil); err != nil {
		t.Fatal(err)
	}
	rb, err := svc.RollbackBatchAssign(ctx, rep.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rb.RolledBack || rb.Status != "partially_rolled_back" {
		t.Fatalf("rollback should be partial: status=%s rolled=%v", rb.Status, rb.RolledBack)
	}
	cur1, _ := svc.Store.GetSandbox(sb1.ID)
	if cur1.CustomEgressID != e1.ID {
		t.Fatalf("conflicting sb1 overwritten: %s", cur1.CustomEgressID)
	}
	cur2, _ := svc.Store.GetSandbox(sb2.ID)
	if cur2.CustomEgressID != e1.ID {
		t.Fatalf("sb2 not rolled back: %s", cur2.CustomEgressID)
	}
	foundConflict := false
	for _, it := range rb.Items {
		if it.SandboxID == sb1.ID && it.Conflict && it.RollbackError != "" {
			foundConflict = true
		}
	}
	if !foundConflict {
		t.Fatal("expected conflict evidence on sb1")
	}
}

func TestImportReportLinesAndIssues(t *testing.T) {
	svc := newFeatureService(t)
	rep, err := svc.ImportEgresses("", "vless://u@a.example:443#ok\nnot-a-node\nvless://u@a.example:443#dup", false)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Total != 3 || rep.Valid != 1 || rep.Invalid != 1 || rep.Duplicate != 1 {
		t.Fatalf("report=%+v", rep)
	}
	if len(rep.Issues) != 2 {
		t.Fatalf("issues=%d want 2", len(rep.Issues))
	}
	if rep.Issues[0].Line != 2 || rep.Issues[0].Raw == "" || rep.Issues[0].Reason == "" {
		t.Fatalf("invalid issue=%+v", rep.Issues[0])
	}
	if rep.Issues[1].Line != 3 || rep.Issues[1].Kind != "duplicate" {
		t.Fatalf("duplicate issue=%+v", rep.Issues[1])
	}
}
