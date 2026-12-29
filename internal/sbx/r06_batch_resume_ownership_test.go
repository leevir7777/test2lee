package sbx

import (
	"context"
	"testing"
)

func r06ResumeReport(t *testing.T, svc *Service, sbID, egressID, before, cur string, ownedFinal bool) BatchAssignReport {
	t.Helper()
	item := BatchAssignItem{
		SandboxID:        sbID,
		SandboxName:      sbID,
		BeforeActive:     "",
		BeforeRevision:   before,
		ExpectedRevision: before,
		MutationID:       "bm_r06_owned",
		Action:           "add_and_switch",
		Executable:       true,
		Phase:            "switching",
	}
	if ownedFinal {
		item.ExpectedRevision = cur
		item.OwnedRevision = cur
		item.AfterRevision = cur
	} else {
		item.OwnedRevision = before
	}
	rep := BatchAssignReport{
		ID:         "ba_r06_resume",
		EgressID:   egressID,
		Status:     "running",
		Total:      1,
		Executable: 1,
		Items:      []BatchAssignItem{item},
	}
	if err := svc.saveBatchReport(&rep); err != nil {
		t.Fatal(err)
	}
	return rep
}

// Active selection alone is not proof that the interrupted batch mutation
// completed. A current revision outside the persisted before/expected/owned
// chain must remain a conflict and must not be auto-marked successful.
func TestR06ResumeDoesNotAttributeActiveWithoutOwnedRevision(t *testing.T) {
	svc := newFeatureService(t)
	ctx := context.Background()
	e1 := r05Egress(t, svc, "r06-e1")
	e2 := r05Egress(t, svc, "r06-e2")
	sb := r05Sandbox(t, svc, "r06-attr", e1.ID, StatusStopped)
	r05AddPool(t, svc, sb.ID, e2.ID)
	before := svc.lineRevision(sb.ID)
	if _, err := svc.SelectLine(ctx, sb.ID, e2.ID, nil); err != nil {
		t.Fatal(err)
	}
	cur := svc.lineRevision(sb.ID)
	if cur == before {
		t.Fatal("test setup did not bump line revision")
	}
	rep := r06ResumeReport(t, svc, sb.ID, e2.ID, before, cur, false)

	resumed, err := svc.ResumeBatchAssign(ctx, rep.ID, nil)
	if err != nil {
		t.Fatalf("resume conflict is reported per-item, not fatal: %v", err)
	}
	if resumed.Status != "conflict" || resumed.Conflicts != 1 || len(resumed.Items) != 1 {
		t.Fatalf("unattributed active revision must conflict: %+v", resumed)
	}
	item := resumed.Items[0]
	if !item.Conflict || item.OK || item.Phase != "conflict" || item.ManualAction == "" {
		t.Fatalf("conflict item missing durable manual guidance: %+v", item)
	}
	after, err := svc.get(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.CustomEgressID != e2.ID {
		t.Fatalf("user/unknown revision selection was overwritten: %s", after.CustomEgressID)
	}
	stored, err := svc.GetBatchAssignReport(rep.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !stored.Items[0].Conflict || stored.Items[0].MutationID == "" {
		t.Fatalf("conflict/mutation id was not persisted: %+v", stored.Items[0])
	}
}

// When the durable receipt contains the mutation's final owned/after
// revision and the current active matches, resume may idempotently mark the
// already-committed switch done without changing the node again.
func TestR06ResumeAcceptsOwnedFinalRevision(t *testing.T) {
	svc := newFeatureService(t)
	ctx := context.Background()
	e1 := r05Egress(t, svc, "r06-owned-e1")
	e2 := r05Egress(t, svc, "r06-owned-e2")
	sb := r05Sandbox(t, svc, "r06-owned", e1.ID, StatusStopped)
	r05AddPool(t, svc, sb.ID, e2.ID)
	before := svc.lineRevision(sb.ID)
	if _, err := svc.SelectLine(ctx, sb.ID, e2.ID, nil); err != nil {
		t.Fatal(err)
	}
	cur := svc.lineRevision(sb.ID)
	rep := r06ResumeReport(t, svc, sb.ID, e2.ID, before, cur, true)

	resumed, err := svc.ResumeBatchAssign(ctx, rep.ID, nil)
	if err != nil {
		t.Fatalf("owned final resume failed: %v", err)
	}
	if resumed.Status != "completed" || resumed.Succeeded != 1 || resumed.Conflicts != 0 {
		t.Fatalf("owned revision should complete: %+v", resumed)
	}
	item := resumed.Items[0]
	if !item.OK || item.Phase != "done" || item.AfterRevision != cur || item.OwnedRevision != cur {
		t.Fatalf("done checkpoint not persisted: %+v", item)
	}
	after, _ := svc.get(sb.ID)
	if after.CustomEgressID != e2.ID {
		t.Fatalf("active changed unexpectedly: %s", after.CustomEgressID)
	}
}
