package sbx

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func r06BoundPreviewFixture(t *testing.T) (*Service, *Egress, *Egress, *Sandbox, BatchAssignReport) {
	t.Helper()
	svc := newFeatureService(t)
	e1 := r05Egress(t, svc, "r06-bind-old")
	e2 := r05Egress(t, svc, "r06-bind-new")
	sb := r05Sandbox(t, svc, "r06-bind-sb", e1.ID, StatusStopped)
	ctx := context.Background()
	prev, err := svc.BatchAssignLines(ctx, e2.ID, []string{sb.ID}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !prev.Preview || prev.PreviewID == "" || prev.ParamsHash == "" {
		t.Fatalf("preview must persist id/hash: %+v", prev)
	}
	if len(prev.Items) != 1 || !prev.Items[0].Executable || prev.Items[0].BeforeRevision == "" {
		t.Fatalf("executable frozen target/revision missing: %+v", prev.Items)
	}
	return svc, e1, e2, sb, prev
}

func r06CloneExecuteRequest(req BatchExecuteRequest) BatchExecuteRequest {
	out := req
	out.ExpectedRevisions = make(map[string]string, len(req.ExpectedRevisions))
	for k, v := range req.ExpectedRevisions {
		out.ExpectedRevisions[k] = v
	}
	return out
}

func r06RequireBadRequest(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected rejection containing %q", want)
	}
	if !errors.Is(err, ErrInvalid) {
		t.Fatalf("error must wrap ErrInvalid, got %v", err)
	}
	status, _ := classify(err)
	if status != http.StatusBadRequest {
		t.Fatalf("classify status=%d want 400, err=%v", status, err)
	}
	if want != "" && !strings.Contains(err.Error(), want) {
		t.Fatalf("error=%q does not contain %q", err.Error(), want)
	}
}

// Preview-bound execution must not accept an empty hash or missing/empty
// expected revision. These are request-binding failures, not per-item
// execution conflicts, and must not mutate the preview or sandbox.
func TestR06BoundPreviewRequiresHashAndRevision(t *testing.T) {
	svc, _, e2, sb, prev := r06BoundPreviewFixture(t)
	ctx := context.Background()
	valid := batchBoundExecuteRequest(e2.ID, &prev, []string{sb.ID})

	// Missing params_hash.
	noHash := r06CloneExecuteRequest(valid)
	noHash.ParamsHash = ""
	if _, err := svc.BatchAssignLinesBoundWithRequest(ctx, e2.ID, []string{sb.ID}, noHash, nil); err == nil {
		t.Fatal("empty params_hash must be rejected")
	} else {
		r06RequireBadRequest(t, err, "params_hash")
	}

	// Missing expected revision map entry.
	noRevision := r06CloneExecuteRequest(valid)
	noRevision.ExpectedRevisions = map[string]string{}
	if _, err := svc.BatchAssignLinesBoundWithRequest(ctx, e2.ID, []string{sb.ID}, noRevision, nil); err == nil {
		t.Fatal("missing expected revision must be rejected")
	} else {
		r06RequireBadRequest(t, err, "expected_revision")
	}

	// Explicit empty expected revision.
	emptyRevision := r06CloneExecuteRequest(valid)
	emptyRevision.ExpectedRevisions[sb.ID] = "   "
	if _, err := svc.BatchAssignLinesBoundWithRequest(ctx, e2.ID, []string{sb.ID}, emptyRevision, nil); err == nil {
		t.Fatal("empty expected revision must be rejected")
	} else {
		r06RequireBadRequest(t, err, "为空")
	}

	cur, err := svc.Store.GetSandbox(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cur.CustomEgressID != prev.Items[0].BeforeActive {
		t.Fatalf("rejected binding request mutated active: %s", cur.CustomEgressID)
	}
	stored, err := svc.GetBatchAssignReport(prev.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !stored.Preview || stored.Status != "preview" {
		t.Fatalf("failed binding validation must not consume preview: %+v", stored)
	}
}

// Hash/revision/set tampering is rejected before execution. The canonical
// hash is recomputed from the persisted frozen preview, so a client cannot
// omit a revision and still supply a hash over a different request.
func TestR06BoundPreviewRejectsChangedParamsAndRevision(t *testing.T) {
	svc, _, e2, sb, prev := r06BoundPreviewFixture(t)
	ctx := context.Background()
	valid := batchBoundExecuteRequest(e2.ID, &prev, []string{sb.ID})

	changedRevision := r06CloneExecuteRequest(valid)
	changedRevision.ExpectedRevisions[sb.ID] = prev.Items[0].BeforeRevision + "-tampered"
	if _, err := svc.BatchAssignLinesBoundWithRequest(ctx, e2.ID, []string{sb.ID}, changedRevision, nil); err == nil {
		t.Fatal("changed target revision must be rejected")
	} else {
		r06RequireBadRequest(t, err, "冻结版本不一致")
	}

	changedHash := r06CloneExecuteRequest(valid)
	changedHash.ParamsHash = strings.Repeat("0", 64)
	if _, err := svc.BatchAssignLinesBoundWithRequest(ctx, e2.ID, []string{sb.ID}, changedHash, nil); err == nil {
		t.Fatal("changed params hash must be rejected")
	} else {
		r06RequireBadRequest(t, err, "params_hash")
	}

	extraTarget := r06CloneExecuteRequest(valid)
	extraTarget.ExpectedRevisions["sb_extra"] = "rev=extra"
	if _, err := svc.BatchAssignLinesBoundWithRequest(ctx, e2.ID, []string{sb.ID, "sb_extra"}, extraTarget, nil); err == nil {
		t.Fatal("unknown target and changed target set must be rejected")
	} else {
		r06RequireBadRequest(t, err, "不属于预览")
	}

	// A valid admin.js-shaped request completes and consumes the preview.
	exec, err := svc.BatchAssignLinesBoundWithRequest(ctx, e2.ID, []string{sb.ID}, valid, nil)
	if err != nil {
		t.Fatalf("valid bound execution failed: %v", err)
	}
	if exec.Status != "completed" || exec.Succeeded != 1 || exec.PreviewID != prev.ID {
		t.Fatalf("unexpected execution report: %+v", exec)
	}
	cur, err := svc.Store.GetSandbox(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cur.CustomEgressID != e2.ID {
		t.Fatalf("valid bound request should switch to e2, got %s", cur.CustomEgressID)
	}
}

// Old clients that omit preview_id keep the unbound direct-execute path.
// This is intentionally not hash/revision enforced; preview_id remains the
// explicit strict-binding switch.
func TestR06LegacyDirectExecuteWithoutPreviewRemainsAllowed(t *testing.T) {
	svc, _, e2, sb, _ := r06BoundPreviewFixture(t)
	ctx := context.Background()

	rep, err := svc.BatchAssignLines(ctx, e2.ID, []string{sb.ID}, false, nil)
	if err != nil {
		t.Fatalf("legacy direct execution must remain compatible: %v", err)
	}
	if rep.Status != "completed" || rep.Succeeded != 1 {
		t.Fatalf("unexpected legacy execution report: %+v", rep)
	}
	cur, err := svc.Store.GetSandbox(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cur.CustomEgressID != e2.ID {
		t.Fatalf("legacy direct execution active=%s want %s", cur.CustomEgressID, e2.ID)
	}
}
