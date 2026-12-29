package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// p106Sandbox creates a stopped feature sandbox with a unique id and one line.
func p106Sandbox(t *testing.T, svc *Service, id, egressID string) *Sandbox {
	t.Helper()
	sb := &Sandbox{ID: id, Name: id, Status: StatusStopped, Timezone: "Asia/Shanghai",
		CustomEgressID: egressID, EgressLabel: "家庭宽带", CreatedAt: now(), UpdatedAt: now()}
	if err := svc.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	if egressID != "" {
		if err := svc.Store.addLine(sb.ID, egressID, 0); err != nil {
			t.Fatal(err)
		}
	}
	return sb
}

// p106SubscriptionServer serves a fixed subscription body.
func p106SubscriptionServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// A commit failure must surface (not be swallowed), roll the subscription
// snapshot back, keep the old owned nodes/detach state and the manual nodes,
// and leave a retry path that succeeds once the injected fault is removed.
func TestP106SubscriptionCommitFailureVisibleAndRetryable(t *testing.T) {
	svc := newFeatureService(t)
	subID := "sub_commit_fail"
	old := faultInjectCreateEgress(t, svc, "旧订阅节点", "trojan://old@example.com:443#old", subID)
	manual := faultInjectCreateEgress(t, svc, "手工节点", "trojan://manual@example.com:443#manual", "")
	srv := p106SubscriptionServer(t, "trojan://new@example.com:443#new\n")
	faultInjectSaveSubscription(t, svc, Subscription{
		ID: subID, Name: "提交失败订阅", URL: srv.URL,
		EgressIDs: []string{old.ID}, Revision: 0,
	})

	commitErr := errors.New("injected sqlite commit failure")
	svc.subscriptionCommitHook = func(sub *Subscription, expected int, isNew bool, writes []subEgressWrite, detach []string) error {
		return commitErr
	}

	_, err := svc.RefreshSubscription(subID, false)
	if err == nil || !errors.Is(err, commitErr) {
		t.Fatalf("commit error must propagate unchanged, got %v", err)
	}

	// Nothing from the planned commit may be visible: old node and ownership
	// remain, the new node was never persisted, and the subscription row keeps
	// its old node list/revision (the failure marker is the only write).
	if _, gerr := svc.Store.GetEgress(old.ID); gerr != nil {
		t.Fatalf("old owned egress lost after failed commit: %v", gerr)
	}
	if got := svc.EgressMeta(old.ID).SubscriptionID; got != subID {
		t.Fatalf("old node detached despite failed commit, meta=%q", got)
	}
	if _, gerr := svc.Store.GetEgress(manual.ID); gerr != nil {
		t.Fatalf("manual node lost: %v", gerr)
	}
	cur, gerr := svc.GetSubscription(subID)
	if gerr != nil {
		t.Fatalf("subscription row missing: %v", gerr)
	}
	if len(cur.EgressIDs) != 1 || cur.EgressIDs[0] != old.ID || cur.Revision != 0 {
		t.Fatalf("failed commit persisted planned state: %+v", cur)
	}
	if cur.LastError == "" {
		t.Fatal("failure marker LastError was not recorded")
	}

	// Retry after removing the injected fault commits the reconciliation.
	svc.subscriptionCommitHook = nil
	diff, err := svc.RefreshSubscription(subID, false)
	if err != nil {
		t.Fatalf("retry refresh should succeed: %v", err)
	}
	if diff.Added != 1 || diff.Removed != 1 {
		t.Fatalf("retry diff wrong: %+v", diff)
	}
	after, _ := svc.GetSubscription(subID)
	if after.Revision != 1 || len(after.EgressIDs) != 1 {
		t.Fatalf("retry subscription state wrong: %+v", after)
	}
	if got := svc.EgressMeta(old.ID).SubscriptionID; got != "" {
		t.Fatalf("old node should be detached after successful retry, got %q", got)
	}
}

// A stale revision (concurrent refresh) must make the atomic commit conflict
// without persisting its egress writes or detachments.
func TestP106SubscriptionRevisionCASConflictRollsBack(t *testing.T) {
	svc := newFeatureService(t)
	subID := "sub_cas"
	old := faultInjectCreateEgress(t, svc, "旧节点", "trojan://oldc@example.com:443#oldc", subID)
	newE, err := NewEgress("新节点", "trojan://newc@example.com:443#newc")
	if err != nil {
		t.Fatal(err)
	}
	sub := Subscription{ID: subID, Name: "CAS", EgressIDs: []string{old.ID}, Revision: 0}
	faultInjectSaveSubscription(t, svc, sub)

	err = svc.Store.CommitSubscriptionRefresh(
		&sub, 99, false,
		[]subEgressWrite{{Egress: newE, Meta: EgressMeta{SubscriptionID: subID}}},
		[]string{old.ID},
	)
	if !errors.Is(err, ErrSubscriptionRevisionConflict) {
		t.Fatalf("expected revision conflict, got %v", err)
	}
	if _, gerr := svc.Store.GetEgress(newE.ID); gerr == nil {
		t.Fatal("new egress write survived CAS conflict rollback")
	}
	if got := svc.EgressMeta(old.ID).SubscriptionID; got != subID {
		t.Fatalf("old node detach survived CAS conflict rollback: %q", got)
	}
	cur, _ := svc.GetSubscription(subID)
	if cur.Revision != 0 || len(cur.EgressIDs) != 1 {
		t.Fatalf("subscription snapshot changed on conflict: %+v", cur)
	}

	// Correct revision commits and bumps.
	sub.Revision = 0
	sub.EgressIDs = []string{newE.ID}
	if err := svc.Store.CommitSubscriptionRefresh(
		&sub, 0, false,
		[]subEgressWrite{{Egress: newE, Meta: EgressMeta{SubscriptionID: subID}}},
		[]string{old.ID},
	); err != nil {
		t.Fatalf("correct CAS commit failed: %v", err)
	}
	if got := svc.EgressMeta(old.ID).SubscriptionID; got != "" {
		t.Fatalf("old node not detached after successful commit: %q", got)
	}
}

// A manual node carrying the same link as a subscription candidate must never
// be claimed, overwritten or detached by the subscription reconciliation.
func TestP106SubscriptionConcurrentManualSameLinkPreserved(t *testing.T) {
	svc := newFeatureService(t)
	subID := "sub_manual_link"
	old := faultInjectCreateEgress(t, svc, "订阅旧", "trojan://oldm@example.com:443#oldm", subID)
	manual := faultInjectCreateEgress(t, svc, "手工同链", "trojan://keep@example.com:443#keep", "")
	faultInjectSaveSubscription(t, svc, Subscription{
		ID: subID, Name: "同链并发", URL: "http://127.0.0.1/x", EgressIDs: []string{old.ID},
	})
	srv := p106SubscriptionServer(t, "trojan://keep@example.com:443#keep\n")
	cur, _ := svc.GetSubscription(subID)
	cur.URL = srv.URL
	faultInjectSaveSubscription(t, svc, cur)

	if _, err := svc.RefreshSubscription(subID, false); err != nil {
		t.Fatalf("refresh failed: %v", err)
	}
	if _, err := svc.Store.GetEgress(manual.ID); err != nil {
		t.Fatalf("concurrent manual node removed: %v", err)
	}
	if got := svc.EgressMeta(manual.ID).SubscriptionID; got != "" {
		t.Fatalf("manual node was attached to subscription: %q", got)
	}
	if got := svc.EgressMeta(old.ID).SubscriptionID; got != "" {
		t.Fatalf("owned old node should be detached after replacement, got %q", got)
	}
}

// When the post-switch receipt checkpoint cannot be written, execution stops
// (the next target is not touched). Resume must not infer ownership from the
// current active node alone: A's new revision lacks a durable owned/after
// checkpoint and is reported as a manual conflict, while B's untouched base
// intent can still execute.
func TestP106BatchReceiptWriteFailureStopsAndResumeAttributesRevision(t *testing.T) {
	svc := newFeatureService(t)
	e1 := faultInjectBatchEgressForService(t, svc, "线路A", "trojan://a@example.com:443#A")
	e2 := faultInjectBatchEgressForService(t, svc, "线路B", "trojan://b@example.com:443#B")
	sbA := newFeatureSandbox(t, svc, e1.ID)
	sbB := p106Sandbox(t, svc, "sbx_p106_b", e1.ID)
	ctx := context.Background()

	// Fail every durable save while the A item is at the "done" checkpoint
	// (the switch already landed), but allow intent/switching checkpoints to
	// persist. The hook shadows saveBatchReport, so persist on the success
	// path explicitly.
	svc.saveBatchReportHook = func(rep *BatchAssignReport) error {
		for _, it := range rep.Items {
			if it.SandboxID == sbA.ID && it.Phase == "done" {
				return errors.New("simulated receipt disk failure")
			}
		}
		b, merr := json.Marshal(rep)
		if merr != nil {
			return merr
		}
		return svc.Store.SetSetting(batchAssignKey+rep.ID, string(b))
	}

	rep, err := svc.BatchAssignLines(ctx, e2.ID, []string{sbA.ID, sbB.ID}, false, nil)
	if err == nil || !strings.Contains(err.Error(), "回执写入失败") {
		t.Fatalf("expected receipt-write fatal error, got rep=%+v err=%v", rep, err)
	}

	// The first target's external switch is committed; the second must not
	// have been executed because the loop stopped on the fatal receipt error.
	curA, _ := svc.Store.GetSandbox(sbA.ID)
	if curA.CustomEgressID != e2.ID {
		t.Fatalf("A should have switched before the failed checkpoint, active=%s", curA.CustomEgressID)
	}
	curB, _ := svc.Store.GetSandbox(sbB.ID)
	if curB.CustomEgressID != e1.ID {
		t.Fatalf("B must not be touched after fatal stop, active=%s", curB.CustomEgressID)
	}

	// Stored receipt is the last durable checkpoint (switching) for A and
	// never started B. A's committed switch has no durable after/owned revision,
	// so resume must mark it conflict rather than claim ownership from active.
	svc.saveBatchReportHook = nil
	resumed, rerr := svc.ResumeBatchAssign(ctx, rep.ID, nil)
	if rerr != nil {
		t.Fatalf("resume failed: %v", rerr)
	}
	if resumed.Succeeded != 1 || resumed.Conflicts != 1 || resumed.Status != "partial" {
		t.Fatalf("resume should finish B and mark unattributed A conflict: %+v", resumed)
	}
	var itemA *BatchAssignItem
	for i := range resumed.Items {
		if resumed.Items[i].SandboxID == sbA.ID {
			itemA = &resumed.Items[i]
		}
	}
	if itemA == nil || !itemA.Conflict || itemA.MutationID == "" || itemA.ManualAction == "" {
		t.Fatalf("A conflict must persist mutation/manual guidance: %+v", itemA)
	}
	curA, _ = svc.Store.GetSandbox(sbA.ID)
	if curA.CustomEgressID != e2.ID {
		t.Fatalf("resume changed A active unexpectedly: %s", curA.CustomEgressID)
	}
	curB, _ = svc.Store.GetSandbox(sbB.ID)
	if curB.CustomEgressID != e2.ID {
		t.Fatalf("resume should finish B, active=%s", curB.CustomEgressID)
	}
}

// Bound execution must reject a stale/executed/wrong-egress preview and bind
// the preview version: a third-party revision change turns the item into a
// conflict instead of an blind overwrite.
func TestP106BatchPreviewBindingAndStaleConflict(t *testing.T) {
	svc := newFeatureService(t)
	e1 := faultInjectBatchEgressForService(t, svc, "线路A", "trojan://a2@example.com:443#A2")
	e2 := faultInjectBatchEgressForService(t, svc, "线路B", "trojan://b2@example.com:443#B2")
	sb := newFeatureSandbox(t, svc, e1.ID)
	ctx := context.Background()

	prev, err := svc.BatchAssignLines(ctx, e2.ID, []string{sb.ID}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !prev.Preview || prev.Status != "preview" || prev.PreviewID == "" {
		t.Fatalf("preview not persisted with version: %+v", prev)
	}
	if len(svc.ListBatchAssignReports()) != 0 {
		t.Fatal("preview must be hidden from execution history")
	}

	// Wrong egress binding.
	if _, err := svc.BatchAssignLinesBound(ctx, e1.ID, []string{sb.ID}, prev.ID, nil); err == nil {
		t.Fatal("wrong egress preview binding must be rejected")
	}
	// Unknown / expired id.
	if _, err := svc.BatchAssignLinesBound(ctx, e2.ID, []string{sb.ID}, "ba_missing", nil); err == nil {
		t.Fatal("unknown preview must be rejected")
	}

	// A real execution consumes the preview; re-binding it is rejected.
	exec, err := svc.BatchAssignLinesBound(ctx, e2.ID, []string{sb.ID}, prev.ID, nil)
	if err != nil {
		t.Fatalf("bound execution failed: %v", err)
	}
	if exec.PreviewID != prev.ID || exec.Status != "completed" {
		t.Fatalf("bound report wrong: %+v", exec)
	}
	if _, err := svc.BatchAssignLinesBound(ctx, e2.ID, []string{sb.ID}, prev.ID, nil); err == nil {
		t.Fatal("executed preview must not be reusable")
	}

	// Return to e1 so a fresh e2 preview is executable, then change the line
	// externally after the preview was frozen: the revision guard must mark
	// the target conflict and not overwrite the new selection.
	if _, err := svc.SelectLine(ctx, sb.ID, e1.ID, nil); err != nil {
		t.Fatal(err)
	}
	prev2, err := svc.BatchAssignLines(ctx, e2.ID, []string{sb.ID}, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SelectLine(ctx, sb.ID, e2.ID, nil); err != nil {
		t.Fatal(err)
	}
	conf, err := svc.BatchAssignLinesBound(ctx, e2.ID, []string{sb.ID}, prev2.ID, nil)
	if err != nil {
		t.Fatalf("stale revision should be reported per-item, not fatal: %v", err)
	}
	if len(conf.Items) != 1 || !conf.Items[0].Conflict {
		t.Fatalf("expected conflict item, got %+v", conf.Items)
	}
	cur, _ := svc.Store.GetSandbox(sb.ID)
	if cur.CustomEgressID != e2.ID {
		t.Fatalf("conflict path overwrote external selection: %s", cur.CustomEgressID)
	}
}
