package sbx

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

// p002Recorder tracks the strict phase ordering of strong-delete
// compensation: the old node must be re-materialized and verified in the
// running selector BEFORE the reverse active switch is allowed.
type p002Recorder struct {
	mu           sync.Mutex
	events       []string
	materialized map[string]bool
	selected     map[string]string
	matFailOnce  map[string]int
}

func newP002Recorder() *p002Recorder {
	return &p002Recorder{
		materialized: map[string]bool{},
		selected:     map[string]string{},
		matFailOnce:  map[string]int{},
	}
}

func (r *p002Recorder) record(ev string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, ev)
}

func (r *p002Recorder) index(ev string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, e := range r.events {
		if e == ev {
			return i
		}
	}
	return -1
}

func (r *p002Recorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.events...)
}

// installP002Hooks wires forward/backward switch, pool refresh, materialize
// and active verification into the recorder. refreshAttempts[sb] counts
// forward refresh calls; the first call for failRefreshSB fails.
func installP002Hooks(t *testing.T, svc *Service, rec *p002Recorder, delID, altID, failRefreshSB string) {
	t.Helper()
	refreshAttempts := map[string]int{}
	svc.refreshPoolHook = func(sb *Sandbox) error {
		refreshAttempts[sb.ID]++
		rec.record("refresh:" + sb.ID)
		// Forward refresh of the successfully refreshed instance removes X
		// from the real selector; the test simulates that the running config
		// no longer contains the old node until compensation rebuilds it.
		if sb.ID != failRefreshSB {
			rec.materialized[sb.ID] = false
		}
		if sb.ID == failRefreshSB && refreshAttempts[sb.ID] == 1 {
			return errors.New("injected forward refresh failure")
		}
		return nil
	}
	svc.materializeEgressPoolHook = func(sb *Sandbox, egressID string) error {
		rec.record("materialize:" + sb.ID + ":" + egressID)
		if left := rec.matFailOnce[sb.ID]; left > 0 {
			rec.matFailOnce[sb.ID]--
			return errors.New("injected materialize failure")
		}
		// Rebuilding the pool restores the old node in the selector.
		rec.materialized[sb.ID] = true
		return nil
	}
	svc.applySwitchHook = func(_ context.Context, sb *Sandbox, eg *Egress, mode string, _ func(string)) (LinesReport, error) {
		// A stopped sandbox performs a DB-only active switch and never touches
		// a live selector, so the missing-node failure only applies while running.
		if eg.ID == delID && sb.Status == StatusRunning && !rec.materialized[sb.ID] {
			// This is the P0-02 failure mode: switch to a node absent from the
			// running selector. Compensation must never reach this call.
			return LinesReport{}, errors.New("selector lacks node " + delID)
		}
		rec.record(fmt.Sprintf("switch:%s:%s", sb.ID, eg.ID))
		sb.CustomEgressID = eg.ID
		sb.EgressLabel = eg.EgressLabel
		sb.ProxyConfigJSON = eg.ProxyConfigJSON
		if err := svc.Store.SaveSandbox(sb); err != nil {
			return LinesReport{}, err
		}
		if err := svc.Store.SetSetting("line_mode:"+sb.ID, mode); err != nil {
			return LinesReport{}, err
		}
		rec.selected[sb.ID] = eg.ID
		return LinesReport{}, nil
	}
	svc.verifyEgressActiveHook = func(sb *Sandbox, egressID string) error {
		rec.record("verify:" + sb.ID + ":" + egressID)
		if rec.selected[sb.ID] != egressID {
			return fmt.Errorf("readback active=%q want %q", rec.selected[sb.ID], egressID)
		}
		return nil
	}
}

// Two running sandboxes share X. A's forward refresh succeeds (its running
// selector has lost X) and B's forward refresh fails. Compensation must
// restore DB pool/order/mode/active AND re-materialize the running selector
// before switching back; every per-instance step is ordered.
func TestP002CompensationMaterializesPoolBeforeSwitch(t *testing.T) {
	svc := newFeatureService(t)
	del := faultInjectCreateEgress(t, svc, "p002-shared-x", "trojan://x@example.com:443#X", "")
	alt := faultInjectCreateEgress(t, svc, "p002-alt", "trojan://a@example.com:443#A", "")
	// IDs ordered so A (z) is processed before B (a) in ListSandboxes DESC.
	a := faultDeletePoolSandbox(t, svc, "p002_zA", del.ID, []string{alt.ID, del.ID}, LineModeAuto, true)
	b := faultDeletePoolSandbox(t, svc, "p002_aB", del.ID, []string{del.ID, alt.ID}, LineModeManual, true)
	// A must be processed (and its refresh succeed) before B's injected
	// refresh failure triggers rollback. Give A a newer created_at.
	a.CreatedAt = "2026-12-02T00:00:00Z"
	if err := svc.Store.SaveSandbox(a); err != nil {
		t.Fatal(err)
	}

	rec := newP002Recorder()
	installP002Hooks(t, svc, rec, del.ID, alt.ID, b.ID)

	err := svc.DeleteEgressSafe(del.ID, true)
	if err == nil || !strings.Contains(err.Error(), "已回滚") {
		t.Fatalf("expected rolled-back error, got %v", err)
	}
	if strings.Contains(err.Error(), "degraded") {
		t.Fatalf("all instances should recover, got degraded error: %v", err)
	}

	// DB state fully restored with exact original order and mode.
	faultAssertPool(t, svc, a.ID, []string{alt.ID, del.ID})
	faultAssertPool(t, svc, b.ID, []string{del.ID, alt.ID})
	faultAssertActive(t, svc, a.ID, del.ID)
	faultAssertActive(t, svc, b.ID, del.ID)
	faultAssertMode(t, svc, a.ID, LineModeAuto)
	faultAssertMode(t, svc, b.ID, LineModeManual)

	// Ordering: materialize -> switch(X) -> verify for each instance.
	for _, sbID := range []string{a.ID, b.ID} {
		mi := rec.index("materialize:" + sbID + ":" + del.ID)
		si := rec.index("switch:" + sbID + ":" + del.ID)
		vi := rec.index("verify:" + sbID + ":" + del.ID)
		if mi < 0 || si < 0 || vi < 0 {
			t.Fatalf("%s missing phase events mat=%d switch=%d verify=%d: %v", sbID, mi, si, vi, rec.snapshot())
		}
		if !(mi < si && si < vi) {
			t.Fatalf("%s phase order wrong mat=%d switch=%d verify=%d events=%v", sbID, mi, si, vi, rec.snapshot())
		}
		if !rec.materialized[sbID] {
			t.Fatalf("%s selector was not materialized before switch", sbID)
		}
	}
	// All pool materializations must precede the first reverse X switch:
	// phase 2 rebuilds every running instance before phase 3 switches.
	lastMat := -1
	for i, e := range rec.snapshot() {
		if strings.HasPrefix(e, "materialize:") {
			lastMat = i
		}
	}
	firstXSwitch := rec.index("switch:" + a.ID + ":" + del.ID)
	if lastMat >= firstXSwitch {
		t.Fatalf("not all pools materialized before reverse X switches: lastMat=%d firstX=%d events=%v", lastMat, firstXSwitch, rec.snapshot())
	}
}

// When pool materialization fails for one instance during compensation, that
// instance is reported degraded (typed error + per-item phase/retryable), the
// other instance recovers, and RetryEgressDeleteRecovery completes it.
func TestP002CompensationDegradedThenRetry(t *testing.T) {
	svc := newFeatureService(t)
	del := faultInjectCreateEgress(t, svc, "p002-deg-x", "trojan://x2@example.com:443#X2", "")
	alt := faultInjectCreateEgress(t, svc, "p002-deg-a", "trojan://a2@example.com:443#A2", "")
	a := faultDeletePoolSandbox(t, svc, "p002_zA2", del.ID, []string{alt.ID, del.ID}, LineModeAuto, true)
	b := faultDeletePoolSandbox(t, svc, "p002_aB2", del.ID, []string{del.ID, alt.ID}, LineModeManual, true)

	rec := newP002Recorder()
	installP002Hooks(t, svc, rec, del.ID, alt.ID, b.ID)
	// A's materialize fails exactly once during compensation.
	rec.matFailOnce[a.ID] = 1

	err := svc.DeleteEgressSafe(del.ID, true)
	if err == nil {
		t.Fatal("expected compensation error")
	}
	var comp *EgressDeleteCompensationError
	if !errors.As(err, &comp) {
		t.Fatalf("expected *EgressDeleteCompensationError, got %T: %v", err, err)
	}
	if comp.Report == nil || comp.Report.Degraded != 1 || comp.Report.Recovered != 1 {
		t.Fatalf("report counts wrong: %+v", comp.Report)
	}
	var degraded *EgressDeleteRecoveryItem
	for i := range comp.Report.Items {
		it := &comp.Report.Items[i]
		if it.SandboxID == a.ID {
			degraded = it
		}
	}
	if degraded == nil || degraded.Status != "degraded" || degraded.Phase != "runtime_pool" || !degraded.Retryable {
		t.Fatalf("A should be degraded runtime_pool retryable: %+v", degraded)
	}
	if !strings.Contains(err.Error(), a.ID) || !strings.Contains(err.Error(), "degraded") {
		t.Fatalf("error must name instance and degraded: %v", err)
	}
	if comp.Report.RecoveryID == "" {
		t.Fatal("compensation report must carry the durable RecoveryID")
	}
	recoveryRec, rerr := svc.loadEgressDeleteRecoveryRecord(comp.Report.RecoveryID)
	if rerr != nil {
		t.Fatalf("durable recovery record missing after failed delete: %v", rerr)
	}
	if recoveryRec.Targets[a.ID].Done || recoveryRec.Targets[a.ID].Phase != "runtime_pool" || recoveryRec.Targets[a.ID].Error == "" {
		t.Fatalf("A partial failure was not persisted: %+v", recoveryRec.Targets[a.ID])
	}
	if !recoveryRec.Targets[b.ID].Done || recoveryRec.Targets[b.ID].Phase != "done" {
		t.Fatalf("B successful compensation was not persisted: %+v", recoveryRec.Targets[b.ID])
	}
	// A's active must remain on the forward alternative: we must not have
	// switched it to a node whose pool could not be materialized.
	faultAssertActive(t, svc, a.ID, alt.ID)
	faultAssertActive(t, svc, b.ID, del.ID)
	faultAssertPool(t, svc, a.ID, []string{alt.ID, del.ID})

	// Retry entry: the transient materialize failure is gone, and the retry
	// rebuilds the pool, switches back and verifies.
	rep, rerr := svc.RetryEgressDeleteRecovery(context.Background(), del.ID, []string{a.ID})
	if rerr != nil {
		t.Fatalf("retry should recover A: %v", rerr)
	}
	if rep.Recovered != 1 || rep.Degraded != 0 {
		t.Fatalf("retry report wrong: %+v", rep)
	}
	faultAssertActive(t, svc, a.ID, del.ID)
	faultAssertMode(t, svc, a.ID, LineModeAuto)
	if rec.index("verify:"+a.ID+":"+del.ID) < 0 {
		t.Fatalf("retry did not verify active selection: %v", rec.snapshot())
	}
}

// A canceled request context must not abort compensation: the recovery uses
// a detached timeout context so a user cancel cannot leave a half-restored
// pool/active state.
func TestP002CompensationRunsAfterCanceledContext(t *testing.T) {
	svc := newFeatureService(t)
	del := faultInjectCreateEgress(t, svc, "p002-cancel-x", "trojan://x3@example.com:443#X3", "")
	alt := faultInjectCreateEgress(t, svc, "p002-cancel-a", "trojan://a3@example.com:443#A3", "")
	sb := faultDeletePoolSandbox(t, svc, "p002_cancel", del.ID, []string{alt.ID, del.ID}, LineModeAuto, true)
	rec := newP002Recorder()
	installP002Hooks(t, svc, rec, del.ID, alt.ID, "")

	// Membership already removed and forward switch committed; simulate the
	// exact compensation snapshot a failed final delete would produce.
	sn := &egressDeleteSnapshot{
		sbID: sb.ID, before: sb, oldEgress: del, mode: LineModeAuto,
		pool: []string{alt.ID, del.ID}, active: alt.ID, activeChanged: true,
		membershipRemoved: true, running: true,
	}
	// DB currently has alt active and no X member (forward state).
	if err := svc.Store.removeLine(sb.ID, del.ID); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := svc.compensateEgressDelete(ctx, del.ID, del, false, "",
		map[string]*egressDeleteSnapshot{sb.ID: sn}, []string{sb.ID}, []string{sb.ID},
		errors.New("injected final failure"))
	if err == nil {
		t.Fatal("expected rollback error")
	}
	if !strings.Contains(err.Error(), "已回滚") {
		t.Fatalf("canceled ctx should still complete detached compensation: %v", err)
	}
	faultAssertPool(t, svc, sb.ID, []string{alt.ID, del.ID})
	faultAssertActive(t, svc, sb.ID, del.ID)
	if rec.index("materialize:"+sb.ID+":"+del.ID) < 0 {
		t.Fatalf("materialize did not run after cancel: %v", rec.snapshot())
	}
}

// Retry with no explicit targets recovers every referencing sandbox, and an
// unknown egress id is a hard error rather than a fake success.
func TestP002RetryRecoveryAllRefsAndMissingEgress(t *testing.T) {
	svc := newFeatureService(t)
	del := faultInjectCreateEgress(t, svc, "p002-retry-x", "trojan://x4@example.com:443#X4", "")
	alt := faultInjectCreateEgress(t, svc, "p002-retry-a", "trojan://a4@example.com:443#A4", "")
	sb := faultDeletePoolSandbox(t, svc, "p002_retry", del.ID, []string{alt.ID, del.ID}, LineModeManual, false)
	rec := newP002Recorder()
	installP002Hooks(t, svc, rec, del.ID, alt.ID, "")
	// Simulate a degraded stopped instance left on alt while its pool member
	// is still present, so the nil-target "all references" retry discovers it.
	sb.CustomEgressID = alt.ID
	if err := svc.Store.SaveSandbox(sb); err != nil {
		t.Fatal(err)
	}
	// Persist the pre-R05 egress-keyed snapshot through the compatibility
	// writer; a missing durable RecoveryID must still be rejected by R05.
	sn := &egressDeleteSnapshot{
		sbID:              sb.ID,
		before:            sb,
		oldEgress:         del,
		mode:              LineModeManual,
		pool:              []string{alt.ID, del.ID},
		active:            del.ID,
		activeSet:         true,
		activeChanged:     true,
		membershipRemoved: false,
		running:           false,
		beforeRevision:    svc.lineRevision(sb.ID),
		lastOwnedRevision: svc.lineRevision(sb.ID),
	}
	if _, err := svc.persistEgressDeleteRecoveryWithID(del.ID, map[string]*egressDeleteSnapshot{sb.ID: sn}); err != nil {
		t.Fatal(err)
	}

	rep, err := svc.RetryEgressDeleteRecovery(context.Background(), del.ID, nil)
	if err != nil {
		t.Fatalf("retry all refs: %v", err)
	}
	if rep.Recovered != 1 {
		t.Fatalf("expected 1 recovered, got %+v", rep)
	}
	faultAssertActive(t, svc, sb.ID, del.ID)
	faultAssertPool(t, svc, sb.ID, []string{alt.ID, del.ID})

	if _, err := svc.RetryEgressDeleteRecovery(context.Background(), "does-not-exist", nil); err == nil {
		t.Fatal("missing egress row must fail retry")
	}
}
