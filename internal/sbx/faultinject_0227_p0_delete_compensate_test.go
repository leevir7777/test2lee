package sbx

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// faultDeletePoolSandbox builds a stopped/running sandbox with an explicit
// ordered egress pool, active selection and line mode.
func faultDeletePoolSandbox(t *testing.T, svc *Service, id, active string, pool []string, mode string, running bool) *Sandbox {
	t.Helper()
	sb := &Sandbox{
		ID:             id,
		Name:           id,
		Status:         StatusStopped,
		Timezone:       "Asia/Shanghai",
		CustomEgressID: active,
		EgressLabel:    "eg",
		CreatedAt:      "2026-12-01T00:00:00Z",
		UpdatedAt:      "2026-12-01T00:00:00Z",
	}
	if running {
		sb.Status = StatusRunning
	}
	if err := svc.Store.CreateSandbox(sb); err != nil {
		t.Fatalf("create sandbox: %v", err)
	}
	for i, eid := range pool {
		if err := svc.Store.addLine(id, eid, i); err != nil {
			t.Fatalf("addLine %s: %v", eid, err)
		}
	}
	if mode != "" {
		if err := svc.Store.SetSetting("line_mode:"+id, mode); err != nil {
			t.Fatalf("set mode: %v", err)
		}
	}
	return sb
}

func faultAssertPool(t *testing.T, svc *Service, id string, want []string) {
	t.Helper()
	got, err := svc.Store.listLineIDs(id)
	if err != nil {
		t.Fatalf("listLineIDs: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("pool order for %s = %v, want %v", id, got, want)
	}
}

func faultAssertActive(t *testing.T, svc *Service, id, want string) {
	t.Helper()
	sb, err := svc.get(id)
	if err != nil {
		t.Fatalf("get sandbox: %v", err)
	}
	if sb.CustomEgressID != want {
		t.Fatalf("active for %s = %q, want %q", id, sb.CustomEgressID, want)
	}
}

func faultAssertMode(t *testing.T, svc *Service, id, want string) {
	t.Helper()
	got, err := svc.Store.lineMode(id)
	if err != nil {
		t.Fatalf("lineMode: %v", err)
	}
	if got != want {
		t.Fatalf("mode for %s = %q, want %q", id, got, want)
	}
}

func faultEgressExists(t *testing.T, svc *Service, id string, want bool) {
	t.Helper()
	_, err := svc.Store.GetEgress(id)
	if want && err != nil {
		t.Fatalf("egress %s should exist: %v", id, err)
	}
	if !want && err == nil {
		t.Fatalf("egress %s should be deleted", id)
	}
}

// Two sandboxes share the deleted egress. The second sandbox's member
// removal fails: every pre-switch state (ordered pool, active, mode) must be
// restored for both sandboxes and the egress row must survive.
func TestFaultInject0227DeleteEgressRemoveFailureRollsBack(t *testing.T) {
	svc := newFeatureService(t)
	del := faultInjectCreateEgress(t, svc, "shared-del", "trojan://del@example.com:443#del", "")
	alt := faultInjectCreateEgress(t, svc, "shared-alt", "trojan://alt@example.com:443#alt", "")
	s1 := faultDeletePoolSandbox(t, svc, "sbx_del_01", del.ID, []string{alt.ID, del.ID}, LineModeAuto, false)
	s2 := faultDeletePoolSandbox(t, svc, "sbx_del_02", del.ID, []string{del.ID, alt.ID}, LineModeManual, false)

	svc.removeLineHook = func(sbID, eid string) error {
		if sbID == s2.ID && eid == del.ID {
			return errors.New("injected removeLine failure")
		}
		return svc.Store.removeLine(sbID, eid)
	}

	err := svc.DeleteEgressSafe(del.ID, true)
	if err == nil {
		t.Fatal("expected delete failure")
	}
	if !strings.Contains(err.Error(), "已回滚") {
		t.Fatalf("error should say rolled back: %v", err)
	}
	faultAssertPool(t, svc, s1.ID, []string{alt.ID, del.ID})
	faultAssertPool(t, svc, s2.ID, []string{del.ID, alt.ID})
	faultAssertActive(t, svc, s1.ID, del.ID)
	faultAssertActive(t, svc, s2.ID, del.ID)
	faultAssertMode(t, svc, s1.ID, LineModeAuto)
	faultAssertMode(t, svc, s2.ID, LineModeManual)
	faultEgressExists(t, svc, del.ID, true)
}

// Running shared sandboxes: refreshPool fails on the second one after its
// member is removed. Membership, selection and mode are restored, and the
// failed refresh is retried during compensation.
func TestFaultInject0227DeleteEgressRefreshFailureRollsBack(t *testing.T) {
	svc := newFeatureService(t)
	del := faultInjectCreateEgress(t, svc, "shared-del2", "trojan://del2@example.com:443#del2", "")
	alt := faultInjectCreateEgress(t, svc, "shared-alt2", "trojan://alt2@example.com:443#alt2", "")
	s1 := faultDeletePoolSandbox(t, svc, "sbx_del_03", del.ID, []string{alt.ID, del.ID}, LineModeAuto, true)
	s2 := faultDeletePoolSandbox(t, svc, "sbx_del_04", del.ID, []string{del.ID, alt.ID}, LineModeAuto, true)
	// This fault-injection case simulates the Mihomo selector/readback seam;
	// the production default may fall back to sing-box without a local core.
	for _, sb := range []*Sandbox{s1, s2} {
		if err := svc.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash); err != nil {
			t.Fatal(err)
		}
	}

	// Persist the forward/backward selection without a real proxy binary.
	switchCalls := map[string]int{}
	svc.applySwitchHook = func(_ context.Context, sb *Sandbox, eg *Egress, mode string, _ func(string)) (LinesReport, error) {
		switchCalls[sb.ID+":"+eg.ID]++
		sb.CustomEgressID = eg.ID
		sb.EgressLabel = eg.EgressLabel
		sb.ProxyConfigJSON = eg.ProxyConfigJSON
		if err := svc.Store.SaveSandbox(sb); err != nil {
			return LinesReport{}, err
		}
		if err := svc.Store.SetSetting("line_mode:"+sb.ID, mode); err != nil {
			return LinesReport{}, err
		}
		return LinesReport{}, nil
	}
	refreshAttempts := map[string]int{}
	svc.refreshPoolHook = func(sb *Sandbox) error {
		refreshAttempts[sb.ID]++
		if sb.ID == s2.ID && refreshAttempts[s2.ID] == 1 {
			return errors.New("injected refreshPool failure")
		}
		return nil
	}

	err := svc.DeleteEgressSafe(del.ID, true)
	if err == nil || !strings.Contains(err.Error(), "已回滚") {
		t.Fatalf("expected rollback error, got %v", err)
	}
	faultAssertPool(t, svc, s1.ID, []string{alt.ID, del.ID})
	faultAssertPool(t, svc, s2.ID, []string{del.ID, alt.ID})
	faultAssertActive(t, svc, s1.ID, del.ID)
	faultAssertActive(t, svc, s2.ID, del.ID)
	faultAssertMode(t, svc, s1.ID, LineModeAuto)
	faultAssertMode(t, svc, s2.ID, LineModeAuto)
	// s2 was switched to alt before removal; its compensation rebuilds the
	// running proxy via the reverse switch (del), rather than a second refresh.
	if switchCalls[s2.ID+":"+del.ID] != 1 {
		t.Fatalf("expected one reverse switch-back for %s, calls=%v", s2.ID, switchCalls)
	}
	faultEgressExists(t, svc, del.ID, true)
}

// Final DeleteEgress (and meta clear) fails after members were removed and
// selection switched: the whole deletion is rolled back.
func TestFaultInject0227DeleteEgressRowFailureRollsBack(t *testing.T) {
	svc := newFeatureService(t)
	del := faultInjectCreateEgress(t, svc, "shared-del3", "trojan://del3@example.com:443#del3", "")
	alt := faultInjectCreateEgress(t, svc, "shared-alt3", "trojan://alt3@example.com:443#alt3", "")
	s1 := faultDeletePoolSandbox(t, svc, "sbx_del_05", del.ID, []string{alt.ID, del.ID}, LineModeManual, false)

	svc.deleteEgressHook = func(id string) error {
		if id == del.ID {
			return errors.New("injected DeleteEgress failure")
		}
		return svc.Store.DeleteEgress(id)
	}

	err := svc.DeleteEgressSafe(del.ID, true)
	if err == nil || !strings.Contains(err.Error(), "已回滚") {
		t.Fatalf("expected rollback error, got %v", err)
	}
	faultAssertPool(t, svc, s1.ID, []string{alt.ID, del.ID})
	faultAssertActive(t, svc, s1.ID, del.ID)
	faultAssertMode(t, svc, s1.ID, LineModeManual)
	faultEgressExists(t, svc, del.ID, true)
}

// Success path: members are removed, active switches to the alternative and
// the egress row/meta are deleted.
func TestFaultInject0227DeleteEgressSuccessRemovesMembersAndRow(t *testing.T) {
	svc := newFeatureService(t)
	del := faultInjectCreateEgress(t, svc, "shared-del4", "trojan://del4@example.com:443#del4", "")
	alt := faultInjectCreateEgress(t, svc, "shared-alt4", "trojan://alt4@example.com:443#alt4", "")
	s1 := faultDeletePoolSandbox(t, svc, "sbx_del_06", del.ID, []string{alt.ID, del.ID}, LineModeAuto, false)

	if err := svc.DeleteEgressSafe(del.ID, true); err != nil {
		t.Fatalf("delete: %v", err)
	}
	faultAssertPool(t, svc, s1.ID, []string{alt.ID})
	faultAssertActive(t, svc, s1.ID, alt.ID)
	faultEgressExists(t, svc, del.ID, false)
	if meta, err := svc.Store.Setting(egressMetaKey(del.ID)); err != nil || meta != "" {
		t.Fatalf("egress meta should be cleared, got %q err=%v", meta, err)
	}
}

// A running sandbox with no alternative must be rejected before any write:
// no pool member, active, mode, egress row or meta changes.
func TestFaultInject0227DeleteEgressRejectsRunningNoAlternativePreflight(t *testing.T) {
	svc := newFeatureService(t)
	del := faultInjectCreateEgress(t, svc, "shared-del5", "trojan://del5@example.com:443#del5", "")
	s1 := faultDeletePoolSandbox(t, svc, "sbx_del_07", del.ID, []string{del.ID}, LineModeAuto, true)

	removeCalls, deleteCalls := 0, 0
	svc.removeLineHook = func(sbID, eid string) error {
		removeCalls++
		return svc.Store.removeLine(sbID, eid)
	}
	svc.deleteEgressHook = func(id string) error {
		deleteCalls++
		return svc.Store.DeleteEgress(id)
	}

	err := svc.DeleteEgressSafe(del.ID, true)
	if err == nil {
		t.Fatal("expected rejection")
	}
	if !errors.Is(err, ErrEgressInUse) {
		t.Fatalf("expected ErrEgressInUse, got %v", err)
	}
	if removeCalls != 0 || deleteCalls != 0 {
		t.Fatalf("preflight must not mutate: remove=%d delete=%d", removeCalls, deleteCalls)
	}
	faultAssertPool(t, svc, s1.ID, []string{del.ID})
	faultAssertActive(t, svc, s1.ID, del.ID)
	faultAssertMode(t, svc, s1.ID, LineModeAuto)
	faultEgressExists(t, svc, del.ID, true)
}

// If compensation itself cannot switch a sandbox back, the returned error
// must explicitly carry "degraded" and name the unrecovered sandbox; the
// other sandbox is still restored.
func TestFaultInject0227DeleteEgressCompensationFailureReportsDegraded(t *testing.T) {
	svc := newFeatureService(t)
	del := faultInjectCreateEgress(t, svc, "shared-del6", "trojan://del6@example.com:443#del6", "")
	alt := faultInjectCreateEgress(t, svc, "shared-alt6", "trojan://alt6@example.com:443#alt6", "")
	s1 := faultDeletePoolSandbox(t, svc, "sbx_del_08", del.ID, []string{alt.ID, del.ID}, LineModeAuto, false)
	s2 := faultDeletePoolSandbox(t, svc, "sbx_del_09", del.ID, []string{del.ID, alt.ID}, LineModeAuto, false)

	svc.applySwitchHook = func(_ context.Context, sb *Sandbox, eg *Egress, mode string, _ func(string)) (LinesReport, error) {
		if eg.ID == del.ID && sb.ID == s1.ID {
			return LinesReport{}, errors.New("injected compensation switch failure")
		}
		sb.CustomEgressID = eg.ID
		if err := svc.Store.SaveSandbox(sb); err != nil {
			return LinesReport{}, err
		}
		if err := svc.Store.SetSetting("line_mode:"+sb.ID, mode); err != nil {
			return LinesReport{}, err
		}
		return LinesReport{}, nil
	}
	svc.deleteEgressHook = func(id string) error {
		return errors.New("injected final delete failure")
	}

	err := svc.DeleteEgressSafe(del.ID, true)
	if err == nil {
		t.Fatal("expected degraded compensation error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "degraded") || !strings.Contains(msg, s1.ID) {
		t.Fatalf("error must name degraded/unrecovered sandbox %s: %v", s1.ID, err)
	}
	// s2 (compensated first in reverse order) is fully recovered.
	faultAssertPool(t, svc, s2.ID, []string{del.ID, alt.ID})
	faultAssertActive(t, svc, s2.ID, del.ID)
	faultAssertMode(t, svc, s2.ID, LineModeAuto)
	// s1 membership was re-added, but its active switch-back failed and is
	// reported as unrecovered rather than silently claimed.
	faultAssertPool(t, svc, s1.ID, []string{alt.ID, del.ID})
	if got, _ := svc.Store.GetSandbox(s1.ID); got.CustomEgressID != alt.ID {
		t.Fatalf("s1 active should remain at forward alt after failed compensation, got %q", got.CustomEgressID)
	}
}

// Sanity: the test sandbox helper stores the pool file-independent ordering
// and the settings used by DeleteEgressSafe.
func TestFaultInject0227DeleteSnapshotHelper(t *testing.T) {
	svc := newFeatureService(t)
	id := "sbx_del_10"
	sb := faultDeletePoolSandbox(t, svc, id, "e1", []string{"e2", "e1"}, LineModeManual, false)
	if sb.ID != id || sb.CustomEgressID != "e1" {
		t.Fatal("helper did not persist sandbox")
	}
	got, err := svc.Store.listLineIDs(id)
	if err != nil || !reflect.DeepEqual(got, []string{"e2", "e1"}) {
		t.Fatalf("unexpected pool: %v %v", got, err)
	}
	// Ensure helper does not depend on the working directory.
	if !filepath.IsAbs(svc.Paths.Local) {
		t.Fatalf("temp local path should be absolute: %q", svc.Paths.Local)
	}
}
