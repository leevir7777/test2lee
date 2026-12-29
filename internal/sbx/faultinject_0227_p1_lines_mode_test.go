package sbx

import (
	"errors"
	"strings"
	"testing"
)

// P1-7: when the active line is removed and the DB delete fails, the
// compensation switch-back must restore the ORIGINAL mode (auto here), not
// force manual.
func TestFaultInject0227RemoveLineDeleteFailureKeepsAutoMode(t *testing.T) {
	svc := newFeatureService(t)
	del := faultInjectCreateEgress(t, svc, "rm-del", "trojan://rmd@example.com:443#d", "")
	alt := faultInjectCreateEgress(t, svc, "rm-alt", "trojan://rma@example.com:443#a", "")
	sb := faultDeletePoolSandbox(t, svc, "sbx_rm_01", del.ID, []string{del.ID, alt.ID}, LineModeAuto, false)

	svc.removeLineHook = func(sandboxID, egressID string) error {
		if egressID == del.ID {
			return errors.New("injected remove failure")
		}
		return svc.Store.removeLine(sandboxID, egressID)
	}

	_, err := svc.RemoveLine(sb.ID, del.ID)
	if err == nil {
		t.Fatal("expected remove failure")
	}
	faultAssertPool(t, svc, sb.ID, []string{del.ID, alt.ID})
	faultAssertActive(t, svc, sb.ID, del.ID)
	faultAssertMode(t, svc, sb.ID, LineModeAuto)
}

// P1-7: refreshPool failure after a successful membership delete must re-add
// the member and switch the active selection back while preserving auto
// mode. The old hard-coded manual compensation is the regression this pins.
func TestFaultInject0227RemoveLineRefreshFailureKeepsAutoMode(t *testing.T) {
	svc := newFeatureService(t)
	del := faultInjectCreateEgress(t, svc, "rm-del2", "trojan://rmd2@example.com:443#d", "")
	alt := faultInjectCreateEgress(t, svc, "rm-alt2", "trojan://rma2@example.com:443#a", "")
	sb := faultDeletePoolSandbox(t, svc, "sbx_rm_02", del.ID, []string{del.ID, alt.ID}, LineModeAuto, false)

	svc.refreshPoolHook = func(_ *Sandbox) error {
		return errors.New("injected refresh failure")
	}

	_, err := svc.RemoveLine(sb.ID, del.ID)
	if err == nil || !strings.Contains(err.Error(), "injected refresh failure") {
		t.Fatalf("expected original refresh failure after compensation, got %v", err)
	}
	// Member restored at original position 0.
	faultAssertPool(t, svc, sb.ID, []string{del.ID, alt.ID})
	faultAssertActive(t, svc, sb.ID, del.ID)
	faultAssertMode(t, svc, sb.ID, LineModeAuto)
}

// When the active line is not the removed one, a refresh failure only needs
// membership restoration (no switch); mode must still be untouched.
func TestFaultInject0227RemoveLineRefreshFailureNoSwitchKeepsMode(t *testing.T) {
	svc := newFeatureService(t)
	del := faultInjectCreateEgress(t, svc, "rm-del3", "trojan://rmd3@example.com:443#d", "")
	alt := faultInjectCreateEgress(t, svc, "rm-alt3", "trojan://rma3@example.com:443#a", "")
	// alt is active and first; del is a non-active member.
	sb := faultDeletePoolSandbox(t, svc, "sbx_rm_03", alt.ID, []string{alt.ID, del.ID}, LineModeManual, false)

	svc.refreshPoolHook = func(_ *Sandbox) error {
		return errors.New("injected refresh failure")
	}

	_, err := svc.RemoveLine(sb.ID, del.ID)
	if err == nil {
		t.Fatal("expected refresh failure")
	}
	faultAssertPool(t, svc, sb.ID, []string{alt.ID, del.ID})
	faultAssertActive(t, svc, sb.ID, alt.ID)
	faultAssertMode(t, svc, sb.ID, LineModeManual)
}

// Baseline: a successful removal drops the member and keeps the selection.
func TestFaultInject0227RemoveLineSuccessDropsMember(t *testing.T) {
	svc := newFeatureService(t)
	del := faultInjectCreateEgress(t, svc, "rm-del4", "trojan://rmd4@example.com:443#d", "")
	alt := faultInjectCreateEgress(t, svc, "rm-alt4", "trojan://rma4@example.com:443#a", "")
	sb := faultDeletePoolSandbox(t, svc, "sbx_rm_04", alt.ID, []string{alt.ID, del.ID}, LineModeAuto, false)

	if _, err := svc.RemoveLine(sb.ID, del.ID); err != nil {
		t.Fatalf("RemoveLine: %v", err)
	}
	faultAssertPool(t, svc, sb.ID, []string{alt.ID})
	faultAssertActive(t, svc, sb.ID, alt.ID)
}
