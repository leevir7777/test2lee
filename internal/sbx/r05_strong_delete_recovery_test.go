package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func r05Egress(t *testing.T, svc *Service, name string) *Egress {
	t.Helper()
	e, err := NewEgress("", "vless://u@"+name+".example:443#"+name)
	if err != nil {
		t.Fatal(err)
	}
	e.Name, e.EgressLabel = name, name
	if err := svc.Store.CreateEgress(e); err != nil {
		t.Fatal(err)
	}
	return e
}

func r05Sandbox(t *testing.T, svc *Service, id, active string, status Status) *Sandbox {
	t.Helper()
	sb := &Sandbox{
		ID: id, Name: id, Status: status, Timezone: "Asia/Shanghai",
		CustomEgressID: active, EgressLabel: active, CreatedAt: now(), UpdatedAt: now(),
	}
	if err := svc.Store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	if active != "" {
		if err := svc.Store.addLine(id, active, 0); err != nil {
			t.Fatal(err)
		}
	}
	return sb
}

func r05AddPool(t *testing.T, svc *Service, sbID string, ids ...string) {
	t.Helper()
	for i, id := range ids {
		if err := svc.Store.addLine(sbID, id, i); err != nil {
			t.Fatal(err)
		}
	}
}

func r05CreateRecovery(t *testing.T, svc *Service, delID string, sbIDs []string) (string, *EgressDeleteRecoveryRecord) {
	t.Helper()
	snaps := map[string]*egressDeleteSnapshot{}
	for _, id := range sbIDs {
		sb, err := svc.get(id)
		if err != nil {
			t.Fatal(err)
		}
		pool, err := svc.Store.listLineIDs(id)
		if err != nil {
			t.Fatal(err)
		}
		active := sb.CustomEgressID
		mode, _ := svc.Store.lineMode(id)
		rev := svc.lineRevision(id)
		snaps[id] = &egressDeleteSnapshot{
			sbID: id, before: sb, mode: mode, pool: append([]string(nil), pool...),
			active: active, activeSet: true, running: sb.Status == StatusRunning,
			kernel: svc.kernel(sb), beforeRevision: rev, lastOwnedRevision: rev,
		}
	}
	rid, rec, err := svc.createEgressDeleteRecoveryRecord(delID, snaps)
	if err != nil {
		t.Fatal(err)
	}
	if eg, gerr := svc.Store.GetEgress(delID); gerr == nil {
		metaRaw, _ := svc.Store.Setting(egressMetaKey(delID))
		if err := svc.persistEgressDeleteRecoveryEgress(rid, eg, metaRaw); err != nil {
			t.Fatal(err)
		}
	}
	return rid, rec
}

func r05OwnedRevision(t *testing.T, svc *Service, rid, sbID string, mutate func(*EgressDeleteRecoveryTarget)) {
	t.Helper()
	if err := svc.updateEgressRecoveryTarget(rid, sbID, "forward_progress", "", mutate); err != nil {
		t.Fatal(err)
	}
}

// A original active X, B original active Y while X is only a pool member.
// Retrying only A must restore A's pool/active and leave B's persisted recovery
// untouched; B's later user edit must CAS-conflict instead of being overwritten.
func TestR05RecoveryIDSubsetCASAndOriginalActive(t *testing.T) {
	svc := newFeatureService(t)
	ctx := context.Background()
	x := r05Egress(t, svc, "x")
	y := r05Egress(t, svc, "y")
	z := r05Egress(t, svc, "z")
	a := r05Sandbox(t, svc, "r05-a", x.ID, StatusStopped)
	b := r05Sandbox(t, svc, "r05-b", y.ID, StatusStopped)
	r05AddPool(t, svc, a.ID, x.ID, y.ID)
	r05AddPool(t, svc, b.ID, x.ID, y.ID)
	// Correct original pool order for A and B.
	if err := svc.Store.reorderLinePositions(a.ID, []string{x.ID, y.ID}); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.reorderLinePositions(b.ID, []string{x.ID, y.ID}); err != nil {
		t.Fatal(err)
	}

	rid, _ := r05CreateRecovery(t, svc, x.ID, []string{a.ID, b.ID})

	// Simulate the forward strong-delete mutations that completed before the
	// final failure: A switched X->Y, then X membership was removed; B only had
	// X removed and remained active Y.
	if _, err := svc.SelectLine(ctx, a.ID, y.ID, nil); err != nil {
		t.Fatal(err)
	}
	aRev := svc.lineRevision(a.ID)
	if err := svc.removeLineMember(a.ID, x.ID); err != nil {
		t.Fatal(err)
	}
	aRev = svc.lineRevision(a.ID)
	r05OwnedRevision(t, svc, rid, a.ID, func(tg *EgressDeleteRecoveryTarget) {
		tg.LastOwnedRevision = aRev
		tg.Phase = "forward_pool_removed"
	})
	if err := svc.removeLineMember(b.ID, x.ID); err != nil {
		t.Fatal(err)
	}
	bRev := svc.lineRevision(b.ID)
	r05OwnedRevision(t, svc, rid, b.ID, func(tg *EgressDeleteRecoveryTarget) {
		tg.LastOwnedRevision = bRev
		tg.Phase = "forward_pool_removed"
	})

	// Retry only A. B must remain pending and retain its original Y active.
	rep, err := svc.RetryEgressDeleteRecoveryByID(ctx, rid, []string{a.ID})
	if err != nil {
		t.Fatalf("retry A: %v report=%+v", err, rep)
	}
	if rep.Recovered != 1 || len(rep.Items) != 1 || rep.Items[0].SandboxID != a.ID {
		t.Fatalf("unexpected A report: %+v", rep)
	}
	aAfter, _ := svc.get(a.ID)
	if aAfter.CustomEgressID != x.ID {
		t.Fatalf("A active=%s want X", aAfter.CustomEgressID)
	}
	aPool, _ := svc.Store.listLineIDs(a.ID)
	if strings.Join(aPool, ",") != strings.Join([]string{x.ID, y.ID}, ",") {
		t.Fatalf("A pool order=%v want [X Y]", aPool)
	}
	bAfter, _ := svc.get(b.ID)
	if bAfter.CustomEgressID != y.ID {
		t.Fatalf("B was switched to %s; must remain original Y", bAfter.CustomEgressID)
	}
	bPool, _ := svc.Store.listLineIDs(b.ID)
	if containsString(bPool, x.ID) {
		t.Fatalf("B was retried even though only A requested: %v", bPool)
	}
	rec, err := svc.loadEgressDeleteRecoveryRecord(rid)
	if err != nil {
		t.Fatal(err)
	}
	if !rec.Targets[a.ID].Done || rec.Targets[b.ID].Done {
		t.Fatalf("done persistence wrong: A=%v B=%v", rec.Targets[a.ID].Done, rec.Targets[b.ID].Done)
	}

	// User manually changes B from Y to Z after the owned checkpoint. Retrying
	// B must conflict and preserve Z.
	r05AddPool(t, svc, b.ID, z.ID)
	if _, err := svc.SelectLine(ctx, b.ID, z.ID, nil); err != nil {
		t.Fatal(err)
	}
	conflictRep, err := svc.RetryEgressDeleteRecoveryByID(ctx, rid, []string{b.ID})
	if err == nil {
		t.Fatalf("expected CAS conflict, got report=%+v", conflictRep)
	}
	if conflictRep.Conflicts != 1 || conflictRep.Items[0].Conflict != true {
		t.Fatalf("conflict report wrong: %+v", conflictRep)
	}
	bUser, _ := svc.get(b.ID)
	if bUser.CustomEgressID != z.ID {
		t.Fatalf("user change to Z was overwritten: %s", bUser.CustomEgressID)
	}
	rec2, _ := svc.loadEgressDeleteRecoveryRecord(rid)
	if !rec2.Targets[b.ID].Conflict || rec2.Targets[b.ID].ManualAction == "" {
		t.Fatalf("B conflict/manual action not persisted: %+v", rec2.Targets[b.ID])
	}

	// Invalid RecoveryID and illegal subset target are rejected.
	if _, err := svc.RetryEgressDeleteRecoveryByID(ctx, "edr_missing", nil); err == nil {
		t.Fatal("missing RecoveryID must be rejected")
	}
	if _, err := svc.RetryEgressDeleteRecoveryByID(ctx, rid, []string{"not-in-record"}); err == nil {
		t.Fatal("target outside RecoveryID subset must be rejected")
	}
}

func TestR05EmptyOriginalActiveIsNotSelected(t *testing.T) {
	svc := newFeatureService(t)
	ctx := context.Background()
	x := r05Egress(t, svc, "empty-active-x")
	c := r05Sandbox(t, svc, "r05-empty", "", StatusStopped)
	r05AddPool(t, svc, c.ID, x.ID)
	rid, _ := r05CreateRecovery(t, svc, x.ID, []string{c.ID})

	if err := svc.removeLineMember(c.ID, x.ID); err != nil {
		t.Fatal(err)
	}
	rev := svc.lineRevision(c.ID)
	r05OwnedRevision(t, svc, rid, c.ID, func(tg *EgressDeleteRecoveryTarget) {
		tg.LastOwnedRevision = rev
	})
	rep, err := svc.RetryEgressDeleteRecoveryByID(ctx, rid, []string{c.ID})
	if err != nil {
		t.Fatalf("empty-active retry: %v %+v", err, rep)
	}
	after, _ := svc.get(c.ID)
	if after.CustomEgressID != "" {
		t.Fatalf("original empty active must stay empty, got %s", after.CustomEgressID)
	}
	pool, _ := svc.Store.listLineIDs(c.ID)
	if !containsString(pool, x.ID) {
		t.Fatalf("pool should be restored even with empty active: %v", pool)
	}
	rec, _ := svc.loadEgressDeleteRecoveryRecord(rid)
	if !rec.Targets[c.ID].Done {
		t.Fatal("empty-active target should be done")
	}
}

func TestR05RetryRestoresDeletedEgressRowAndMeta(t *testing.T) {
	svc := newFeatureService(t)
	ctx := context.Background()
	x := r05Egress(t, svc, "r05-row-meta")
	if err := svc.saveEgressMeta(x.ID, EgressMeta{SubscriptionID: "sub-r05-row-meta"}); err != nil {
		t.Fatal(err)
	}
	sb := r05Sandbox(t, svc, "r05-row-meta-sb", x.ID, StatusStopped)
	rid, _ := r05CreateRecovery(t, svc, x.ID, []string{sb.ID})

	if err := svc.deleteEgressRow(x.ID); err != nil {
		t.Fatal(err)
	}
	if err := svc.clearEgressMeta(x.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Store.GetEgress(x.ID); err == nil {
		t.Fatal("test setup expected egress row to be deleted")
	}

	rep, err := svc.RetryEgressDeleteRecoveryByID(ctx, rid, []string{sb.ID})
	if err != nil {
		t.Fatalf("retry should restore egress row/meta and target: %v report=%+v", err, rep)
	}
	if rep.Recovered != 1 {
		t.Fatalf("unexpected recovery report: %+v", rep)
	}
	restored, err := svc.Store.GetEgress(x.ID)
	if err != nil || restored.ID != x.ID || restored.NodeLink != x.NodeLink {
		t.Fatalf("egress row not restored: %v %+v", err, restored)
	}
	if got := svc.EgressMeta(x.ID).SubscriptionID; got != "sub-r05-row-meta" {
		t.Fatalf("egress metadata not restored: %q", got)
	}
	after, _ := svc.get(sb.ID)
	if after.CustomEgressID != x.ID {
		t.Fatalf("active selection changed during row restore: %s", after.CustomEgressID)
	}
}

func TestR05PartialRuntimeFailurePersistsDegradedAndRetryable(t *testing.T) {
	svc := newFeatureService(t)
	ctx := context.Background()
	x := r05Egress(t, svc, "partial-x")
	y := r05Egress(t, svc, "partial-y")
	d := r05Sandbox(t, svc, "r05-partial", x.ID, StatusStopped)
	r05AddPool(t, svc, d.ID, x.ID, y.ID)
	rid, _ := r05CreateRecovery(t, svc, x.ID, []string{d.ID})
	failNextMaterialize := false
	svc.materializeEgressPoolHook = func(sb *Sandbox, egressID string) error {
		if failNextMaterialize {
			failNextMaterialize = false
			return errors.New("injected materialize unavailable")
		}
		return nil
	}
	svc.verifyEgressActiveHook = func(*Sandbox, string) error { return nil }
	svc.applySwitchHook = func(_ context.Context, sb *Sandbox, eg *Egress, mode string, _ func(string)) (LinesReport, error) {
		sb.CustomEgressID = eg.ID
		sb.EgressLabel = eg.EgressLabel
		if err := svc.Store.SaveSandbox(sb); err != nil {
			return LinesReport{}, err
		}
		if mode != "" {
			if err := svc.Store.SetSetting("line_mode:"+sb.ID, mode); err != nil {
				return LinesReport{}, err
			}
		}
		return LinesReport{SandboxID: sb.ID, Active: eg.ID}, nil
	}
	if _, err := svc.SelectLine(ctx, d.ID, y.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := svc.removeLineMember(d.ID, x.ID); err != nil {
		t.Fatal(err)
	}
	rev := svc.lineRevision(d.ID)
	r05OwnedRevision(t, svc, rid, d.ID, func(tg *EgressDeleteRecoveryTarget) {
		tg.LastOwnedRevision = rev
	})
	// The request is stopped during the forward delete; the recovery runtime
	// is simulated as running after the destructive checkpoint. Refresh the
	// in-memory row first: SelectLine/removeLine update the DB but not this
	// test's stale pointer.
	d, err := svc.get(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	d.Status = StatusRunning
	if err := svc.Store.SaveSandbox(d); err != nil {
		t.Fatal(err)
	}
	failNextMaterialize = true
	rep, err := svc.RetryEgressDeleteRecoveryByID(ctx, rid, []string{d.ID})
	if err == nil || rep.Degraded != 1 || rep.Items[0].Status != "degraded" {
		t.Fatalf("expected degraded persisted failure, err=%v rep=%+v", err, rep)
	}
	rec, _ := svc.loadEgressDeleteRecoveryRecord(rid)
	if rec.Targets[d.ID].Done || rec.Targets[d.ID].Phase != "runtime_pool" {
		t.Fatalf("partial target must remain unfinished: %+v", rec.Targets[d.ID])
	}

	// Second retry uses the same RecoveryID and succeeds after runtime seam recovers.
	rep2, err := svc.RetryEgressDeleteRecoveryByID(ctx, rid, []string{d.ID})
	if err != nil {
		t.Fatalf("second retry: %v %+v", err, rep2)
	}
	if rep2.Recovered != 1 {
		t.Fatalf("second retry should recover: %+v", rep2)
	}
	after, _ := svc.get(d.ID)
	if after.CustomEgressID != x.ID {
		t.Fatalf("active=%s want X", after.CustomEgressID)
	}
}

func TestR05SingboxConfigAndProcessVerificationIsReal(t *testing.T) {
	svc := newFeatureService(t)
	sb := r05Sandbox(t, svc, "r05-singbox", "", StatusRunning)
	if err := svc.Store.SetSetting("proxy_kernel:"+sb.ID, KernelSingbox); err != nil {
		t.Fatal(err)
	}
	// ProxyMaterialize is a read-only verification path; a synthetic running
	// runtime must therefore provide an explicit ports record instead of
	// relying on a probe-side allocation.
	ports, err := svc.Paths.EnsurePorts(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	// This fixture covers a native outbound. The live Windows integration
	// test covers VLESS through the required second (Xray) process.
	eg, err := NewEgress("singbox-node", "trojan://sample@singbox-node.example:443")
	if err != nil {
		t.Fatal(err)
	}
	eg.ProxyConfigJSON = `{"type":"trojan","server":"singbox-node.example","server_port":443,"password":"sample"}`
	if err := svc.Store.CreateEgress(eg); err != nil {
		t.Fatal(err)
	}
	cfgDir := svc.Paths.BrowserDir(sb.ID)
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(cfgDir, "host-singbox.json")
	config := map[string]any{
		"route":        map[string]any{"final": "proxy-out"},
		"experimental": map[string]any{"clash_api": map[string]any{"external_controller": fmt.Sprintf("127.0.0.1:%d", ports.ClashAPI), "secret": clashSecret(sb)}},
		"outbounds": []any{
			map[string]any{"tag": "proxy-out", "type": "trojan", "server": "singbox-node.example", "server_port": 443, "password": "sample"},
		},
	}
	data, _ := json.Marshal(config)
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	pidPath := filepath.Join(cfgDir, "host-singbox.pid")
	pidRecord := ProxyPIDRecord{PID: os.Getpid(), Version: 1, Role: proxyRoleSingbox, ConfigPath: configPath, ConfigSHA256: fmt.Sprintf("%x", sha256.Sum256(data)), SandboxID: sb.ID, Generation: proxyGeneration(sb)}
	pidData, _ := json.Marshal(pidRecord)
	if err := os.WriteFile(pidPath, pidData, 0o600); err != nil {
		t.Fatal(err)
	}
	oldControl := proxyControlVersion
	oldOwner := portOwnerPID
	portOwnerPID = func(port int) int { return os.Getpid() }
	t.Cleanup(func() { portOwnerPID = oldOwner })
	proxyControlVersion = func(Ports, string) (string, bool) { return "sing-box", true }
	oldClassify := proxyClassifyPIDBasic
	proxyClassifyPIDBasic = func(*ProxyPIDRecord, string) (string, string) {
		return proxyStateOwn, "test seam: real config/PID record matched"
	}
	t.Cleanup(func() {
		proxyControlVersion = oldControl
		proxyClassifyPIDBasic = oldClassify
	})

	res, err := svc.ProxyMaterialize(context.Background(), svc.proxySnapshot(sb, eg.ID))
	if err != nil {
		t.Fatalf("sing-box real config/process/control verification: %v", err)
	}
	if !res.Verified || res.SelectedOutbound != "proxy-out" || res.ExpectedServer == "" ||
		!strings.HasPrefix(res.ExpectedServer, "singbox-node.example") {
		t.Fatalf("unexpected verification result: %+v", res)
	}
	var actual map[string]any
	if err := json.Unmarshal(data, &actual); err != nil {
		t.Fatal(err)
	}
	outbounds := actual["outbounds"].([]any)
	ob := outbounds[0].(map[string]any)
	if ob["tag"] != "proxy-out" || ob["server"] != "singbox-node.example" {
		t.Fatalf("real rendered config outbound mismatch: %v", ob)
	}

	// A missing control plane must remain degraded rather than report success.
	proxyControlVersion = func(Ports, string) (string, bool) { return "", false }
	bad, err := svc.VerifyEffectiveSelection(context.Background(), svc.proxySnapshot(sb, eg.ID))
	if err == nil || bad == nil || !bad.Degraded {
		t.Fatalf("control failure must be degraded, err=%v bad=%+v", err, bad)
	}
}
