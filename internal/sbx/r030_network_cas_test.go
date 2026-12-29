package sbx

// v0.2.30 网络最小止损回归测试：
//   - 行级 SQLite CAS（独立连接/并发/旧 revision/mutation 持久化）
//   - F06 强删恢复：归档重放、非法子集、用户后改、operation 绑定、legacy 入口禁用、
//     sing-box 原 active 候选物化顺序
//   - F07 PendingKernel 由 Start 消费：成功提交 effective/last_good 并清 pending，
//     失败恢复 last_good 且置 validation_failed
//   - 订阅 fetch 失败的条件错误 marker 与独立错误 job
//
// 全部使用真实 Store/SQLite 与真实 httptest loopback；不 mock Store/TX。

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// ---------------------------------------------------------------------------
// 行级 CAS：两个独立 Store/SQLite 连接
// ---------------------------------------------------------------------------

func TestR030LineCASIndependentConnectionsAndMutation(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "state.db")
	s1, err := OpenStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Close()
	s2, err := OpenStore(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	sb := &Sandbox{ID: "cas-sb", Name: "cas", Status: StatusStopped, CreatedAt: now(), UpdatedAt: now()}
	if err := s1.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}

	// 初始提交：revision 0 -> 1，mutation 同事务落库。
	a1 := "egr-a"
	rev, changed, err := s1.CommitLineState(LineStateCommit{
		SandboxID:        sb.ID,
		ActiveEgressID:   &a1,
		EgressLabel:      "a",
		Mode:             LineModeManual,
		PoolOrder:        []string{"egr-a"},
		ExpectedRevision: 0,
		MutationID:       "mu-initial",
	})
	if err != nil || !changed || rev != 1 {
		t.Fatalf("initial commit rev=%d changed=%v err=%v", rev, changed, err)
	}
	if mu, _ := s1.Setting(lineMutationKey(sb.ID)); mu != "mu-initial" {
		t.Fatalf("mutation not persisted atomically: %q", mu)
	}

	// 旧 revision 在第二个连接上必须被拒绝，且不得覆盖当前 active。
	stale := "egr-stale"
	if _, _, err := s2.CommitLineState(LineStateCommit{
		SandboxID:        sb.ID,
		ActiveEgressID:   &stale,
		ExpectedRevision: 0,
		MutationID:       "mu-stale",
	}); !errors.Is(err, ErrLineRevisionConflict) {
		t.Fatalf("stale revision must conflict, got %v", err)
	}
	got, err := s2.GetSandbox(sb.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.CustomEgressID != "egr-a" {
		t.Fatalf("stale writer overwrote active: %q", got.CustomEgressID)
	}

	// 并发：两个独立连接都基于 revision 1 提交不同 active，恰一个获胜。
	const n = 2
	var wg sync.WaitGroup
	start := make(chan struct{})
	results := make([]error, n)
	mutations := []string{"mu-win-a", "mu-win-b"}
	egress := []string{"egr-b", "egr-c"}
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int, store *Store) {
			defer wg.Done()
			<-start
			active := egress[idx]
			_, _, results[idx] = store.CommitLineState(LineStateCommit{
				SandboxID:        sb.ID,
				ActiveEgressID:   &active,
				EgressLabel:      active,
				Mode:             LineModeManual,
				PoolOrder:        []string{active},
				ExpectedRevision: 1,
				MutationID:       mutations[idx],
			})
		}(i, map[int]*Store{0: s1, 1: s2}[i])
	}
	close(start)
	wg.Wait()

	wins, conflicts := 0, 0
	for _, e := range results {
		switch {
		case e == nil:
			wins++
		case errors.Is(e, ErrLineRevisionConflict):
			conflicts++
		default:
			t.Fatalf("unexpected concurrent commit error: %v", e)
		}
	}
	if wins != 1 || conflicts != 1 {
		t.Fatalf("expected exactly one win and one CAS conflict, wins=%d conflicts=%d errs=%v", wins, conflicts, results)
	}

	finalRev := s1.lineRevisionCounter(sb.ID)
	if finalRev != 2 {
		t.Fatalf("revision after one winning content change = %d, want 2", finalRev)
	}
	got, _ = s1.GetSandbox(sb.ID)
	if got.CustomEgressID != "egr-b" && got.CustomEgressID != "egr-c" {
		t.Fatalf("winner active not persisted: %q", got.CustomEgressID)
	}
	// 胜方 mutation 必须与 active 在同一事务写入。
	mu, _ := s1.Setting(lineMutationKey(sb.ID))
	if mu != "mu-win-a" && mu != "mu-win-b" {
		t.Fatalf("winning mutation not persisted: %q", mu)
	}
}

// ---------------------------------------------------------------------------
// F06 强删恢复：零副作用拒绝路径
// ---------------------------------------------------------------------------

func r030DeletedRecoverySetup(t *testing.T, svc *Service, delID string, sbIDs []string) (string, *EgressDeleteRecoveryRecord) {
	t.Helper()
	rid, rec := r05CreateRecovery(t, svc, delID, sbIDs)
	if err := svc.deleteEgressRow(delID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Store.GetEgress(delID); err == nil {
		t.Fatal("test setup: egress row should be deleted")
	}
	return rid, rec
}

func TestR030F06ArchivedReplayWritesNothing(t *testing.T) {
	svc := newFeatureService(t)
	ctx := context.Background()
	x := r05Egress(t, svc, "arch-x")
	a := r05Sandbox(t, svc, "r030-arch-a", x.ID, StatusStopped)
	r05AddPool(t, svc, a.ID, x.ID)
	rid, rec := r030DeletedRecoverySetup(t, svc, x.ID, []string{a.ID})

	// 全部子目标完成后归档（active key 保留 Archived 标志，archive key 为审计副本）。
	for sbID := range rec.Targets {
		if err := svc.markEgressRecoveryTargetDone(rid, sbID, svc.lineRevision(sbID)); err != nil {
			t.Fatal(err)
		}
	}
	rec, err := svc.loadEgressDeleteRecoveryRecord(rid)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.archiveEgressDeleteRecoveryIfComplete(rec); err != nil {
		t.Fatal(err)
	}

	_, err = svc.RetryEgressDeleteRecoveryByID(ctx, rid, []string{a.ID})
	if err == nil || !strings.Contains(err.Error(), "已归档") {
		t.Fatalf("archived replay must be rejected, got %v", err)
	}
	if _, gerr := svc.Store.GetEgress(x.ID); gerr == nil {
		t.Fatal("archived replay must not recreate the deleted egress row")
	}
	pool, _ := svc.Store.listLineIDs(a.ID)
	if len(pool) != 1 || pool[0] != x.ID {
		t.Fatalf("pool changed on archived replay: %v", pool)
	}
}

func TestR030F06IllegalSubsetRejectedBeforeEgressRestore(t *testing.T) {
	svc := newFeatureService(t)
	ctx := context.Background()
	x := r05Egress(t, svc, "illegal-x")
	a := r05Sandbox(t, svc, "r030-illegal-a", x.ID, StatusStopped)
	r05AddPool(t, svc, a.ID, x.ID)
	rid, _ := r030DeletedRecoverySetup(t, svc, x.ID, []string{a.ID})

	beforePool, _ := svc.Store.listLineIDs(a.ID)
	_, err := svc.RetryEgressDeleteRecoveryByID(ctx, rid, []string{"not-a-target"})
	if err == nil || !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "不在") {
		t.Fatalf("illegal subset must be ErrInvalid, got %v", err)
	}
	if _, gerr := svc.Store.GetEgress(x.ID); gerr == nil {
		t.Fatal("egress row must not be restored before target validation")
	}
	afterPool, _ := svc.Store.listLineIDs(a.ID)
	if strings.Join(beforePool, ",") != strings.Join(afterPool, ",") {
		t.Fatalf("pool mutated by illegal subset: before=%v after=%v", beforePool, afterPool)
	}
}

func TestR030F06UserPostChangeCASRejectedAndNoEgressRestore(t *testing.T) {
	svc := newFeatureService(t)
	ctx := context.Background()
	x := r05Egress(t, svc, "user-x")
	y := r05Egress(t, svc, "user-y")
	a := r05Sandbox(t, svc, "r030-user-a", x.ID, StatusStopped)
	r05AddPool(t, svc, a.ID, x.ID, y.ID)
	rid, _ := r030DeletedRecoverySetup(t, svc, x.ID, []string{a.ID})

	// 用户在强删检查点之后主动切换并移除被删节点：revision 推进、active 变为 y。
	if _, err := svc.SelectLine(ctx, a.ID, y.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := svc.removeLineMember(a.ID, x.ID); err != nil {
		t.Fatal(err)
	}
	// 不回写 LastOwnedRevision：恢复任务仍持有删除检查点的旧版本，
	// 而用户已推进 revision，重试必须 CAS 冲突。

	rep, err := svc.RetryEgressDeleteRecoveryByID(ctx, rid, []string{a.ID})
	if err == nil {
		t.Fatal("stale revision recovery must return a compensation/conflict error")
	}
	if rep == nil || rep.Conflicts != 1 {
		t.Fatalf("expected one conflict item, rep=%+v err=%v", rep, err)
	}
	if _, gerr := svc.Store.GetEgress(x.ID); gerr == nil {
		t.Fatal("stale user-change request must not restore the deleted egress row")
	}
	after, _ := svc.get(a.ID)
	if after.CustomEgressID != y.ID {
		t.Fatalf("user selection was overwritten: active=%q want %q", after.CustomEgressID, y.ID)
	}
}

func TestR030F06OperationBindingMismatchZeroWrite(t *testing.T) {
	svc := newFeatureService(t)
	ctx := context.Background()
	x := r05Egress(t, svc, "op-x")
	a := r05Sandbox(t, svc, "r030-op-a", x.ID, StatusStopped)
	r05AddPool(t, svc, a.ID, x.ID)

	snaps := map[string]*egressDeleteSnapshot{}
	sb, _ := svc.get(a.ID)
	pool, _ := svc.Store.listLineIDs(a.ID)
	snaps[a.ID] = &egressDeleteSnapshot{
		sbID: a.ID, before: sb, mode: "", pool: pool,
		active: x.ID, activeSet: true, running: false,
		beforeRevision: svc.lineRevision(a.ID), lastOwnedRevision: svc.lineRevision(a.ID),
	}
	rid, _, err := svc.createEgressDeleteRecoveryRecordForOperation(x.ID, snaps, "op-original", "job-1")
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.persistEgressDeleteRecoveryEgress(rid, x, ""); err != nil {
		t.Fatal(err)
	}
	if err := svc.deleteEgressRow(x.ID); err != nil {
		t.Fatal(err)
	}

	_, err = svc.RetryEgressDeleteRecoveryByIDForOperation(ctx, rid, []string{a.ID}, "op-wrong")
	if err == nil || !strings.Contains(err.Error(), "不一致") {
		t.Fatalf("operation mismatch must be rejected, got %v", err)
	}
	if _, gerr := svc.Store.GetEgress(x.ID); gerr == nil {
		t.Fatal("mismatched operation must not restore egress row")
	}
}

func TestR030F06LegacyEvidenceFreeEntryDisabled(t *testing.T) {
	svc := newFeatureService(t)
	ctx := context.Background()
	x := r05Egress(t, svc, "legacy-x")
	a := r05Sandbox(t, svc, "r030-legacy-a", x.ID, StatusStopped)
	r05AddPool(t, svc, a.ID, x.ID)
	if err := svc.deleteEgressRow(x.ID); err != nil {
		t.Fatal(err)
	}

	// 直接构造无 revision/operation 证据的旧版 egress 键快照（只读迁移展示）。
	legacy := egressDeleteRecoveryState{
		EgressID:  x.ID,
		UpdatedAt: now(),
		Items: map[string]egressDeleteRecoveryEntry{
			a.ID: {Pool: []string{x.ID}, Active: x.ID, Mode: ""},
		},
	}
	raw, err := json.Marshal(&legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.SetSetting(egressDeleteRecoveryKey(x.ID), string(raw)); err != nil {
		t.Fatal(err)
	}

	_, err = svc.RetryEgressDeleteRecovery(ctx, x.ID, []string{a.ID})
	if err == nil || !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "禁用") {
		t.Fatalf("legacy auto recovery must be disabled, got %v", err)
	}
	if _, gerr := svc.Store.GetEgress(x.ID); gerr == nil {
		t.Fatal("legacy entry must not recreate the deleted egress row")
	}
	// 只读快照仍可读取（迁移/导出）。
	if _, lerr := svc.loadEgressDeleteRecovery(x.ID); lerr != nil {
		t.Fatalf("legacy snapshot must remain readable: %v", lerr)
	}
}

// sing-box 待切换时：候选物化目标必须是原 active，而不是回读当前（已切到的
// 转发）配置；真正的 active 提交在候选内核验证之后由 switch 路径完成。
func TestR030F06SingboxCandidateBuiltForOriginalActive(t *testing.T) {
	svc := newFeatureService(t)
	ctx := context.Background()
	x := r05Egress(t, svc, "sb-orig-x")
	y := r05Egress(t, svc, "sb-forward-y")
	a := r05Sandbox(t, svc, "r030-sb-a", x.ID, StatusStopped)
	r05AddPool(t, svc, a.ID, x.ID, y.ID)
	if err := svc.Store.reorderLinePositions(a.ID, []string{x.ID, y.ID}); err != nil {
		t.Fatal(err)
	}
	rid, _ := r05CreateRecovery(t, svc, x.ID, []string{a.ID})

	if _, err := svc.SelectLine(ctx, a.ID, y.ID, nil); err != nil {
		t.Fatal(err)
	}
	if err := svc.removeLineMember(a.ID, x.ID); err != nil {
		t.Fatal(err)
	}
	rev := svc.lineRevision(a.ID)
	r05OwnedRevision(t, svc, rid, a.ID, func(tg *EgressDeleteRecoveryTarget) {
		tg.LastOwnedRevision = rev
	})

	running, err := svc.get(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	running.Status = StatusRunning
	if err := svc.Store.SaveSandbox(running); err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.SetSetting(kernelSettingKey(a.ID), KernelSingbox); err != nil {
		t.Fatal(err)
	}

	materialized := []string{}
	svc.materializeEgressPoolHook = func(_ *Sandbox, egressID string) error {
		materialized = append(materialized, egressID)
		return nil
	}
	var switchedTo string
	svc.applySwitchHook = func(_ context.Context, sb *Sandbox, eg *Egress, _ string, _ func(string)) (LinesReport, error) {
		switchedTo = eg.ID
		sb.CustomEgressID = eg.ID
		sb.EgressLabel = eg.EgressLabel
		if err := svc.Store.SaveSandbox(sb); err != nil {
			return LinesReport{}, err
		}
		return LinesReport{SandboxID: sb.ID, Active: eg.ID}, nil
	}
	svc.verifyEgressActiveHook = func(*Sandbox, string) error { return nil }

	rep, err := svc.RetryEgressDeleteRecoveryByID(ctx, rid, []string{a.ID})
	if err != nil {
		t.Fatalf("sing-box original-active recovery failed: %v rep=%+v", err, rep)
	}
	if len(materialized) == 0 || materialized[0] != x.ID {
		t.Fatalf("candidate pool materialization must target original active %s, got %v", x.ID, materialized)
	}
	if switchedTo != x.ID {
		t.Fatalf("switch must commit original active %s, got %q", x.ID, switchedTo)
	}
}

// ---------------------------------------------------------------------------
// F07 PendingKernel：Start 消费
// ---------------------------------------------------------------------------

func TestR030F07PendingKernelStartConsumedOnSuccess(t *testing.T) {
	svc := newFeatureService(t)
	sb := faultKernelSandbox(t, svc, false)
	if err := svc.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash); err != nil {
		t.Fatal(err)
	}
	svc.startKernelProxyHook = func(_ context.Context, _ *Sandbox, kernel string, _ func(string)) error {
		return nil
	}
	svc.guestDataPlaneProbeHook = func(_ context.Context, _ *Sandbox, spec GuestProxySpec) GuestDataPlaneResult {
		return r07VerifiedGuestResult(spec)
	}
	p001InstallHook(svc)

	if _, err := svc.SetKernel(context.Background(), sb.ID, KernelSingbox, nil); err != nil {
		t.Fatalf("stopped SetKernel must save pending without starting: %v", err)
	}
	if pk := svc.ActivePendingKernel(sb.ID); pk == nil || pk.Kernel != KernelSingbox {
		t.Fatalf("stopped SetKernel must leave active pending singbox, got %+v", pk)
	}
	if eff, _ := svc.Store.Setting(kernelEffectiveSettingKey(sb.ID)); eff != "" {
		t.Fatalf("effective kernel must not be claimed while stopped, got %q", eff)
	}

	handled, err := svc.startPendingKernelOnStart(context.Background(), sb, nil)
	if !handled || err != nil {
		t.Fatalf("pending Start consumption: handled=%v err=%v", handled, err)
	}
	if svc.ActivePendingKernel(sb.ID) != nil {
		t.Fatal("pending must be cleared after verified start")
	}
	for key, want := range map[string]string{
		kernelSettingKey(sb.ID):          KernelSingbox,
		kernelEffectiveSettingKey(sb.ID): KernelSingbox,
		kernelLastGoodSettingKey(sb.ID):  KernelSingbox,
	} {
		if got, _ := svc.Store.Setting(key); got != want {
			t.Fatalf("%s=%q want %q", key, got, want)
		}
	}
}

func TestR030F07PendingKernelStartFailureRestoresLastGoodAndFailsTerminal(t *testing.T) {
	svc := newFeatureService(t)
	sb := faultKernelSandbox(t, svc, false)
	if err := svc.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash); err != nil {
		t.Fatal(err)
	}
	var started []string
	svc.startKernelProxyHook = func(_ context.Context, _ *Sandbox, kernel string, _ func(string)) error {
		started = append(started, kernel)
		return nil
	}
	svc.guestDataPlaneProbeHook = func(_ context.Context, _ *Sandbox, _ GuestProxySpec) GuestDataPlaneResult {
		return GuestDataPlaneResult{Status: GuestDataPlaneFailed, ErrorClass: ErrClassAuth, Detail: "bad creds"}
	}
	p001InstallHook(svc)

	if _, err := svc.SetKernel(context.Background(), sb.ID, KernelSingbox, nil); err != nil {
		t.Fatal(err)
	}

	handled, err := svc.startPendingKernelOnStart(context.Background(), sb, nil)
	if !handled || err == nil {
		t.Fatalf("failed candidate must return error, handled=%v err=%v", handled, err)
	}
	if !strings.Contains(err.Error(), "数据面") {
		t.Fatalf("error should explain data-plane failure, got %v", err)
	}
	if len(started) != 2 || started[0] != KernelSingbox || started[1] != KernelClash {
		t.Fatalf("start sequence must be [singbox clash], got %v", started)
	}
	if got, _ := svc.Store.Setting(kernelSettingKey(sb.ID)); got != KernelClash {
		t.Fatalf("persisted kernel must roll back to clash, got %q", got)
	}
	if got, _ := svc.Store.Setting(kernelLastGoodSettingKey(sb.ID)); got != KernelClash {
		t.Fatalf("last_good must remain clash, got %q", got)
	}
	pk := svc.PendingKernel(sb.ID)
	if pk == nil || pk.Status != PendingKernelStatusFailed {
		t.Fatalf("pending must be terminal validation_failed, got %+v", pk)
	}
	if svc.ActivePendingKernel(sb.ID) != nil {
		t.Fatal("failed terminal pending must not be consumed as active again")
	}
}

// ---------------------------------------------------------------------------
// 订阅：fetch 失败条件 marker 与独立错误 job
// ---------------------------------------------------------------------------

func r030SaveSubscription(t *testing.T, svc *Service, sub *Subscription) {
	t.Helper()
	data, err := json.Marshal(sub)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Store.SetSetting(subscriptionKey+sub.ID, string(data)); err != nil {
		t.Fatal(err)
	}
}

func TestR030SubscriptionErrorMarkerCASAndIndependentJob(t *testing.T) {
	svc := newFeatureService(t)
	subID := "sub-cas-marker"
	r030SaveSubscription(t, svc, &Subscription{
		ID: subID, Name: "n", URL: "http://example.invalid",
		Revision: 1, LastSuccess: "success-1",
	})

	// 同 revision 条件写命中。
	ok, err := svc.Store.SetSubscriptionErrorMarker(subID, 1, "attempt-1", "fetch boom")
	if err != nil || !ok {
		t.Fatalf("conditional marker should hit at revision 1: ok=%v err=%v", ok, err)
	}
	got, err := svc.GetSubscription(subID)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastError != "fetch boom" || got.LastSuccess != "success-1" || got.Revision != 1 {
		t.Fatalf("marker write changed unexpected fields: %+v", got)
	}

	// 并发成功提交把 revision 推进到 2 并刷新 LastSuccess；旧 fetch 失败
	// marker 必须 0 行命中，且不得覆盖胜者。
	r030SaveSubscription(t, svc, &Subscription{
		ID: subID, Name: "n", URL: "http://example.invalid",
		Revision: 2, LastSuccess: "success-2", LastError: "",
	})
	ok, err = svc.Store.SetSubscriptionErrorMarker(subID, 1, "attempt-stale", "stale error")
	if err != nil || ok {
		t.Fatalf("stale revision marker must not hit: ok=%v err=%v", ok, err)
	}
	got, _ = svc.GetSubscription(subID)
	if got.Revision != 2 || got.LastSuccess != "success-2" || got.LastError != "" {
		t.Fatalf("concurrent winner overwritten by stale marker: %+v", got)
	}

	// CAS 丢失的失败事件落入独立 job 表/前缀，不写订阅节点列表。
	svc.recordSubscriptionErrorEvent(subID, 1, "fetch_error_marker_cas_lost", errors.New("fetch boom"))
	jobs, err := svc.Store.listSettings(subscriptionCommitJobPrefix)
	if err != nil {
		t.Fatal(err)
	}
	if len(jobs) == 0 {
		t.Fatal("independent subscription error job must be persisted")
	}
	var found bool
	for _, raw := range jobs {
		var job SubscriptionCommitFailureJob
		if json.Unmarshal([]byte(raw), &job) == nil &&
			job.SubscriptionID == subID && job.Phase == "fetch_error_marker_cas_lost" {
			found = true
		}
	}
	if !found {
		t.Fatalf("fetch CAS-lost job not found in %v", jobs)
	}
}

func TestR030SubscriptionFetchFailureWritesConditionalMarker(t *testing.T) {
	svc := newFeatureService(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	subID := "sub-fetch-fail"
	r030SaveSubscription(t, svc, &Subscription{
		ID: subID, Name: "n", URL: srv.URL,
		Revision: 1, LastSuccess: "success-before",
	})

	_, err := svc.RefreshSubscription(subID, false)
	if err == nil {
		t.Fatal("fetch failure must return error")
	}
	got, gerr := svc.GetSubscription(subID)
	if gerr != nil {
		t.Fatal(gerr)
	}
	if got.Revision != 1 {
		t.Fatalf("failed fetch must not advance revision, got %d", got.Revision)
	}
	if !strings.Contains(got.LastError, "500") {
		t.Fatalf("last_error should record fetch failure, got %q", got.LastError)
	}
	if got.LastSuccess != "success-before" {
		t.Fatalf("LastSuccess must be preserved, got %q", got.LastSuccess)
	}
}
