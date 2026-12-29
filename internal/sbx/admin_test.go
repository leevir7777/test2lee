package sbx

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestAdminSandboxMetaAndRename(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	fav := true
	meta, err := svc.SetSandboxMeta(sb.ID, []string{" work ", "claude", "work"}, &fav)
	if err != nil {
		t.Fatal(err)
	}
	if !meta.Favorite || len(meta.Tags) != 2 {
		t.Fatalf("meta not saved/normalized: %+v", meta)
	}
	if _, err := svc.RenameSandbox(sb.ID, strings.Repeat("长", 65)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expected invalid name, got %v", err)
	}
	if _, err := svc.RenameSandbox(sb.ID, "新名字"); err != nil {
		t.Fatal(err)
	}
	other := &Sandbox{ID: "sbx_test0002", Name: "另一个", Status: StatusStopped, CreatedAt: now(), UpdatedAt: now()}
	if err := svc.Store.CreateSandbox(other); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RenameSandbox(sb.ID, "另一个"); err == nil {
		t.Fatal("duplicate name must be rejected")
	}
	if ops := svc.Operations(); len(ops) == 0 {
		t.Fatal("rename should write an operation record")
	}
}

func TestAdminEgressSafeDeleteImportAndUsable(t *testing.T) {
	svc := newFeatureService(t)
	link := "vless://11111111-2222-3333-4444-555555555555@example.com:61012?security=reality&sni=dl.google.com&fp=chrome&pbk=PUBKEY&sid=0123&type=tcp&flow=xtls-rprx-vision#Demo"
	eg, err := svc.AddEgress("测试节点", link)
	if err != nil {
		t.Fatal(err)
	}
	sb := newFeatureSandbox(t, svc, eg.ID)
	if err := svc.DeleteEgressSafe(eg.ID, false); !errors.Is(err, ErrEgressInUse) {
		t.Fatalf("expected ErrEgressInUse, got %v", err)
	}
	refs, err := svc.EgressReferences(eg.ID)
	if err != nil || len(refs) != 1 {
		t.Fatalf("refs=%v err=%v", refs, err)
	}
	dis := true
	if _, err := svc.SetEgressMeta(eg.ID, []string{"a"}, "", &dis); !errors.Is(err, ErrEgressInUse) {
		t.Fatalf("disabling active egress must be refused, got %v", err)
	}
	// Clear the active line (simulating a stopped sandbox that switched away).
	stored, _ := svc.Store.GetSandbox(sb.ID)
	stored.CustomEgressID, stored.EgressLabel = "", ""
	if err := svc.Store.SaveSandbox(stored); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SetEgressMeta(eg.ID, []string{"a"}, "", &dis); err != nil {
		t.Fatal(err)
	}
	if err := svc.EgressUsable(eg.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("disabled egress must be unusable, got %v", err)
	}
	dis = false
	if _, err := svc.SetEgressMeta(eg.ID, nil, "2020-01-01", &dis); err != nil {
		t.Fatal(err)
	}
	if err := svc.EgressUsable(eg.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("expired egress must be unusable, got %v", err)
	}
	dis = false
	if _, err := svc.SetEgressMeta(eg.ID, nil, time.Now().Add(48*time.Hour).Format("2006-01-02"), &dis); err != nil {
		t.Fatal(err)
	}
	if err := svc.EgressUsable(eg.ID); err != nil {
		t.Fatalf("enabled egress should be usable: %v", err)
	}

	content := link + "\n" + link + "\nnot-a-node\ntrojan://pass@example.org:443?sni=example.org#Trojan-Demo\n"
	preview, err := svc.ImportEgresses("批量", content, false)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Valid != 1 || preview.Duplicate != 2 || preview.Invalid != 1 || preview.Saved != 0 {
		t.Fatalf("unexpected preview report: %+v", preview)
	}
	saved, err := svc.ImportEgresses("批量", content, true)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Saved != 1 {
		t.Fatalf("expected 2 saved nodes, got %+v", saved)
	}
	views, err := svc.ListEgressViews()
	if err != nil || len(views) < 2 {
		t.Fatalf("views=%d err=%v", len(views), err)
	}
	if err := svc.DeleteEgressSafe(eg.ID, true); err != nil {
		t.Fatalf("forced delete should succeed: %v", err)
	}
	_ = sb
}

func TestAdminNotificationsOpsAndPrefs(t *testing.T) {
	svc := newFeatureService(t)
	n := svc.AddNotice("warn", "线路失败", "节点超时", "sbx1")
	if svc.UnreadNoticeCount() != 1 {
		t.Fatalf("unread=%d", svc.UnreadNoticeCount())
	}
	svc.MarkNoticeRead(n.ID)
	if svc.UnreadNoticeCount() != 0 {
		t.Fatal("notice should be read")
	}
	id := svc.BeginOp("start", "sbx1", "启动沙箱")
	svc.FinishOp(id, errors.New("boom"), "")
	ops := svc.Operations()
	if len(ops) != 1 || ops[0].Status != "failed" {
		t.Fatalf("ops=%+v", ops)
	}
	if _, err := svc.UpdatePrefs(Prefs{Language: "fr-FR", DefaultTimezone: "Asia/Tokyo", DefaultLocale: "en_US.UTF-8", CloseBehavior: "ask"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unsupported language must fail, got %v", err)
	}
	if _, err := svc.UpdatePrefs(Prefs{Language: "zh-CN", DefaultTimezone: "bad zone", DefaultLocale: "en_US.UTF-8", CloseBehavior: "ask"}); err == nil {
		t.Fatal("invalid timezone must fail")
	}
	view, err := svc.UpdatePrefs(Prefs{Language: "en-US", Theme: "system", DefaultTimezone: "Asia/Tokyo", DefaultLocale: "en_US.UTF-8", CloseBehavior: "exit"})
	if err != nil || view.Prefs.Language != "en-US" || view.Prefs.DefaultTimezone != "Asia/Tokyo" {
		t.Fatalf("view=%+v err=%v", view, err)
	}
}

func TestAdminUpdateHelpers(t *testing.T) {
	if !versionNewer("0.2.20", "0.2.19") || versionNewer("0.2.19", "0.2.19") || versionNewer("0.2.18", "0.2.19") {
		t.Fatal("versionNewer mismatch")
	}
	if normalizeVersion("v0.2.19") != "0.2.19" {
		t.Fatal("normalizeVersion mismatch")
	}
	if got := quotePS("a'b"); got != "'a''b'" {
		t.Fatalf("quotePS=%s", got)
	}
}

func TestAdminTaskAndProjectStore(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	if err := svc.Store.SetSetting("ai_tasks", "[]"); err != nil {
		t.Fatal(err)
	}
	if got := svc.ListTasks(sb.ID, false); len(got) != 0 {
		t.Fatalf("tasks=%v", got)
	}
	if projects := svc.ListProjects(sb.ID); len(projects) != 0 {
		t.Fatalf("projects=%v", projects)
	}
	if _, err := svc.GetTask("task_missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected not found, got %v", err)
	}
}

func TestParseCandidatesYAMLBase64AndSubscriptionReconcile(t *testing.T) {
	yamlDoc := `proxies:
- name: Y1
  type: socks5
  server: 1.1.1.1
  port: 1080
- name: Y2
  type: http
  server: 2.2.2.2
  port: 8080
`
	cands, err := parseCandidates(yamlDoc)
	if err != nil || len(cands) != 2 || cands[0].Name != "Y1" || cands[1].Name != "Y2" {
		t.Fatalf("yaml parse: %+v err=%v", cands, err)
	}
	if _, err := parseCandidates("# only comments\n# second"); err == nil {
		t.Fatal("comment-only content must return an error, not empty list")
	}
	b64 := base64.StdEncoding.EncodeToString([]byte("trojan://pass@example.org:443?sni=example.org#B64-A"))
	cands, err = parseCandidates(b64)
	if err != nil || len(cands) != 1 || !cands[0].OK || cands[0].Name != "B64-A" {
		t.Fatalf("base64 parse: %+v err=%v", cands, err)
	}

	svc := newFeatureService(t)
	manual, err := svc.AddEgress("手工节点", "trojan://pass@example.net:443?sni=example.net#Manual")
	if err != nil {
		t.Fatal(err)
	}
	sub := Subscription{ID: NewID(), Name: "SubA", URL: "https://example.invalid/sub", EgressIDs: []string{}}
	first := yamlDoc
	body1 := []byte(first)
	diff, err := svc.applySubscriptionBody(&sub, body1, false)
	if err != nil || diff.Added != 2 || sub.NodeCount != 2 {
		t.Fatalf("first apply: diff=%+v sub=%+v err=%v", diff, sub, err)
	}
	oldIDs := append([]string{}, sub.EgressIDs...)
	// Next sync drops Y2 and renames Y1; results must be replaced, not appended.
	yamlDoc2 := `proxies:
- name: Y1-new
  type: socks5
  server: 1.1.1.1
  port: 1080
`
	diff2, err := svc.applySubscriptionBody(&sub, []byte(yamlDoc2), false)
	if err != nil || diff2.Removed != 1 || diff2.Updated != 1 || len(sub.EgressIDs) != 1 {
		t.Fatalf("second apply: diff=%+v ids=%v err=%v", diff2, sub.EgressIDs, err)
	}
	if sub.EgressIDs[0] != oldIDs[0] {
		t.Fatalf("existing node should keep id on rename: old=%v new=%v", oldIDs, sub.EgressIDs)
	}
	// Manual node must remain untouched and not be hijacked.
	g, _ := svc.Store.GetEgress(manual.ID)
	if g == nil || g.Name != "手工节点" {
		t.Fatalf("manual node was overwritten: %+v", g)
	}
	// Empty/comment-only refresh must fail and keep previous subscription ids.
	prev := append([]string{}, sub.EgressIDs...)
	if _, err := svc.applySubscriptionBody(&sub, []byte("# empty"), false); err == nil {
		t.Fatal("empty subscription content must fail")
	}
	if len(sub.EgressIDs) != len(prev) {
		t.Fatalf("failed refresh changed subscription ids: %v -> %v", prev, sub.EgressIDs)
	}
}

func TestOpsJournalConcurrencyAndReconcile(t *testing.T) {
	svc := newFeatureService(t)
	done := make(chan struct{})
	for i := 0; i < 12; i++ {
		go func() {
			id := svc.BeginOp("test", "x", "并发操作")
			svc.FinishOp(id, nil, "ok")
			done <- struct{}{}
		}()
	}
	for i := 0; i < 12; i++ {
		<-done
	}
	if got := len(svc.Operations()); got != 12 {
		t.Fatalf("concurrent ops lost: got %d want 12", got)
	}
	stale := svc.BeginOp("stale", "x", "上次残留")
	if stale == "" {
		t.Fatal("begin failed")
	}
	svc.ReconcileOps()
	found := false
	for _, op := range svc.Operations() {
		if op.Title == "上次残留" {
			found = true
			if op.Status != "failed" || op.Error == "" {
				t.Fatalf("stale running op not reconciled: %+v", op)
			}
		}
	}
	if !found {
		t.Fatal("stale op missing")
	}
}
