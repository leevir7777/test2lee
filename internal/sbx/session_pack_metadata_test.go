package sbx

import "testing"

func TestRestorePackMetadataIdempotentAndNonDestructive(t *testing.T) {
	svc := newFeatureService(t)
	newFeatureSandbox(t, svc, "egr_1")
	const sbID = "sbx_test0001"
	entries := []SessionPackEntry{
		{SessionID: "s1", Title: "包内标题", Group: "前端项目", Archived: false},
		{SessionID: "s2", Title: "归档会话", Group: "后端项目", Archived: true},
	}
	// First import: fills title/archive and creates groups + links.
	if err := svc.RestorePackMetadata(sbID, entries, map[string]bool{"s1": true, "s2": true}); err != nil {
		t.Fatal(err)
	}
	meta := svc.loadSessionMeta(sbID)
	if meta["s1"].Title != "包内标题" || meta["s2"].Archived != true || meta["s2"].Title != "归档会话" {
		t.Fatalf("metadata not restored: %+v", meta)
	}
	links, err := svc.Store.sessionLinks(sbID)
	if err != nil {
		t.Fatal(err)
	}
	if links["s1"] == "" || links["s2"] == "" {
		t.Fatalf("group links missing: %+v", links)
	}

	// Idempotent: second restore must not duplicate groups.
	groupsBefore, _ := svc.Store.listSessionGroups(sbID)
	if err := svc.RestorePackMetadata(sbID, entries, map[string]bool{"s1": true, "s2": true}); err != nil {
		t.Fatal(err)
	}
	groupsAfter, _ := svc.Store.listSessionGroups(sbID)
	if len(groupsAfter) != len(groupsBefore) {
		t.Fatalf("duplicate groups created: before=%d after=%d", len(groupsBefore), len(groupsAfter))
	}

	// User rename must survive a re-import of the same pack.
	if err := svc.RenameSession(sbID, "s1", "我改过的名字"); err != nil {
		t.Fatal(err)
	}
	if err := svc.RestorePackMetadata(sbID, entries, map[string]bool{"s1": true}); err != nil {
		t.Fatal(err)
	}
	meta2 := svc.loadSessionMeta(sbID)
	if meta2["s1"].Title != "我改过的名字" {
		t.Fatalf("user title overwritten by pack: %q", meta2["s1"].Title)
	}

	// Conflict/existing session must be skipped entirely (onlyNew nil entry).
	if err := svc.RestorePackMetadata(sbID, []SessionPackEntry{{SessionID: "s2", Title: "不应覆盖", Archived: false}}, nil); err != nil {
		t.Fatal(err)
	}
	meta3 := svc.loadSessionMeta(sbID)
	if meta3["s2"].Title == "不应覆盖" {
		t.Fatal("metadata for a non-new (conflict) session must not be overwritten")
	}
}

func TestMergePackSessionMetaPure(t *testing.T) {
	local := sessionMeta{Title: "用户标题"}
	got := mergePackSessionMeta(local, SessionPackEntry{Title: "包标题", Archived: true})
	if got.Title != "用户标题" || !got.Archived {
		t.Fatalf("existing title should win and archived should apply: %+v", got)
	}
	fresh := mergePackSessionMeta(sessionMeta{}, SessionPackEntry{Title: "包标题"})
	if fresh.Title != "包标题" {
		t.Fatalf("empty title should fill from pack: %+v", fresh)
	}
	// Pack archived=false must not un-archive.
	archived := mergePackSessionMeta(sessionMeta{Archived: true}, SessionPackEntry{Archived: false})
	if !archived.Archived {
		t.Fatal("explicit local archive must not be cleared by pack false")
	}
}
