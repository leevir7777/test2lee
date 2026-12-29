package sbx

import (
	"slices"
	"testing"
)

func TestLimaConfirmedArmMountsRevokeAndRollback(t *testing.T) {
	s := newV030Service(t)
	const id = "share-a"
	source := func(p string) DirMount {
		return DirMount{HostPath: p, RealSource: p, SourceID: "fs:" + p, GuestPath: "/workspace/project", ReadOnly: true}
	}
	get := func(name string) ([]DirMount, []mountGrant) {
		t.Helper()
		ms, err := s.readMounts(name)
		if err != nil {
			t.Fatal(err)
		}
		gs, err := s.loadMountGrants(name)
		if err != nil {
			t.Fatal(err)
		}
		for i, m := range ms {
			if len(gs) != len(ms) || gs[i].ID == "" || m.GrantID != gs[i].ID || gs[i].RealRoot != m.HostPath || gs[i].SandboxID != name {
				t.Fatal("mismatched share and grant")
			}
		}
		return ms, gs
	}
	first := []DirMount{source("/project/A")}
	if err := s.replaceConfirmedArmMounts(id, first); err != nil {
		t.Fatal(err)
	}
	if err := s.replaceConfirmedArmMounts("share-b", []DirMount{source("/project/B")}); err != nil {
		t.Fatal(err)
	}
	second := []DirMount{source("/project/a")}
	second[0].GrantID = first[0].GrantID
	if err := s.replaceConfirmedArmMounts(id, second); err != nil {
		t.Fatal(err)
	}
	ms, gs := get(id)
	if len(gs) != 1 || gs[0].RealRoot != "/project/a" || gs[0].ID == first[0].GrantID || !slices.Equal(ms, second) {
		t.Fatal("old authorization survived a new selection")
	}
	bad := []DirMount{source("/project/C"), source("/project/D")}
	bad[1].SourceID = ""
	if err := s.replaceConfirmedArmMounts(id, bad); err == nil || bad[0].GrantID != "" {
		t.Fatal("partially authorized an invalid set")
	}
	if _, err := s.Store.db.Exec("CREATE TRIGGER fail_share_update BEFORE UPDATE ON settings WHEN OLD.key = '" + directoryGrantsSettingKey(id) + "' BEGIN SELECT RAISE(ABORT,'test'); END"); err != nil {
		t.Fatal(err)
	}
	if err := s.replaceConfirmedArmMounts(id, nil); err == nil {
		t.Fatal("write failure hidden")
	}
	got, roots := get(id)
	if !slices.Equal(ms, got) || !slices.Equal(gs, roots) {
		t.Fatal("failed write left a partial update")
	}
	if _, err := s.Store.db.Exec("DROP TRIGGER fail_share_update"); err != nil {
		t.Fatal(err)
	}
	if err := s.replaceConfirmedArmMounts(id, nil); err != nil {
		t.Fatal(err)
	}
	if ms, gs := get(id); len(ms) != 0 || len(gs) != 0 {
		t.Fatal("last share or grant survived removal")
	}
	if _, gs := get("share-b"); len(gs) != 1 {
		t.Fatal("other sandbox was affected")
	}
}
