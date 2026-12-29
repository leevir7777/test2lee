package sbx

import "testing"

func TestSessionViewScopeAndStaleGroups(t *testing.T) {
	s := newV030Service(t)
	for _, id := range []string{"sbx_view_a", "sbx_view_b"} {
		if e := s.Store.CreateSandbox(&Sandbox{ID: id, Name: id, Status: StatusStopped, CreatedAt: now(), UpdatedAt: now()}); e != nil {
			t.Fatal(e)
		}
	}
	group, e := s.CreateSessionGroup("sbx_view_a", "Demo Group", "#ababab")
	if e != nil {
		t.Fatal(e)
	}
	input := SessionView{Filter: "archived", Grouped: true, Collapsed: []string{group.ID, group.ID, "__ungrouped__", "not-a-group"}}
	v, e := s.sessionView("sbx_view_a", &input)
	if e != nil || len(v.Collapsed) != 2 {
		t.Fatal(v, e)
	}
	other, e := s.sessionView("sbx_view_b", nil)
	if e != nil || len(other.Collapsed) != 0 || other.Filter != "active" {
		t.Fatal(other, e)
	}
	input.SortBy = "bytes"
	input.Ascending = true
	input.HideMeta = true
	input.HideEmpty = true
	input.Pinned = []string{"r34-0", "r34-1", "r34-0"}
	if _, e = s.sessionView("sbx_view_a", &input); e != nil {
		t.Fatal(e)
	}
	saved, e := s.sessionView("sbx_view_a", nil)
	if e != nil || len(saved.Pinned) != 2 || saved.Pinned[0] != "r34-0" || saved.SortBy != "bytes" || !saved.Ascending || !saved.HideMeta || !saved.HideEmpty {
		t.Fatal(saved, e)
	}
	input.Pinned = []string{"../invalid"}
	if _, e = s.sessionView("sbx_view_a", &input); e == nil {
		t.Fatal("invalid pin")
	}
	input.Pinned = nil
	input.Filter = "unknown"
	if _, e = s.sessionView("sbx_view_a", &input); e == nil {
		t.Fatal("unknown filter accepted")
	}
	if e = s.DeleteSessionGroup("sbx_view_a", group.ID); e != nil {
		t.Fatal(e)
	}
	v, e = s.sessionView("sbx_view_a", nil)
	if e != nil || len(v.Collapsed) != 1 || v.Collapsed[0] != "__ungrouped__" || v.Filter != "archived" {
		t.Fatal(v, e)
	}
}
