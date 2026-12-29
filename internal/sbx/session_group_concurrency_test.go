package sbx

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Independent connections are important: a mutex on one Service cannot
// protect another copy of the workbench using the same SQLite file.
func TestSessionGroupConcurrentWindows(t *testing.T) {
	a := newFeatureService(t)
	sb := newFeatureSandbox(t, a, "")
	sb.FingerprintSeed = "21112"
	if err := a.Store.SaveSandbox(sb); err != nil {
		t.Fatal(err)
	}
	open := func() *Service {
		t.Helper()
		store, err := OpenStore(filepath.Join(a.Paths.Local, "state.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		return &Service{Store: store, Paths: a.Paths}
	}
	b, holder := open(), open()
	pair := func(first, second func() error) (error, error) {
		t.Helper()
		// Allow both handlers to start while another connection owns the
		// writer reservation. The original read-then-write code would see
		// the same stale state in both windows.
		tx, err := holder.Store.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.Exec("UPDATE sandboxes SET name = name WHERE id = ?", sb.ID); err != nil {
			t.Fatal(err)
		}
		left, right := make(chan error, 1), make(chan error, 1)
		go func() { left <- first() }()
		go func() { right <- second() }()
		for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			if a.Store.db.Stats().InUse > 0 && b.Store.db.Stats().InUse > 0 {
				break
			}
		}
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		return <-left, <-right
	}
	left, right := pair(
		func() error { _, err := a.CreateSessionGroup(sb.ID, "Équipe", ""); return err },
		func() error { _, err := b.CreateSessionGroup(sb.ID, "  ÉQUIPE ", ""); return err },
	)
	groups, err := a.Store.listSessionGroups(sb.ID)
	if err != nil || len(groups) != 1 || (left == nil) == (right == nil) || !errors.Is(errors.Join(left, right), ErrInvalid) {
		t.Fatalf("duplicate group writes: %v/%v, count=%d", left, right, len(groups))
	}
	id := groups[0].ID
	left, right = pair(
		func() error { _, err := a.RenameSessionGroup(sb.ID, id, "Report", ""); return err },
		func() error { _, err := b.RenameSessionGroup(sb.ID, id, "", "#112233"); return err },
	)
	current, err := b.Store.getSessionGroup(sb.ID, id)
	if left != nil || right != nil || err != nil || current.Name != "Report" || current.Color != "#112233" {
		t.Fatalf("different field writes were lost: %v/%v, group=%+v", left, right, current)
	}
	left, right = pair(
		func() error { _, err := a.RenameSessionGroupIfName(sb.ID, id, "A", "", "Report"); return err },
		func() error { _, err := b.RenameSessionGroupIfName(sb.ID, id, "B", "", "Report"); return err },
	)
	if (left == nil) == (right == nil) || !errors.Is(errors.Join(left, right), ErrSessionGroupChanged) {
		t.Fatalf("matching revision should permit just one rename: %v/%v", left, right)
	}
	if err := b.DeleteSessionGroupIfName(sb.ID, id, "Report"); !errors.Is(err, ErrSessionGroupChanged) {
		t.Fatalf("stale delete: %v", err)
	}
	left, right = pair(func() error { return a.DeleteSessionGroup(sb.ID, id) }, func() error { return b.AssignSession(sb.ID, "demo", id) })
	links, err := open().Store.sessionLinks(sb.ID)
	if left != nil || (right != nil && !errors.Is(right, ErrInvalid)) || err != nil || len(links) != 0 {
		t.Fatalf("delete/assign writes: %v/%v, remaining links=%d", left, right, len(links))
	}
}

func TestSessionGroupValidationAndRollback(t *testing.T) {
	svc := newFeatureService(t)
	sb := newFeatureSandbox(t, svc, "")
	a, err := svc.CreateSessionGroup(sb.ID, "First", "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := svc.CreateSessionGroup(sb.ID, "Second", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{" first ", strings.Repeat("界", 49)} {
		if _, err := svc.RenameSessionGroup(sb.ID, b.ID, name, ""); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid rename accepted: %v", err)
		}
	}
	if err := svc.AssignSession(sb.ID, "demo", a.ID); err != nil {
		t.Fatal(err)
	}
	// Fail the second DELETE only, then verify the first was rolled back.
	if _, err := svc.Store.db.Exec("CREATE TEMP TRIGGER fail_group_delete BEFORE DELETE ON claude_session_groups BEGIN SELECT RAISE(ABORT,'fixture'); END"); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteSessionGroupIfName(sb.ID, a.ID, a.Name); err == nil {
		t.Fatal("expected delete failure")
	}
	links, err := svc.Store.sessionLinks(sb.ID)
	if err != nil || links["demo"] != a.ID {
		t.Fatal("failed delete lost a session link")
	}
	if _, err := svc.Store.getSessionGroup(sb.ID, a.ID); err != nil {
		t.Fatal("failed delete removed group")
	}
	if _, err := svc.Store.db.Exec("DROP TRIGGER fail_group_delete"); err != nil {
		t.Fatal(err)
	}
	if err := svc.DeleteSessionGroupIfName(sb.ID, a.ID, a.Name); err != nil {
		t.Fatal(err)
	}
}
