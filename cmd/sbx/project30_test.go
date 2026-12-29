package main

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/sbx"
)

func TestProjectsCLI30Rebind(t *testing.T) {
	dir := t.TempDir()
	store, err := sbx.OpenStore(filepath.Join(dir, "project.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	svc := &sbx.Service{Store: store, Paths: sbx.Paths{Local: dir, Roaming: dir}}
	sb := &sbx.Sandbox{ID: "sbx_isolated30", Name: "project30", Status: sbx.StatusStopped}
	if err := store.CreateSandbox(sb); err != nil {
		t.Fatal(err)
	}
	p, err := svc.CreateProject(t.Context(), sb.ID, "old", "/workspace/old", "preserved")
	if err != nil {
		t.Fatal(err)
	}
	if err := runProjectsCLI(t.Context(), svc, []string{"rebind", p.ID, "/workspace/new", "--from", "/workspace/previous"}); !errors.Is(err, sbx.ErrProjectChanged) {
		t.Fatal("missing old-path conflict", err)
	}
	if err := runProjectsCLI(t.Context(), svc, []string{"rebind", p.ID, "/workspace/new"}); !errors.Is(err, sbx.ErrInvalid) {
		t.Fatal("stopped relink attempted", err)
	}
	if err := runProjectsCLI(t.Context(), svc, []string{"rebind", p.ID, "/workspace/new", "--bad"}); err == nil {
		t.Fatal("invalid flag accepted")
	}
	if items := svc.ListProjects(sb.ID); len(items) != 1 || items[0].ID != p.ID || items[0].GuestPath != p.GuestPath {
		t.Fatal("refusal changed the record")
	}
}
