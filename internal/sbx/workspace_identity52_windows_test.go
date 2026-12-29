//go:build windows

package sbx

import (
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkspace52StaleRegistration(t *testing.T) {
	s, sb, rows := taskGuestFixture51(t)
	r := s.runtime
	ctx := t.Context()
	p, err := r.registeredPlacement(sb)
	r34must(t, err)
	r34must(t, r.saveWSLPlacement(sb.ID, p))
	project := Project{ID: "p", SandboxID: sb.ID, GuestPath: "/workspace/projects/fixture"}
	r34must(t, s.saveProjects([]Project{project}))
	(*rows)[0].RegistrationID = "replacement"
	refuse := func(_ *Sandbox, _ string) (string, error) {
		t.Fatal("entered a replacement guest")
		return "", ErrInvalid
	}
	r.scriptFn, r.rootExecFn = refuse, refuse
	denied := func(action string, e error) {
		t.Helper()
		if e == nil || !strings.Contains(e.Error(), "WSL") {
			t.Fatalf("%s did not refuse on registration mismatch: %v", action, e)
		}
	}
	_, err = s.ListGuestFiles(ctx, sb.ID, "/workspace")
	denied("list", err)
	_, err = s.ReadGuestFile(ctx, sb.ID, "/workspace/file")
	denied("read", err)
	_, err = s.HostPathFor(ctx, sb.ID, "/workspace")
	denied("UNC", err)
	_, err = s.OpenHostEditor(ctx, sb.ID, project.GuestPath)
	denied("editor", err)
	_, err = s.CreateProject(ctx, sb.ID, "unbound", "/workspace/new", "")
	denied("create", err)
	_, err = s.RebindProject(ctx, project.ID, project.GuestPath, "/workspace/new")
	denied("relink", err)
	_, err = s.OpenProject(ctx, project.ID)
	denied("open", err)
	denied("delete", s.DeleteProject(ctx, project.ID, true))
	if all := s.loadProjects(); len(all) != 1 || all[0] != project {
		t.Fatal("refusal modified catalog")
	}
	denied("terminal", s.OpenTerminal(ctx, sb.ID, project.GuestPath))
	denied("Claude terminal", s.OpenClaudeCodeTerminal(ctx, sb.ID, nil))
	for _, claude := range []bool{false, true} {
		denied("CLI alias", s.EnterWorkspace(ctx, sb.Name, project.GuestPath, false, claude, nil, nil, io.Discard, io.Discard))
	}
	_, err = s.Sessions(sb.ID, true)
	denied("sessions", err)
	_, err = s.SearchSessions(sb.Name, "fixture", true)
	denied("search", err)
	_, err = s.ViewSession(ctx, sb.ID, "fixture", "")
	denied("view", err)
	_, err = s.ContinueSession(ctx, sb.ID, "fixture", "no execution", "")
	denied("continue", err)
	_, err = s.DeleteSession(ctx, sb.ID, "fixture")
	denied("delete session", err)
	_, err = s.ExportSessions(sb.ID, []string{"fixture"})
	denied("export", err)
	dir := s.Paths.SessionPacksDir()
	file := filepath.Join(dir, "fixture.tar.gz")
	writeR3112PackArchive(t, file)
	pack := SessionPack{ID: "fixture", Path: file, SandboxID: sb.ID, Entries: []SessionPackEntry{{SessionID: "aaa", Project: "proj", Path: guestClaudeProjects + "/proj/aaa.jsonl"}, {SessionID: "bbb", Project: "proj", Path: guestClaudeProjects + "/proj/bbb.jsonl"}}}
	r34must(t, writePackManifest(dir, pack))
	prev := uploadToGuestFn
	t.Cleanup(func() { uploadToGuestFn = prev })
	uploadToGuestFn = func(_, _, _ string) error { t.Fatal("uploaded to unverified WSL"); return ErrInvalid }
	_, err = s.ImportSessions(sb.ID, file)
	denied("import", err)
	sb.Status = StatusStopped
	r34must(t, s.Store.SaveSandbox(sb))
	_, err = s.HostPathFor(ctx, sb.ID, project.GuestPath)
	denied("stopped UNC", err)
	denied("auto-start", s.EnterWorkspace(ctx, sb.ID, "", true, false, nil, nil, io.Discard, io.Discard))
}

func TestWorkspace52LegacyOwnerChange(t *testing.T) {
	s, sb, rows := taskGuestFixture51(t)
	s.runtime.scriptFn = func(_ *Sandbox, _ string) (string, error) {
		(*rows)[0].RegistrationID = "other"
		return "file 4\ntest", nil
	}
	if data, e := s.ReadGuestFile(t.Context(), sb.ID, "/workspace/item"); !errors.Is(e, ErrInvalid) || data != "" {
		t.Fatal("accepted results from changed legacy registration")
	}
	(*rows)[0].RegistrationID = "first"
	s.runtime.scriptFn = func(_ *Sandbox, _ string) (string, error) { return "file 4\ntest", nil }
	if data, e := s.ReadGuestFile(t.Context(), sb.ID, "/workspace/item"); e != nil || data != "test" {
		t.Fatal("valid legacy guest did not recover", e)
	}
}

func TestWorkspace52OfflineSession(t *testing.T) {
	s, sb, _ := taskGuestFixture51(t)
	ctx := t.Context()
	s.runtime.scriptFn = func(_ *Sandbox, _ string) (string, error) {
		return "proj\x1ffix\x1f1234\x1f66\x1f" + guestClaudeProjects + "/proj/fix.jsonl\x1f\n", nil
	}
	s.runtime.guestContextFn = func(_ context.Context, _ *Sandbox, user, script string) (string, error) {
		if user != "root" || !strings.Contains(script, "tail -c") {
			t.Fatal("unexpected live command")
		}
		return `{"type":"user","message":{"content":"synthetic"}}`, nil
	}
	if tr, e := s.ViewSession(ctx, sb.ID, "fix", ""); e != nil || tr.Offline {
		t.Fatal("live fixture", e)
	}
	s.runtime.runningFn = func(string) (bool, error) { return false, nil }
	s.runtime.scriptFn = func(*Sandbox, string) (string, error) { t.Fatal("stopped guest accessed"); return "", ErrInvalid }
	s.runtime.rootExecFn = s.runtime.scriptFn
	s.runtime.guestContextFn = func(context.Context, *Sandbox, string, string) (string, error) {
		t.Fatal("stopped guest script")
		return "", ErrInvalid
	}
	if tr, e := s.ViewSession(ctx, sb.ID, "fix", ""); e != nil || !tr.Offline {
		t.Fatal("offline cache", e)
	}
	if v, e := s.SearchSessions(sb.ID, "fix", false); e != nil || !v.Stale || v.Running || len(v.Sessions) != 1 {
		t.Fatal("offline index", e)
	}
	if _, e := s.ContinueSession(ctx, sb.ID, "fix", "no execution", ""); !errors.Is(e, ErrInvalid) {
		t.Fatal("continued offline")
	}
}
