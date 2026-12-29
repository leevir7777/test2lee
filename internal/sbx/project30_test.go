package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func project30Fixture(t *testing.T) (*Service, *Sandbox) {
	t.Helper()
	s, sb := recovery28Service(t)
	sb.Status = StatusRunning
	if err := s.Store.SaveSandbox(sb); err != nil {
		t.Fatal(err)
	}
	s.runtime.runningFn = func(string) (bool, error) { return true, nil }
	s.runtime.rootExecFn = func(*Sandbox, string) (string, error) { return "", errors.New("unexpected privileged command") }
	s.runtime.scriptFn = func(*Sandbox, string) (string, error) { return "", errors.New("unexpected legacy guest command") }
	return s, sb
}

func TestProject30StaleRuntime(t *testing.T) {
	for _, action := range []string{"create", "cancel", "delete"} {
		t.Run(action, func(t *testing.T) {
			s, sb := project30Fixture(t)
			count := 0
			s.runtime.runningFn = func(string) (bool, error) { return false, nil }
			s.runtime.scriptFn = func(*Sandbox, string) (string, error) { count++; return "/workspace/projects/test", nil }
			s.runtime.rootExecFn = func(*Sandbox, string) (string, error) { count++; return "", nil }
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if action == "cancel" {
				cancel()
			}
			var err error
			if action == "delete" {
				p := Project{ID: "p", SandboxID: sb.ID, GuestPath: "/workspace/projects/test"}
				if err := s.saveProjects([]Project{p}); err != nil {
					t.Fatal(err)
				}
				err = s.DeleteProject(ctx, p.ID, true)
				if len(s.loadProjects()) != 1 {
					t.Fatal("lost project after a stopped delete")
				}
			} else {
				_, err = s.CreateProject(ctx, sb.ID, "test", "/workspace/projects/test", "")
				if len(s.loadProjects()) != 0 {
					t.Fatal("saved project when unavailable")
				}
			}
			if count != 0 || err == nil || action == "cancel" && !errors.Is(err, context.Canceled) {
				t.Fatalf("action=%s guest=%d err=%v", action, count, err)
			}
		})
	}
}

func TestProject30InvalidRootAndCatalog(t *testing.T) {
	s, sb := project30Fixture(t)
	sb.Status = StatusStopped
	if err := s.Store.SaveSandbox(sb); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateProject(t.Context(), sb.ID, "root", "/workspace/./", ""); err == nil {
		t.Error("accepted a workspace root alias")
	}
	if err := s.Store.SetSetting(projectsKey, "[{"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateProject(t.Context(), sb.ID, "test", "/workspace/projects/test", ""); err == nil {
		t.Error("overwrote a damaged project catalog")
	}
	if raw, err := s.Store.Setting(projectsKey); err != nil || raw != "[{" {
		t.Fatal("invalid catalog was changed")
	}
}

func TestProject30FilePageFields(t *testing.T) {
	raw, err := os.ReadFile("web/admin.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "f.is_dir") || !strings.Contains(string(raw), "f.bytes") {
		t.Fatal("guest file browser cannot display API directories and sizes")
	}
}

func TestProject30UnrepresentableUNC(t *testing.T) {
	s, sb := project30Fixture(t)
	s.runtime.scriptFn = func(*Sandbox, string) (string, error) { return "/workspace/item", nil }
	for _, p := range []string{"/workspace/item.", "/workspace/item ", "/workspace/demo. /src", "/workspace/d\tet", "/workspace/CON.txt"} {
		if win, err := s.hostPathFor(t.Context(), sb.ID, p, true); err == nil || win != "" {
			t.Errorf("ambiguous editor path accepted %q", p)
		}
	}
}

func TestProject30RebindHTTP(t *testing.T) {
	s, sb := project30Fixture(t)
	p := Project{ID: "p", GuestPath: "/workspace/old", Name: "Old", SandboxID: sb.ID, Description: "kept", Pinned: true, LastOpenedAt: "before"}
	q := Project{ID: "q", GuestPath: "/workspace/busy", Name: "Other", SandboxID: sb.ID}
	if err := s.saveProjects([]Project{p, q}); err != nil {
		t.Fatal(err)
	}
	s.runtime.scriptFn = nil
	calls := 0
	s.runtime.guestContextFn = func(ctx context.Context, _ *Sandbox, user, script string) (string, error) {
		calls++
		if _, ok := ctx.Deadline(); !ok || user != WorkspaceUser || !strings.Contains(script, `[ "$PWD" = "$dir" ]`) || strings.Contains(script, "mkdir") || strings.Contains(script, "rm --") || strings.Contains(script, "mv ") {
			t.Fatal("relink attempted a physical mutation or unbounded lookup")
		}
		if strings.Contains(script, "/missing") {
			return "", errors.New("missing")
		}
		return "", nil
	}
	mux := http.NewServeMux()
	NewServer(s).registerAdminRoutes(mux)
	invoke := func(action, body string, want int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/api/projects/p/"+action, strings.NewReader(body))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s: %d %s", action, w.Code, w.Body.String())
		}
	}
	invoke("rebind", `{"guest_path":"/workspace/new"}`, 400)
	invoke("rebind", `{"expected_path":"/workspace/old","guest_path":"/workspace"}`, 400)
	invoke("rebind", `{"expected_path":"/workspace/old","guest_path":"/workspace/new","sandbox_id":"other"}`, 400)
	invoke("rebind", `{"expected_path":"/workspace/wrong","guest_path":"/workspace/new"}`, 409)
	if calls != 0 {
		t.Fatal("malformed or stale change queried the guest")
	}
	invoke("rebind", `{"expected_path":"/workspace/old","guest_path":"/workspace/missing"}`, 400)
	invoke("rebind", `{"expected_path":"/workspace/old","guest_path":"/workspace/busy"}`, 400)
	if err := s.saveTasksLocked([]AITask{{ID: "active", Status: "running", ProjectID: p.ID, SandboxID: sb.ID}}); err != nil {
		t.Fatal(err)
	}
	invoke("rebind", `{"expected_path":"/workspace/old","guest_path":"/workspace/new"}`, 400)
	if err := s.saveTasksLocked([]AITask{}); err != nil {
		t.Fatal(err)
	}
	invoke("rebind", `{"expected_path":"/workspace/old","guest_path":"/workspace/new"}`, 200)
	invoke("rebind", `{"expected_path":"/workspace/old","guest_path":"/workspace/overwrite"}`, 409)
	updated, err := s.currentProject(p.ID)
	if err != nil || updated.GuestPath != "/workspace/new" || updated.Description != p.Description || updated.SandboxID != p.SandboxID || updated.LastOpenedAt != p.LastOpenedAt || !updated.Pinned {
		t.Fatal("metadata or selection changed", err)
	}
	invoke("update", `{"pinned":false}`, 200)
	after, _ := s.currentProject(p.ID)
	if after.Pinned || after.Description != p.Description || after.Name != p.Name || after.GuestPath != updated.GuestPath {
		t.Fatal("pin operation overwrote target or other metadata")
	}
	if len(s.loadProjects()) != 2 {
		t.Fatal("project lost")
	}
}

func TestProject30ConcurrentEdit(t *testing.T) {
	s, sb := project30Fixture(t)
	old := Project{ID: "p", Name: "old", GuestPath: "/workspace/old", SandboxID: sb.ID}
	if err := s.saveProjects([]Project{old}); err != nil {
		t.Fatal(err)
	}
	s.runtime.scriptFn = func(_ *Sandbox, _ string) (string, error) {
		pin := true
		if _, err := s.UpdateProject(old.ID, "renamed", "desc", &pin); err != nil {
			t.Fatal(err)
		}
		return "", nil
	}
	changed, err := s.RebindProject(t.Context(), old.ID, old.GuestPath, "/workspace/new")
	if err != nil || changed.Name != "renamed" || !changed.Pinned || changed.Description != "desc" || changed.GuestPath != "/workspace/new" {
		t.Fatal("relink overwrote concurrent edit", err)
	}
	s.runtime.scriptFn = func(_ *Sandbox, _ string) (string, error) { return "", errors.New("folder moved") }
	if _, err := s.OpenProject(t.Context(), old.ID); err == nil {
		t.Fatal("missing project reported as opened")
	}
	p, _ := s.currentProject(old.ID)
	if p.LastOpenedAt != "" || p.GuestPath != "/workspace/new" {
		t.Fatal("failed launch changed metadata")
	}
}

func TestProject30FileProtocol(t *testing.T) {
	list, err := parseGuestFileList("/workspace/demo", "d\t4096\t中文 folder\x00f\t0\t中文 folder/zero\x00")
	if err != nil || len(list) != 2 || !list[0].IsDir || list[1].Bytes != 0 || list[1].Name != "zero" {
		t.Fatal("wrong guest file rows", err)
	}
	raw, err := json.Marshal(list)
	if err != nil || !strings.Contains(string(raw), `"is_dir":true`) || !strings.Contains(string(raw), `"bytes":0`) {
		t.Fatal("file browser contract mismatch")
	}
	for _, bad := range []string{"f\t1\t../outside\x00", "f\t1\t/invalid\x00", "f\t1\tnormal\x00f\t1\tpartial", "f\t1\tx\nf\t100\tforge\x00", "f\t-1\tx\x00"} {
		if got, err := parseGuestFileList("/workspace", bad); err == nil || got != nil {
			t.Fatal("invalid or partial listing accepted")
		}
	}
	for _, text := range []string{"", "__LEE_NOT_FILE__", "中文\r\n", strings.Repeat("x", 524288)} {
		if got, err := guestFileContent(fmt.Sprintf("file %d\n%s", len(text), text)); err != nil || got != text {
			t.Fatal("text changed", err)
		}
	}
	for _, bad := range []string{"large\n", "missing\n", "denied\n", "file 4\nabc", "file 1\n\x00", "file 1\n\xff"} {
		if got, err := guestFileContent(bad); err == nil || got != "" {
			t.Fatal("unreadable file accepted")
		}
	}
}

func TestProject30CancelledRelink(t *testing.T) {
	s, sb := project30Fixture(t)
	p := Project{ID: "p", Name: "old", GuestPath: "/workspace/old", SandboxID: sb.ID}
	if err := s.saveProjects([]Project{p}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s.runtime.scriptFn = func(_ *Sandbox, _ string) (string, error) { cancel(); return "", nil }
	if _, err := s.RebindProject(ctx, p.ID, p.GuestPath, "/workspace/new"); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
	if curr, err := s.currentProject(p.ID); err != nil || curr.GuestPath != p.GuestPath {
		t.Fatal("cancelled relink changed binding")
	}
}
