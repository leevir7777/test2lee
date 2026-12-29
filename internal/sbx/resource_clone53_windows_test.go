package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// Exercise the actual clone service and its SQLite transaction, but never a
// registration, import, guest command, workspace copy or real user profile.
func cloneFixture53(t *testing.T) (*Service, *Sandbox, *int) {
	t.Helper()
	s, _ := storage33Fixture(t)
	src := NewSandbox("source")
	src.FingerprintSeed = "5301"
	r34must(t, s.Store.CreateSandbox(src))
	calls := 0
	s.runtime.createHook = func(context.Context, *Sandbox, Ports, io.Writer) error {
		calls++
		return nil
	}
	return s, src, &calls
}

func TestAdmission53Clone(t *testing.T) {
	s, src, calls := cloneFixture53(t)
	first, err := s.SaveResourceAdmission(t.Context(), src.ID, ResourceAdmission{MinCPUs: 1})
	r34must(t, err)
	orig, err := s.SaveResourceAdmission(t.Context(), src.ID, ResourceAdmission{
		Revision: first.Revision, MinCPUs: 4, MinMemoryMB: 512, MinWorkspaceMB: 2048, MinHostDiskMB: 4096,
	})
	r34must(t, err)
	clone, err := s.CloneSandbox(t.Context(), src.Name, "copy", false, nil)
	r34must(t, err)
	got, _, err := s.Store.resourceAdmission(clone.ID)
	r34must(t, err)
	want := orig
	want.Revision = 1
	if got != want || *calls != 1 || clone.Status != StatusStopped {
		t.Fatalf("clone admission=%+v, want %+v, runtime calls=%d", got, want, *calls)
	}
	got.MinCPUs++
	_, err = s.SaveResourceAdmission(t.Context(), clone.ID, got)
	r34must(t, err)
	unchanged, _, err := s.Store.resourceAdmission(src.ID)
	r34must(t, err)
	if unchanged != orig {
		t.Fatal("saving clone modified the source")
	}
}

func TestAdmission53BadSource(t *testing.T) {
	s, src, calls := cloneFixture53(t)
	s.runtime.installedDistroFn = func(string) (bool, error) {
		t.Fatal("corrupt admission reached workspace backup")
		return false, nil
	}
	for _, raw := range []string{
		"", jsonText(ResourceAdmission{}),
		strings.Replace(jsonText(ResourceAdmission{Revision: 1}), "min_cpus", "min_cpu", 1),
		jsonText(ResourceAdmission{Revision: 1, MinCPUs: 1025}),
	} {
		r34must(t, s.Store.SetSetting(resourceAdmissionPrefix+src.ID, raw))
		for _, workspace := range []bool{false, true} {
			if _, err := s.CloneSandbox(t.Context(), src.ID, "reject", workspace, nil); err == nil || !strings.Contains(err.Error(), "启动条件") {
				t.Fatalf("invalid source bypassed admission: %v", err)
			}
		}
		if err := s.createSandboxRecordFrom(t.Context(), NewSandbox("reject"), src.ID); err == nil || !strings.Contains(err.Error(), "启动条件") {
			t.Fatalf("record transaction ignored a broken policy: %v", err)
		}
	}
	assertOnlySource53(t, s, src, *calls)
}

func assertOnlySource53(t *testing.T, s *Service, src *Sandbox, calls int) {
	t.Helper()
	boxes, err := s.Store.ListSandboxes()
	r34must(t, err)
	var extra int
	r34must(t, s.Store.db.QueryRow("SELECT count(*) FROM settings WHERE (key LIKE ? OR key LIKE ?) AND key<>?",
		resourceAdmissionPrefix+"%", wslPlacementPrefix+"%", resourceAdmissionPrefix+src.ID).Scan(&extra))
	if calls != 0 || len(boxes) != 1 || boxes[0].ID != src.ID || extra != 0 {
		t.Fatalf("failed clone leaked state: calls=%d boxes=%d settings=%d", calls, len(boxes), extra)
	}
}

func TestAdmission53Rollback(t *testing.T) {
	s, src, calls := cloneFixture53(t)
	saved, err := s.SaveResourceAdmission(t.Context(), src.ID, ResourceAdmission{MinCPUs: 2})
	r34must(t, err)
	_, err = s.Store.db.Exec("CREATE TRIGGER no_copy BEFORE INSERT ON settings WHEN NEW.key LIKE 'wsl:resource-admission:%' BEGIN SELECT RAISE(ABORT,'fixture record failure'); END")
	r34must(t, err)
	if _, err = s.CloneSandbox(t.Context(), src.ID, "rollback", false, nil); err == nil {
		t.Fatal("clone was created despite rejected admission insert")
	}
	assertOnlySource53(t, s, src, *calls)
	unchanged, _, err := s.Store.resourceAdmission(src.ID)
	r34must(t, err)
	if unchanged != saved {
		t.Fatal("rollback modified source admission")
	}
}

func TestAdmission53Legacy(t *testing.T) {
	s, src, _ := cloneFixture53(t)
	// An absent row is the legacy default. A similar key must not match.
	r34must(t, s.Store.SetSetting(resourceAdmissionPrefix+src.ID+"1", "broken"))
	clone, err := s.CloneSandbox(t.Context(), src.ID, "legacy", false, nil)
	r34must(t, err)
	got, raw, err := s.Store.resourceAdmission(clone.ID)
	r34must(t, err)
	if got != (ResourceAdmission{}) || raw != "" {
		t.Fatal("legacy clone acquired a new requirement")
	}
	_, err = s.SaveResourceAdmission(t.Context(), src.ID, ResourceAdmission{})
	r34must(t, err)
	disabled, err := s.CloneSandbox(t.Context(), src.ID, "disabled", false, nil)
	r34must(t, err)
	got, _, err = s.Store.resourceAdmission(disabled.ID)
	r34must(t, err)
	if got != (ResourceAdmission{Revision: 1}) {
		t.Fatalf("explicitly disabled policy did not get its own revision: %+v", got)
	}
}

func TestAdmission53Deleted(t *testing.T) {
	s, src, _ := cloneFixture53(t)
	r34must(t, s.Store.DeleteSandbox(src.ID))
	next := NewSandbox("deleted source")
	if err := s.createSandboxRecordFrom(t.Context(), next, src.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted source treated as legacy: %v", err)
	}
	if _, err := s.Store.GetSandbox(next.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("missing source left a clone")
	}
	if _, bound, err := s.runtime.storedWSLPlacement(next.ID); err != nil || bound {
		t.Fatal("missing source left a placement")
	}
}

func TestAdmission53CreateFailure(t *testing.T) {
	for _, cleanup := range []string{"gone", "uncertain"} {
		t.Run(cleanup, func(t *testing.T) {
			s, src, _ := cloneFixture53(t)
			saved, err := s.SaveResourceAdmission(t.Context(), src.ID, ResourceAdmission{MinCPUs: 4})
			r34must(t, err)
			var cloneID string
			s.runtime.createHook = func(_ context.Context, sb *Sandbox, _ Ports, _ io.Writer) error {
				cloneID = sb.ID
				if cloneID == src.ID {
					t.Fatal("wrong guest")
				}
				return errors.New("synthetic import error")
			}
			s.runtime.deleteHook = func(sb *Sandbox, _ bool) error {
				if sb.ID != cloneID {
					t.Fatal("cleanup targeted wrong guest")
				}
				if cleanup == "uncertain" {
					return errors.New("synthetic cleanup error")
				}
				return nil
			}
			s.runtime.installedDistroFn = func(string) (bool, error) { return cleanup == "uncertain", nil }
			if _, err := s.CloneSandbox(t.Context(), src.ID, "failed", false, nil); err == nil || cloneID == "" {
				t.Fatalf("expected runtime failure: %v", err)
			}
			got, raw, err := s.Store.resourceAdmission(cloneID)
			r34must(t, err)
			clone, load := s.Store.GetSandbox(cloneID)
			_, pinned, err := s.runtime.storedWSLPlacement(cloneID)
			r34must(t, err)
			if cleanup == "gone" {
				if raw != "" || !errors.Is(load, ErrNotFound) || pinned {
					t.Fatal("confirmed cleanup left a clone, policy or placement")
				}
			} else if got != saved || load != nil || clone.Status != StatusError || !pinned {
				t.Fatal("uncertain cleanup discarded the clone's admission or location")
			}
			unchanged, _, err := s.Store.resourceAdmission(src.ID)
			r34must(t, err)
			if unchanged != saved {
				t.Fatal("cleanup modified source policy")
			}
		})
	}
}

func TestWSLStorage53Parent(t *testing.T) {
	s, rows := storage33Fixture(t)
	src := NewSandbox("owner")
	r34must(t, s.Store.CreateSandbox(src))
	root := filepath.Join(s.Paths.Local, "WSL")
	leaf := wslInstanceDir(root, src.ID)
	r34must(t, os.MkdirAll(leaf, 0700))
	*rows = []wsl2.Distro{{Name: src.DistroName(), RegistrationID: "owner", BasePath: leaf, Version: 2}}
	r34must(t, s.Store.SetSetting(wslDefaultRootKey, root))
	r34must(t, s.runtime.checkRebuildWSLStorage(src, true))
	r34must(t, s.createSandboxRecord(t.Context(), NewSandbox("sibling")))
	for _, path := range []string{root, filepath.Dir(leaf), leaf + "-other"} {
		got, err := s.selectedWSLRoot(WithWSLRoot(t.Context(), path))
		if err != nil || got != path {
			t.Fatalf("rejected parent or sibling: %v", err)
		}
	}
	srv := NewServer(s)
	post := func(suffix, path string) *httptest.ResponseRecorder {
		body := jsonText(map[string]string{"wsl_root": path})
		req := httptest.NewRequest("POST", "/api/storage/locations"+suffix, strings.NewReader(body))
		w := httptest.NewRecorder()
		srv.storageLocationsAPI(w, req)
		return w
	}
	for _, path := range []string{leaf, strings.ToUpper(leaf), filepath.Join(leaf, "child")} {
		var d wslDrive
		resp := post("/check", path)
		r34must(t, json.Unmarshal(resp.Body.Bytes(), &d))
		if resp.Code != 200 || d.Available || !strings.Contains(d.Reason, "重叠") {
			t.Fatalf("overlapping WSL registration passed preflight: available=%v, reason=%q", d.Available, d.Reason)
		}
		if post("", path).Code != 400 {
			t.Fatal("saved nested location")
		}
		next := NewSandbox("reject")
		if err := s.createSandboxRecord(WithWSLRoot(t.Context(), path), next); !errors.Is(err, ErrInvalid) {
			t.Fatalf("nested override accepted: %v", err)
		}
		if _, err := s.Store.GetSandbox(next.ID); !errors.Is(err, ErrNotFound) {
			t.Fatal("nested create persisted a sandbox")
		}
	}
	s.runtime.wslRegistrationsFn = func() ([]wsl2.Distro, error) { return nil, errors.New("private details") }
	if _, err := s.selectedWSLRoot(t.Context()); err == nil || strings.Contains(err.Error(), "private details") {
		t.Fatalf("registration read failure not handled: %v", err)
	}
	def, err := s.defaultWSLRoot()
	r34must(t, err)
	items, err := os.ReadDir(leaf)
	r34must(t, err)
	if def != root || len(items) != 0 {
		t.Fatal("validation changed the location or touched an existing guest")
	}
}

func TestWSLStorage53Retry(t *testing.T) {
	s, rows := storage33Fixture(t)
	root := filepath.Join(s.Paths.Local, "saved")
	target := NewSandbox("not installed")
	r34must(t, s.createSandboxRecord(WithWSLRoot(t.Context(), root), target))
	r34must(t, s.runtime.checkWSLImportLocation(root, target.ID, minWSLFree))
	// A different distribution was subsequently installed at the saved root.
	*rows = []wsl2.Distro{{Name: "other", RegistrationID: "later", BasePath: root, Version: 2}}
	for _, err := range []error{
		s.runtime.checkWSLImportLocation(root, target.ID, minWSLFree),
		s.runtime.checkRebuildWSLStorage(target, false),
	} {
		if err == nil || !strings.Contains(err.Error(), "重叠") {
			t.Fatalf("stale saved root accepted: %v", err)
		}
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("preflight created a directory")
	}
}
