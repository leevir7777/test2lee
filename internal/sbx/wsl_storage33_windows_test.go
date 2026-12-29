package sbx

import (
	"encoding/json"
	"errors"
	"math"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

func TestWSLStorage33BeforeBackupOffline(t *testing.T) {
	s, rows := storage33Fixture(t)
	r := s.runtime
	box := NewSandbox("assigned")
	r34must(t, s.Store.CreateSandbox(box))
	root := filepath.Join(s.Paths.Local, "old location")
	leaf := wslInstanceDir(root, box.ID)
	r34must(t, os.MkdirAll(leaf, 0700))
	own := wsl2.Distro{Name: box.DistroName(), RegistrationID: "original", BasePath: leaf, Version: 2}
	*rows = []wsl2.Distro{own}
	r34must(t, r.verifyBoundWSLRegistration(box)) // no legacy binding required for routine start/stop
	backupBefore := deleteBackupWorkspace
	t.Cleanup(func() { deleteBackupWorkspace = backupBefore })
	errCheckpoint := errors.New("controlled pre-backup checkpoint")
	calls := 0
	deleteBackupWorkspace = func(_ *Service, _ *Sandbox) (*BackupInfo, error) {
		calls++
		return nil, errCheckpoint
	}
	r.stopFn = func(*Sandbox) error { t.Fatal("unexpected stop"); return nil }
	e := s.DeleteWithOptions(t.Context(), box.ID, DeleteOptions{}, nil)
	if e == nil || !strings.Contains(e.Error(), errCheckpoint.Error()) || calls != 1 {
		t.Fatalf("legacy backup checkpoint: %v", e)
	}
	p, bound, e := r.storedWSLPlacement(box.ID)
	if e != nil || !bound || p.Root != root || p.RegistrationID != own.RegistrationID {
		t.Fatal("registration not pinned before backup")
	}
	r34must(t, r.verifyBoundWSLRegistration(box))
	(*rows)[0].RegistrationID = "reused-name"
	if r.verifyBoundWSLRegistration(box) == nil {
		t.Fatal("replaced distribution passed start/stop guard")
	}
	e = s.DeleteWithOptions(t.Context(), box.ID, DeleteOptions{}, nil)
	if e == nil || !strings.Contains(e.Error(), "已被替换") || calls != 1 {
		t.Fatalf("replacement reached backup or stop: %v calls=%d", e, calls)
	}
	if _, e = s.Store.GetSandbox(box.ID); e != nil {
		t.Fatal("sandbox record not retained")
	}
}

func TestWSLStorage33PathsOffline(t *testing.T) {
	s, _ := storage33Fixture(t)
	root := filepath.Join(s.Paths.Local, "数据 盘", "WSL")
	if d := s.Paths.validateWSLRoot(root, 0); !d.Available || d.Path != root || d.Free == 0 {
		t.Fatalf("valid directory: %+v", d)
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("check should be read only")
	}
	if d := s.Paths.validateWSLRoot(root, math.MaxInt64); d.Available || !strings.Contains(d.Reason, "空间不足") {
		t.Fatalf("low free space not reported: %+v", d)
	}
	if got, err := localWSLPath("d:/", true); err != nil || got != "D:\\LeeSandbox\\WSL" {
		t.Fatal("drive choice not normalized")
	}
	collision := filepath.Join(s.Paths.Local, "already-file")
	r34must(t, os.WriteFile(collision, []byte("fixture"), 0600))
	for _, bad := range []string{"", "relative", "\\\\server\\share", "\\\\?\\C:\\dir", "C:relative", "C:\\a\\..\\b", "C:\\AUX", "C:\\folder.", "C:\\dir ", "C:\\dir:ads", collision, filepath.Join(s.Paths.RuntimesDir(), "sbx_other"), filepath.Join(s.Paths.Local, strings.Repeat("long", 70))} {
		if d := s.Paths.validateWSLRoot(bad, 0); d.Available || d.Reason == "" {
			t.Fatalf("accepted invalid path %q", bad)
		}
	}
	for i := 'Z'; i >= 'A'; i-- {
		drive := string(i) + ":\\"
		if !fixedWSLVolume(drive) {
			if d := s.Paths.validateWSLRoot(drive, 0); d.Available || !strings.Contains(d.Reason, "固定磁盘") {
				t.Fatalf("unavailable drive accepted: %+v", d)
			}
			break
		}
	}
}

func TestWSLStorage33LinksOffline(t *testing.T) {
	s, _ := storage33Fixture(t)
	link := filepath.Join(s.Paths.Local, "redirect")
	if e := os.Symlink(t.TempDir(), link); e != nil {
		t.Skip("unprivileged directory links unavailable")
	}
	if d := s.Paths.validateWSLRoot(filepath.Join(link, "child"), 0); d.Available || !strings.Contains(d.Reason, "链接") {
		t.Fatal("redirected directory accepted")
	}
}

func TestWSLStorage33SettingsOffline(t *testing.T) {
	s, _ := storage33Fixture(t)
	srv := NewServer(s)
	request := func(suffix string, method string, body any, code int, into any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, "/api/storage/locations"+suffix, strings.NewReader(string(raw)))
		w := httptest.NewRecorder()
		srv.storageLocationsAPI(w, req)
		if w.Code != code {
			t.Fatalf("unexpected HTTP %d: %s", w.Code, w.Body.String())
		}
		if into != nil {
			r34must(t, json.Unmarshal(w.Body.Bytes(), into))
		}
	}
	var view wslStorageView
	var check wslDrive
	custom := filepath.Join(s.Paths.Local, "WSL 自选")
	override := filepath.Join(s.Paths.Local, "other")
	request("", "GET", nil, 200, &view)
	if view.Default != view.Builtin || view.Builtin != s.Paths.RuntimesDir() || view.MinFree != minWSLFree {
		t.Fatal("default changed")
	}
	request("", "POST", map[string]string{"wsl_root": custom}, 200, &view)
	if view.Default != custom {
		t.Fatal("default not saved")
	}
	request("", "POST", map[string]string{}, 400, nil)
	request("", "POST", map[string]string{"wsl_root": "relative"}, 400, nil)
	request("/check", "POST", map[string]string{"wsl_root": ""}, 200, &check)
	if !check.Available || check.Path != custom {
		t.Fatal("invalid save changed the default")
	}
	first, second := NewSandbox("first"), NewSandbox("second")
	r34must(t, s.createSandboxRecord(t.Context(), first))
	r34must(t, s.createSandboxRecord(WithWSLRoot(t.Context(), override), second))
	request("", "POST", map[string]string{"wsl_root": ""}, 200, &view)
	if view.Default != view.Builtin || len(view.Installations) != 2 {
		t.Fatal("unexpected saved placements")
	}
	third := NewSandbox("builtin")
	r34must(t, s.createSandboxRecord(WithWSLRoot(t.Context(), view.Builtin), third))
	for sb, want := range map[*Sandbox]string{first: custom, second: override, third: view.Builtin} {
		p, bound, e := s.runtime.storedWSLPlacement(sb.ID)
		r34must(t, e)
		if !bound || p.Root != want {
			t.Fatal("root was silently changed")
		}
	}
	failed := NewSandbox("conflict")
	r34must(t, s.runtime.saveWSLPlacement(failed.ID, wslPlacement{Root: override}))
	if s.createSandboxRecord(t.Context(), failed) == nil {
		t.Fatal("overwrote a reserved ID")
	}
	if _, e := s.Store.GetSandbox(failed.ID); !errors.Is(e, ErrNotFound) {
		t.Fatal("row not rolled back")
	}
	occupied := NewSandbox("occupied")
	r34must(t, os.MkdirAll(filepath.Join(custom, occupied.ID), 0700))
	if s.createSandboxRecord(WithWSLRoot(t.Context(), custom), occupied) == nil {
		t.Fatal("pre-existing directory adopted")
	}
	r34must(t, s.Store.DeleteSandbox(second.ID))
	if _, bound, e := s.runtime.storedWSLPlacement(second.ID); e != nil || bound {
		t.Fatal("row cleanup left a stale placement")
	}
}

func TestWSLStorage33RemovalOffline(t *testing.T) {
	for _, legacy := range []bool{true, false} {
		label := "custom"
		if legacy {
			label = "legacy"
		}
		t.Run(label, func(t *testing.T) {
			s, rows := storage33Fixture(t)
			box := NewSandbox("owner")
			root := filepath.Join(s.Paths.Local, "previous root")
			if legacy {
				r34must(t, s.Store.CreateSandbox(box))
			} else {
				r34must(t, s.createSandboxRecord(WithWSLRoot(t.Context(), root), box))
			}
			leaf := wslInstanceDir(root, box.ID)
			disk := filepath.Join(leaf, "ext4.vhdx")
			r34must(t, os.MkdirAll(leaf, 0700))
			r34must(t, os.WriteFile(disk, []byte("synthetic fixture"), 0600))
			pathID, e := wslDirIdentity(leaf)
			r34must(t, e)
			own := wsl2.Distro{Name: box.DistroName(), RegistrationID: "fake-1", Version: 2, BasePath: leaf}
			*rows = []wsl2.Distro{own}
			r := s.runtime
			if !legacy {
				if _, e := r.registeredPlacement(box); e == nil {
					t.Fatal("reserved directory without proof adopted")
				}
				r34must(t, r.saveWSLPlacement(box.ID, wslPlacement{Root: root, DirectoryID: pathID}))
			}
			p, e := r.preflightWSLRemoval(box, true)
			r34must(t, e)
			if p.DirectoryID != pathID || p.Root != root || p.RegistrationID != own.RegistrationID {
				t.Fatal("wrong identity pinned")
			}
			r34must(t, r.checkRebuildWSLStorage(box, true))
			refuse := func(reason string) {
				t.Helper()
				if res := r.DeleteRuntimeEx(box, false, false); res.DeleteError == nil {
					t.Fatal("did not refuse " + reason)
				}
				if _, e := os.Stat(disk); e != nil {
					t.Fatal("disk missing after " + reason)
				}
			}
			(*rows)[0].RegistrationID = "fake-2"
			refuse("registration replacement")
			view, e := s.storageLocations()
			r34must(t, e)
			if len(view.Installations) != 1 || view.Installations[0].Reason == "" {
				t.Fatal("registration mismatch not shown")
			}
			(*rows)[0] = own
			*rows = append(*rows, wsl2.Distro{Name: "foreign", RegistrationID: "fake-3", BasePath: leaf, Version: 2})
			refuse("overlap")
			*rows = []wsl2.Distro{own}
			r34must(t, os.Rename(leaf, leaf+".original"))
			r34must(t, os.Mkdir(leaf, 0700))
			if _, e := r.registeredPlacement(box); e == nil {
				t.Fatal("did not detect same-path replacement")
			}
			r34must(t, os.Remove(leaf))
			r34must(t, os.Rename(leaf+".original", leaf))
			mixed := filepath.Join(leaf, "user.txt")
			r34must(t, os.WriteFile(mixed, []byte("fixture"), 0600))
			refuse("mixed folder")
			r34must(t, os.Remove(mixed))
			host := s.Paths.RuntimeDir(box.ID)
			r34must(t, os.MkdirAll(host, 0700))
			hostFile := filepath.Join(host, "personal.txt")
			r34must(t, os.WriteFile(hostFile, []byte("fixture"), 0600))
			refuse("foreign host file")
			r34must(t, os.Remove(hostFile))
			unrelated := filepath.Join(root, box.ID, "personal.txt")
			r34must(t, os.WriteFile(unrelated, []byte("keep"), 0600))
			if r.checkRebuildWSLStorage(box, true) == nil {
				t.Fatal("rebuild would strand a mixed destination")
			}
			r.unregisterFn = func(string) error { *rows = nil; return os.Remove(disk) }
			r.removeAllFn = func(dir string) error {
				if wslWithin(root, dir) {
					t.Fatal("custom tree in recursive cleanup")
				}
				return nil
			}
			res := r.DeleteRuntimeEx(box, false, false)
			r34must(t, res.DeleteError)
			if data, e := os.ReadFile(unrelated); e != nil || string(data) != "keep" {
				t.Fatal("unrelated data lost")
			}
			if _, e := os.Lstat(leaf); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("empty owned leaf not released")
			}
			after, ok, e := r.storedWSLPlacement(box.ID)
			r34must(t, e)
			if !ok || after.Root != root {
				t.Fatal("rebuild would inherit the new default")
			}
		})
	}
}
