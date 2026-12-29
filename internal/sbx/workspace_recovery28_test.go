package sbx

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func recovery28Service(t *testing.T) (*Service, *Sandbox) {
	t.Helper()
	svc := newFeatureService(t)
	svc.Paths.Roaming = t.TempDir()
	svc.runtime = &Runtime{
		Paths:             svc.Paths,
		installedDistroFn: func(string) (bool, error) { return true, nil },
		runningFn:         func(string) (bool, error) { return false, nil },
		rootExecFn:        func(*Sandbox, string) (string, error) { t.Fatal("unexpected guest command"); return "", ErrInvalid },
	}
	return svc, newFeatureSandbox(t, svc, "")
}

func TestWorkspaceRecovery28ArchiveRoot(t *testing.T) {
	for _, test := range []struct {
		name    string
		headers []tar.Header
	}{
		{"regular-file", []tar.Header{{Name: "workspace", Typeflag: tar.TypeReg}}},
		{"symlink", []tar.Header{{Name: "workspace", Typeflag: tar.TypeSymlink, Linkname: "workspace/sub"}}},
		{"conflicting-root", []tar.Header{{Name: "workspace/", Typeflag: tar.TypeDir}, {Name: "workspace", Typeflag: tar.TypeReg}}},
		{"duplicate-file", []tar.Header{{Name: "workspace/", Typeflag: tar.TypeDir}, {Name: "workspace/x", Typeflag: tar.TypeReg}, {Name: "workspace/x", Typeflag: tar.TypeReg}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			archive := filepath.Join(t.TempDir(), "workspace.tar.gz")
			f, err := os.Create(archive)
			if err != nil {
				t.Fatal(err)
			}
			gz := gzip.NewWriter(f)
			tw := tar.NewWriter(gz)
			for i := range test.headers {
				if err := tw.WriteHeader(&test.headers[i]); err != nil {
					t.Fatal(err)
				}
			}
			if err := errors.Join(tw.Close(), gz.Close(), f.Close()); err != nil {
				t.Fatal(err)
			}
			if err := verifyBackupArchive(archive); err == nil {
				t.Fatal("unusable or conflicting workspace archive accepted")
			}
		})
	}
}

func TestWorkspaceRecovery28StageProtected(t *testing.T) {
	s, sb := recovery28Service(t)
	stage := filepath.Join(s.Paths.BackupsDir(sb.ID), ".staging")
	if err := os.MkdirAll(stage, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(stage, "restore-marker.tar.gz")
	if err := os.WriteFile(path, []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	err := s.DeleteBackup(sb.ID, ".staging")
	data, readErr := os.ReadFile(path)
	if !errors.Is(err, ErrInvalid) || readErr != nil || string(data) != "pending" {
		t.Fatal("reserved staging directory accepted for backup deletion or contents lost")
	}
}

func TestWorkspaceRecovery28InterruptedCapture(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows archive path conversion")
	}
	s, sb := recovery28Service(t)
	calls := 0
	visible := false
	s.runtime.rootExecFn = func(sb *Sandbox, _ string) (string, error) {
		calls++
		published, err := filepath.Glob(filepath.Join(s.Paths.BackupsDir(sb.ID), "bk-*"))
		if err != nil {
			t.Fatal(err)
		}
		visible = len(published) != 0
		return "", errors.New("simulated interrupted capture")
	}
	if _, err := s.backupWorkspace(sb, "test"); err == nil || calls != 1 {
		t.Fatal("capture did not fail at the expected stage")
	}
	if visible {
		t.Fatal("final backup directory was already exposed before the archive and metadata were complete")
	}
	if got := s.ListAllBackups(); len(got) != 0 {
		t.Fatal("interrupted backup in library")
	}
}

func TestWorkspaceRecovery28LibraryRestoreLocked(t *testing.T) {
	s, sb := recovery28Service(t)
	const id = "bk-source"
	dir := filepath.Join(s.Paths.BackupsDir(sb.ID), id)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "workspace.tar.gz")
	faultMakeWorkspaceArchive(t, p, map[string]string{"file": "saved"})
	info := BackupInfo{ID: id, SandboxID: sb.ID, SHA256: faultSHA256File(t, p)}
	raw, err := json.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "info.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	unlock, err := s.acquireSandboxOpLock(sb.ID, "rebuild", "")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	calls := 0
	s.runtime.installedDistroFn = func(string) (bool, error) { calls++; return false, errors.New("unexpected query") }
	_, err = s.RestoreLibraryBackup(context.Background(), id, sb.ID, "", nil)
	if !errors.Is(err, ErrSandboxOpBusy) || calls != 0 {
		t.Fatal("library restore did not honor an active rebuild before touching guest state")
	}
}

func TestWorkspaceRecovery28RestorePlan(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows archive path conversion")
	}
	s, sb := recovery28Service(t)
	archive := filepath.Join(t.TempDir(), "workspace.tar.gz")
	faultMakeWorkspaceArchive(t, archive, map[string]string{"test": "abc"})
	var plan string
	s.runtime.rootExecFn = func(_ *Sandbox, script string) (string, error) { plan = script; return "", nil }
	info := BackupInfo{SHA256: faultSHA256File(t, archive)}
	if err := s.restoreWorkspace(sb, workspaceRestore{t.Context(), archive, info}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plan, "mv /workspace ") || strings.Contains(plan, "rm -rf /workspace") || strings.Contains(plan, "/tmp/lee-restore") {
		t.Fatal("restore can remove the live path before the replacement exists")
	}
	if !strings.Contains(plan, "renameat2") || !strings.Contains(plan, "/proc/self/mountinfo") {
		t.Fatal("missing atomic exchange or mount check")
	}
}

func recovery28Published(t *testing.T, s *Service, sb *Sandbox, data string) BackupInfo {
	t.Helper()
	root := s.Paths.BackupsDir(sb.ID)
	capture, err := beginWorkspaceBackup(root)
	if err != nil {
		t.Fatal(err)
	}
	id, dir := capture.id, capture.dir
	faultMakeWorkspaceArchive(t, filepath.Join(dir, "workspace.tar.gz"), map[string]string{"marker.txt": data})
	info := BackupInfo{ID: id, SandboxID: sb.ID, OriginSandboxID: sb.ID, CreatedAt: now()}
	if err := capture.publish(&info); err != nil {
		t.Fatal(err)
	}
	return info
}

func TestWorkspaceRecovery28PublicationAndCopy(t *testing.T) {
	s, sb := recovery28Service(t)
	root := s.Paths.BackupsDir(sb.ID)
	good := recovery28Published(t, s, sb, "original")
	_, archive, err := s.ResolveBackup(good.ID)
	if err != nil || verifyBackupIntegrity(good, archive) != nil {
		t.Fatal("published backup unavailable", err)
	}
	capture, err := beginWorkspaceBackup(root)
	if err != nil {
		t.Fatal(err)
	}
	id, dir := capture.id, capture.dir
	faultMakeWorkspaceArchive(t, filepath.Join(dir, "workspace.tar.gz"), map[string]string{"proof": "next"})
	if err := os.WriteFile(filepath.Join(dir, "info.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := capture.publish(&BackupInfo{ID: id, SandboxID: sb.ID}); err == nil {
		t.Fatal("overwrote partial metadata")
	}
	got, err := s.ListBackups(sb.ID)
	if err != nil || len(got) != 1 || got[0].ID != good.ID || len(s.ListAllBackups()) != 1 {
		t.Fatal("incomplete metadata shadowed a usable snapshot")
	}
	if _, _, err := s.ResolveBackup(id); !errors.Is(err, ErrNotFound) {
		t.Fatal("premature publication")
	}
	next := &Sandbox{ID: "sbx_copy28", Name: "copy28"}
	if err := s.copyRestoredWorkspaceBackup(next, good, archive); err != nil {
		t.Fatal(err)
	}
	list := s.ListAllBackups()
	if len(list) != 2 {
		t.Fatal("missing separate backup")
	}
	for _, b := range list {
		if b.ID == good.ID {
			continue
		}
		if b.SandboxID != next.ID || b.OriginSandboxID != sb.ID || b.SHA256 != good.SHA256 || b.Bytes != good.Bytes {
			t.Fatal("copy lost archive provenance")
		}
	}
	altered := good
	altered.SHA256 = strings.Repeat("0", 64)
	if err := s.copyRestoredWorkspaceBackup(next, altered, archive); err == nil || len(s.ListAllBackups()) != 2 {
		t.Fatal("copied a different digest")
	}
}

func TestWorkspaceRecovery28ConcurrentChanges(t *testing.T) {
	s, sb := recovery28Service(t)
	info := recovery28Published(t, s, sb, "current")
	unlock, err := s.acquireSandboxOpLock(sb.ID, "restore", "")
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, err := s.Backup(t.Context(), sb.ID, nil); !errors.Is(err, ErrSandboxOpBusy) {
		t.Fatal("concurrent backup not blocked", err)
	}
	if err := s.DeleteBackup(sb.ID, info.ID); !errors.Is(err, ErrSandboxOpBusy) {
		t.Fatal("concurrent local delete not blocked", err)
	}
	if err := s.DeleteLibraryBackup(info.ID); !errors.Is(err, ErrSandboxOpBusy) {
		t.Fatal("concurrent global delete not blocked", err)
	}
	if _, _, err := s.ResolveBackup(info.ID); err != nil {
		t.Fatal(err)
	}
}

func TestWorkspaceRecovery28BeforeCommit(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows archive path conversion")
	}
	for _, entry := range []string{"local", "library"} {
		for _, cause := range []string{"cancel", "changed-stage"} {
			t.Run(entry+"/"+cause, func(t *testing.T) {
				s, sb := recovery28Service(t)
				info := recovery28Published(t, s, sb, "historical")
				root := s.Paths.BackupsDir(sb.ID)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				snapshots, commits := 0, 0
				s.runtime.rootExecFn = func(sb *Sandbox, script string) (string, error) {
					if !strings.Contains(script, "/tmp/lee-backup-") {
						commits++
						return "", nil
					}
					snapshots++
					parts, err := filepath.Glob(filepath.Join(root, ".staging", "bk-*"))
					if err != nil || len(parts) != 1 {
						t.Fatal("no private capture in progress")
					}
					faultMakeWorkspaceArchive(t, filepath.Join(parts[0], "workspace.tar.gz"), map[string]string{"file": "current"})
					if cause == "cancel" {
						cancel()
					} else {
						staged, err := filepath.Glob(filepath.Join(root, ".staging", "restore-*.tar.gz"))
						if err != nil || len(staged) != 1 {
							t.Fatal("no staged restore")
						}
						faultMakeWorkspaceArchive(t, staged[0], map[string]string{"file": "unexpected replacement"})
					}
					return "", nil
				}
				var err error
				if entry == "library" {
					_, err = s.RestoreLibraryBackup(ctx, info.ID, sb.ID, "", nil)
				} else {
					err = s.RestoreBackup(ctx, sb.ID, info.ID, nil)
				}
				if snapshots != 1 || commits != 0 || err == nil {
					t.Fatalf("restore reached guest after %s, snapshots=%d, commits=%d, err=%v", cause, snapshots, commits, err)
				}
				if cause == "cancel" && !errors.Is(err, context.Canceled) {
					t.Fatal("missing cancellation", err)
				}
				if cause == "changed-stage" && !strings.Contains(err.Error(), "SHA-256") {
					t.Fatal("missing integrity reason", err)
				}
				if list := s.ListAllBackups(); len(list) != 2 {
					t.Fatal("safety snapshot or original lost")
				}
				left, err := os.ReadDir(filepath.Join(root, ".staging"))
				if err != nil || len(left) > 0 {
					t.Fatal("regular failure did not clean up staging")
				}
			})
		}
	}
}

func TestWorkspaceRecovery28ReservedLibraryPath(t *testing.T) {
	s, sb := recovery28Service(t)
	stage := filepath.Join(s.Paths.BackupsDir(sb.ID), ".staging")
	if err := os.MkdirAll(stage, 0700); err != nil {
		t.Fatal(err)
	}
	// Even if an old partial directory contains valid-looking metadata,
	// no legacy metadata ID should expose the entire private staging root.
	pending := filepath.Join(stage, "restore-pending.tar.gz")
	if err := os.WriteFile(pending, []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	faultMakeWorkspaceArchive(t, filepath.Join(stage, "workspace.tar.gz"), map[string]string{"file": "previous"})
	if err := os.WriteFile(filepath.Join(stage, "info.json"), []byte(`{"id":"bk-stale"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteLibraryBackup("bk-stale"); !errors.Is(err, ErrNotFound) {
		t.Fatal("library deletion accepted a reserved directory under a metadata alias")
	}
	if _, err := os.Stat(pending); err != nil {
		t.Fatal("pending restore lost")
	}
	if local, err := s.ListBackups(sb.ID); err != nil || len(local) != 0 || len(s.ListAllBackups()) != 0 {
		t.Fatal("staging root visible in a backup list")
	}
}
