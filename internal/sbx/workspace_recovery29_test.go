package sbx

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRecovery29ForeignReplacement(t *testing.T) {
	dir := t.TempDir()
	source := filepath.Join(dir, "snapshot.tar.gz")
	faultMakeWorkspaceArchive(t, source, map[string]string{"marker": "kept"})
	staged, cleanup, err := stageVerifiedBackup(BackupInfo{SHA256: faultSHA256File(t, source)}, source, filepath.Join(dir, ".staging"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(staged, staged+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	cleanup()
	if data, err := os.ReadFile(staged); err != nil || string(data) != "foreign" {
		t.Fatal("cleanup removed an unrelated replacement instead of its own staging file")
	}
}

func TestRecovery29GuardOrder(t *testing.T) {
	plan := workspaceRestoreScript("/workspace", "/mnt/c/test.tar.gz", strings.Repeat("0", 64))
	for _, pair := range [][2]string{{"flock -n", "cp --"}, {"previous_restore", "cp --"}, {"write_journal", "# Exchange boundary."}, {"# Exchange complete.", "synced=yes"}} {
		if strings.Index(plan, pair[0]) < 0 || strings.Index(plan, pair[0]) >= strings.Index(plan, pair[1]) {
			t.Fatalf("missing %s before %s", pair[0], pair[1])
		}
	}
	if runtime.GOOS != "windows" {
		return
	}
	s, sb := recovery28Service(t)
	var capture string
	s.runtime.rootExecFn = func(_ *Sandbox, script string) (string, error) {
		capture = script
		return "", errors.New("stop before archive")
	}
	if _, err := s.backupWorkspace(sb, "capture"); err == nil {
		t.Fatal("expected injected failure")
	}
	if !strings.Contains(capture, "flock -n") || !strings.Contains(capture, "/proc/self/mountinfo") || strings.Index(capture, "flock -n") >= strings.Index(capture, "tar -C /") {
		t.Fatal("capture lacks a shared guest guard before tar")
	}
}

func TestRecovery29HostLockRestart(t *testing.T) {
	s, sb := recovery28Service(t)
	file := filepath.Join(s.Paths.PortsDir(), sb.ID+".op.lock")
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	previous := opLockProcessAlive
	opLockProcessAlive = func(pid int) bool { return pid != 4211 }
	defer func() { opLockProcessAlive = previous }()
	raw, err := json.Marshal(opLockOwner{PID: 4211, Op: "restore", OperationID: "prior"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	release, err := s.acquireSandboxOpLock(sb.ID, "restore", "restart")
	if err != nil {
		t.Fatal(err)
	}
	if _, e := s.acquireSandboxOpLock(sb.ID, "restore", "second"); !errors.Is(e, ErrSandboxOpBusy) {
		_ = release()
		t.Fatal("concurrent restart not excluded")
	}
	if err := release(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, e := s.acquireSandboxOpLock(sb.ID, "restore", "damaged"); !errors.Is(e, ErrSandboxOpLockCorrupt) {
		t.Fatal("ambiguous owner was reclaimed")
	}
	if raw, e := os.ReadFile(file); e != nil || string(raw) != "{" {
		t.Fatal("ambiguous lock was modified")
	}
}

func TestRecovery29ForeignCapture(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows archive path conversion")
	}
	for _, mode := range []string{"fail", "finish"} {
		t.Run(mode, func(t *testing.T) {
			s, sb := recovery28Service(t)
			root := s.Paths.BackupsDir(sb.ID)
			var path string
			s.runtime.rootExecFn = func(_ *Sandbox, _ string) (string, error) {
				parts, err := filepath.Glob(filepath.Join(root, ".staging", "bk-*"))
				if err != nil || len(parts) != 1 {
					t.Fatal("missing backup staging directory")
				}
				path = parts[0]
				if err := os.Rename(path, path+".moved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(path, "keep.txt"), []byte("independent"), 0600); err != nil {
					t.Fatal(err)
				}
				if mode == "fail" {
					return "", errors.New("simulated capture error")
				}
				faultMakeWorkspaceArchive(t, filepath.Join(path, "workspace.tar.gz"), map[string]string{"marker": "unexpected"})
				return "", nil
			}
			if _, err := s.backupWorkspace(sb, "test"); err == nil {
				t.Fatal("published an unrelated replacement as a verified backup")
			}
			if path == "" {
				t.Fatal("capture not attempted")
			}
			data, err := os.ReadFile(filepath.Join(path, "keep.txt"))
			if err != nil || string(data) != "independent" {
				t.Fatal("removed or moved a foreign replacement on capture failure")
			}
			if len(s.ListAllBackups()) != 0 {
				t.Fatal("foreign backup in library")
			}
		})
	}
}
