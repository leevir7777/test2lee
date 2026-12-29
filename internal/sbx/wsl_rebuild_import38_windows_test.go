package sbx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Opt-in host integration. Never consume an existing database, distro name,
// workspace or image copy. The marker and the registration/directory
// identities must still match before removing only this test's own guest.
func TestWSLRebuild38PinnedImportWSL(t *testing.T) {
	parent, image := os.Getenv("LEE_TEST_WSL38_PARENT"), os.Getenv("LEE_TEST_WSL_ROOTFS")
	if os.Getenv("LEE_TEST_PRIVATE_NETNS") != "1" || parent == "" || image == "" {
		t.Skip("requires a fresh disposable host test and an explicit local rootfs")
	}
	if !filepath.IsAbs(parent) || filepath.Base(parent) != "wsl" || filepath.Base(filepath.Dir(parent)) != "goal38" ||
		!filepath.IsAbs(image) || filepath.Ext(image) != ".tar" || !strings.EqualFold(filepath.VolumeName(image), filepath.VolumeName(parent)) {
		t.Fatal("unrecognized fixture path")
	}
	if nearest, err := inspectWSLDirectory(parent); err != nil || !strings.EqualFold(parent, nearest) {
		t.Fatal("target is not a local fixture directory")
	}
	st, err := os.Lstat(image)
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > 1<<30 {
		t.Fatal("expected a small regular local rootfs")
	}
	space := func(min uint64) {
		t.Helper()
		free, err := probeWSLRoot(parent)
		if err != nil || free < min {
			t.Fatalf("insufficient space or unsafe destination, free MiB=%d", free>>20)
		}
		t.Logf("available MiB=%d", free>>20)
	}
	space(7 << 30)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	if dirty, sum, err := verifyRootfs(ctx, image, true); err != nil || dirty || !strings.HasPrefix(sum, "914d70ff6ae6") {
		t.Fatal("expected the verified raw image from the previous disposable fixture, no repacking")
	}
	base, err := os.MkdirTemp(parent, "pin38-")
	r34must(t, err)
	paths := Paths{Local: filepath.Join(base, "task-local"), Roaming: filepath.Join(base, "task-roaming")}
	root := filepath.Join(base, "WSL 测试")
	for _, name := range []string{"LEE_SANDBOX_STATE_DB", "LEE_SANDBOX_DB_PATH", "LEE_SANDBOX_CANDIDATE", "LEE_SANDBOX_COMMIT_TOKEN"} {
		t.Setenv(name, "")
	}
	t.Setenv("LEE_SANDBOX_LOCAL", paths.Local)
	t.Setenv("LEE_SANDBOX_ROAMING", paths.Roaming)
	t.Setenv("LEE_SANDBOX_ROOTFS", image)
	r34must(t, os.MkdirAll(paths.Local, 0700))
	r34must(t, os.MkdirAll(paths.Roaming, 0700))
	store, err := OpenStore(filepath.Join(paths.Local, "state.db"))
	r34must(t, err)
	defer store.Close()
	r := &Runtime{Paths: paths, wslStore: store}
	s := &Service{Store: store, Paths: paths, runtime: r}
	sb := NewSandbox("lee-disposable-38")
	sb.Status = StatusCreating
	if state, e := r.QueryRuntimeState(sb); e != nil || state != RuntimeAbsent {
		t.Fatal("refusing non-unique WSL test name")
	}
	mark := "lee-fixture38-" + sb.ID
	proof := filepath.Join(base, "owner38")
	r34must(t, os.WriteFile(proof, []byte(mark), 0600))
	t.Logf("fresh fixture=%s sandbox=%s", filepath.Base(base), sb.ID)
	r34must(t, s.createSandboxRecord(WithWSLRoot(ctx, root), sb))
	pin, err := r.prepareRebuildWSLImage(ctx, sb, nil)
	r34must(t, err)
	defer pin.file.Close()
	r34must(t, r.rebuildWSLReady(ctx, sb, false, pin))
	if !strings.EqualFold(pin.path, image) {
		t.Fatal("unexpected rootfs copy")
	}
	space(7 << 30)
	r34must(t, r.importWSLAt(sb, pin.path))
	placement, err := r.registeredPlacement(sb)
	r34must(t, err)
	if placement.Root != root || placement.DirectoryID == "" || placement.RegistrationID == "" {
		t.Fatal("did not confirm target path and registration")
	}
	disk := filepath.Join(wslInstanceDir(root, sb.ID), "ext4.vhdx")
	original, err := os.Stat(disk)
	r34must(t, err)
	t.Logf("pinned tar imported via WSL2; path and GUID verified, VHDX bytes=%d", original.Size())
	owned := func() bool {
		proofData, e := os.ReadFile(proof)
		current, pe := r.registeredPlacement(sb)
		actual, de := os.Stat(disk)
		return e == nil && string(proofData) == mark && pe == nil && current == placement && de == nil && os.SameFile(original, actual)
	}
	if !owned() {
		t.Fatal("lost fixture identity before starting guest")
	}
	const marker = "/workspace/.lee-disposable-38"
	check := "set -eu\ntest ! -L /workspace\ntest ! -L " + marker + "\ntest \"$(cat " + marker + ")\" = " + mark + "\nawk '{print \"boot38:\" $22}' /proc/1/stat\n"
	initial, err := r.RootExecContext(ctx, sb, "set -euC\ntest ! -L /workspace\nmkdir -p /workspace\nprintf '%s\\n' "+mark+" > "+marker+"\n"+check)
	r34must(t, err)
	initial = strings.TrimSpace(initial)
	if !strings.Contains(initial, "boot38:") {
		t.Fatal("guest marker or boot identity unavailable")
	}
	defer func() {
		cleanup, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		if !owned() {
			t.Error("fixture identity changed; refused cleanup")
			return
		}
		out, e := r.RootExecContext(cleanup, sb, check)
		if e != nil || !strings.Contains(out, "boot38:") || !owned() {
			t.Error("could not re-confirm test marker and registration; refused cleanup")
			return
		}
		result := r.DeleteRuntimeEx(sb, false, true)
		if result.DeleteError != nil || result.QueryError != nil {
			t.Errorf("marked fixture cleanup failed: %v", result.DeleteError)
			return
		}
		if state, e := r.QueryRuntimeState(sb); e != nil || state != RuntimeAbsent {
			t.Error("test registration removal unconfirmed")
			return
		}
		if _, e := os.Stat(filepath.Join(root, sb.ID)); !errors.Is(e, os.ErrNotExist) {
			t.Error("test VHDX directory remains")
			return
		}
		r34must(t, store.DeleteSandbox(sb.ID))
		t.Log("only marked private guest unregistered; registration absent, custom disk and row removed")
		space(4 << 30)
	}()
	space(4 << 30)
	if up, e := r.ObserveContext(ctx, sb); e != nil || !up {
		t.Fatal("guest is not running")
	}
	sb.Status = StatusRunning
	r34must(t, store.SaveSandbox(sb))
	// A checkpoint keeps this negative test non-destructive even if a future
	// regression lets the invalid image reach the backup phase.
	backup := rebuildBackupWorkspace
	defer func() { rebuildBackupWorkspace = backup }()
	called := false
	rebuildBackupWorkspace = func(*Service, *Sandbox) (*BackupInfo, error) {
		called = true
		return nil, errors.New("unexpected snapshot")
	}
	broken := filepath.Join(base, "truncated.tar.gz")
	r34must(t, os.WriteFile(broken, []byte{31, 139, 8, 0}, 0600))
	t.Setenv("LEE_SANDBOX_ROOTFS", broken)
	if _, err := s.Rebuild(ctx, sb.ID, "", nil); err == nil || !strings.Contains(err.Error(), "rootfs") || called {
		t.Fatal("broken source reached the snapshot stage")
	}
	if up, e := r.ObserveContext(ctx, sb); e != nil || !up || !owned() {
		t.Fatal("original runtime stopped or was replaced")
	}
	after, err := r.RootExecContext(ctx, sb, check)
	r34must(t, err)
	saved, err := store.GetSandbox(sb.ID)
	r34must(t, err)
	if strings.TrimSpace(after) != initial || saved.Status != StatusRunning {
		t.Fatal("guest process, workspace or status changed after rejected rebuild")
	}
	t.Log("damaged image rejected before snapshot; matching PID 1 start tick, running state, workspace marker, WSL registration, directory and disk identities")
}
