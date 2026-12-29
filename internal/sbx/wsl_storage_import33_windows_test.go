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
	"time"
)

// The caller explicitly owns cleanup of this newly imported, marked QA
// distribution after the other r34 integration cases finish. No existing
// registration or custom folder can be adopted by this fixture.
func TestWSLStorage33ImportWSL(t *testing.T) {
	if os.Getenv("LEE_TEST_PRIVATE_NETNS") != "1" || os.Getenv("LEE_TEST_WSL_ROOT") == "" || os.Getenv("LEE_TEST_WSL_ROOTFS") == "" {
		t.Skip("requires an explicit fresh disposable WSL fixture")
	}
	local, roam := os.Getenv("LEE_SANDBOX_LOCAL"), os.Getenv("LEE_SANDBOX_ROAMING")
	root, image := os.Getenv("LEE_TEST_WSL_ROOT"), os.Getenv("LEE_TEST_WSL_ROOTFS")
	if os.Getenv("LEE_INTEGRATION_BOX") != "sbx_76fd2132d392ea81" || !filepath.IsAbs(local) || !filepath.IsAbs(roam) || filepath.Base(local) != "task-local" || filepath.Base(roam) != "task-roaming" || !strings.EqualFold(filepath.Dir(local), filepath.Dir(roam)) || !filepath.IsAbs(root) || !strings.EqualFold(filepath.Dir(local), filepath.Dir(root)) || strings.EqualFold(root, local) || strings.EqualFold(root, roam) || !filepath.IsAbs(image) {
		t.Fatal("unexpected integration paths")
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the opt-in custom root must be new")
	}
	if st, err := os.Lstat(image); err != nil || !st.Mode().IsRegular() {
		t.Fatal("expected a local rootfs archive")
	}
	t.Setenv("LEE_SANDBOX_ROOTFS", image)
	s, err := Open()
	r34must(t, err)
	defer s.Close()
	sb := NewSandbox("Lee disposable integration")
	sb.ID = "sbx_76fd2132d392ea81"
	sb.Timezone = "Asia/Shanghai"
	sb.Status = StatusCreating
	if state, e := s.runtime.QueryRuntimeState(sb); e != nil || state != RuntimeAbsent {
		t.Fatal("test distribution must be absent")
	}
	if _, e := s.Store.GetSandbox(sb.ID); !errors.Is(e, ErrNotFound) {
		t.Fatal("test row already exists or cannot be checked")
	}
	api := NewServer(s)
	setRoot := func(path string) wslStorageView {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"wsl_root": path})
		r := httptest.NewRequest("POST", "/api/storage/locations", strings.NewReader(string(body)))
		w := httptest.NewRecorder()
		api.storageLocationsAPI(w, r)
		var view wslStorageView
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &view) != nil {
			t.Fatalf("storage settings not saved: HTTP %d", w.Code)
		}
		return view
	}
	view := setRoot(root)
	if !strings.EqualFold(view.Default, root) {
		t.Fatal("default location not selected")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	ports, e := s.Paths.EnsurePorts(sb.ID)
	r34must(t, e)
	r34must(t, s.createSandboxRecord(ctx, sb))
	view = setRoot("")
	if view.Default != view.Builtin {
		t.Fatal("built-in default was not restored")
	}
	t.Log("default override saved and snapshotted at creation, reset applies to future sandboxes only")
	r34must(t, s.runtime.Create(ctx, sb, ports, io.Discard))
	p, e := s.runtime.registeredPlacement(sb)
	r34must(t, e)
	if !strings.EqualFold(p.Root, root) || p.RegistrationID == "" || p.DirectoryID == "" {
		t.Fatal("registered instance did not use the selected path")
	}
	if _, err := os.Stat(filepath.Join(wslInstanceDir(p.Root, sb.ID), "ext4.vhdx")); err != nil {
		t.Fatal("missing WSL disk in the selected location")
	}
	if _, err := os.Stat(wslInstanceDir(s.Paths.RuntimesDir(), sb.ID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected disk under builtin root")
	}
	r34must(t, s.runtime.RootExecContextCheck33(ctx, sb))
	sb.Status = StatusRunning
	r34must(t, s.Store.SaveSandbox(sb))
	view, err = s.storageLocations()
	r34must(t, err)
	for _, item := range view.Installations {
		if item.ID == sb.ID && item.Registered && item.Reason == "" && strings.EqualFold(item.Path, wslInstanceDir(root, sb.ID)) {
			t.Log("WSL2 registration, custom VHDX, root-owned boot gate and disposable marker verified; preserved for the caller's subsequent cases")
			return
		}
	}
	t.Fatal("storage API did not report actual registration")
}

func (r *Runtime) RootExecContextCheck33(ctx context.Context, sb *Sandbox) error {
	_, err := r.RootExecContext(ctx, sb, `set -eu
test "$(cat /proc/1/comm)" = systemd
test ! -e /workspace/.lee-disposable
test ! -L /workspace/.lee-disposable
test -f /etc/systemd/system/ssh.socket.d/31-lee-login.conf
test ! -e /run/lee-sandbox-ssh-ready
if systemctl is-active --quiet ssh.socket; then exit 1; fi
mkdir -p /workspace
printf 'lee-review-76fd2132\n' > /workspace/.lee-disposable
test "$(cat /workspace/.lee-disposable)" = lee-review-76fd2132`)
	return err
}
