package sbx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// Guest operations are simulated, but the grants, Windows directory
// identities, DB, lifecycle lock and observation state are real.
func TestMountReconnectAndRevoke(t *testing.T) {
	s := newFeatureService(t)
	sb := newFeatureSandbox(t, s, "")
	up, uncertain := true, false
	calls := 0
	active := map[string]bool{}
	s.runtime = &Runtime{runningFn: func(string) (bool, error) {
		if uncertain {
			return false, errors.New("unknown")
		}
		return up, nil
	}, guestContextFn: func(ctx context.Context, _ *Sandbox, user, script string) (string, error) {
		calls++
		if user != "root" || !strings.Contains(script, "os.O_NOFOLLOW") || !strings.Contains(script, "/usr/bin/nsenter --target 1 --mount --") {
			t.Fatal("invalid guest execution")
		}
		var guest string
		for _, p := range []string{"/workspace/project", "/workspace/second"} {
			if strings.Contains(script, shQuote(p)) {
				guest = p
			}
		}
		if guest == "" {
			t.Fatal("missing destination")
		}
		switch {
		case strings.Contains(script, "- 'check' "):
			if active[guest] {
				return "mounted\n", nil
			}
			return "missing\n", nil
		case strings.Contains(script, "- 'ensure' "):
			active[guest] = true
			return "mounted\n", nil
		case strings.Contains(script, "- 'remove' "):
			delete(active, guest)
			return "removed\n", nil
		}
		return "", errors.New("unexpected")
	}}
	first, second := t.TempDir(), t.TempDir()
	mounts, err := s.SetDirMounts(sb.ID, []DirMount{
		{HostPath: first, GuestPath: "/workspace/project", ReadOnly: true},
		{HostPath: second, GuestPath: "/workspace/second"},
	})
	if err != nil || len(mounts) != 2 {
		t.Fatal("multiple explicit roots", err, mounts)
	}
	if mounts[0].GrantID == mounts[1].GrantID || mounts[0].SourceID == "" || calls != 0 {
		t.Fatal("grant or stopped-state failure", mounts)
	}
	ctx := context.Background()
	s.mountMonitorTick(ctx)
	if calls != 0 {
		t.Fatal("woke stopped sandbox")
	}
	sb.Status = StatusRunning
	if err = s.Store.SaveSandbox(sb); err != nil {
		t.Fatal(err)
	}
	up = false
	s.mountMonitorTick(ctx)
	up, uncertain = true, true
	s.mountMonitorTick(ctx)
	uncertain = false
	if calls != 0 {
		t.Fatal("ran guest on unknown or stopped status")
	}
	s.mountMonitorTick(ctx)
	if len(active) != 2 {
		t.Fatal("initial apply failed", s.loadMountObservations(sb.ID))
	}
	delete(active, mounts[0].GuestPath)
	got, err := s.DirMounts(sb.ID)
	if err != nil || got[0].Status == "mounted" || len(active) != 1 {
		t.Fatal("read side effect or stale status", got, err)
	}
	s.mountMonitorTick(ctx)
	if len(active) != 2 {
		t.Fatal("missing automatic recovery")
	}
	unlock, err := s.acquireSandboxOpLock(sb.ID, "stop", "")
	if err != nil {
		t.Fatal(err)
	}
	before := calls
	s.mountMonitorTick(ctx)
	if err := unlock(); err != nil || calls != before {
		t.Fatal("monitor conflicted with stop", err)
	}
	got, err = s.SetDirMounts(sb.ID, mounts[1:])
	if err != nil || len(got) != 1 || len(active) != 1 || got[0].Status != "mounted" {
		t.Fatal("revoke", err, got)
	}
	if err = s.saveMountGrants(sb.ID, nil); err != nil {
		t.Fatal(err)
	}
	before = calls
	s.mountMonitorTick(ctx)
	if calls != before || s.loadMountObservations(sb.ID)[mounts[1].GuestPath].Status != "failed" {
		t.Fatal("lost authorization was automatically restored")
	}
}

func TestMountSourceBinding(t *testing.T) {
	s := newFeatureService(t)
	sb := newFeatureSandbox(t, s, "")
	s.runtime = &Runtime{}
	base := t.TempDir()
	host := filepath.Join(base, "project")
	if err := os.Mkdir(host, 0700); err != nil {
		t.Fatal(err)
	}
	row := DirMount{HostPath: host, GuestPath: "/workspace/project"}
	rows, e := s.SetDirMounts(sb.ID, []DirMount{row})
	if e != nil || len(rows) != 1 {
		t.Fatal(e)
	}
	m := rows[0]
	if _, err := s.verifiedMountSource(sb.ID, m); err != nil {
		t.Fatal(err)
	}
	if _, err := s.verifiedMountSource("other", m); err == nil {
		t.Fatal("cross-account grant")
	}
	nested := row
	nested.GuestPath += "/sub"
	if _, err := s.SetDirMounts(sb.ID, []DirMount{row, nested}); err == nil {
		t.Fatal("nested mapping accepted")
	}
	if err := os.Rename(host, filepath.Join(base, "old")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(host, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.verifiedMountSource(sb.ID, m); err == nil {
		t.Fatal("accepted replaced directory")
	}
	for _, bad := range []string{`C:relative`, `C:\project\..\Windows`, `\\server\folder`, `C:\doc:alt`, `\\?\C:\unsafe`} {
		if _, e := wslPath(bad); e == nil {
			t.Fatal("accepted invalid host", bad)
		}
	}
}

func TestMountRejectsParentJunction(t *testing.T) {
	// Check the compatibility junction's attributes only. No developer
	// mode or symlink privilege, junction creation or target traversal.
	root := filepath.Join(os.Getenv("SystemDrive")+`\`, "Documents and Settings")
	if ok, e := isReparsePoint(root); e != nil || !ok {
		t.Skip("no compatibility junction")
	}
	for _, candidate := range []string{root, filepath.Join(root, "not-a-real-child")} {
		if _, _, e := checkedMountDirectory(candidate); !errors.Is(e, ErrInvalid) {
			t.Fatalf("junction accepted: %s (%v)", candidate, e)
		}
	}
}

func TestMountGuestReadonlyWSL(t *testing.T) {
	name := os.Getenv("LEE_READONLY_WSL_GUEST")
	if name == "" {
		t.Skip("opt in with the exact name of an already running test guest")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, tc := range []struct {
		source, dst, want string
		rejected          bool
	}{
		{"/mnt/c/Users", "/workspace/lee-test-missing-b3861", "missing", false},
		{"/mnt/c", "/mnt/c", "mounted", false},
		{"/mnt/c/Users", "/mnt/c", "其他映射", true},
	} {
		all, err := wsl2.RunningContext(ctx)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, n := range all {
			found = found || n == name
		}
		if !found {
			t.Fatal("guest is stopped, no guest command issued")
		}
		// Check only: do not submit the setup/removal operations or use root.
		cmd, err := wsl2.NewCommandContext(ctx, "-d", name, "--cd", "/", "--user", "workspace", "--exec", "/usr/bin/python3", "-I", "-S", "-B", "-", "check", tc.source, tc.dst, "rw")
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stdin = strings.NewReader(guestMountProgram)
		out, err := cmd.CombinedOutput()
		if (err != nil) != tc.rejected || !strings.Contains(string(out), tc.want) {
			t.Fatalf("readonly check %s: %s (%v)", tc.dst, out, err)
		}
	}
}
