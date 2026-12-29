package sbx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func profileService40(t *testing.T) (*Service, *Sandbox, string) {
	s := newFeatureService(t)
	s.Paths.Roaming = s.Paths.Local
	sb := newFeatureSandbox(t, s, "")
	s.runtime = &Runtime{Paths: s.Paths, installedDistroFn: func(string) (bool, error) { return false, nil }, runningFn: func(string) (bool, error) { return false, nil }}
	return s, sb, s.Paths.BrowserDir(sb.ID)
}
func markRebuild40(t *testing.T, base, rel, contents string) {
	t.Helper()
	path := filepath.Join(base, rel)
	r34must(t, os.MkdirAll(filepath.Dir(path), 0700))
	r34must(t, os.WriteFile(path, []byte(contents), 0600))
}

func TestRebuild40PreservesProfiles(t *testing.T) {
	for _, recovery := range []bool{false, true} {
		name := "normal"
		if recovery {
			name = "compensation"
		}
		t.Run(name, func(t *testing.T) {
			s, sb, dir := profileService40(t)
			req := p003Request(t.TempDir())
			unlock, err := s.lockRebuildProfiles(t.Context(), sb.ID)
			r34must(t, err)
			defer unlock()
			if release, err := acquireBrowserProfileLock(dir, "new-window", ""); err == nil {
				release()
				t.Fatal("profile lock lost")
			}
			keep := []string{"fingerprint-profile/Default/Bookmarks", "fingerprint-profile/Default/Bookmarks.bak", "fingerprint-profile/Default/Network/Cookies", "fingerprint-profile/Local State", "Downloads/sample", "Uploads/image", "claude-desktop-managed/user-data/roaming/preferences", "personal.notes"}
			for _, rel := range keep {
				markRebuild40(t, dir, rel, "current")
			}
			other := s.Paths.BrowserDir("sbx_unrelated40")
			markRebuild40(t, other, keep[0], "unrelated")
			markRebuild40(t, other, "host-clash.yaml", "unrelated")
			generated := []string{"host-singbox.json", "host-clash.yaml", "host-xray-1.json", "host-xray-17.log", "fingerprint.json", "fingerprint-guard-extension/expected-egress.json", "claude-session-login-extension/manifest.json", "bypass/whitelist-domains.json", browserPIDFile, browserLocaleFile, browserStateFile}
			for _, rel := range generated {
				markRebuild40(t, dir, rel, "stale")
			}
			rt, ssh := s.Paths.RuntimeDir(sb.ID), filepath.Join(s.Paths.SSHAccessDir(), sb.ID)
			markRebuild40(t, rt, "vm", "old")
			markRebuild40(t, ssh, "ssh", "old")
			f := &p003FakeDeps{gone: true}
			d := f.deps()
			d.deleteOld = func() ([]string, error, error) {
				res := s.runtime.DeleteRuntimeEx(sb, false, true)
				return s.rebuildGuestDirs(sb.ID, res.Dirs), res.QueryError, res.DeleteError
			}
			d.moveAside = func(dirs []string) []string {
				if len(dirs) != 2 || dirs[0] != rt || dirs[1] != ssh {
					t.Fatal("unexpected host move list")
				}
				return s.moveRuntimeDirsAside(sb.ID, dirs)
			}
			d.removePreserved = func(dirs []string) {
				for _, dir := range dirs {
					r34must(t, os.RemoveAll(dir))
				}
			}
			d.savePorts = func() error { return s.resetRebuildBrowserRuntime(sb.ID) }
			d.cleanupCandidate = func() error { return s.cleanupRebuildCandidate(sb) }
			var creates int
			d.createCandidate = func(ctx context.Context) error {
				creates++
				for _, rel := range generated {
					if _, err := os.Lstat(filepath.Join(dir, rel)); !os.IsNotExist(err) {
						t.Fatal("stale runtime artifact", rel)
					}
				}
				if recovery && creates == 1 {
					markRebuild40(t, dir, "host-xray-1.json", "failed")
					markRebuild40(t, dir, "host-clash.yaml", "failed")
					markRebuild40(t, rt, "candidate", "failed")
					return errors.New("injected import failure")
				}
				return nil
			}
			rep, err := runRebuild(t.Context(), req, d)
			if rep == nil || !rep.Completed || rep.Compensated != recovery || (err != nil) != recovery {
				t.Fatalf("unexpected rebuild %v", err)
			}
			for _, rel := range keep {
				if readFile(filepath.Join(dir, rel)) != "current" {
					t.Fatal("lost original profile file", rel)
				}
			}
			if readFile(filepath.Join(other, keep[0])) != "unrelated" || readFile(filepath.Join(other, "host-clash.yaml")) != "unrelated" {
				t.Fatal("cross-sandbox change")
			}
			if release, err := acquireBrowserProfileLock(dir, "new-window", ""); err == nil {
				release()
				t.Fatal("profile lock not retained across rebuild")
			}
		})
	}
}

func TestRebuild40CleanupBoundaries(t *testing.T) {
	s, sb, dir := profileService40(t)
	markRebuild40(t, dir, "host-clash.yaml", "not-yet")
	markRebuild40(t, dir, "host-xray-1.pid", "unverified")
	if err := s.resetRebuildBrowserRuntime(sb.ID); !errors.Is(err, ErrProxyIdentityUnknown) || readFile(filepath.Join(dir, "host-clash.yaml")) != "not-yet" {
		t.Fatal("cleared pending process evidence")
	}
	r34must(t, os.Remove(filepath.Join(dir, "host-xray-1.pid")))
	markRebuild40(t, dir, browserStateFile, "corrupt")
	if release, err := s.lockRebuildProfiles(t.Context(), sb.ID); err == nil {
		release()
		t.Fatal("unknown browser state accepted")
	}
	markRebuild40(t, dir, "fingerprint-profile/Default/Bookmarks", "to-delete")
	res := s.runtime.DeleteRuntimeEx(sb, true, false)
	if res.DeleteError != nil {
		t.Fatal(res.DeleteError)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("explicit runtime removal unexpectedly kept the profile")
	}
}

func TestRebuild40UninstallAndFailedStart(t *testing.T) {
	s, sb, dir := profileService40(t)
	live := true
	s.runtime.installedDistroFn = func(string) (bool, error) { return live, nil }
	s.runtime.unregisterFn = func(d string) error {
		if !live || d != sb.DistroName() {
			t.Fatal("unexpected simulated distro")
		}
		live = false
		return nil
	}
	s.runtime.rootExecFn = func(_ *Sandbox, _ string) (string, error) {
		parts, err := filepath.Glob(filepath.Join(s.Paths.BackupsDir(sb.ID), ".staging", "bk-*"))
		if err != nil || len(parts) != 1 {
			t.Fatal("missing private backup dir")
		}
		faultMakeWorkspaceArchive(t, filepath.Join(parts[0], "workspace.tar.gz"), map[string]string{"project/readme": "retained"})
		return "", nil
	}
	markRebuild40(t, dir, "fingerprint-profile/Default/Bookmarks", "current")
	markRebuild40(t, dir, "host-singbox.json", "transient")
	r34must(t, s.UninstallRuntime(t.Context(), sb.ID))
	if live {
		t.Fatal("expected simulated unregister")
	}
	backups, err := s.ListBackups(sb.ID)
	if err != nil || len(backups) != 1 {
		t.Fatal("missing workspace backup")
	}
	if _, err := os.Stat(filepath.Join(dir, "host-singbox.json")); !os.IsNotExist(err) {
		t.Fatal("stale generated proxy config")
	}
	if readFile(filepath.Join(dir, "fingerprint-profile/Default/Bookmarks")) != "current" {
		t.Fatal("uninstall removed bookmarks")
	}
	live = true
	r34must(t, s.cleanupFailedStartRuntime(sb, errors.New("simulated automatic restore failure")))
	if live || readFile(filepath.Join(dir, "fingerprint-profile/Default/Bookmarks")) != "current" {
		t.Fatal("failed restore removed bookmarks")
	}
}
