package sbx

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"github.com/leevir7777/Lee-sandbox/internal/winprocess"
	"golang.org/x/sys/windows"
)

// A disposable parent and child exercise actual creation times, parent PID,
// SID/session, command lines and handle-based termination below the signed
// installation gate. The executable is the test binary, not Claude.
func TestLegacyDesktopOrphan65(t *testing.T) {
	if mode := os.Getenv("LEE_LEGACY65"); mode != "" {
		if mode == "helper" {
			time.Sleep(30 * time.Second)
			return
		}
		dir := os.Getenv("LEE_LEGACY65_DIR")
		child := exec.Command(os.Args[0], "-test.run=^TestLegacyDesktopOrphan65$", "--", "--type=utility", "--user-data-dir="+dir)
		child.Env = append(os.Environ(), "LEE_LEGACY65=helper")
		r34must(t, child.Start())
		r34must(t, os.WriteFile(filepath.Join(dir, "child"), []byte(strconv.Itoa(child.Process.Pid)), 0600))
		return
	}
	s := newFeatureService(t)
	box := newFeatureSandbox(t, s, "")
	profile := filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(box.ID)), "user-data")
	r34must(t, os.MkdirAll(profile, 0700))
	launcher := exec.Command(os.Args[0], "-test.run=^TestLegacyDesktopOrphan65$")
	launcher.Env = append(os.Environ(), "LEE_LEGACY65=parent", "LEE_LEGACY65_DIR="+profile)
	r34must(t, launcher.Start())
	born := processCreationMS(launcher.Process.Pid)
	r34must(t, launcher.Wait())
	raw, e := os.ReadFile(filepath.Join(profile, "child"))
	r34must(t, e)
	pid, e := strconv.Atoi(string(raw))
	r34must(t, e)
	r34must(t, s.rememberDesktopStart(box.ID, &desktopLaunchSettings{lang: "en-US", timezone: box.Timezone, socks: 65432}, launcher.Process.Pid, born))
	rec, e := s.desktopRestartRecord(box.ID)
	r34must(t, e)
	target := &workbenchDesktop{rec: rec, exe: os.Args[0], legacyHelpers: true, label: box.Name}
	scan := func(ctx context.Context, dir string) ([]winprocess.Command, error) {
		if dir != profile {
			t.Fatal("changed scope")
		}
		if liveDesktopStartMS(pid) == 0 {
			return nil, nil
		}
		row, e := winprocess.ByPID(ctx, pid)
		return []winprocess.Command{row}, e
	}
	attempt := func(confirm func(string) bool) error {
		return s.closeLegacyDesktop(t.Context(), box, target, workbenchExitProgress{confirmForce: confirm}, scan)
	}
	if err := attempt(nil); err == nil || liveDesktopStartMS(pid) <= 0 {
		t.Fatal("no dialog")
	}
	if err := attempt(func(string) bool { return false }); !errors.Is(err, ErrWorkbenchExitCancelled) || liveDesktopStartMS(pid) <= 0 {
		t.Fatal("decline", err)
	}
	saved, e := s.Store.Setting(desktopStartKey(box.ID))
	r34must(t, e)
	if err := attempt(func(string) bool {
		r34must(t, s.Store.SetSetting(desktopStartKey(box.ID), ""))
		return true
	}); err == nil || liveDesktopStartMS(pid) <= 0 {
		t.Fatal("receipt change")
	}
	r34must(t, s.Store.SetSetting(desktopStartKey(box.ID), saved))
	control := exec.Command(os.Args[0], "-test.run=^TestLegacyDesktopOrphan65$", "--", "--type=utility", "--user-data-dir="+profile)
	control.Env = append(os.Environ(), "LEE_LEGACY65=helper")
	r34must(t, control.Start())
	defer func() { _ = control.Process.Kill(); _ = control.Wait() }()
	wrong := func(ctx context.Context, dir string) ([]winprocess.Command, error) {
		row, e := winprocess.ByPID(ctx, control.Process.Pid)
		return []winprocess.Command{row}, e
	}
	tree, e := s.pinLegacyDesktop(t.Context(), box, target, wrong)
	tree.close()
	if e == nil {
		t.Fatal("unrelated parent accepted")
	}
	r34must(t, attempt(func(name string) bool { return name == box.Name }))
	if liveDesktopStartMS(pid) != 0 || liveDesktopStartMS(control.Process.Pid) <= 0 {
		t.Fatal("wrong helper")
	}
}

func TestLegacyDesktopProfile65(t *testing.T) {
	profile := filepath.Join(t.TempDir(), "managed profile")
	exe := os.Args[0]
	dir := "--user-data-dir=" + profile
	role := "--type=utility"
	for i, args := range [][]string{{dir, role}, {dir, dir, role}, {dir, role, "--type=renderer"}, {dir + "2", role}, {dir, "--type=foreign"}, {role}, {"--user-data-dir", profile, role}, {dir, role, "/user-data-dir=other"}} {
		if legacyDesktopArgs(windows.ComposeCommandLine(append([]string{exe}, args...)), profile, exe) != (i == 0) {
			t.Fatal("profile case", i)
		}
	}
}
