package sbx

import (
	"errors"
	"github.com/leevir7777/Lee-sandbox/internal/claudeinject"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestClientJob64(t *testing.T) {
	if os.Getenv("LEE_CHILD_JOB64") == "yes" {
		time.Sleep(20 * time.Second)
		return
	}
	profile := filepath.Join(t.TempDir(), "profile")
	cmd := exec.Command(os.Args[0], "-test.run=^TestClientJob64$")
	cmd.Env = append(os.Environ(), "LEE_CHILD_JOB64=yes")
	if err := startManagedClient(cmd, profile); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	ids, err := clientJobMembers(profile)
	if err != nil || len(ids) != 1 || ids[0] != cmd.Process.Pid {
		t.Fatalf("reopen job: %v %v", ids, err)
	}
	if err := startManagedClient(exec.Command(os.Args[0], "-test.run=^$"), profile); err == nil {
		t.Fatal("duplicate launch")
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if err := waitClientJob(t.Context(), profile); err != nil {
		t.Fatal(err)
	}
}

// The launcher exits, taking every launcher-owned handle with it. A new
// desktop host must rediscover the correct job while the root is alive.
// This test uses its own test executable in place of a signed image and
// calls the helper-only stage after the production signature gate.
func TestDesktopJobHandoff64(t *testing.T) {
	mode := os.Getenv("LEE_JOB_STAGE64")
	if mode != "" {
		dir := os.Getenv("LEE_JOB_FIXTURE64")
		if mode == "helper" {
			time.Sleep(45 * time.Second)
			return
		}
		args := []string{"-test.run=^TestDesktopJobHandoff64$", "--", "--type=utility"}
		cmd := exec.Command(os.Args[0], args...)
		next := "root"
		if mode == "root" {
			next = "helper"
		}
		cmd.Env = append(os.Environ(), "LEE_JOB_STAGE64="+next)
		if mode == "launcher" {
			r34must(t, startManagedClient(cmd, dir))
		} else {
			r34must(t, cmd.Start())
		}
		r34must(t, os.WriteFile(filepath.Join(dir, next), []byte(strconv.Itoa(cmd.Process.Pid)), 0600))
		if mode == "root" {
			for end := time.Now().Add(35 * time.Second); time.Now().Before(end); {
				if _, err := os.Stat(filepath.Join(dir, "exit")); err == nil {
					return
				}
				time.Sleep(80 * time.Millisecond)
			}
		}
		return
	}
	s := newFeatureService(t)
	box := newFeatureSandbox(t, s, "")
	profile := filepath.Join(claudeinject.DefaultManagedDir(s.Paths.BrowserDir(box.ID)), "user-data")
	r34must(t, os.MkdirAll(profile, 0700))
	launcher := exec.Command(os.Args[0], "-test.run=^TestDesktopJobHandoff64$")
	launcher.Env = append(os.Environ(), "LEE_JOB_STAGE64=launcher", "LEE_JOB_FIXTURE64="+profile)
	r34must(t, launcher.Run())
	pid := func(name string) int {
		for end := time.Now().Add(12 * time.Second); time.Now().Before(end); {
			raw, err := os.ReadFile(filepath.Join(profile, name))
			if err == nil {
				if id, e := strconv.Atoi(string(raw)); e == nil {
					return id
				}
			}
			time.Sleep(80 * time.Millisecond)
		}
		t.Fatal("missing test process")
		return 0
	}
	root, helper := pid("root"), pid("helper")
	stamp := liveDesktopStartMS(root)
	if stamp <= 0 {
		t.Fatal("root vanished")
	}
	r34must(t, s.rememberDesktopStart(box.ID, &desktopLaunchSettings{lang: "en-US", timezone: "Asia/Shanghai", socks: 65533}, root, stamp))
	rec, err := s.desktopRestartRecord(box.ID)
	r34must(t, err)
	target := &workbenchDesktop{rec: rec, exe: os.Args[0], label: box.Name, helpersOnly: true}
	yes := workbenchExitProgress{confirmForce: func(string) bool { return true }}
	if err = s.closeOrphanDesktop(t.Context(), box, target, yes); err == nil {
		t.Fatal("receipt alone was accepted")
	}
	_, _ = NewDesktopServer(s)
	ids, err := clientJobMembers(profile)
	if err != nil || len(ids) != 2 {
		t.Fatal("job did not survive launcher", len(ids), err)
	}
	r34must(t, os.WriteFile(filepath.Join(profile, "exit"), nil, 0600))
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && liveDesktopStartMS(root) != 0; {
		time.Sleep(100 * time.Millisecond)
	}
	if liveDesktopStartMS(root) != 0 || liveDesktopStartMS(helper) <= 0 {
		t.Fatal("no orphan fixture")
	}
	no := workbenchExitProgress{confirmForce: func(string) bool { return false }}
	if err = s.closeOrphanDesktop(t.Context(), box, target, no); !errors.Is(err, ErrWorkbenchExitCancelled) || liveDesktopStartMS(helper) <= 0 {
		t.Fatal("decline", err)
	}
	r34must(t, s.closeOrphanDesktop(t.Context(), box, target, yes))
	if liveDesktopStartMS(helper) != 0 {
		t.Fatal("orphan remained")
	}
	t.Log("retained unprofiled helper on decline, confirmed exit on retry after launcher handover")
}
