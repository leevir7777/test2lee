package sbx

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

type cliSetupFake struct {
	state         svc.State
	starts, stops int
	fail          bool
}

func (s *cliSetupFake) Query() (svc.Status, error) { return svc.Status{State: s.state}, nil }
func (s *cliSetupFake) Start(args ...string) error {
	if len(args) != 0 {
		return errors.New("unexpected SCM arguments")
	}
	s.starts++
	if !s.fail {
		s.state = svc.Running
	}
	return nil
}
func (s *cliSetupFake) Control(cmd svc.Cmd) (svc.Status, error) {
	if cmd != svc.Stop {
		return svc.Status{}, errors.New("unexpected SCM operation")
	}
	s.stops++
	s.state = svc.Stopped
	return s.Query()
}

func TestCLINetworkSCMTransition(t *testing.T) {
	s := &cliSetupFake{state: svc.Stopped}
	for _, target := range []bool{false, true, true, false, false} {
		if err := cliServiceTransition(s, target); err != nil {
			t.Fatal(err)
		}
	}
	if s.starts != 1 || s.stops != 1 {
		t.Fatal("repeated operation")
	}
	s.fail = true
	if cliServiceTransition(s, true) == nil || s.starts != 2 {
		t.Fatal("success reported when service never reached Running")
	}
	s.state = svc.Paused
	if cliServiceTransition(s, false) == nil || s.stops != 1 {
		t.Fatal("changed state without ownership confirmation")
	}
}

func TestCLINetworkSetupACL(t *testing.T) {
	for _, tc := range []struct {
		name, sddl   string
		parent, want bool
	}{
		{"protected", cliServiceSDDL, false, true},
		{"users-write", strings.Replace(cliServiceSDDL, "FRFX", "FA", 1), false, false},
		{"wrong-owner", strings.Replace(cliServiceSDDL, "O:BA", "O:BU", 1), false, false},
		{"unprotected", strings.Replace(cliServiceSDDL, "D:P", "D:", 1), false, false},
		{"additional-grant", cliServiceSDDL + "(A;;FA;;;WD)", false, false},
		{"missing-system", "O:BAD:P(A;;FA;;;BA)(A;;FRFX;;;BU)", false, false},
		{"parent-broad", "O:BAD:P(A;;FA;;;BA)(A;;FA;;;AU)", true, false},
		{"parent-rx", "O:BAD:P(A;;FA;;;BA)(A;;FRFX;;;BU)", true, true},
		{"parent-delete-child", "O:BAD:P(A;;FA;;;BA)(A;;0x40;;;AU)", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd, e := windows.SecurityDescriptorFromString(tc.sddl)
			if e != nil {
				t.Fatal(e)
			}
			if cliServiceACL(sd, tc.parent) != tc.want {
				t.Fatalf("unexpected ACL decision for %s", tc.sddl)
			}
		})
	}
	// Reads Program Files metadata only. No service, directory or rule is created.
	dir, e := cliNetworkServiceDir()
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("Program Files parent accepted: %t", cliServiceParent(dir))
	if cliServiceParent(filepath.Join(dir, "other")) || cliNetworkDirTrusted(t.TempDir()) || cliNetworkFileTrusted(filepath.Join(dir, "extra.dll")) {
		t.Fatal("unmanaged path was trusted")
	}
	if !isElevated() {
		if !errors.Is(cliInstallNetworkService(), windows.ERROR_ELEVATION_REQUIRED) || !errors.Is(cliUninstallNetworkService(), windows.ERROR_ELEVATION_REQUIRED) {
			t.Fatal("ordinary process reached service operations")
		}
	}
}

func TestCLINetworkSCMOwnership(t *testing.T) {
	exe := `C:\Program Files\LeeSandboxNetwork\LeeSandboxNetwork.exe`
	base := cliServiceCreateConfig()
	if base.StartType != mgr.StartAutomatic || base.ServiceType != windows.SERVICE_WIN32_OWN_PROCESS ||
		base.ServiceStartName != "LocalSystem" || base.Password != "" || base.BinaryPathName != "" {
		t.Fatal("unexpected service configuration")
	}
	dir, err := cliNetworkServiceDir()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(dir, cliNetworkBinaryName), exe} {
		// mgr.CreateService constructs its command line with syscall.EscapeArg.
		base.BinaryPathName = syscall.EscapeArg(path) + " " + syscall.EscapeArg(cliNetworkServiceArg)
		args, err := windows.DecomposeCommandLine(base.BinaryPathName)
		if err != nil || len(args) != 2 || args[0] != path || args[1] != "__lee-network-service" || !cliServiceOwnConfig(base, path) {
			t.Fatalf("incorrect service command line %q", base.BinaryPathName)
		}
	}
	for _, edit := range []func(*mgr.Config){
		func(c *mgr.Config) { c.DisplayName += " other" },
		func(c *mgr.Config) { c.Description = "" },
		func(c *mgr.Config) { c.BinaryPathName += " --other" },
		func(c *mgr.Config) { c.BinaryPathName = strings.ReplaceAll(c.BinaryPathName, "\"", "") },
		func(c *mgr.Config) { c.BinaryPathName = strings.Replace(c.BinaryPathName, "Program Files", "Users", 1) },
		func(c *mgr.Config) { c.ServiceType = windows.SERVICE_WIN32_SHARE_PROCESS },
		func(c *mgr.Config) { c.ServiceStartName = "NT AUTHORITY\\LocalService" },
	} {
		c := base
		edit(&c)
		if cliServiceOwnConfig(c, exe) {
			t.Fatal("trusted a different existing service")
		}
	}
}

// Exercise the real directory rename and rollback sequence entirely in a
// per-test scratch folder. The service operations are in-memory callbacks.
func TestCLINetworkServiceFileSwap(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		upgrading, fail, collision bool
		want, order                string
	}{
		{"first", false, false, false, "new", "start"},
		{"upgrade", true, false, false, "new", "start clean"},
		{"new-failed", false, true, false, "", "start stop clean"},
		{"upgrade-failed", true, true, false, "old", "start stop restore clean"},
		{"unrelated", false, false, true, "old", "clean"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir, stage := filepath.Join(root, "actual"), filepath.Join(root, "staged")
			bundle := func(p, value string) {
				if e := os.Mkdir(p, 0700); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(filepath.Join(p, "marker"), []byte(value), 0600); e != nil {
					t.Fatal(e)
				}
			}
			value := func() string {
				raw, e := os.ReadFile(filepath.Join(dir, "marker"))
				if e != nil && !os.IsNotExist(e) {
					t.Fatal(e)
				}
				return string(raw)
			}
			bundle(stage, "new")
			if tc.upgrading || tc.collision {
				bundle(dir, "old")
			}
			var calls []string
			step := func(label, expected string) error {
				calls = append(calls, label)
				if value() != expected {
					t.Fatalf("wrong published files at %s", label)
				}
				return nil
			}
			err := cliSwapService(dir, stage, tc.upgrading, func() error {
				step("start", "new")
				if tc.fail {
					return errors.New("simulated start refusal")
				}
				return nil
			}, func() error { return step("stop", "new") }, func() error { return step("restore", "old") }, func(p string) error {
				if filepath.Dir(p) != root || p == dir {
					t.Fatal("outside fixture")
				}
				step("clean", tc.want)
				if e := os.Remove(filepath.Join(p, "marker")); e != nil {
					return e
				}
				return os.Remove(p)
			})
			if (err != nil) != (tc.fail || tc.collision) || value() != tc.want || strings.Join(calls, " ") != tc.order {
				t.Fatalf("err=%v value=%q calls=%v", err, value(), calls)
			}
		})
	}
}
