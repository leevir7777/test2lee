package sbx

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// Registration, runtime state and commands are all simulated. Only the
// directory identity and free-space query touch the local temp volume.
func TestResourceOwner46(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		name := "bound"
		if legacy {
			name = "legacy"
		}
		t.Run(name, func(t *testing.T) {
			s, rows := storage33Fixture(t)
			r := s.runtime
			sb := NewSandbox("test")
			sb.Status = StatusRunning
			r34must(t, s.Store.CreateSandbox(sb))
			root := filepath.Join(s.Paths.Local, "previous root")
			path := wslInstanceDir(root, sb.ID)
			r34must(t, os.MkdirAll(path, 0700))
			id, err := wslDirIdentity(path)
			r34must(t, err)
			own := wsl2.Distro{Name: sb.DistroName(), RegistrationID: "original", Version: 2, BasePath: path}
			if !legacy {
				r34must(t, r.saveWSLPlacement(sb.ID, wslPlacement{Root: root, DirectoryID: id, RegistrationID: own.RegistrationID}))
			}
			policy := ResourceAdmission{Revision: 1, MinCPUs: 1}
			r34must(t, s.Store.SetSetting(resourceAdmissionPrefix+sb.ID, jsonText(policy)))
			running := true
			observed, commands := 0, 0
			r.runningFn = func(name string) (bool, error) {
				observed++
				if name != sb.DistroName() {
					t.Fatal("wrong target")
				}
				return running, nil
			}
			replaceDuringRead := false
			r.scriptFn = func(box *Sandbox, script string) (string, error) {
				commands++
				if !running || box.ID != sb.ID {
					t.Fatal("wrong or sleeping guest")
				}
				if replaceDuringRead {
					(*rows)[0].RegistrationID = "replacement"
				}
				switch script {
				case wrapGuestLocaleScript(box, wslResourceProbe):
					return measured42, nil
				case wrapGuestLocaleScript(box, guestStatsScript):
					return "cpu_first=cpu 1 2 3 4\ncpu_second=cpu 2 2 3 5\ndisk_total_kb=8192\ndisk_used_kb=2049\n", nil
				default:
					t.Fatal("unexpected guest operation")
					return "", nil
				}
			}
			ctx := t.Context()
			status := func(want string) SandboxResources {
				t.Helper()
				before := observed
				res, err := s.Resources(ctx, sb.ID)
				if err != nil || res.ProbeStatus != want || observed != before+1 {
					t.Fatal("wrong state or extra WSL query", res.ProbeStatus, err)
				}
				if want == "unknown" && (res.ActualAvailable || res.HostDiskFreeMB != nil || res.CPUs != 0 || res.AdmissionStatus != "unknown") {
					t.Fatal("used unverified data")
				}
				return res
			}
			warning := func(want bool) {
				t.Helper()
				v, e := s.storageLocations()
				if e != nil || len(v.Installations) != 1 || (v.Installations[0].Reason != "") != want {
					t.Fatal("wrong storage warning", e)
				}
			}
			reset := func() { *rows = []wsl2.Distro{own} }
			reset()
			warning(false)
			if res := status("available"); !res.ActualAvailable || res.CPUs != 4 || res.HostDiskFreeMB == nil || res.AdmissionStatus != "ready" {
				t.Fatal("valid owner rejected")
			}
			r34must(t, r.checkStartResources(ctx, sb, policy))
			hostOnly := ResourceAdmission{Revision: 2, MinHostDiskMB: 1}
			r34must(t, r.checkStartResources(ctx, sb, hostOnly))
			before := observed
			if st, err := r.GuestStats(sb); err != nil || !st.Running || st.DiskTotalMB != 8 || observed != before+1 {
				t.Fatal("bad overview or extra WSL query", err)
			}
			invalid := func() {
				t.Helper()
				before := commands
				status("unknown")
				warning(true)
				if err := r.checkStartResources(ctx, sb, policy); err == nil {
					t.Fatal("CPU-only policy admitted unknown owner")
				}
				if err := r.checkStartResources(ctx, sb, hostOnly); err == nil {
					t.Fatal("host-only policy accepted stale or missing live registration")
				}
				if _, err := r.GuestStats(sb); !errors.Is(err, errResourceOwner) {
					t.Fatal("overview accepted wrong guest")
				}
				if commands != before {
					t.Fatal("queried mismatched distribution")
				}
				reset()
			}
			(*rows)[0].Version = 1
			invalid()
			(*rows)[0].BasePath = filepath.Dir(path)
			invalid()
			*rows = append(*rows, wsl2.Distro{Name: "unrelated", RegistrationID: "other", BasePath: path, Version: 2})
			invalid()
			*rows = nil
			invalid()
			if !legacy {
				(*rows)[0].RegistrationID = "other"
				invalid()
				r34must(t, os.Rename(path, path+".original"))
				r34must(t, os.Mkdir(path, 0700))
				invalid()
				r34must(t, os.Remove(path))
				r34must(t, os.Rename(path+".original", path))
			}
			// Even an otherwise valid, unbound legacy path must not switch
			// registrations halfway through a read.
			replaceDuringRead = true
			status("unknown")
			reset()
			if err := r.checkStartResources(ctx, sb, policy); err == nil {
				t.Fatal("admitted mixed sample")
			}
			reset()
			if _, err := r.GuestStats(sb); !errors.Is(err, errResourceOwner) {
				t.Fatal("accepted mixed overview")
			}
			reset()
			replaceDuringRead = false
			running = false
			before = commands
			if res := status("stopped"); res.AdmissionStatus != "pending" {
				t.Fatal("stopped guest not pending")
			}
			if err := r.checkStartResources(ctx, sb, policy); err == nil {
				t.Fatal("admitted stopped guest")
			}
			if st, err := r.GuestStats(sb); err != nil || st.Running || commands != before {
				t.Fatal("stopped guest queried", err)
			}
			*rows = nil
			r34must(t, s.Store.SetSetting(resourceAdmissionPrefix+sb.ID, jsonText(hostOnly)))
			if a, e := s.resourcePreflight(ctx, sb, false); e != nil || a != hostOnly || commands != before {
				t.Fatal("stopped restoration did not retain the reserved root", e)
			}
			reset()
			running = true
			status("available")
			warning(false)
			if _, bound, e := r.storedWSLPlacement(sb.ID); e != nil || bound == legacy {
				t.Fatal("read changed stored placement")
			}
		})
	}
}

func TestResourceOwner46Unknown(t *testing.T) {
	s, _ := storage33Fixture(t)
	sb := NewSandbox("test")
	sb.Status = StatusRunning
	r34must(t, s.Store.CreateSandbox(sb))
	r := s.runtime
	r.runningFn = func(string) (bool, error) { return true, nil }
	r.wslRegistrationsFn = func() ([]wsl2.Distro, error) { return nil, errors.New("private fixture") }
	r.guestContextFn = func(context.Context, *Sandbox, string, string) (string, error) {
		t.Fatal("queried guest during registry failure")
		return "", nil
	}
	res, e := s.Resources(t.Context(), sb.ID)
	if e != nil || res.ProbeStatus != "unknown" || res.Note != errResourceOwner.Error() || res.ActualAvailable {
		t.Fatal("registry error misreported")
	}
}
