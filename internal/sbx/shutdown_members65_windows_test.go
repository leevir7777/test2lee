package sbx

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/wsl2"
)

// Exercise the actual inventory validation and operation locks, with local
// directories as registrations and no calls to WSL or nft.
func TestShutdownMembers65(t *testing.T) {
	for _, mode := range []string{"same-workspace", "other-workspace", "external-leaves", "unknown-owner", "single-stop", "failed-network-read"} {
		t.Run(mode, func(t *testing.T) {
			s := newFeatureService(t)
			s.forwards = map[string]map[int]*forward{}
			var boxes []*Sandbox
			var regs []wsl2.Distro
			live := map[string]bool{}
			closed := map[string]chan struct{}{}
			for _, name := range []string{"first", "second"} {
				box := NewSandbox(name)
				boxes = append(boxes, box)
				r34must(t, s.Store.CreateSandbox(box))
				root := wslInstanceDir(s.Paths.RuntimesDir(), box.ID)
				r34must(t, os.MkdirAll(root, 0700))
				regs = append(regs, wsl2.Distro{Name: box.DistroName(), RegistrationID: name, BasePath: root, Version: 2})
				live[box.DistroName()] = true
				_, err := s.Paths.EnsurePorts(box.ID)
				r34must(t, err)
				ln, err := net.Listen("tcp4", "127.0.0.1:0")
				r34must(t, err)
				t.Cleanup(func() { ln.Close() })
				done := make(chan struct{})
				closed[box.ID] = done
				s.forwards[box.ID] = map[int]*forward{ln.Addr().(*net.TCPAddr).Port: {done: done, ln: ln}}
			}
			foreign := mode != "same-workspace"
			stops, reads, syncs := 0, 0, 0
			s.runtime = &Runtime{Paths: s.Paths,
				wslRegistrationsFn: func() ([]wsl2.Distro, error) { return regs, nil },
				runningFn:          func(name string) (bool, error) { return live[name], nil },
				stopFn: func(box *Sandbox) error {
					if !live[box.DistroName()] {
						t.Fatal("repeated or foreign stop")
					}
					stops++
					if mode == "unknown-owner" {
						return errDesktopMainChanged
					}
					live[box.DistroName()] = false
					return nil
				},
				guestInventoryFn: func(context.Context) ([]string, error) {
					reads++
					if mode == "failed-network-read" {
						return nil, os.ErrPermission
					}
					var names []string
					for name, up := range live {
						if up {
							names = append(names, name)
						}
					}
					if mode == "external-leaves" && reads == 3 {
						foreign = false
					}
					if foreign {
						names = append(names, DistroPrefix+"other")
					}
					return names, nil
				},
				ensureGuestAgentFn: func(box *Sandbox, ports ...int) error {
					if foreign || !live[box.DistroName()] || len(ports) != 0 {
						t.Fatal("unsafe peer update")
					}
					syncs++
					return nil
				}}
			if mode == "single-stop" {
				err := s.Stop(t.Context(), boxes[0].ID, nil)
				if !errors.Is(err, errExternalGuest) || stops != 1 || !live[boxes[1].DistroName()] {
					t.Fatal("single stop changed scope", err, stops)
				}
			}
			exit := func() error {
				srv := NewServer(s)
				err := srv.ExitWorkbenchWithDesktop(t.Context(), nil, func(string) bool { t.Fatal("unexpected force prompt"); return false })
				if srv.workbenchExiting.Load() != (err == nil) {
					t.Fatal("invalid exit latch")
				}
				return err
			}
			err := exit()
			if mode == "unknown-owner" || mode == "failed-network-read" {
				if err == nil || stops != 1 {
					t.Fatal("unsafe continuation", err, stops)
				}
				return
			}
			if stops != 2 {
				t.Fatal("local stops", stops, err)
			}
			for _, box := range boxes {
				select {
				case <-closed[box.ID]:
				default:
					t.Fatal("forward left open")
				}
				current, e := s.Store.GetSandbox(box.ID)
				r34must(t, e)
				if current.Status != StatusStopped || live[box.DistroName()] {
					t.Fatal("local guest left running")
				}
			}
			if foreign {
				for n := 0; n < 2; n++ {
					if err == nil || strings.Count(err.Error(), "等待共享网络规则同步") != 1 || !strings.Contains(err.Error(), "2 个沙箱已停止") || syncs != 0 || stops != 2 {
						t.Fatal("missing consolidated retry", err, syncs, stops)
					}
					for _, box := range boxes {
						v, e := s.Store.Setting(pendingDepartureKey(box.ID))
						r34must(t, e)
						if v != "pending" {
							t.Fatal("lost marker")
						}
					}
					if n == 0 {
						err = exit()
					}
				}
				foreign = false
				err = exit()
			}
			r34must(t, err)
			if stops != 2 || (mode == "same-workspace" && syncs != 1) {
				t.Fatal("unexpected re-stop or peer publication", stops, syncs)
			}
			for _, box := range boxes {
				v, e := s.Store.Setting(pendingDepartureKey(box.ID))
				r34must(t, e)
				if v != "" {
					t.Fatal("stale marker")
				}
			}
		})
	}
}
