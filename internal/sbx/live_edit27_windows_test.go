//go:build windows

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

// Run the edit and compensation paths against disposable real proxy processes.
// The only read from the daily store is the user's selected US link. Neither
// the real sandboxes nor their proxy processes are used as edit targets.
func TestLiveEdit27IdleCheck(t *testing.T) {
	if os.Getenv("LEE_QA_EDIT27") != "1" {
		t.Skip("read only observation of registered boxes")
	}
	reader, err := OpenForCompletion()
	if err != nil {
		t.Fatal("read state")
	}
	defer reader.Close()
	reader.runtime, err = NewRuntime(reader.Paths)
	if err != nil {
		t.Fatal("runtime")
	}
	boxes, err := reader.Store.ListSandboxes()
	if err != nil {
		t.Fatal("no rows")
	}
	protected, idle, unknown := 0, 0, 0
	for _, sb := range boxes {
		switch sb.Status {
		case StatusRunning:
			if reader.confirmIdleEdit(sb) == nil {
				t.Fatal("active runtime reported idle")
			}
			protected++
		case StatusError:
			if reader.confirmIdleEdit(sb) == nil {
				idle++
			} else {
				unknown++
			}
		}
	}
	t.Logf("read only observation, running protected=%d idle error rows=%d ambiguous error rows=%d", protected, idle, unknown)
	if unknown > 0 {
		t.Error("unconfirmed runtime must remain protected")
	}
}

func TestLiveEdit27(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	bin := os.Getenv("LEE_TEST_RUNTIME_BIN")
	if os.Getenv("LEE_QA_EDIT27") != "1" || len(ids) != 2 || ids[0] == ids[1] || bin == "" {
		t.Skip("explicitly opt into isolated local edit check")
	}
	reader, err := OpenForCompletion()
	if err != nil {
		t.Fatal("sandbox reader")
	}
	defer reader.Close()
	for k, v := range map[string]string{"XRAY": "xray", "SINGBOX": "sing-box", "MIHOMO": "mihomo"} {
		t.Setenv("LEE_SANDBOX_"+k, filepath.Join(bin, v+"-windows-amd64.exe"))
	}
	s := newV030Service(t)
	if s.Paths.Local == reader.Paths.Local || s.Paths.Roaming == reader.Paths.Roaming {
		t.Fatal("isolated test profile required")
	}

	real, e := reader.Store.GetSandbox(ids[0])
	if e != nil || real.CustomEgressID == "" {
		t.Fatal("read selection")
	}
	entry, e := reader.Store.GetEgress(real.CustomEgressID)
	if e != nil || !isVLESSLink(entry.NodeLink) {
		t.Fatal("selection unavailable")
	}
	for _, k := range []string{KernelClash, KernelSingbox} {
		t.Run(k, func(t *testing.T) {
			tmp := newV030Service(t)
			if tmp.Paths.Local == reader.Paths.Local || tmp.Paths.Roaming == reader.Paths.Roaming {
				t.Fatal("isolation")
			}
			sb := NewSandbox("temporary edit fixture")
			n, e := NewEgress("temporary comparison", entry.NodeLink)
			if e != nil || tmp.Store.CreateEgress(n) != nil {
				t.Fatal("temp")
			}
			sb.Status = StatusRunning
			sb.CustomEgressID = n.ID
			sb.ProxyConfigJSON = n.ProxyConfigJSON
			r34must(t, tmp.Store.CreateSandbox(sb))
			r34must(t, tmp.Store.addLine(sb.ID, n.ID, 0))
			r34must(t, tmp.Store.SetSetting(kernelSettingKey(sb.ID), k))
			r34must(t, tmp.ensureGuestProxyCredential(sb))
			ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
			defer cancel()
			dir := tmp.Paths.BrowserDir(sb.ID)
			defer func() {
				if StopProxyAt(dir) != nil {
					t.Error("cleanup")
				}
			}()
			if tmp.startProxyForKernel(ctx, sb, k, nil) != nil {
				t.Fatal("startup")
			}
			p, e := tmp.Paths.LookupPorts(sb.ID)
			check := func() bool {
				return e == nil && tmp.proxyIdentityMatches(p, sb, k) && guestBindingsCurrent(dir, k, p.VMSocks, sb) && tmp.verifyLaunchRoute(sb, p) == nil && xraySidecarsHealthy(dir, []*Egress{n})
			}
			if !check() {
				t.Fatal("ownership missing")
			}

			snapshot, e := tmp.Store.GetSandbox(sb.ID)
			if e != nil {
				t.Fatal("snapshot")
			}
			if _, e = tmp.UpdateEgress(n.ID, "fresh temporary label", "", ""); e != nil {
				t.Fatalf("commit failed: owner=%t conflict=%t degraded=%t rollback=%t strict=%t", errors.Is(e, errEditOwner), errors.Is(e, errEditChanged), strings.Contains(e.Error(), "degraded"), strings.Contains(e.Error(), "已恢复"), strings.Contains(e.Error(), "出口未通过"))
			}
			actual, e := tmp.Store.GetEgress(n.ID)
			if e != nil || actual.Name != "fresh temporary label" || !check() {
				t.Fatal("commit did not match running process")
			}
			t.Log("fresh edit verified through real runtime and persisted")
			count := 0
			ops := egressEditOps{owner: ownedEditProxy, stop: stopEditProxy, probe: func(s *Service, ctx context.Context, box *Sandbox) ExitIPInfo {
				p := s.probeSandboxProxyStrict(ctx, box)
				count++
				if !p.OK || p.IP == "" || p.Source != "sandbox-strict" {
					t.Error("missing independent proof")
				}
				if count == 1 {
					p.OK = false
					p.IP = ""
					p.ErrorClass = ErrClassProxyUnverified
				}
				return p
			}}
			_, e = tmp.updateEgress(n.ID, "reject this label", "", "", ops)
			if e == nil || count != 2 || !strings.Contains(e.Error(), "已恢复") || strings.Contains(e.Error(), "degraded") {
				t.Fatalf("fault injection or restore failed: observations=%d reported=%t", count, e != nil)
			}
			after, e := tmp.Store.GetSandbox(sb.ID)
			if e != nil || after.Status != StatusRunning || snapshot.GuestProxyPassword != after.GuestProxyPassword || snapshot.CustomEgressID != after.CustomEgressID {
				t.Fatal("sandbox mutation")
			}
			current, e := tmp.Store.GetEgress(n.ID)
			if e != nil || *current != *actual || !check() {
				t.Fatal("rollback changed node or host")
			}
			t.Log("rejected one valid candidate sample on purpose, verified rollback through real runtime, prior database and credential preserved")
		})
	}
}
