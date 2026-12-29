//go:build windows

package sbx

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// All processes, controller responses and start/stop requests are synthetic.
// Use real per-service SQLite, lock files, PID records and rendered configs.
type selector40Fixture struct {
	t             *testing.T
	s             *Service
	sb            *Sandbox
	old, fresh    *Egress
	ports         Ports
	live          map[int]ProxyPIDRecord
	main          int
	kills, starts []int
}

func selector40(t *testing.T) *selector40Fixture {
	t.Helper()
	s := newFeatureService(t)
	a, e := NewEgress("old", "trojan://fixture@old.example:443#old")
	r34must(t, e)
	b, e := NewEgress("fresh", "trojan://fixture@new.example:443#new")
	r34must(t, e)
	r34must(t, s.Store.CreateEgress(a))
	r34must(t, s.Store.CreateEgress(b))
	sb := newFeatureSandbox(t, s, a.ID)
	sb.Status = StatusRunning
	sb.EgressLabel = a.EgressLabel
	sb.ProxyConfigJSON = a.ProxyConfigJSON
	r34must(t, s.Store.SaveSandbox(sb))
	r34must(t, s.Store.addLine(sb.ID, b.ID, 1))
	r34must(t, s.Store.SetSetting(kernelSettingKey(sb.ID), KernelSingbox))
	p, e := s.Paths.EnsurePorts(sb.ID)
	r34must(t, e)
	f := &selector40Fixture{t: t, s: s, sb: sb, old: a, fresh: b, ports: p, live: map[int]ProxyPIDRecord{}}
	previousProbe, previousCommand, previousOwner, previousStop, previousVersion := proxyProbeProcess, proxyProbeCommandLine, portOwnerPID, proxyKillProcess, proxyControlVersion
	t.Cleanup(func() {
		proxyProbeProcess, proxyProbeCommandLine, portOwnerPID, proxyKillProcess, proxyControlVersion = previousProbe, previousCommand, previousOwner, previousStop, previousVersion
	})
	proxyProbeProcess = func(id int) proxyProcessProbe {
		v, ok := f.live[id]
		return proxyProcessProbe{Exists: ok, Alive: ok, ExePath: v.ExePath, ExeOK: ok, CreatedOK: ok, CreatedAtMS: v.ProcessCreatedAtMS}
	}
	proxyProbeCommandLine = func(id int) (string, bool, error) { return f.live[id].ConfigPath, true, nil }
	proxyKillProcess = func(id int) error {
		if _, ok := f.live[id]; !ok {
			t.Fatal("unknown instance")
		}
		f.kills = append(f.kills, id)
		delete(f.live, id)
		if f.main == id {
			f.main = 0
		}
		return nil
	}
	portOwnerPID = func(port int) int {
		if port == p.VMSocks || port == p.ClashAPI || port == p.BrowserSocks {
			return f.main
		}
		return 0
	}
	proxyControlVersion = func(ports Ports, key string) (string, bool) {
		return "sing-box 1.0", ports == p && key == clashSecret(sb) && f.main != 0
	}
	s.startKernelProxyHook = func(ctx context.Context, bx *Sandbox, kernel string, _ func(string)) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if kernel != KernelSingbox || f.main != 0 || bx.ID != sb.ID {
			t.Fatal("overlapping startup")
		}
		f.publish(bx, 800001+len(f.starts))
		return nil
	}
	f.publish(sb, 800001)
	return f
}
func (f *selector40Fixture) publish(sb *Sandbox, pid int) {
	t := f.t
	t.Helper()
	dir := f.s.Paths.BrowserDir(sb.ID)
	var outbound map[string]any
	r34must(t, json.Unmarshal([]byte(sb.ProxyConfigJSON), &outbound))
	cfg := renderSingboxConfig(f.ports, outbound, "fixture", "fixture", clashSecret(sb), filepath.Join(dir, "bypass"), sb.TelemetryDomains())
	path := filepath.Join(dir, "host-singbox.json")
	r34must(t, os.WriteFile(path, cfg, 0600))
	rec := ProxyPIDRecord{PID: pid, Role: proxyRoleSingbox, SandboxID: sb.ID, Generation: proxyGeneration(sb), ProcessCreatedAtMS: int64(pid) * 5000, ExePath: filepath.Join(dir, "sing-box.exe"), ConfigPath: path, ConfigSHA256: fmt.Sprintf("%x", sha256.Sum256(cfg))}
	r34must(t, writeProxyPIDRecordAtomic(proxyPIDPath(dir), &rec))
	f.live[pid] = rec
	f.main = pid
	f.starts = append(f.starts, pid)
}
func (f *selector40Fixture) transaction() (*singboxLineSwitch, *Sandbox) {
	r, ok := f.s.liveRoute(f.t.Context(), f.sb)
	if !ok || r.Proxy.Process.PID != f.main {
		f.t.Fatal("invalid test route")
	}
	next := *f.sb
	next.CustomEgressID, next.ProxyConfigJSON, next.EgressLabel = f.fresh.ID, f.fresh.ProxyConfigJSON, f.fresh.EgressLabel
	return &singboxLineSwitch{s: f.s, original: f.sb, ports: f.ports, before: r}, &next
}
func TestSelector40Restart(t *testing.T) {
	for _, name := range []string{"commit", "startup-failed", "cancelled", "probe-failed", "winner", "other-instance", "same-pid-new-birth", "old-replaced", "kernel-changed", "relay-changed", "candidate-disappeared"} {
		t.Run(name, func(t *testing.T) {
			f := selector40(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			sw, next := f.transaction()
			if name == "startup-failed" {
				start := f.s.startKernelProxyHook
				f.s.startKernelProxyHook = func(ctx context.Context, sb *Sandbox, kernel string, log func(string)) error {
					if sb.CustomEgressID == f.fresh.ID {
						return errors.New("fixture")
					}
					return start(ctx, sb, kernel, log)
				}
			}
			if name == "old-replaced" {
				f.publish(f.sb, 900001)
			}
			probed := false
			result, err := sw.run(ctx, next, f.fresh, LineModeManual, func(_ context.Context, target *Sandbox) ExitIPInfo {
				probed = true
				if target.CustomEgressID != f.fresh.ID || f.main != 800002 {
					t.Fatal("probe using wrong target")
				}
				switch name {
				case "cancelled":
					cancel()
				case "probe-failed":
					return ExitIPInfo{Error: "fixture"}
				case "winner":
					_, _, e := f.s.Store.CommitLineState(LineStateCommit{SandboxID: f.sb.ID, ActiveEgressID: &f.fresh.ID, EgressLabel: f.fresh.EgressLabel, ProxyConfigJSON: f.fresh.ProxyConfigJSON, Mode: LineModeAuto, ExpectedRevision: int(sw.before.Revision), MutationID: "winning-operation"})
					r34must(t, e)
				case "other-instance":
					f.publish(next, 900001)
				case "same-pid-new-birth":
					rec := f.live[f.main]
					rec.ProcessCreatedAtMS += 5000
					r34must(t, writeProxyPIDRecordAtomic(proxyPIDPath(f.s.Paths.BrowserDir(f.sb.ID)), &rec))
					f.live[f.main] = rec
				case "kernel-changed":
					r34must(t, f.s.Store.SetSetting(kernelSettingKey(f.sb.ID), KernelClash))
				case "relay-changed":
					rec := f.live[f.main]
					rec.Role = proxyRoleXray
					rec.PID = 900099
					dir := f.s.Paths.BrowserDir(f.sb.ID)
					rec.ConfigPath = filepath.Join(dir, "host-xray-1.json")
					rec.ExePath = filepath.Join(dir, "xray.exe")
					r34must(t, writeProxyPIDRecordAtomic(filepath.Join(dir, "host-xray-1.pid"), &rec))
					f.live[rec.PID] = rec
				case "candidate-disappeared":
					delete(f.live, f.main)
					f.main = 0
				}
				return ExitIPInfo{OK: true}
			})
			got, e := f.s.Store.GetSandbox(f.sb.ID)
			r34must(t, e)
			want := f.old.ID
			if name == "commit" || name == "winner" {
				want = f.fresh.ID
			}
			if got.CustomEgressID != want || (err == nil) != (name == "commit") || result.OK != (err == nil) || probed != (name != "old-replaced" && name != "startup-failed") {
				t.Fatalf("commit, rollback or probe mismatch, probed=%t stops=%v err=%v", probed, f.kills, err)
			}
			switch name {
			case "commit":
				if f.main != 800002 || len(f.kills) != 1 {
					t.Fatal("wrong process after success")
				}
			case "old-replaced":
				if f.main != 900001 || len(f.kills) != 0 || !errors.Is(err, ErrProxyIdentityUnknown) {
					t.Fatal("replacement stopped before start")
				}
			case "startup-failed", "probe-failed", "cancelled":
				if name == "cancelled" && !errors.Is(err, context.Canceled) {
					t.Fatal("lost cancellation")
				}
				if !strings.Contains(err.Error(), "已切回原线路") || f.main == 0 || len(f.kills) != len(f.starts)-1 {
					t.Fatalf("old instance was not restored %v", err)
				}
				if e := f.s.verifySingboxRuntime(f.s.proxySnapshot(got, want), &ProxyMaterialization{}); e != nil {
					t.Fatal(e)
				}
			default:
				if len(f.kills) != 1 || f.kills[0] != 800001 || !strings.Contains(err.Error(), "degraded") {
					t.Fatalf("overwrote a competing instance or claimed recovery %v %v", f.kills, err)
				}
			}
		})
	}
}
func TestSelector40HeldAcrossProcesses(t *testing.T) {
	f := selector40(t)
	release, err := acquireFileLock(filepath.Join(f.s.Paths.PortsDir(), f.sb.ID+".selector.lock"), "writer", "", "")
	r34must(t, err)
	defer release()
	_, err = f.s.applyLineSwitch(t.Context(), f.sb, f.fresh, LineModeManual, nil)
	if err == nil || len(f.kills) != 0 || len(f.starts) != 1 {
		t.Fatal("overlapping process entered transaction")
	}
}
func TestSelector40PidFileReplacement(t *testing.T) {
	f := selector40(t)
	rec := f.live[f.main]
	file := proxyPIDPath(f.s.Paths.BrowserDir(f.sb.ID))
	f.publish(f.sb, 900001)
	if !errors.Is(stopProxyPIDIfMatches(file, &rec), ErrProxyIdentityUnknown) || len(f.kills) != 0 {
		t.Fatal("replacement stopped")
	}
	rec = f.live[f.main]
	original := proxyKillProcess
	proxyKillProcess = func(id int) error {
		if err := original(id); err != nil {
			return err
		}
		f.publish(f.sb, 900002)
		return nil
	}
	if !errors.Is(stopProxyPIDIfMatches(file, &rec), ErrProxyIdentityUnknown) {
		t.Fatal("replaced PID record not detected")
	}
	kept, err := readProxyPIDRecord(file)
	if err != nil || kept == nil || kept.PID != 900002 {
		t.Fatal("removed replacement PID record")
	}
}
