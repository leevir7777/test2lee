package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Bind the fixture to a synthetic owner using the existing process and
// listener test seams. The only peer is the loopback httptest controller.
func bindSelectorFixture35(t *testing.T, s *Service, sb *Sandbox, ports Ports) {
	t.Helper()
	dir := s.Paths.BrowserDir(sb.ID)
	pool, err := s.poolEgresses(sb)
	r34must(t, err)
	nodes, names, _, _ := clashNodes(pool)
	config := filepath.Join(dir, "host-clash.yaml")
	r34must(t, os.WriteFile(config, renderClashConfig(ports, nodes, names, "fixture", "fixture", clashSecret(sb), nil, nil), 0600))
	rec := &ProxyPIDRecord{PID: 918273, ProcessCreatedAtMS: 1234, Role: proxyRoleClash, SandboxID: sb.ID, Generation: proxyGeneration(sb), ConfigPath: config}
	r34must(t, writeProxyPIDRecordAtomic(clashPIDPath(dir), rec))
	prevOwner, prevProbe := portOwnerPID, proxyProbeProcess
	t.Cleanup(func() { portOwnerPID, proxyProbeProcess = prevOwner, prevProbe })
	portOwnerPID = func(port int) int {
		if port == ports.BrowserSocks || port == ports.ClashAPI || port == ports.VMSocks {
			return rec.PID
		}
		return 0
	}
	proxyProbeProcess = func(pid int) proxyProcessProbe {
		if pid != rec.PID {
			return proxyProcessProbe{}
		}
		return proxyProcessProbe{Exists: true, Alive: true, CreatedOK: true, CreatedAtMS: rec.ProcessCreatedAtMS, ExeOK: true, ExePath: filepath.Join(dir, "mihomo.exe")}
	}
}

func TestLineSelector35ReadbackFailure(t *testing.T) {
	for _, scenario := range []string{"readback", "readback-stale", "readback-denied", "no-reads-after-write", "write-response-lost", "rollback-rejected", "cancel-after-write", "third-selection", "new-revision", "replaced-process", "no-initial-read", "foreign-owner", "other-writer"} {
		t.Run(scenario, func(t *testing.T) { selector35Case(t, scenario) })
	}
}

func selector35Case(t *testing.T, scenario string) {
	s := newFeatureService(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a, err := NewEgress("old", "trojan://fixture@old.example:443#old")
	r34must(t, err)
	b, err := NewEgress("next", "trojan://fixture@next.example:443#next")
	r34must(t, err)
	r34must(t, s.Store.CreateEgress(a))
	r34must(t, s.Store.CreateEgress(b))
	sb := newFeatureSandbox(t, s, a.ID)
	sb.Status = StatusRunning
	sb.EgressLabel, sb.ProxyConfigJSON = a.EgressLabel, a.ProxyConfigJSON
	r34must(t, s.Store.SaveSandbox(sb))
	r34must(t, s.Store.addLine(sb.ID, b.ID, 1))
	r34must(t, s.Store.SetSetting(kernelSettingKey(sb.ID), KernelClash))
	before := s.lineRevision(sb.ID)
	rev := s.expectedLineRevision(sb.ID)
	old, newName := s.clashNameOf(sb, a.ID), s.clashNameOf(sb, b.ID)
	var mu sync.Mutex
	now := old
	writes := 0
	reads := 0
	replace := func() {
		if e := os.Remove(clashPIDPath(s.Paths.BrowserDir(sb.ID))); e != nil {
			t.Error(e)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path != "/proxies/"+clashGroup {
			w.WriteHeader(404)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+clashSecret(sb) {
			t.Error("wrong controller credential")
			w.WriteHeader(401)
			return
		}
		switch r.Method {
		case http.MethodPut:
			var body struct{ Name string }
			if json.NewDecoder(r.Body).Decode(&body) != nil {
				w.WriteHeader(400)
				return
			}
			writes++
			if writes == 1 && body.Name != newName || writes == 2 && body.Name != old || writes > 2 {
				t.Error("duplicate or unexpected controller write")
			}
			if body.Name == old && scenario == "rollback-rejected" {
				w.WriteHeader(503)
				return
			}
			now = body.Name
			if body.Name == newName {
				switch scenario {
				case "write-response-lost":
					w.WriteHeader(502)
					return
				case "cancel-after-write":
					cancel()
				case "third-selection":
					now = "third"
				case "new-revision":
					_, _, err := s.Store.CommitLineState(LineStateCommit{SandboxID: sb.ID, ActiveEgressID: &b.ID, EgressLabel: b.EgressLabel, ProxyConfigJSON: b.ProxyConfigJSON, Mode: LineModeAuto, ExpectedRevision: rev, MutationID: "winner"})
					if err != nil {
						t.Error(err)
					}
				case "replaced-process":
					replace()
				}
			}
			w.WriteHeader(204)
		case http.MethodGet:
			reads++
			if writes > 0 && scenario == "readback-denied" {
				w.WriteHeader(403)
				return
			}
			if writes == 1 && scenario == "readback-stale" {
				_ = json.NewEncoder(w).Encode(map[string]string{"now": old})
				return
			}
			if scenario == "no-initial-read" || scenario == "no-reads-after-write" && writes > 0 || now == newName && (scenario == "readback" || scenario == "rollback-rejected") {
				w.WriteHeader(502)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"now": now})
		default:
			w.WriteHeader(405)
		}
	}))
	defer server.Close()
	ports := writeFaultInjectPorts(t, s, sb.ID, freeTCPPort(t), server.Listener.Addr().(*net.TCPAddr).Port)
	bindSelectorFixture35(t, s, sb, ports)
	if scenario == "foreign-owner" {
		replace()
	}
	if scenario == "other-writer" {
		unlock, e := acquireFileLock(filepath.Join(s.Paths.PortsDir(), sb.ID+".selector.lock"), "fixture", "", "")
		r34must(t, e)
		defer unlock()
	}
	s.storeExit("sb:"+sb.ID, ExitIPInfo{OK: true, IP: "203.0.113.9"})
	_, err = s.applyLineSwitch(ctx, sb, b, LineModeManual, nil)
	if err == nil || scenario != "new-revision" && s.lineRevision(sb.ID) != before || sb.CustomEgressID != a.ID {
		t.Fatal("readback failure changed database or memory")
	}
	mu.Lock()
	defer mu.Unlock()
	if writes > 0 {
		if _, cached := s.cachedExit("sb:" + sb.ID); cached {
			t.Error("stale exit cache")
		}
	}
	degraded := strings.Contains(err.Error(), "degraded")
	confirmed := strings.Contains(err.Error(), "已切回原节点并确认")
	switch scenario {
	case "third-selection":
		if now != "third" || writes != 1 || !degraded || confirmed {
			t.Fatalf("concurrent selector overwritten: %v", err)
		}
		return
	case "new-revision", "replaced-process", "readback-denied":
		if now != newName || writes != 1 || !degraded || confirmed {
			t.Fatalf("stale controller compensation: %v", err)
		}
		if scenario == "new-revision" {
			stored, e := s.Store.GetSandbox(sb.ID)
			if e != nil || stored.CustomEgressID != b.ID || !errors.Is(err, ErrLineRevisionConflict) {
				t.Fatal("database winner was lost")
			}
		}
		return
	case "no-initial-read", "foreign-owner", "other-writer":
		if writes != 0 || now != old || confirmed || scenario != "no-initial-read" && reads != 0 {
			t.Fatal("unauthorized controller access")
		}
		return
	case "rollback-rejected":
		if now != newName || writes != 2 || confirmed || !degraded {
			t.Fatalf("rollback failure hidden: %v", err)
		}
		return
	case "no-reads-after-write":
		if !degraded || confirmed {
			t.Fatal("reported an unverified rollback as restored")
		}
	default:
		if degraded || !confirmed {
			t.Fatalf("restoration not verified: %v", err)
		}
	}
	if now != old || writes != 2 {
		t.Fatalf("controller not restored: restored=%t writes=%d err=%v", now == old, writes, err)
	}
}
