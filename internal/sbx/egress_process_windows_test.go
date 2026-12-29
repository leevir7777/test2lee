//go:build windows

package sbx

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The parent process exercises the same startup/pipe/job as the real check.
// All fixtures reject outbound traffic and carry no live identifiers.
func fixtureProbe(t *testing.T, ctx context.Context, dir, kind string) (*egressProcess, int) {
	t.Helper()
	// Match the shipped probe. A TCP-only allocation can land in a
	// Windows UDP exclusion even when the TCP listen succeeds.
	allocate := FreePort
	if kind == "mihomo" || kind == "sing-box" {
		allocate = freeProxyPort
	}
	port, err := allocate()
	if err != nil {
		t.Fatal(err)
	}
	var config []byte
	var args []string
	switch kind {
	case "xray":
		config = renderXrayConfig(port, map[string]any{"protocol": "blackhole", "tag": "proxy-out"})
		args = []string{"run", "-c", "stdin:"}
	case "mihomo":
		config, err = json.Marshal(map[string]any{
			"bind-address": "127.0.0.1", "allow-lan": false, "socks-port": port,
			"rules": []string{"MATCH,REJECT"},
		})
		args = []string{"-d", dir, "-f", "-"}
	case "sing-box":
		config = renderCheckConfig(port, map[string]any{"type": "socks", "server": "127.0.0.1", "server_port": 1, "version": "5"})
		args = []string{"run", "-c", "stdin"}
	default:
		t.Fatal("unexpected fixture")
	}
	if err != nil {
		t.Fatal(err)
	}
	var log proxyDiagnosticBuffer
	core := filepath.Join(os.Getenv("LEE_TEST_RUNTIME_BIN"), kind+"-windows-amd64.exe")
	p, err := startEgressProcess(ctx, core, dir, args, config, &log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.stop)
	if err = p.ready(ctx, port, 6*time.Second); err != nil {
		t.Fatalf("%s: %v, %s", kind, err, log.String())
	}
	return p, port
}

// The job object can finish terminating the child before Windows removes
// its LISTEN row. Native table reads are fast enough to see that interval.
// Keep the original deadline for both checks and never accept a surviving
// process or a listener still attributed to it.
func requireProbeReleased(t *testing.T, event string, pid, port int, deadline time.Time) {
	t.Helper()
	start := time.Now()
	observedLateRow := false
	for {
		alive := processAlive(pid)
		// A failed snapshot is not evidence that the listener disappeared.
		tab := ownerTable{}
		raw, err := tab.read()
		if err != nil {
			t.Fatal("cannot confirm listener release")
		}
		rows, err := tab.tcpListeners(raw, port)
		if err != nil {
			t.Fatal("invalid listener snapshot")
		}
		listening := false
		for _, row := range rows {
			if row.pid == pid {
				listening = true
				break
			}
		}
		if !alive && !listening {
			t.Logf("%s released process and listener: wait_ms=%d listener_after_exit=%t", event, time.Since(start).Milliseconds(), observedLateRow)
			return
		}
		if !alive && listening {
			observedLateRow = true
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			t.Fatalf("%s incomplete: process_alive=%t listener_owned=%t", event, alive, listening)
		}
		time.Sleep(min(15*time.Millisecond, remaining))
	}
}

func TestEgressProcessLifetime(t *testing.T) {
	if !filepath.IsAbs(os.Getenv("LEE_TEST_RUNTIME_BIN")) {
		t.Skip("bundled proxy binaries required")
	}
	if kind := os.Getenv("LEE_TEST_PROBE_CRASH_HELPER"); kind != "" {
		dir, err := os.Getwd()
		if err != nil || !strings.HasPrefix(filepath.Base(dir), "probe-parent-") {
			t.Fatal("unexpected working directory")
		}
		p, port := fixtureProbe(t, t.Context(), dir, kind)
		fmt.Printf("ready %d %d\n", p.pid, port)
		// Simulate a parent going away without running defers or cleanups.
		os.Exit(73)
	}
	for _, name := range []string{"xray", "mihomo", "sing-box"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			runDir := t.TempDir()
			p, port := fixtureProbe(t, ctx, runDir, name)
			other, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			if p.ready(ctx, other.Addr().(*net.TCPAddr).Port, time.Second) == nil {
				t.Fatal("accepted unrelated listener")
			}
			deadline := time.Now().Add(5 * time.Second)
			cancel()
			select {
			case <-p.done:
			case <-time.After(time.Until(deadline)):
				t.Fatal("cancel left a child running")
			}
			requireProbeReleased(t, "cancel", p.pid, port, deadline)

			deadDir, err := os.MkdirTemp(t.TempDir(), "probe-parent-")
			if err != nil {
				t.Fatal(err)
			}
			ctx2, stop := context.WithTimeout(t.Context(), 15*time.Second)
			defer stop()
			cmd := exec.CommandContext(ctx2, os.Args[0], "-test.run=^TestEgressProcessLifetime$")
			cmd.Dir, cmd.SysProcAttr = deadDir, hideWindow()
			cmd.Env = append(os.Environ(), "LEE_TEST_PROBE_CRASH_HELPER="+name)
			data, err := cmd.CombinedOutput()
			var pid, childPort int
			if err == nil || cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 73 {
				t.Fatalf("fixture did not start: %v %s", err, data)
			}
			if n, err := fmt.Sscanf(string(bytes.TrimSpace(data)), "ready %d %d", &pid, &childPort); n != 2 || err != nil || pid <= 0 || childPort <= 0 {
				t.Fatalf("missing ready signal %q", data)
			}
			requireProbeReleased(t, "abrupt", pid, childPort, time.Now().Add(3*time.Second))
			for _, root := range []string{runDir, deadDir} {
				for _, file := range []string{"config.json", "config.yaml", "check.json"} {
					if _, err := os.Stat(filepath.Join(root, file)); !os.IsNotExist(err) {
						t.Fatalf("persisted a config file: %s", file)
					}
				}
			}
			t.Log("cancel and abrupt exit released process and listener, wrong port rejected, no configuration file")
		})
	}
}

func TestGuestExitRealPair(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	if len(ids) != 2 || os.Getenv("LEE_QA_PROBE_NODES") != "1" {
		t.Skip("two running guests required")
	}
	s, err := OpenWorker()
	if err != nil {
		t.Fatal("state unavailable")
	}
	defer s.Close()
	s.runtime, err = NewRuntime(s.Paths)
	if err != nil {
		t.Fatal("WSL unavailable")
	}
	for i, id := range ids {
		sb, err := s.get(id)
		if err != nil || sb.Status != StatusRunning {
			t.Fatal("missing running guest")
		}
		st := s.probeGuestAuthenticatedExit(t.Context(), sb, rc7SurfaceTerminal)
		t.Logf("guest=%d explicit=%t ok=%t attempts=%d first=%s final=%s", i+1, st.Source == rc7SourceGuestProxy, st.OK, st.Attempts, st.FirstErrorClass, st.ErrorClass)
		if !st.OK || st.IP == "" || st.Source != rc7SourceGuestProxy || st.EgressID != sb.CustomEgressID {
			t.Error("guest exit unconfirmed")
		}
	}
}

func TestGuestLaunchChecksRealPair(t *testing.T) {
	ids := strings.Fields(os.Getenv("LEE_QA_DESKTOP_IDS"))
	if len(ids) != 2 || os.Getenv("LEE_QA_PROBE_NODES") != "1" {
		t.Skip("two running guests required")
	}
	s, err := OpenWorker()
	if err != nil {
		t.Fatal("state unavailable")
	}
	defer s.Close()
	s.runtime, err = NewRuntime(s.Paths)
	if err != nil {
		t.Fatal("WSL unavailable")
	}
	for i, id := range ids {
		sb, err := s.Store.GetSandbox(id)
		if err != nil || sb.Status != StatusRunning {
			t.Fatal("missing running guest")
		}
		host, err := s.runtime.GuestHostAddress(sb)
		if err != nil {
			t.Fatal("guest host unavailable")
		}
		spec, err := s.guestProxySpecForHost(sb, s.kernel(sb), host)
		if err != nil || spec.Password == "" {
			t.Fatal("missing proxy contract")
		}
		authority := net.JoinHostPort(spec.Host, fmt.Sprint(spec.Port))
		negative := guestProxyURL(GuestProxySchemeHTTP, spec.Host, spec.Port, spec.Username, "fixture-"+randomHex(12))
		check := guestProxyControlProbes("http://"+authority, negative, guestProbeTargetDefault)
		result, err := s.rootExecGuest(t.Context(), sb, check)
		if err != nil {
			t.Fatal("proxy control probes failed")
		}
		for _, name := range []string{"NOAUTH", "WRONG"} {
			line := parseSectionOutput(result)[name]
			var code, connect, rc int
			n, _ := fmt.Sscanf(line, "%d CONNECT=%d RC=%d", &code, &connect, &rc)
			t.Logf("guest=%d control=%s status_fields=%d origin=%d connect=%d curl=%d", i+1, name, n, code, connect, rc)
		}
		plane := s.probeGuestDataPlane(t.Context(), sb, spec)
		claude := s.probeClaudeGuestNetwork(t.Context(), sb)
		if plane.Attempts < 1 || plane.Attempts > 3 {
			t.Error("missing bounded transport evidence")
		}
		t.Logf("guest=%d Claude preflight attempts=%d TLS probe attempts=%d elapsed_ms=%d", i+1, claude.Attempts, plane.Attempts, plane.ElapsedMS)
		t.Logf("guest=%d data=%s class=%s anonymous_rejected=%t invalid_rejected=%t claude=%s api_status=%d auth_enforced=%t", i+1, plane.State, plane.ErrorClass, plane.AnonymousRejected, plane.WrongCredsRejected, claude.State, claude.APIHTTPStatus, claude.ProxyAuthRequired)
		if strings.Contains(claude.Detail, spec.Password) || strings.Contains(plane.Detail, spec.Password) {
			t.Error("sensitive diagnostics")
		}
		if !plane.AnonymousRejected || !plane.WrongCredsRejected || plane.State != "proxy_ok" ||
			claude.State != "proxy_ok" || !claude.ProxyAuthRequired || !claude.ProxyAuthOK || claude.APIHTTPStatus < 100 {
			t.Error("launch check not verified")
		}
	}
}

func TestGuestDataPlaneCurlStatusWSL(t *testing.T) {
	s, sb := r34Sandbox(t)
	// No listener at this test endpoint. The body-printing code must not
	// replace a failed curl exit status with printf's successful status.
	const endpoint = "http://127.0.0.1:1"
	script := guestDataPlaneCurlScript("", endpoint, endpoint, endpoint, "http://lee.invalid/", "")
	if strings.Contains(script, "bash -lc") || strings.Contains(script, " -x ") || !strings.Contains(script, "--config -") {
		t.Fatal("credentials should travel through stdin")
	}
	out, err := s.rootExecGuest(t.Context(), sb, script)
	if err != nil {
		t.Fatal("guest command failed")
	}
	sections := parseSectionOutput(out)
	for _, k := range []string{"NOAUTH", "WRONG", "AUTH"} {
		code, rc, _, _ := parseCurlProbeBody(sections[k])
		if code != "000" || rc != "7" {
			t.Fatalf("%s: code=%q rc=%q", k, code, rc)
		}
	}
	t.Log("all three probes propagated curl exit 7 when the test proxy was unavailable")
	// A transient timeout on a previous read must not poison the final
	// successful TLS response. The origin body cannot spoof the controls.
	mock := `if [ "$attempt" -eq 1 ]; then echo 'timeout' >&2; printf '000'; exit 28; fi; printf '200'`
	testScript := guestProbePrelude + guestProbeStep("AUTH", guestProbeRead(mock, 3))
	out, err = s.rootExecGuest(t.Context(), sb, testScript)
	r34must(t, err)
	status, rc, lastErr := parseCurlProbeLine(parseSectionOutput(out)["AUTH"])
	n, msg := guestProbeAttempts(lastErr)
	if status != "200" || rc != "0" || n != 2 || msg != "" {
		t.Fatalf("retry status=%q rc=%q n=%d last=%q", status, rc, n, msg)
	}
	t.Log("first timeout recovered, final response and attempt count verified")
}
