package sbx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestMacDesktopIdentityBoundaries(t *testing.T) {
	if limaARMGuest {
		s := &Service{}
		flow := new(desktopTunnel)
		failure := func(w int) string { return s.macProxyStartupError(w, flow).Error() }
		first, visible, dialog := failure(0), failure(1), failure(3)
		flow.accepted.Store(1)
		missingWindow := failure(0)
		flow.failedUpstream.Store(1)
		upstream := failure(0)
		flow.rejectedPeer.Store(1)
		seen := map[string]bool{}
		for _, v := range []string{first, visible, dialog, missingWindow, upstream, failure(0)} {
			if v == "" || seen[v] {
				t.Fatal("Ambiguous native startup failure")
			}
			seen[v] = true
		}
	}
	client, relay := "127.0.0.1:3456", "127.0.0.1:7834"
	right := "n" + client + "->" + relay + "\n"
	reverse := "n" + relay + "->" + client + "\n"
	if macDesktopPeerPID([]byte("p34\n"+reverse+"p42\n"+right), client, relay) != 42 ||
		macDesktopPeerPID([]byte("p34\n"+reverse), client, relay) != 0 ||
		macDesktopPeerPID([]byte("p34\n"+right+"p42\n"+right), client, relay) != 0 {
		t.Fatal("ambiguous local process mapping")
	}
	p := macTestDesktopPaths(t)
	file := filepath.Join(p.Local, "bad.zip")
	if e := os.WriteFile(file, []byte("untrusted archive"), 0600); e != nil {
		t.Fatal(e)
	}
	if !errors.Is(verifyMacDesktopArchive(context.Background(), file), errReleaseDigest) {
		t.Fatal("accepted an unverified archive")
	}
	if !desktopProfileSafe(p, "sb-a") {
		t.Fatal("new sandbox profile rejected")
	}
	if e := os.MkdirAll(p.BrowserDir("sb-a"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(p.Roaming, macDesktopHome(p, "sb-a")); e != nil {
		t.Fatal(e)
	}
	if desktopProfileSafe(p, "sb-a") {
		t.Fatal("linked profile accepted")
	}
}

func macTestDesktopPaths(t *testing.T) Paths {
	t.Helper()
	root, e := filepath.EvalSymlinks(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	p := Paths{Local: filepath.Join(root, "local"), Roaming: filepath.Join(root, "settings")}
	for _, dir := range []string{macDesktopRoot(p.Local), p.Roaming} {
		if e := os.MkdirAll(filepath.Dir(dir), 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.MkdirAll(p.Roaming, 0700); e != nil {
		t.Fatal(e)
	}
	return p
}

// Run the same Seatbelt policy with a deterministic, loopback-only probe.
// No failed policy application may be mistaken for a successful block.
func checkMacDesktopNetworkPolicy(t *testing.T, cmd *exec.Cmd, allowed int) {
	t.Helper()
	blocked, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer blocked.Close()
	probePolicy := func(probeArgs ...string) error {
		n := 0
		for i, arg := range cmd.Args {
			if arg == "-p" {
				n = i + 2
				break
			}
		}
		if n == 0 {
			t.Fatal("missing OS policy")
		}
		args := append([]string{}, cmd.Args[1:n]...)
		args = append(args, probeArgs...)
		probe := exec.Command(cmd.Path, args...)
		probe.Env = cmd.Env
		probe.Dir = cmd.Dir
		return probe.Run()
	}
	check := func(port int) error {
		return probePolicy("/usr/bin/nc", "-4", "-z", "-w", "2", "127.0.0.1", strconv.Itoa(port))
	}
	for i, arg := range cmd.Args {
		if arg != "-p" {
			continue
		}
		exe := cmd.Args[i+2]
		fw := filepath.Join(filepath.Dir(filepath.Dir(exe)), "Frameworks")
		helper := filepath.Join(fw, "Claude Helper.app", "Contents", "MacOS", "Claude Helper")
		if _, e := os.Stat(helper); os.IsNotExist(e) {
			helper = filepath.Join(fw, "Electron Helper.app", "Contents", "MacOS", "Electron Helper")
		}
		_, exists := os.Stat("/usr/bin/realpath")
		t.Logf("OS policy: realpath tool available=%t, executable readable=%t, helper executable=%t, own profile writable=%t, support writable=%t",
			exists == nil, probePolicy("/bin/test", "-r", exe) == nil, probePolicy("/bin/test", "-x", helper) == nil, probePolicy("/bin/test", "-w", cmd.Dir) == nil, probePolicy("/bin/test", "-w", filepath.Join(cmd.Dir, "Library", "Application Support", "Claude")) == nil)
		break
	}
	if e := check(allowed); e != nil {
		t.Fatalf("macOS policy rejected the assigned relay: %v", e)
	}
	if check(blocked.Addr().(*net.TCPAddr).Port) == nil {
		t.Fatal("macOS policy admitted an unrelated loopback port")
	}
	// Same executable and inner profile, with and without the outer boundary.
	// No web traffic, profile data or app credentials are involved.
	inner := []string{"-p", macDesktopChildProbe, "/usr/bin/true"}
	baseline := exec.Command(cmd.Path, inner...)
	baseline.Env, baseline.Dir = cmd.Env, cmd.Dir
	single := baseline.Run() == nil
	if runtime.GOARCH == "arm64" {
		outer := probePolicy("/usr/bin/true") == nil
		if !single || !outer {
			t.Fatalf("Standalone policy control failed: inner=%t, outer=%t. Cannot classify a nested denial.", single, outer)
		}
	}
	nested := probePolicy(append([]string{cmd.Path}, inner...)...) == nil
	t.Logf("Local policy control: single=%t, nested=%t", single, nested)
	if nested != macDesktopIsolationAvailable() {
		t.Error("preflight and actual isolation disagree")
	}
	// Only true(1) is run for these controls. Never alter the app's policy.
	network, _, ok := strings.Cut(macDesktopPolicy, "(deny file-read*")
	if !ok {
		t.Fatal("missing file rules")
	}
	for _, c := range []struct{ name, outer string }{
		{"identical", macDesktopChildProbe},
		{"different", macDesktopChildProbe + "(deny file-write*)"},
		{"network", fmt.Sprintf(network, allowed)},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		probe := exec.CommandContext(ctx, cmd.Path, append([]string{"-p", c.outer, cmd.Path}, inner...)...)
		probe.Env, probe.Dir = cmd.Env, cmd.Dir
		out, err := probe.CombinedOutput()
		cancel()
		t.Logf("Inert local probe %s nested=%t, permission denied=%t", c.name, err == nil, bytes.Contains(bytes.ToLower(out), []byte("operation not permitted")))
	}
}

func requireMacDesktopRunner(t *testing.T) {
	t.Helper()
	if os.Getenv("LEE_TEST_MAC_DESKTOP") != "1" || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_OS") != "macOS" {
		t.Skip("opt-in macOS Actions only")
	}
}

// Only these exact production hosts can be reached through this CI-only
// SOCKS endpoint. Keep end-to-end TLS intact. Inspect just its record type.
func officialDesktopTLS(client net.Conn, host string) bool {
	switch host {
	case "claude.ai", "www.claude.ai", "claude.com", "api.anthropic.com", "downloads.claude.ai", "api.claude.ai":
	default:
		return false
	}
	header := make([]byte, 5)
	if _, e := io.ReadFull(client, header); e != nil || header[0] != 0x16 || header[1] != 3 {
		return false
	}
	endpoint, e := net.DialTimeout("tcp", net.JoinHostPort(host, "443"), 5*time.Second)
	if e != nil {
		return false
	}
	defer endpoint.Close()
	_ = endpoint.SetDeadline(time.Now().Add(9 * time.Second))
	if _, e = endpoint.Write(header); e != nil {
		return false
	}
	go func() { _, _ = io.Copy(endpoint, client) }()
	if _, e = io.ReadFull(endpoint, header); e != nil || header[0] != 0x16 || header[1] != 3 {
		return false
	}
	if _, e = client.Write(header); e != nil {
		return false
	}
	n, _ := io.Copy(client, endpoint)
	return n > 0
}

// A separate anonymous HTTP check cannot establish that the native app
// rendered a particular page. It sends no cookies and follows no redirects.
func TestMacDesktopOfficialLogin(t *testing.T) {
	requireMacDesktopRunner(t)
	port, _ := desktopTestSOCKS(t, true, officialDesktopTLS)
	tunnel, e := newDesktopTunnel(port)
	if e != nil {
		t.Fatal(e)
	}
	defer tunnel.Close()
	tunnel.start(func(ctx context.Context, client, relay string) bool {
		_, port, e := net.SplitHostPort(client)
		if e != nil {
			return false
		}
		out, e := exec.CommandContext(ctx, "/usr/sbin/lsof", "-nP", "-iTCP:"+port, "-sTCP:ESTABLISHED", "-Fpn").Output()
		return e == nil && macDesktopPeerPID(out, client, relay) == os.Getpid()
	}, func(context.Context) bool { return true })
	u, e := url.Parse(tunnel.endpoint())
	if e != nil {
		t.Fatal(e)
	}
	tr := &http.Transport{Proxy: http.ProxyURL(u), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := http.Client{Transport: tr, Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, e := client.Get("https://claude.ai/login")
	if e != nil {
		t.Fatal("official login address did not return a trusted HTTPS response")
	}
	defer r.Body.Close()
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || tunnel.received.Load() <= 0 {
		t.Fatal("unverified TLS login endpoint")
	}
	t.Logf("Anonymous Go HTTPS probe only: HTTP %d from official login address, verified TLS via local SOCKS. Does not verify native UI or account.", r.StatusCode)
	if r.StatusCode < 200 || r.StatusCode >= 300 || !strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "text/html") {
		t.Skip("HTTPS reachable. No successful HTML response from the login endpoint. No retry or workaround.")
	}
	n, e := io.Copy(io.Discard, io.LimitReader(r.Body, 4096))
	if e != nil || n == 0 {
		t.Fatal("login HTML unavailable")
	}
}

func TestMacDesktopIsolationCache(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	for _, initial := range []macIsolationResult{macIsolationTimeout, macIsolationTempDir, macIsolationFailed, macIsolationDenied, macIsolationOK} {
		t.Run(string(initial), func(t *testing.T) {
			cache := new(macIsolationCache)
			current := base
			now := func() time.Time { return current }
			first := cache.check(now, func() macIsolationResult {
				current = current.Add(4 * time.Second)
				return initial
			})
			if first != initial {
				t.Fatal("incorrect initial verdict")
			}
			unexpected := func() macIsolationResult {
				t.Fatal("duplicate probe")
				return macIsolationFailed
			}
			if cache.check(func() time.Time { return base.Add(time.Second) }, unexpected) != initial {
				t.Fatal("concurrent request did not share the first verdict")
			}
			if initial == macIsolationOK || initial == macIsolationDenied {
				current = current.Add(59 * time.Second)
				if cache.check(now, unexpected) != initial {
					t.Fatal("expired stable verdict too soon")
				}
				current = current.Add(time.Second)
			}
			if cache.check(now, func() macIsolationResult { return macIsolationTimeout }) != macIsolationTimeout {
				t.Fatal("stale verdict survived a failed recheck")
			}
			if cache.check(now, func() macIsolationResult { return macIsolationOK }) != macIsolationOK {
				t.Fatal("failed probe prevented a retry")
			}
		})
	}
}

// Test the actual workbench gate independently. A diagnostic running a signed
// binary with a full policy cannot make a rejected production launch pass.
func TestMacDesktopProductionIsolation(t *testing.T) {
	requireMacDesktopRunner(t)
	result := macDesktopIsolation()
	if result == macIsolationDenied {
		if _, err := (*Server)(nil).installMacDesktop(t.Context(), "", nil); err == nil || err.Error() != macDesktopIsolationMessage {
			t.Fatal("unavailable isolation did not stop installation early")
		}
	}
	if result != macIsolationOK {
		t.Fatalf("production launch unavailable: %s", result)
	}
}

// Native, opt-in CI only. No real sandbox, account or external proxy.
func TestMacDesktopOfficial(t *testing.T) {
	requireMacDesktopRunner(t)
	t.Logf("Production isolation=%s. Exercising the signed app with the full policy in the disposable runner.", macDesktopIsolation())
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	p := macTestDesktopPaths(t)
	if limaARMGuest && os.Getenv("LEE_ARM_SHORT_ROOT") == "1" {
		base := "/private/tmp"
		if os.Getenv("GITHUB_REF_NAME") == "arm-desktop-store" && os.Getenv("RUNNER_ENVIRONMENT") == "github-hosted" {
			// Keep both the app and profile owned by this one disposable job.
			// Avoid a move-to-Applications prompt in the install-location control.
			base = "/Applications"
			t.Log("Testing the workbench with a temporary installation under Applications")
		}
		short, err := os.MkdirTemp(base, "ld")
		r34must(t, err)
		t.Cleanup(func() { os.RemoveAll(short) })
		p = Paths{Local: filepath.Join(short, "a"), Roaming: filepath.Join(short, "b")}
		r34must(t, os.MkdirAll(filepath.Dir(macDesktopRoot(p.Local)), 0700))
		r34must(t, os.MkdirAll(p.Roaming, 0700))
	}
	client := downloadClient()
	defer client.CloseIdleConnections()
	archive := filepath.Join(p.Local, macDesktopArchive)
	if e := downloadMacDesktop(ctx, client, archive, func(string) {}); e != nil {
		t.Fatal(e)
	}
	st, e := importMacDesktop(ctx, archive, macDesktopRoot(p.Local))
	if e != nil || !st.packageReady() {
		t.Fatalf("official package %s (stage %s): %v", macDesktopVersion, st.Issue, e)
	}
	t.Logf("Official universal ZIP %s, SHA-256 and Anthropic signature verified", st.Version)
	if limaARMGuest && os.Getenv("LEE_ARM_NATIVE_COMPARISON") == "1" {
		if os.Getenv("LEE_ARM_SHORT_ROOT") == "1" {
			t.Run("LaunchServices", func(t *testing.T) { runMacDesktopLaunchServices(t, ctx, p, st) })
		}
		t.Run("Workbench", func(t *testing.T) { runMacDesktopWorkbench(t, ctx, p) })
		t.Run("NativeProxy", func(t *testing.T) { runMacDesktopProbe(t, ctx, p, st, true, true) })
	}
	t.Run("LocalSOCKS", func(t *testing.T) { runMacDesktopProbe(t, ctx, p, st, false, false) })
	t.Run("OfficialTLS", func(t *testing.T) { runMacDesktopProbe(t, ctx, p, st, true, false) })
}

// Test only the operating system's standard application launcher against
// the same signed bundle. No shell, app modifications or account actions.
func runMacDesktopLaunchServices(t *testing.T, ctx context.Context, p Paths, st DesktopStatus) {
	port, _ := desktopTestSOCKS(t, true, officialDesktopTLS)
	tunnel, err := newDesktopTunnel(port)
	r34must(t, err)
	defer tunnel.Close()
	settings := &desktopLaunchSettings{lang: "en-US", timezone: "UTC", socks: port}
	cmd, profile, err := macDesktopCommandForMode(p, "ci-launch", st, settings, tunnel, true)
	r34must(t, err)
	cleanup, err := macDesktopTemp(cmd)
	r34must(t, err)
	defer cleanup()
	clientTest := func(args ...string) string {
		c, stop := context.WithTimeout(ctx, 20*time.Second)
		defer stop()
		probe := exec.CommandContext(c, filepath.Join(os.Getenv("RUNNER_TEMP"), "lee-login-evidence"), args...)
		probe.Dir = cmd.Dir
		probe.Env = append(append([]string{}, cmd.Env...), "GITHUB_ACTIONS=true", "RUNNER_ENVIRONMENT=github-hosted")
		out, e := probe.Output()
		r34must(t, e)
		return strings.TrimSpace(string(out))
	}
	if paths := clientTest("paths"); regexp.MustCompile(`^paths [a-z =]+$`).MatchString(paths) {
		t.Log("Foundation", paths)
	}
	bundle := filepath.Dir(filepath.Dir(filepath.Dir(cmd.Path)))
	birth := time.Now().UnixMilli()
	pid, err := strconv.Atoi(clientTest(append([]string{"launch", bundle}, cmd.Args[1:]...)...))
	if err != nil || pid <= 1 {
		t.Fatal("Launch Services did not return the signed app")
	}
	owner := macDesktopIdentity{pid: pid, started: processCreationMS(pid), profile: profile, image: cmd.Path, endpoint: tunnel.endpoint()}
	if owner.started < birth-1000 || !owner.owns() || !owner.acceptsPeer(pid, macStart(pid)) {
		t.Fatal("Launch Services did not start the expected new instance")
	}
	defer func() {
		if owner.owns() {
			macDesktopWindow(pid, 2)
		}
		for j := 0; j < 60 && owner.owns(); j++ {
			time.Sleep(100 * time.Millisecond)
		}
		if owner.owns() {
			t.Error("Control instance has not exited")
		}
	}()
	tunnel.start(owner.peer, func(context.Context) bool { return owner.owns() })
	defer func() {
		t.Logf("Launch Services: accepted=%d, owner rejected=%d, received=%d, application=%d", tunnel.accepted.Load(), tunnel.rejectedPeer.Load(), tunnel.received.Load(), tunnel.observedBytes())
		logMacDesktopStartup(t, owner, cmd)
		nativeAppState(t, owner, cmd)
	}()
	for until := time.Now().Add(36 * time.Second); time.Now().Before(until) && owner.owns(); {
		if tunnel.observedBytes() > 0 && macDesktopWindow(pid, 3)&3 == 1 {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Run("SignIn", func(t *testing.T) { verifyNativeLogin(t, owner) })
	if !owner.owns() || tunnel.observedBytes() == 0 {
		t.Error("No application exchange via Launch Services")
	}
}

// No synthetic success hooks. Both sandbox records use the release core
// and two different loopback lab nodes on the disposable Actions machine.
func runMacDesktopWorkbench(t *testing.T, ctx context.Context, p Paths) {
	setR07BrowserHook(t, nil)
	var lab [2]atomic.Int64
	var service *Service
	type instance struct {
		box     *Sandbox
		session *DesktopSession
		owner   macDesktopIdentity
	}
	var launched [2]instance
	for index := range launched {
		box := NewSandbox(fmt.Sprintf("desktop-%d", index+1))
		box.Locale, box.Timezone = "en_US.UTF-8", "America/New_York"
		port, _ := desktopTestSOCKS(t, true, func(c net.Conn, host string) bool {
			ok := officialDesktopTLS(c, host)
			if ok && (host == "claude.ai" || host == "www.claude.ai") {
				lab[index].Add(1)
			}
			return ok
		})
		var ports Ports
		if service == nil {
			service, ports = startBrowserShowRoute(t, p, box, port)
		} else {
			ports = addMacShowRoute(t, service, box, port)
		}
		if !service.macDesktopModeMatches(box, false) || service.macDesktopModeMatches(box, true) {
			t.Fatal("New sandbox inherited an app proxy approval")
		}
		r34must(t, saveDesktopMode(p, box, desktopModeOfficialProxy))
		t.Cleanup(func() {
			_ = service.closeMacDesktop(context.Background(), box.ID, nil, workbenchExitProgress{})
		})
		t.Logf("Sandbox %d: verified assigned sing-box, opening through the workbench", index+1)
		endObservation := observeWorkbenchStartup(t, service, box.ID, index+1)
		_, err := service.openClaudeDesktop(ctx, box.ID, nil, nil)
		endObservation()
		if err != nil {
			dumpSessionFailure(t, service, box.ID, index+1)
			t.Fatalf("Sandbox %d: workbench launch: %v", index+1, err)
		}
		sess := service.activeDesktop(box.ID)
		if !service.macDesktopSessionMatches(box.ID, sess, true) {
			t.Fatalf("Sandbox %d: missing or replaced signed session", index+1)
		}
		t.Logf("Sandbox %d: port matches=%t, accepted=%d, rejected peers=%d, target rejects=%d, failed upstream=%d, streams=%d, response bytes=%d",
			index+1, sess.launchSettings.socks == ports.BrowserSocks, sess.relay.accepted.Load(), sess.relay.rejectedPeer.Load(),
			sess.relay.rejectedTarget.Load(), sess.relay.failedUpstream.Load(), sess.relay.applicationStreams.Load(), sess.relay.observedBytes())
		if sess.launchSettings.socks != ports.BrowserSocks || sess.relay.observedBytes() <= 0 || sess.relay.applicationStreams.Load() == 0 {
			t.Fatal("Missing application response on the assigned sandbox")
		}
		defer func(r *desktopTunnel, n int) {
			t.Logf("Sandbox %d: owner rejects=%d, cancelled=%d, query failures=%d, tuple missing=%d, ancestry=%d, signature or identity=%d",
				n, r.rejectedPeer.Load(), r.abandonedPeer.Load(), r.peerLookupFailed.Load(), r.peerTupleMissing.Load(),
				r.peerAncestryFailed.Load(), r.peerIdentityFailed.Load())
			if r.rejectedPeer.Load() != 0 {
				t.Errorf("Sandbox %d: relay refused an active connection", n)
			}
		}(sess.relay, index+1)
		owner := macDesktopIdentity{pid: sess.PID, started: sess.StartedMS, profile: sess.Profile, image: sess.image, endpoint: sess.relay.endpoint()}
		if !owner.owns() || !owner.acceptsPeer(owner.pid, macStart(owner.pid)) {
			t.Fatal("Desktop identity changed")
		}
		t.Logf("Sandbox %d: visible original client, application responses=%d, application bytes=%d", index+1, sess.relay.applicationStreams.Load(), sess.relay.observedBytes())
		launched[index] = instance{box, sess, owner}
		t.Run(fmt.Sprintf("SignIn%d", index+1), func(t *testing.T) { verifyNativeLogin(t, owner) })
		if _, err := service.openClaudeDesktop(ctx, box.ID, nil, nil); err != nil || service.activeDesktop(box.ID) != sess {
			t.Errorf("Sandbox %d: wake failed: %v", index+1, err)
			nativeAppState(t, owner, sess.cmd)
		} else {
			t.Logf("Sandbox %d: second workbench launch reused the correct process", index+1)
		}
	}
	a, b := launched[0], launched[1]
	if !a.owner.owns() || !b.owner.owns() || a.owner.pid == b.owner.pid || a.owner.profile == b.owner.profile || a.owner.endpoint == b.owner.endpoint ||
		a.session.launchSettings.socks == b.session.launchSettings.socks ||
		ownsMacDesktopRelay(a.owner.pid, a.owner.started, a.owner.profile, a.owner.image, b.owner.endpoint) ||
		ownsMacDesktopRelay(b.owner.pid, b.owner.started, b.owner.profile, b.owner.image, a.owner.endpoint) {
		t.Fatal("Concurrent sandbox identity mismatch")
	}
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) && (lab[0].Load() == 0 || lab[1].Load() == 0) {
		time.Sleep(200 * time.Millisecond)
	}
	t.Logf("Independent assigned test nodes: first=%d, second=%d application TLS responses", lab[0].Load(), lab[1].Load())
	if lab[0].Load() == 0 || lab[1].Load() == 0 {
		t.Error("Did not confirm application TLS on both test nodes")
	}
	r34must(t, service.closeMacDesktop(ctx, a.box.ID, nil, workbenchExitProgress{}))
	if a.owner.owns() || a.session.relay.ctx.Err() == nil || !b.owner.owns() || b.session.relay.ctx.Err() != nil {
		t.Fatal("Wrong process or tunnel affected when closing one desktop")
	}
	if _, err := service.openClaudeDesktop(ctx, b.box.ID, nil, nil); err != nil || service.activeDesktop(b.box.ID) != b.session || !b.owner.owns() || macDesktopWindow(b.owner.pid, 4)&3 != 1 {
		t.Fatal("Remaining client did not return to the foreground on its original session")
	}
	r34must(t, service.closeMacDesktop(ctx, b.box.ID, nil, workbenchExitProgress{}))
	if b.owner.owns() || b.session.relay.ctx.Err() == nil {
		t.Fatal("Remaining app or tunnel did not exit")
	}
	t.Log("Independent profiles, signed process identities, session wake and separate exits verified")
}

func runMacDesktopProbe(t *testing.T, ctx context.Context, p Paths, st DesktopStatus, live, officialProxy bool) {
	var loginHosts, apiHosts, otherHosts, loginTLS atomic.Int64
	var fwd func(net.Conn, string) bool
	if live {
		fwd = func(client net.Conn, host string) bool {
			login := host == "claude.ai" || host == "www.claude.ai"
			switch {
			case login:
				loginHosts.Add(1)
			case host == "api.claude.ai" || host == "api.anthropic.com":
				apiHosts.Add(1)
			default:
				otherHosts.Add(1)
			}
			ok := officialDesktopTLS(client, host)
			if ok && login {
				loginTLS.Add(1)
			}
			return ok && (login || !officialProxy)
		}
		defer func() {
			t.Logf("Signed relay destinations: application=%d, API=%d, other=%d, application TLS responses=%d", loginHosts.Load(), apiHosts.Load(), otherHosts.Load(), loginTLS.Load())
		}()
	}
	port, seen := desktopTestSOCKS(t, true, fwd)
	tunnel, e := newDesktopTunnel(port)
	if e != nil {
		t.Fatal(e)
	}
	defer tunnel.Close()
	launch := &desktopLaunchSettings{lang: "en-US", timezone: "UTC", socks: port}
	var totalConn, activeConn atomic.Int64
	tunnel.server.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			totalConn.Add(1)
		}
		if state == http.StateActive {
			activeConn.Add(1)
		}
	}
	defer func() { t.Logf("Relay TCP sockets=%d, HTTP requests=%d", totalConn.Load(), activeConn.Load()) }()
	instance := "ci-offline"
	if live {
		instance = "ci-official"
	}
	if officialProxy {
		instance = "ci-native"
	}
	cmd, profile, e := macDesktopCommandForMode(p, instance, st, launch, tunnel, officialProxy)
	if e != nil {
		t.Fatal(e)
	}
	other, profile2, e := macDesktopCommand(p, "ci-other", st, launch, tunnel)
	if e != nil || profile2 == profile || other.Dir == cmd.Dir {
		t.Fatal("profile isolation failed")
	}
	for _, v := range cmd.Env {
		if strings.HasPrefix(v, "GITHUB_") || strings.HasPrefix(v, "NODE_") || strings.HasPrefix(v, "DYLD_") {
			t.Fatal("launch environment inherited host variables")
		}
	}
	if officialProxy {
		if cmd.Path != st.Exe {
			t.Fatal("expected publisher-signed native client")
		}
		t.Log("Explicit app proxy control, fresh profile, no extra system confinement")
	} else {
		checkMacDesktopNetworkPolicy(t, cmd, tunnel.listener.Addr().(*net.TCPAddr).Port)
		t.Log("OS policy admitted the assigned loopback relay and rejected an unrelated listener")
	}
	var stderr desktopTestErrors
	cmd.Stderr = &stderr
	cmd.WaitDelay = 2 * time.Second
	started := time.Now()
	owner, e := startMacDesktop(ctx, cmd, profile, st.Exe, tunnel)
	if e != nil {
		t.Logf("Launch stderr categories=%s", desktopErrorTags(stderr.buf.Bytes()))
		logDesktopFatal(t, stderr.buf.Bytes())
		t.Fatal(e)
	}
	defer owner.releaseTemp()
	defer func() {
		t.Logf("Client stderr categories=%s", desktopErrorTags(stderr.buf.Bytes()))
		logDesktopFatal(t, stderr.buf.Bytes())
	}()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait(); close(done) }()
	defer func() {
		select {
		case <-done:
			return
		default:
		}
		_ = cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(6 * time.Second):
			if owner.owns() {
				_ = cmd.Process.Kill()
			}
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("official process did not exit")
			}
		}
	}()
	if !owner.owns() || ownsDesktopProcess(owner.pid, owner.started+1, profile, st.Exe) || ownsDesktopProcess(owner.pid, owner.started, profile2, st.Exe) {
		t.Fatal("unexpected instance identity")
	}
	var attempts, matched atomic.Int64
	tunnel.start(func(ctx context.Context, client, relay string) bool {
		attempts.Add(1)
		ok := owner.peer(ctx, client, relay)
		if ok {
			matched.Add(1)
		}
		return ok
	}, func(context.Context) bool { return true })
	defer func() {
		t.Logf("Client session: eligible CONNECT=%d, verified process=%d, vendor streams=%d, received bytes=%d, app visibility=%s",
			attempts.Load(), matched.Load(), tunnel.vendor.Load(), tunnel.received.Load(), desktopWindowState(owner.pid, owner.started))
		t.Logf("Relay rejections: method=%d, destination=%d, owner=%d, upstream failure=%d", tunnel.rejectedMethod.Load(), tunnel.rejectedTarget.Load(), tunnel.rejectedPeer.Load(), tunnel.failedUpstream.Load())
		logMacDesktopStartup(t, owner, cmd)
		if officialProxy && owner.owns() {
			nativeAppState(t, owner, cmd)
		}
	}()
	if officialProxy {
		time.Sleep(5 * time.Second)
		if owner.owns() {
			nativeAppState(t, owner, cmd)
			t.Logf("Activate signed app with AppKit: %t", macDesktopWindow(owner.pid, 1) == 1)
		}
	}
	select {
	case <-seen:
		if !owner.owns() || tunnel.vendor.Load() < 1 {
			t.Fatal("vendor connection not scoped to launched app")
		}
		if live {
			for i := 0; i < 200 && tunnel.received.Load() <= 0; i++ {
				time.Sleep(10 * time.Millisecond)
			}
			if !owner.owns() || tunnel.received.Load() <= 0 {
				t.Fatal("no official TLS bytes delivered to signed app")
			}
			deadline := time.Now().Add(25 * time.Second)
			for owner.owns() && macDesktopWindow(owner.pid, 3)&3 != 1 && time.Now().Before(deadline) {
				time.Sleep(250 * time.Millisecond)
			}
			if !owner.owns() || macDesktopWindow(owner.pid, 3)&3 != 1 {
				t.Fatal("no visible client window after a verified TLS response")
			}
			t.Logf("Signed app received %d encrypted bytes through allowed official TLS connection. Rendered sign-in page and account access unverified.", tunnel.received.Load())
			if officialProxy {
				verifyNativeLogin(t, owner)
			}
		} else {
			t.Log("Confirmed signed app, PID/profile and TLS initiation through offline loopback relay.")
		}
	case e := <-done:
		t.Logf("Launch stderr categories=%s", desktopErrorTags(stderr.buf.Bytes()))
		logDesktopFatal(t, stderr.buf.Bytes())
		logDesktopCrash(t, owner, started)
		t.Fatalf("signed Claude exited before a vendor CONNECT: %v", e)
	case <-time.After(50 * time.Second):
		if officialProxy && owner.owns() {
			verifyNativeLogin(t, owner)
		}
		t.Fatal("no verified vendor TLS exchange on this sandbox's SOCKS relay")
	}
}

// Observe the same signed instance while the real startup check is waiting.
// This classifier supplies diagnostics only. A transient or blank window
// can never satisfy the separate post-start sign-in assertion.
func observeWorkbenchStartup(t *testing.T, s *Service, id string, number int) func() {
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		last := ""
		exited := false
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			s.desktopMu.Lock()
			session := s.desktops[id]
			if session == nil || session.relay == nil || session.cmd == nil || session.PID < 2 {
				s.desktopMu.Unlock()
				continue
			}
			relay, cmd := session.relay, session.cmd
			waitErr := session.waitErr
			owner := macDesktopIdentity{pid: session.PID, started: session.StartedMS, profile: session.Profile, image: session.image, endpoint: relay.endpoint()}
			s.desktopMu.Unlock()
			if !owner.owns() {
				if !exited {
					exited = true
					t.Logf("Sandbox %d: signed process no longer owned", number)
					if waitErr != nil {
						t.Logf("Sandbox %d: client exit: %v", number, waitErr)
					}
					dumpManagedAudit(t, owner)
				}
				continue
			}
			if !owner.acceptsPeer(owner.pid, macStart(owner.pid)) {
				continue
			}
			phase := macUITestClassification(ctx, owner)
			if ctx.Err() != nil {
				return
			}
			if phase != last {
				last = phase
				t.Logf("Sandbox %d starting: UI=%s, relay accepted=%d, owner rejected=%d, upstream errors=%d, application bytes=%d", number, phase, relay.accepted.Load(), relay.rejectedPeer.Load(), relay.failedUpstream.Load(), relay.observedBytes())
				nativeAppState(t, owner, cmd)
			}
		}
	}()
	return func() { cancel(); <-done }
}

// dumpManagedAudit surfaces the managed audit log that bootstrap.cjs writes on
// a fatal contract/anchor mismatch, plus the injected client's captured stderr.
// The profile points at managedDir/user-data, so both files sit one level up;
// also try the profile itself for safety.
func dumpManagedAudit(t *testing.T, owner macDesktopIdentity) {
	t.Helper()
	for _, name := range []string{"audit.log", "stderr.log"} {
		for _, candidate := range []string{
			filepath.Join(filepath.Dir(owner.profile), name),
			filepath.Join(owner.profile, name),
		} {
			raw, e := os.ReadFile(candidate)
			if e != nil || len(raw) == 0 {
				continue
			}
			text := string(raw)
			if len(text) > 8192 {
				text = text[:8192] + "..."
			}
			t.Logf("Managed %s (%s):\n%s", name, candidate, text)
			break
		}
	}
}

// dumpSessionFailure synchronously surfaces the exit code and managed logs
// after a failed launch. The observer goroutine can race with endObservation,
// so the failure path reads these directly instead of relying on its ticker.
func dumpSessionFailure(t *testing.T, s *Service, id string, number int) {
	t.Helper()
	s.desktopMu.Lock()
	session := s.desktops[id]
	if session == nil {
		s.desktopMu.Unlock()
		return
	}
	profile, image, pid, started := session.Profile, session.image, session.PID, session.StartedMS
	waitErr, done := session.waitErr, session.done
	s.desktopMu.Unlock()
	if waitErr == nil && done != nil {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
		s.desktopMu.Lock()
		waitErr = session.waitErr
		s.desktopMu.Unlock()
	}
	if waitErr != nil {
		t.Logf("Sandbox %d: client exit: %v", number, waitErr)
	} else {
		t.Logf("Sandbox %d: client still owned at failure (pid=%d)", number, pid)
	}
	dumpManagedAudit(t, macDesktopIdentity{pid: pid, started: started, profile: profile, image: image})
}

func macUITestClassification(parent context.Context, owner macDesktopIdentity, mode ...string) string {
	if os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || !owner.owns() {
		return "unavailable-owner"
	}
	timeout := 12 * time.Second
	if len(mode) > 0 && mode[0] == "welcome" {
		// The welcome path re-verifies and activates the exact window across
		// its retry loop; give it headroom so a slow headless OCR pass never
		// masks the safe stage code as an unavailable-timeout.
		timeout = 30 * time.Second
	}
	ctx, stop := context.WithTimeout(parent, timeout)
	defer stop()
	args := append([]string{strconv.Itoa(owner.pid)}, mode...)
	out, err := exec.CommandContext(ctx, filepath.Join(os.Getenv("RUNNER_TEMP"), "lee-login-evidence"), args...).Output()
	if ctx.Err() != nil {
		return "unavailable-timeout"
	}
	if err != nil {
		var failure *exec.ExitError
		if errors.As(err, &failure) {
			if status, ok := failure.Sys().(syscall.WaitStatus); ok && status.Signaled() {
				return fmt.Sprintf("unavailable-helper-signal-%d", status.Signal())
			}
			return fmt.Sprintf("unavailable-helper-exit-%d", failure.ExitCode())
		}
		return "unavailable-helper-start"
	}
	if !owner.owns() {
		return "unavailable-owner"
	}
	v := strings.TrimSpace(string(out))
	if regexp.MustCompile(`^unavailable-(identity|access|list|capture|vision)-[-]?[0-9]{1,19}-ax-(denied|empty|timeout|failed)$`).MatchString(v) {
		return v
	}
	if regexp.MustCompile(`^welcome-not-covered--?[0-9]+$`).MatchString(v) {
		return v
	}
	switch v {
	case "welcome-not-target", "welcome-not-title", "welcome-unreadable", "welcome-not-active", "welcome-not-access", "welcome-not-state", "welcome-not-bounds", "welcome-not-onscreen", "welcome-not-obstructed", "welcome-requested":
		return v
	case "unavailable-ax-denied", "unavailable-ax-empty", "unavailable-ax-timeout", "unavailable-ax-failed", "unavailable-local-tool", "unavailable-local-capture", "unavailable-local-ocr":
		return v
	case "login-controls", "login-controls-ax", "no-window", "other-content", "error-content", "welcome-content", "sign-in-heading":
		return v
	}
	return "unavailable-format"
}

func verifyNativeLogin(t *testing.T, owner macDesktopIdentity) {
	t.Helper()
	for _, mode := range []string{"buttons", "frame", "welcome", "frame", "buttons", "frame", "frame"} {
		if !owner.owns() {
			break
		}
		phase := macUITestClassification(t.Context(), owner, mode)
		t.Log("Native classification:", mode, phase)
		if mode == "welcome" && strings.HasPrefix(phase, "welcome-") {
			time.Sleep(2 * time.Second)
			continue
		}
		if strings.HasPrefix(phase, "unavailable-") {
			t.Log("Client window classification:", phase)
			time.Sleep(2 * time.Second)
			continue
		}
		switch phase {
		case "login-controls", "login-controls-ax":
			if owner.owns() {
				t.Log("Sign-in controls verified in the native client window", phase)
				return
			}
		case "unavailable":
			t.Fatal("Window content is not accessible in the runner")
		case "no-window", "other-content", "error-content", "welcome-content", "sign-in-heading":
			t.Log("Client window classification:", phase)
		default:
			t.Fatal("Window inspection unavailable")
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatal("Sign-in controls unverified")
}

// Inspect only a fresh test app and its own diagnostics on a disposable
// runner. No raw log messages, filenames or user data leave the host.
func nativeAppState(t *testing.T, owner macDesktopIdentity, cmd *exec.Cmd) {
	if os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || !owner.owns() {
		return
	}
	ctx, stop := context.WithTimeout(t.Context(), 8*time.Second)
	defer stop()
	out, err := exec.CommandContext(ctx, filepath.Join(os.Getenv("RUNNER_TEMP"), "lee-login-evidence"), strconv.Itoa(owner.pid), "state").Output()
	if err == nil && regexp.MustCompile(`^state [a-z0-9 =-]+$`).Match(bytes.TrimSpace(out)) {
		t.Logf("AppKit %s", bytes.TrimSpace(out))
	}
	t.Logf("Private path lengths: executable=%d, profile=%d", len(owner.image), len(owner.profile))
	dumpManagedAudit(t, owner)
	for index, dir := range []string{filepath.Join(owner.profile, "logs"), filepath.Join(cmd.Dir, "Library", "Logs", "Claude"), filepath.Join(owner.profile, "Logs")} {
		var tags []string
		f, e := os.Open(filepath.Join(dir, "main.log"))
		if e != nil {
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(f, 512*1024))
		f.Close()
		lower := strings.ToLower(string(raw))
		for _, word := range []string{"app ready", "ready", "launch", "loading", "window", "creating main", "navigation", "update", "user data", "error", "offline", "warn", "uncaught", "error:", "file not found", "enoent", "permission", "access denied", "failed", "timeout", "timed out", "proxy", "certificate", "keychain", "safe storage", "safeStorage", "auth", "network", "main window", "init", "fatal", "protocol", "renderer", "migration", "lock", "shell", "exception", "login", "configuration", "not supported", "crash", "connection refused", "net::err_", "server", "sandbox", "crashpad"} {
			if strings.Contains(lower, strings.ToLower(word)) {
				tags = append(tags, word)
			}
		}
		t.Logf("Test app diagnostic category %d: lines=%d, markers=%s", index, bytes.Count(raw, []byte{'\n'}), strings.Join(tags, ","))
	}
}

func logMacDesktopStartup(t *testing.T, owner macDesktopIdentity, cmd *exec.Cmd) {
	if !owner.owns() {
		return
	}
	w := macDesktopWindow(owner.pid, 3)
	t.Logf("Actual window: on-screen=%t, error title=%t, sign-in title=%t, welcome title=%t, app title=%t", w&1 != 0, w&2 != 0, w&4 != 0, w&8 != 0, w&16 != 0)
	children, e := exec.Command("/usr/bin/pgrep", "-P", strconv.Itoa(owner.pid)).Output()
	total, renderers, network, gpu := 0, 0, 0, 0
	for _, v := range strings.Fields(string(children)) {
		pid, e := strconv.Atoi(v)
		if e != nil {
			continue
		}
		exe, args, e := macArgs(pid)
		if e != nil || !strings.HasPrefix(exe, filepath.Dir(filepath.Dir(owner.image))+"/Frameworks/") {
			continue
		}
		total++
		for _, arg := range args {
			switch arg {
			case "--type=renderer":
				renderers++
			case "--type=gpu-process":
				gpu++
			case "--utility-sub-type=network.mojom.NetworkService":
				network++
			}
		}
	}
	t.Logf("Verified app helper inventory: query=%t, total=%d, renderer=%d, network=%d, GPU=%d", e == nil, total, renderers, network, gpu)
	count := func(path string) int {
		files, e := os.ReadDir(path)
		if e != nil {
			return -1
		}
		return len(files)
	}
	tmp := ""
	for _, v := range cmd.Env {
		if strings.HasPrefix(v, "TMPDIR=") {
			tmp = strings.TrimPrefix(v, "TMPDIR=")
		}
	}
	t.Logf("Private data entries: profile=%d, temp=%d, application support=%d, logs=%d", count(owner.profile), count(tmp), count(filepath.Join(cmd.Dir, "Library", "Application Support", "Claude")), count(filepath.Join(cmd.Dir, "Library", "Logs")))
}

// Test-only diagnostics. Never print paths, command lines, log content or
// crash payloads. Emit only known labels and numeric source line numbers.
type desktopTestErrors struct{ buf bytes.Buffer }

// Keep source locations and useful words only from the Chromium error
// line. Strip every path, quoted string, flag and unrecognized token.
func logDesktopFatal(t *testing.T, data []byte) {
	t.Helper()
	loc := regexp.MustCompile(`(?i)(?:^|[/ :])((?:electron|chrome|sandbox|crashpad|process|mac|path|content|gpu|file|base|helper|browser|seatbelt|os|platform|logging|app|thread|child|global|command|shell|icu|check|main)[a-z0-9_]{0,48}\.(?:cc|mm|cpp|m|h))[:(]([0-9]{1,5})`)
	allowed := " a an and is are was were to not no in on at of for the this as or has be must should can could cannot will with from failed failure found find helper executable process subprocess app application bundle directory exists exist does invalid path get locate missing create load initialize init open set provide unset check fatal error unexpected empty main same different framework browser crashpad gpu renderer utility child service subprocess sandbox seatbelt temporary temp tmpdir socket too long exceeds length limit size permission denied operation permitted access read write resources resource file binary info plist identifier code signature mach port register launch spawn name data root user home library support current default profile unavailable valid apple delegate result required clang electron chromium content mac macos helper_path helperpath helper_app_path helper_bundle pathservice path_service child_process_exe path_child_process_exe path_framework_bundle gethelperpath filepathexists pathexists external_helpers electron_framework_bundle_path failed_to_load "
	allowed += " sandbox_init sandbox_apply sandbox_init_with_parameters sandboxed already sandbox_init_with_extensions sandbox_compile_string sandbox_apply_container sandbox_init_with_parameters_and_extensions sandbox_exec "
	reported := make(map[string]bool)
	for _, line := range strings.Split(strings.ToLower(string(data)), "\n") {
		if !strings.Contains(line, "fatal") && !strings.Contains(line, "failed to initialize") && !strings.Contains(line, "operation not permitted") && !strings.Contains(line, "error:") {
			continue
		}
		location := "unknown"
		if m := loc.FindStringSubmatch(line); m != nil {
			location = m[1] + ":" + m[2]
		}
		_, msg, ok := strings.Cut(line, "]")
		if !ok {
			msg = line
		}
		var safe []string
		for _, raw := range strings.Fields(msg) {
			token := strings.Trim(raw, ".:,()[]!;")
			if token != "" && strings.Contains(allowed, " "+token+" ") {
				safe = append(safe, token)
			}
			if len(safe) >= 36 {
				break
			}
		}
		label := location + " " + strings.Join(safe, " ")
		if !reported[label] {
			reported[label] = true
			t.Logf("Startup symptom %s", label)
		}
		if len(reported) >= 8 {
			return
		}
	}
}

func (w *desktopTestErrors) Write(b []byte) (int, error) {
	if left := (128 << 10) - w.buf.Len(); left > 0 {
		_, _ = w.buf.Write(b[:min(left, len(b))])
	}
	return len(b), nil
}

func desktopErrorTags(data []byte) string {
	lower := strings.ToLower(string(data))
	var tags []string
	for _, tag := range []string{"fatal", "check failed", "operation not permitted", "permission denied", "access denied", "read-only", "no such file", "cannot create", "could not create", "failed to create", "failed to get", "failed to initialize", "failed to launch", "sandbox_init", "sandbox_apply", "sandbox-exec", "seatbelt", "sandbox", "bootstrap", "mach_port", "mach service", "xpc", "cfpreferences", "nsuserdefaults", "nsapplication", "application support", "keychain", "user data", "user-data", "temporary directory", "tmpdir", "singleton", "profile", "lock file", "cache", "path_service", "temp_dir", "crashpad", "crash_reporter", "process_singleton", "message_pump", "browser_main", "file_path", "gpu_process", "zygote", "dyld", "libsystem", "codesign", "signature", "code signature", "tcc", "uncaught exception", "nsinternalinconsistency", "termination", "exc_breakpoint", "sigtrap", "sigabrt", "assertion", "electron", "javascript", "enoent", "eperm", "eacces", "locale", "icu", "framework", "helper", "v8", "resource bundle", "executable path", "windowserver", "spawn", "posix_spawn", "base::", "chrome::", "directory", "bad cpu", "rosetta", "launchservices", "nsbundle", "database", "library", "disabled", "invalid argument", "resource temporarily unavailable"} {
		if strings.Contains(lower, tag) {
			tags = append(tags, tag)
		}
	}
	if len(tags) == 0 {
		return "no recognized category"
	}
	return strings.Join(tags, ",")
}

func logDesktopCrash(t *testing.T, owner macDesktopIdentity, since time.Time) {
	t.Helper()
	home, e := os.UserHomeDir()
	if e != nil {
		return
	}
	for i := 0; i < 16; i++ {
		files, _ := filepath.Glob(filepath.Join(home, "Library", "Logs", "DiagnosticReports", "Claude-*.ips"))
		for _, path := range files {
			st, e := os.Lstat(path)
			if e != nil || !st.Mode().IsRegular() || st.Size() > 8<<20 || st.ModTime().Before(since) {
				continue
			}
			b, e := os.ReadFile(path)
			if e != nil {
				continue
			}
			var header struct {
				Bundle string `json:"bundleID"`
			}
			var report struct {
				PID                         int    `json:"pid"`
				ProcPath                    string `json:"procPath"`
				Exception, Termination, ASI json.RawMessage
				Threads                     []struct {
					Triggered bool
					Frames    []struct{ Symbol string }
				}
			}
			dec := json.NewDecoder(bytes.NewReader(b))
			if dec.Decode(&header) != nil || header.Bundle != "com.anthropic.claudefordesktop" || dec.Decode(&report) != nil ||
				report.PID != owner.pid || report.ProcPath != owner.image {
				continue
			}
			msg := append(append([]byte{}, report.Exception...), report.Termination...)
			msg = append(msg, report.ASI...)
			t.Logf("Verified test PID crash categories=%s", desktopErrorTags(msg))
			for _, th := range report.Threads {
				if !th.Triggered {
					continue
				}
				var frames []string
				for _, f := range th.Frames[:min(15, len(th.Frames))] {
					frames = append(frames, f.Symbol)
				}
				t.Logf("Faulting stack categories=%s", desktopErrorTags([]byte(strings.Join(frames, " "))))
			}
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Log("No matching test PID crash report")
}
