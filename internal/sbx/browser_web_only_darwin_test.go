package sbx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type macSiteTraffic struct {
	http, tls, upgrade atomic.Int64
}

// Only after the real navigation has failed. Report stage counts and known
// error codes, never log files, document contents, addresses or credentials.
// The diagnostic request uses the same loopback SOCKS endpoint and cannot
// replace the required browser GET or turn the test green.
func reportMacSiteFailure(t *testing.T, c *browserControl, target string) {
	t.Helper()
	if c.req.verify() != nil {
		t.Log("browser ownership lost")
		return
	}
	dir := filepath.Dir(c.req.Want.ProfileDir)
	browser, readErr := os.ReadFile(filepath.Join(dir, "browser.log"))
	if readErr == nil {
		lower := strings.ToLower(string(browser))
		t.Logf("Browser log bytes=%d", len(browser))
		for _, marker := range []string{"network service", "network_service", "sandbox", "permission denied", "operation not permitted", "keychain", "fatal:", "crash", "proxy", "error:", "home directory"} {
			if count := strings.Count(lower, marker); count != 0 {
				t.Logf("Browser diagnostic %q count=%d", marker, count)
			}
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "host-singbox.log"))
	var inbound, outbound, dns, errors int
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, "lee-check.invalid") {
			continue
		}
		if strings.Contains(line, "inbound") {
			inbound++
		}
		if strings.Contains(line, "outbound") {
			outbound++
		}
		if strings.Contains(line, "dns:") {
			dns++
		}
		if strings.Contains(line, "ERROR") {
			errors++
		}
	}
	t.Logf("Document core log available=%t inbound=%d outbound=%d DNS=%d errors=%d", err == nil, inbound, outbound, dns, errors)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	const document = "http://lee-check.invalid/browser"
	w := browserDocumentWatch{session: c.session, targets: []string{document}}
	w.ids[0] = target
	if target != "" && w.attachTab(ctx, 0) {
		t.Logf("Original document marked unreachable=%t", w.failedFrame(ctx, 0))
		var result struct{ ErrorText string }
		wait, e := c.session.request(w.attached[0], "Page.navigate", map[string]string{"url": document})
		ok := false
		if e == nil {
			raw, e := wait(time.Now().Add(8 * time.Second))
			ok = e == nil && json.Unmarshal(raw, &result) == nil
		}
		code := regexp.MustCompile(`^net::ERR_[A-Z_0-9]{1,60}$`).FindString(result.ErrorText)
		t.Logf("Document recheck completed=%t error=%q", ok, code)
	}
	endpoint, err := url.Parse(c.req.Want.ProxyURL)
	if err != nil || endpoint.Scheme != "socks5" || endpoint.Hostname() != "127.0.0.1" || endpoint.Port() == "" {
		return
	}
	transport := &http.Transport{Proxy: http.ProxyURL(endpoint)}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://lee-check.invalid/ready", nil)
	if err != nil {
		return
	}
	response, err := transport.RoundTrip(req)
	if err != nil {
		t.Logf("Local HTTP control failed (%T)", err)
		return
	}
	defer response.Body.Close()
	t.Logf("Local HTTP control status %d", response.StatusCode)
}

func verifyMacTestPage(t *testing.T, c *browserControl, got *macSiteTraffic, served <-chan bool) {
	t.Helper()
	var pages, blank, loading, loaded int
	delivered := false
	var target string
	for until := time.Now().Add(12 * time.Second); time.Now().Before(until); time.Sleep(100 * time.Millisecond) {
		r34must(t, c.req.verify())
		if !delivered {
			select {
			case <-served:
				delivered = true
			default:
			}
		}
		var state struct {
			TargetInfos []struct{ Type, URL, Title, TargetID string }
		}
		r34must(t, json.Unmarshal(c.session.send("Target.getTargets", nil), &state))
		pages, blank, loading, loaded = 0, 0, 0, 0
		for _, tab := range state.TargetInfos {
			if tab.Type != "page" {
				continue
			}
			pages++
			switch tab.URL {
			case "about:blank", "":
				blank++
			case "http://lee-check.invalid/browser":
				target = tab.TargetID
				if tab.Title == "Lee private browser test" {
					loaded++
				} else {
					loading++
				}
			}
		}
		if delivered && loaded == 1 {
			t.Logf("Verified managed navigation via packaged core (HTTP=%d, TLS proofs=%d, HTTPS attempts=%d)", got.http.Load(), got.tls.Load(), got.upgrade.Load())
			return
		}
	}
	t.Errorf("Managed test navigation incomplete: HTTP=%d TLS proofs=%d HTTPS attempts=%d served=%t pages=%d blank=%d pending=%d loaded=%d",
		got.http.Load(), got.tls.Load(), got.upgrade.Load(), delivered, pages, blank, loading, loaded)
	reportMacSiteFailure(t, c, target)
	t.FailNow()
}

// The only reachable test sites are SOCKS responders for reserved names.
// Both the browser and the HTTPS challenge have to reach it through the
// sandbox's actual packaged proxy. No guest, external network or system CA
// change is needed. Never synthesize the result of the network check.
func TestMacBundledBrowserWebOnly(t *testing.T) {
	if os.Getenv("LEE_TEST_BUNDLED_BROWSER") != "1" || os.Getenv("LEE_MAC_GUI_SMOKE") != "1" {
		t.Skip("requires the staged native GUI application")
	}
	// Chromium on macOS 26 stalled before the first SOCKS request when
	// the test replaced HOME. Keep the OS login home, isolate the actual
	// workbench, SSH, browser and proxy data, and check both VM locations.
	home, err := os.UserHomeDir()
	r34must(t, err)
	login, err := user.Current()
	r34must(t, err)
	a, err := os.Stat(home)
	r34must(t, err)
	b, err := os.Stat(login.HomeDir)
	r34must(t, err)
	if !filepath.IsAbs(home) || !os.SameFile(a, b) {
		t.Fatal("real Chromium smoke test requires a native login home")
	}
	checkVacant := func() {
		t.Helper()
		for _, sub := range []string{".lee-sandbox/lima", ".lsv"} {
			if _, e := os.Lstat(filepath.Join(home, sub)); !os.IsNotExist(e) {
				t.Fatal("browser-only test requires an account without a VM inventory")
			}
		}
	}
	checkVacant()
	t.Cleanup(checkVacant)
	ctx, cancel := context.WithTimeout(t.Context(), 110*time.Second)
	defer cancel()
	root, err := os.MkdirTemp("/private/tmp", "lw")
	r34must(t, err)
	t.Cleanup(func() { os.RemoveAll(root) })
	t.Setenv("LIMA_HOME", filepath.Join(root, "no-vm"))
	t.Setenv("LEE_SANDBOX_HOST_SSH", filepath.Join(root, ".ssh"))
	for _, key := range []string{"LEE_SANDBOX_STATE_DB", "LEE_SANDBOX_DB_PATH", "LEE_SANDBOX_SINGBOX", "LEE_SANDBOX_CANDIDATE"} {
		t.Setenv(key, "")
	}
	p := Paths{Local: filepath.Join(root, "Web Data"), Roaming: filepath.Join(root, "Web Settings")}
	s, err := OpenAt(p)
	r34must(t, err)
	t.Cleanup(func() { s.Close() })
	if s.Store == nil {
		t.Fatal("temporary workbench did not start")
	}
	unexpected := errors.New("browser-only mode attempted to use a VM")
	s.runtime.createHook = func(context.Context, *Sandbox, Ports, io.Writer) error { return unexpected }
	s.runtime.runningContextFn = func(context.Context, string) (bool, error) { return false, unexpected }
	s.runtime.startFn = func(context.Context, *Sandbox, io.Writer) error { return unexpected }
	s.runtime.stopFn = func(*Sandbox) error { return unexpected }

	// Reuse the standard Go test certificate and trust it only in this
	// short-lived client. No request goes to the httptest listener itself.
	cert := httptest.NewTLSServer(http.NotFoundHandler())
	defer cert.Close()
	trust := cert.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	trust.ServerName = "127.0.0.1"
	nonce := randomHex(24)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	r34must(t, err)
	defer listener.Close()
	served := make(chan bool, 8)
	var traffic macSiteTraffic
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go macBrowserLocalSite(c, served, cert.TLS, nonce, &traffic)
		}
	}()
	eg := &Egress{ID: NewEgressID(), Name: "Local browser check", CreatedAt: now(), UpdatedAt: now(),
		ProxyConfigJSON: jsonText(map[string]any{"type": "socks", "version": "5", "server": "127.0.0.1",
			"server_port": listener.Addr().(*net.TCPAddr).Port})}
	r34must(t, s.Store.CreateEgress(eg))
	sb, err := s.Create(withCreationFeatures(ctx, []string{"browser"}), "web-smoke", eg.ID, nil)
	r34must(t, err)
	fs, err := s.sandboxFeatures(sb.ID)
	r34must(t, err)
	if !sb.webOnly() || sb.Status != StatusStopped || !slices.Equal(fs, []string{"browser"}) {
		t.Fatal("browser-only creation did not persist a stopped browser environment")
	}
	dir := p.BrowserDir(sb.ID)
	t.Cleanup(func() {
		if _, e := s.Store.GetSandbox(sb.ID); e == nil {
			cleanup, stop := context.WithTimeout(context.Background(), 12*time.Second)
			defer stop()
			_ = s.CloseBrowser(cleanup, sb.ID)
			_ = StopProxyAt(dir)
		}
	})
	r34must(t, s.writeKernelSetting(sb.ID, KernelSingbox))
	ports, err := p.LookupPorts(sb.ID)
	r34must(t, err)
	want := nonce
	setR07BrowserHook(t, func(ctx context.Context, box *Sandbox, actual Ports) GuestDataPlaneResult {
		if box.ID != sb.ID || actual != ports {
			return GuestDataPlaneResult{Status: GuestDataPlaneFailed}
		}
		return probeSOCKS5HTTPS(ctx, fmt.Sprintf("127.0.0.1:%d", actual.BrowserSocks), "", "",
			"https://lee-proof.invalid/proof", want, trust, 6*time.Second)
	})
	old := LaunchURLs
	t.Cleanup(func() { LaunchURLs = old })
	LaunchURLs = []string{"http://lee-check.invalid/browser"}
	r34must(t, s.Start(ctx, sb.ID, nil))
	assertNetwork := func() trafficInstance {
		t.Helper()
		row, err := s.Store.GetSandbox(sb.ID)
		r34must(t, err)
		bound, err := p.LookupPorts(sb.ID)
		r34must(t, err)
		if !row.webOnly() || row.Status != StatusRunning || row.CustomEgressID != eg.ID || bound != ports ||
			!s.proxyIdentityMatches(ports, row, KernelSingbox) {
			t.Fatal("browser-only network was not running on its own proxy")
		}
		r34must(t, s.verifyLaunchRoute(row, ports))
		// Lines verifies the local route. It must not imply any public IP
		// measurement succeeded against this explicitly offline fixture.
		lines, err := s.Lines(sb.ID)
		r34must(t, err)
		if lines.RouteState != "verified" || lines.Active != eg.ID || lines.Verification != nil ||
			len(lines.Lines) != 1 || !lines.Lines[0].Active || lines.Lines[0].EgressID != eg.ID {
			t.Fatal("Lines did not identify the running local route")
		}
		instance, ok := s.trafficInstance(row, KernelSingbox)
		if !ok || instance.PID <= 0 || instance.StartedMS <= 0 {
			t.Fatal("missing proxy instance")
		}
		return instance
	}
	open := func(count int) *browserControl {
		t.Helper()
		got, err := s.OpenBrowser(ctx, sb.ID, nil)
		r34must(t, err)
		c := s.macWindowControl(sb)
		if got != ports || c == nil || c.req.Exe != bundledChromiumPath() || !c.req.ownsPipe() ||
			c.req.Want.ProfileDir != browserProfileDir(p, sb.ID) || !pathWithin(root, c.req.Want.ProfileDir) {
			t.Fatal("wrong browser-only process, pipe or listener")
		}
		if count == 1 {
			verifyMacTestPage(t, c, &traffic, served)
		}
		requireBrowserScreens(t, c.req, count)
		if len(s.macBrowserWindows(ctx, sb)) != count {
			t.Fatal("managed browser window count disagrees with WindowServer")
		}
		return c
	}
	stop := func(c *browserControl) {
		t.Helper()
		r34must(t, s.Stop(ctx, sb.ID, nil))
		row, err := s.Store.GetSandbox(sb.ID)
		r34must(t, err)
		if row.Status != StatusStopped || c.req.ownsPipe() || processAlive(c.req.PID) || browserPID(dir) != 0 ||
			darwinListenerPID(ports.BrowserSocks) != 0 || darwinListenerPID(ports.ClashAPI) != 0 ||
			darwinListenerPID(ports.VMSocks) != 0 {
			t.Fatal("browser-only stop left an active window, proxy listener or browser record")
		}
	}
	initial := assertNetwork()
	first := open(1)
	if second := open(2); second != first {
		t.Fatal("second window replaced the managed browser")
	}
	r34must(t, s.ShowBrowser(ctx, sb.ID))
	previous := s.macBrowserWindows(ctx, sb)
	if len(previous) != 2 {
		t.Fatal("missing browser windows before restart")
	}
	// Every other destination is rejected by the local SOCKS responder.
	// The restart must replace sing-box but must report the lack of public
	// exit evidence. A successful control-plane read cannot satisfy that.
	report, restartErr := s.RestartSandboxNetwork(ctx, sb.ID, eg.ID)
	if restartErr == nil || !strings.Contains(restartErr.Error(), "出口尚未核实") ||
		report.RouteState == "verified" || report.Verification != nil {
		t.Fatalf("expected an unverified public exit after local restart, got %v", restartErr)
	}
	current := assertNetwork()
	if current == initial || current.PID == initial.PID || processAlive(initial.PID) {
		t.Fatal("restart did not replace and reap the original sing-box process")
	}
	after := s.macBrowserWindows(ctx, sb)
	if s.macWindowControl(sb) != first || len(after) != 2 || after[0].id != previous[0].id || after[1].id != previous[1].id {
		t.Fatal("proxy restart changed the original browser instance, windows or tabs")
	}
	checkBrowserReloadAfterRestart(t, ctx, first, served)
	t.Log("Verified new sing-box process, unchanged ports and selection, live original browser and unverified public exit")
	want = nonce + "-mismatch"
	if _, err := s.OpenBrowser(ctx, sb.ID, nil); err == nil || !strings.Contains(err.Error(), "proxy_unavailable") {
		t.Fatal("incorrect TLS response did not prevent opening another window")
	}
	want = nonce
	requireBrowserScreens(t, first.req, 2)
	r34must(t, s.CloseBrowser(ctx, sb.ID))
	assertNetwork()
	stop(first)
	second := open(1) // A click on a stopped environment starts its network first.
	assertNetwork()
	stop(second) // Stop must also close a live browser.
	// Redirect HOME only for a filesystem-only check after Chromium has
	// exited. A guest present at either location must prevent deletion.
	for _, sub := range []string{".lee-sandbox/lima", ".lsv"} {
		t.Run("ConflictingVM/"+filepath.Base(sub), func(t *testing.T) {
			private := t.TempDir()
			t.Setenv("HOME", private)
			r34must(t, os.MkdirAll(filepath.Join(private, sub, sb.DistroName()), 0700))
			if pending, e := s.webOnlyUnprovisioned(sb); e == nil || pending {
				t.Fatal("an existing guest was misidentified as an empty browser environment")
			}
		})
	}
	profile, err := os.Lstat(browserProfileDir(p, sb.ID))
	r34must(t, err)
	for _, webOnly := range []bool{false, true} {
		requested, expected := []string{"terminal"}, ModeSandbox
		if webOnly {
			requested, expected = nil, ModeWebOnly
		}
		features, mode, err := s.updateSandboxFeatures(ctx, sb.ID, requested, webOnly)
		r34must(t, err)
		fresh, err := s.Store.GetSandbox(sb.ID)
		r34must(t, err)
		saved, err := os.Lstat(browserProfileDir(p, sb.ID))
		r34must(t, err)
		if mode != expected || fresh.Mode != expected || fresh.CreatedAt != sb.CreatedAt || fresh.Status != StatusStopped ||
			fresh.CustomEgressID != eg.ID || !slices.Contains(features, "browser") || slices.Contains(features, "terminal") == webOnly ||
			!profile.IsDir() || !os.SameFile(profile, saved) {
			t.Fatal("offline mode change altered the environment or browser profile")
		}
	}
	// DeleteRuntimeEx also owns cleanup of host directories. Exercise the
	// actual deletion path after proving no VM has been provisioned.
	pending, err := s.webOnlyUnprovisioned(sb)
	r34must(t, err)
	if !pending {
		t.Fatal("offline mode change unexpectedly provisioned a guest")
	}
	r34must(t, s.DeleteWithOptions(ctx, sb.ID, DeleteOptions{Permanent: true}, nil))
	if _, err := s.Store.GetSandbox(sb.ID); err == nil {
		t.Fatal("browser-only sandbox survived permanent deletion")
	}
	if _, err := os.Lstat(browserProfileDir(p, sb.ID)); !os.IsNotExist(err) {
		t.Fatal("browser-only profile survived permanent deletion")
	}
	t.Log("Verified browser-only Create, Start, SOCKS/TLS, multi-window, failed nonce, Close, cold Open, Stop, mode round trip and permanent Delete")
}

func checkBrowserReloadAfterRestart(t *testing.T, ctx context.Context, c *browserControl, served <-chan bool) {
	t.Helper()
	r34must(t, c.req.verify())
	var tabs struct {
		TargetInfos []struct{ Type, TargetID, URL string }
	}
	r34must(t, json.Unmarshal(c.session.send("Target.getTargets", nil), &tabs))
	w := browserDocumentWatch{session: c.session}
	for _, target := range tabs.TargetInfos {
		if target.Type == "page" && target.URL == "http://lee-check.invalid/browser" {
			w.ids[0] = target.TargetID
			break
		}
	}
	if w.ids[0] == "" || !w.attachTab(ctx, 0) {
		t.Fatal("original tab unavailable after network restart")
	}
	select {
	case <-served:
		t.Fatal("unexpected test traffic before reload")
	default:
	}
	if !w.call(ctx, w.attached[0], "Page.reload", map[string]any{"ignoreCache": true}, &struct{}{}) {
		t.Fatal("could not reload the original browser document")
	}
	select {
	case <-served:
		r34must(t, c.req.verify())
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-time.After(12 * time.Second):
		t.Fatal("original tab did not reach the reserved test site through the replacement proxy")
	}
}
