package sbx

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMacBundledBrowserFreshExtensionProfile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fresh profile")
	link, err := isReparsePoint(dir)
	if err != nil || link {
		t.Fatalf("absent profile treated as a link or error: %v", err)
	}
	r34must(t, InstallExtensions(dir))
	r34must(t, InstallExtensions(dir))
	if !browserExtensionsCurrent(dir) {
		t.Fatal("fresh install missing its extension digest")
	}
	asset := filepath.Join(guardExtensionDir(dir), "popup.js")
	r34must(t, os.Remove(asset))
	r34must(t, os.Symlink(filepath.Join(dir, "missing"), asset))
	if e := InstallExtensions(dir); !errors.Is(e, errExtensionChanged) {
		t.Fatalf("dangling asset link not rejected: %v", e)
	}
	if _, e := os.Lstat(filepath.Join(dir, "missing")); !os.IsNotExist(e) {
		t.Fatal("symlink target was created")
	}
	if _, e := isReparsePoint(filepath.Join(dir, extensionStampFile, "invalid")); e == nil {
		t.Fatal("unexpected path errors must remain fatal")
	}
}

func TestMacBundledBrowserPath(t *testing.T) {
	const main = "/Applications/Work Bench.app/Contents/MacOS/LeeSandbox"
	const helper = "/Applications/Work Bench.app/Contents/Helpers/Chromium.app/Contents/MacOS/Chromium"
	if got := macBundledExecutable(main); got != helper {
		t.Fatalf("unexpected path %s", got)
	}
	for _, bad := range []string{"/tmp/LeeSandbox", "Lee.app/Contents/MacOS/LeeSandbox", "/tmp/Contents/MacOS/LeeSandbox"} {
		if macBundledExecutable(bad) != "" {
			t.Fatal("accepted host outside application bundle")
		}
	}
	fake := filepath.Join(t.TempDir(), "fake")
	if err := os.Symlink(os.Args[0], fake); err != nil {
		t.Fatal(err)
	}
	if checkedMacExecutable(fake) || macBrowserPath(fake) != "" {
		t.Fatal("accepted redirected browser")
	}
}

// This test responder accepts a single reserved domain. It never connects
// to upstream hosts, and a direct request cannot receive the expected page.
func macBrowserRoute(c net.Conn, served chan<- bool) {
	macBrowserLocalSite(c, served, nil, "", nil)
}

func macBrowserLocalSite(c net.Conn, served chan<- bool, config *tls.Config, proof string, traffic *macSiteTraffic) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	var b [256]byte
	read := func(n int) bool { _, err := io.ReadFull(c, b[:n]); return err == nil }
	if !read(2) || b[0] != 5 || !read(int(b[1])) {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	if !read(5) || b[0] != 5 || b[1] != 1 || b[3] != 3 {
		return
	}
	n := int(b[4])
	if !read(n) {
		return
	}
	host := string(b[:n])
	if !read(2) {
		return
	}
	port := int(b[0])*256 + int(b[1])
	// The test CA is private to the Go probe. Never present its untrusted
	// certificate to a real browser trying HTTPS on the document origin.
	switch {
	case host == "lee-check.invalid" && port == 80:
		if traffic != nil {
			traffic.http.Add(1)
		}
	case host == "lee-proof.invalid" && port == 443 && config != nil && proof != "":
		if traffic != nil {
			traffic.tls.Add(1)
		}
	default:
		if traffic != nil && host == "lee-check.invalid" && port == 443 {
			traffic.upgrade.Add(1)
		}
		return
	}
	if _, err := c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}
	if port == 443 {
		c = tls.Server(c, config)
		defer c.Close()
	}
	req, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		return
	}
	defer req.Body.Close()
	if req.Host != host || req.Method != http.MethodGet {
		return
	}
	if port == 443 && req.URL.RequestURI() == "/proof" {
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(proof), proof)
		return
	}
	if port == 80 && traffic != nil && req.URL.RequestURI() == "/ready" {
		io.WriteString(c, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
		return
	}
	if port != 80 || req.URL.RequestURI() != "/browser" {
		return
	}
	body := "<title>Lee private browser test</title>"
	if _, err := fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: no-store\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body); err == nil {
		select {
		case served <- true:
		default:
		}
	}
}

func TestMacBundledBrowserLaunch(t *testing.T) {
	if os.Getenv("LEE_TEST_BUNDLED_BROWSER") != "1" {
		t.Skip("requires the staged macOS application")
	}
	t.Run("Headless", func(t *testing.T) { checkMacBundledLaunch(t, false, 0, false) })
	if os.Getenv("LEE_MAC_GUI_SMOKE") == "1" {
		t.Run("WindowServer", func(t *testing.T) {
			if !limaARMGuest {
				checkMacBundledLaunch(t, true, 0, false)
				return
			}
			// Compare a second click immediately after navigation with a click
			// after WindowServer has confirmed the first real window. Check
			// every scale instead of leaving this to a random profile.
			for _, scale := range fingerprintScalePool {
				for _, wait := range []bool{false, true} {
					t.Run(fmt.Sprintf("scale-%g/first-visible-%t", scale, wait), func(t *testing.T) {
						checkMacBundledLaunch(t, true, scale, wait)
					})
				}
			}
		})
	}
}

func requireBrowserScreens(t *testing.T, req browserLocaleRequest, want int) {
	t.Helper()
	end := time.Now().Add(16 * time.Second)
	for {
		r34must(t, req.verify())
		got := macBrowserScreens(req.PID, 0)
		if got == want {
			t.Logf("WindowServer confirmed %d visible browser window(s) for the managed PID", got)
			return
		}
		if time.Now().After(end) {
			if limaARMGuest {
				logMacScreenDiagnostics(t, req)
			}
			t.Fatalf("WindowServer reported %d visible managed windows, expected %d (PID windows=%d, normal layers=%d, opaque full-size=%d, hidden=%t)", got, want, macBrowserScreens(req.PID, 1), macBrowserScreens(req.PID, 2), macBrowserScreens(req.PID, 3), macBrowserHidden(req.PID, false))
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func logMacScreenDiagnostics(t *testing.T, req browserLocaleRequest) {
	t.Helper()
	// Never collect the URL, title, profile, or other applications' windows.
	c := req.control()
	if c == nil {
		t.Log("Browser control unavailable")
		return
	}
	windows, err := c.macWindowList(t.Context())
	if err != nil {
		t.Log("Managed window inventory unavailable")
		return
	}
	for _, w := range windows {
		var reply struct {
			Bounds struct {
				Width, Height int
				WindowState   string
			}
		}
		if json.Unmarshal(c.session.send("Browser.getWindowBounds", map[string]any{"windowId": w.id}), &reply) == nil {
			t.Logf("Window state=%s bounds=%dx%d", reply.Bounds.WindowState, reply.Bounds.Width, reply.Bounds.Height)
		}
	}
}

func checkMacBundledLaunch(t *testing.T, visible bool, scale float64, waitForFirst bool) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	r34must(t, err)
	p := Paths{Local: filepath.Join(root, "Lee Private"), Roaming: filepath.Join(root, "Config")}
	e, err := FindEngine(p)
	r34must(t, err)
	if e.Name != macBundledProvider || e.Exe != bundledChromiumPath() {
		t.Fatal("did not use built-in browser")
	}
	pinned := bundledChromiumSHA256
	bundledChromiumSHA256 = strings.Repeat("0", 64)
	_, mismatch := FindEngine(p)
	bundledChromiumSHA256 = pinned
	if mismatch == nil {
		t.Fatal("bad browser hash permitted a silent fallback")
	}
	sb := NewSandbox("mac-smoke")
	if scale != 0 {
		for i := 0; i < 1000; i++ {
			sb.FingerprintSeed = fmt.Sprintf("%d", 10000000+i)
			if fingerprintDeviceForSeed(sb.FingerprintSeed).DeviceScaleFactor == scale {
				break
			}
		}
		if fingerprintDeviceForSeed(sb.FingerprintSeed).DeviceScaleFactor != scale {
			t.Fatal("test profile unavailable")
		}
	}
	sb.Locale, sb.Timezone = "en_US.UTF-8", "America/New_York"
	dir := p.BrowserDir(sb.ID)
	proxy, err := net.Listen("tcp4", "127.0.0.1:0")
	r34must(t, err)
	defer proxy.Close()
	served := make(chan bool, 1)
	go func() {
		for {
			conn, err := proxy.Accept()
			if err != nil {
				return
			}
			go macBrowserRoute(conn, served)
		}
	}()
	s, ports := startBrowserShowRoute(t, p, sb, proxy.Addr().(*net.TCPAddr).Port)
	args, err := WriteFingerprint(p, sb, ports, e, nil)
	r34must(t, err)
	if limaARMGuest {
		if _, forced := browserFlagValues(args)["force-device-scale-factor"]; forced {
			t.Fatal("profile scale overrode native display scaling")
		}
		if scale != 0 && fingerprintDeviceForSeed(sb.FingerprintSeed).DeviceScaleFactor != scale {
			t.Fatal("existing profile was changed")
		}
	}
	profile := browserProfileDir(p, sb.ID)
	r34must(t, verifyBrowserProfileVacant(t.Context(), e.Exe, profile))
	const url = "http://lee-check.invalid/browser"
	var flags []string
	if !visible {
		flags = []string{"--headless=new", "--disable-gpu"}
	}
	for _, arg := range args {
		if strings.HasPrefix(arg, "--") {
			flags = append(flags, arg)
		}
	}
	app, err := LaunchBrowser(t.Context(), e, append(flags, url), ports, dir)
	r34must(t, err)
	session, req := app.control.session, app.control.req
	defer finishBrowserCheck(app, req, session)
	r34must(t, req.verify())
	if !req.ownsPipe() || req.Want.ProfileDir != profile || req.Want.ProxyURL != fmt.Sprintf("socks5://127.0.0.1:%d", ports.BrowserSocks) {
		t.Fatal("browser binding mismatch")
	}
	select {
	case <-served:
	case <-time.After(12 * time.Second):
		t.Fatal("browser did not reach the selected SOCKS endpoint")
	}
	if waitForFirst {
		if err := confirmArmBrowserWindow(t.Context(), app.control); err != nil {
			logMacScreenDiagnostics(t, req)
			t.Fatal(err)
		}
		requireBrowserScreens(t, req, 1)
	}
	r34must(t, req.openBlankWindow(t.Context()))
	for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		var tabs struct {
			TargetInfos []struct{ Type, URL, Title string }
		}
		r34must(t, json.Unmarshal(session.send("Target.getTargets", nil), &tabs))
		var loaded, blank bool
		for _, tab := range tabs.TargetInfos {
			if tab.Type != "page" {
				continue
			}
			loaded = loaded || (tab.URL == url && tab.Title == "Lee private browser test")
			blank = blank || tab.URL == "about:blank"
		}
		if loaded && blank {
			if visible {
				requireBrowserScreens(t, req, 2)
			}
			checkMacBrowserWindows(t, s, sb, app.control)
			if visible {
				requireBrowserScreens(t, req, 1)
				checkMacBrowserRestore(t, s, sb, app.control)
			}
			t.Logf("Verified bundled Chromium %s, enforced profile, private pipe, local SOCKS navigation and two windows", e.Version)
			return
		}
	}
	t.Fatal("missing expected page or second window")
}
