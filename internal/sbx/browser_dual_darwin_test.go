package sbx

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const macDualOrigin = "http://lee-check.invalid"

type macDualBrowser struct {
	sb       *Sandbox
	proxy    net.Listener
	app      *Browser
	label    string
	served   chan string
	target   string
	window   clientWindowID
	stopOnce sync.Once
}

// Terminate SOCKS and HTTP locally. No destination ever causes an outgoing dial.
// Both instances use the same origin, cookie name and paths, with different
// cookie values and page titles determined solely by the receiving listener.
func (b *macDualBrowser) respond(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	var buf [256]byte
	read := func(n int) bool { _, err := io.ReadFull(c, buf[:n]); return err == nil }
	if !read(2) || buf[0] != 5 || !read(int(buf[1])) {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	if !read(5) || buf[0] != 5 || buf[1] != 1 || buf[2] != 0 || buf[3] != 3 {
		return
	}
	n := int(buf[4])
	if !read(n) || string(buf[:n]) != "lee-check.invalid" || !read(2) || buf[0] != 0 || buf[1] != 80 {
		return
	}
	if _, err := c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}
	req, err := http.ReadRequest(bufio.NewReader(io.LimitReader(c, 32768)))
	if err != nil {
		return
	}
	defer req.Body.Close()
	if req.Method != http.MethodGet || req.Host != "lee-check.invalid" {
		return
	}
	path := req.URL.RequestURI()
	cookie := "lee_dual=" + b.label
	var valid bool
	var header string
	switch path {
	case "/seed":
		valid = len(req.Header.Values("Cookie")) == 0
		header = "Set-Cookie: " + cookie + "; Path=/; HttpOnly; SameSite=Lax\r\n"
	case "/both", "/after":
		values := req.Header.Values("Cookie")
		valid = len(values) == 1 && values[0] == cookie
	default:
		return
	}
	if !valid {
		path = "unexpected cookie"
	} else {
		body := "<title>" + b.label + path + "</title>"
		_, err = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\n%sContent-Type: text/html\r\nCache-Control: no-store\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", header, len(body), body)
		if err != nil {
			return
		}
	}
	select {
	case b.served <- path:
	default:
	}
}

func (b *macDualBrowser) close() {
	b.stopOnce.Do(func() {
		c := b.app.control
		finishBrowserCheck(b.app, c.req, c.session)
	})
}

func launchMacDual(t *testing.T, ctx context.Context, s *Service, engine *Engine, label string, index int) *macDualBrowser {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	r34must(t, err)
	t.Cleanup(func() { listener.Close() })
	b := &macDualBrowser{
		sb:    &Sandbox{ID: "mac-dual-" + label, Locale: "en_US.UTF-8", Timezone: "America/New_York"},
		proxy: listener, label: label, served: make(chan string, 8),
	}
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go b.respond(c)
		}
	}()
	// Debug and SSH are legacy inventory fields only. The single loopback
	// SOCKS fixture above is the only socket opened for this browser.
	ports := Ports{BrowserSocks: listener.Addr().(*net.TCPAddr).Port, Debug: 23100 + index, SSH: 22100 + index}
	p := s.Paths
	r34must(t, p.savePorts(b.sb.ID, ports))
	args, err := WriteFingerprint(p, b.sb, ports, engine, nil)
	r34must(t, err)
	profile := browserProfileDir(p, b.sb.ID)
	r34must(t, verifyBrowserProfileVacant(ctx, engine.Exe, profile))
	flags := []string{"--headless=new", "--disable-gpu"}
	for _, a := range args {
		if strings.HasPrefix(a, "--remote-debugging-port") {
			t.Fatal("unexpected debugging port")
		}
		if strings.HasPrefix(a, "--") {
			flags = append(flags, a)
		}
	}
	b.app, err = LaunchBrowser(ctx, engine, append(flags, macDualOrigin+"/seed"), ports, p.BrowserDir(b.sb.ID))
	r34must(t, err)
	t.Cleanup(b.close)
	req := b.app.control.req
	r34must(t, req.verify())
	if !req.ownsPipe() || req.Want.ProfileDir != profile || req.Want.ProxyURL != "socks5://"+listener.Addr().String() {
		t.Fatal("wrong private browser binding")
	}
	b.loaded(t, ctx, s, "/seed")
	return b
}

func (b *macDualBrowser) loaded(t *testing.T, ctx context.Context, s *Service, path string) {
	t.Helper()
	c := b.app.control
	wait, cancel := context.WithTimeout(ctx, 14*time.Second)
	defer cancel()
	select {
	case got := <-b.served:
		if got != path {
			t.Fatalf("browser %s failed the route/cookie check for %s", b.label, path)
		}
	case <-wait.Done():
		t.Fatalf("browser %s never reached its SOCKS fixture for %s", b.label, path)
	}
	for wait.Err() == nil {
		var tabs struct {
			TargetInfos []struct{ Type, TargetID, URL, Title string }
		}
		r34must(t, json.Unmarshal(c.session.send("Target.getTargets", nil), &tabs))
		for _, tab := range tabs.TargetInfos {
			if tab.Type != "page" || tab.URL != macDualOrigin+path || tab.Title != b.label+path || tab.TargetID == "" {
				continue
			}
			rows := s.macBrowserWindows(wait, b.sb)
			w := browserDocumentWatch{session: c.session}
			real, _ := macWindowForTarget(wait, &w, tab.TargetID)
			if len(rows) != 1 || real == 0 || rows[0].id.view.Handle != uintptr(real) ||
				rows[0].id.pid != c.req.PID || rows[0].id.box != b.sb.ID {
				t.Fatal("page did not belong to the expected sandbox window")
			}
			if b.target != "" && (b.target != tab.TargetID || b.window != rows[0].id) {
				t.Fatal("browser window or tab was replaced")
			}
			b.target, b.window = tab.TargetID, rows[0].id
			return
		}
		time.Sleep(80 * time.Millisecond)
	}
	t.Fatal("private pipe did not confirm the expected page")
}

func (b *macDualBrowser) navigate(t *testing.T, ctx context.Context, s *Service, path string) {
	t.Helper()
	c := b.app.control
	r34must(t, c.req.verify())
	w := browserDocumentWatch{session: c.session}
	w.ids[0] = b.target
	if !w.attachTab(ctx, 0) {
		t.Fatal("original browser tab unavailable")
	}
	next, err := c.session.request(w.attached[0], "Page.navigate", map[string]any{"url": macDualOrigin + path})
	r34must(t, err)
	raw, err := next(time.Now().Add(10 * time.Second))
	r34must(t, err)
	var reply struct{ FrameID, ErrorText string }
	r34must(t, json.Unmarshal(raw, &reply))
	if reply.FrameID == "" || reply.ErrorText != "" {
		t.Fatal("private browser navigation failed")
	}
	b.loaded(t, ctx, s, path)
}

func TestMacBundledBrowserDual(t *testing.T) {
	if os.Getenv("LEE_TEST_BUNDLED_BROWSER") != "1" {
		t.Skip("requires the staged macOS application")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	r34must(t, err)
	s := &Service{Paths: Paths{Local: filepath.Join(root, "Lee Dual"), Roaming: filepath.Join(root, "Config")}}
	engine, err := FindEngine(s.Paths)
	r34must(t, err)
	if engine.Name != macBundledProvider || engine.Exe != bundledChromiumPath() {
		t.Fatal("dual launch did not select the bundled Chromium")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 95*time.Second)
	defer cancel()
	a := launchMacDual(t, ctx, s, engine, "alpha", 1)
	b := launchMacDual(t, ctx, s, engine, "beta", 2)
	left, right := a.app.control, b.app.control
	// Chromium window numbers are process-local and may legitimately match.
	if left.req.PID == right.req.PID || left.session == right.session || a.window == b.window ||
		left.req.Want.ProxyURL == right.req.Want.ProxyURL || sameBrowserProfilePath(left.req.Want.ProfileDir, right.req.Want.ProfileDir) {
		t.Fatal("two browser environments shared an identity")
	}
	for _, pair := range [][2]*macDualBrowser{{a, b}, {b, a}} {
		self, other := pair[0], pair[1]
		if err := self.app.control.macWindowAction(ctx, self.sb, other.window, true); !errors.Is(err, errClientWindowChanged) {
			t.Fatal("foreign window selection was not rejected")
		}
		self.navigate(t, ctx, s, "/both")
	}
	r34must(t, left.req.verify())
	a.close()
	r34must(t, a.proxy.Close())
	if !a.app.cmd.ProcessState.Success() || left.req.ownsPipe() || s.macWindowControl(a.sb) != nil {
		t.Fatal("first browser did not close cleanly")
	}
	b.navigate(t, ctx, s, "/after")
	t.Log("Verified two independent bundled browser processes, profile paths, private pipes, window identities, same-origin cookies and SOCKS routes across sibling shutdown")
}
