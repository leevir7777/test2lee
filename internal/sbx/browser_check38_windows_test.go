//go:build windows

package sbx

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Use the real launcher, signed-off browser and locale worker, but end
// every SOCKS connection at this local listener. No forwarding or DNS.
func TestBrowserCheck38LocalWorker(t *testing.T) {
	if os.Getenv("LEE_TEST_BROWSER38_LOCAL") != "1" {
		t.Skip("opt in with a local Lee Chromium installation")
	}
	engine, err := FindEngine(Paths{Local: filepath.Join(os.Getenv("LOCALAPPDATA"), "LeeSandbox")})
	if err != nil || browserBinary(engine.Exe) == "" || !strings.EqualFold(filepath.Base(filepath.Dir(engine.Exe)), "Lee-Chromium") {
		t.Fatal("independent local browser required")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	r34must(t, err)
	defer listener.Close()
	var blocked atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(4 * time.Second))
				var buf [260]byte
				read := func(n int) bool { _, err := io.ReadFull(c, buf[:n]); return err == nil }
				if !read(2) || buf[0] != 5 || !read(int(buf[1])) {
					return
				}
				_, _ = c.Write([]byte{5, 0})
				if !read(4) || buf[0] != 5 || buf[1] != 1 || buf[3] != 3 || !read(1) || !read(int(buf[0])+2) {
					return
				}
				blocked.Add(1)
				_, _ = c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
			}(conn)
		}
	}()
	p := Paths{Local: t.TempDir()}
	sb := &Sandbox{ID: "local", Locale: "en_US.UTF-8", Timezone: "Asia/Tokyo", FingerprintSeed: rc7WantSeed}
	dir := p.BrowserDir(sb.ID)
	debug, err := FreePort()
	r34must(t, err)
	ports := Ports{Debug: debug, BrowserSocks: listener.Addr().(*net.TCPAddr).Port}
	args, err := writeFingerprintWithGuard(p, sb, ports, engine, nil, nil, KernelClash)
	r34must(t, err)
	flags := []string{"--headless=new", "--disable-gpu"}
	for _, arg := range args {
		if strings.HasPrefix(arg, "--") {
			flags = append(flags, arg)
		}
	}
	targets := browserCheckTargets(true)
	flags = append(flags, targets...)
	_, owner, err := prepareBrowserLaunch(flags, ports, dir)
	if err != nil || owner.Want.ProxyURL != "socks5://"+listener.Addr().String() || !isBrowserCheckSet(owner.Pages) {
		t.Fatal("invalid local plan")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	reports := make(chan browserPageEvent, len(targets))
	app, err := launchBrowserObserved(ctx, engine, flags, ports, dir, reports)
	if err != nil {
		t.Fatal("local diagnostic launch failed")
	}
	owner.PID, owner.Exe = app.cmd.Process.Pid, engine.Exe
	owner.Created = processCreationMS(owner.PID)
	if owner.verify() != nil || !browserLocaleReady(dir, owner.PID, debug) {
		app.Stop()
		t.Fatal("unverified local browser or worker")
	}
	session := app.control.session
	defer finishBrowserCheck(app, owner, session)
	w := browserDocumentWatch{session: session, targets: targets, zone: sb.Timezone, reports: reports}
	if err := w.wait(ctx); err != nil {
		t.Fatal("browser did not report local rejection", err)
	}
	docs, err := w.snapshot(ctx)
	r34must(t, err)
	result := browserCheckSummary(ExitIPInfo{}, docs, "en-US", sb.Timezone)
	r34must(t, w.applyDiagnostics(&result))
	if result.OK || blocked.Load() < 5 {
		t.Fatal("expected five locally rejected pages")
	}
	for i, p := range result.Pages {
		t.Logf("local refusal page=%d state=%s phase=%s class=%s navigation_ms=%d", i+1, p.State, p.Phase, p.ErrorClass, p.NavigationMS)
		if p.State != "no_document" || p.Phase != "proxy" || p.ErrorClass != "proxy_failed" || p.HTTP != 0 {
			t.Error("proxy refusal not preserved")
		}
	}
}
