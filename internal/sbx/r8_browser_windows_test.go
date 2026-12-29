//go:build windows

package sbx

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type routeObserver struct {
	site string
	hit  atomic.Int32
	deny bool
}

func (p *routeObserver) accept(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	var buf [260]byte
	read := func(n int) bool { _, e := io.ReadFull(c, buf[:n]); return e == nil }
	if !read(2) || buf[0] != 5 || !read(int(buf[1])) {
		return
	}
	_, _ = c.Write([]byte{5, 0})
	if !read(4) || buf[1] != 1 {
		return
	}
	var addr string
	switch buf[3] {
	case 1:
		if !read(4) {
			return
		}
		addr = net.IP(buf[:4]).String()
	case 3:
		if !read(1) {
			return
		}
		l := int(buf[0])
		if !read(l) {
			return
		}
		addr = string(buf[:l])
	default:
		return
	}
	if !read(2) {
		return
	}
	port := int(buf[0])*256 + int(buf[1])
	if addr != "lee-check.invalid" && addr != "127.0.0.1" {
		return
	}
	p.hit.Add(1)
	if p.deny {
		_, _ = c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	_, _ = c.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
	req, e := http.ReadRequest(bufio.NewReader(c))
	if e != nil {
		return
	}
	defer req.Body.Close()
	if port == 80 && req.Host == "lee-check.invalid" && req.URL.Path == "/route" {
		body := "<html><body>" + p.site + "</body></html>"
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	}
}
func TestR8BrowserRealRoutes(t *testing.T) {
	if os.Getenv("LEE_ROUTE_TEST") != "1" {
		t.Skip("real browser opt-in")
	}
	browser := os.Getenv("LEE_SANDBOX_TEST_BROWSER")
	if browserBinary(browser) == "" {
		t.Fatal("no browser")
	}
	var direct atomic.Int32
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { direct.Add(1); fmt.Fprint(w, "LEAK-CANARY") }))
	defer sink.Close()
	for _, mode := range []string{"primary", "other-profile", "refusal", "disconnected", "new-window"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			profile := filepath.Join(dir, "test profile")
			ln, e := net.Listen("tcp4", "127.0.0.1:0")
			r34must(t, e)
			defer ln.Close()
			proxy := "socks5://" + ln.Addr().String()
			p := &routeObserver{site: "qa-" + mode, deny: mode == "refusal" || mode == "new-window"}
			if mode == "disconnected" {
				ln.Close()
			} else {
				go func() {
					for {
						c, e := ln.Accept()
						if e != nil {
							return
						}
						go p.accept(c)
					}
				}()
			}
			args := buildFingerprintArgs(dir, profile, 0, proxy, "1234", &Engine{Brand: "Chrome", BrandVersion: "148"}, "zh-CN", "zh-CN,zh", "Asia/Shanghai")
			args = args[:len(args)-len(LaunchURLs)]
			if mode == "new-window" {
				args = newWindowBrowserArgs(profile, proxy, "zh-CN", "zh-CN,zh", "1234", "Asia/Shanghai")
				args = args[:len(args)-1]
			}
			filtered := args[:0]
			for _, a := range args {
				if !strings.HasPrefix(a, "--remote-debugging-") {
					filtered = append(filtered, a)
				}
			}
			args = filtered
			for _, a := range args {
				if strings.Contains(a, "password-store=basic") || strings.Contains(a, "mock-keychain") {
					t.Fatal("insecure credential store")
				}
			}
			expect := mode == "primary" || mode == "other-profile"
			dest := sink.URL + "/canary"
			if expect {
				dest = "http://lee-check.invalid/route"
			}
			args = append(args, "--headless", "--no-first-run", "--disable-background-networking", "--disable-extensions", "--dump-dom", dest)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, browser, args...)
			cmd.WaitDelay = 2 * time.Second
			out, e := cmd.Output()
			if ctx.Err() != nil {
				t.Fatal(ctx.Err())
			}
			if expect && (e != nil || !bytes.Contains(out, []byte(p.site))) {
				t.Fatalf("expected route response, err=%v, proxy requests=%d", e, p.hit.Load())
			}
			if direct.Load() != 0 || bytes.Contains(out, []byte("LEAK-CANARY")) {
				t.Fatal("request reached direct endpoint")
			}
			if mode != "disconnected" && p.hit.Load() == 0 {
				t.Fatal("no connection to controlled proxy")
			}
			t.Logf("route=%s SOCKS requests=%d direct canary=%d", mode, p.hit.Load(), direct.Load())
		})
	}
}
