package sbx

import (
	"bufio"
	"context"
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

// A loopback-only SOCKS server. Never resolves a host, dials a destination,
// or stores client data. It can either echo a static test marker, or observe
// just the first TLS record type from a native app with an empty profile.
func localDesktopSOCKS(t *testing.T, native bool) (int, <-chan bool) {
	return desktopTestSOCKS(t, native, nil)
}

func desktopTestSOCKS(t *testing.T, native bool, forward func(net.Conn, string) bool) (int, <-chan bool) {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	seen := make(chan bool, 8)
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				read := func(n int) []byte {
					b := make([]byte, n)
					if _, e := io.ReadFull(conn, b); e != nil {
						return nil
					}
					return b
				}
				if string(read(3)) != "\x05\x01\x00" {
					return
				}
				_, _ = conn.Write([]byte{5, 0})
				if string(read(4)) != "\x05\x01\x00\x03" {
					return
				}
				n := read(1)
				if n == nil {
					return
				}
				name := string(read(int(n[0])))
				if !desktopVendorName(name) || string(read(2)) != "\x01\xbb" {
					return
				}
				_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 1, 1})
				if forward != nil {
					if !forward(conn, name) {
						return
					}
				} else if native {
					if string(read(1)) != "\x16" {
						return
					}
				} else {
					if string(read(4)) != "ping" {
						return
					}
					_, _ = io.WriteString(conn, "pong")
				}
				select {
				case seen <- true:
				default:
				}
			}(c)
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, seen
}

type macDesktopTruncated struct{ calls int }

func (tr *macDesktopTruncated) RoundTrip(req *http.Request) (*http.Response, error) {
	tr.calls++
	if req.URL.String() != macDesktopURL || req.Header.Get("Range") != "" {
		return nil, errors.New("unexpected download request")
	}
	return &http.Response{StatusCode: 200, ContentLength: 4, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("junk"))}, nil
}

func TestDesktopTunnelDownloadPin(t *testing.T) {
	a, ok := releaseForURL(macDesktopURL)
	if !ok || a.size != 426227413 || a.digest != "0b9b6cd05c500d56c5bb2ac48a2fdbd3e13206d7e8577eb3d49cef2da717bea4" ||
		!strings.HasPrefix(macDesktopURL, "https://downloads.claude.ai/releases/darwin/universal/20.3155.1/") {
		t.Fatal("unexpected official universal package")
	}
	tr := &macDesktopTruncated{}
	client := &http.Client{Transport: tr}
	dir := t.TempDir()
	for attempt := 1; attempt <= 2; attempt++ {
		e := downloadFile(t.Context(), client, macDesktopURL, filepath.Join(dir, macDesktopArchive), nil)
		if !errors.Is(e, errReleaseDigest) || tr.calls != attempt {
			t.Fatalf("invalid content survived download %d: %v", attempt, e)
		}
		files, e := os.ReadDir(dir)
		if e != nil || len(files) != 0 {
			t.Fatal("invalid partial or validator held over to next download")
		}
	}
}

func TestDesktopTunnelBoundaries(t *testing.T) {
	for _, target := range []string{"localhost:443", "api.anthropic.com:80", "claude.ai.evil.test:443", "bad..claude.ai:443", "api.anthropic.com:0443", "127.0.0.1:443", "[::1]:443", "user@claude.ai:443", "-bad.claude.ai:443"} {
		q := &http.Request{Method: http.MethodConnect, Host: target, RequestURI: target}
		if _, ok := desktopConnectHost(q); ok {
			t.Fatalf("unsafe CONNECT destination %s", target)
		}
	}
	for _, tc := range []struct {
		name          string
		peer, current bool
		status        string
	}{
		{"wrong-session", false, true, "403"},
		{"stale-route", true, false, "503"},
		{"verified", true, true, "200"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port, seen := localDesktopSOCKS(t, false)
			d, e := newDesktopTunnel(port)
			if e != nil {
				t.Fatal(e)
			}
			defer d.Close()
			d.start(func(context.Context, string, string) bool { return tc.peer }, func(context.Context) bool { return tc.current })
			c, e := net.DialTimeout("tcp4", d.listener.Addr().String(), 2*time.Second)
			if e != nil {
				t.Fatal(e)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(4 * time.Second))
			_, _ = fmt.Fprint(c, "CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\nping")
			r := bufio.NewReader(c)
			line, e := r.ReadString('\n')
			if e != nil || !strings.Contains(line, tc.status) {
				t.Fatalf("CONNECT %q %v", line, e)
			}
			if tc.status != "200" {
				if d.accepted.Load() != 0 || d.received.Load() != 0 {
					t.Fatal("blocked traffic counted")
				}
				return
			}
			if line, e = r.ReadString('\n'); e != nil || line != "\r\n" {
				t.Fatal("unexpected CONNECT headers")
			}
			b := make([]byte, 4)
			if _, e = io.ReadFull(r, b); e != nil || string(b) != "pong" {
				t.Fatalf("SOCKS relay failed: %v", e)
			}
			select {
			case <-seen:
			case <-time.After(time.Second):
				t.Fatal("no domain SOCKS handshake")
			}
			for i := 0; i < 50 && d.received.Load() != 4; i++ {
				time.Sleep(10 * time.Millisecond)
			}
			if d.received.Load() != 4 || d.vendor.Load() != 1 || d.accepted.Load() != 1 {
				t.Fatal("incorrect session counters")
			}
		})
	}
}
