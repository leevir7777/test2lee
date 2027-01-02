package sbx

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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

func TestDesktopTunnelArmClosedPeerDenied(t *testing.T) {
	for _, cancelled := range []bool{true, false} {
		tun, err := newDesktopTunnel(1)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		tun.current = func(context.Context) bool { t.Fatal("Unverified peer reached route selection"); return false }
		tun.peer = func(context.Context, string, string) bool {
			if cancelled {
				cancel()
			}
			return false
		}
		req := httptest.NewRequest(http.MethodConnect, "claude.ai:443", nil).WithContext(ctx)
		w := httptest.NewRecorder()
		tun.forwardDesktop(w, req, true)
		cancel()
		_ = tun.Close()
		if w.Code != http.StatusForbidden || tun.accepted.Load() != 0 || tun.abandonedPeer.Load()+tun.rejectedPeer.Load() != 1 ||
			(tun.abandonedPeer.Load() == 1) != cancelled {
			t.Fatalf("cancelled=%t response=%d abandoned=%d rejected=%d", cancelled, w.Code, tun.abandonedPeer.Load(), tun.rejectedPeer.Load())
		}
	}
}

func TestDesktopTunnelDownloadPin(t *testing.T) {
	a, ok := releaseForURL(macDesktopURL)
	if !ok || a.size != 441629485 || a.digest != "5265b8b87b72ee58b4412ead3fb6dcd438b27dece71f0cb2b9d71ce5fe4a866f" ||
		!strings.HasPrefix(macDesktopURL, "https://downloads.claude.ai/releases/darwin/universal/19.39161.7/") {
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

type desktopTestWriter func([]byte) (int, error)

func (write desktopTestWriter) Write(p []byte) (int, error) { return write(p) }

func TestDesktopTunnelBoundariesArmApplicationRecords(t *testing.T) {
	for _, host := range []string{"claude.ai", "www.claude.ai", "api.claude.ai", "api.anthropic.com"} {
		if !desktopApplicationHost(host) {
			t.Errorf("missing app service %s", host)
		}
	}
	for _, host := range []string{"downloads.claude.ai", "updates.claude.ai", "anthropic.com",
		"claude.ai.invalid", "unrelated.claude.ai", "claudeusercontent.com"} {
		if desktopApplicationHost(host) {
			t.Errorf("unrelated traffic counted for %s", host)
		}
	}
	record := func(kind, first byte) string {
		return string([]byte{kind, 3, 3, 0, 40, first}) + strings.Repeat("x", 39)
	}
	hello, reply, encrypted := record(22, 1), record(22, 2), record(23, 0)
	for _, chunk := range []int{1, 2, 5, 6, 44, 45, 90} {
		r := new(desktopTunnel)
		flow := &desktopTLSFlow{relay: r}
		up := &desktopTLSWriter{dst: io.Discard, flow: flow}
		down := &desktopTLSWriter{dst: io.Discard, flow: flow, downstream: true}
		send := func(w *desktopTLSWriter, data string) {
			for len(data) > 0 {
				n := min(chunk, len(data))
				if got, err := w.Write([]byte(data[:n])); err != nil || got != n {
					t.Fatal("framing changed the stream")
				}
				data = data[n:]
			}
		}
		send(up, hello)
		send(down, reply+encrypted)
		send(up, encrypted)
		send(down, encrypted)
		send(up, encrypted)
		send(down, encrypted[:44])
		if r.applicationReceived.Load() != 0 {
			t.Fatal("handshake or partial record counted as application response")
		}
		send(down, encrypted[44:]+encrypted)
		if r.applicationReceived.Load() != 90 || r.applicationStreams.Load() != 1 {
			t.Fatal("incorrect fragmented application response evidence")
		}
	}
	for _, delivered := range []bool{true, false} {
		r := new(desktopTunnel)
		flow := &desktopTLSFlow{relay: r}
		down := &desktopTLSWriter{dst: io.Discard, flow: flow, downstream: true}
		up := &desktopTLSWriter{dst: io.Discard, flow: flow}
		_, _ = up.Write([]byte(hello))
		_, _ = down.Write([]byte(reply))
		_, _ = up.Write([]byte(encrypted))
		if !delivered {
			down.dst = desktopTestWriter(func(p []byte) (int, error) { return len(p) - 1, io.ErrClosedPipe })
		}
		up.dst = desktopTestWriter(func(p []byte) (int, error) {
			// The loopback reply is written before this request write returns.
			_, _ = down.Write([]byte(encrypted))
			return len(p), nil
		})
		_, _ = up.Write([]byte(encrypted))
		if (r.applicationReceived.Load() != 0) != delivered {
			t.Fatal("incorrect proof for concurrent request and reply")
		}
	}
}

// Two distinct SOCKS servers terminate real test TLS in-process. Neither
// looks up the CONNECT name. The certificate is trusted only by this test.
func TestDesktopTunnelBoundariesArmTwoSandboxes(t *testing.T) {
	cert := httptest.NewTLSServer(http.NotFoundHandler())
	cert.Close()
	roots := x509.NewCertPool()
	roots.AddCert(cert.Certificate())
	type sandbox struct {
		id      string
		relay   *desktopTunnel
		current atomic.Bool
	}
	var owners sync.Map // ephemeral local client address -> sandbox ID
	makeSandbox := func(id string) *sandbox {
		port, _ := desktopTestSOCKS(t, true, func(conn net.Conn, host string) bool {
			server := tls.Server(conn, cert.TLS.Clone())
			var op [1]byte
			if _, err := io.ReadFull(server, op[:]); err != nil || op[0] != 'P' {
				return false // connection lost, no application response
			}
			if _, err := io.WriteString(server, id); err != nil {
				return false
			}
			_, _ = io.Copy(io.Discard, server)
			return true
		})
		d, err := newDesktopTunnel(port)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.Close() })
		if !limaARMGuest {
			// Exercise precisely the ARM path on a Windows development host.
			d.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
				d.forwardDesktop(w, q, true)
			})
		}
		sb := &sandbox{id: id, relay: d}
		sb.current.Store(true)
		d.start(func(_ context.Context, client, relay string) bool {
			owner, ok := owners.Load(client)
			return ok && owner == id && relay == d.listener.Addr().String()
		}, func(context.Context) bool { return sb.current.Load() })
		return sb
	}
	a, b := makeSandbox("sb-alpha"), makeSandbox("sb-bravo")
	connect := func(sb, owner *sandbox, host string, status int) net.Conn {
		c, err := net.DialTimeout("tcp4", sb.relay.listener.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		owners.Store(c.LocalAddr().String(), owner.id)
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := fmt.Fprintf(c, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
		if err != nil || resp.StatusCode != status {
			t.Fatalf("CONNECT status for %s: wanted %d, got %v (%v)", host, status, resp, err)
		}
		return c
	}
	probe := func(sb *sandbox, host string, version uint16, request byte) *tls.Conn {
		c := connect(sb, sb, host, 200)
		client := tls.Client(c, &tls.Config{
			ServerName: "127.0.0.1", RootCAs: roots, MinVersion: version, MaxVersion: version,
		})
		if err := client.Handshake(); err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write([]byte{request}); err != nil {
			t.Fatal(err)
		}
		body := make([]byte, len(sb.id))
		n, err := io.ReadFull(client, body)
		if request == 'P' {
			if err != nil || string(body) != sb.id {
				t.Fatalf("response came from wrong test SOCKS server: %v", err)
			}
		} else if n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal("upstream disconnect was not observed")
		}
		return client
	}
	checkStreams := func(sb *sandbox, expected int64) {
		deadline := time.Now().Add(time.Second)
		for expected > 0 && (sb.relay.applicationReceived.Load() == 0 || sb.relay.applicationStreams.Load() < expected) && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if sb.relay.applicationStreams.Load() != expected || (sb.relay.applicationReceived.Load() > 0) != (expected > 0) {
			t.Fatalf("%s: wanted %d application responses, got %d streams, %d bytes", sb.id, expected,
				sb.relay.applicationStreams.Load(), sb.relay.applicationReceived.Load())
		}
	}
	connect(a, b, "claude.ai", 403).Close()
	b.current.Store(false)
	connect(b, b, "claude.ai", 503).Close()
	b.current.Store(true)
	if a.relay.accepted.Load() != 0 || b.relay.accepted.Load() != 0 {
		t.Fatal("wrong peer or stale route accepted")
	}
	probe(a, "downloads.claude.ai", tls.VersionTLS13, 'P').Close()
	probe(b, "api.anthropic.com", tls.VersionTLS13, 'X').Close()
	if a.relay.received.Load() == 0 || b.relay.received.Load() == 0 {
		t.Fatal("negative controls did not actually exchange TLS records")
	}
	checkStreams(a, 0)
	checkStreams(b, 0)
	active := probe(a, "claude.ai", tls.VersionTLS13, 'P')
	checkStreams(a, 1)
	checkStreams(b, 0)
	probe(b, "api.anthropic.com", tls.VersionTLS12, 'P').Close()
	checkStreams(b, 1)
	a.relay.cancel()
	if _, err := active.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("cancelled session left a live stream")
	}
	connect(a, a, "claude.ai", 503).Close()
	probe(b, "api.claude.ai", tls.VersionTLS13, 'P').Close()
	checkStreams(a, 1)
	checkStreams(b, 2)
}
