package sbx

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/internal/claudeinject/worker"
)

// socks5Server is the smallest SOCKS5 server with user/password
// authentication, enough to stand in for the sandbox's guest inbound. Every
// CONNECT is carried to one target.
type socks5Server struct {
	listener      net.Listener
	user, pass    string
	target        string
	authenticated int
}

func startSOCKS5(t *testing.T, user, pass, target string) *socks5Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &socks5Server{listener: ln, user: user, pass: pass, target: target}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handle(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

func (s *socks5Server) handle(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil || head[0] != 5 {
		return
	}
	if _, err := io.ReadFull(c, make([]byte, int(head[1]))); err != nil {
		return
	}
	c.Write([]byte{5, 2}) // only username/password is offered
	auth := make([]byte, 2)
	if _, err := io.ReadFull(c, auth); err != nil || auth[0] != 1 {
		return
	}
	user := make([]byte, int(auth[1]))
	io.ReadFull(c, user)
	plen := make([]byte, 1)
	io.ReadFull(c, plen)
	pass := make([]byte, int(plen[0]))
	io.ReadFull(c, pass)
	if string(user) != s.user || string(pass) != s.pass {
		c.Write([]byte{1, 1})
		return
	}
	c.Write([]byte{1, 0})
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[1] != 1 {
		return
	}
	switch req[3] {
	case 1:
		io.CopyN(io.Discard, c, 4)
	case 4:
		io.CopyN(io.Discard, c, 16)
	case 3:
		n := make([]byte, 1)
		io.ReadFull(c, n)
		io.CopyN(io.Discard, c, int64(n[0]))
	}
	io.CopyN(io.Discard, c, 2)
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	up, err := net.Dial("tcp", s.target)
	if err != nil {
		return
	}
	defer up.Close()
	c.SetDeadline(time.Time{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); io.Copy(up, c); up.Close() }()
	go func() { defer wg.Done(); io.Copy(c, up); c.Close() }()
	wg.Wait()
}

func TestRelayRunnerSendsRequestThroughSocksAndStreamsAnswer(t *testing.T) {
	body := strings.Repeat("data: chunk\n\n", relayChunk/7*3)
	total := len(body)
	var gotKey, gotBeta, gotBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey, gotBeta = r.Header.Get("x-api-key"), r.Header.Get("anthropic-beta")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("X-Upstream", "yes")
		w.WriteHeader(http.StatusOK)
		// The answer is flushed as it is produced, like a streamed completion.
		for len(body) > 0 {
			n := 500
			if n > len(body) {
				n = len(body)
			}
			w.Write([]byte(body[:n]))
			body = body[n:]
			w.(http.Flusher).Flush()
		}
	}))
	defer upstream.Close()
	proxy := startSOCKS5(t, "sbx", "secret", strings.TrimPrefix(upstream.URL, "http://"))

	r := &RelayRunner{Proxy: proxy.listener.Addr().String(), Username: "sbx", Password: "secret", APIBase: upstream.URL}
	var gotStatus int
	var gotHeaders worker.Frame
	var streamed []byte
	emit := func(h worker.Frame) {
		gotStatus, _ = h["status"].(int)
		gotHeaders, _ = h["headers"].(worker.Frame)
	}
	err := r.Run("messages", worker.Frame{
		"method":  "POST",
		"path":    "/v1/messages?beta=true",
		"headers": worker.Frame{"content-type": "application/json", "x-api-key": "k", "anthropic-beta": []any{"a", "b"}},
	}, []byte(`{"stream":true}`), emit, func(chunk []byte) { streamed = append(streamed, chunk...) })
	if err != nil {
		t.Fatal(err)
	}
	if gotStatus != http.StatusOK {
		t.Errorf("status = %d", gotStatus)
	}
	if gotHeaders["x-upstream"] != "yes" || gotHeaders["content-type"] != "text/event-stream" {
		t.Errorf("headers = %v", gotHeaders)
	}
	if gotKey != "k" || gotBeta != "a, b" || gotBody != `{"stream":true}` {
		t.Errorf("upstream saw key %q, beta %q, body %q", gotKey, gotBeta, gotBody)
	}
	if len(streamed) != total || len(streamed) <= relayChunk {
		t.Errorf("streamed %d bytes; want the whole %d-byte answer in several chunks", len(streamed), total)
	}
}

func TestRelayRunnerRejectsWrongProxyCredential(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("a request with the wrong proxy password reached the upstream")
	}))
	defer upstream.Close()
	proxy := startSOCKS5(t, "sbx", "secret", strings.TrimPrefix(upstream.URL, "http://"))
	r := &RelayRunner{Proxy: proxy.listener.Addr().String(), Username: "sbx", Password: "wrong"}
	err := r.Run("messages", worker.Frame{"method": "GET", "path": "/x"}, nil, func(worker.Frame) {}, func([]byte) {})
	if err == nil {
		t.Fatal("a request with the wrong proxy password must fail")
	}
}

func TestRelayTargetResolvesPathHostAndAbsoluteURL(t *testing.T) {
	r := &RelayRunner{APIBase: "https://api.example.com/"}
	cases := map[string]worker.Frame{
		"https://api.example.com/v1/messages": {"path": "/v1/messages"},
		"https://other.example.com/v1/x":      {"path": "/v1/x", "host": "other.example.com"},
		"http://127.0.0.1:9/usage":            {"path": "http://127.0.0.1:9/usage"},
	}
	for want, req := range cases {
		if got := r.target(req); got != want {
			t.Errorf("target(%v) = %s, want %s", req, got, want)
		}
	}
	if got := (&RelayRunner{}).target(worker.Frame{"path": "y"}); got != DefaultAPIBase+"/y" {
		t.Errorf("default base: %s", got)
	}
}

func TestHeaderValueRendersShapes(t *testing.T) {
	cases := []struct {
		value any
		want  string
	}{
		{"a", "a"}, {[]string{"a", "b"}, "a, b"}, {[]any{"a", "b"}, "a, b"}, {7, "7"},
	}
	for _, c := range cases {
		if got := headerValue(c.value); got != c.want {
			t.Errorf("headerValue(%v) = %q, want %q", c.value, got, c.want)
		}
	}
}
