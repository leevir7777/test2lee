package sbx

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestLiveExit24UnmanagedListener(t *testing.T) {
	s := rc7TestService(t)
	rc7SetHooks(t, s)
	sb := rc7RunningSandbox(t, s, rc7TestSandboxID)
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	r34must(t, e)
	defer ln.Close()
	ports := Ports{SSH: 2222, VMSocks: 21001, BrowserSocks: ln.Addr().(*net.TCPAddr).Port}
	b, e := json.Marshal(ports)
	r34must(t, e)
	r34must(t, os.WriteFile(s.Paths.portsPath(sb.ID), b, 0600))
	var requests atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, e := ln.Accept()
			if e != nil {
				return
			}
			_ = conn.SetReadDeadline(time.Now().Add(time.Second))
			buf := make([]byte, 8)
			n, _ := conn.Read(buf)
			if n > 0 {
				requests.Add(1)
			}
			_ = conn.Close()
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	got := s.probeSandboxProxyStrict(ctx, sb)
	_ = ln.Close()
	<-done
	if requests.Load() != 0 || got.OK || got.ErrorClass != ErrClassProxyUnverified {
		t.Fatalf("unowned listener received %d SOCKS greetings, class=%s", requests.Load(), got.ErrorClass)
	}
}
