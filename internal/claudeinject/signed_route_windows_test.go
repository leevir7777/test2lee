//go:build windows

package claudeinject

import (
	"golang.org/x/sys/windows"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// This observer can only connect to an already active loopback SOCKS proxy.
// Never fall back to direct access. No login data or TLS contents are read.
func TestSignedDesktopViaLocalSandbox(t *testing.T) {
	raw := os.Getenv("LEE_QA_DESKTOP_SOCKS_PORT")
	if raw == "" {
		t.Skip("requires a running local sandbox")
	}
	port, err := strconv.Atoi(raw)
	if err != nil || port < 1024 || port > 65535 {
		t.Fatal("invalid local SOCKS port")
	}
	i, e := Locate()
	if e != nil {
		t.Fatal(e)
	}
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer ln.Close()
	var accepted, responded atomic.Int32
	forward := func(c net.Conn) {
		defer c.Close()
		deadline := time.Now().Add(20 * time.Second)
		c.SetDeadline(deadline)
		up, e := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 2*time.Second)
		if e != nil {
			return
		}
		defer up.Close()
		up.SetDeadline(deadline)
		var b [300]byte
		get := func(r io.Reader, n int) bool { _, e := io.ReadFull(r, b[:n]); return e == nil }
		if !get(c, 2) || b[0] != 5 {
			return
		}
		n := int(b[1])
		up.Write(b[:2])
		if !get(c, n) {
			return
		}
		up.Write(b[:n])
		if !get(up, 2) || b[1] != 0 {
			return
		}
		c.Write(b[:2])
		if !get(c, 4) || b[0] != 5 || b[1] != 1 || b[3] != 3 {
			return
		}
		up.Write(b[:4])
		if !get(c, 1) {
			return
		}
		n = int(b[0])
		up.Write(b[:1])
		if !get(c, n+2) {
			return
		}
		hostname := strings.ToLower(string(b[:n]))
		vendor := hostname == "claude.ai" || strings.HasSuffix(hostname, ".claude.ai") || hostname == "anthropic.com" || strings.HasSuffix(hostname, ".anthropic.com")
		up.Write(b[:n+2])
		if !get(up, 4) || b[1] != 0 {
			return
		}
		if vendor {
			accepted.Add(1)
		}
		c.Write(b[:4])
		go func() { io.Copy(up, c); up.Close() }()
		size, _ := io.Copy(c, up)
		if vendor && size > 512 {
			responded.Add(1)
		}
	}
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go forward(c)
		}
	}()
	profile := filepath.Join(t.TempDir(), "test-profile")
	cmd, e := SignedDesktopCommand(i, profile, ln.Addr().(*net.TCPAddr).Port, "zh-CN", DesktopLocaleSettings{TZ: "Asia/Tokyo", Lang: "zh_CN.UTF-8"})
	if e != nil {
		t.Fatal(e)
	}
	cmd.SysProcAttr = &windows.SysProcAttr{HideWindow: true}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	time.Sleep(16 * time.Second)
	e = cmd.Process.Kill()
	cmd.Wait()
	time.Sleep(1500 * time.Millisecond)
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("signed Desktop via active local proxy; Claude/Anthropic SOCKS accepted=%d, streams returning >512 bytes=%d; TLS opaque, account not used", accepted.Load(), responded.Load())
	if accepted.Load() == 0 || responded.Load() == 0 {
		t.Error("insufficient evidence of upstream reply")
	}
}
