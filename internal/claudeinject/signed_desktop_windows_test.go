//go:build windows

package claudeinject

import (
	"golang.org/x/sys/windows"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSignedDesktopConnect(t *testing.T) {
	if os.Getenv("LEE_SIGNED_TEST") != "1" {
		t.Skip("isolated signed Desktop")
	}
	i, err := Locate()
	if err != nil {
		t.Fatal(err)
	}
	a := AuditInstallAt(i, AuditOptions{})
	observer, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Close()
	var hits, claude atomic.Int32
	seen := make(chan struct{}, 1)
	t.Setenv("LEE_RC6_SOCKS_RELAY", "0")
	go func() {
		for {
			c, e := observer.Accept()
			if e != nil {
				return
			}
			go observeSOCKS5(c, func(dst string) {
				hits.Add(1)
				if strings.Contains(dst, "claude.") || strings.Contains(dst, "anthropic.") {
					claude.Add(1)
					select {
					case seen <- struct{}{}:
					default:
					}
				}
			})
		}
	}()
	root := t.TempDir()
	profile := filepath.Join(root, "private-data")
	t.Setenv("APPDATA", filepath.Join(root, "appdata"))
	t.Setenv("LOCALAPPDATA", filepath.Join(root, "localappdata"))
	t.Setenv("CS_WORKER_GRANT", "synthetic")
	cmd, err := SignedDesktopCommand(i, profile, observer.Addr().(*net.TCPAddr).Port, "zh-CN", DesktopLocaleSettings{TZ: "Asia/Shanghai", Lang: "zh_CN.UTF-8"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(cmd.Env, "\n"), "CS_WORKER_GRANT=") {
		t.Fatal("ambient worker credentials inherited")
	}
	cmd.SysProcAttr = &windows.SysProcAttr{HideWindow: true}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		t.Fatalf("vendor app exited early %v", err)
	case <-seen:
		time.Sleep(time.Second)
	case <-time.After(23 * time.Second):
	}
	if e := cmd.Process.Kill(); e != nil {
		t.Error(e)
	}
	<-done
	time.Sleep(1500 * time.Millisecond)
	if _, e := os.Stat(profile); e != nil {
		t.Error(e)
	}
	b := AuditInstallAt(i, AuditOptions{})
	if a.Exe.SHA256 != b.Exe.SHA256 || a.AppASAR.SHA256 != b.AppASAR.SHA256 || !b.ExeSignatureValid {
		t.Fatal("installation changed")
	}
	t.Logf("signed Desktop %s valid=%v SOCKS requests=%d Claude/Anthropic targets=%d; local test rejects connections; no account used", b.Version, b.ExeSignatureValid, hits.Load(), claude.Load())
	if claude.Load() == 0 {
		t.Fatal("no verified Claude destination on proxy")
	}
}
