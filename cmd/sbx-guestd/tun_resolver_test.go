package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/leevir7777/Lee-sandbox/internal/sbxguest"
)

func tunResolverFixture(t *testing.T) sbxguest.Config {
	t.Helper()
	return sbxguest.Config{
		DedicatedNetwork: true, TunInterface: "lee-tun0", DNSListen: "127.0.0.4:53",
		ResolvConf: filepath.Join(t.TempDir(), "resolv.conf"), ProxyPassword: "private-placeholder",
	}
}

func TestTunResolverOnlyPublishesLoopbackLine(t *testing.T) {
	cfg := tunResolverFixture(t)
	if err := os.WriteFile(cfg.ResolvConf, []byte("private-original"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"192.0.2.1:53", "127.0.0.4:9053", "[::1%extra]:53", "bad"} {
		wrong := cfg
		wrong.DNSListen = bad
		if err := installTunResolver(wrong); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	for _, ip := range []string{"127.0.0.4", "127.0.0.2"} {
		cfg.DNSListen = ip + ":53"
		if err := installTunResolver(cfg); err != nil {
			t.Fatal(err)
		}
		if data, err := os.ReadFile(cfg.ResolvConf); err != nil || string(data) != "nameserver "+ip+"\n" {
			t.Fatal("incorrect generated resolver")
		}
		if data, err := os.ReadFile(cfg.ResolvConf + ".lee-sandbox"); err != nil || string(data) != "private-original" {
			t.Fatal("original backup lost")
		}
	}
}

func TestTunResolverRenameFailure(t *testing.T) {
	cfg := tunResolverFixture(t)
	if err := os.Mkdir(cfg.ResolvConf, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.ResolvConf+".lee-sandbox", []byte("private"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := installTunResolver(cfg); err == nil {
		t.Fatal("rename error lost")
	}
	if entries, err := os.ReadDir(filepath.Dir(cfg.ResolvConf)); err != nil || len(entries) != 2 {
		t.Fatal("failed replacement left temporary files")
	}
}

func TestTunResolverScope(t *testing.T) {
	for _, tc := range []struct {
		dedicated bool
		device    string
	}{
		{false, "lee-tun0"}, {true, ""}, {true, "tun0"}, {true, "lee-tun0"},
	} {
		cfg := tunResolverFixture(t)
		cfg.DedicatedNetwork, cfg.TunInterface = tc.dedicated, tc.device
		cfg.DNSListen = "127.0.0.1:5353"
		wantError := runtime.GOOS == "linux" && runtime.GOARCH == "arm64" && tc.dedicated && tc.device == "lee-tun0"
		if err := installResolvConf(cfg); (err != nil) != wantError {
			t.Errorf("unexpected resolver path for %+v: %v", tc, err)
		}
	}
}
