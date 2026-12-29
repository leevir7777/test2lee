package main

import (
	"os"
	"syscall"
	"testing"
)

func TestTunResolverServiceUmask(t *testing.T) {
	cfg := tunResolverFixture(t)
	original := cfg.ResolvConf + ".system"
	if err := os.WriteFile(original, []byte("private-original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(original, cfg.ResolvConf); err != nil {
		t.Fatal(err)
	}
	defer syscall.Umask(syscall.Umask(0o077))
	if err := installTunResolver(cfg); err != nil {
		t.Fatal(err)
	}
	for path, mode := range map[string]os.FileMode{
		original: 0o600, cfg.ResolvConf + ".lee-sandbox": 0o600, cfg.ResolvConf: 0o644,
	} {
		fi, err := os.Lstat(path)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != mode {
			t.Fatalf("unexpected resolver mode for %s", path)
		}
		if path != cfg.ResolvConf {
			if data, err := os.ReadFile(path); err != nil || string(data) != "private-original" {
				t.Fatal("private resolver data changed")
			}
		}
	}
}
