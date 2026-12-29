package sbx

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProxyCore36DirectoryCollision(t *testing.T) {
	for _, tc := range []struct {
		name, env string
		find      func(Paths) (string, error)
	}{
		{"xray", "LEE_SANDBOX_XRAY", XrayCore},
		{"mihomo", "LEE_SANDBOX_MIHOMO", ClashCore},
		{"sing-box", "LEE_SANDBOX_SINGBOX", ProxyCore},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tc.env, "")
			p := Paths{Local: t.TempDir()}
			dir := filepath.Join(p.HostToolsDir(), tc.name)
			if err := os.MkdirAll(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if got, _ := tc.find(p); got == dir {
				t.Fatal("directory reported as a core")
			}
			check := func(want string) {
				t.Helper()
				got, err := tc.find(p)
				if err != nil || got != want {
					t.Fatalf("core %q, want %q: %v", got, want, err)
				}
			}
			write := func(path string) {
				t.Helper()
				if err := os.WriteFile(path, []byte("inert file, never launched"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			nested := filepath.Join(dir, tc.name+".exe")
			write(nested)
			check(nested)
			flat := dir + ".exe"
			write(flat)
			check(flat)
			t.Setenv(tc.env, dir)
			if got, err := tc.find(p); got != "" || err == nil {
				t.Fatal("directory override must fail without choosing another core")
			}
			t.Setenv(tc.env, nested)
			check(nested)
			t.Setenv(tc.env, "")
			p.Local = t.TempDir()
			if err := os.MkdirAll(filepath.Join(p.HostToolsDir(), tc.name+".exe"), 0700); err != nil {
				t.Fatal(err)
			}
			bare := filepath.Join(p.HostToolsDir(), tc.name)
			write(bare)
			check(bare)
		})
	}
}
