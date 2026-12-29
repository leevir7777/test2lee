package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBrowser31MissingCheckTarget(t *testing.T) {
	root := filepath.Join(t.TempDir(), "uninitialized")
	for _, name := range []string{"LEE_SANDBOX_STATE_DB", "LEE_SANDBOX_DB_PATH", "LEE_SANDBOX_CANDIDATE"} {
		t.Setenv(name, "")
	}
	t.Setenv("LEE_SANDBOX_LOCAL", filepath.Join(root, "local"))
	t.Setenv("LEE_SANDBOX_ROAMING", filepath.Join(root, "roaming"))
	t.Setenv("LEE_SANDBOX_HOST_SSH", filepath.Join(root, "ssh"))
	for _, args := range [][]string{
		{"browser"}, {"browser", "--check"}, {"browser", "--check", "--check"},
		{"browser", " ", "--check"}, {"browser", "--check", "box"},
		{"browser", "box", "--unknown"}, {"browser", "box", "--check", "--check"},
	} {
		if err := run(args); err == nil || err.Error() != "usage: sbx browser <id|name> [--check|--check-all]" {
			t.Errorf("expected browser usage for %q, got %v", args, err)
		}
		if _, err := os.Stat(root); !os.IsNotExist(err) {
			t.Fatalf("invalid browser command initialized state: %q", args)
		}
	}
}
