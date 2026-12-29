package main

import (
	"errors"
	"github.com/leevir7777/Lee-sandbox/internal/sbx"
	"os"
	"path/filepath"
	"testing"
)

func TestDesktopGateCLI(t *testing.T) {
	root := filepath.Join(t.TempDir(), "never-created")
	for _, key := range []string{"LOCAL", "ROAMING", "HOST_SSH"} {
		t.Setenv("LEE_SANDBOX_"+key, filepath.Join(root, key))
	}
	t.Setenv("LEE_SANDBOX_TEST_HEADLESS", "1")
	for _, args := range [][]string{
		{"serve", "--port", "1234"}, {"start", "one"}, {"restart", "one"}, {"browser", "one"}, {"create", "one", "--egress", "test"}, {"rebuild", "one"}, {"--claude-sandbox", "rebuild", "one"}, {"restore", "one", "b"}, {"claude-desktop", "one"}, {"worker", "--sandbox", "one"}, {"task-worker"}, {"tasks", "start", "one", "--prompt", "test"}, {sbx.BrowserLocaleWorker, "0", "0"},
	} {
		if err := run(args); !errors.Is(err, sbx.ErrDesktopRequired) {
			t.Errorf("%q did not reject launch: %v", args, err)
		}
	}
	if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rejected launch touched state")
	}
}
