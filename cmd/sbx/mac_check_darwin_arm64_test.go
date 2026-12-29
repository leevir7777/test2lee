package main

import (
	"os"
	"strings"
	"testing"
)

func TestMacCheckDispatchBeforeOpenCLI(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("LEE_SANDBOX_LOCAL", dir)
	t.Setenv("LEE_SANDBOX_ROAMING", dir)
	if err := run([]string{"mac-check", "untrusted-value"}); err == nil || !strings.Contains(err.Error(), "无需其他参数") || strings.Contains(err.Error(), "untrusted-value") {
		t.Fatal("invalid arguments must be rejected without opening CLI state or echoed values")
	}
	if err := run([]string{"mac-check"}); err != nil {
		t.Fatal(err)
	}
	if children, err := os.ReadDir(dir); err != nil || len(children) != 0 {
		t.Fatal("checking device support must not initialize the CLI")
	}
}
