package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestWorkspaceEntryValues(t *testing.T) {
	for _, flag := range []string{"--env", "--environment", "--id", "-e", "-C", "--cwd", "--workdir"} {
		if !workspaceEntry(flag) || !workspaceEntry(flag+"=test") {
			t.Errorf("missing workspace option %q", flag)
		}
		if _, err := parseWorkspaceOptions([]string{flag + "="}); err == nil {
			t.Errorf("accepted missing value for %s", flag)
		}
	}
	for _, input := range []string{"shell=x", "claude=x", "--no-start=true", "--env-extra=a", "delete=something", "-e-", ""} {
		if workspaceEntry(input) {
			t.Errorf("dispatched malformed option %q", input)
		}
	}
}

func TestCompleteNeverInitializesMissingState(t *testing.T) {
	root := filepath.Join(t.TempDir(), "uninitialized")
	for _, name := range []string{"LEE_SANDBOX_STATE_DB", "LEE_SANDBOX_CANDIDATE"} {
		t.Setenv(name, "")
	}
	t.Setenv("LEE_SANDBOX_LOCAL", filepath.Join(root, "local"))
	t.Setenv("LEE_SANDBOX_ROAMING", filepath.Join(root, "roam"))
	t.Setenv("LEE_SANDBOX_HOST_SSH", filepath.Join(root, "ssh"))
	for _, kind := range []string{"targets", "ids", "dirs"} {
		if err := run([]string{"__complete", kind}); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(root); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected completion side effect for %s: %v", kind, err)
		}
	}
}
