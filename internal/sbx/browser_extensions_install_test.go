package sbx

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestExtensionInstall51Repair(t *testing.T) {
	dir := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	cfg := guardRuntimeConfigFor("5123", "en_US.UTF-8", "Asia/Tokyo", fingerprintDeviceForSeed("5123"))
	must(installBrowserExtensions(dir, &cfg))
	gd := guardExtensionDir(dir)
	runtime := filepath.Join(gd, "fingerprint-runtime.js")
	asset := filepath.Join(gd, "popup.js")
	dynamic := filepath.Join(gd, "custom-state.json")
	must(os.WriteFile(dynamic, []byte("{}"), 0600))
	must(WriteGuardExpected(dir, nil, 53249))
	fixed, err := os.ReadFile(asset)
	must(err)
	retained := make(map[string]extensionFileState)
	for _, p := range []string{runtime, dynamic, filepath.Join(gd, GuardExpectedFile), filepath.Join(dir, extensionStampFile)} {
		state, _, err := readExtensionFile(p)
		must(err)
		if state.info == nil {
			t.Fatal("missing fixture")
		}
		retained[p] = state
	}
	// Simulate a partial file left by the old in-place installer. The genuine
	// stamp still matches; a cold repair must inspect actual file contents.
	must(os.WriteFile(asset, fixed[:len(fixed)/2], 0644))
	if !browserExtensionsCurrent(dir) {
		t.Fatal("test did not retain the genuine stamp")
	}
	must(InstallExtensions(dir))
	got, err := os.ReadFile(asset)
	must(err)
	if !bytes.Equal(got, fixed) {
		t.Fatal("cold repair trusted the stamp alone")
	}
	for p, state := range retained {
		if !state.matches(p) {
			t.Errorf("unrelated file replaced: %s", filepath.Base(p))
		}
	}
	cfg.Timezone = "America/New_York"
	must(installBrowserExtensions(dir, &cfg))
	if retained[runtime].matches(runtime) {
		t.Fatal("new explicit runtime ignored")
	}
}

func TestExtensionInstall51ConcurrentWrite(t *testing.T) {
	for _, mode := range []string{"edited", "replaced"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			dst := filepath.Join(dir, "popup.js")
			data := []byte("new release")
			if err := os.WriteFile(dst, data, 0600); err != nil {
				t.Fatal(err)
			}
			state, _, err := readExtensionFile(dst)
			if err != nil {
				t.Fatal(err)
			}
			change := extensionChange{dst: dst, after: state}
			if mode == "replaced" {
				if err := os.Rename(dst, filepath.Join(dir, "first")); err != nil {
					t.Fatal(err)
				}
			} else {
				data = []byte("concurrent change")
			}
			if err := os.WriteFile(dst, data, 0600); err != nil {
				t.Fatal(err)
			}
			if !errors.Is(change.rollback(), errExtensionChanged) {
				t.Fatal("rollback accepted a competing write")
			}
			if got, err := os.ReadFile(dst); err != nil || !bytes.Equal(got, data) {
				t.Fatal("concurrent file was removed")
			}
		})
	}
}
