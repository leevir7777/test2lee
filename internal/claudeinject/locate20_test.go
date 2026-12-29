package claudeinject

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLocate20MultipleWindowsInstalls(t *testing.T) {
	root := t.TempDir()
	local := filepath.Join(root, "account [local]")
	programs := filepath.Join(root, "programs")
	t.Setenv("LOCALAPPDATA", local)
	t.Setenv("ProgramFiles", programs)
	squirrel := func(version string) string {
		return filepath.Join(local, "AnthropicClaude", "app-"+version)
	}
	store := func(version string) string {
		return filepath.Join(programs, "WindowsApps", "Claude_"+version+"_x64__pzs8sxrjxfjjc", "app")
	}
	sample := func(folder, resource string) {
		t.Helper()
		res := filepath.Join(folder, "resources")
		if err := os.MkdirAll(res, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder, "claude.exe"), []byte("inert inventory sample"), 0600); err != nil {
			t.Fatal(err)
		}
		if resource != "" {
			if err := os.WriteFile(filepath.Join(res, resource), []byte("test data"), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	want := func(dir, version string) {
		t.Helper()
		i, err := locateWindows()
		if err != nil || i.Version != version || filepath.Dir(i.Exe) != dir {
			t.Fatalf("wrong installation, expected %s: %+v %v", version, i, err)
		}
	}
	if _, err := locateWindows(); err == nil {
		t.Fatal("empty roots should not return the pinned version")
	}
	sample(squirrel("4.9.2"), "app.asar")
	sample(squirrel("4.10.1"), "app.asar")
	sample(squirrel("4.11.1"), "")
	sample(squirrel("6.1.1.old"), "app.asar")
	want(squirrel("4.10.1"), "4.10.1")
	sample(store("4.23118.1.0"), "app.asar")
	want(store("4.23118.1.0"), "4.23118.1")
	sample(squirrel("4.23118.1"), "app.asar.upstream")
	want(squirrel("4.23118.1"), "4.23118.1")
	sample(store("18.35363.2.0"), "app.asar")
	want(store("18.35363.2.0"), "18.35363.2")
	sample(store("18.35363.2.3"), "app.asar")
	want(store("18.35363.2.3"), "18.35363.2.3")
	t.Setenv("LOCALAPPDATA", "")
	want(store("18.35363.2.3"), "18.35363.2.3")
	if d, _ := locateWindows(); expectedSourceASAR(d.Version) != "" {
		t.Fatal("unsupported MSIX revision inherited another version contract")
	}
}

func TestLocate20RejectInvalidPackageNames(t *testing.T) {
	for _, name := range []string{
		"Claude_4.23118.1.0_x64__different", "Claude_4.23118.1_x64__pzs8sxrjxfjjc",
		"Claude_4.23118.1.extra_x64__pzs8sxrjxfjjc", "Claude_4.23118.1.0_x64__pzs8sxrjxfjjc.bak",
		"Claude_4294967296.1.1.0_x64__pzs8sxrjxfjjc",
	} {
		if v := msixVersion(name); v != "" {
			t.Errorf("unexpected package %q interpreted as %s", name, v)
		}
	}
}
