package wsl2

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/leevir7777/Lee-sandbox/shared/socketpath"
)

func TestLimaBoundedShellSelection(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	name := "lee-sandbox-sbx-0123456789abcdef"
	raw := []string{"-d", name, "-u", "root", "--", "bash", "-s"}
	probe, err := limaGuestArgs(raw, false)
	if err != nil || !shortLimaShell(ctx, probe) {
		t.Fatal("probe is not bounded", err)
	}
	reconnect := []string{"shell", "--start=false", "--reconnect", "--workdir=/", "--tty=false", name, "--", "/usr/bin/true"}
	if !shortLimaShell(ctx, reconnect) {
		t.Fatal("reconnect is not bounded")
	}
	lifetime, stop := context.WithCancel(context.Background())
	defer stop()
	if shortLimaShell(lifetime, probe) || shortLimaShell(context.Background(), probe) {
		t.Fatal("long-running command intercepted")
	}
	tty, err := limaGuestArgs(append(raw, "--tty=false"), true)
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{nil, {"list", "--json"}, {"start", "--tty=false", name}, tty,
		{"shell", "--start=false", "--workdir=/", "--tty=false", "foreign", "--", "bash"},
		append([]string{"create"}, probe...), reconnect[:6]} {
		if shortLimaShell(ctx, args) {
			t.Fatalf("unexpected short command %q", args)
		}
	}
}

func TestLimaSocketBudget(t *testing.T) {
	// Use a synthetic, absent home to exercise the macOS byte budget even on
	// Windows. Neither the availability check nor this test creates a VM.
	root := t.TempDir()
	limit := 104 + len(root) - len("/Users")
	for _, tc := range []struct {
		name, want string
	}{
		{strings.Repeat("a", 19), "lima"},
		{strings.Repeat("a", 20), shortLimaDir},
		{strings.Repeat("人", 7), shortLimaDir},
		{strings.Repeat("a", 32), shortLimaDir},
		{strings.Repeat("人", 11), ""},
		{strings.Repeat("a", 33), ""},
	} {
		dir := filepath.Join(root, tc.name)
		got, err := limaHomeAt(dir, limit)
		if tc.want == "" {
			if got != "" || err == nil || !strings.Contains(err.Error(), "套接字路径过长") || strings.Contains(err.Error(), dir) {
				t.Errorf("overlong name %q: %q %v", tc.name, got, err)
			}
		} else if err != nil || filepath.Base(got) != tc.want || len(filepath.Join(got, "lee-sandbox-sbx-0123456789abcdef", socketpath.LongestSock)) >= limit {
			t.Errorf("name %q: %q %v", tc.name, got, err)
		}
		if _, err := os.Lstat(dir); !os.IsNotExist(err) {
			t.Fatal("environment check touched the filesystem")
		}
	}
}

func TestLimaHomeSafety(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX directory modes")
	}
	newHome := func(t *testing.T) (string, int) {
		base := t.TempDir()
		return base, len(filepath.Join(base, ".lee-sandbox", "lima", "lee-sandbox-sbx-0123456789abcdef", socketpath.LongestSock))
	}
	t.Run("private", func(t *testing.T) {
		base, limit := newHome(t)
		root, err := limaHomeAt(base, limit)
		if err != nil || root != filepath.Join(base, shortLimaDir) {
			t.Fatal(root, err)
		}
		for range 2 {
			if err := ensureLimaHome(root); err != nil {
				t.Fatal(err)
			}
			if again, err := limaHomeAt(base, limit); err != nil || again != root {
				t.Fatal("private home changed", again, err)
			}
		}
		if again, err := limaHomeAt(base, limit+1); err != nil || again != root {
			t.Fatal("lost existing short home", again, err)
		}
		if err := os.Chmod(root, 0755); err != nil {
			t.Fatal(err)
		}
		if _, err := limaHomeAt(base, limit); err == nil {
			t.Fatal("accepted public permissions")
		}
	})
	t.Run("existing", func(t *testing.T) {
		base, limit := newHome(t)
		legacy := filepath.Join(base, ".lee-sandbox", "lima")
		instance := filepath.Join(legacy, "lee-sandbox-sbx-0123456789abcdef")
		if err := os.MkdirAll(instance, 0700); err != nil {
			t.Fatal(err)
		}
		if got, err := limaHomeAt(base, limit+1); err != nil || got != legacy {
			t.Fatal(got, err)
		}
		if _, err := limaHomeAt(base, limit); err == nil {
			t.Fatal("silently switched existing VM storage")
		}
		if _, err := os.Stat(instance); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("occupied", func(t *testing.T) {
		base, limit := newHome(t)
		root := filepath.Join(base, shortLimaDir)
		if err := os.Mkdir(root, 0700); err != nil {
			t.Fatal(err)
		}
		if _, err := limaHomeAt(base, limit); err == nil || ensureLimaHome(root) == nil {
			t.Fatal("claimed another application's directory")
		}
	})
	t.Run("links", func(t *testing.T) {
		base, limit := newHome(t)
		target := t.TempDir()
		if err := os.Symlink(target, filepath.Join(base, shortLimaDir)); err != nil {
			t.Fatal(err)
		}
		if _, err := limaHomeAt(base, limit); err == nil {
			t.Fatal("accepted symlink")
		}
	})
}

func TestLimaGuestBoundary(t *testing.T) {
	name := "lee-sandbox-sbx-0123456789abcdef"
	cwd := "/workspace/中文 example ' $(date)"
	got, e := limaGuestArgs([]string{"-d", name, "-u", "workspace", "--cd", cwd, "--exec", "/bin/bash", "-ic", "echo xyz"}, true)
	if e != nil || !slices.Equal(got[len(got)-4:], []string{cwd, "/bin/bash", "-ic", "echo xyz"}) || !slices.Contains(got, "--tty=true") || !slices.Contains(got, "--start=false") || !slices.Contains(got, "workspace") {
		t.Fatal(got, e)
	}
	got, e = limaGuestArgs([]string{"-d", name, "-u", "root", "--", "bash", "-s"}, false)
	if e != nil || !slices.Contains(got, "--tty=false") || !slices.Contains(got, "--start=false") || !slices.Contains(got, "root") || !slices.Contains(got, "/") {
		t.Fatal(got, e)
	}
	for _, args := range [][]string{{"--terminate", name}, {"-d", "--help", "--", "bash"}, {"-d", "../x", "--", "bash"}, {"-d", name, "-u", "leeops", "--", "bash"}, {"-d", name, "--cd", "/workspace/../etc", "--", "bash"}, {"-d", name, "--start", "true", "--", "bash"}, {"-d", name, "--cd", "x\ny", "--", "bash"}, {"-d", name, "--"}} {
		if _, e = limaGuestArgs(args, false); e == nil {
			t.Fatal("accepted", args)
		}
	}
}
