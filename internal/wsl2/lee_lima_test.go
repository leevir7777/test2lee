package wsl2

import (
	"slices"
	"testing"
)

func TestLimaGuestBoundary(t *testing.T) {
	name := "lee-sandbox-sbx-0123456789abcdef"
	cwd := "/workspace/中文 example ' $(date)"
	got, e := limaGuestArgs([]string{"-d", name, "-u", "workspace", "--cd", cwd, "--exec", "/bin/bash", "-ic", "echo xyz"}, true)
	if e != nil || !slices.Equal(got[len(got)-4:], []string{cwd, "/bin/bash", "-ic", "echo xyz"}) || !slices.Contains(got, "--tty=true") || !slices.Contains(got, "workspace") {
		t.Fatal(got, e)
	}
	got, e = limaGuestArgs([]string{"-d", name, "-u", "root", "--", "bash", "-s"}, false)
	if e != nil || !slices.Contains(got, "--tty=false") || !slices.Contains(got, "root") || !slices.Contains(got, "/") {
		t.Fatal(got, e)
	}
	for _, args := range [][]string{{"--terminate", name}, {"-d", "--help", "--", "bash"}, {"-d", "../x", "--", "bash"}, {"-d", name, "-u", "leeops", "--", "bash"}, {"-d", name, "--cd", "/workspace/../etc", "--", "bash"}, {"-d", name, "--start", "true", "--", "bash"}, {"-d", name, "--cd", "x\ny", "--", "bash"}, {"-d", name, "--"}} {
		if _, e = limaGuestArgs(args, false); e == nil {
			t.Fatal("accepted", args)
		}
	}
}
