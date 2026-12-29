//go:build darwin || windows

package sbx

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLimaDirectoryConsent(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "darwin" {
		t.Setenv("HOME", home)
	}
	folder := filepath.Join(home, "My project")
	if err = os.Mkdir(folder, 0700); err != nil {
		t.Fatal(err)
	}
	path, id, err := checkedMountDirectory(folder)
	if err != nil || id == "" {
		t.Fatal("missing directory identity", err)
	}
	m := DirMount{HostPath: path, RealSource: path, GuestPath: "/workspace/demo", ReadOnly: true, SourceID: id}
	sb := NewSandbox("test")
	s := &Server{}
	check := func(raw DirMount, old []DirMount) error {
		return s.confirmMacMounts(t.Context())(sb, []DirMount{raw}, old, []DirMount{m})
	}
	if check(m, nil) == nil {
		t.Fatal("approved without a desktop")
	}
	var prompts []Dialog
	accept := false
	s.SetDialogHandler(func(_ context.Context, d Dialog) (DialogResult, error) {
		prompts = append(prompts, d)
		return DialogResult{Accepted: accept}, nil
	})
	if check(m, nil) == nil {
		t.Fatal("cancelled consent accepted")
	}
	accept = true
	if err = check(m, nil); err != nil {
		t.Fatal(err)
	}
	if len(prompts) != 2 || !strings.Contains(prompts[1].Text, path) || !strings.Contains(prompts[1].Text, m.GuestPath) || !strings.Contains(prompts[1].Text, "只读") {
		t.Fatal("must confirm both paths and access mode")
	}
	old := m
	old.GrantID = "untrusted"
	if err = check(m, []DirMount{old}); err != nil || len(prompts) != 3 {
		t.Fatal("stale grant skipped consent", err)
	}
	m.ReadOnly = false
	if err = check(m, []DirMount{old}); err != nil || len(prompts) != 4 || !strings.Contains(prompts[3].Text, "读写") {
		t.Fatal("write access needs a new confirmation", err)
	}
	bad := m
	bad.SourceID = "other"
	if check(bad, nil) == nil || len(prompts) != 4 {
		t.Fatal("accepted changed source")
	}
	for _, v := range []string{"abc\nxyz", "abc\u202exyz", "abc\u2029xyz", "abc\u200bxyz"} {
		if safeMountLabel(v) {
			t.Fatal("misleading path label")
		}
	}
	s.SetDialogHandler(func(_ context.Context, d Dialog) (DialogResult, error) {
		if err := os.Rename(folder, folder+".old"); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(folder, 0700); err != nil {
			t.Fatal(err)
		}
		return DialogResult{Accepted: true}, nil
	})
	if check(m, nil) == nil {
		t.Fatal("approved a different folder after selection")
	}
}
