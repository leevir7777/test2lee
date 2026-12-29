//go:build windows

package sbx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestR8DPAPI(t *testing.T) {
	s := newV030Service(t)
	a, b := NewSandbox("one"), NewSandbox("two")
	r34must(t, s.Store.CreateSandbox(a))
	r34must(t, s.Store.SetLoginProtection(true))
	r34must(t, s.Store.CreateSandbox(b))
	r34must(t, s.Store.SetLoginProtection(true))
	for _, sb := range []*Sandbox{a, b} {
		got, e := s.Store.GetSandbox(sb.ID)
		r34must(t, e)
		if got.RootPassword != sb.RootPassword || got.WorkspacePassword != sb.WorkspacePassword {
			t.Fatal("decryption mismatch")
		}
		r34must(t, s.Store.SaveSandbox(got))
		var r, w string
		r34must(t, s.Store.db.QueryRow("SELECT root_password,workspace_password FROM sandboxes WHERE id=?", sb.ID).Scan(&r, &w))
		if r == sb.RootPassword || w == sb.WorkspacePassword || !strings.HasPrefix(r, loginPrefix) {
			t.Fatal("plaintext")
		}
		if e := changeLoginField(sb.ID, "workspace", &r, false); e == nil {
			t.Fatal("account scope was not enforced")
		}
		if e := changeLoginField("wrong", "workspace", &w, false); e == nil {
			t.Fatal("sandbox scope was not enforced")
		}
	}
	if _, e := s.Store.db.Exec("UPDATE sandboxes SET root_password='plaintext' WHERE id=?", a.ID); e == nil {
		t.Fatal("legacy write allowed")
	}
	list, e := s.Store.ListSandboxes()
	r34must(t, e)
	if len(list) != 2 {
		t.Fatal("list")
	}
	r34must(t, s.Store.SetLoginProtection(false))
	var r string
	r34must(t, s.Store.db.QueryRow("SELECT root_password FROM sandboxes WHERE id=?", a.ID).Scan(&r))
	if r != a.RootPassword {
		t.Fatal("rollback mismatch")
	}
	t.Log("DPAPI enabled, migrated, new row, saved, isolated across accounts and IDs, rolled back")
}
func TestR8EngineOwnership(t *testing.T) {
	p := newV030Service(t).Paths
	root := filepath.Join(p.BrowserEnginesDir(), "fingerprint-chromium", "148.1")
	r34must(t, os.MkdirAll(root, 0700))
	good := filepath.Join(root, "chrome.exe")
	r34must(t, os.WriteFile(good, []byte("fixture"), 0600))
	foreign := t.TempDir()
	for _, n := range []string{"chrome.exe", "chrome.engine.exe", "chrome.exe.codesandbox-launcher.json"} {
		r34must(t, os.WriteFile(filepath.Join(foreign, n), []byte("foreign"), 0600))
	}
	if installEngine(p, foreign, "148.1") == nil {
		t.Fatal("accepted external launcher")
	}
	if e, err := FindEngine(p); err != nil || e.Exe != good {
		t.Fatal("previous independent installation lost")
	}
	if browserBinary(filepath.Join(foreign, "chrome.exe")) != "" {
		t.Fatal("launcher admitted")
	}
	if installEngine(p, foreign, "..") == nil {
		t.Fatal("invalid version")
	}
}
func TestR8BadPQV(t *testing.T) {
	bad := "vless://example@127.0.0.1:443?security=reality&pqv=bad"
	if _, e := NewEgress("", bad); e == nil {
		t.Fatal("incomplete key accepted")
	}
}
