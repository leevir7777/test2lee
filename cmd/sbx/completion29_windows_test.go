//go:build windows

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testProfile29(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	t.Setenv("USERPROFILE", root)
	profile := filepath.Join(root, "脚本 O'Brien", "PowerShell", "profile.ps1")
	text, err := powerShellText(filepath.Join(root, "tools O'Brien $folder", "sandbox.exe"), false)
	if err != nil || !strings.Contains(text, "tools O''Brien $folder") || strings.Contains(text, "$PROFILE") {
		t.Fatal("installed block did not quote the executable as a literal")
	}
	return profile, text
}

func TestCompletion29RoundTrip(t *testing.T) {
	for _, tc := range []struct{ label, data, eol string }{
		{"empty", "", "\r\n"},
		{"single-line", "# 无尾换行", "\r\n"},
		{"bom", "\uFEFF# first\r\n# 第二行  \r\n\r\n", "\r\n"},
		{"lf", "# first\n# second\n\n", "\n"},
		{"utf8-lf-no-final", "\uFEFF# 个人脚本\n# trailing spaces  ", "\n"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			path, text := testProfile29(t)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(os.MkdirAll(filepath.Dir(path), 0700))
			must(os.WriteFile(path, []byte(tc.data), 0600))
			changed, err := updatePowerShellProfile(path, text, true)
			must(err)
			if !changed {
				t.Fatal("missing install")
			}
			installed, err := os.ReadFile(path)
			must(err)
			if !strings.HasPrefix(string(installed), tc.data) || !strings.HasSuffix(string(installed), completionProfileEnd+tc.eol) ||
				bytes.Count(installed, []byte(completionProfileStart)) != 1 {
				t.Fatal("profile formatting changed")
			}
			changed, err = updatePowerShellProfile(path, text, true)
			must(err)
			if changed {
				t.Fatal("duplicate registration")
			}
			changed, err = updatePowerShellProfile(path, strings.ReplaceAll(text, "tools", "moved"), true)
			must(err)
			if !changed {
				t.Fatal("renamed install did not refresh its path")
			}
			changed, err = updatePowerShellProfile(path, text, false)
			must(err)
			if !changed {
				t.Fatal("missing removal")
			}
			got, err := os.ReadFile(path)
			must(err)
			if string(got) != tc.data {
				t.Fatal("original bytes were not restored")
			}
			changed, err = updatePowerShellProfile(path, text, false)
			must(err)
			if changed {
				t.Fatal("uninstall was not idempotent")
			}
		})
	}
}

func TestCompletion29ExplicitOnly(t *testing.T) {
	path, _ := testProfile29(t)
	for _, args := range [][]string{
		{"--install"}, {"--profile", path}, {"--install", "--uninstall", "--profile", path},
		{"--profile", path, "--install", "--profile", path}, {"--install", "--profile", "profile.ps1"},
		{"--install", "--profile", filepath.Join(filepath.Dir(path), "ordinary.ps1")},
		{"--install", "--profile", path + ":stream"}, {"--uninstall", "--profile", ""},
	} {
		if run(append([]string{"completion", "powershell"}, args...)) == nil {
			t.Fatal("invalid argument set accepted")
		}
	}
	if err := run([]string{"completion", "powershell", "--uninstall", "--profile", path}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatal("uninstall created a directory")
	}
	for _, action := range []string{"--install", "-InstallProfile", "-UninstallProfile"} {
		if err := run([]string{"completion", "powershell", action, "--profile", path}); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil || !bytes.HasPrefix(got, []byte("\uFEFF")) {
			t.Fatal("new profile missing UTF-8 BOM")
		}
		if (bytes.Count(got, []byte(completionProfileStart)) == 1) != (action != "-UninstallProfile") {
			t.Fatal("wrong registration state")
		}
	}
}

func TestCompletion29RefusesModified(t *testing.T) {
	path, text := testProfile29(t)
	base, err := editCompletionProfile([]byte("# user\n"), text, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{
		strings.Replace(string(base), "Register-ArgumentCompleter", "modified", -1),
		strings.Replace(string(base), completionProfileEnd, "", 1),
		strings.Replace(string(base), completionProfileStart, "", 1),
		string(base) + string(base),
		"# SIG # Begin signature block\r\n", "\xff\xfe#\x00a\x00", "#\x00", "# old\r",
	} {
		if err = os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		for _, action := range []bool{true, false} {
			if _, err = updatePowerShellProfile(path, text, action); err == nil {
				t.Fatal("accepted tampered or unsupported format")
			}
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != value {
			t.Fatal("changed a rejected profile")
		}
	}
}

func TestCompletion29LinksAndRaces(t *testing.T) {
	path, text := testProfile29(t)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("# initial"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(filepath.Dir(path), "duplicate.ps1")
	if err := os.Link(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := updatePowerShellProfile(path, text, true); !errors.Is(err, errCompletionPath) {
		t.Fatal("hard-linked profile accepted")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	lock := path + ".lee-completion.lock"
	if err := os.WriteFile(lock, []byte("busy"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := updatePowerShellProfile(path, text, true); !errors.Is(err, errCompletionChanged) {
		t.Fatal("concurrent editor was not refused")
	}
	if data, err := os.ReadFile(lock); err != nil || string(data) != "busy" {
		t.Fatal("unowned lock modified")
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	old, err := readCompletionProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	old.close()
	if err = os.WriteFile(path, []byte("# newer"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = publishCompletionProfile(path, old, []byte("test")); !errors.Is(err, errCompletionChanged) {
		t.Fatal("concurrent write was not detected")
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "# newer" {
		t.Fatal("concurrent update lost")
	}
	if err = os.Chmod(path, 0400); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(path, 0600)
	if _, err = updatePowerShellProfile(path, text, true); !errors.Is(err, errCompletionPath) {
		t.Fatal("read-only profile accepted")
	}
}

func TestCompletion29AppendedUserText(t *testing.T) {
	_, text := testProfile29(t)
	data, err := editCompletionProfile([]byte("# my original\n# one"), text, true)
	if err != nil {
		t.Fatal(err)
	}
	after := append(data, []byte("# later edit\n# two  \n")...)
	restored, err := editCompletionProfile(after, text, false)
	if err != nil || string(restored) != "# my original\n# one\n# later edit\n# two  \n" {
		t.Fatal("later edits were discarded or merged onto an existing line")
	}
}

func TestCompletion29DirectoryLink(t *testing.T) {
	path, text := testProfile29(t)
	target := filepath.Join(os.Getenv("USERPROFILE"), "actual")
	if err := os.MkdirAll(target, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(filepath.Dir(path)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Dir(path)); err != nil {
		t.Skip("directory symlink creation not permitted")
	}
	if _, err := updatePowerShellProfile(path, text, true); !errors.Is(err, errCompletionPath) {
		t.Fatal("redirected parent was not refused")
	}
	if entries, err := os.ReadDir(target); err != nil || len(entries) > 0 {
		t.Fatal("wrote through a linked directory")
	}
}
