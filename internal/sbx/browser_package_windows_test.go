package sbx

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestBrowserPackageRejectsMixedImport(t *testing.T) {
	p := Paths{Local: t.TempDir()}
	dir := t.TempDir()
	for _, child := range []string{"a", "b"} {
		root := filepath.Join(dir, child)
		r34must(t, os.MkdirAll(root, 0700))
		r34must(t, os.WriteFile(filepath.Join(root, "chrome.exe"), []byte("fixture"), 0600))
	}
	if installEngine(p, dir, BrowserEngineVersion) == nil {
		t.Fatal("accepted ambiguous browser package")
	}
	legacy := filepath.Join(p.BrowserEnginesDir(), "fingerprint-chromium", BrowserEngineVersion, "legacy")
	r34must(t, os.MkdirAll(legacy, 0700))
	marker := filepath.Join(legacy, "chrome.exe.codesandbox-launcher.json")
	r34must(t, os.WriteFile(marker, []byte("{}"), 0600))
	if installEngine(p, filepath.Join(dir, "a"), BrowserEngineVersion) == nil {
		t.Fatal("replaced a foreign browser directory")
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal(err)
	}
}

func TestBrowserPackageMirror(t *testing.T) {
	source := os.Getenv("LEE_TEST_BROWSER_ZIP")
	if source == "" {
		t.Skip("set LEE_TEST_BROWSER_ZIP to the pinned browser archive")
	}
	r34must(t, checkBrowserArchive(context.Background(), BrowserEngineURL, source))
	p := Paths{Local: t.TempDir()}
	version := filepath.Join(p.BrowserEnginesDir(), "fingerprint-chromium", BrowserEngineVersion)
	legacy := filepath.Join(version, "legacy")
	r34must(t, os.MkdirAll(legacy, 0700))
	for _, file := range []string{"chrome.exe", "chrome.exe.codesandbox-launcher.json", "chrome.engine.exe"} {
		r34must(t, os.WriteFile(filepath.Join(legacy, file), []byte("fixture"), 0600))
	}
	r34must(t, installBrowserPackage(p, source, BrowserEngineVersion, true))
	e, err := FindEngine(p)
	r34must(t, err)
	r34must(t, checkBrowserLaunchEngine(e))
	if e.Exe != filepath.Join(version, "Lee-Chromium", "chrome.exe") {
		t.Fatal("wrong executable")
	}
	if data, err := os.ReadFile(filepath.Join(legacy, "chrome.exe")); err != nil || string(data) != "fixture" {
		t.Fatal("modified old files")
	}
	t.Log("verified release, private install, existing launcher preserved and excluded")
}
