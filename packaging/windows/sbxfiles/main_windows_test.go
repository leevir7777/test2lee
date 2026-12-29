package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

func put(t *testing.T, dir, path, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, path), []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func storeJSON(t *testing.T, dir, name string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	put(t, dir, name, string(raw))
}

func fixture(t *testing.T, dir, version string, includeOptional bool) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "runtime-assets"), 0700); err != nil {
		t.Fatal(err)
	}
	var release, assets manifest
	release.Schema, release.Version, release.Commit = 1, version, "build-"+version
	assets.Schema, assets.Version = 1, version
	files := append([]string{}, required...)
	if includeOptional {
		files = append(files, optionalCore)
	}
	get := func(name string) entry {
		item, err := fileEntry(dir, name)
		if err != nil {
			t.Fatal(err)
		}
		return item
	}
	for _, name := range files {
		if name == assetManifest || name == updateManifest || name == "build-info.json" {
			continue
		}
		put(t, dir, name, "Synthetic data "+version+" "+name)
		if strings.HasPrefix(name, "runtime-assets/") {
			assets.Files = append(assets.Files, get(name))
		}
	}
	storeJSON(t, dir, assetManifest, assets)
	storeJSON(t, dir, "build-info.json", buildInfo{version, release.Commit, assetManifest, get(assetManifest).SHA256})
	for _, name := range files {
		if name != updateManifest {
			release.Files = append(release.Files, get(name))
		}
	}
	storeJSON(t, dir, updateManifest, release)
	put(t, dir, uninstaller, "Synthetic uninstaller "+version)
}

func assertData(t *testing.T, dir, name, expected string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || string(data) != expected {
		t.Fatalf("unexpected contents in %s: %v", name, err)
	}
}

func TestSbxInstaller30ShippedPayload(t *testing.T) {
	dir := os.Getenv("LEE_TEST30_PAYLOAD")
	if dir == "" {
		t.Skip("set LEE_TEST30_PAYLOAD and LEE_TEST30_VERSION to inspect a build offline")
	}
	files, err := inspect(dir, os.Getenv("LEE_TEST30_VERSION"), false)
	if err != nil {
		t.Fatal(err)
	}
	for path, expected := range map[string]string{
		"sandbox.cmd":        "@echo off\r\n\"%~dp0sandbox.exe\" %*\r\n",
		"claude-sandbox.cmd": "@echo off\r\nsetlocal DisableDelayedExpansion\r\n\"%~dp0sandbox.exe\" --claude-sandbox %*\r\n",
	} {
		assertData(t, dir, path, expected)
	}
	t.Logf("verified %d files, both manifests and both CLI wrappers, no programs executed", len(files))
}

func TestSbxInstaller30Upgrade(t *testing.T) {
	base := t.TempDir()
	src, dst := filepath.Join(base, "payload"), filepath.Join(base, "带空格 Lee", "Sandbox")
	fixture(t, src, "old", true)
	if backup, err := publish(src, dst, "old", move); err != nil || backup != "" {
		t.Fatalf("first install: %s %v", backup, err)
	}
	// Verify the active release independently of the retained uninstaller's version.
	if _, err := inspect(dst, "", true); err != nil {
		t.Fatal(err)
	}
	if _, err := checkOld(dst); err != nil {
		t.Fatal(err)
	}
	put(t, dst, "sandbox.cmd", "custom wrapper")
	if _, err := inspect(dst, "", true); err == nil {
		t.Fatal("edited wrapper removal permitted")
	}
	put(t, dst, ".lee-version", "old marker")
	put(t, dst, "Uninstall.dat", "legacy uninstall metadata")
	put(t, dst, "LeeSandbox.install-id", "legacy-id")
	if _, err := inspect(dst, "", true); err == nil {
		t.Fatal("dirty removal permitted")
	}
	next := filepath.Join(base, "next")
	fixture(t, next, "new", false)
	backup, err := publish(next, dst, "new", move)
	if err != nil || backup == "" {
		t.Fatalf("repair: %s %v", backup, err)
	}
	if _, err := inspect(dst, "new", true); err != nil {
		t.Fatal(err)
	}
	assertData(t, backup, "sandbox.cmd", "custom wrapper")
	assertData(t, backup, ".lee-version", "old marker")
	assertData(t, backup, "Uninstall.dat", "legacy uninstall metadata")
	assertData(t, backup, "LeeSandbox.install-id", "legacy-id")
	assertData(t, backup, optionalCore, "Synthetic data old "+optionalCore)
	if _, err := os.Stat(filepath.Join(dst, optionalCore)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("old optional core was inherited: %v", err)
	}
	if stale, err := publish(src, dst, "old", move); err != nil || stale == "" {
		t.Fatalf("downgrade failed: %v", err)
	}
	if _, err := inspect(dst, "old", true); err != nil {
		t.Fatal(err)
	}
}

func TestSbxInstaller30Conflicts(t *testing.T) {
	for _, name := range []string{"personal", "wrong-product", "busy-cli", "busy-gui", "busy-core", "corrupt", "duplicate", "version", "wrong-runtime", "outside"} {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			src, dst := filepath.Join(base, "payload"), filepath.Join(base, "old")
			fixture(t, src, "new", true)
			fixture(t, dst, "old", true)
			switch name {
			case "personal":
				put(t, dst, "personal.txt", "keep")
			case "wrong-product":
				if err := os.Rename(filepath.Join(dst, "sandbox.exe"), filepath.Join(dst, "cage.exe")); err != nil {
					t.Fatal(err)
				}
			case "busy-cli", "busy-gui", "busy-core":
				item := map[string]string{"busy-cli": "sandbox.exe", "busy-gui": "LeeSandbox.exe", "busy-core": optionalCore}[name]
				f, err := os.Open(filepath.Join(dst, item))
				if err != nil {
					t.Fatal(err)
				}
				defer f.Close()
			case "corrupt":
				put(t, src, "sandbox.cmd", "tampered")
			case "wrong-runtime":
				put(t, src, assetManifest, "{}")
			default:
				var m manifest
				if err := readJSON(src, updateManifest, &m); err != nil {
					t.Fatal(err)
				}
				if name == "duplicate" {
					m.Files = append(m.Files, m.Files[0])
				}
				if name == "version" {
					m.Version = "wrong"
				}
				if name == "outside" {
					m.Files[0].Path = "../sibling"
				}
				storeJSON(t, src, updateManifest, m)
			}
			backup, err := publish(src, dst, "new", move)
			if err == nil || backup != "" {
				t.Fatalf("should reject before replacement: %v", err)
			}
			if strings.HasPrefix(name, "busy-") && !errors.Is(err, errBusy) {
				t.Fatalf("missing busy diagnosis: %v", err)
			}
			assertData(t, dst, "sandbox.cmd", "Synthetic data old sandbox.cmd")
			if name == "personal" {
				assertData(t, dst, "personal.txt", "keep")
			}
		})
	}
}

func TestSbxInstaller30Recovery(t *testing.T) {
	for _, name := range []string{"first-rename", "second-rename", "destination-recreated"} {
		t.Run(name, func(t *testing.T) {
			base := t.TempDir()
			src, dst := filepath.Join(base, "payload"), filepath.Join(base, "app")
			fixture(t, src, "new", true)
			fixture(t, dst, "old", true)
			failed := errors.New("simulated volume fault")
			count := 0
			backup, err := publish(src, dst, "new", func(a, b string) error {
				count++
				if count == 1 && name == "first-rename" || count == 2 && name == "second-rename" {
					return failed
				}
				if count == 2 && name == "destination-recreated" {
					if err := os.Mkdir(dst, 0700); err != nil {
						t.Fatal(err)
					}
					put(t, dst, "other", "unrelated")
				}
				return move(a, b)
			})
			if name == "destination-recreated" {
				if !errors.Is(err, errRecovery) || backup == "" {
					t.Fatalf("restore conflict not reported: %v", err)
				}
				assertData(t, dst, "other", "unrelated")
				if _, err := inspect(backup, "old", true); err != nil {
					t.Fatal(err)
				}
			} else {
				if !errors.Is(err, failed) || backup != "" {
					t.Fatalf("restore failure: %v", err)
				}
				if _, err := inspect(dst, "old", true); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestSbxInstaller30PostSwapIntegrity(t *testing.T) {
	base := t.TempDir()
	src, dst := filepath.Join(base, "payload"), filepath.Join(base, "app")
	fixture(t, src, "new", true)
	fixture(t, dst, "old", true)
	count := 0
	backup, err := publish(src, dst, "new", func(a, b string) error {
		count++
		if err := move(a, b); err != nil {
			return err
		}
		if count == 2 {
			put(t, dst, "sandbox.exe", "damaged after swap")
		}
		return nil
	})
	if err == nil || backup != "" || count != 4 {
		t.Fatalf("damaged release not restored: moves=%d error=%v", count, err)
	}
	if _, err := inspect(dst, "old", true); err != nil {
		t.Fatal(err)
	}
}

func TestSbxInstaller30DirectoryReplaced(t *testing.T) {
	root := t.TempDir()
	src, dst, other, saved := filepath.Join(root, "new"), filepath.Join(root, "app"), filepath.Join(root, "other"), filepath.Join(root, "original")
	fixture(t, src, "new", true)
	fixture(t, dst, "old", false)
	fixture(t, other, "other", true)
	first := true
	_, err := publish(src, dst, "new", func(a, b string) error {
		if first {
			first = false
			if err := move(dst, saved); err != nil {
				t.Fatal(err)
			}
			if err := move(other, dst); err != nil {
				t.Fatal(err)
			}
		}
		return move(a, b)
	})
	if !errors.Is(err, errConflict) {
		t.Fatalf("directory replacement accepted: %v", err)
	}
	if _, err := inspect(dst, "other", true); err != nil {
		t.Fatal(err)
	}
	if _, err := inspect(saved, "old", true); err != nil {
		t.Fatal(err)
	}
	if found, _ := filepath.Glob(filepath.Join(root, ".lee-setup-*")); len(found) != 0 {
		t.Fatal("unmodified staged files remained")
	}
}

func TestSbxInstaller30OnlyCleanOwnStaging(t *testing.T) {
	root := t.TempDir()
	src, dst, held := filepath.Join(root, "new"), filepath.Join(root, "app"), filepath.Join(root, "original-wrapper")
	fixture(t, src, "new", true)
	fixture(t, dst, "old", false)
	var staging string
	fault := errors.New("failed replacement")
	_, err := publish(src, dst, "new", func(a, b string) error {
		if filepath.Base(a) == "next" {
			staging = a
			if err := move(filepath.Join(a, "sandbox.cmd"), held); err != nil {
				t.Fatal(err)
			}
			put(t, a, "sandbox.cmd", "Synthetic data new sandbox.cmd") // identical bytes, distinct file
			put(t, a, "claude-sandbox.cmd", "edited in place")
			put(t, a, "unknown", "untouched")
			return fault
		}
		return move(a, b)
	})
	if !errors.Is(err, fault) {
		t.Fatalf("missing fault: %v", err)
	}
	assertData(t, staging, "sandbox.cmd", "Synthetic data new sandbox.cmd")
	assertData(t, staging, "claude-sandbox.cmd", "edited in place")
	assertData(t, staging, "unknown", "untouched")
	if entries, err := os.ReadDir(staging); err != nil || len(entries) != 3 {
		t.Fatalf("staging cleanup: %v %v", entries, err)
	}
	if _, err := inspect(dst, "old", true); err != nil {
		t.Fatal(err)
	}
}

func TestSbxInstaller30RecoveryLocation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "路径 with spaces", "previous")
	recordBackup(dir, path)
	recordBackup(dir, "other")
	raw, err := os.ReadFile(filepath.Join(dir, "previous-path.txt"))
	if err != nil {
		t.Fatal(err)
	}
	data := make([]uint16, len(raw)/2)
	for i := range data {
		data[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	if string(utf16.Decode(data)) != path {
		t.Fatal("recovery location not preserved")
	}
}
