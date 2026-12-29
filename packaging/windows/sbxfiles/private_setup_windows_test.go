package main

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func linkTemplates46(t *testing.T, s setup) map[string]setting {
	t.Helper()
	templates := map[string]setting{}
	for name, exe := range map[string]string{"app": "LeeSandbox.exe", "remove": uninstaller} {
		path := filepath.Join(s.plugin, name+".lnk")
		nativeLink46(t, path, filepath.Join(s.dir, exe), true)
		link, err := readShortcut(path)
		if err != nil || link.kind != linkKind || !strings.HasPrefix(link.text, "L\x00\x00\x00\x01\x14\x02\x00") {
			t.Fatalf("invalid private shortcut template %s: %v", name, err)
		}
		templates[name] = link
	}
	return templates
}

func expectShell46(t *testing.T, shell windowsShell, name string, want setting) {
	t.Helper()
	got, err := shell.read(name)
	if err != nil || got != want {
		t.Fatalf("private %s mismatch: got kind=%d bytes=%d, want kind=%d bytes=%d: %v", name, got.kind, len(got.text), want.kind, len(want.text), err)
	}
}

func installed46(t *testing.T, shell windowsShell, s setup, templates map[string]setting, path setting) {
	t.Helper()
	path.text += ";" + s.dir
	expectShell46(t, shell, pathKey, path)
	for name, want := range registration(s.dir, s.version, true, true) {
		expectShell46(t, shell, name, want)
	}
	for _, name := range shortcutNames {
		target, want := "LeeSandbox.exe", templates["app"]
		if strings.HasPrefix(name, "Remove") {
			target, want = uninstaller, templates["remove"]
			if (name == "RemoveZH") != s.chinese {
				want = setting{}
			}
		}
		expectShell46(t, shell, name, want)
		expectShell46(t, shell, "LeeLink"+name, want.digest())
		if want.kind != 0 {
			nativeLink46(t, shell.links[name], filepath.Join(s.dir, target), false)
		}
	}
}

func TestSbxInstaller46PrivateTransactions(t *testing.T) {
	runPrivate46(t, "", "next")
}

func TestSbxInstaller46PrivateRelease(t *testing.T) {
	dir, version := os.Getenv("LEE_TEST30_PAYLOAD"), os.Getenv("LEE_TEST30_VERSION")
	if dir == "" || version == "" {
		t.Skip("supply a read-only portable release and expected version")
	}
	runPrivate46(t, dir, version)
}

func runPrivate46(t *testing.T, src, version string) {
	base, shell := privateShell46(t)
	t.Log("process-private hive, synthetic environment and local shortcut folders only")
	original := setting{kind: registry.EXPAND_SZ, text: "%QA_DRIVE%\\工具;;Q:\\Other;"}
	if err := shell.replace(pathKey, setting{}, original); err != nil {
		t.Fatal(err)
	}
	first := setup{plugin: filepath.Join(base, "first"), dir: filepath.Join(base, "local", "Programs", "程序 Lee"),
		version: "previous", desktop: true, path: true}
	fixture(t, filepath.Join(first.plugin, "payload"), first.version, false)
	firstTemplates := linkTemplates46(t, first)
	next := first
	next.plugin, next.previous, next.priorVersion = filepath.Join(base, "second"), first.dir, first.version
	next.chinese, next.version = true, version
	payload := filepath.Join(next.plugin, "payload")
	next.running = filepath.Join(payload, uninstaller)
	if src == "" {
		fixture(t, payload, version, true)
	} else {
		// Validate the source and pin the release digest before copying it.
		// The generated NSIS uninstaller is always an inert text marker.
		files, err := inspect(src, version, false)
		if err != nil {
			t.Fatal(err)
		}
		var size int64
		for _, file := range files {
			size += file.Size
		}
		digest := os.Getenv("LEE_TEST46_MANIFEST_SHA256")
		if size > 225<<20 || len(digest) != 64 || !strings.EqualFold(files[updateManifest].SHA256, digest) {
			t.Fatal("portable release too large or missing exact manifest pin")
		}
		staged := stage37(t, payload, src, version)
		delete(staged, uninstaller)
		if !maps.Equal(files, staged) {
			t.Fatal("portable release changed during staging")
		}
		t.Logf("pinned %s, manifest=%s, %d bytes, %d program files, no program execution", version, digest, size, len(files))
	}
	nextTemplates := linkTemplates46(t, next)
	data := []string{"roam/settings.json", "roam/data/state.db", "local/browser/Default/Bookmarks", "local/wsl/workspace.txt", "local/backup/saved.tar"}
	for _, item := range data {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(base, item)), 0700); err != nil {
			t.Fatal(err)
		}
		put(t, base, item, "preserve "+item)
	}
	previous, err := inspect(filepath.Join(first.plugin, "payload"), first.version, true)
	if err != nil {
		t.Fatal(err)
	}
	current, err := inspect(payload, version, true)
	if err != nil {
		t.Fatal(err)
	}
	check := func(dir, version string, expected map[string]entry) {
		t.Helper()
		if actual, err := inspect(dir, version, true); err != nil || !maps.Equal(expected, actual) {
			t.Fatalf("payload or backup changed for %s: %v", version, err)
		}
		for _, item := range data {
			assertData(t, base, item, "preserve "+item)
		}
	}
	if backup, kept, err := first.execute(shell, firstTemplates, move, disposition); err != nil || backup != "" || kept {
		t.Fatalf("first install: %v", err)
	}
	installed46(t, shell, first, firstTemplates, original)
	check(first.dir, first.version, previous)
	t.Log("first install: registration, expandable PATH, English menu, desktop, link target, working directory, tracking flags, arguments and receipts verified")

	// Fault after changing registration, language, desktop and PATH, and
	// after the previous directory has already been moved out of the way.
	fault := errors.New("intentional second rename failure")
	interrupted := next
	interrupted.desktop, interrupted.path = false, false
	if backup, _, err := interrupted.execute(shell, nextTemplates, func(src, dst string) error {
		if filepath.Base(src) == "next" {
			return fault
		}
		return move(src, dst)
	}, disposition); !errors.Is(err, fault) || backup != "" {
		t.Fatalf("interrupted upgrade: %v", err)
	}
	installed46(t, shell, first, firstTemplates, original)
	check(first.dir, first.version, previous)
	t.Log("interrupted upgrade: old binaries, registration, PATH and native shortcuts restored")
	backup, kept, err := next.execute(shell, nextTemplates, move, disposition)
	if err != nil || backup == "" || kept {
		t.Fatalf("upgrade: %v", err)
	}
	installed46(t, shell, next, nextTemplates, original)
	check(backup, first.version, previous)
	check(next.dir, version, current)
	t.Log("upgrade: previous backup intact, Chinese menu replaced English entry, all files verified")

	remove := uninstall38(next)
	lock, err := os.Open(filepath.Join(next.dir, "sandbox.exe"))
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = remove.execute(shell, nil, move, disposition)
	closeErr := lock.Close()
	if !errors.Is(err, errBusy) || closeErr != nil {
		t.Fatalf("busy removal: %v, close: %v", err, closeErr)
	}
	check(next.dir, version, current)
	installed46(t, shell, next, nextTemplates, original)
	t.Log("busy uninstall rejected with installation and private shell unchanged")
	verifyRemoved := func(desktop setting) {
		t.Helper()
		if _, err := os.Stat(next.dir); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("unexpected install directory after uninstall: %v", err)
		}
		expectShell46(t, shell, pathKey, original)
		for _, name := range registrationNames {
			expectShell46(t, shell, name, setting{})
		}
		for _, name := range shortcutNames {
			want := setting{}
			if name == "Desktop" {
				want = desktop
			}
			expectShell46(t, shell, name, want)
			expectShell46(t, shell, "LeeLink"+name, setting{})
		}
		check(backup, first.version, previous)
	}
	if _, kept, err := remove.execute(shell, nil, move, disposition); err != nil || kept {
		t.Fatalf("private uninstall: %v", err)
	}
	verifyRemoved(setting{})
	next.previous, next.priorVersion = "", ""
	if _, kept, err := next.execute(shell, nextTemplates, move, disposition); err != nil || kept {
		t.Fatalf("private reinstall: %v", err)
	}
	check(next.dir, version, current)
	installed46(t, shell, next, nextTemplates, original)
	t.Logf("uninstall and reinstall: backup and %d synthetic user files preserved", len(data))

	// Replace only the disposable desktop entry with a different, valid
	// native link. The uninstall transaction must not claim that edit.
	custom := filepath.Join(base, "personal.txt")
	put(t, base, "personal.txt", "retained")
	nativeLink46(t, shell.links["Desktop"], custom, true)
	changed, err := readShortcut(shell.links["Desktop"])
	if err != nil || changed.kind != linkKind || changed == nextTemplates["app"] {
		t.Fatal("could not prepare an independently edited test shortcut")
	}
	if _, kept, err := remove.execute(shell, nil, move, disposition); err != nil || !kept {
		t.Fatalf("private uninstall with independent edit: %v", err)
	}
	verifyRemoved(changed)
	nativeLink46(t, shell.links["Desktop"], custom, false)
	assertData(t, base, "personal.txt", "retained")
	t.Log("independent desktop edit preserved byte-for-byte, only owned links and registration removed")
}
