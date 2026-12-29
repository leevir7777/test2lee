package main

import (
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"testing"
)

func TestSbxInstaller49PreviousInventory(t *testing.T) {
	// An invalid scope ensures even a regression cannot open the live shell
	// or create a registration. The preflight error must precede newShell.
	for _, action := range []string{"install", "uninstall"} {
		t.Run(action, func(t *testing.T) {
			root := t.TempDir()
			dir := filepath.Join(root, "program")
			args := []string{action, dir, "next", "=" + dir, "0", "0", "en", "invalid", root}
			if action == "uninstall" {
				args[6] = filepath.Join(root, "inert.exe")
			}
			if err := runSetup(args); !errors.Is(err, errPriorInstall) || errors.Is(err, errConflict) {
				t.Fatalf("stale registration: %v", err)
			}
			if items, err := os.ReadDir(root); err != nil || len(items) != 0 {
				t.Fatal("missing registered path caused a write")
			}
			fixture(t, dir, "old", true)
			put(t, dir, "unrelated.txt", "personal")
			snapshot := func() map[string]entry {
				items := map[string]entry{}
				err := filepath.WalkDir(root, func(path string, item fs.DirEntry, err error) error {
					if err != nil {
						return err
					}
					if item.IsDir() {
						items[path] = entry{}
					} else {
						items[path], err = fileEntry(filepath.Dir(path), item.Name())
					}
					return err
				})
				if err != nil {
					t.Fatal(err)
				}
				return items
			}
			before := snapshot()
			if err := runSetup(args); !errors.Is(err, errConflict) || errors.Is(err, errIntegration) {
				t.Fatalf("unrelated file should select the directory warning: %v", err)
			}
			if !maps.Equal(before, snapshot()) {
				t.Fatal("failed inventory must not change files or create stage, backup or shell folders")
			}
		})
	}
}
