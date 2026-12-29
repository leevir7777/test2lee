package main

import (
	"errors"
	"maps"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Includes an actual prior portable payload when available. The generated
// uninstaller is represented by an inert marker. No program is launched.
func TestDefaultReceiptUpgradeFrom70(t *testing.T) {
	from := os.Getenv("LEE_TEST_STAGE_70")
	if from == "" {
		t.Skip("supply read-only .70 portable directory")
	}
	s, shell, templates := setup38(t)
	s.plugin, s.version = filepath.Join(filepath.Dir(s.dir), "prior"), "0.2.34-test.70"
	s.writeReceipt, s.cleanPrevious = true, true
	stage37(t, filepath.Join(s.plugin, "payload"), from, s.version)
	apply38(t, s, shell, templates)
	noSetupWork(t, s.dir)
	s.previous, s.priorVersion = s.dir, s.version
	s.plugin, s.version = filepath.Join(filepath.Dir(s.dir), "new"), "0.5.0"
	if payload := os.Getenv("LEE_TEST_STAGE_05"); payload != "" {
		stage37(t, filepath.Join(s.plugin, "payload"), payload, s.version)
	} else {
		fixture(t, filepath.Join(s.plugin, "payload"), s.version, true)
	}
	if backup, _, err := s.execute(shell, templates, move, disposition); err != nil || backup != "" {
		t.Fatalf("default upgrade retained %q: %v", backup, err)
	}
	noSetupWork(t, s.dir)
	files, err := inspect(s.dir, s.version, true)
	if err != nil || shell.values[releaseReceipt] != receiptFor(files) {
		t.Fatal("new release or receipt mismatch", err)
	}
}

// The real setup uses a generated receipt and deletes the superseded
// release by default. Exercise that path, including short sharing conflicts
// during cleanup, with private directories and an in-memory shell only.
func TestDefaultStageCleanup(t *testing.T) {
	for _, scenario := range []string{"install", "upgrade", "rollback", "other-data"} {
		t.Run(scenario, func(t *testing.T) {
			s, shell, templates := setup38(t)
			base := filepath.Dir(s.dir)
			s.plugin, s.version = filepath.Join(base, "prior"), "0.2.34-test.70"
			s.writeReceipt, s.cleanPrevious = true, true
			fixture(t, filepath.Join(s.plugin, "payload"), s.version, true)
			old := filepath.Join(base, ".lee-setup-45678")
			if err := os.Mkdir(old, 0700); err != nil {
				t.Fatal(err)
			}
			put(t, old, "personal", "keep")
			if scenario != "install" {
				apply38(t, s, shell, templates)
				s.previous, s.priorVersion = s.dir, s.version
			}
			s.plugin, s.version = filepath.Join(base, "new"), "0.5.0"
			fixture(t, filepath.Join(s.plugin, "payload"), s.version, true)
			before := maps.Clone(shell.values)
			fault := errors.New("publication interrupted")
			var work string
			rename := func(src, dst string) error {
				if filepath.Base(src) != "next" {
					return move(src, dst)
				}
				work = filepath.Dir(src)
				hold := work
				if scenario == "upgrade" {
					hold = filepath.Join(work, "previous", "sandbox.exe")
				}
				if scenario == "rollback" {
					hold = filepath.Join(src, "sandbox.exe")
				}
				if scenario == "other-data" {
					put(t, work, "personal", "keep")
				} else {
					f, err := os.Open(hold)
					if err != nil {
						t.Fatal(err)
					}
					timer := time.AfterFunc(140*time.Millisecond, func() { _ = f.Close() })
					t.Cleanup(func() { timer.Stop(); _ = f.Close() })
				}
				if scenario == "rollback" {
					return fault
				}
				return move(src, dst)
			}
			backup, _, err := s.execute(shell, templates, rename, disposition)
			version := s.version
			if scenario == "rollback" {
				if !errors.Is(err, fault) || !maps.Equal(before, shell.values) {
					t.Fatal("did not restore prior state", err)
				}
				version = s.priorVersion
			} else if err != nil {
				t.Fatal(err)
			}
			files, err := inspect(s.dir, version, true)
			if err != nil || shell.values[releaseReceipt] != receiptFor(files) {
				t.Fatal("installed payload or receipt mismatch", err)
			}
			assertData(t, old, "personal", "keep")
			if scenario == "other-data" {
				assertData(t, work, "personal", "keep")
				assertData(t, backup, "LeeSandbox.exe", "Synthetic data 0.2.34-test.70 LeeSandbox.exe")
			} else if _, err := os.Lstat(work); work == "" || !os.IsNotExist(err) || backup != "" {
				t.Fatalf("left setup files %q, backup %q (%v)", work, backup, err)
			}
		})
	}
}
