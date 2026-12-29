//go:build windows

package claudeinject

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestManaged62Selection(t *testing.T) {
	target := msix29Roots(t)
	desktop28Sample(t, filepath.Join(os.Getenv("LOCALAPPDATA"), "AnthropicClaude", "app-21.10.1"), true)
	if current, err := Locate(); err != nil || current.Version != "21.10.1" {
		t.Fatal("changed system lookup without a managed install", err)
	}
	if present, err := managedDestination(target); err != nil || present {
		t.Fatal("system version blocked independent installation", err)
	}
	desktop28Sample(t, filepath.Join(target, "app"), true)
	current, err := Locate()
	if err != nil || current.officialRoot != target || !current.SignedOnly() {
		t.Fatal("did not prefer the managed package", err)
	}
	if _, err := importDestination(target); !errors.Is(err, errMSIXDowngrade) {
		t.Fatal("manual import missed newer system version", err)
	}
	if _, err := managedDestination(target); !errors.Is(err, errMSIXConflict) {
		t.Fatal("accepted counterfeit package", err)
	}
	if err := os.Remove(current.Exe); err != nil {
		t.Fatal(err)
	}
	if inst, err := Locate(); inst != nil || !errors.Is(err, ErrOfficialFiles) {
		t.Fatal("damaged managed copy redirected launch to another installation", err)
	}
	if err := os.Mkdir(filepath.Join(filepath.Dir(target), "Claude_20.3155.1.1_x64__pzs8sxrjxfjjc"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := managedDestination(target); !errors.Is(err, errMSIXDowngrade) {
		t.Fatal("missed newer independent revision", err)
	}
}

func TestManaged62OfflineOriginal(t *testing.T) {
	source := os.Getenv("LEE_QA_MSIX29")
	if source == "" {
		t.Skip("requires a private copy of the official MSIX")
	}
	target := msix29Roots(t)
	system := filepath.Join(os.Getenv("ProgramFiles"), "WindowsApps", "Claude_21.1.0.0_x64__pzs8sxrjxfjjc", "app")
	desktop28Sample(t, system, true)
	exe := filepath.Join(system, "claude.exe")
	before, err := os.Stat(exe)
	if err != nil {
		t.Fatal(err)
	}
	for _, repeat := range []bool{false, true} {
		receipt, err := ImportManagedMSIX(source)
		if err != nil || receipt.AlreadyPresent != repeat || receipt.Files != 109 || receipt.Version != officialVersion || receipt.Package != officialPackage {
			t.Fatal("managed import", receipt, err)
		}
	}
	if receipt, err := ImportOfficialMSIX(source); receipt != nil || !errors.Is(err, errMSIXDowngrade) {
		t.Fatal("CLI accepted downgrade", err)
	}
	current, err := Locate()
	if err != nil || current.officialRoot != target || !verifiedMSIXDirectory(target) {
		t.Fatal("managed signed installation not selected", err)
	}
	after, err := os.Stat(exe)
	if err != nil || !os.SameFile(before, after) || !after.ModTime().Equal(before.ModTime()) {
		t.Fatal("system application changed", err)
	}
	t.Log("Signed 20.3155.1.0 imported twice, 109 files verified, newer Windows fixture untouched, manual downgrade refused. No launch.")
}
