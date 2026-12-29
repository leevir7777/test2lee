//go:build windows

package sbx

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const nsisUninstallRegistryPath = `Software\Microsoft\Windows\CurrentVersion\Uninstall\LeeSandbox`

// legacyNSISAssets are the installer-owned root artifacts preserved across
// an application swap.
var legacyNSISAssets = []string{
	"Uninstall.exe",
	"Uninstall.dat",
	"Uninstall.log",
	"LeeSandbox.install-id",
}

// nsisRegistryKey is the subset of registry.Key used by the DisplayVersion
// reconciliation. Tests inject a fake implementation; production opens the
// fixed HKCU uninstall key.
type nsisRegistryKey interface {
	GetStringValue(name string) (string, uint32, error)
	SetStringValue(name, value string) error
	Close() error
}

type windowsNSISRegistryKey struct {
	k registry.Key
}

func (w windowsNSISRegistryKey) GetStringValue(name string) (string, uint32, error) {
	return w.k.GetStringValue(name)
}

func (w windowsNSISRegistryKey) SetStringValue(name, value string) error {
	return w.k.SetStringValue(name, value)
}

func (w windowsNSISRegistryKey) Close() error { return w.k.Close() }

// openNSISUninstallKey is a test-injectable seam for the fixed HKCU key.
var openNSISUninstallKey = func() (nsisRegistryKey, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, nsisUninstallRegistryPath,
		registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return nil, err
	}
	return windowsNSISRegistryKey{k: k}, nil
}

// restoreLegacyNSISInstallerAssets recovers the uninstaller dropped by the
// 0.2.30 update script. That script predates the installer-owned asset
// preservation now done by 0.2.31's script, so the first 0.2.31 boot after a
// legacy upgrade restores the root NSIS artifacts from the update backup bound
// to this job. The function is a no-op for portable trees.
//
// It returns restored=true when at least one file was copied. A registry
// reconciliation failure after a successful copy is returned as a non-nil
// error together with restored=true: the caller must not record a success
// event or publish a healthy ready state.
func (s *Service) restoreLegacyNSISInstallerAssets(job *UpdateJobRecord) (bool, error) {
	if s == nil || os.Getenv("LEE_SANDBOX_CANDIDATE") != "1" {
		return false, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	appDir := filepath.Dir(exe)
	backupsRoot := filepath.Join(s.Paths.Roaming, "updates", "backups")
	if job == nil {
		return s.restoreLegacyNSISAssets(appDir, backupsRoot, "", "", "")
	}
	return s.restoreLegacyNSISAssets(appDir, backupsRoot, job.ID, job.BackupPath, job.SourceVersion)
}

// restoreLegacyNSISAssets is the filesystem/registry core, separated from
// os.Executable and the Roaming root so tests can drive it with temp dirs.
func (s *Service) restoreLegacyNSISAssets(appDir, backupsRoot, jobID, backupPath, sourceVersion string) (bool, error) {
	selectedApp, _, err := selectLegacyNSISBackup(backupsRoot, jobID, backupPath, sourceVersion)
	if err != nil {
		return false, err
	}
	if selectedApp == "" {
		return false, nil
	}

	copied := false
	for _, asset := range legacyNSISAssets {
		dst := filepath.Join(appDir, asset)
		// Never overwrite an asset the candidate already ships: a future
		// package may carry a newer uninstaller/dat/install-id. Fill only
		// files missing from the candidate tree.
		if _, statErr := os.Stat(dst); statErr == nil {
			continue
		}
		src := filepath.Join(selectedApp, asset)
		if _, statErr := os.Stat(src); statErr != nil {
			continue
		}
		if err := copyLegacyAsset(src, dst); err != nil {
			return copied, err
		}
		copied = true
	}

	if copied {
		if err := syncLegacyNSISDisplayVersion(appDir, BuildVersion); err != nil {
			return true, err
		}
	}
	return copied, nil
}

func copyLegacyAsset(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".legacy-restore.tmp"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// validateNSISInstallLocation refuses to rewrite DisplayVersion when the
// registered install location points at a different directory. It is split
// from registry access so the mismatch rule is unit-testable.
func validateNSISInstallLocation(appDir, loc string) error {
	loc = strings.TrimSpace(loc)
	if loc != "" && !sameFilePath(loc, appDir) {
		return errors.New("uninstall registry points at a different installation")
	}
	return nil
}

func syncLegacyNSISDisplayVersion(appDir, version string) error {
	version = strings.TrimSpace(version)
	if version == "" {
		return errors.New("empty version")
	}
	k, err := openNSISUninstallKey()
	if err != nil {
		return err
	}
	defer k.Close()
	loc, _, _ := k.GetStringValue("InstallLocation")
	if err := validateNSISInstallLocation(appDir, loc); err != nil {
		return err
	}
	return k.SetStringValue("DisplayVersion", version)
}
