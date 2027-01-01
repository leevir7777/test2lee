//go:build darwin

package claudeinject

import (
	"os"
	"path/filepath"
)

// auditOfficial is the macOS counterpart of the Windows signed-package audit.
// macOS ships no MSIX manifest, so "official" is established by the designated
// code-signing requirement (Anthropic Team ID Q6L2SF6YDW) plus, when known,
// the contract source_asar_sha256. It is invoked through the same
// SignedOnly()-style path as Windows; on macOS the generic AuditInstallAt
// path also delegates here for the bundle-level signature fields.
func auditOfficial(i *DesktopInstall, a *InstallAudit) {
	if i == nil || a == nil {
		return
	}
	info := exeSignatureInspector(i.Exe)
	a.ExeSignatureValid = info.Valid
	a.ExeSignatureStatus = info.Status
	a.ExeSignatureError = info.Error
	a.ExeVersion = info.ProductVersion
	if a.Version == "" {
		a.Version = info.ProductVersion
	}
	if a.Version == "" {
		a.Version = i.Version
	}
	a.SignedOnly = true
}

// checkOriginalDirectory reports whether path exists as a real directory whose
// path contains no symlink component. This stops a look-alike bundle or a
// symlink redirect from being treated as the original Claude.app.
func checkOriginalDirectory(path string) (bool, error) {
	if !filepath.IsAbs(path) {
		return false, nil
	}
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false, nil
	}
	// Walk each ancestor to reject any symlink in the chain.
	dir := path
	for {
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		pi, err := os.Lstat(parent)
		if err != nil {
			if os.IsNotExist(err) {
				return false, nil
			}
			return false, err
		}
		if pi.Mode()&os.ModeSymlink != 0 {
			return false, nil
		}
		dir = parent
	}
	return true, nil
}

// originalDirectory reports whether path is a real, symlink-free directory.
func originalDirectory(path string) bool {
	ok, err := checkOriginalDirectory(path)
	return err == nil && ok
}

// HoldOfficialFiles is a no-op on macOS. Windows holds MSIX package files open
// to prevent the store from replacing them mid-launch; macOS codesign
// verification is read-only and needs no equivalent lock.
func (i *DesktopInstall) HoldOfficialFiles() (func(), error) {
	return func() {}, nil
}
