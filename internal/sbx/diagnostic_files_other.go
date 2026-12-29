//go:build !windows && !darwin

package sbx

import (
	"os"
	"path/filepath"
)

const diagnosticExportMessage = "诊断包已脱敏。下载的 ZIP 未加密，请妥善保管。"

func protectDiagnosticFile(_ string, data []byte) ([]byte, error)   { return data, nil }
func unprotectDiagnosticFile(_ string, data []byte) ([]byte, error) { return nil, os.ErrPermission }

func openDiagnosticArchive(path string) (*os.File, error) {
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dir.IsDir() {
		return nil, os.ErrPermission
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return nil, os.ErrPermission
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if actual, err := f.Stat(); err != nil || !os.SameFile(info, actual) {
		f.Close()
		return nil, os.ErrPermission
	}
	return f, nil
}
