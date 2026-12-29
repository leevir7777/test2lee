package sbx

import (
	"crypto/aes"
	"crypto/cipher"
	"os"
	"path/filepath"
	"syscall"
)

const diagnosticExportMessage = "诊断包已用 macOS 钥匙串保护。下载的脱敏 ZIP 未加密，请妥善保管。"

var macSecretProvider = loadMacSecret

func macAccountCipher(diagnostics, create bool) (cipher.AEAD, error) {
	var key [32]byte
	defer clear(key[:])
	if err := macSecretProvider(&key, diagnostics, create); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// MacStartupCipher provides a separate account key for application events.
// The diagnostic archive key is never exposed to workbench code.
func MacStartupCipher(create bool) (cipher.AEAD, error) { return macAccountCipher(false, create) }

func diagnosticContext(name string) []byte {
	return []byte("Lee Sandbox retained diagnostics v1 " + name)
}

func protectDiagnosticFile(name string, data []byte) ([]byte, error) {
	if len(data) == 0 || len(data) > diagnosticArchiveLimit {
		return nil, os.ErrInvalid
	}
	c, err := macAccountCipher(true, true)
	if err != nil {
		return nil, err
	}
	return c.Seal([]byte(diagnosticStoragePrefix), nil, data, diagnosticContext(name)), nil
}
func unprotectDiagnosticFile(name string, data []byte) ([]byte, error) {
	if len(data) == 0 || len(data) > diagnosticArchiveLimit+4096 {
		return nil, os.ErrInvalid
	}
	c, err := macAccountCipher(true, false)
	if err != nil {
		return nil, err
	}
	return c.Open(nil, nil, data, diagnosticContext(name))
}

func openDiagnosticArchive(path string) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, os.ErrPermission
	}
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dir.IsDir() {
		return nil, os.ErrPermission
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if info, e := f.Stat(); e == nil && info.Mode().IsRegular() {
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Nlink == 1 && int(stat.Uid) == os.Geteuid() {
			return f, nil
		}
	}
	_ = f.Close()
	return nil, os.ErrPermission
}
