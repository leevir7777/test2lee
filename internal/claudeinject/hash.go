package claudeinject

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
)

// sha256File streams a file so large Electron binaries do not need to be
// loaded entirely into memory.
func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func sha256Bytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func shortHash(value string) string {
	if len(value) > 12 {
		return value[:12]
	}
	return value
}
