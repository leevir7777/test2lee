//go:build !windows

package sbx

import "os"

func readActivePointerFile(path string) ([]byte, error) { return os.ReadFile(path) }
