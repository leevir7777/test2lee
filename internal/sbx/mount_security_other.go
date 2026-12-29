//go:build !windows && !darwin

package sbx

import "os"

func mountDirectoryID(path string) (string, error) { return "", nil }

func isReparsePoint(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return info.Mode()&os.ModeSymlink != 0, nil
}
