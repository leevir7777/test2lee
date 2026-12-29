//go:build !windows

package sbx

import "errors"

const loginProtectionSupported = false

func transformLogin(string, string, bool) (string, error) {
	return "", errors.New("Windows profile required")
}
