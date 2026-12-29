//go:build !windows

package sbx

import "errors"

// The Windows Run entry is unavailable outside Windows.
func readStartupEntry() (string, error) { return "", nil }
func writeStartupEntry(string) error    { return errors.ErrUnsupported }
