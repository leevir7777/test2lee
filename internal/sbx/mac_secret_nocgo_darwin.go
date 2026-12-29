//go:build darwin && !cgo

package sbx

import "os"

// A non-native build cannot operate the account keychain. In particular it
// must never create an unprotected diagnostic archive.
func loadMacSecret(*[32]byte, bool, bool) error { return os.ErrPermission }
