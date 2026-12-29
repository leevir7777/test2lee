// Package winprocess performs local, read-only identity queries for Lee's
// recorded processes and Claude Desktop. Never log a command line.
package winprocess

// Image is the only information needed by the Desktop repair precheck.
// Field names follow Win32_Process for WMI's field mapping.
type Image struct {
	ProcessId      uint32
	Name           string
	ExecutablePath string
}
