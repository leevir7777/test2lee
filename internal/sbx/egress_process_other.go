//go:build !windows

package sbx

import "os"

// CommandContext owns cancellation and expiry on other hosts.
func bindProbeLifetime(_ *os.Process) (func(), error) { return func() {}, nil }
