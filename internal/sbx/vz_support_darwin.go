//go:build darwin && cgo

package sbx

/*
#cgo darwin LDFLAGS: -framework Virtualization -framework Foundation
int leeVirtualizationAvailable(void);
*/
import "C"

// Use the same capability test as the underlying Apple VZ driver. A valid
// application bundle on a virtual Mac can still lack hardware acceleration.
func vzSupported() bool { return C.leeVirtualizationAvailable() != 0 }
