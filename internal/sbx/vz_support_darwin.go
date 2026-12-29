//go:build darwin && cgo

package sbx

/*
#cgo darwin LDFLAGS: -framework Virtualization -framework Foundation
int leeVirtualizationAvailable(void);
int leeVZResourceLimits(unsigned long long *cpus, unsigned long long *bytes);
*/
import "C"

// Use the same capability test as the underlying Apple VZ driver. A valid
// application bundle on a virtual Mac can still lack hardware acceleration.
func vzSupported() bool { return C.leeVirtualizationAvailable() != 0 }

func nativeLimaLimits() limaResources {
	var cpus, bytes C.ulonglong
	if C.leeVZResourceLimits(&cpus, &bytes) == 0 {
		return limaResources{}
	}
	return limaResources{CPUs: int(cpus), MemoryGiB: int(bytes >> 30)}
}
