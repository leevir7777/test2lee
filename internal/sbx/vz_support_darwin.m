//go:build darwin && cgo

#import <Virtualization/Virtualization.h>

// Physical RAM and logical processors are ceilings too. Never infer a
// machine's limits from the architecture string or the guest's counters.
int leeVZResourceLimits(unsigned long long *cpus, unsigned long long *bytes) {
    @autoreleasepool {
        if (@available(macOS 11.0, *)) {
            if (![VZVirtualMachine isSupported]) return 0;
            NSProcessInfo *host = [NSProcessInfo processInfo];
            *cpus = MIN([VZVirtualMachineConfiguration maximumAllowedCPUCount], host.activeProcessorCount);
            *bytes = MIN([VZVirtualMachineConfiguration maximumAllowedMemorySize], host.physicalMemory);
            return *cpus > 0 && *bytes > 0;
        }
        return 0;
    }
}

int leeVirtualizationAvailable(void) {
    @autoreleasepool {
        if (@available(macOS 11.0, *)) {
            return [VZVirtualMachine isSupported] ? 1 : 0;
        }
        return 0;
    }
}
