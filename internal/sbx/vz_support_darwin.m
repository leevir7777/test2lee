//go:build darwin && cgo

#import <Virtualization/Virtualization.h>

int leeVirtualizationAvailable(void) {
    @autoreleasepool {
        if (@available(macOS 11.0, *)) {
            return [VZVirtualMachine isSupported] ? 1 : 0;
        }
        return 0;
    }
}
