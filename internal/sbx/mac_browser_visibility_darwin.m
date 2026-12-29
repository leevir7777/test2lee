//go:build darwin && cgo

#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>

// Count only normal on-screen windows. Do not read titles, ask for
// screen recording permission, capture pixels or enumerate other apps in Go.
int leeBrowserScreens(int pid) {
    @autoreleasepool {
        CFArrayRef windows = CGWindowListCopyWindowInfo(kCGWindowListOptionOnScreenOnly, kCGNullWindowID);
        if (!windows) return -1;
        int n = 0;
        for (NSDictionary *info in (__bridge NSArray *)windows) {
            if ([info[(id)kCGWindowOwnerPID] intValue] != pid ||
                [info[(id)kCGWindowLayer] intValue] != 0 ||
                [info[(id)kCGWindowAlpha] doubleValue] <= 0) continue;
            CGRect bounds;
            if (CGRectMakeWithDictionaryRepresentation((__bridge CFDictionaryRef)info[(id)kCGWindowBounds], &bounds) &&
                bounds.size.width >= 240 && bounds.size.height >= 160) n++;
        }
        CFRelease(windows);
        return n;
    }
}

// Chromium reports window minimization, but Cmd-H is an application state.
// Only unhide this PID. The selected window is raised via the private pipe.
int leeBrowserHidden(int pid, int restore) {
    @autoreleasepool {
        NSRunningApplication *app = [NSRunningApplication runningApplicationWithProcessIdentifier:pid];
        if (!app || app.terminated ||
            !([app.bundleIdentifier isEqualToString:@"io.ungoogled-software.ungoogled-chromium"] ||
              [app.bundleIdentifier isEqualToString:@"org.chromium.Chromium"] ||
              [app.bundleIdentifier isEqualToString:@"com.google.Chrome"])) return 0;
        if (restore && app.hidden) [app unhide];
        return app.hidden ? 1 : 0;
    }
}
