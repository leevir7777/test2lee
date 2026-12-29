//go:build darwin && cgo

#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>

// Count only normal on-screen windows. Do not read titles, ask for
// screen recording permission, capture pixels or enumerate other apps in Go.
int leeBrowserScreens(int pid, int diagnostic) {
    @autoreleasepool {
        CFArrayRef windows = CGWindowListCopyWindowInfo(diagnostic ? kCGWindowListOptionAll : kCGWindowListOptionOnScreenOnly, kCGNullWindowID);
        if (!windows) return -1;
        int n = 0;
        for (NSDictionary *info in (__bridge NSArray *)windows) {
            if ([info[(id)kCGWindowOwnerPID] intValue] != pid) continue;
            if (diagnostic == 1) { n++; continue; }
            if ([info[(id)kCGWindowLayer] intValue] != 0) continue;
            if (diagnostic == 2) { n++; continue; }
            if ([info[(id)kCGWindowAlpha] doubleValue] <= 0) continue;
            CGRect bounds;
            NSDictionary *rect = info[(id)kCGWindowBounds];
            if (rect && CGRectMakeWithDictionaryRepresentation((__bridge CFDictionaryRef)rect, &bounds) &&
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
        if (restore) {
            if (app.hidden) [app unhide];
            // Request normal activation for this instance. The private pipe
            // selects the one window to raise, even with several open.
            if (!app.active) [app activateWithOptions:0];
        }
        return app.hidden ? 1 : 0;
    }
}
