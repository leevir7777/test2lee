//go:build darwin && cgo

#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>

// Never use application names or bundle-wide activation, which can select
// an unrelated instance of the same signed app in another sandbox.
int leeDesktopWindow(int pid, int action) {
    @autoreleasepool {
        NSRunningApplication *app = [NSRunningApplication runningApplicationWithProcessIdentifier:pid];
        if (!app || app.terminated || ![app.bundleIdentifier isEqualToString:@"com.anthropic.claudefordesktop"]) return 0;
        switch (action) {
            case 0: return app.hidden ? 2 : 1;
            case 1:
                if (app.hidden) [app unhide];
                if (app.active) return 1;
                return [app activateWithOptions:NSApplicationActivateAllWindows | NSApplicationActivateIgnoringOtherApps] ? 1 : 0;
            case 2: return [app terminate] ? 1 : 0;
            case 3: {
                // Only classify on-screen windows for this verified PID.
                // No screen capture, prompts, raw titles or events.
                CFArrayRef windows=CGWindowListCopyWindowInfo(kCGWindowListOptionOnScreenOnly,kCGNullWindowID);
                if (!windows) return 0;
                int kind=0;
                for (NSDictionary *info in (__bridge NSArray *)windows) {
                    if ([info[(id)kCGWindowOwnerPID] intValue] != pid ||
                        [info[(id)kCGWindowLayer] intValue] != 0) continue;
                    NSString *title=[info[(id)kCGWindowName] lowercaseString];
                    kind |= 1;
                    if ([title containsString:@"error"] || [title containsString:@"fail"]) kind|=2;
                    if ([title containsString:@"sign in"] || [title containsString:@"login"] || [title containsString:@"log in"]) kind|=4;
                    if ([title containsString:@"welcome"] || [title containsString:@"get started"]) kind|=8;
                    if ([title containsString:@"claude"]) kind|=16;
                }
                CFRelease(windows);
                return kind;
            }
        }
        return 0;
    }
}
