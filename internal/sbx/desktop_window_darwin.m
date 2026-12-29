//go:build darwin && cgo

#import <AppKit/AppKit.h>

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
        }
        return 0;
    }
}
