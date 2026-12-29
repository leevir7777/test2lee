//go:build darwin && cgo

#import <AppKit/AppKit.h>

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
