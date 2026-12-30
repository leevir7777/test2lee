//go:build darwin && cgo

#import <AppKit/AppKit.h>
#import <CoreGraphics/CoreGraphics.h>

#if defined(__arm64__)
#import <ApplicationServices/ApplicationServices.h>

// NSWorkspace can keep a stale frontmostApplication when called without
// an AppKit event loop. Isolate the deprecated, synchronous Process Manager
// query here. Never infer focus from window order or a shared bundle ID.
static BOOL leeDesktopFrontmost(pid_t expected) {
    ProcessSerialNumber front = {0};
    pid_t current = -1;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    BOOL match = expected > 1 && GetFrontProcess(&front) == noErr &&
                 GetProcessPID(&front, &current) == noErr && current == expected;
#pragma clang diagnostic pop
    return match;
}
#endif

// Presence only. An authorization sheet may belong to another application.
// Never read its title or contents, activate it or answer it for the user.
int leeAuthorizationVisible(void) {
#if defined(__arm64__)
    @autoreleasepool {
        CFArrayRef windows = CGWindowListCopyWindowInfo(kCGWindowListOptionOnScreenOnly, kCGNullWindowID);
        if (!windows) return -1;
        int visible = 0;
        for (NSDictionary *info in (__bridge NSArray *)windows) {
            pid_t pid = [info[(id)kCGWindowOwnerPID] intValue];
            if (pid < 2) continue;
            NSRunningApplication *owner = [NSRunningApplication runningApplicationWithProcessIdentifier:pid];
            if ([owner.bundleIdentifier isEqualToString:@"com.apple.SecurityAgent"] ||
                [owner.bundleIdentifier isEqualToString:@"com.apple.security.agent"]) {
                visible = 1;
                break;
            }
        }
        CFRelease(windows);
        return visible;
    }
#else
    return -1;
#endif
}

// Never use application names or bundle-wide activation, which can select
// an unrelated instance of the same signed app in another sandbox.
int leeDesktopWindow(int pid, int action) {
    @autoreleasepool {
        NSRunningApplication *app = [NSRunningApplication runningApplicationWithProcessIdentifier:pid];
        if (!app || app.terminated || ![app.bundleIdentifier isEqualToString:@"com.anthropic.claudefordesktop"]) return 0;
        switch (action) {
            case 0:
                if (app.hidden) return 2;
#if defined(__arm64__)
                // A running app with no visible windows is not on screen.
                // Reuse the same PID-only bounds check as startup.
                break;
#else
                return 1;
#endif
            case 1:
                if (app.hidden) [app unhide];
#if defined(__arm64__)
                // NSRunningApplication.active can lag behind a switch between
                // two instances of the same app. Always address the exact PID.
                // A request is not proof of focus. Go checks action 4 below.
                if ([app activateWithOptions:NSApplicationActivateAllWindows]) return 1;
                return leeDesktopFrontmost(pid) ? 1 : 0;
#else
                if (app.active) return 1;
                return [app activateWithOptions:NSApplicationActivateAllWindows] ? 1 : 0;
#endif
            case 2: return [app terminate] ? 1 : 0;
            case 3: break;
#if defined(__arm64__)
            case 4:
                // A cached hidden flag can outlive an asynchronous unhide.
                // Require a real on-screen window and foreground PID instead.
                if (!leeDesktopFrontmost(pid)) return 0;
                break;
#endif
            default: return 0;
        }
        // Only classify on-screen windows for this verified PID.
        // No screen capture, prompts, raw titles or events.
        CFArrayRef windows=CGWindowListCopyWindowInfo(kCGWindowListOptionOnScreenOnly,kCGNullWindowID);
        if (!windows) return 0;
        int kind=0;
        for (NSDictionary *info in (__bridge NSArray *)windows) {
            if ([info[(id)kCGWindowOwnerPID] intValue] != pid ||
                [info[(id)kCGWindowLayer] intValue] != 0) continue;
#if defined(__arm64__)
            CGRect bounds;
            NSDictionary *rect = info[(id)kCGWindowBounds];
            if ([info[(id)kCGWindowAlpha] doubleValue] <= 0 || !rect ||
                !CGRectMakeWithDictionaryRepresentation((__bridge CFDictionaryRef)rect, &bounds) ||
                bounds.size.width < 240 || bounds.size.height < 160) continue;
            if (action == 0 || action == 4) { kind = 1; break; }
#endif
            NSString *title=[info[(id)kCGWindowName] lowercaseString];
            kind |= 1;
            if ([title containsString:@"error"] || [title containsString:@"fail"]) kind|=2;
            if ([title containsString:@"sign in"] || [title containsString:@"login"] || [title containsString:@"log in"]) kind|=4;
            if ([title containsString:@"welcome"] || [title containsString:@"get started"]) kind|=8;
            if ([title containsString:@"claude"]) kind|=16;
        }
        CFRelease(windows);
#if defined(__arm64__)
        if (action == 4 && !leeDesktopFrontmost(pid)) return 0;
#endif
        if (action == 0) return kind ? 1 : 2;
        return kind;
    }
}
