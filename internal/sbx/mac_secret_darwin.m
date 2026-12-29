//go:build darwin && cgo

#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>

// The query uses kCFTypeDictionaryValueCallBacks, so it holds this context
// until the caller has finished both the lookup and any first-time add.
int leeBindNoninteractiveContext(CFMutableDictionaryRef query) {
    @autoreleasepool {
        if (@available(macOS 11.0, *)) {
            LAContext *context = [[LAContext alloc] init];
            if (!context) return 0;
            context.interactionNotAllowed = YES;
            BOOL restricted = context.interactionNotAllowed;
            if (restricted) {
                CFDictionarySetValue(query, kSecUseAuthenticationContext, (__bridge CFTypeRef)context);
            }
#if !__has_feature(objc_arc)
            [context release];
#endif
            return restricted ? 1 : 0;
        }
        return 0;
    }
}
