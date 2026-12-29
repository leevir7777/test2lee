//go:build darwin && arm64 && cgo

package sbx

/*
#cgo LDFLAGS: -framework CoreFoundation -framework Security
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdlib.h>
#include <string.h>

// Check the actual running code, including helpers. A valid file on disk
// cannot by itself prove which image owns a particular TCP connection.
static int leeCheckRunningSignature(int pid, const char *identity) {
    int ok = 0;
    SecCodeRef code = NULL;
    SecRequirementRef requirement = NULL;
    CFNumberRef number = CFNumberCreate(NULL, kCFNumberIntType, &pid);
    CFStringRef spec = CFStringCreateWithCString(NULL, identity, kCFStringEncodingUTF8);
    const void *keys[] = { kSecGuestAttributePid };
    const void *values[] = { number };
    CFDictionaryRef attrs = NULL;
    if (!number || !spec) goto done;
    attrs = CFDictionaryCreate(NULL, keys, values, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!attrs || SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, &code) != errSecSuccess ||
        !code || SecRequirementCreateWithString(spec, kSecCSDefaultFlags, &requirement) != errSecSuccess ||
        !requirement) goto done;
    ok = SecCodeCheckValidity(code, kSecCSDefaultFlags, requirement) == errSecSuccess;
done:
    if (requirement) CFRelease(requirement);
    if (code) CFRelease(code);
    if (attrs) CFRelease(attrs);
    if (spec) CFRelease(spec);
    if (number) CFRelease(number);
    return ok;
}

// Static verification only. Never request kSecCSAllowNetworkAccess,
// notarization, a signing identity, or access to a user's keychain.
static int leeCheckStaticSignature(const char *path, int directory, const char *identity, int lima) {
    int result = 0;
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)path, strlen(path), directory);
    SecStaticCodeRef code = NULL;
    CFStringRef spec = NULL;
    SecRequirementRef requirement = NULL;
    CFDictionaryRef signing = NULL;
    SecCSFlags flags = kSecCSCheckAllArchitectures | kSecCSStrictValidate;
    if (!url || SecStaticCodeCreateWithPath(url, kSecCSDefaultFlags, &code) != errSecSuccess) goto done;
    if (SecStaticCodeCheckValidity(code, flags | kSecCSCheckNestedCode, NULL) != errSecSuccess) goto done;
    // Nested helpers have their own identifiers. Only the outer app must
    // match this additional publisher and bundle requirement.
    if (*identity) {
        result = 2;
        spec = CFStringCreateWithCString(NULL, identity, kCFStringEncodingUTF8);
        if (!spec || SecRequirementCreateWithString(spec, kSecCSDefaultFlags, &requirement) != errSecSuccess ||
            SecStaticCodeCheckValidity(code, flags, requirement) != errSecSuccess) goto done;
    }
    if (lima) {
        result = 3;
        if (SecCodeCopySigningInformation(code, kSecCSSigningInformation, &signing) != errSecSuccess || !signing) goto done;
        CFDictionaryRef ent = (CFDictionaryRef)CFDictionaryGetValue(signing, kSecCodeInfoEntitlementsDict);
        if (!ent || CFGetTypeID(ent) != CFDictionaryGetTypeID() ||
            CFDictionaryGetValue(ent, CFSTR("com.apple.security.virtualization")) != kCFBooleanTrue ||
            CFDictionaryGetValue(ent, CFSTR("com.apple.security.network.client")) != kCFBooleanTrue ||
            CFDictionaryGetValue(ent, CFSTR("com.apple.security.network.server")) != kCFBooleanTrue) goto done;
    }
    result = 1;
done:
    if (signing) CFRelease(signing);
    if (requirement) CFRelease(requirement);
    if (spec) CFRelease(spec);
    if (code) CFRelease(code);
    if (url) CFRelease(url);
    return result;
}
*/
import "C"

import "unsafe"

func init() {
	macCheckRunning = func(pid int, requirement string) bool {
		if pid < 2 || int(C.int(pid)) != pid || requirement == "" {
			return false
		}
		req := C.CString(requirement)
		defer C.free(unsafe.Pointer(req))
		return C.leeCheckRunningSignature(C.int(pid), req) == 1
	}
	macCheckStatic = func(path, requirement string, directory, lima bool) int {
		cpath, req := C.CString(path), C.CString(requirement)
		defer C.free(unsafe.Pointer(cpath))
		defer C.free(unsafe.Pointer(req))
		var dir, vm C.int
		if directory {
			dir = 1
		}
		if lima {
			vm = 1
		}
		return int(C.leeCheckStaticSignature(cpath, dir, req, vm))
	}
}
