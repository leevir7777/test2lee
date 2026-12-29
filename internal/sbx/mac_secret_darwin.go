//go:build darwin && cgo

package sbx

/*
#cgo darwin LDFLAGS: -framework CoreFoundation -framework Security -framework Foundation -framework LocalAuthentication
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

int leeBindNoninteractiveContext(CFMutableDictionaryRef query);

// Never unlock Keychain or ask for credentials at startup. If the calling
// bundle cannot access the existing item, do not overwrite it or fall back
// to a key stored in the application directory.
static int leeLocalKey(unsigned char *key, int diagnostics, int create) {
	CFMutableDictionaryRef query=CFDictionaryCreateMutable(kCFAllocatorDefault,0,
                       &kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
	if(!query) return 0;
	CFDictionarySetValue(query,kSecClass,kSecClassGenericPassword);
	CFDictionarySetValue(query,kSecAttrService,CFSTR("org.leesandbox.workbench"));
	CFDictionarySetValue(query,kSecAttrAccount,diagnostics ?
		CFSTR("diagnostic-files-v1") : CFSTR("startup-events-v1"));
	// Both lookup and creation must use this same restricted context.
	if(!leeBindNoninteractiveContext(query)) {
		CFRelease(query);
		return 0;
	}
	CFDictionarySetValue(query,kSecReturnData,kCFBooleanTrue);
	CFTypeRef data=NULL;
	OSStatus status=SecItemCopyMatching(query,&data);
	if(status==errSecSuccess && data && CFGetTypeID(data)==CFDataGetTypeID() &&
		CFDataGetLength((CFDataRef)data)==32) {
		CFDataGetBytes((CFDataRef)data,CFRangeMake(0,32),key);
	} else if(status==errSecItemNotFound && create &&
		SecRandomCopyBytes(kSecRandomDefault,32,key)==errSecSuccess) {
		CFDictionaryRemoveValue(query,kSecReturnData);
		CFDataRef raw=CFDataCreate(kCFAllocatorDefault,key,32);
		if(raw) {
			CFDictionarySetValue(query,kSecValueData,raw);
			CFRelease(raw);
			status=SecItemAdd(query,NULL);
		}
	} else {
		status=errSecNotAvailable;
	}
	if(data) CFRelease(data);
	CFRelease(query);
	return status==errSecSuccess;
}
*/
import "C"

import (
	"os"
	"unsafe"
)

func loadMacSecret(key *[32]byte, diagnostics, create bool) error {
	clear(key[:])
	if os.Getenv("LEE_SANDBOX_TEST_MAC_WINDOW") == "1" || os.Getenv("LEE_SANDBOX_TEST_HEADLESS") == "1" {
		return os.ErrPermission
	}
	var purpose, write C.int
	if diagnostics {
		purpose = 1
	}
	if create {
		write = 1
	}
	if C.leeLocalKey((*C.uchar)(unsafe.Pointer(&key[0])), purpose, write) == 0 {
		// SecItemAdd may fail after the random key was generated.
		clear(key[:])
		return os.ErrPermission
	}
	return nil
}
