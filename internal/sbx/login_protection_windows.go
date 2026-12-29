//go:build windows

package sbx

import (
	"encoding/base64"
	"errors"
	"golang.org/x/sys/windows"
	"strings"
	"unsafe"
)

const loginProtectionSupported = true

func transformLogin(scope, value string, protect bool) (string, error) {
	var raw []byte
	var err error
	if protect {
		raw = []byte(value)
	} else {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimPrefix(value, loginPrefix))
	}
	if err != nil || len(raw) == 0 {
		return "", errors.New("invalid login record")
	}
	defer clear(raw)
	extra := []byte("LeeSandbox login v1 " + scope)
	in := windows.DataBlob{Size: uint32(len(raw)), Data: &raw[0]}
	salt := windows.DataBlob{Size: uint32(len(extra)), Data: &extra[0]}
	var out windows.DataBlob
	if protect {
		err = windows.CryptProtectData(&in, nil, &salt, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptUnprotectData(&in, nil, &salt, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if err != nil {
		return "", err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	result := unsafe.Slice(out.Data, out.Size)
	defer clear(result)
	if protect {
		return loginPrefix + base64.RawStdEncoding.EncodeToString(result), nil
	}
	return string(result), nil
}
