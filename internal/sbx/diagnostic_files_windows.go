package sbx

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Resolve from a local drive handle. No intermediate directory may be
// redirected and the final object must be a regular, single-link file.
func openDiagnosticHandle(path string, appendLog bool) (*os.File, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(filepath.VolumeName(path)) != 2 ||
		len(path) < 4 || strings.ContainsAny(path[2:], ":\x00\r\n\t\"*?<>|") {
		return nil, os.ErrInvalid
	}
	drive, err := windows.UTF16PtrFromString(path[:3])
	if err != nil || windows.GetDriveType(drive) != windows.DRIVE_FIXED {
		return nil, os.ErrInvalid
	}
	root, err := windows.CreateFile(drive, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(root)
	name, err := windows.NewNTUnicodeString(path[3:])
	if err != nil {
		return nil, err
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: root, ObjectName: name, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	access, disposition, share := uint32(windows.FILE_GENERIC_READ), uint32(windows.FILE_OPEN), uint32(windows.FILE_SHARE_READ)
	if appendLog {
		access |= windows.FILE_APPEND_DATA
		disposition = windows.FILE_OPEN_IF
	}
	if appendLog || filepath.Base(path) == "leesandbox.log" {
		share |= windows.FILE_SHARE_WRITE
	}
	var h windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, access, &oa, &status, nil, windows.FILE_ATTRIBUTE_NORMAL, share, disposition,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT, 0, 0)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil || info.NumberOfLinks != 1 ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		windows.CloseHandle(h)
		return nil, os.ErrPermission
	}
	return os.NewFile(uintptr(h), path), nil
}

func openDiagnosticArchive(path string) (*os.File, error) { return openDiagnosticHandle(path, false) }

// OpenStartupLogFile is limited to the workbench log. The viewer can
// share a running workbench's append handle, but cannot create a file.
func OpenStartupLogFile(path string, appendLog bool) (*os.File, error) {
	if filepath.Base(path) != "leesandbox.log" {
		return nil, os.ErrPermission
	}
	return openDiagnosticHandle(path, appendLog)
}

const diagnosticExportMessage = "诊断包已按当前 Windows 账户加密保存。下载的脱敏 ZIP 未加密，请妥善保管。"

// Bind both the purpose and the unique archive name to the current
// Windows account. These records cannot be used as login or log blobs.
func transformDiagnosticFile(name string, raw []byte, protect bool) ([]byte, error) {
	if len(raw) == 0 || len(raw) > diagnosticArchiveLimit+4096 {
		return nil, os.ErrInvalid
	}
	salt := []byte("Lee Sandbox retained diagnostics v1 " + name)
	entropy := windows.DataBlob{Data: &salt[0], Size: uint32(len(salt))}
	in := windows.DataBlob{Data: &raw[0], Size: uint32(len(raw))}
	var out windows.DataBlob
	var e error
	if protect {
		e = windows.CryptProtectData(&in, nil, &entropy, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		e = windows.CryptUnprotectData(&in, nil, &entropy, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	if e != nil {
		return nil, os.ErrPermission
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	payload := unsafe.Slice(out.Data, out.Size)
	defer clear(payload)
	return bytes.Clone(payload), nil
}

func protectDiagnosticFile(name string, data []byte) ([]byte, error) {
	encrypted, e := transformDiagnosticFile(name, data, true)
	if e != nil {
		return nil, e
	}
	return append([]byte(diagnosticStoragePrefix), encrypted...), nil
}

func unprotectDiagnosticFile(name string, data []byte) ([]byte, error) {
	return transformDiagnosticFile(name, data, false)
}
