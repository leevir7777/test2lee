//go:build windows

package sbx

import (
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

const fileAttributeReparsePoint = 0x400

// Windows file IDs distinguish a reconnected directory from an unrelated
// directory (or another disk) reusing the exact same path.
func mountDirectoryID(path string) (string, error) {
	if _, err := wslPath(path); err != nil {
		return "", err
	}
	volume, err := windows.UTF16PtrFromString(path[:3])
	if err != nil {
		return "", err
	}
	drive := windows.GetDriveType(volume)
	if drive != windows.DRIVE_FIXED && drive != windows.DRIVE_REMOVABLE {
		return "", fmt.Errorf("%w: 请选择本机磁盘目录", ErrInvalid)
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err = windows.GetFileInformationByHandle(h, &info); err != nil {
		return "", err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != windows.FILE_ATTRIBUTE_DIRECTORY {
		return "", fmt.Errorf("%w: 目录身份无效", ErrInvalid)
	}
	buf := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil || n == 0 || int(n) >= len(buf) || !strings.EqualFold(windows.UTF16ToString(buf[:n]), `\\?\`+path) {
		return "", fmt.Errorf("%w: 目录实际位置不匹配", ErrInvalid)
	}
	return fmt.Sprintf("%08x-%08x%08x", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow), nil
}

func isReparsePoint(path string) (bool, error) {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, err
	}
	attr, err := windows.GetFileAttributes(pathPtr)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return attr&fileAttributeReparsePoint != 0, nil
}
