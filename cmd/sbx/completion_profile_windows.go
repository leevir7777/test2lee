//go:build windows

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var errCompletionPath = errors.New("请明确指定本机当前用户的 profile.ps1，不支持链接、网络目录、只读文件或其他文件名")
var replaceCompletionFile = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReplaceFileW")

// Only a local user profile is eligible. Reject device names, alternate
// streams and ambiguous Win32 path spellings before any filesystem writes.
func completionProfilePath(path string) (string, error) {
	path = filepath.FromSlash(path)
	base := strings.ToLower(filepath.Base(path))
	if !filepath.IsAbs(path) || len(filepath.VolumeName(path)) != 2 || path != filepath.Clean(path) ||
		strings.ContainsAny(path[2:], ":\r\n\x00") || (base != "profile.ps1" && !strings.HasSuffix(base, "_profile.ps1") && !strings.HasSuffix(base, ".profile.ps1")) {
		return "", errCompletionPath
	}
	for _, name := range strings.Split(path[3:], "\\") {
		if !filepath.IsLocal(name) || strings.TrimRight(name, ". ") != name {
			return "", errCompletionPath
		}
	}
	drive, err := windows.UTF16PtrFromString(path[:3])
	if err != nil || windows.GetDriveType(drive) != windows.DRIVE_FIXED {
		return "", errCompletionPath
	}
	home, _ := os.UserHomeDir()
	docs, _ := windows.KnownFolderPath(windows.FOLDERID_Documents, windows.KF_FLAG_DONT_VERIFY)
	for _, root := range []string{home, docs} {
		if root != "" {
			if rel, err := filepath.Rel(root, path); err == nil && filepath.IsLocal(rel) {
				return path, nil
			}
		}
	}
	return "", errCompletionPath
}

// Pin ancestor directories against removal/renaming while validating and
// publishing. Never follow a junction, symbolic link or cloud placeholder.
func pinCompletionDirectory(dir string, create bool) (func(), error) {
	var handles []windows.Handle
	closeAll := func() {
		for _, h := range handles {
			_ = windows.CloseHandle(h)
		}
	}
	current := dir[:3]
	for _, name := range strings.Split(dir[3:], "\\") {
		current = filepath.Join(current, name)
		ptr, err := windows.UTF16PtrFromString(current)
		if err != nil {
			closeAll()
			return nil, errCompletionPath
		}
		open := func() (windows.Handle, error) {
			return windows.CreateFile(ptr, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
				nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		}
		h, err := open()
		if create && errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			if err = os.Mkdir(current, 0700); err == nil {
				h, err = open()
			}
		}
		if err != nil {
			closeAll()
			return nil, err
		}
		handles = append(handles, h)
		var info windows.ByHandleFileInformation
		if windows.GetFileInformationByHandle(h, &info) != nil || info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != windows.FILE_ATTRIBUTE_DIRECTORY {
			closeAll()
			return nil, errCompletionPath
		}
	}
	return closeAll, nil
}

type completionSnapshot struct {
	file *os.File
	info windows.ByHandleFileInformation
	raw  []byte
}

func (s completionSnapshot) close() {
	if s.file != nil {
		_ = s.file.Close()
	}
}

func readCompletionProfile(path string) (completionSnapshot, error) {
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return completionSnapshot{}, errCompletionPath
	}
	h, err := windows.CreateFile(ptr, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return completionSnapshot{}, nil
	}
	if err != nil {
		return completionSnapshot{}, err
	}
	s := completionSnapshot{file: os.NewFile(uintptr(h), path)}
	if windows.GetFileInformationByHandle(h, &s.info) != nil || s.info.NumberOfLinks != 1 ||
		s.info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_READONLY) != 0 {
		s.close()
		return completionSnapshot{}, errCompletionPath
	}
	s.raw, err = io.ReadAll(io.LimitReader(s.file, completionProfileLimit+1))
	if err != nil || len(s.raw) > completionProfileLimit {
		s.close()
		return completionSnapshot{}, errors.New("PowerShell 配置不可读或超过大小限制")
	}
	return s, nil
}

func updatePowerShellProfile(path, text string, install bool) (bool, error) {
	path, err := completionProfilePath(path)
	if err != nil {
		return false, err
	}
	unpin, err := pinCompletionDirectory(filepath.Dir(path), install)
	if !install && (errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND)) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer unpin()
	// Serialize editors even across the interval where ReplaceFileW changes
	// the file identity. CREATE_NEW never opens a preexisting lock or link.
	lockName, err := windows.UTF16PtrFromString(path + ".lee-completion.lock")
	if err != nil {
		return false, errCompletionPath
	}
	lock, err := windows.CreateFile(lockName, windows.DELETE, 0, nil, windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_TEMPORARY|windows.FILE_FLAG_DELETE_ON_CLOSE, 0)
	if err != nil {
		return false, errCompletionChanged
	}
	defer windows.CloseHandle(lock)
	original, err := readCompletionProfile(path)
	if err != nil {
		return false, err
	}
	defer original.close()
	next, err := editCompletionProfile(original.raw, text, install)
	if err != nil || bytes.Equal(original.raw, next) {
		return false, err
	}
	if original.file == nil {
		next = append([]byte("\uFEFF"), next...)
	}
	if len(next) > completionProfileLimit {
		return false, errors.New("更新后的 PowerShell 配置将超过大小限制")
	}
	err = publishCompletionProfile(path, original, next)
	return err == nil, err
}

// Stage on the same volume. A new profile must never replace a concurrent
// creation. ReplaceFileW preserves the original discretionary ACL and streams.
func publishCompletionProfile(path string, original completionSnapshot, next []byte) error {
	temp, err := os.CreateTemp(filepath.Dir(path), ".lee-completion-*.tmp")
	if err != nil {
		return err
	}
	staged := temp.Name()
	defer os.Remove(staged)
	_, err = temp.Write(next)
	if err == nil {
		err = temp.Sync()
	}
	if closeErr := temp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	stage, err := readCompletionProfile(staged)
	if err != nil {
		return err
	}
	// ReplaceFileW needs exclusive write access to the staged source.
	// Keep the destination handle pinned against writes through publication.
	stage.close()
	if stage.file == nil || !bytes.Equal(stage.raw, next) {
		return errCompletionChanged
	}
	current, err := readCompletionProfile(path)
	if err != nil {
		return err
	}
	defer current.close()
	if original.info != current.info || !bytes.Equal(original.raw, current.raw) {
		return errCompletionChanged
	}
	dest, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	source, err := windows.UTF16PtrFromString(staged)
	if err != nil {
		return err
	}
	if original.file == nil {
		return windows.MoveFileEx(source, dest, windows.MOVEFILE_WRITE_THROUGH)
	}
	ok, _, replaceErr := replaceCompletionFile.Call(uintptr(unsafe.Pointer(dest)), uintptr(unsafe.Pointer(source)), 0, 0, 0, 0)
	if ok == 0 {
		return replaceErr
	}
	return nil
}
