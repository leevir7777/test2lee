//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// A DOS device can still be addressed with an extension, depending on
// the Windows release. Reject it before passing the name to any API.
func localCompletionPart(s string) bool {
	if s == "" || strings.TrimRight(s, ". ") != s || !safeCompletionValue(s) {
		return false
	}
	stem, _, _ := strings.Cut(strings.ToUpper(s), ".")
	stem = strings.TrimRight(stem, " ")
	switch stem {
	case "AUX", "CON", "NUL", "PRN", "CONIN$", "CONOUT$":
		return false
	}
	if strings.HasPrefix(stem, "LPT") || strings.HasPrefix(stem, "COM") {
		if suffix := []rune(stem[3:]); len(suffix) == 1 && strings.ContainsRune("123456789¹²³", suffix[0]) {
			return false
		}
	}
	return filepath.IsLocal(s)
}

// Parse the parent lexically. Do not stat the user's prefix, resolve a
// symlink, probe a UNC path, consult a PSDrive, or expand wildcard syntax.
func localCompletionPrefix(prefix string) (string, string, bool) {
	p := filepath.FromSlash(prefix)
	if !safeCompletionValue(p) || strings.HasPrefix(p, "\\") || strings.ContainsAny(p, "*?\"<>|") {
		return "", "", false
	}
	vol := filepath.VolumeName(p)
	if vol != "" && (len(vol) != 2 || !filepath.IsAbs(p)) {
		return "", "", false
	}
	if strings.Contains(p[len(vol):], ":") {
		return "", "", false
	}
	base, leaf := filepath.Split(p)
	if vol == "" {
		cwd, err := os.Getwd()
		if err != nil || len(filepath.VolumeName(cwd)) != 2 || !filepath.IsAbs(cwd) {
			return "", "", false
		}
		base = filepath.Join(cwd, base)
	}
	dir := filepath.Clean(base)
	if len(dir) < 3 || !safeCompletionValue(dir) || !filepath.IsAbs(dir) || len(filepath.VolumeName(dir)) != 2 {
		return "", "", false
	}
	for _, component := range strings.Split(dir[3:], "\\") {
		if component != "" && !localCompletionPart(component) {
			return "", "", false
		}
	}
	return dir, leaf, true
}

// Check the DOS device before asking Windows about the filesystem. A
// substituted drive may refer to a network share, WSL or a junction.
func localCompletionDrive(dir string) bool {
	if len(dir) < 3 || dir[1:3] != ":\\" || !((dir[0] >= 'A' && dir[0] <= 'Z') || (dir[0] >= 'a' && dir[0] <= 'z')) {
		return false
	}
	drive, err := windows.UTF16PtrFromString(dir[:2])
	if err != nil {
		return false
	}
	var buf [1024]uint16
	n, err := windows.QueryDosDevice(drive, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 {
		return false
	}
	volume, found := strings.CutPrefix(windows.UTF16ToString(buf[:n]), "\\Device\\HarddiskVolume")
	if !found || volume == "" || strings.Trim(volume, "0123456789") != "" {
		return false
	}
	root, err := windows.UTF16PtrFromString(dir[:3])
	return err == nil && windows.GetDriveType(root) == windows.DRIVE_FIXED
}

func localCompletionChildren(dir, leaf string) []string {
	if !localCompletionDrive(dir) {
		return nil
	}
	if len(dir) > 3 {
		closeDirs, err := pinCompletionDirectory(dir, false)
		if err != nil {
			return nil
		}
		defer closeDirs()
	}
	// The wildcard belongs to our enumeration, never to the user's text.
	query, err := windows.UTF16PtrFromString(filepath.Join(dir, "*"))
	if err != nil {
		return nil
	}
	var item windows.Win32finddata
	handle, err := windows.FindFirstFile(query, &item)
	if err != nil {
		return nil
	}
	defer windows.FindClose(handle)
	const attrs = windows.FILE_ATTRIBUTE_DIRECTORY | windows.FILE_ATTRIBUTE_REPARSE_POINT |
		windows.FILE_ATTRIBUTE_HIDDEN | windows.FILE_ATTRIBUTE_SYSTEM | windows.FILE_ATTRIBUTE_OFFLINE
	var out []string
	needle := strings.ToLower(leaf)
	for {
		if item.FileAttributes&attrs == windows.FILE_ATTRIBUTE_DIRECTORY {
			name := windows.UTF16ToString(item.FileName[:])
			if strings.HasPrefix(strings.ToLower(name), needle) && localCompletionPart(name) {
				out = append(out, filepath.Join(dir, name))
				if len(out) == 256 {
					break
				}
			}
		}
		if err := windows.FindNextFile(handle, &item); err != nil {
			break
		}
	}
	return out
}
