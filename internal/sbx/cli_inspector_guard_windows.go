package sbx

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var cliInspectorName = regexp.MustCompile(`^LeeSandbox-WSL-[a-f0-9]{16}$`)

// Pin the two release assets independently of the request, installation
// manifest and mutable user configuration. A new core must update its pin.
type cliInspectorAsset struct {
	name, digest string
	size         int64
}

var cliInspectorAssets = [...]cliInspectorAsset{
	{"mihomo", "c9fd94ddd922bbf0151d046f3b3db4f4be02da9f8bfc32cf288acde0cd507f27", 61241856},
	{"sing-box", "a4476dd768168a77e249050066bb32774addefcc37da123978623e7b2819de28", 45492224},
}

// Never use environment overrides, command lookup, or a caller-selected
// installation root when deciding whether elevation may grant access.
func cliInspectorGuard(g cliGrant) bool {
	self, err := os.Executable()
	if err != nil {
		return false
	}
	self = cliCorePath(self)
	if self == "" {
		return false
	}
	local, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, windows.KF_FLAG_DONT_VERIFY)
	if err != nil {
		return false
	}
	return cliInspectorGuardAt(g, filepath.Dir(self), local)
}

func cliInspectorLocalPath(program string) bool {
	if !filepath.IsAbs(program) || len(filepath.VolumeName(program)) != 2 || filepath.Clean(program) != program ||
		strings.ContainsAny(program[2:], ":\x00\r\n\t\"%*?<>|") {
		return false
	}
	for _, part := range strings.Split(program[3:], "\\") {
		if !filepath.IsLocal(part) || strings.TrimRight(part, " .") != part {
			return false
		}
	}
	return true
}

func cliInspectorExpected(program, install, local string) (cliInspectorAsset, bool) {
	if !cliInspectorLocalPath(program) {
		return cliInspectorAsset{}, false
	}
	bundled := filepath.Join(install, "runtime-assets")
	tools := filepath.Join(local, "LeeSandbox", "host-tools", "sing-box")
	for _, asset := range cliInspectorAssets {
		name := asset.name + ".exe"
		for _, target := range []string{
			filepath.Join(bundled, name),
			filepath.Join(bundled, asset.name+"-windows-amd64.exe"),
			filepath.Join(tools, name),
			filepath.Join(tools, asset.name, name),
		} {
			if strings.EqualFold(program, target) {
				return asset, true
			}
		}
	}
	return cliInspectorAsset{}, false
}

// Resolve every component beneath the local volume without following
// reparse points. Deny hard links, pending writes and renames during the
// check. Return the pinned handle so the caller can finish its checks.
func cliInspectorImage(path, expected string, asset cliInspectorAsset) *os.File {
	// The process may have started through a short 8.3 spelling. Open
	// that precise image and compare its final long name to the approved
	// location on the same handle, without resolving an arbitrary link.
	if !cliInspectorLocalPath(path) || !strings.EqualFold(filepath.VolumeName(path), filepath.VolumeName(expected)) {
		return nil
	}
	drive, err := windows.UTF16PtrFromString(path[:3])
	if err != nil || windows.GetDriveType(drive) != windows.DRIVE_FIXED {
		return nil
	}
	share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE)
	flags := uint32(windows.FILE_FLAG_BACKUP_SEMANTICS | windows.FILE_FLAG_OPEN_REPARSE_POINT)
	root, err := windows.CreateFile(drive, windows.FILE_READ_ATTRIBUTES, share, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(root)
	rel, err := windows.NewNTUnicodeString(path[3:])
	if err != nil {
		return nil
	}
	oa := windows.OBJECT_ATTRIBUTES{
		RootDirectory: root, ObjectName: rel,
		Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}
	oa.Length = uint32(unsafe.Sizeof(oa))
	var h windows.Handle
	var status windows.IO_STATUS_BLOCK
	options := uint32(windows.FILE_NON_DIRECTORY_FILE | windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_OPEN_REPARSE_POINT)
	err = windows.NtCreateFile(&h, windows.FILE_GENERIC_READ, &oa, &status, nil, 0, windows.FILE_SHARE_READ,
		windows.FILE_OPEN, options, 0, 0)
	if err != nil {
		return nil
	}
	file := os.NewFile(uintptr(h), path)
	if !cliInspectorImageMatches(h, file, expected, asset) {
		file.Close()
		return nil
	}
	return file
}

func cliInspectorImageMatches(h windows.Handle, file *os.File, path string, asset cliInspectorAsset) bool {
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil || info.NumberOfLinks != 1 ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 ||
		info.FileSizeHigh != 0 || int64(info.FileSizeLow) != asset.size {
		return false
	}
	buf := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil || n == 0 || n >= uint32(len(buf)) || !strings.EqualFold(windows.UTF16ToString(buf[:n]), `\\?\`+path) {
		return false
	}
	hash := sha256.New()
	size, err := io.Copy(hash, file)
	return err == nil && size == asset.size && hex.EncodeToString(hash.Sum(nil)) == asset.digest
}

func cliInspectorScope(g cliGrant) bool {
	if !cliInspectorName.MatchString(g.name) || g.port < 1024 || g.port > 65535 ||
		g.process.PID <= 0 || g.process.PID == os.Getpid() || uint64(g.process.PID) > 1<<32-1 || g.process.StartedMS <= 0 {
		return false
	}
	host, e1 := netip.ParseAddr(g.host)
	guest, e2 := netip.ParseAddr(g.guest)
	return e1 == nil && e2 == nil && host.Is4() && guest.Is4() && host.IsPrivate() && guest.IsPrivate() &&
		host != guest && host.String() == g.host && guest.String() == g.guest
}

func cliInspectorGuardAt(g cliGrant, install, local string) bool {
	if !cliInspectorScope(g) {
		return false
	}
	asset, ok := cliInspectorExpected(g.program, install, local)
	if !ok || !cliWSLPeer(g.host, g.guest) {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(g.process.PID))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	// matchesHandle checks creation time, executable, interactive session,
	// process token SID and liveness on the original process handle.
	process := restartMain{h: h, pid: g.process.PID, started: g.process.StartedMS, exe: cliProcessPath(g.process)}
	if process.exe == "" || !process.matchesHandle() || !claudeGuestListener(g.host, g.port, g.process) {
		return false
	}
	file := cliInspectorImage(process.exe, g.program, asset)
	if file == nil {
		return false
	}
	defer file.Close()
	return cliWSLPeer(g.host, g.guest) && claudeGuestListener(g.host, g.port, g.process) && process.matchesHandle()
}
